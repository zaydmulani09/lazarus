use crate::manifest::{EpollTarget, Fd, Manifest, Mapping, Rlimit, SigAction, ThreadInfo};
use crate::ptrace::{self, Remote};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn status_field(status: &str, key: &str) -> Option<String> {
    status
        .lines()
        .find(|l| l.starts_with(key))
        .map(|l| l[key.len()..].trim().to_string())
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap_or(0)
}

pub fn parse_maps(pid: i32) -> Vec<Mapping> {
    read(&format!("/proc/{pid}/maps"))
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (a, b) = it.next()?.split_once('-')?;
            let perms = it.next()?.to_string();
            let offset = hex(it.next()?);
            it.next();
            it.next();
            let rest: Vec<&str> = it.collect();
            Some(Mapping {
                start: hex(a),
                end: hex(b),
                perms,
                offset,
                path: rest.join(" "),
            })
        })
        .collect()
}

struct NetEntry {
    local: String,
    peer: String,
    state: u32,
}

fn decode_v4(h: &str) -> String {
    let (ip, port) = h.split_once(':').unwrap_or(("0", "0"));
    let n = u32::from_str_radix(ip, 16).unwrap_or(0);
    let a = Ipv4Addr::from(n.to_le_bytes());
    format!("{a}:{}", u16::from_str_radix(port, 16).unwrap_or(0))
}

fn decode_v6(h: &str) -> String {
    let (ip, port) = h.split_once(':').unwrap_or(("0", "0"));
    let mut b = [0u8; 16];
    for i in 0..4 {
        let w = u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).unwrap_or(0);
        b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    format!(
        "[{}]:{}",
        Ipv6Addr::from(b),
        u16::from_str_radix(port, 16).unwrap_or(0)
    )
}

fn net_table(pid: i32) -> HashMap<u64, (String, NetEntry)> {
    let mut m = HashMap::new();
    for (file, v6) in [
        ("tcp", false),
        ("tcp6", true),
        ("udp", false),
        ("udp6", true),
    ] {
        for l in read(&format!("/proc/{pid}/net/{file}")).lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let ino: u64 = f[9].parse().unwrap_or(0);
            let dec = if v6 { decode_v6 } else { decode_v4 };
            m.insert(
                ino,
                (
                    file.to_string(),
                    NetEntry {
                        local: dec(f[1]),
                        peer: dec(f[2]),
                        state: u32::from_str_radix(f[3], 16).unwrap_or(0),
                    },
                ),
            );
        }
    }
    for l in read(&format!("/proc/{pid}/net/unix")).lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 7 {
            continue;
        }
        let ino: u64 = f[6].parse().unwrap_or(0);
        let path = f.get(7).map(|p| p.to_string()).unwrap_or_default();
        let listening = hex(f[3]) & 0x10000 != 0;
        let ty = hex(f[4]) as u32;
        m.insert(
            ino,
            (
                "unix".into(),
                NetEntry {
                    local: path,
                    peer: String::new(),
                    state: if listening { 10 } else { ty << 8 },
                },
            ),
        );
    }
    m
}

fn getopt(fd: i32, level: i32, name: i32) -> i32 {
    let mut v: i32 = 0;
    let mut len: libc::socklen_t = 4;
    let rc = unsafe { libc::getsockopt(fd, level, name, &mut v as *mut i32 as *mut _, &mut len) };
    if rc < 0 { 0 } else { v }
}

fn backlog(fd: i32) -> i32 {
    let mut info = [0u8; 256];
    let mut len: libc::socklen_t = 256;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr() as *mut _,
            &mut len,
        )
    };
    if rc < 0 || len < 32 {
        return 0;
    }
    u32::from_le_bytes(info[28..32].try_into().unwrap()) as i32
}

fn unix_peer(ino: u64) -> u64 {
    unsafe {
        let s = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 4);
        if s < 0 {
            return 0;
        }
        let mut req = [0u8; 16 + 24];
        let total = req.len() as u32;
        req[0..4].copy_from_slice(&total.to_le_bytes());
        req[4..6].copy_from_slice(&20u16.to_le_bytes());
        req[6..8].copy_from_slice(&1u16.to_le_bytes());
        req[16] = libc::AF_UNIX as u8;
        req[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        req[24..28].copy_from_slice(&(ino as u32).to_le_bytes());
        req[28..32].copy_from_slice(&(4u32 | 1).to_le_bytes());
        req[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        libc::sendto(
            s,
            req.as_ptr() as *const _,
            req.len(),
            0,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        );
        let mut buf = [0u8; 8192];
        let tv = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        libc::setsockopt(
            s,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as u32,
        );
        let n = libc::recv(s, buf.as_mut_ptr() as *mut _, buf.len(), 0);
        libc::close(s);
        if n < 16 + 16 {
            return 0;
        }
        let n = n as usize;
        let msg_type = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        if msg_type != 20 {
            return 0;
        }
        let mut p = 16 + 16;
        while p + 4 <= n {
            let len = u16::from_le_bytes(buf[p..p + 2].try_into().unwrap()) as usize;
            let ty = u16::from_le_bytes(buf[p + 2..p + 4].try_into().unwrap());
            if len < 4 {
                break;
            }
            if ty == 2 && len >= 8 {
                return u32::from_le_bytes(buf[p + 4..p + 8].try_into().unwrap()) as u64;
            }
            p += (len + 3) & !3;
        }
        0
    }
}

fn pidfd(pid: i32) -> i32 {
    unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 }
}

fn steal(pfd: i32, fd: i32) -> i32 {
    if pfd < 0 {
        return -1;
    }
    unsafe { libc::syscall(libc::SYS_pidfd_getfd, pfd, fd, 0) as i32 }
}

pub fn parse_fdinfo(n: i32, target: &str, info: &str) -> Fd {
    let mut f = Fd {
        fd: n,
        target: target.to_string(),
        ..Default::default()
    };
    for l in info.lines() {
        if let Some(v) = l.strip_prefix("pos:") {
            f.pos = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("flags:") {
            f.flags = u32::from_str_radix(v.trim(), 8).unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("eventfd-count:") {
            f.count = hex(v);
        } else if let Some(v) = l.strip_prefix("eventfd-semaphore:") {
            f.semaphore = v.trim() == "1";
        } else if let Some(v) = l.strip_prefix("clockid:") {
            f.clockid = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("sigmask:") {
            f.sigmask = hex(v);
        } else if let Some(v) = l.strip_prefix("it_value:") {
            f.value_ns = parse_ts(v);
        } else if let Some(v) = l.strip_prefix("it_interval:") {
            f.interval_ns = parse_ts(v);
        } else if l.starts_with("tfd:") {
            let parts: Vec<&str> = l.split_whitespace().collect();
            let mut t = EpollTarget::default();
            let mut i = 0;
            while i + 1 < parts.len() {
                match parts[i] {
                    "tfd:" => t.tfd = parts[i + 1].parse().unwrap_or(-1),
                    "events:" => t.events = hex(parts[i + 1]) as u32,
                    "data:" => t.data = hex(parts[i + 1]),
                    _ => {}
                }
                i += 1;
            }
            f.epoll.push(t);
        }
    }
    f.cloexec = f.flags & libc::O_CLOEXEC as u32 != 0;
    f
}

pub fn systemd_fds(text: &str) -> Vec<Fd> {
    let text = text.trim_start();
    let text = text.strip_prefix("COREDUMP_OPEN_FDS=").unwrap_or(text);
    let mut out = vec![];
    for block in text.split("\n\n") {
        let mut lines = block.lines().map(|l| l.trim_start());
        let head = match lines.next() {
            Some(h) => h,
            None => continue,
        };
        let (num, target) = match head.split_once(':') {
            Some((a, b)) => (a, b),
            None => continue,
        };
        let n: i32 = match num.trim().parse() {
            Ok(n) => n,
            Err(_) => continue,
        };
        let info: Vec<&str> = lines.collect();
        let mut f = parse_fdinfo(n, target, &info.join("\n"));
        if let Some(ino) = target
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            f.inode = ino.parse().unwrap_or(0);
            f.kind = "socket".into();
        } else if let Some(ino) = target
            .strip_prefix("pipe:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            f.kind = "pipe".into();
            f.inode = ino.parse().unwrap_or(0);
        } else if target == "anon_inode:[eventpoll]" {
            f.kind = "epoll".into();
        } else if target == "anon_inode:[eventfd]" {
            f.kind = "eventfd".into();
        } else if target == "anon_inode:[timerfd]" {
            f.kind = "timerfd".into();
        } else if target == "anon_inode:[signalfd]" {
            f.kind = "signalfd".into();
        } else if target.starts_with("/dev/") {
            f.kind = "chr".into();
            f.path = target.to_string();
        } else if target.starts_with('/') {
            f.kind = "file".into();
            f.path = target.to_string();
        } else {
            f.kind = "other".into();
        }
        out.push(f);
    }
    out
}

pub fn fds(pid: i32, keep: bool) -> Result<Vec<Fd>> {
    let net = net_table(pid);
    let pfd = pidfd(pid);
    let mut out = vec![];
    let dir = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .with_context(|| format!("read /proc/{pid}/fd"))?;
    let mut nums: Vec<i32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
        .collect();
    nums.sort();
    for n in nums {
        let target = match std::fs::read_link(format!("/proc/{pid}/fd/{n}")) {
            Ok(t) => t.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        let info = read(&format!("/proc/{pid}/fdinfo/{n}"));
        let mut f = parse_fdinfo(n, &target, &info);
        if let Some(ino) = target
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            let ino: u64 = ino.parse().unwrap_or(0);
            f.inode = ino;
            let sfd = steal(pfd, n);
            if sfd >= 0 {
                f.family = getopt(sfd, libc::SOL_SOCKET, libc::SO_DOMAIN);
                f.sotype = getopt(sfd, libc::SOL_SOCKET, libc::SO_TYPE);
                f.reuseaddr = getopt(sfd, libc::SOL_SOCKET, libc::SO_REUSEADDR) != 0;
                f.reuseport = getopt(sfd, libc::SOL_SOCKET, libc::SO_REUSEPORT) != 0;
                f.keepalive = getopt(sfd, libc::SOL_SOCKET, libc::SO_KEEPALIVE) != 0;
                if f.family == libc::AF_INET6 {
                    f.v6only = getopt(sfd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) != 0;
                }
                if f.family == libc::AF_INET || f.family == libc::AF_INET6 {
                    f.nodelay = getopt(sfd, libc::IPPROTO_TCP, libc::TCP_NODELAY) != 0;
                }
                let listening = getopt(sfd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN) != 0;
                if listening && f.sotype == libc::SOCK_STREAM && f.family != libc::AF_UNIX {
                    f.backlog = backlog(sfd);
                }
                if keep && listening {
                    f.stolen = sfd;
                } else {
                    unsafe { libc::close(sfd) };
                }
            }
            match net.get(&ino) {
                Some((proto, e)) if proto.starts_with("tcp") => {
                    f.local = e.local.clone();
                    f.peer = e.peer.clone();
                    f.kind = if e.state == 10 {
                        "tcp-listen".into()
                    } else {
                        "tcp".into()
                    };
                    if f.family == 0 {
                        f.family = if proto == "tcp6" {
                            libc::AF_INET6
                        } else {
                            libc::AF_INET
                        };
                    }
                }
                Some((proto, e)) if proto.starts_with("udp") => {
                    f.local = e.local.clone();
                    if !e.peer.ends_with(":0") {
                        f.peer = e.peer.clone();
                    }
                    f.kind = "udp".into();
                }
                Some((_, e)) => {
                    f.local = e.local.clone();
                    f.family = libc::AF_UNIX;
                    if e.state == 10 {
                        f.kind = "unix-listen".into();
                    } else {
                        f.kind = "unix".into();
                        if f.sotype == 0 {
                            f.sotype = (e.state >> 8) as i32;
                        }
                        f.peer_inode = unix_peer(ino);
                    }
                }
                None => f.kind = "socket".into(),
            }
        } else if let Some(ino) = target
            .strip_prefix("pipe:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            f.kind = "pipe".into();
            f.inode = ino.parse().unwrap_or(0);
        } else if target == "anon_inode:[eventpoll]" {
            f.kind = "epoll".into();
        } else if target == "anon_inode:[eventfd]" {
            f.kind = "eventfd".into();
        } else if target == "anon_inode:[timerfd]" {
            f.kind = "timerfd".into();
        } else if target == "anon_inode:[signalfd]" {
            f.kind = "signalfd".into();
        } else if target.starts_with('/') {
            f.path = target.clone();
            let md = std::fs::metadata(format!("/proc/{pid}/fd/{n}"));
            use std::os::unix::fs::FileTypeExt;
            f.kind = match md {
                Ok(m) if m.file_type().is_char_device() => "chr".into(),
                Ok(m) if m.file_type().is_fifo() => "fifo".into(),
                Ok(m) if m.is_dir() => "dir".into(),
                _ => "file".into(),
            };
        } else {
            f.kind = "other".into();
        }
        out.push(f);
    }
    if pfd >= 0 {
        unsafe { libc::close(pfd) };
    }
    Ok(out)
}

fn parse_ts(v: &str) -> u64 {
    let nums: Vec<u64> = v
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .split(',')
        .filter_map(|x| x.trim().parse().ok())
        .collect();
    if nums.len() == 2 {
        nums[0] * 1_000_000_000 + nums[1]
    } else {
        0
    }
}

pub fn basic(pid: i32) -> Result<Manifest> {
    let status = read(&format!("/proc/{pid}/status"));
    if status.is_empty() {
        bail!("no such process {pid}");
    }
    let mut m = Manifest {
        version: 1,
        pid,
        ..Default::default()
    };
    m.exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    m.cwd = std::fs::read_link(format!("/proc/{pid}/cwd"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    m.umask = status_field(&status, "Umask:")
        .map(|v| u32::from_str_radix(&v, 8).unwrap_or(0o22))
        .unwrap_or(0o22);
    m.uid = status_field(&status, "Uid:")
        .and_then(|v| v.split_whitespace().next().and_then(|x| x.parse().ok()))
        .unwrap_or(0);
    m.gid = status_field(&status, "Gid:")
        .and_then(|v| v.split_whitespace().next().and_then(|x| x.parse().ok()))
        .unwrap_or(0);
    m.sigign = status_field(&status, "SigIgn:")
        .map(|v| hex(&v))
        .unwrap_or(0);
    m.sigcgt = status_field(&status, "SigCgt:")
        .map(|v| hex(&v))
        .unwrap_or(0);
    m.maps = parse_maps(pid);
    if let Some(h) = m.maps.iter().find(|x| x.path == "[heap]") {
        m.brk = h.end;
    }
    let stat = read(&format!("/proc/{pid}/stat"));
    if let Some(pos) = stat.rfind(')') {
        let f: Vec<&str> = stat[pos + 2..].split_whitespace().collect();
        if f.len() > 45 {
            m.start_brk = f[44].parse().unwrap_or(0);
        }
    }
    if m.brk == 0 {
        m.brk = m.start_brk;
    }
    for r in 0..16 {
        let mut lim = libc::rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::prlimit64(pid, r as _, std::ptr::null(), &mut lim) } == 0 {
            m.rlimits.push(Rlimit {
                resource: r,
                soft: lim.rlim_cur,
                hard: lim.rlim_max,
            });
        }
    }
    let mut tids: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/task"))?
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
        .collect();
    tids.sort();
    for t in tids {
        let ts = read(&format!("/proc/{pid}/task/{t}/status"));
        m.threads.push(ThreadInfo {
            tid: t,
            comm: read(&format!("/proc/{pid}/task/{t}/comm"))
                .trim()
                .to_string(),
            sigblk: status_field(&ts, "SigBlk:").map(|v| hex(&v)).unwrap_or(0),
            ..Default::default()
        });
    }
    Ok(m)
}

pub fn gadget(pid: i32) -> Result<u64> {
    let maps = parse_maps(pid);
    let order = maps.iter().filter(|m| m.path == "[vdso]").chain(
        maps.iter()
            .filter(|m| m.perms.contains('x') && m.path.contains("libc")),
    );
    for m in order {
        let len = (m.end - m.start).min(4 << 20) as usize;
        if let Ok(buf) = ptrace::mem_read(pid, m.start, len)
            && let Some(p) = buf.windows(2).position(|w| w == [0x0f, 0x05])
        {
            return Ok(m.start + p as u64);
        }
    }
    bail!("no syscall instruction found in pid {pid}")
}

pub struct Frozen {
    pub pid: i32,
    pub tids: Vec<i32>,
}

impl Frozen {
    pub fn freeze(pid: i32) -> Result<Frozen> {
        let mut tids: Vec<i32> = vec![];
        loop {
            let mut now: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/task"))
                .with_context(|| format!("no such process {pid}"))?
                .flatten()
                .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
                .collect();
            now.sort();
            let new: Vec<i32> = now.iter().filter(|t| !tids.contains(t)).copied().collect();
            if new.is_empty() {
                break;
            }
            for t in new {
                ptrace::seize(t)?;
                ptrace::interrupt(t)?;
                ptrace::wait_stop(t)?;
                tids.push(t);
            }
        }
        tids.sort_by_key(|t| if *t == pid { 0 } else { *t });
        Ok(Frozen { pid, tids })
    }

    pub fn thaw(&self) {
        for t in &self.tids {
            let _ = ptrace::detach(*t, 0);
        }
    }

    pub fn query(&self, m: &mut Manifest) -> Result<()> {
        let g = gadget(self.pid)?;
        for (i, t) in self.tids.iter().enumerate() {
            let r = Remote::new(*t, g)?;
            let scratch = (r.base[crate::core::reg::RSP] - 0x2000) & !0xf;
            let saved = ptrace::mem_read(self.pid, scratch, 64)?;
            let res: Result<()> = (|| {
                if i == 0 {
                    for sig in 1..65 {
                        if sig == libc::SIGKILL || sig == libc::SIGSTOP {
                            continue;
                        }
                        let rc = r.syscall(libc::SYS_rt_sigaction, &[sig as u64, 0, scratch, 8])?;
                        if rc != 0 {
                            continue;
                        }
                        let b = ptrace::mem_read(self.pid, scratch, 32)?;
                        let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
                        if q(0) != 0 {
                            m.sigactions.push(SigAction {
                                sig,
                                handler: q(0),
                                flags: q(8),
                                restorer: q(16),
                                mask: q(24),
                            });
                        }
                    }
                }
                let rc = r.syscall(libc::SYS_sigaltstack, &[0, scratch])?;
                if rc == 0 {
                    let b = ptrace::mem_read(self.pid, scratch, 24)?;
                    if let Some(ti) = m.threads.iter_mut().find(|x| x.tid == *t) {
                        ti.altstack_sp = u64::from_le_bytes(b[0..8].try_into().unwrap());
                        ti.altstack_flags = i32::from_le_bytes(b[8..12].try_into().unwrap());
                        ti.altstack_size = u64::from_le_bytes(b[16..24].try_into().unwrap());
                    }
                }
                Ok(())
            })();
            ptrace::mem_write(self.pid, scratch, &saved)?;
            ptrace::setregs(*t, &r.base)?;
            res?;
        }
        Ok(())
    }
}

pub fn capture(pid: i32) -> Result<Manifest> {
    let mut m = basic(pid)?;
    m.source = "capture".into();
    let fz = Frozen::freeze(pid)?;
    let r = fz.query(&mut m);
    fz.thaw();
    r?;
    m.fds = fds(pid, false)?;
    Ok(m)
}
