use crate::manifest::{EpollTarget, Fd};
use anyhow::{Context, Result, anyhow, bail};
use std::ffi::CString;
use std::io::Error;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{IntoRawFd, RawFd};

pub struct Prepared {
    pub target: i32,
    pub fd: RawFd,
    pub cloexec: bool,
    pub what: String,
}

pub struct EpollReg {
    pub epfd: i32,
    pub tfd: i32,
    pub events: u32,
    pub data: u64,
}

fn last(what: &str) -> anyhow::Error {
    anyhow!("{what}: {}", Error::last_os_error())
}

pub fn parse_addr(s: &str) -> Result<SocketAddr> {
    let s = s.trim();
    let fixed = if let Some(rest) = s.strip_prefix("*:") {
        format!("0.0.0.0:{rest}")
    } else {
        s.to_string()
    };
    fixed
        .parse::<SocketAddr>()
        .with_context(|| format!("bad address {s}"))
}

fn sockaddr(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(a) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(a.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe { std::ptr::write(&mut ss as *mut _ as *mut libc::sockaddr_in, sin) };
            (ss, std::mem::size_of::<libc::sockaddr_in>() as u32)
        }
        SocketAddr::V6(a) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as u16,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: a.ip().octets(),
                },
                sin6_scope_id: a.scope_id(),
            };
            unsafe { std::ptr::write(&mut ss as *mut _ as *mut libc::sockaddr_in6, sin6) };
            (ss, std::mem::size_of::<libc::sockaddr_in6>() as u32)
        }
    }
}

fn unix_addr(path: &str) -> Result<(libc::sockaddr_un, libc::socklen_t)> {
    let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sun.sun_family = libc::AF_UNIX as u16;
    let bytes: Vec<u8> = if let Some(abs) = path.strip_prefix('@') {
        let mut v = vec![0u8];
        v.extend_from_slice(abs.as_bytes());
        v
    } else {
        path.as_bytes().to_vec()
    };
    if bytes.len() >= sun.sun_path.len() {
        bail!("unix socket path too long: {path}");
    }
    for (i, b) in bytes.iter().enumerate() {
        sun.sun_path[i] = *b as libc::c_char;
    }
    let len = (std::mem::size_of::<libc::sa_family_t>()
        + bytes.len()
        + if path.starts_with('@') { 0 } else { 1 }) as u32;
    Ok((sun, len))
}

fn setopt(fd: RawFd, level: i32, name: i32, val: i32) {
    unsafe {
        libc::setsockopt(fd, level, name, &val as *const i32 as *const _, 4);
    }
}

fn set_nonblock(fd: RawFd, on: bool) {
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        let nf = if on {
            fl | libc::O_NONBLOCK
        } else {
            fl & !libc::O_NONBLOCK
        };
        libc::fcntl(fd, libc::F_SETFL, nf);
    }
}

fn tcp_listen(f: &Fd) -> Result<RawFd> {
    let addr = parse_addr(&f.local)?;
    let family = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(last("socket"));
    }
    setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    if f.reuseport {
        setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1);
    }
    if family == libc::AF_INET6 && f.v6only {
        setopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1);
    }
    if f.nodelay {
        setopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1);
    }
    if f.keepalive {
        setopt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    }
    let (ss, len) = sockaddr(&addr);
    if unsafe { libc::bind(fd, &ss as *const _ as *const libc::sockaddr, len) } < 0 {
        let e = last(&format!("bind {addr}"));
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let backlog = if f.backlog > 0 { f.backlog } else { 511 };
    if unsafe { libc::listen(fd, backlog) } < 0 {
        return Err(last("listen"));
    }
    Ok(fd)
}

fn udp_bind(f: &Fd) -> Result<RawFd> {
    let addr = parse_addr(&f.local)?;
    let family = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(last("socket"));
    }
    setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    if f.reuseport {
        setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1);
    }
    let (ss, len) = sockaddr(&addr);
    if unsafe { libc::bind(fd, &ss as *const _ as *const libc::sockaddr, len) } < 0 {
        return Err(last(&format!("bind udp {addr}")));
    }
    if !f.peer.is_empty()
        && let Ok(p) = parse_addr(&f.peer)
    {
        let (ps, pl) = sockaddr(&p);
        unsafe { libc::connect(fd, &ps as *const _ as *const libc::sockaddr, pl) };
    }
    Ok(fd)
}

fn unix_listen(f: &Fd) -> Result<RawFd> {
    let path = f.local.clone();
    if !path.starts_with('@')
        && let Ok(md) = std::fs::symlink_metadata(&path)
    {
        use std::os::unix::fs::FileTypeExt;
        if md.file_type().is_socket() {
            let _ = std::fs::remove_file(&path);
        }
    }
    let ty = if f.sotype == libc::SOCK_SEQPACKET {
        libc::SOCK_SEQPACKET
    } else {
        libc::SOCK_STREAM
    };
    let fd = unsafe { libc::socket(libc::AF_UNIX, ty, 0) };
    if fd < 0 {
        return Err(last("socket"));
    }
    let (sun, len) = unix_addr(&path)?;
    if unsafe { libc::bind(fd, &sun as *const _ as *const libc::sockaddr, len) } < 0 {
        return Err(last(&format!("bind {path}")));
    }
    let backlog = if f.backlog > 0 { f.backlog } else { 511 };
    if unsafe { libc::listen(fd, backlog) } < 0 {
        return Err(last("listen"));
    }
    Ok(fd)
}

fn dead_tcp(v6: bool) -> Result<RawFd> {
    let bind = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let l = TcpListener::bind(bind).or_else(|_| TcpListener::bind("127.0.0.1:0"))?;
    let a = l.local_addr()?;
    let c = TcpStream::connect(a)?;
    let (s, _) = l.accept()?;
    drop(s);
    Ok(c.into_raw_fd())
}

fn socketpair(ty: i32) -> Result<(RawFd, RawFd)> {
    let mut sv = [0i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, sv.as_mut_ptr()) } < 0 {
        return Err(last("socketpair"));
    }
    Ok((sv[0], sv[1]))
}

fn open_path(path: &str, flags: i32) -> Result<RawFd> {
    let c = CString::new(path)?;
    let fd = unsafe { libc::open(c.as_ptr(), flags, 0o644) };
    if fd < 0 {
        return Err(last(&format!("open {path}")));
    }
    Ok(fd)
}

fn devnull(write: bool) -> Result<RawFd> {
    open_path(
        "/dev/null",
        if write { libc::O_RDWR } else { libc::O_RDONLY },
    )
}

fn timerfd(f: &Fd) -> Result<RawFd> {
    let fd = unsafe { libc::timerfd_create(f.clockid, (f.flags as i32) & (libc::O_NONBLOCK)) };
    if fd < 0 {
        return Err(last("timerfd_create"));
    }
    let ts = |ns: u64| libc::timespec {
        tv_sec: (ns / 1_000_000_000) as i64,
        tv_nsec: (ns % 1_000_000_000) as i64,
    };
    let mut value = f.value_ns;
    if value == 0 && f.interval_ns > 0 {
        value = f.interval_ns;
    }
    let spec = libc::itimerspec {
        it_interval: ts(f.interval_ns),
        it_value: ts(value),
    };
    if value > 0 {
        unsafe { libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut()) };
    }
    Ok(fd)
}

pub fn prepare(
    specs: &[Fd],
    notes: &mut Vec<String>,
) -> Result<(Vec<Prepared>, Vec<EpollReg>, Vec<RawFd>)> {
    let mut out: Vec<Prepared> = vec![];
    let mut regs = vec![];
    let mut extra = vec![];
    let mut done = std::collections::HashSet::new();
    for f in specs {
        if done.contains(&f.fd) {
            continue;
        }
        let nb = (f.flags as i32) & libc::O_NONBLOCK != 0;
        let push = |fd: RawFd, what: String, out: &mut Vec<Prepared>| {
            out.push(Prepared {
                target: f.fd,
                fd,
                cloexec: f.cloexec,
                what,
            });
        };
        if f.stolen > 0 {
            push(
                f.stolen,
                format!("{} {} (kept open)", f.kind, f.local),
                &mut out,
            );
            done.insert(f.fd);
            continue;
        }
        let res: Result<()> = (|| {
            match f.kind.as_str() {
                "tcp-listen" => {
                    let fd = tcp_listen(f)?;
                    set_nonblock(fd, nb);
                    push(fd, format!("listening tcp {}", f.local), &mut out);
                }
                "unix-listen" => {
                    let fd = unix_listen(f)?;
                    set_nonblock(fd, nb);
                    push(fd, format!("listening unix {}", f.local), &mut out);
                }
                "udp" => {
                    let fd = udp_bind(f)?;
                    set_nonblock(fd, nb);
                    push(fd, format!("udp {}", f.local), &mut out);
                }
                "tcp" => {
                    let fd = dead_tcp(f.family == libc::AF_INET6)?;
                    set_nonblock(fd, nb);
                    push(
                        fd,
                        format!("tcp {} -> {} (peer gone, reads EOF)", f.local, f.peer),
                        &mut out,
                    );
                }
                "unix" | "socket" => {
                    let ty = if f.sotype == 0 {
                        libc::SOCK_STREAM
                    } else {
                        f.sotype
                    };
                    let partner = if f.peer_inode != 0 {
                        specs
                            .iter()
                            .find(|o| o.fd != f.fd && o.kind == "unix" && o.inode == f.peer_inode)
                    } else {
                        None
                    };
                    let (a, b) = socketpair(ty)?;
                    set_nonblock(a, nb);
                    if let Some(p) = partner {
                        set_nonblock(b, (p.flags as i32) & libc::O_NONBLOCK != 0);
                        push(a, format!("unix socketpair with fd {}", p.fd), &mut out);
                        out.push(Prepared {
                            target: p.fd,
                            fd: b,
                            cloexec: p.cloexec,
                            what: format!("unix socketpair with fd {}", f.fd),
                        });
                        done.insert(p.fd);
                    } else {
                        unsafe { libc::close(b) };
                        push(a, "unix socket (peer gone, reads EOF)".into(), &mut out);
                    }
                }
                "pipe" => {
                    let write_end = (f.flags as i32) & libc::O_ACCMODE == libc::O_WRONLY;
                    let partner = specs.iter().find(|o| {
                        o.fd != f.fd && o.kind == "pipe" && o.inode == f.inode && o.inode != 0
                    });
                    let mut p = [0i32; 2];
                    if unsafe { libc::pipe(p.as_mut_ptr()) } < 0 {
                        return Err(last("pipe"));
                    }
                    if let Some(o) = partner {
                        let (mine, theirs) = if write_end {
                            (p[1], p[0])
                        } else {
                            (p[0], p[1])
                        };
                        set_nonblock(mine, nb);
                        set_nonblock(theirs, (o.flags as i32) & libc::O_NONBLOCK != 0);
                        push(mine, format!("pipe paired with fd {}", o.fd), &mut out);
                        out.push(Prepared {
                            target: o.fd,
                            fd: theirs,
                            cloexec: o.cloexec,
                            what: format!("pipe paired with fd {}", f.fd),
                        });
                        done.insert(o.fd);
                    } else if write_end {
                        unsafe {
                            libc::close(p[0]);
                            libc::close(p[1]);
                        }
                        push(
                            devnull(true)?,
                            "pipe write end (reader gone, now /dev/null)".into(),
                            &mut out,
                        );
                    } else {
                        unsafe { libc::close(p[1]) };
                        set_nonblock(p[0], nb);
                        push(
                            p[0],
                            "pipe read end (writer gone, reads EOF)".into(),
                            &mut out,
                        );
                    }
                }
                "epoll" => {
                    let fd = unsafe { libc::epoll_create1(0) };
                    if fd < 0 {
                        return Err(last("epoll_create1"));
                    }
                    for t in &f.epoll {
                        regs.push(EpollReg {
                            epfd: f.fd,
                            tfd: t.tfd,
                            events: t.events,
                            data: t.data,
                        });
                    }
                    push(
                        fd,
                        format!("epoll watching {} fds", f.epoll.len()),
                        &mut out,
                    );
                }
                "eventfd" => {
                    let mut fl = 0;
                    if nb {
                        fl |= libc::EFD_NONBLOCK;
                    }
                    if f.semaphore {
                        fl |= libc::EFD_SEMAPHORE;
                    }
                    let fd = unsafe { libc::eventfd(f.count.min(u32::MAX as u64) as u32, fl) };
                    if fd < 0 {
                        return Err(last("eventfd"));
                    }
                    push(fd, format!("eventfd count {}", f.count), &mut out);
                }
                "timerfd" => {
                    let fd = timerfd(f)?;
                    push(fd, "timerfd".into(), &mut out);
                }
                "signalfd" => {
                    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
                    unsafe {
                        libc::sigemptyset(&mut set);
                        for s in 1..65 {
                            if f.sigmask & (1u64 << (s - 1)) != 0 {
                                libc::sigaddset(&mut set, s);
                            }
                        }
                    }
                    let fd = unsafe {
                        libc::signalfd(-1, &set, if nb { libc::SFD_NONBLOCK } else { 0 })
                    };
                    if fd < 0 {
                        return Err(last("signalfd"));
                    }
                    push(fd, "signalfd".into(), &mut out);
                }
                "file" | "chr" | "fifo" | "dir" => {
                    let path = f.path.clone();
                    let gone = path.ends_with(" (deleted)") || std::fs::metadata(&path).is_err();
                    if gone {
                        let write = (f.flags as i32) & libc::O_ACCMODE != libc::O_RDONLY;
                        push(
                            devnull(write)?,
                            format!("{path} is gone, now /dev/null"),
                            &mut out,
                        );
                        return Ok(());
                    }
                    let mut fl = (f.flags as i32)
                        & !(libc::O_CREAT
                            | libc::O_TRUNC
                            | libc::O_EXCL
                            | libc::O_CLOEXEC
                            | libc::O_NOCTTY);
                    if f.kind == "fifo" {
                        fl |= libc::O_NONBLOCK;
                    }
                    let fd = open_path(&path, fl | libc::O_NOCTTY)?;
                    if f.kind == "fifo" {
                        set_nonblock(fd, nb);
                    }
                    if f.kind == "file" && f.pos > 0 && (f.flags as i32) & libc::O_APPEND == 0 {
                        unsafe { libc::lseek(fd, f.pos as i64, libc::SEEK_SET) };
                    }
                    let what = if f.pos > 0 {
                        format!("{path} at offset {}", f.pos)
                    } else {
                        path.clone()
                    };
                    push(fd, what, &mut out);
                }
                "inherit" => {
                    let fd = unsafe { libc::fcntl(f.fd, libc::F_DUPFD_CLOEXEC, 0) };
                    if fd < 0 {
                        return Err(last(&format!("fd {} is not open in lazarus", f.fd)));
                    }
                    push(fd, "inherited from lazarus".into(), &mut out);
                }
                "null" => {
                    push(devnull(true)?, "/dev/null".into(), &mut out);
                }
                other => {
                    let write = (f.flags as i32) & libc::O_ACCMODE != libc::O_RDONLY;
                    push(
                        devnull(write)?,
                        format!("{other} {} cannot be recreated, now /dev/null", f.target),
                        &mut out,
                    );
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            notes.push(format!("fd {}: {e:#}", f.fd));
            if f.kind.ends_with("listen") {
                return Err(e.context(format!("cannot recreate listening fd {}", f.fd)));
            }
            if let Ok(fd) = devnull(true) {
                out.push(Prepared {
                    target: f.fd,
                    fd,
                    cloexec: f.cloexec,
                    what: "placeholder /dev/null".into(),
                });
            }
        }
        done.insert(f.fd);
    }
    for p in &out {
        extra.push(p.fd);
    }
    Ok((out, regs, extra))
}

pub fn parse_flag(spec: &str) -> Result<Fd> {
    let (num, rest) = spec
        .split_once('=')
        .ok_or_else(|| anyhow!("--fd wants N=KIND:ARGS, got {spec}"))?;
    let fd: i32 = num
        .trim()
        .parse()
        .with_context(|| format!("bad fd number in {spec}"))?;
    let (kind, arg) = match rest.split_once(':') {
        Some((k, a)) => (k, a),
        None => (rest, ""),
    };
    let (arg, opts) = match arg.rsplit_once(',') {
        Some((a, o)) if ["block", "nonblock", "cloexec"].contains(&o) => (a, o),
        _ => (arg, ""),
    };
    let mut f = Fd {
        fd,
        ..Default::default()
    };
    let nonblock = opts != "block";
    if nonblock {
        f.flags |= libc::O_NONBLOCK as u32;
    }
    f.cloexec = opts == "cloexec";
    match kind {
        "listen" | "tcp-listen" => {
            if let Some(p) = arg.strip_prefix("unix:") {
                f.kind = "unix-listen".into();
                f.local = p.to_string();
            } else {
                f.kind = "tcp-listen".into();
                f.local = arg.to_string();
                parse_addr(arg)?;
                f.nodelay = false;
            }
        }
        "udp" => {
            f.kind = "udp".into();
            f.local = arg.to_string();
        }
        "epoll" => {
            f.kind = "epoll".into();
            for part in arg.split(['+', ';']).filter(|s| !s.is_empty()) {
                let mut it = part.split('/');
                let tfd: i32 = it
                    .next()
                    .unwrap()
                    .parse()
                    .with_context(|| format!("bad epoll target {part}"))?;
                let events = match it.next() {
                    Some(e) => parse_num(e)? as u32,
                    None => libc::EPOLLIN as u32,
                };
                let data = match it.next() {
                    Some(d) => parse_num(d)?,
                    None => tfd as u64,
                };
                f.epoll.push(EpollTarget { tfd, events, data });
            }
        }
        "file" => {
            f.kind = "file".into();
            let (p, pos) = match arg.rsplit_once('@') {
                Some((p, n)) if n.parse::<u64>().is_ok() => (p, n.parse().unwrap()),
                _ => (arg, 0),
            };
            f.path = p.to_string();
            f.pos = pos;
            f.flags = libc::O_RDWR as u32 | if pos == 0 { libc::O_APPEND as u32 } else { 0 };
        }
        "dead-tcp" => f.kind = "tcp".into(),
        "eventfd" => f.kind = "eventfd".into(),
        "null" => f.kind = "null".into(),
        "inherit" => f.kind = "inherit".into(),
        "pipe-eof" => {
            f.kind = "pipe".into();
            f.flags &= !(libc::O_ACCMODE as u32);
        }
        other => bail!("unknown fd kind {other} in {spec}"),
    }
    Ok(f)
}

fn parse_num(s: &str) -> Result<u64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x") {
        Ok(u64::from_str_radix(h, 16)?)
    } else {
        Ok(s.parse()?)
    }
}
