use crate::capture;
use crate::manifest::Manifest;
use crate::plan::Mode;
use crate::restore::{self, Opts};
use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::os::fd::RawFd;

pub struct HandlerOpts {
    pub dir: String,
    pub matches: Vec<String>,
    pub revive: bool,
    pub keep_listeners: bool,
    pub pid: i32,
}

fn core_limit(pid: i32) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap_or_default();
    for l in s.lines() {
        if l.starts_with("Max core file size") {
            let v = l.split_whitespace().nth(4).unwrap_or("0");
            return if v == "unlimited" {
                u64::MAX
            } else {
                v.parse().unwrap_or(0)
            };
        }
    }
    0
}

fn log(dir: &str, msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{dir}/lazarus.log"))
    {
        let _ = writeln!(f, "{msg}");
    }
}

fn copy_stdin(path: &str, limit: u64) -> Result<u64> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut out = std::fs::OpenOptions::new()
        .mode(0o600)
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("create {path}"))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    let mut stdin = std::io::stdin().lock();
    loop {
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if total < limit {
            let take = ((limit - total) as usize).min(n);
            if buf[..take].iter().all(|&b| b == 0) {
                use std::io::Seek;
                out.seek(std::io::SeekFrom::Current(take as i64))?;
            } else {
                out.write_all(&buf[..take])?;
            }
        }
        total += n as u64;
    }
    out.set_len(total.min(limit))?;
    Ok(total)
}

fn discard_stdin() {
    let mut buf = vec![0u8; 1 << 20];
    let mut stdin = std::io::stdin().lock();
    while let Ok(n) = stdin.read(&mut buf) {
        if n == 0 {
            break;
        }
    }
}

pub fn run(o: &HandlerOpts) -> Result<()> {
    let pid = o.pid;
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe_base = exe
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim_end_matches(" (deleted)")
        .to_string();
    let clean_exe = exe.trim_end_matches(" (deleted)").to_string();
    let wanted = o.matches.is_empty()
        || o.matches
            .iter()
            .any(|m| *m == comm || *m == exe_base || *m == clean_exe);
    if !wanted {
        let limit = core_limit(pid);
        if limit == 0 {
            discard_stdin();
            return Ok(());
        }
        let cwd = std::fs::read_link(format!("/proc/{pid}/cwd"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".into());
        let path = format!("{cwd}/core");
        let owner = capture::basic(pid)
            .map(|m| (m.uid, m.gid))
            .unwrap_or((0, 0));
        let _ = copy_stdin(&path, limit);
        let _ = std::os::unix::fs::chown(&path, Some(owner.0), Some(owner.1));
        return Ok(());
    }
    std::fs::create_dir_all(&o.dir)?;
    let mut man = capture::basic(pid).unwrap_or_default();
    man.pid = pid;
    man.source = "core_pattern".into();
    man.fds = capture::fds(pid, o.keep_listeners).unwrap_or_default();
    let earlier = format!("{}/lazarus-{pid}.json", o.dir);
    if let Ok(prev) = Manifest::load(&earlier) {
        man.sigactions = prev.sigactions;
        for t in &mut man.threads {
            if let Some(p) = prev.threads.iter().find(|x| x.tid == t.tid) {
                t.altstack_sp = p.altstack_sp;
                t.altstack_size = p.altstack_size;
                t.altstack_flags = p.altstack_flags;
            }
        }
    }
    let core_path = format!("{}/core.{pid}", o.dir);
    let stolen: Vec<(i32, RawFd)> = man
        .fds
        .iter()
        .filter(|f| f.stolen > 0)
        .map(|f| (f.fd, f.stolen))
        .collect();
    man.save(&format!("{core_path}.lazarus.json"))?;
    let size = copy_stdin(&core_path, u64::MAX)?;
    log(
        &o.dir,
        &format!(
            "pid {pid} ({comm}) dumped {size} bytes to {core_path}, {} fds recorded, {} listening sockets kept open",
            man.fds.len(),
            stolen.len()
        ),
    );
    if !o.revive {
        return Ok(());
    }
    let child = unsafe { libc::fork() };
    if child != 0 {
        return Ok(());
    }
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null >= 0 {
            libc::dup2(null, 0);
            if null != 0 {
                libc::close(null);
            }
        }
        libc::setsid();
    }
    let start = std::time::Instant::now();
    while std::path::Path::new(&format!("/proc/{pid}")).exists()
        && start.elapsed().as_millis() < 3000
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let opts = Opts {
        core: core_path.clone(),
        manifest: Some(format!("{core_path}.lazarus.json")),
        fds: vec![],
        mode: Mode::Auto,
        same_pid: None,
        stdio_inherit: false,
        lazy: false,
        retval: 0,
        verbose: false,
        dry_run: false,
        keep_sigpipe: false,
        wait: false,
        stolen,
        quiet: true,
        systemd_fds: None,
    };
    match restore::restore(&opts) {
        Ok(newpid) => log(
            &o.dir,
            &format!(
                "pid {pid} revived as {newpid} after {:.1} ms",
                start.elapsed().as_secs_f64() * 1000.0
            ),
        ),
        Err(e) => log(&o.dir, &format!("pid {pid} could not be revived: {e:#}")),
    }
    std::process::exit(0);
}

pub fn install(o: &HandlerOpts) -> Result<String> {
    let me = std::env::current_exe()?.to_string_lossy().into_owned();
    let mut pat = format!("|{me} handler -d {}", o.dir);
    for m in &o.matches {
        pat.push_str(&format!(" -m {m}"));
    }
    if o.revive {
        pat.push_str(" -r");
    }
    if o.keep_listeners {
        pat.push_str(" -k");
    }
    pat.push_str(" %P");
    if pat.len() > 127 {
        anyhow::bail!(
            "core_pattern would be {} bytes, the kernel limit is 127: use a shorter --dir or binary path",
            pat.len()
        );
    }
    std::fs::create_dir_all(&o.dir)?;
    let prev = std::fs::read_to_string("/proc/sys/kernel/core_pattern")?;
    if !prev.contains(" handler -d ") {
        std::fs::write(format!("{}/previous_core_pattern", o.dir), prev.trim())?;
    }
    std::fs::write("/proc/sys/kernel/core_pattern", &pat)
        .context("write /proc/sys/kernel/core_pattern (needs root)")?;
    Ok(pat)
}

pub fn uninstall(dir: &str) -> Result<String> {
    let prev = std::fs::read_to_string(format!("{dir}/previous_core_pattern"))
        .unwrap_or_else(|_| "core".into());
    std::fs::write("/proc/sys/kernel/core_pattern", prev.trim())
        .context("write /proc/sys/kernel/core_pattern (needs root)")?;
    Ok(prev.trim().to_string())
}
