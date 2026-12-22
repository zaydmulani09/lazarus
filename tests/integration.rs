use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Once;
use std::time::{Duration, Instant};

const LAZARUS: &str = env!("CARGO_BIN_EXE_lazarus");
static INIT: Once = Once::new();

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn server_bin() -> PathBuf {
    let out = root().join("target").join("lzkvd");
    INIT.call_once(|| {
        let st = Command::new("gcc")
            .args(["-O2", "-g", "-pthread", "-Wall", "-o"])
            .arg(&out)
            .arg(root().join("tests/servers/kvserver.c"))
            .status()
            .expect("gcc");
        assert!(st.success());
        unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
            let lim = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &lim);
        }
    });
    out
}

struct Guard(i32);

impl Drop for Guard {
    fn drop(&mut self) {
        if self.0 > 0 && Path::new(&format!("/proc/{}", self.0)).exists() {
            kill(self.0, libc::SIGKILL);
        }
    }
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl std::ops::Deref for Dir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

fn tempdir(name: &str) -> Dir {
    server_bin();
    let d = std::env::temp_dir().join(format!("lazarus-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn wait_port(port: u16, up: bool) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(10) {
        let ok = TcpStream::connect(("127.0.0.1", port)).is_ok();
        if ok == up {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "port {port} did not become {}",
        if up { "open" } else { "closed" }
    );
}

fn talk(port: u16, lines: &[&str]) -> Vec<String> {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::new(s);
    let mut out = vec![];
    for l in lines {
        writeln!(w, "{l}").unwrap();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        out.push(line.trim().to_string());
    }
    out
}

fn start(dir: &Path, port: u16, extra: &[&str]) -> Child {
    let c = Command::new(server_bin())
        .arg("--port")
        .arg(port.to_string())
        .args(extra)
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_port(port, true);
    c
}

fn lazarus(args: &[&str], dir: &Path) -> String {
    let out = Command::new(LAZARUS)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "lazarus {args:?} failed:\n{text}");
    text
}

fn kill(pid: i32, sig: i32) {
    unsafe {
        libc::kill(pid, sig);
    }
}

fn wait_gone(pid: i32) {
    let t = Instant::now();
    while Path::new(&format!("/proc/{pid}")).exists() {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if stat.contains(") Z ") {
            unsafe {
                let mut st = 0;
                libc::waitpid(pid, &mut st, libc::WNOHANG);
            }
        }
        if t.elapsed() > Duration::from_secs(10) {
            panic!("pid {pid} did not go away");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn find_core(dir: &Path, pid: i32) -> PathBuf {
    let t = Instant::now();
    loop {
        for name in [format!("core.{pid}"), "core".to_string()] {
            let p = dir.join(&name);
            if p.exists() {
                std::thread::sleep(Duration::from_millis(200));
                return p;
            }
        }
        if t.elapsed() > Duration::from_secs(10) {
            panic!(
                "no core file in {} (core_pattern is {:?})",
                dir.display(),
                std::fs::read_to_string("/proc/sys/kernel/core_pattern")
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn pid_on(port: u16) -> i32 {
    talk(port, &["PID"])[0].parse().unwrap()
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn threads_of(pid: i32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|d| d.count())
        .unwrap_or(0)
}

fn cleanup(pid: i32) {
    kill(pid, libc::SIGKILL);
    wait_gone(pid);
}

#[test]
fn gcore_roundtrip_same_pid() {
    if !have("gcore") {
        eprintln!("skipping: gcore not installed");
        return;
    }
    let dir = tempdir("gcore");
    let port = 22401;
    let mut srv = start(&dir, port, &["--threads", "2"]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    assert_eq!(
        talk(port, &["SET name lazarus", "INCR", "INCR", "FILL 20000"]),
        vec!["OK", "1", "2", "OK 20001"]
    );
    let before = talk(port, &["DIGEST"])[0].clone();
    let core = dir.join("gcore");
    let g = Command::new("gcore")
        .arg("-o")
        .arg(&core)
        .arg(pid.to_string())
        .stdout(Stdio::null())
        .output()
        .unwrap();
    assert!(g.status.success());
    let gerr = String::from_utf8_lossy(&g.stderr);
    let lossy = gerr
        .lines()
        .any(|l| l.contains("Memory read failed") && !l.contains("0xffffffffff600000"));
    let mut core = format!("{}.{pid}", core.display());
    if lossy {
        eprintln!("gcore could not copy all memory:\n{gerr}");
        let refused = Command::new(LAZARUS)
            .args([&core, "--fd", &format!("3=listen:127.0.0.1:{port}")])
            .current_dir(&*dir)
            .output()
            .unwrap();
        let msg = String::from_utf8_lossy(&refused.stderr).to_string();
        assert!(!refused.status.success(), "{msg}");
        assert!(msg.contains("missing thread state"), "{msg}");
        assert!(talk(port, &["PID"])[0] == pid.to_string());
        let dumped = dir.join("lzcore").display().to_string();
        lazarus(&["dump", &pid.to_string(), "-o", &dumped], &dir);
        core = dumped;
    }
    srv.kill().unwrap();
    srv.wait().unwrap();
    wait_port(port, false);
    let out = lazarus(
        &[
            &core,
            "--fd",
            &format!("3=listen:127.0.0.1:{port}"),
            "--fd",
            "4=epoll:3",
        ],
        &dir,
    );
    assert!(out.contains("with its original pid"), "{out}");
    eprintln!("{}", lazarus(&["inspect", &core], &dir));
    eprintln!("{out}");
    wait_port(port, true);
    let r = talk(port, &["GET name", "INCR", "PID"]);
    assert_eq!(r, vec!["lazarus".to_string(), "3".into(), pid.to_string()]);
    assert_eq!(
        talk(port, &["DIGEST"])[0].replace("counter=3", "counter=2"),
        before
    );
    assert_eq!(threads_of(pid), 3);
    let t1: i64 = talk(port, &["TICKS"])[0].parse().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let t2: i64 = talk(port, &["TICKS"])[0].parse().unwrap();
    assert!(t2 > t1, "background threads are not running: {t1} -> {t2}");
    cleanup(pid);
}

#[test]
fn kernel_core_from_kill_segv() {
    let dir = tempdir("ksegv");
    let port = 22402;
    let srv = start(&dir, port, &["--threads", "1"]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k v1", "INCR"]);
    lazarus(
        &[
            "capture",
            &pid.to_string(),
            "-o",
            &format!("lazarus-{pid}.json"),
        ],
        &dir,
    );
    kill(pid, libc::SIGSEGV);
    let core = find_core(&dir, pid);
    wait_gone(pid);
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    let out = lazarus(&[core.to_str().unwrap()], &dir);
    assert!(out.contains("restarting syscall 232 (epoll_wait)"), "{out}");
    wait_port(port, true);
    assert_eq!(talk(port, &["GET k", "INCR"]), vec!["v1", "2"]);
    assert_eq!(pid_on(port), pid);
    cleanup(pid);
}

#[test]
fn null_dereference_is_unwound_to_event_loop() {
    let dir = tempdir("crash");
    let port = 22403;
    let srv = start(&dir, port, &[]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k survived", "INCR", "INCR"]);
    let idle = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    lazarus(
        &[
            "capture",
            &pid.to_string(),
            "-o",
            &format!("lazarus-{pid}.json"),
        ],
        &dir,
    );
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"CRASH\n").unwrap();
    let core = find_core(&dir, pid);
    wait_gone(pid);
    let insp = lazarus(&["inspect", core.to_str().unwrap()], &dir);
    assert!(insp.contains("poke"), "{insp}");
    assert!(insp.contains("returning 0 from on_readable"), "{insp}");
    assert!(
        insp.contains("into event_loop") || insp.contains("into main"),
        "{insp}"
    );
    lazarus(&[core.to_str().unwrap()], &dir);
    wait_port(port, true);
    assert_eq!(talk(port, &["GET k", "INCR"]), vec!["survived", "3"]);
    drop(idle);
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .count();
    assert!(fds <= 6, "dead client fds were not cleaned up: {fds}");
    cleanup(pid);
}

#[test]
fn assertion_failure_is_unwound() {
    let dir = tempdir("abort");
    let port = 22404;
    let srv = start(&dir, port, &[]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k kept"]);
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"ABORT\n").unwrap();
    let core = find_core(&dir, pid);
    wait_gone(pid);
    let out = lazarus(
        &[
            core.to_str().unwrap(),
            "--fd",
            &format!("3=listen:127.0.0.1:{port}"),
            "--fd",
            "4=epoll:3",
        ],
        &dir,
    );
    assert!(out.contains("signal 6"), "{out}");
    wait_port(port, true);
    assert_eq!(talk(port, &["GET k"]), vec!["kept"]);
    let blk = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(
        blk.contains("SigBlk:\t0000000000000000"),
        "abort() left signals blocked:\n{blk}"
    );
    cleanup(pid);
}

#[test]
fn dump_restores_files_epoll_and_dead_clients() {
    let dir = tempdir("dump");
    let port = 22405;
    let log = dir.join("server.log");
    let srv = start(
        &dir,
        port,
        &["--log", log.to_str().unwrap(), "--threads", "1"],
    );
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET a 1", "LOG before"]);
    let mut idle = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let out = lazarus(
        &["dump", &pid.to_string(), "-o", "core.dump", "--kill"],
        &dir,
    );
    assert!(out.contains("process killed"), "{out}");
    wait_gone(pid);
    let core = dir.join("core.dump");
    if have("gdb") {
        let bt = Command::new("gdb")
            .args(["-batch", "-ex", "bt"])
            .arg(server_bin())
            .arg(&core)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&bt.stdout).contains("event_loop"),
            "gdb cannot read the dump"
        );
    }
    let out = lazarus(&[core.to_str().unwrap()], &dir);
    assert!(out.contains("peer gone"), "{out}");
    wait_port(port, true);
    talk(port, &["LOG after"]);
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "before\nafter\n");
    let mut buf = [0u8; 16];
    idle.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let n = idle.read(&mut buf).unwrap_or(0);
    assert_eq!(n, 0);
    let t0 = Instant::now();
    let mut epoll_targets;
    loop {
        epoll_targets = 0;
        for e in std::fs::read_dir(format!("/proc/{pid}/fdinfo"))
            .unwrap()
            .flatten()
        {
            let t = std::fs::read_to_string(e.path()).unwrap_or_default();
            epoll_targets += t.lines().filter(|l| l.starts_with("tfd:")).count();
        }
        if epoll_targets == 1 || t0.elapsed() > Duration::from_secs(3) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(epoll_targets, 1);
    cleanup(pid);
}

#[test]
fn lazy_restore_matches_eager() {
    let dir = tempdir("lazy");
    let port = 22406;
    let srv = start(&dir, port, &[]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["FILL 200000"]);
    let before = talk(port, &["DIGEST"])[0].clone();
    lazarus(
        &["dump", &pid.to_string(), "-o", "core.big", "--kill"],
        &dir,
    );
    wait_gone(pid);
    for mode in [vec!["--lazy"], vec![]] {
        let mut args = vec!["core.big", "--new-pid", "-q"];
        args.extend(mode.iter());
        let out = lazarus(&args, &dir);
        let newpid: i32 = out.trim().lines().last().unwrap().parse().unwrap();
        let _g = Guard(newpid);
        wait_port(port, true);
        assert_eq!(talk(port, &["DIGEST"])[0], before);
        cleanup(newpid);
        wait_port(port, false);
    }
}

#[test]
fn new_pid_with_threads() {
    let dir = tempdir("newpid");
    let port = 22407;
    let srv = start(&dir, port, &["--threads", "2"]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k v"]);
    lazarus(&["dump", &pid.to_string(), "-o", "core.t", "--kill"], &dir);
    wait_gone(pid);
    let out = lazarus(&["core.t", "--new-pid", "-q"], &dir);
    let newpid: i32 = out.trim().lines().last().unwrap().parse().unwrap();
    let _g = Guard(newpid);
    assert_ne!(newpid, pid);
    wait_port(port, true);
    assert_eq!(
        talk(port, &["GET k", "PID"]),
        vec!["v".to_string(), newpid.to_string()]
    );
    assert_eq!(threads_of(newpid), 3);
    let t1: i64 = talk(port, &["TICKS"])[0].parse().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(talk(port, &["TICKS"])[0].parse::<i64>().unwrap() > t1);
    cleanup(newpid);
}

fn http_get(port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(s, "GET {path} HTTP/1.0\r\nHost: x\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[test]
fn python_http_server() {
    if !have("python3") {
        return;
    }
    let dir = tempdir("python");
    let port = 22408;
    let srv = Command::new("python3")
        .arg(root().join("tests/servers/pyserver.py"))
        .arg(port.to_string())
        .current_dir(&*dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    wait_port(port, true);
    http_get(port, "/set?name=lazarus");
    http_get(port, "/fill?n=20000");
    kill(pid, libc::SIGSEGV);
    let core = find_core(&dir, pid);
    wait_gone(pid);
    lazarus(
        &[
            core.to_str().unwrap(),
            "--fd",
            &format!("3=listen:127.0.0.1:{port},block"),
        ],
        &dir,
    );
    wait_port(port, true);
    assert!(http_get(port, "/get?k=name").contains("lazarus"));
    let stats = http_get(port, "/stats");
    assert!(
        stats.contains(&format!("\"pid\": {pid}")) && stats.contains("\"big\": 20000"),
        "{stats}"
    );
    cleanup(pid);
}

#[test]
fn redis_kill_segv() {
    if !have("redis-server") || !have("redis-cli") {
        eprintln!("skipping: redis not installed");
        return;
    }
    let dir = tempdir("redis");
    let port = 22409;
    let srv = Command::new("redis-server")
        .args([
            "--port",
            &port.to_string(),
            "--save",
            "",
            "--appendonly",
            "no",
            "--logfile",
            "redis.log",
            "--enable-debug-command",
            "yes",
        ])
        .arg("--dir")
        .arg(&*dir)
        .current_dir(&*dir)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    wait_port(port, true);
    let cli = |args: &[&str]| {
        let o = Command::new("timeout")
            .arg("10")
            .arg("redis-cli")
            .arg("-p")
            .arg(port.to_string())
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    cli(&["SET", "greeting", "hello from the dead"]);
    cli(&["INCRBY", "counter", "41"]);
    let mut pipe = Command::new("redis-cli")
        .arg("-p")
        .arg(port.to_string())
        .arg("--pipe")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    {
        let mut si = pipe.stdin.take().unwrap();
        for i in 0..5000 {
            write!(si, "SET key:{i} value-{i}\r\n").unwrap();
        }
    }
    pipe.wait().unwrap();
    let digest = cli(&["DEBUG", "DIGEST"]);
    assert_eq!(digest.len(), 40, "{digest}");
    lazarus(
        &[
            "capture",
            &pid.to_string(),
            "-o",
            &format!("lazarus-{pid}.json"),
        ],
        &dir,
    );
    std::thread::sleep(Duration::from_millis(200));
    unsafe {
        libc::syscall(libc::SYS_tgkill, pid, pid, libc::SIGSEGV);
    }
    let core = find_core(&dir, pid);
    wait_gone(pid);
    lazarus(&[core.to_str().unwrap()], &dir);
    wait_port(port, true);
    assert_eq!(cli(&["DEBUG", "DIGEST"]), digest);
    assert_eq!(cli(&["GET", "greeting"]), "hello from the dead");
    assert_eq!(cli(&["INCR", "counter"]), "42");
    assert_eq!(cli(&["DBSIZE"]), "5002");
    assert!(cli(&["INFO", "server"]).contains(&format!("process_id:{pid}")));
    cleanup(pid);
}

#[test]
fn systemd_coredump_fd_list() {
    let dir = tempdir("systemd");
    let port = 22410;
    let srv = start(&dir, port, &[]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k from-journal"]);
    let mut text = String::new();
    let list = || {
        let mut v: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
            .collect();
        v.sort();
        v
    };
    let t = Instant::now();
    let mut fds = list();
    loop {
        std::thread::sleep(Duration::from_millis(100));
        let next = list();
        if next == fds || t.elapsed() > Duration::from_secs(3) {
            break;
        }
        fds = next;
    }
    for fd in fds.iter() {
        let Ok(link) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) else {
            continue;
        };
        let Ok(info) = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) else {
            continue;
        };
        text.push_str(&format!(
            "{}{}:{}\n{}",
            if text.is_empty() { "" } else { "\n" },
            fd,
            link.display(),
            info
        ));
    }
    std::fs::write(
        dir.join("open_fds.txt"),
        format!("COREDUMP_OPEN_FDS={text}"),
    )
    .unwrap();
    kill(pid, libc::SIGSEGV);
    let core = find_core(&dir, pid);
    wait_gone(pid);
    let out = lazarus(
        &[
            core.to_str().unwrap(),
            "--systemd-fds",
            "open_fds.txt",
            "--fd",
            &format!("3=listen:127.0.0.1:{port}"),
        ],
        &dir,
    );
    assert!(out.contains("epoll watching 1 fds"), "{out}");
    wait_port(port, true);
    assert_eq!(talk(port, &["GET k"]), vec!["from-journal"]);
    cleanup(pid);
}

#[test]
fn core_pattern_handler_revives_without_dropping_connections() {
    if std::env::var("LAZARUS_TEST_CORE_PATTERN").is_err() {
        eprintln!(
            "skipping: set LAZARUS_TEST_CORE_PATTERN=1 to let this test change kernel.core_pattern"
        );
        return;
    }
    let dir = tempdir("handler");
    let hdir = dir.join("h");
    let port = 22411;
    lazarus(
        &[
            "install",
            "-d",
            hdir.to_str().unwrap(),
            "-m",
            "lzkvd",
            "-r",
            "-k",
        ],
        &dir,
    );
    let mut srv = start(&dir, port, &[]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k alive"]);
    let reaper = std::thread::spawn(move || srv.wait());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s2 = stop.clone();
    let hammer = std::thread::spawn(move || {
        let (mut ok, mut refused, mut other) = (0, 0, 0);
        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            let s = match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    refused += 1;
                    continue;
                }
                Err(_) => {
                    other += 1;
                    continue;
                }
            };
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut w = s.try_clone().unwrap();
            let mut line = String::new();
            let res = writeln!(w, "GET k").and_then(|_| BufReader::new(s).read_line(&mut line));
            match res {
                Ok(_) if line.trim() == "alive" => ok += 1,
                _ => other += 1,
            }
        }
        (ok, refused, other)
    });
    std::thread::sleep(Duration::from_millis(300));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"CRASH\n").unwrap();
    std::thread::sleep(Duration::from_millis(1000));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (ok, refused, other) = hammer.join().unwrap();
    let _ = reaper.join();
    lazarus(&["uninstall", "-d", hdir.to_str().unwrap()], &dir);
    let log = std::fs::read_to_string(hdir.join("lazarus.log")).unwrap_or_default();
    eprintln!("{log}requests: {ok} ok, {refused} refused, {other} reset in flight");
    assert!(
        log.contains(&format!("pid {pid} revived as {pid}")),
        "{log}"
    );
    assert_eq!(
        refused, 0,
        "connections were refused during the crash\n{log}"
    );
    assert!(other <= 1, "{other} requests failed\n{log}");
    assert!(ok > 100);
    assert_eq!(pid_on(port), pid);
    cleanup(pid);
}

#[test]
fn unix_listener_and_timerfd() {
    let dir = tempdir("unix");
    let port = 22412;
    let sock = dir.join("kv.sock");
    let srv = start(&dir, port, &["--unix", sock.to_str().unwrap(), "--timer"]);
    let pid = srv.id() as i32;
    let _guard = Guard(pid);
    talk(port, &["SET k over-unix"]);
    std::thread::sleep(Duration::from_millis(200));
    lazarus(
        &[
            "capture",
            &pid.to_string(),
            "-o",
            &format!("lazarus-{pid}.json"),
        ],
        &dir,
    );
    kill(pid, libc::SIGSEGV);
    let core = find_core(&dir, pid);
    wait_gone(pid);
    let out = lazarus(&[core.to_str().unwrap()], &dir);
    assert!(
        out.contains("listening unix") && out.contains("timerfd"),
        "{out}"
    );
    wait_port(port, true);
    let mut u = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    u.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    u.write_all(b"GET k\nTIMERS\n").unwrap();
    let mut r = BufReader::new(u);
    let mut a = String::new();
    let mut b = String::new();
    r.read_line(&mut a).unwrap();
    r.read_line(&mut b).unwrap();
    assert_eq!(a.trim(), "over-unix");
    let t1: i64 = b.trim().parse().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let t2: i64 = talk(port, &["TIMERS"])[0].parse().unwrap();
    assert!(t2 > t1 + 5, "timerfd stopped firing: {t1} -> {t2}");
    cleanup(pid);
}
