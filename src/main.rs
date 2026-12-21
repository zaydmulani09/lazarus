mod capture;
mod core;
mod elfcore;
mod fds;
mod handler;
mod inspect;
mod manifest;
mod modules;
mod plan;
mod ptrace;
mod restore;

use anyhow::{Result, anyhow, bail};

const USAGE: &str = "lazarus: turn an ELF core dump back into a running process

usage:
  lazarus [restore] CORE [options]   bring the dead process back
  lazarus inspect CORE               show threads, backtraces and the resume plan
  lazarus capture PID [-o FILE]      record a running process's fds and signal handlers
  lazarus dump PID [-o CORE] [--kill]
                                     write an ELF core plus fd manifest of a live process
  lazarus install [-d DIR] [-m NAME]... [-r] [-k]
                                     route kernel core dumps through lazarus (sets core_pattern)
                                     -m NAME   only handle processes with this comm, exe name or path
                                     -r        revive the process right after it crashes
                                     -k        keep its listening sockets open across the crash
  lazarus uninstall [-d DIR]         put the previous core_pattern back
  lazarus handler -d DIR ... PID     the core_pattern helper itself (called by the kernel)

restore options:
  -m, --manifest FILE     fd manifest (default: CORE.lazarus.json or lazarus-PID.json next to CORE)
  --systemd-fds FILE      open fds recorded by systemd-coredump (the COREDUMP_OPEN_FDS field)
  --fd N=SPEC             recreate fd N: listen:HOST:PORT, listen:unix:PATH, udp:HOST:PORT,
                          epoll:FD[/EVENTS[/DATA]][+FD...], file:PATH[@POS], dead-tcp,
                          eventfd, pipe-eof, null, inherit  (append ,block for blocking)
  --resume MODE           auto (default), inplace, unwind
  --retval N              value returned from the dropped frame when unwinding (default 0)
  --same-pid / --new-pid  insist on or avoid reusing the original pid and thread ids
  --stdio inherit         give the process lazarus's stdin/stdout/stderr
  --lazy                  map anonymous memory straight from the core file (copy on write)
  --keep-sigpipe          without a manifest, leave SIGPIPE at its default action
  --wait                  stay in the foreground and report when the process exits
  --dry-run               print the plan and stop
  -q, --quiet             print nothing on success
";

fn take(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| anyhow!("{flag} needs a value"))
}

fn pid_arg(s: &str) -> Result<i32> {
    s.parse().map_err(|_| anyhow!("not a pid: {s}"))
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print!("{USAGE}");
        return Ok(());
    }
    if args[0] == "--version" || args[0] == "version" {
        println!("lazarus {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match args[0].as_str() {
        "inspect" => {
            let mut core = None;
            let mut mode = plan::Mode::Auto;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--resume" => mode = parse_mode(&take(&args, &mut i, "--resume")?)?,
                    s => core = Some(s.to_string()),
                }
                i += 1;
            }
            inspect::inspect(
                &core.ok_or_else(|| anyhow!("inspect needs a core file"))?,
                mode,
            )
        }
        "capture" => {
            let mut pid = None;
            let mut out = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-o" | "--output" => out = Some(take(&args, &mut i, "-o")?),
                    s => pid = Some(pid_arg(s)?),
                }
                i += 1;
            }
            let pid = pid.ok_or_else(|| anyhow!("capture needs a pid"))?;
            let out = out.unwrap_or(format!("lazarus-{pid}.json"));
            let m = capture::capture(pid)?;
            m.save(&out)?;
            println!(
                "lazarus: wrote {out}: {} fds, {} signal handlers, {} threads",
                m.fds.len(),
                m.sigactions.len(),
                m.threads.len()
            );
            Ok(())
        }
        "dump" => {
            let mut pid = None;
            let mut out = None;
            let mut kill = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-o" | "--output" => out = Some(take(&args, &mut i, "-o")?),
                    "--kill" => kill = true,
                    s => pid = Some(pid_arg(s)?),
                }
                i += 1;
            }
            let pid = pid.ok_or_else(|| anyhow!("dump needs a pid"))?;
            let out = out.unwrap_or(format!("core.{pid}"));
            let t0 = std::time::Instant::now();
            let mut m = capture::basic(pid)?;
            m.source = "dump".into();
            let fz = capture::Frozen::freeze(pid)?;
            let res = (|| -> Result<elfcore::DumpStats> {
                fz.query(&mut m)?;
                m.fds = capture::fds(pid, false)?;
                elfcore::write_core(&fz, &m, &out)
            })();
            if kill {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            fz.thaw();
            let st = res?;
            m.save(&format!("{out}.lazarus.json"))?;
            println!(
                "lazarus: wrote {out} ({} threads, {} segments, {:.1} MiB of memory) and {out}.lazarus.json in {:.1} ms{}",
                st.threads,
                st.segments,
                st.bytes as f64 / 1048576.0,
                t0.elapsed().as_secs_f64() * 1000.0,
                if kill { ", process killed" } else { "" }
            );
            Ok(())
        }
        "handler" | "install" => {
            let mut o = handler::HandlerOpts {
                dir: "/var/lib/lazarus".into(),
                matches: vec![],
                revive: false,
                keep_listeners: false,
                pid: 0,
            };
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-d" | "--dir" => o.dir = take(&args, &mut i, "--dir")?,
                    "-m" | "--match" => o.matches.push(take(&args, &mut i, "--match")?),
                    "-r" | "--revive" => o.revive = true,
                    "-k" | "--keep-listeners" => o.keep_listeners = true,
                    s => o.pid = pid_arg(s)?,
                }
                i += 1;
            }
            if args[0] == "install" {
                let pat = handler::install(&o)?;
                println!("lazarus: core_pattern is now {pat}");
                return Ok(());
            }
            if o.pid == 0 {
                bail!("handler needs the crashing pid (%P)");
            }
            handler::run(&o)
        }
        "uninstall" => {
            let dir = if args.len() > 2 && (args[1] == "-d" || args[1] == "--dir") {
                args[2].clone()
            } else {
                "/var/lib/lazarus".into()
            };
            let prev = handler::uninstall(&dir)?;
            println!("lazarus: core_pattern restored to {prev}");
            Ok(())
        }
        _ => {
            let start = if args[0] == "restore" { 1 } else { 0 };
            let mut o = restore::Opts {
                core: String::new(),
                manifest: None,
                fds: vec![],
                mode: plan::Mode::Auto,
                same_pid: None,
                stdio_inherit: false,
                lazy: false,
                retval: 0,
                verbose: false,
                dry_run: false,
                keep_sigpipe: false,
                wait: false,
                stolen: vec![],
                quiet: false,
                systemd_fds: None,
            };
            let mut i = start;
            while i < args.len() {
                let a = args[i].as_str();
                match a {
                    "-m" | "--manifest" => o.manifest = Some(take(&args, &mut i, a)?),
                    "--systemd-fds" => o.systemd_fds = Some(take(&args, &mut i, a)?),
                    "--fd" => o.fds.push(take(&args, &mut i, a)?),
                    "--resume" => o.mode = parse_mode(&take(&args, &mut i, a)?)?,
                    "--retval" => o.retval = take(&args, &mut i, a)?.parse()?,
                    "--same-pid" => o.same_pid = Some(true),
                    "--new-pid" => o.same_pid = Some(false),
                    "--stdio" => o.stdio_inherit = take(&args, &mut i, a)? == "inherit",
                    "--lazy" => o.lazy = true,
                    "--keep-sigpipe" => o.keep_sigpipe = true,
                    "--wait" => o.wait = true,
                    "--dry-run" => o.dry_run = true,
                    "-v" | "--verbose" => o.verbose = true,
                    "-q" | "--quiet" => o.quiet = true,
                    s if s.starts_with('-') => bail!("unknown option {s} (see lazarus --help)"),
                    s => {
                        if !o.core.is_empty() {
                            bail!("more than one core file given");
                        }
                        o.core = s.to_string();
                    }
                }
                i += 1;
            }
            if o.core.is_empty() {
                bail!("no core file given (see lazarus --help)");
            }
            let pid = restore::restore(&o)?;
            if o.quiet {
                println!("{pid}");
            }
            Ok(())
        }
    }
}

fn parse_mode(s: &str) -> Result<plan::Mode> {
    Ok(match s {
        "auto" => plan::Mode::Auto,
        "inplace" | "in-place" => plan::Mode::InPlace,
        "unwind" => plan::Mode::Unwind,
        _ => bail!("--resume wants auto, inplace or unwind"),
    })
}

fn main() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Err(e) = run() {
        eprintln!("lazarus: {e:#}");
        std::process::exit(1);
    }
}
