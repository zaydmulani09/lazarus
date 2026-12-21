use crate::core::{Core, NT_PRFPREG, NT_X86_XSTATE, reg};
use crate::fds::{self, EpollReg, Prepared};
use crate::manifest::{Fd, Manifest};
use crate::modules::Space;
use crate::plan::{self, Kind, Mode, Resume, Vma};
use crate::ptrace::{self, Remote};
use anyhow::{Context, Result, bail};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{IntoRawFd, RawFd};
use std::os::unix::fs::FileExt;
use std::time::Instant;

pub struct Opts {
    pub core: String,
    pub manifest: Option<String>,
    pub fds: Vec<String>,
    pub mode: Mode,
    pub same_pid: Option<bool>,
    pub stdio_inherit: bool,
    pub lazy: bool,
    pub retval: i64,
    pub verbose: bool,
    pub dry_run: bool,
    pub keep_sigpipe: bool,
    pub wait: bool,
    pub stolen: Vec<(i32, RawFd)>,
    pub quiet: bool,
    pub systemd_fds: Option<String>,
}

const PAGE: u64 = 4096;
const TASK_END: u64 = 0x7ffffffff000;

#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

struct ChildPlan {
    ops: Vec<(RawFd, i32)>,
    tmp: Vec<i32>,
    cloexec: Vec<i32>,
    epoll: Vec<(i32, i32, u32, u64)>,
    high: i32,
    cwd: Option<CString>,
    umask: Option<u32>,
    tramp: u64,
    tramp_code: Vec<u8>,
}

unsafe extern "C" {
    static __rseq_offset: isize;
    static __rseq_size: u32;
}

unsafe fn drop_rseq() {
    unsafe {
        let mut tp: u64 = 0;
        libc::syscall(libc::SYS_arch_prctl, 0x1003, &mut tp as *mut u64);
        if __rseq_size == 0 || tp == 0 {
            return;
        }
        let area = (tp as i64 + __rseq_offset as i64) as u64;
        for len in [32u32, __rseq_size, 20] {
            if libc::syscall(libc::SYS_rseq, area, len, 1, 0x53053053u32) == 0 {
                return;
            }
        }
    }
}

unsafe fn child_main(c: &mut ChildPlan) -> ! {
    unsafe {
        drop_rseq();
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::sigprocmask(libc::SIG_SETMASK, &all, std::ptr::null_mut());
        for sig in 1..65 {
            if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                libc::signal(sig, libc::SIG_DFL);
            }
        }
        let ss = libc::stack_t {
            ss_sp: std::ptr::null_mut(),
            ss_flags: libc::SS_DISABLE,
            ss_size: 0,
        };
        libc::sigaltstack(&ss, std::ptr::null_mut());
        libc::setsid();
        if let Some(cwd) = &c.cwd {
            libc::chdir(cwd.as_ptr());
        }
        if let Some(m) = c.umask {
            libc::umask(m);
        }
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl);
        rl.rlim_cur = rl.rlim_max;
        libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
        for (i, (src, _)) in c.ops.iter().enumerate() {
            c.tmp[i] = libc::fcntl(*src, libc::F_DUPFD, c.high);
        }
        libc::syscall(libc::SYS_close_range, 0u32, (c.high - 1) as u32, 0u32);
        for (i, (_, dst)) in c.ops.iter().enumerate() {
            if c.tmp[i] >= 0 {
                libc::dup2(c.tmp[i], *dst);
            }
        }
        libc::syscall(libc::SYS_close_range, c.high as u32, u32::MAX, 0u32);
        for fd in &c.cloexec {
            libc::fcntl(*fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        for (ep, tfd, events, data) in &c.epoll {
            let mut ev = libc::epoll_event {
                events: *events,
                u64: *data,
            };
            libc::epoll_ctl(*ep, libc::EPOLL_CTL_ADD, *tfd, &mut ev);
        }
        let p = libc::mmap(
            c.tramp as *mut _,
            PAGE as usize,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
        if p as u64 != c.tramp {
            libc::_exit(97);
        }
        std::ptr::copy_nonoverlapping(c.tramp_code.as_ptr(), p as *mut u8, c.tramp_code.len());
        libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
        let me = libc::syscall(libc::SYS_getpid);
        libc::syscall(libc::SYS_kill, me, libc::SIGSTOP);
        loop {
            libc::syscall(libc::SYS_pause);
        }
    }
}

fn self_maps() -> Vec<(u64, u64, String)> {
    let s = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    s.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let range = it.next()?;
            let (a, b) = range.split_once('-')?;
            let name = it.nth(4).unwrap_or("").to_string();
            Some((
                u64::from_str_radix(a, 16).ok()?,
                u64::from_str_radix(b, 16).ok()?,
                name,
            ))
        })
        .collect()
}

fn pick_trampoline(vmas: &[Vma]) -> Result<u64> {
    let mine = self_maps();
    let mut cand: u64 = 0x10000000;
    while cand < 0x7f0000000000 {
        let end = cand + PAGE;
        let clash = vmas
            .iter()
            .any(|v| v.start < end + PAGE && cand < v.end + PAGE)
            || mine.iter().any(|(s, e, _)| *s < end && cand < *e);
        if !clash {
            return Ok(cand);
        }
        cand += 0x10000000;
    }
    bail!("no free address for the trampoline page")
}

fn pid_free(pid: i32) -> bool {
    !std::path::Path::new(&format!("/proc/{pid}")).exists()
}

fn clone_child(want_pid: Option<i32>) -> Result<(i32, bool)> {
    let mut tids = [want_pid.unwrap_or(0)];
    let mut args = CloneArgs {
        flags: 0,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    if want_pid.is_some() {
        args.set_tid = tids.as_mut_ptr() as u64;
        args.set_tid_size = 1;
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &mut args as *mut CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        if want_pid.is_some() {
            return clone_child(None).map(|(p, _)| (p, false));
        }
        bail!("clone3: {e}");
    }
    Ok((rc as i32, want_pid.is_some()))
}

fn fd_specs(
    core: &Core,
    man: Option<&Manifest>,
    opts: &Opts,
    notes: &mut Vec<String>,
) -> Result<Vec<Fd>> {
    let mut specs: Vec<Fd> = man.map(|m| m.fds.clone()).unwrap_or_default();
    if let Some(p) = &opts.systemd_fds {
        let text = std::fs::read_to_string(p).with_context(|| format!("read {p}"))?;
        let sd = crate::capture::systemd_fds(&text);
        if sd.is_empty() {
            bail!("{p}: no file descriptors found in systemd-coredump format");
        }
        for f in sd {
            if !specs.iter().any(|s| s.fd == f.fd) {
                specs.push(f);
            }
        }
    }
    for (target, fd) in &opts.stolen {
        if let Some(s) = specs.iter_mut().find(|s| s.fd == *target) {
            s.stolen = *fd;
        }
    }
    for f in &opts.fds {
        let parsed = fds::parse_flag(f)?;
        specs.retain(|s| s.fd != parsed.fd);
        specs.push(parsed);
    }
    for std in 0..3 {
        let present = specs.iter().any(|s| s.fd == std);
        let wanted_inherit = opts.stdio_inherit;
        if wanted_inherit {
            specs.retain(|s| s.fd != std);
            specs.push(Fd {
                fd: std,
                kind: "inherit".into(),
                ..Default::default()
            });
        } else if !present {
            specs.push(Fd {
                fd: std,
                kind: "null".into(),
                ..Default::default()
            });
        } else if let Some(s) = specs.iter_mut().find(|s| s.fd == std)
            && s.kind == "chr"
            && (s.path.starts_with("/dev/pts/") || s.path.starts_with("/dev/tty"))
            && std::fs::metadata(&s.path).is_err()
        {
            s.kind = "null".into();
        }
    }
    if man.is_none() && opts.fds.is_empty() && opts.systemd_fds.is_none() {
        notes.push(format!(
            "no fd manifest for pid {}: only stdio was recreated (use --fd or `lazarus capture`)",
            core.pid()
        ));
    }
    specs.sort_by_key(|s| s.fd);
    Ok(specs)
}

pub fn find_manifest(core_path: &str, pid: i32) -> Option<String> {
    let p = std::path::Path::new(core_path);
    let dir = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let dir = if dir.as_os_str().is_empty() {
        std::path::PathBuf::from(".")
    } else {
        dir
    };
    let cands = [
        format!("{core_path}.lazarus.json"),
        format!("{core_path}.json"),
        dir.join(format!("lazarus-{pid}.json"))
            .to_string_lossy()
            .into_owned(),
    ];
    cands.into_iter().find(|c| std::path::Path::new(c).exists())
}

struct Stats {
    written: u64,
    mapped: u64,
    files: u64,
}

fn our_vdso_delta() -> Option<(u64, u64)> {
    let m = self_maps();
    let vdso = m.iter().find(|x| x.2 == "[vdso]")?;
    let vvar = m
        .iter()
        .filter(|x| x.2.starts_with("[vvar"))
        .map(|x| x.0)
        .min()?;
    Some((vdso.0 - vvar, vdso.1 - vdso.0))
}

fn write_runs(
    mem: &File,
    base: u64,
    data: &[u8],
    file_cmp: Option<&[u8]>,
    stats: &mut Stats,
) -> Result<()> {
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        let pe = (i + PAGE as usize).min(n);
        let page = &data[i..pe];
        let skip = match file_cmp {
            Some(f) => f.get(i..pe).map(|x| x == page).unwrap_or(false),
            None => page.iter().all(|&b| b == 0),
        };
        if skip {
            i = pe;
            continue;
        }
        let mut j = pe;
        while j < n {
            let qe = (j + PAGE as usize).min(n);
            let q = &data[j..qe];
            let s2 = match file_cmp {
                Some(f) => f.get(j..qe).map(|x| x == q).unwrap_or(false),
                None => q.iter().all(|&b| b == 0),
            };
            if s2 {
                break;
            }
            j = qe;
        }
        let mut off = i;
        while off < j {
            let w = mem
                .write_at(&data[off..j], base + off as u64)
                .with_context(|| format!("write memory at {:#x}", base + off as u64))?;
            if w == 0 {
                bail!("short write at {:#x}", base + off as u64);
            }
            off += w;
        }
        stats.written += (j - i) as u64;
        i = j;
    }
    Ok(())
}

pub fn restore(opts: &Opts) -> Result<i32> {
    let t0 = Instant::now();
    let core = Core::open(&opts.core)?;
    let pid = core.pid();
    let man_path = opts
        .manifest
        .clone()
        .or_else(|| find_manifest(&opts.core, pid));
    let man = match &man_path {
        Some(p) => Some(Manifest::load(p)?),
        None => None,
    };
    let say = |s: String| {
        if !opts.quiet {
            eprintln!("{s}");
        }
    };
    let mut notes: Vec<String> = vec![];
    let lost = plan::lost_threads(&core);
    if !lost.is_empty() {
        bail!(
            "the core is missing thread state, so the threads would crash on resume:\n  {}\nthe dumper could not read part of that mapping. gdb's gcore stops copying a mapping at its first unreadable page, and glibc 2.42+ on Linux 6.13+ puts MADV_GUARD_INSTALL guard pages inside thread stacks. dump the process with `lazarus dump <pid>` instead",
            lost.join("\n  ")
        );
    }
    let space = Space::new(&core);
    let vmas = plan::vmas(&core, &space, man.as_ref());
    let layout = plan::layout(&core, &space, man.as_ref(), &vmas);
    let mut resumes: Vec<Resume> = vec![];
    for i in 0..core.threads.len() {
        let mmask = man.as_ref().and_then(|m| {
            m.threads
                .iter()
                .find(|t| t.tid == core.threads[i].tid)
                .map(|t| t.sigblk)
        });
        let r = plan::resume_for(&core, &space, i, opts.mode, opts.retval as u64, mmask)?;
        resumes.push(r);
    }
    if !core.threads.iter().any(|t| t.tid == pid) {
        notes.push(format!("the core has no main thread (tid {pid}): it exited before the dump, so whatever it ran is not coming back"));
    }
    let comm = core
        .psinfo
        .as_ref()
        .map(|p| p.fname.clone())
        .unwrap_or_default();
    say(format!(
        "lazarus: core of pid {pid} ({comm}), {} thread{}, {} mappings{}",
        core.threads.len(),
        if core.threads.len() == 1 { "" } else { "s" },
        vmas.len(),
        man_path
            .as_ref()
            .map(|p| format!(", fd manifest {p}"))
            .unwrap_or_default()
    ));
    for (i, r) in resumes.iter().enumerate() {
        say(format!("  thread {}: {}", core.threads[i].tid, r.how));
    }
    let specs = fd_specs(&core, man.as_ref(), opts, &mut notes)?;
    if opts.dry_run {
        for s in &specs {
            say(format!("  fd {}: {} {}{}", s.fd, s.kind, s.local, s.path));
        }
        for n in &notes {
            say(format!("  note: {n}"));
        }
        return Ok(0);
    }
    let (prepared, epregs, _) = fds::prepare(&specs, &mut notes)?;
    let max_target = prepared.iter().map(|p| p.target).max().unwrap_or(2).max(2);
    let mut helpers: Vec<(String, RawFd, i32)> = vec![];
    let mut next_helper = max_target + 1;
    let helper_lo = next_helper;
    let mut file_handles: Vec<(String, File)> = vec![];
    for v in &vmas {
        if let Kind::File {
            path,
            shared,
            writable,
            ..
        } = &v.kind
        {
            if helpers.iter().any(|h| h.0 == *path) {
                continue;
            }
            let f = if *shared && *writable {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
            } else {
                File::open(path)
            }
            .with_context(|| format!("open mapped file {path}"))?;
            let fd = f.try_clone()?.into_raw_fd();
            helpers.push((path.clone(), fd, next_helper));
            file_handles.push((path.clone(), f));
            next_helper += 1;
        }
    }
    let exe_helper = if !layout.exe.is_empty() {
        match File::open(&layout.exe) {
            Ok(f) => {
                let fd = f.into_raw_fd();
                helpers.push(("<exe>".into(), fd, next_helper));
                next_helper += 1;
                Some(next_helper - 1)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let core_helper = if opts.lazy {
        let f = File::open(&opts.core)?;
        helpers.push(("<core>".into(), f.into_raw_fd(), next_helper));
        next_helper += 1;
        Some(next_helper - 1)
    } else {
        None
    };
    let mut existing_max = 0;
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        for e in rd.flatten() {
            if let Ok(n) = e.file_name().to_string_lossy().parse::<i32>() {
                existing_max = existing_max.max(n);
            }
        }
    }
    let high = existing_max.max(next_helper) + 1;
    let tramp = pick_trampoline(&vmas)?;
    let mut ops: Vec<(RawFd, i32)> = prepared
        .iter()
        .map(|p: &Prepared| (p.fd, p.target))
        .collect();
    for h in &helpers {
        ops.push((h.1, h.2));
    }
    let cloexec: Vec<i32> = prepared
        .iter()
        .filter(|p| p.cloexec)
        .map(|p| p.target)
        .collect();
    let epoll: Vec<(i32, i32, u32, u64)> = epregs
        .iter()
        .map(|e: &EpollReg| (e.epfd, e.tfd, e.events, e.data))
        .collect();
    let mut code = vec![0x0f, 0x05, 0xcc, 0xcc];
    code.resize(16, 0xcc);
    let mut cp = ChildPlan {
        tmp: vec![-1; ops.len()],
        ops,
        cloexec,
        epoll,
        high,
        cwd: man
            .as_ref()
            .filter(|m| !m.cwd.is_empty())
            .and_then(|m| CString::new(m.cwd.clone()).ok()),
        umask: man.as_ref().map(|m| m.umask),
        tramp,
        tramp_code: code,
    };
    let want_same = match opts.same_pid {
        Some(false) => false,
        _ => pid_free(pid) && core.threads.iter().all(|t| pid_free(t.tid)),
    };
    if opts.same_pid == Some(true) && !want_same {
        bail!("pid {pid} (or one of its thread ids) is in use; drop --same-pid");
    }
    let (child, same) = clone_child(if want_same { Some(pid) } else { None })?;
    if child == 0 {
        unsafe { child_main(&mut cp) };
    }
    for p in &prepared {
        unsafe { libc::close(p.fd) };
    }
    for h in &helpers {
        unsafe { libc::close(h.1) };
    }
    let result = drive(
        &core,
        &space,
        &vmas,
        &layout,
        &resumes,
        child,
        same,
        tramp,
        &helpers,
        helper_lo,
        exe_helper,
        core_helper,
        man.as_ref(),
        opts,
        &mut notes,
        &file_handles,
    );
    let stats = match result {
        Ok(s) => s,
        Err(e) => {
            unsafe {
                libc::kill(child, libc::SIGKILL);
                let mut st = 0;
                libc::waitpid(child, &mut st, 0);
            }
            return Err(e);
        }
    };
    let elapsed = t0.elapsed();
    for p in &prepared {
        if p.target > 2 || opts.verbose {
            say(format!("  fd {}: {}", p.target, p.what));
        }
    }
    for n in &notes {
        say(format!("  note: {n}"));
    }
    say(format!(
        "lazarus: pid {child} is running again{} ({} threads, {:.1} MiB mapped, {:.1} MiB copied from core, {} files remapped) in {:.1} ms",
        if same {
            " with its original pid".to_string()
        } else {
            format!(" (was {pid})")
        },
        core.threads.len(),
        stats.mapped as f64 / 1048576.0,
        stats.written as f64 / 1048576.0,
        stats.files,
        elapsed.as_secs_f64() * 1000.0
    ));
    if opts.wait {
        let mut st = 0;
        unsafe { libc::waitpid(child, &mut st, 0) };
        if libc::WIFSIGNALED(st) {
            say(format!(
                "lazarus: pid {child} died again with signal {}",
                libc::WTERMSIG(st)
            ));
        } else {
            say(format!(
                "lazarus: pid {child} exited with status {}",
                libc::WEXITSTATUS(st)
            ));
        }
    }
    Ok(child)
}

#[allow(clippy::too_many_arguments)]
fn drive(
    core: &Core,
    space: &Space,
    vmas: &[Vma],
    layout: &plan::MmLayout,
    resumes: &[Resume],
    child: i32,
    same: bool,
    tramp: u64,
    helpers: &[(String, RawFd, i32)],
    helper_lo: i32,
    exe_helper: Option<i32>,
    core_helper: Option<i32>,
    man: Option<&Manifest>,
    opts: &Opts,
    notes: &mut Vec<String>,
    file_handles: &[(String, File)],
) -> Result<Stats> {
    let st = ptrace::wait_stop(child)?;
    if libc::WSTOPSIG(st) != libc::SIGSTOP {
        bail!(
            "restore stub stopped with unexpected signal {}",
            libc::WSTOPSIG(st)
        );
    }
    ptrace::setoptions(child, libc::PTRACE_O_EXITKILL | libc::PTRACE_O_TRACECLONE)?;
    let rem = Remote::new(child, tramp)?;
    let mut stats = Stats {
        written: 0,
        mapped: 0,
        files: 0,
    };
    rem.check(libc::SYS_munmap, &[0, tramp], "munmap low")?;
    rem.check(
        libc::SYS_munmap,
        &[tramp + PAGE, TASK_END - tramp - PAGE],
        "munmap high",
    )?;
    let scratch = tramp + 0x100;
    let mut fixups: Vec<(u64, u64, i32)> = vec![];
    for v in vmas {
        let len = v.end - v.start;
        let seg = v.seg.map(|i| &core.segments[i]);
        let has_data = seg.map(|s| s.filesz > 0).unwrap_or(false);
        match &v.kind {
            Kind::Vdso | Kind::Vvar => continue,
            Kind::Reserve => {
                rem.check(
                    libc::SYS_mmap,
                    &[
                        v.start,
                        len,
                        0,
                        (libc::MAP_PRIVATE
                            | libc::MAP_ANONYMOUS
                            | libc::MAP_FIXED
                            | libc::MAP_NORESERVE) as u64,
                        u64::MAX,
                        0,
                    ],
                    "mmap reserve",
                )?;
                continue;
            }
            Kind::File {
                path,
                offset,
                shared,
                ..
            } => {
                let h = helpers.iter().find(|h| h.0 == *path).unwrap();
                let flags = if *shared {
                    libc::MAP_SHARED
                } else {
                    libc::MAP_PRIVATE
                } | libc::MAP_FIXED;
                let prot = if has_data && !shared {
                    v.prot | libc::PROT_WRITE
                } else {
                    v.prot
                };
                let rc = rem.syscall(
                    libc::SYS_mmap,
                    &[v.start, len, prot as u64, flags as u64, h.2 as u64, *offset],
                )?;
                if rc < 0 {
                    notes.push(format!(
                        "{path}: mmap failed ({}), using anonymous memory",
                        std::io::Error::from_raw_os_error(-rc as i32)
                    ));
                    rem.check(
                        libc::SYS_mmap,
                        &[
                            v.start,
                            len,
                            (v.prot | libc::PROT_WRITE) as u64,
                            (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED) as u64,
                            u64::MAX,
                            0,
                        ],
                        "mmap anon fallback",
                    )?;
                    fixups.push((v.start, len, v.prot));
                } else {
                    stats.files += 1;
                    if prot != v.prot {
                        fixups.push((v.start, len, v.prot));
                    }
                }
            }
            Kind::Anon { shared, stack } => {
                let mut flags = if *shared {
                    libc::MAP_SHARED
                } else {
                    libc::MAP_PRIVATE
                } | libc::MAP_ANONYMOUS
                    | libc::MAP_FIXED;
                if *stack {
                    flags |= libc::MAP_GROWSDOWN;
                }
                let lazy_ok = opts.lazy
                    && !shared
                    && seg
                        .map(|s| s.offset % PAGE == 0 && s.filesz == len)
                        .unwrap_or(false);
                if lazy_ok {
                    let s = seg.unwrap();
                    rem.check(
                        libc::SYS_mmap,
                        &[
                            v.start,
                            len,
                            v.prot as u64,
                            (libc::MAP_PRIVATE | libc::MAP_FIXED) as u64,
                            core_helper.unwrap() as u64,
                            s.offset,
                        ],
                        "mmap core",
                    )?;
                    stats.mapped += len;
                    continue;
                }
                let prot = if has_data {
                    v.prot | libc::PROT_WRITE
                } else {
                    v.prot
                };
                rem.check(
                    libc::SYS_mmap,
                    &[v.start, len, prot as u64, flags as u64, u64::MAX, 0],
                    &format!("mmap anon {:#x}", v.start),
                )?;
                if prot != v.prot {
                    fixups.push((v.start, len, v.prot));
                }
            }
        }
        stats.mapped += len;
    }
    let mem = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/proc/{child}/mem"))?;
    for v in vmas {
        let seg = match v.seg {
            Some(i) => &core.segments[i],
            None => continue,
        };
        if seg.filesz == 0 || matches!(v.kind, Kind::Vdso | Kind::Vvar | Kind::Reserve) {
            continue;
        }
        let data = core.seg_data(seg);
        match &v.kind {
            Kind::File {
                path,
                offset,
                shared,
                ..
            } => {
                if *shared {
                    continue;
                }
                let fh = &file_handles.iter().find(|f| f.0 == *path).unwrap().1;
                let mut cmp = vec![0u8; data.len()];
                let n = fh.read_at(&mut cmp, *offset).unwrap_or(0);
                cmp.truncate(n);
                if *offset == 0
                    && v.prot & libc::PROT_WRITE == 0
                    && data.len() >= 4096
                    && cmp.len() >= 4096
                    && data[..4096] != cmp[..4096]
                {
                    notes.push(format!(
                        "{path} changed on disk since the core was written; the process may crash"
                    ));
                }
                write_runs(&mem, v.start, data, Some(&cmp), &mut stats)?;
            }
            Kind::Anon { shared, .. } => {
                if opts.lazy && !shared && seg.offset % PAGE == 0 && seg.filesz == v.end - v.start {
                    continue;
                }
                write_runs(&mem, v.start, data, None, &mut stats)?;
            }
            _ => {}
        }
    }
    for (s, l, p) in fixups {
        rem.check(libc::SYS_mprotect, &[s, l, p as u64], "mprotect")?;
    }
    let vdso = core.auxv_get(plan::AT_SYSINFO_EHDR).unwrap_or(0);
    if vdso != 0 {
        match our_vdso_delta() {
            Some((delta, size)) => {
                if let Some(theirs) = core.read(vdso, size as usize) {
                    let ours = unsafe {
                        std::slice::from_raw_parts(
                            self_maps().iter().find(|x| x.2 == "[vdso]").unwrap().0 as *const u8,
                            size as usize,
                        )
                    };
                    if theirs != ours {
                        notes.push("vdso differs from this kernel's; time functions may misbehave (core from another kernel?)".into());
                    }
                }
                let rc = rem.syscall(libc::SYS_arch_prctl, &[0x2003, vdso - delta])?;
                let maps =
                    std::fs::read_to_string(format!("/proc/{child}/maps")).unwrap_or_default();
                let placed = maps
                    .lines()
                    .any(|l| l.ends_with("[vdso]") && l.starts_with(&format!("{vdso:x}-")));
                if rc < 0 || !placed {
                    bail!(
                        "could not place the vdso at {vdso:#x} ({}); is the core from this kernel?",
                        if rc < 0 {
                            std::io::Error::from_raw_os_error(-rc as i32).to_string()
                        } else {
                            "kernel chose another address".into()
                        }
                    );
                }
            }
            None => notes.push("this kernel has no vdso; skipped".into()),
        }
    }
    let mut buf = vec![0u8; 104];
    let fields = [
        layout.start_code,
        layout.end_code,
        layout.start_data,
        layout.end_data,
        layout.start_brk,
        layout.brk,
        layout.start_stack,
        layout.arg_start,
        layout.arg_end,
        layout.env_start,
        layout.env_end,
    ];
    for (i, f) in fields.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&f.to_le_bytes());
    }
    let auxv_addr = scratch + 0x200;
    let auxv = &core.auxv_raw[..core.auxv_raw.len().min(0x600)];
    buf[88..96].copy_from_slice(&auxv_addr.to_le_bytes());
    buf[96..100].copy_from_slice(&(auxv.len() as u32).to_le_bytes());
    buf[100..104]
        .copy_from_slice(&(exe_helper.map(|x| x as u32).unwrap_or(u32::MAX)).to_le_bytes());
    ptrace::mem_write(child, scratch, &buf)?;
    ptrace::mem_write(child, auxv_addr, auxv)?;
    let rc = rem.syscall(
        libc::SYS_prctl,
        &[libc::PR_SET_MM as u64, 14, scratch, 104, 0],
    )?;
    if rc < 0 {
        buf[100..104].copy_from_slice(&u32::MAX.to_le_bytes());
        ptrace::mem_write(child, scratch, &buf)?;
        let rc2 = rem.syscall(
            libc::SYS_prctl,
            &[libc::PR_SET_MM as u64, 14, scratch, 104, 0],
        )?;
        if rc2 < 0 {
            notes.push(format!(
                "PR_SET_MM_MAP failed ({}); brk and /proc cmdline not restored",
                std::io::Error::from_raw_os_error(-rc2 as i32)
            ));
        } else {
            notes.push(format!(
                "/proc/{child}/exe could not be set ({})",
                std::io::Error::from_raw_os_error(-rc as i32)
            ));
        }
    }
    let comm = core
        .psinfo
        .as_ref()
        .map(|p| p.fname.clone())
        .unwrap_or_default();
    let set_name = |r: &Remote, name: &str| -> Result<()> {
        if name.is_empty() {
            return Ok(());
        }
        let mut b = name.as_bytes()[..name.len().min(15)].to_vec();
        b.push(0);
        ptrace::mem_write(child, scratch + 0x80, &b)?;
        r.syscall(libc::SYS_prctl, &[libc::PR_SET_NAME as u64, scratch + 0x80])?;
        Ok(())
    };
    let leader_idx = core.leader();
    let mut threads: Vec<(usize, i32, Remote)> = vec![];
    for (i, t) in core.threads.iter().enumerate() {
        if i == leader_idx {
            continue;
        }
        let mut args = [0u8; 88];
        let flags = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM) as u64;
        args[0..8].copy_from_slice(&flags.to_le_bytes());
        let tid_addr = scratch + 0x180;
        if same {
            ptrace::mem_write(child, tid_addr, &t.tid.to_le_bytes())?;
            args[64..72].copy_from_slice(&tid_addr.to_le_bytes());
            args[72..80].copy_from_slice(&1u64.to_le_bytes());
        }
        ptrace::mem_write(child, scratch + 0x100, &args)?;
        let newtid = rem.check(libc::SYS_clone3, &[scratch + 0x100, 88], "clone3 thread")? as i32;
        let st = ptrace::wait_stop(newtid)?;
        let _ = st;
        let r = Remote::new(newtid, tramp)?;
        threads.push((i, newtid, r));
    }
    let rseq = space.module_by_name("libc.so").and_then(|m| {
        let off = m.find_symbol("__rseq_offset")?;
        let size = m.find_symbol("__rseq_size")?;
        let off = core.read_u64(off)? as i64;
        let size = core
            .read(size, 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))?;
        if size == 0 { None } else { Some(off) }
    });
    let mut rseq_fail = None;
    let mut all: Vec<(usize, &Remote)> = vec![(leader_idx, &rem)];
    for (i, _, r) in &threads {
        all.push((*i, r));
    }
    for (i, r) in &all {
        let t = &core.threads[*i];
        let fs = t.regs[reg::FS_BASE];
        let tid_off = [0x2d0u64]
            .into_iter()
            .chain((0..0x800u64).step_by(4))
            .find(|o| {
                core.read(fs + o, 4)
                    .map(|b| i32::from_le_bytes(b.try_into().unwrap()) == t.tid)
                    .unwrap_or(false)
            });
        if let Some(off) = tid_off {
            if r.tid != t.tid {
                ptrace::mem_write(child, fs + off, &r.tid.to_le_bytes())?;
            }
            r.syscall(libc::SYS_set_tid_address, &[fs + off])?;
        }
        if let Some(off) = rseq {
            let area = (t.regs[reg::FS_BASE] as i64 + off) as u64;
            let mut rc = r.syscall(libc::SYS_rseq, &[area, 32, 0, 0x53053053])?;
            if rc == -(libc::EINVAL as i64) {
                rc = r.syscall(libc::SYS_rseq, &[area, 20, 0, 0x53053053])?;
            }
            if rc < 0 {
                rseq_fail = Some(rc);
            }
        }
        let ti = man.and_then(|m| m.threads.iter().find(|x| x.tid == t.tid));
        if let Some(ti) = ti
            && ti.altstack_size > 0
            && ti.altstack_flags & libc::SS_DISABLE == 0
        {
            let mut ss = [0u8; 24];
            ss[0..8].copy_from_slice(&ti.altstack_sp.to_le_bytes());
            ss[16..24].copy_from_slice(&ti.altstack_size.to_le_bytes());
            ptrace::mem_write(child, scratch + 0xc0, &ss)?;
            r.syscall(libc::SYS_sigaltstack, &[scratch + 0xc0, 0])?;
        }
        let name = ti
            .map(|x| x.comm.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| comm.clone());
        set_name(r, &name)?;
    }
    if let Some(rc) = rseq_fail {
        notes.push(format!(
            "rseq re-registration failed ({})",
            std::io::Error::from_raw_os_error(-rc as i32)
        ));
    }
    let mut actions: Vec<(i32, u64, u64, u64, u64)> = vec![];
    if let Some(m) = man {
        for a in &m.sigactions {
            actions.push((a.sig, a.handler, a.flags, a.restorer, a.mask));
        }
        if m.sigactions.is_empty() {
            for s in 1..65 {
                if m.sigign & (1u64 << (s - 1)) != 0 {
                    actions.push((s, 1, 0, 0, 0));
                }
            }
            let caught: Vec<i32> = (1..65)
                .filter(|s| m.sigcgt & (1u64 << (s - 1)) != 0)
                .collect();
            if !caught.is_empty() {
                notes.push(format!("signal handlers for {caught:?} were not captured; those signals use default actions"));
            }
        }
    } else if !opts.keep_sigpipe {
        actions.push((libc::SIGPIPE, 1, 0, 0, 0));
        notes.push(
            "no manifest: SIGPIPE set to ignored (use --keep-sigpipe to leave it default)".into(),
        );
    }
    for (sig, h, f, rs, mk) in actions {
        if sig == libc::SIGKILL || sig == libc::SIGSTOP {
            continue;
        }
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&h.to_le_bytes());
        b[8..16].copy_from_slice(&f.to_le_bytes());
        b[16..24].copy_from_slice(&rs.to_le_bytes());
        b[24..32].copy_from_slice(&mk.to_le_bytes());
        ptrace::mem_write(child, scratch + 0xe0, &b)?;
        rem.syscall(libc::SYS_rt_sigaction, &[sig as u64, scratch + 0xe0, 0, 8])?;
    }
    if let Some(m) = man {
        for rl in &m.rlimits {
            let lim = libc::rlimit64 {
                rlim_cur: rl.soft,
                rlim_max: rl.hard,
            };
            unsafe { libc::prlimit64(child, rl.resource as u32, &lim, std::ptr::null_mut()) };
        }
    } else {
        let mut lim = libc::rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe {
            libc::prlimit64(0, libc::RLIMIT_NOFILE, std::ptr::null(), &mut lim);
            libc::prlimit64(child, libc::RLIMIT_NOFILE, &lim, std::ptr::null_mut());
        }
    }
    let (uid, gid) = match man {
        Some(m) => (m.uid, m.gid),
        None => core
            .psinfo
            .as_ref()
            .map(|p| (p.uid, p.gid))
            .unwrap_or((0, 0)),
    };
    let me = unsafe { libc::getuid() };
    if me == 0 && (uid != 0 || gid != 0) {
        rem.syscall(libc::SYS_setgroups, &[0, 0])?;
        rem.check(
            libc::SYS_setresgid,
            &[gid as u64, gid as u64, gid as u64],
            "setresgid",
        )?;
        rem.check(
            libc::SYS_setresuid,
            &[uid as u64, uid as u64, uid as u64],
            "setresuid",
        )?;
        rem.syscall(libc::SYS_prctl, &[libc::PR_SET_DUMPABLE as u64, 1])?;
    }
    rem.syscall(
        libc::SYS_close_range,
        &[helper_lo as u64, u32::MAX as u64, 0],
    )?;
    for (i, r) in &all {
        if *i == leader_idx {
            continue;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&resumes[*i].sigmask.to_le_bytes());
        ptrace::mem_write(child, scratch + 0xd0, &b)?;
        r.syscall(
            libc::SYS_rt_sigprocmask,
            &[libc::SIG_SETMASK as u64, scratch + 0xd0, 0, 8],
        )?;
    }
    ptrace::mem_write(
        child,
        scratch + 0xd0,
        &resumes[leader_idx].sigmask.to_le_bytes(),
    )?;
    rem.syscall(
        libc::SYS_rt_sigprocmask,
        &[libc::SIG_SETMASK as u64, scratch + 0xd0, 0, 8],
    )?;
    rem.check(libc::SYS_munmap, &[tramp, PAGE], "munmap trampoline")?;
    let finish = |tid: i32, base: &[u64; 27], idx: usize| -> Result<()> {
        let t = &core.threads[idx];
        let mut r = resumes[idx].regs;
        for s in [reg::CS, reg::SS, reg::DS, reg::ES, reg::FS, reg::GS] {
            r[s] = base[s];
        }
        r[reg::EFLAGS] = (r[reg::EFLAGS] & 0xcd5) | 0x202;
        let mut fpu_done = false;
        if let Some(x) = &t.xstate
            && ptrace::setregset(tid, NT_X86_XSTATE, x).is_ok()
        {
            fpu_done = true;
        }
        if !fpu_done && let Some(f) = &t.fpregs {
            ptrace::setregset(tid, NT_PRFPREG, f)?;
        }
        ptrace::setregs(tid, &r)?;
        Ok(())
    };
    for (i, tid, r) in &threads {
        finish(*tid, &r.base, *i)?;
    }
    finish(child, &rem.base, leader_idx)?;
    for (_, tid, _) in &threads {
        ptrace::detach(*tid, 0)?;
    }
    ptrace::detach(child, 0)?;
    Ok(stats)
}
