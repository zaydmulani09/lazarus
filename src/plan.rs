use crate::core::{Core, PF_R, PF_W, PF_X, Segment, reg};
use crate::manifest::Manifest;
use crate::modules::Space;
use anyhow::{Result, bail};

pub const AT_SYSINFO_EHDR: u64 = 33;
pub const AT_ENTRY: u64 = 9;

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    File {
        path: String,
        offset: u64,
        shared: bool,
        writable: bool,
    },
    Anon {
        shared: bool,
        stack: bool,
    },
    Vdso,
    Vvar,
    Reserve,
}

#[derive(Clone, Debug)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: i32,
    pub kind: Kind,
    pub seg: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Auto,
    InPlace,
    Unwind,
}

#[derive(Clone, Debug)]
pub struct Resume {
    pub regs: [u64; 27],
    pub sigmask: u64,
    pub how: String,
}

#[derive(Default, Debug, Clone)]
pub struct MmLayout {
    pub start_code: u64,
    pub end_code: u64,
    pub start_data: u64,
    pub end_data: u64,
    pub start_brk: u64,
    pub brk: u64,
    pub start_stack: u64,
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
    pub exe: String,
}

fn prot_of(flags: u32) -> i32 {
    let mut p = 0;
    if flags & PF_R != 0 {
        p |= libc::PROT_READ;
    }
    if flags & PF_W != 0 {
        p |= libc::PROT_WRITE;
    }
    if flags & PF_X != 0 {
        p |= libc::PROT_EXEC;
    }
    p
}

fn perms_prot(perms: &str) -> i32 {
    let b = perms.as_bytes();
    let mut p = 0;
    if b.first() == Some(&b'r') {
        p |= libc::PROT_READ;
    }
    if b.get(1) == Some(&b'w') {
        p |= libc::PROT_WRITE;
    }
    if b.get(2) == Some(&b'x') {
        p |= libc::PROT_EXEC;
    }
    p
}

pub fn vvar_size() -> u64 {
    let s = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let mut vdso = 0;
    let mut vvar = u64::MAX;
    for l in s.lines() {
        let range = l.split_whitespace().next().unwrap_or("");
        let start = range
            .split('-')
            .next()
            .and_then(|a| u64::from_str_radix(a, 16).ok())
            .unwrap_or(0);
        if l.ends_with("[vdso]") {
            vdso = start;
        } else if l.contains("[vvar") {
            vvar = vvar.min(start);
        }
    }
    if vdso != 0 && vvar < vdso {
        vdso - vvar
    } else {
        0x4000
    }
}

pub fn vmas(core: &Core, space: &Space, man: Option<&Manifest>) -> Vec<Vma> {
    let vdso = core.auxv_get(AT_SYSINFO_EHDR).unwrap_or(0);
    let vvar_start = vdso.saturating_sub(vvar_size());
    let leader = &core.threads[core.leader()];
    let rsp = leader.regs[reg::RSP];
    let mut out: Vec<Vma> = vec![];
    for (i, s) in core.segments.iter().enumerate() {
        if s.vaddr >= 0x8000_0000_0000 || s.memsz == 0 {
            continue;
        }
        let start = s.vaddr;
        let end = s.vaddr + s.memsz;
        let mapping = man.and_then(|m| m.mapping_at(start));
        let label = mapping.map(|m| m.path.clone()).unwrap_or_default();
        let shared = mapping
            .map(|m| m.perms.as_bytes().get(3) == Some(&b's'))
            .unwrap_or(false);
        let mut prot = prot_of(s.flags);
        if let Some(m) = mapping {
            prot = perms_prot(&m.perms);
        }
        let kind = if start == vdso || label == "[vdso]" {
            Kind::Vdso
        } else if label.starts_with("[vvar") {
            Kind::Vvar
        } else if let Some(f) = core.files.iter().find(|f| f.start == start) {
            let gone = f.path.ends_with(" (deleted)")
                || f.path.starts_with("/dev/zero")
                || f.path.starts_with("/SYSV");
            if gone || std::fs::metadata(&f.path).is_err() {
                Kind::Anon {
                    shared: shared
                        || f.path.starts_with("/dev/zero")
                        || f.path.starts_with("/SYSV"),
                    stack: false,
                }
            } else {
                Kind::File {
                    path: f.path.clone(),
                    offset: f.offset,
                    shared,
                    writable: prot & libc::PROT_WRITE != 0,
                }
            }
        } else if vdso != 0
            && start >= vvar_start
            && end <= vdso
            && label.is_empty()
            && prot & libc::PROT_WRITE == 0
        {
            Kind::Vvar
        } else {
            Kind::Anon {
                shared,
                stack: rsp >= start && rsp < end || label == "[stack]",
            }
        };
        out.push(Vma {
            start,
            end,
            prot,
            kind,
            seg: Some(i),
        });
    }
    for f in &core.files {
        if !out.iter().any(|v| v.start < f.end && f.start < v.end) && f.start < 0x8000_0000_0000 {
            let mapping = man.and_then(|m| m.mapping_at(f.start));
            let prot = match mapping {
                Some(m) => perms_prot(&m.perms),
                None => match space.module_by_path(&f.path) {
                    Some(m) => m.prot_for_offset(f.offset).unwrap_or(libc::PROT_READ),
                    None => libc::PROT_READ,
                },
            };
            let shared = mapping
                .map(|m| m.perms.as_bytes().get(3) == Some(&b's'))
                .unwrap_or(false);
            let kind = if std::fs::metadata(&f.path).is_ok() && !f.path.ends_with(" (deleted)") {
                Kind::File {
                    path: f.path.clone(),
                    offset: f.offset,
                    shared,
                    writable: prot & libc::PROT_WRITE != 0,
                }
            } else {
                Kind::Reserve
            };
            out.push(Vma {
                start: f.start,
                end: f.end,
                prot,
                kind,
                seg: None,
            });
        }
    }
    if let Some(m) = man {
        for mp in &m.maps {
            if mp.start >= 0x8000_0000_0000
                || out.iter().any(|v| v.start < mp.end && mp.start < v.end)
            {
                continue;
            }
            if mp.path.starts_with("[vvar") || mp.path == "[vdso]" || mp.path == "[vsyscall]" {
                continue;
            }
            out.push(Vma {
                start: mp.start,
                end: mp.end,
                prot: 0,
                kind: Kind::Reserve,
                seg: None,
            });
        }
    }
    out.sort_by_key(|v| v.start);
    out
}

pub fn layout(core: &Core, space: &Space, man: Option<&Manifest>, vmas: &[Vma]) -> MmLayout {
    let mut l = MmLayout::default();
    let entry = core.auxv_get(AT_ENTRY).unwrap_or(0);
    let exe = core
        .file_at(entry)
        .map(|f| f.path.clone())
        .or_else(|| man.map(|m| m.exe.clone()))
        .unwrap_or_default();
    l.exe = exe.clone();
    let exe_vmas: Vec<&Vma> = vmas
        .iter()
        .filter(|v| matches!(&v.kind, Kind::File { path, .. } if *path == exe))
        .collect();
    for v in &exe_vmas {
        if v.prot & libc::PROT_EXEC != 0 {
            if l.start_code == 0 || v.start < l.start_code {
                l.start_code = v.start;
            }
            l.end_code = l.end_code.max(v.end);
        }
    }
    for v in &exe_vmas {
        if v.prot & libc::PROT_WRITE != 0 {
            if l.start_data == 0 || v.start < l.start_data {
                l.start_data = v.start;
            }
            l.end_data = l.end_data.max(v.end);
        }
    }
    if l.start_data == 0 {
        l.start_data = exe_vmas.iter().map(|v| v.end).max().unwrap_or(l.end_code);
        l.end_data = l.start_data;
    }
    let mut brk = man.map(|m| m.brk).unwrap_or(0);
    let mut start_brk = man.map(|m| m.start_brk).unwrap_or(0);
    if brk == 0
        && let Some(libc_mod) = space.module_by_name("libc.so")
        && let Some(sym) = libc_mod.find_symbol("__curbrk")
    {
        brk = core.read_u64(sym).unwrap_or(0);
    }
    if start_brk == 0 && brk != 0 {
        let page = (brk + 0xfff) & !0xfff;
        start_brk = vmas
            .iter()
            .find(|v| matches!(v.kind, Kind::Anon { .. }) && v.end == page && v.start >= l.end_data)
            .map(|v| v.start)
            .unwrap_or(brk);
    }
    if brk == 0 || brk < l.end_data {
        let after = exe_vmas.iter().map(|v| v.end).max().unwrap_or(l.end_data);
        let after = vmas
            .iter()
            .filter(|v| v.start == after && matches!(v.kind, Kind::Anon { .. }))
            .map(|v| v.end)
            .next()
            .unwrap_or(after);
        brk = after;
        start_brk = after;
    }
    l.start_brk = start_brk;
    l.brk = brk;
    let leader = &core.threads[core.leader()];
    l.start_stack = leader.regs[reg::RSP];
    if let Some(stack) = vmas
        .iter()
        .find(|v| matches!(v.kind, Kind::Anon { stack: true, .. }))
        && !core.auxv_raw.is_empty()
    {
        let needle = &core.auxv_raw[..core.auxv_raw.len().min(64)];
        if let Some(seg) = stack.seg {
            let data = core.seg_data(&core.segments[seg]);
            if let Some(pos) = data.windows(needle.len()).rposition(|w| w == needle) {
                let auxv_addr = stack.start + pos as u64;
                let rd = |a: u64| core.read_u64(a).unwrap_or(0);
                let mut p = auxv_addr - 16;
                let mut envp = vec![];
                while p > stack.start && rd(p) != 0 {
                    envp.push(rd(p));
                    p -= 8;
                }
                envp.reverse();
                p -= 8;
                let mut argv = vec![];
                while p > stack.start && rd(p) != 0 && rd(p) != argv.len() as u64 {
                    argv.push(rd(p));
                    p -= 8;
                }
                argv.reverse();
                if !argv.is_empty() && rd(p) == argv.len() as u64 {
                    l.start_stack = p;
                    let strend = |a: u64| {
                        let mut e = a;
                        while let Some(b) = core.read(e, 1) {
                            if b[0] == 0 {
                                break;
                            }
                            e += 1;
                        }
                        e + 1
                    };
                    l.arg_start = argv[0];
                    l.arg_end = strend(*argv.last().unwrap());
                    if !envp.is_empty() {
                        l.env_start = envp[0];
                        l.env_end = strend(*envp.last().unwrap());
                    }
                }
            }
        }
    }
    if let Some(stack) = vmas
        .iter()
        .find(|v| matches!(v.kind, Kind::Anon { stack: true, .. }))
    {
        let inside = |a: u64| a >= stack.start && a <= stack.end;
        if !inside(l.env_start) || !inside(l.env_end) || l.env_end < l.env_start {
            l.env_start = 0;
            l.env_end = 0;
        }
        if !inside(l.arg_start) {
            l.arg_start = 0;
            l.arg_end = 0;
        } else if !inside(l.arg_end)
            || l.arg_end < l.arg_start
            || (l.env_start != 0 && l.arg_end > l.env_start)
        {
            l.arg_end = if l.env_start > l.arg_start {
                l.env_start
            } else {
                l.arg_start
            };
        }
    }
    if l.arg_start == 0 {
        l.arg_start = l.start_stack;
        l.arg_end = l.start_stack;
    }
    if l.env_start == 0 {
        l.env_start = l.arg_end;
        l.env_end = l.arg_end;
    }
    l
}

const RESTART: [i64; 4] = [-512, -513, -514, -516];

pub fn is_fault(signo: i32, code: i32) -> bool {
    matches!(
        signo,
        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE
    ) && code > 0
        || signo == libc::SIGABRT && code != 0
}

fn restart_syscall(regs: &mut [u64; 27]) -> String {
    let orig = regs[reg::ORIG_RAX] as i64;
    let rax = regs[reg::RAX] as i64;
    if orig == 219 {
        regs[reg::RAX] = (-(libc::EINTR as i64)) as u64;
        regs[reg::ORIG_RAX] = u64::MAX;
        return "interrupted restart_syscall, returning EINTR".into();
    }
    if orig >= 0 && (RESTART.contains(&rax) || rax == -(libc::EINTR as i64)) {
        regs[reg::RAX] = orig as u64;
        regs[reg::RIP] -= 2;
        regs[reg::ORIG_RAX] = u64::MAX;
        return format!("restarting syscall {} ({})", orig, syscall_name(orig));
    }
    regs[reg::ORIG_RAX] = u64::MAX;
    if orig >= 0 {
        format!(
            "returning from syscall {} ({}) with {}",
            orig,
            syscall_name(orig),
            rax
        )
    } else {
        "continuing at the interrupted instruction".into()
    }
}

pub fn syscall_name(nr: i64) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        7 => "poll",
        23 => "select",
        35 => "nanosleep",
        43 => "accept",
        45 => "recvfrom",
        61 => "wait4",
        62 => "kill",
        200 => "tkill",
        202 => "futex",
        219 => "restart_syscall",
        230 => "clock_nanosleep",
        232 => "epoll_wait",
        234 => "tgkill",
        270 => "pselect6",
        271 => "ppoll",
        281 => "epoll_pwait",
        288 => "accept4",
        441 => "epoll_pwait2",
        _ => "?",
    }
}

pub fn resume_for(
    core: &Core,
    space: &Space,
    idx: usize,
    mode: Mode,
    retval: u64,
    man_mask: Option<u64>,
) -> Result<Resume> {
    let t = &core.threads[idx];
    let crashing = idx == 0;
    let mut regs = t.regs;
    let frames_needed = crashing && mode != Mode::InPlace;
    let mut fault: Option<(usize, String)> = None;
    let frames = if frames_needed {
        space.unwind(&t.regs, 256)
    } else {
        vec![]
    };
    if frames_needed {
        for (i, f) in frames.iter().enumerate() {
            if let Some(s) = &f.signal
                && is_fault(s.signo, s.code)
            {
                fault = Some((
                    i,
                    format!("signal {} (code {}) caught by a handler", s.signo, s.code),
                ));
            }
        }
        if fault.is_none()
            && let Some(si) = &core.siginfo
            && is_fault(si.signo, si.code)
        {
            fault = Some((0, format!("signal {} (code {})", si.signo, si.code)));
        }
    }
    let use_unwind = match mode {
        Mode::Unwind => true,
        Mode::InPlace => false,
        Mode::Auto => crashing && fault.is_some(),
    };
    if !use_unwind {
        let how = restart_syscall(&mut regs);
        return Ok(Resume {
            regs,
            sigmask: t.sighold,
            how,
        });
    }
    let from = fault.as_ref().map(|f| f.0).unwrap_or(0);
    let mut chosen = None;
    for (k, fr) in frames.iter().enumerate().skip(from + 1) {
        if fr.signal.is_some() {
            continue;
        }
        if space.reaches_blocking(fr.pc - 1, 2) {
            chosen = Some(k);
            break;
        }
    }
    let k = match chosen {
        Some(k) => k,
        None => bail!(
            "could not find an event loop frame above the crash (looked at {} frames); try --resume inplace",
            frames.len()
        ),
    };
    let f = &frames[k];
    let dw = [
        reg::RAX,
        reg::RDX,
        reg::RCX,
        reg::RBX,
        reg::RSI,
        reg::RDI,
        reg::RBP,
        reg::RSP,
        reg::R8,
        reg::R9,
        reg::R10,
        reg::R11,
        reg::R12,
        reg::R13,
        reg::R14,
        reg::R15,
    ];
    for (i, slot) in dw.iter().enumerate() {
        regs[*slot] = f.regs[i].unwrap_or(0);
    }
    for r in [3usize, 6, 7, 12, 13, 14, 15] {
        if f.regs[r].is_none() {
            bail!("unwinding lost callee-saved register {r} at frame {k}");
        }
    }
    regs[reg::RIP] = f.pc;
    regs[reg::RAX] = retval;
    regs[reg::RDX] = 0;
    regs[reg::ORIG_RAX] = u64::MAX;
    let mut mask = None;
    for fr in frames[..k].iter().rev() {
        if let Some(s) = &fr.signal {
            mask = Some(s.mask);
            break;
        }
    }
    let sigmask = mask.or(man_mask).unwrap_or(0);
    let why = fault.map(|f| f.1).unwrap_or_else(|| "forced".into());
    let how = format!(
        "{why}: dropped {} frames, returning {} from {} into {}",
        k,
        retval as i64,
        space.symbolize(frames[k - 1].pc),
        space.symbolize(f.pc)
    );
    Ok(Resume { regs, sigmask, how })
}

pub fn backtrace(space: &Space, regs: &[u64; 27]) -> Vec<String> {
    space
        .unwind(regs, 64)
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let sig = f
                .signal
                .as_ref()
                .map(|s| format!("  <signal {} code {}>", s.signo, s.code))
                .unwrap_or_default();
            format!("#{i:<2} {:#014x} {}{sig}", f.pc, space.symbolize(f.pc))
        })
        .collect()
}

pub fn lost_threads(core: &Core) -> Vec<String> {
    let mut out = vec![];
    for t in &core.threads {
        let fs = t.regs[reg::FS_BASE];
        if fs == 0 {
            continue;
        }
        let tcb = match core.read_u64(fs) {
            Some(v) => v,
            None => continue,
        };
        if tcb == fs {
            continue;
        }
        let seg = core
            .segments
            .iter()
            .find(|s| fs >= s.vaddr && fs < s.vaddr + s.memsz);
        let zero = |s: &Segment| core.seg_data(s).iter().all(|b| *b == 0);
        let what = match seg {
            Some(s) if zero(s) => format!(
                "the whole mapping {:#x}-{:#x} that holds its stack and TLS is zero in the core",
                s.vaddr,
                s.vaddr + s.memsz
            ),
            _ => format!("its TLS block at {fs:#x} does not point to itself"),
        };
        out.push(format!("thread {}: {what}", t.tid));
    }
    out
}
