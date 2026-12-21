use crate::core::{Core, reg};
use crate::modules::Space;
use crate::plan;
use anyhow::Result;

pub fn inspect(path: &str, mode: plan::Mode) -> Result<()> {
    let core = Core::open(path)?;
    let space = Space::new(&core);
    let ps = core.psinfo.clone().unwrap_or_default();
    println!("core:     {path}");
    println!(
        "process:  pid {} ({}) uid {} gid {}",
        core.pid(),
        ps.fname,
        ps.uid,
        ps.gid
    );
    println!("command:  {}", ps.psargs.trim());
    if let Some(si) = &core.siginfo {
        println!(
            "signal:   {} code {} addr {:#x}",
            si.signo, si.code, si.addr
        );
    }
    let dumped: u64 = core.segments.iter().map(|s| s.filesz).sum();
    let total: u64 = core
        .segments
        .iter()
        .filter(|s| s.vaddr < 0x8000_0000_0000)
        .map(|s| s.memsz)
        .sum();
    println!(
        "memory:   {} segments, {:.1} MiB mapped, {:.1} MiB in core, {} mapped files",
        core.segments.len(),
        total as f64 / 1048576.0,
        dumped as f64 / 1048576.0,
        core.files.len()
    );
    for l in plan::lost_threads(&core) {
        println!("lost:     {l}");
    }
    if !core.threads.iter().any(|t| t.tid == core.pid()) {
        println!(
            "warning:  no thread with tid {} in the core: the main thread exited before the dump",
            core.pid()
        );
    }
    for (i, t) in core.threads.iter().enumerate() {
        println!();
        let r = &t.regs;
        let sys = r[reg::ORIG_RAX] as i64;
        let insys = if sys >= 0 {
            format!(
                " in syscall {} ({}) rax={}",
                sys,
                plan::syscall_name(sys),
                r[reg::RAX] as i64
            )
        } else {
            String::new()
        };
        println!(
            "thread {} rip {:#x} rsp {:#x}{insys}",
            t.tid,
            r[reg::RIP],
            r[reg::RSP]
        );
        for line in plan::backtrace(&space, r) {
            println!("  {line}");
        }
        let mmask = None;
        match plan::resume_for(&core, &space, i, mode, 0, mmask) {
            Ok(res) => println!("  resume: {}", res.how),
            Err(e) => println!("  resume: impossible: {e:#}"),
        }
    }
    Ok(())
}
