use anyhow::{Result, bail};
use std::io::Error;

pub type Regs = [u64; 27];

fn err(what: &str) -> anyhow::Error {
    anyhow::anyhow!("{what}: {}", Error::last_os_error())
}

pub fn getregs(tid: i32) -> Result<Regs> {
    let mut r: Regs = [0; 27];
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid, 0, r.as_mut_ptr()) };
    if rc < 0 {
        return Err(err("PTRACE_GETREGS"));
    }
    Ok(r)
}

pub fn setregs(tid: i32, r: &Regs) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid, 0, r.as_ptr()) };
    if rc < 0 {
        return Err(err("PTRACE_SETREGS"));
    }
    Ok(())
}

pub fn getregset(tid: i32, kind: u32, size: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; size];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: size };
    let rc = unsafe { libc::ptrace(libc::PTRACE_GETREGSET, tid, kind as usize, &mut iov) };
    if rc < 0 {
        return Err(err("PTRACE_GETREGSET"));
    }
    buf.truncate(iov.iov_len);
    Ok(buf)
}

pub fn setregset(tid: i32, kind: u32, data: &[u8]) -> Result<()> {
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: data.len() };
    let rc = unsafe { libc::ptrace(libc::PTRACE_SETREGSET, tid, kind as usize, &mut iov) };
    if rc < 0 {
        return Err(err("PTRACE_SETREGSET"));
    }
    Ok(())
}

pub fn setoptions(tid: i32, opts: i32) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, tid, 0, opts as usize) };
    if rc < 0 {
        return Err(err("PTRACE_SETOPTIONS"));
    }
    Ok(())
}

pub fn seize(tid: i32) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_SEIZE, tid, 0, 0) };
    if rc < 0 {
        return Err(err(&format!("PTRACE_SEIZE {tid}")));
    }
    Ok(())
}

pub fn interrupt(tid: i32) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0) };
    if rc < 0 {
        return Err(err("PTRACE_INTERRUPT"));
    }
    Ok(())
}

pub fn detach(tid: i32, sig: i32) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_DETACH, tid, 0, sig as usize) };
    if rc < 0 {
        return Err(err("PTRACE_DETACH"));
    }
    Ok(())
}

pub fn cont(tid: i32, sig: i32) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_CONT, tid, 0, sig as usize) };
    if rc < 0 {
        return Err(err("PTRACE_CONT"));
    }
    Ok(())
}

pub fn singlestep(tid: i32) -> Result<()> {
    let rc = unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, tid, 0, 0) };
    if rc < 0 {
        return Err(err("PTRACE_SINGLESTEP"));
    }
    Ok(())
}

pub fn wait(tid: i32) -> Result<i32> {
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(tid, &mut status, libc::__WALL) };
        if rc < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err(&format!("waitpid {tid}")));
        }
        return Ok(status);
    }
}

pub fn wait_stop(tid: i32) -> Result<i32> {
    let st = wait(tid)?;
    if libc::WIFEXITED(st) {
        bail!("thread {tid} exited with status {}", libc::WEXITSTATUS(st));
    }
    if libc::WIFSIGNALED(st) {
        bail!("thread {tid} was killed by signal {}", libc::WTERMSIG(st));
    }
    Ok(st)
}

pub struct Remote {
    pub tid: i32,
    pub gadget: u64,
    pub base: Regs,
}

impl Remote {
    pub fn new(tid: i32, gadget: u64) -> Result<Remote> {
        let base = getregs(tid)?;
        Ok(Remote { tid, gadget, base })
    }

    pub fn syscall(&self, nr: i64, args: &[u64]) -> Result<i64> {
        let mut r = self.base;
        r[crate::core::reg::RIP] = self.gadget;
        r[crate::core::reg::RAX] = nr as u64;
        r[crate::core::reg::ORIG_RAX] = u64::MAX;
        let slots = [
            crate::core::reg::RDI,
            crate::core::reg::RSI,
            crate::core::reg::RDX,
            crate::core::reg::R10,
            crate::core::reg::R8,
            crate::core::reg::R9,
        ];
        for (i, a) in args.iter().enumerate() {
            r[slots[i]] = *a;
        }
        if std::env::var("LAZARUS_TRACE").is_ok() { eprintln!("rsys {} {:x?}", nr, args); }
        setregs(self.tid, &r)?;
        loop {
            singlestep(self.tid)?;
            let st = wait_stop(self.tid)?;
            let sig = libc::WSTOPSIG(st);
            let event = st >> 16;
            if event != 0 {
                continue;
            }
            if sig == libc::SIGTRAP {
                break;
            }
            if sig == libc::SIGSTOP {
                let now = getregs(self.tid)?;
                if now[crate::core::reg::RIP] == self.gadget {
                    continue;
                }
                break;
            }
            bail!("remote syscall {nr} in {} stopped by signal {sig}", self.tid);
        }
        let out = getregs(self.tid)?;
        Ok(out[crate::core::reg::RAX] as i64)
    }

    pub fn check(&self, nr: i64, args: &[u64], what: &str) -> Result<i64> {
        let rc = self.syscall(nr, args)?;
        if rc < 0 && rc > -4096 {
            bail!("{what}: {}", Error::from_raw_os_error(-rc as i32));
        }
        Ok(rc)
    }
}

pub fn mem_write(pid: i32, addr: u64, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new().read(true).write(true).open(format!("/proc/{pid}/mem"))?;
    let mut off = 0usize;
    while off < data.len() {
        let n = f.write_at(&data[off..], addr + off as u64)?;
        if n == 0 {
            bail!("short write to /proc/{pid}/mem at {:#x}", addr + off as u64);
        }
        off += n;
    }
    Ok(())
}

pub fn mem_read(pid: i32, addr: u64, len: usize) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(format!("/proc/{pid}/mem"))?;
    let mut buf = vec![0u8; len];
    let mut off = 0;
    while off < len {
        let n = f.read_at(&mut buf[off..], addr + off as u64)?;
        if n == 0 {
            bail!("short read from /proc/{pid}/mem at {:#x}", addr + off as u64);
        }
        off += n;
    }
    Ok(buf)
}
