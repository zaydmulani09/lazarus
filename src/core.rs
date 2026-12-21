use anyhow::{Context, Result, bail};
use std::fs::File;
use std::os::fd::AsRawFd;

pub const NT_PRSTATUS: u32 = 1;
pub const NT_PRFPREG: u32 = 2;
pub const NT_PRPSINFO: u32 = 3;
pub const NT_AUXV: u32 = 6;
pub const NT_X86_XSTATE: u32 = 0x202;
pub const NT_SIGINFO: u32 = 0x53494749;
pub const NT_FILE: u32 = 0x46494c45;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Clone, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub filesz: u64,
    pub offset: u64,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct FileMap {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub path: String,
}

#[derive(Clone, Debug, Default)]
pub struct Thread {
    pub tid: i32,
    pub signo: i32,
    pub cursig: i16,
    pub sigpend: u64,
    pub sighold: u64,
    pub regs: [u64; 27],
    pub fpregs: Option<Vec<u8>>,
    pub xstate: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub struct PsInfo {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    pub ppid: i32,
    pub fname: String,
    pub psargs: String,
}

#[derive(Clone, Debug, Default)]
pub struct SigInfo {
    pub signo: i32,
    pub errno: i32,
    pub code: i32,
    pub addr: u64,
    pub pid: i32,
}

pub struct Core {
    pub path: String,
    map: *const u8,
    len: usize,
    pub segments: Vec<Segment>,
    pub threads: Vec<Thread>,
    pub psinfo: Option<PsInfo>,
    pub siginfo: Option<SigInfo>,
    pub auxv: Vec<(u64, u64)>,
    pub auxv_raw: Vec<u8>,
    pub files: Vec<FileMap>,
}

unsafe impl Send for Core {}
unsafe impl Sync for Core {}

impl Drop for Core {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.map as *mut _, self.len);
        }
    }
}

pub mod reg {
    pub const R15: usize = 0;
    pub const R14: usize = 1;
    pub const R13: usize = 2;
    pub const R12: usize = 3;
    pub const RBP: usize = 4;
    pub const RBX: usize = 5;
    pub const R11: usize = 6;
    pub const R10: usize = 7;
    pub const R9: usize = 8;
    pub const R8: usize = 9;
    pub const RAX: usize = 10;
    pub const RCX: usize = 11;
    pub const RDX: usize = 12;
    pub const RSI: usize = 13;
    pub const RDI: usize = 14;
    pub const ORIG_RAX: usize = 15;
    pub const RIP: usize = 16;
    pub const CS: usize = 17;
    pub const EFLAGS: usize = 18;
    pub const RSP: usize = 19;
    pub const SS: usize = 20;
    pub const FS_BASE: usize = 21;
    pub const GS_BASE: usize = 22;
    pub const DS: usize = 23;
    pub const ES: usize = 24;
    pub const FS: usize = 25;
    pub const GS: usize = 26;
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

impl Core {
    pub fn open(path: &str) -> Result<Core> {
        let f = File::open(path).with_context(|| format!("open {path}"))?;
        let len = f.metadata()?.len() as usize;
        if len < 64 {
            bail!("{path}: too small to be an ELF core");
        }
        let map = unsafe {
            libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_PRIVATE, f.as_raw_fd(), 0)
        };
        if map == libc::MAP_FAILED {
            bail!("mmap {path}: {}", std::io::Error::last_os_error());
        }
        let mut core = Core {
            path: path.to_string(),
            map: map as *const u8,
            len,
            segments: vec![],
            threads: vec![],
            psinfo: None,
            siginfo: None,
            auxv: vec![],
            auxv_raw: vec![],
            files: vec![],
        };
        core.parse()?;
        Ok(core)
    }

    pub fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.map, self.len) }
    }

    fn parse(&mut self) -> Result<()> {
        let b = self.bytes();
        if &b[0..4] != b"\x7fELF" || b[4] != 2 || b[5] != 1 {
            bail!("{}: not a 64-bit little endian ELF file", self.path);
        }
        if u16_at(b, 16) != 4 {
            bail!("{}: ELF type is not ET_CORE", self.path);
        }
        if u16_at(b, 18) != 62 {
            bail!("{}: not an x86_64 core", self.path);
        }
        let phoff = u64_at(b, 32) as usize;
        let phentsize = u16_at(b, 54) as usize;
        let mut phnum = u16_at(b, 56) as usize;
        if phnum == 0xffff {
            let shoff = u64_at(b, 40) as usize;
            phnum = u32_at(b, shoff + 44) as usize;
        }
        let mut notes = vec![];
        let mut segs = vec![];
        for i in 0..phnum {
            let o = phoff + i * phentsize;
            let ptype = u32_at(b, o);
            let flags = u32_at(b, o + 4);
            let offset = u64_at(b, o + 8);
            let vaddr = u64_at(b, o + 16);
            let filesz = u64_at(b, o + 32);
            let memsz = u64_at(b, o + 40);
            match ptype {
                1 => {
                    let avail = (self.len as u64).saturating_sub(offset);
                    segs.push(Segment { vaddr, memsz, filesz: filesz.min(avail), offset, flags })
                }
                4 => notes.push((offset as usize, filesz as usize)),
                _ => {}
            }
        }
        self.segments = segs;
        for (off, sz) in notes {
            self.parse_notes(off, sz)?;
        }
        if self.threads.is_empty() {
            bail!("{}: core has no NT_PRSTATUS note", self.path);
        }
        Ok(())
    }

    fn parse_notes(&mut self, off: usize, size: usize) -> Result<()> {
        let all = unsafe { std::slice::from_raw_parts(self.map, self.len) };
        let end = (off + size).min(all.len());
        let mut p = off;
        while p + 12 <= end {
            let namesz = u32_at(all, p) as usize;
            let descsz = u32_at(all, p + 4) as usize;
            let ntype = u32_at(all, p + 8);
            let name_off = p + 12;
            let desc_off = name_off + ((namesz + 3) & !3);
            if desc_off + descsz > end {
                break;
            }
            let desc = &all[desc_off..desc_off + descsz];
            let name = cstr(&all[name_off..name_off + namesz]);
            p = desc_off + ((descsz + 3) & !3);
            match (name.as_str(), ntype) {
                ("CORE", NT_PRSTATUS) if descsz >= 328 => {
                    let mut t = Thread {
                        signo: u32_at(desc, 0) as i32,
                        cursig: u16_at(desc, 12) as i16,
                        sigpend: u64_at(desc, 16),
                        sighold: u64_at(desc, 24),
                        tid: u32_at(desc, 32) as i32,
                        ..Default::default()
                    };
                    for i in 0..27 {
                        t.regs[i] = u64_at(desc, 112 + i * 8);
                    }
                    self.threads.push(t);
                }
                ("CORE", NT_PRFPREG) => {
                    if let Some(t) = self.threads.last_mut() {
                        t.fpregs = Some(desc.to_vec());
                    }
                }
                ("LINUX", NT_X86_XSTATE) => {
                    if let Some(t) = self.threads.last_mut() {
                        t.xstate = Some(desc.to_vec());
                    }
                }
                ("CORE", NT_PRPSINFO) if descsz >= 136 => {
                    self.psinfo = Some(PsInfo {
                        uid: u32_at(desc, 16),
                        gid: u32_at(desc, 20),
                        pid: u32_at(desc, 24) as i32,
                        ppid: u32_at(desc, 28) as i32,
                        fname: cstr(&desc[40..56]),
                        psargs: cstr(&desc[56..136]),
                    });
                }
                ("CORE", NT_SIGINFO) if descsz >= 24 => {
                    self.siginfo = Some(SigInfo {
                        signo: u32_at(desc, 0) as i32,
                        errno: u32_at(desc, 4) as i32,
                        code: u32_at(desc, 8) as i32,
                        addr: u64_at(desc, 16),
                        pid: u32_at(desc, 16) as i32,
                    });
                }
                ("CORE", NT_AUXV) => {
                    self.auxv_raw = desc.to_vec();
                    let mut i = 0;
                    while i + 16 <= desc.len() {
                        let k = u64_at(desc, i);
                        let v = u64_at(desc, i + 8);
                        self.auxv.push((k, v));
                        i += 16;
                        if k == 0 {
                            break;
                        }
                    }
                }
                ("CORE", NT_FILE) if descsz >= 16 => {
                    let count = u64_at(desc, 0) as usize;
                    let page = u64_at(desc, 8);
                    let mut names = 16 + count * 24;
                    for i in 0..count {
                        let e = 16 + i * 24;
                        if e + 24 > desc.len() || names > desc.len() {
                            break;
                        }
                        let nend = desc[names..].iter().position(|&c| c == 0).map(|x| names + x).unwrap_or(desc.len());
                        self.files.push(FileMap {
                            start: u64_at(desc, e),
                            end: u64_at(desc, e + 8),
                            offset: u64_at(desc, e + 16) * page,
                            path: String::from_utf8_lossy(&desc[names..nend]).into_owned(),
                        });
                        names = nend + 1;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn auxv_get(&self, key: u64) -> Option<u64> {
        self.auxv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    pub fn pid(&self) -> i32 {
        self.psinfo.as_ref().map(|p| p.pid).unwrap_or(self.threads[0].tid)
    }

    pub fn seg_data(&self, s: &Segment) -> &[u8] {
        let b = self.bytes();
        let start = s.offset as usize;
        let end = (start + s.filesz as usize).min(b.len());
        &b[start.min(end)..end]
    }

    pub fn read(&self, addr: u64, len: usize) -> Option<&[u8]> {
        for s in &self.segments {
            if addr >= s.vaddr && addr + len as u64 <= s.vaddr + s.filesz {
                let o = (s.offset + addr - s.vaddr) as usize;
                return self.bytes().get(o..o + len);
            }
        }
        None
    }

    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        self.read(addr, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn file_at(&self, addr: u64) -> Option<&FileMap> {
        self.files.iter().find(|f| addr >= f.start && addr < f.end)
    }

    pub fn leader(&self) -> usize {
        let pid = self.pid();
        self.threads.iter().position(|t| t.tid == pid).unwrap_or(0)
    }
}
