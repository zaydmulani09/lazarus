use crate::capture::Frozen;
use crate::manifest::Manifest;
use crate::ptrace;
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;

fn note(out: &mut Vec<u8>, name: &str, ty: u32, desc: &[u8]) {
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    out.extend_from_slice(&(n.len() as u32).to_le_bytes());
    out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&n);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(desc);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn stat_fields(pid: i32, tid: i32) -> Vec<String> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).unwrap_or_default();
    match s.rfind(')') {
        Some(p) => s[p + 2..]
            .split_whitespace()
            .map(|x| x.to_string())
            .collect(),
        None => vec![],
    }
}

fn prstatus(pid: i32, tid: i32, regs: &[u64; 27], sigblk: u64) -> Vec<u8> {
    let mut d = vec![0u8; 336];
    let st = stat_fields(pid, tid);
    let num = |i: usize| st.get(i).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    d[24..32].copy_from_slice(&sigblk.to_le_bytes());
    d[32..36].copy_from_slice(&tid.to_le_bytes());
    d[36..40].copy_from_slice(&(num(1) as i32).to_le_bytes());
    d[40..44].copy_from_slice(&(num(2) as i32).to_le_bytes());
    d[44..48].copy_from_slice(&(num(3) as i32).to_le_bytes());
    let tick = |t: i64| ((t / 100) as u64, ((t % 100) * 10000) as u64);
    let (us, uu) = tick(num(11));
    let (ss, su) = tick(num(12));
    d[48..56].copy_from_slice(&us.to_le_bytes());
    d[56..64].copy_from_slice(&uu.to_le_bytes());
    d[64..72].copy_from_slice(&ss.to_le_bytes());
    d[72..80].copy_from_slice(&su.to_le_bytes());
    for (i, r) in regs.iter().enumerate() {
        d[112 + i * 8..120 + i * 8].copy_from_slice(&r.to_le_bytes());
    }
    d[328..332].copy_from_slice(&1i32.to_le_bytes());
    d
}

fn prpsinfo(pid: i32, m: &Manifest) -> Vec<u8> {
    let mut d = vec![0u8; 136];
    let st = stat_fields(pid, pid);
    let num = |i: usize| st.get(i).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let state = st.first().and_then(|s| s.chars().next()).unwrap_or('R');
    d[0] = "RSDTZW".find(state).unwrap_or(0) as u8;
    d[1] = state as u8;
    d[3] = num(16) as i8 as u8;
    d[16..20].copy_from_slice(&m.uid.to_le_bytes());
    d[20..24].copy_from_slice(&m.gid.to_le_bytes());
    d[24..28].copy_from_slice(&pid.to_le_bytes());
    d[28..32].copy_from_slice(&(num(1) as i32).to_le_bytes());
    d[32..36].copy_from_slice(&(num(2) as i32).to_le_bytes());
    d[36..40].copy_from_slice(&(num(3) as i32).to_le_bytes());
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    let comm = comm.trim().as_bytes();
    let n = comm.len().min(15);
    d[40..40 + n].copy_from_slice(&comm[..n]);
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let cmd: Vec<u8> = cmd.iter().map(|&c| if c == 0 { b' ' } else { c }).collect();
    let cmd = String::from_utf8_lossy(&cmd).trim().as_bytes().to_vec();
    let n = cmd.len().min(79);
    d[56..56 + n].copy_from_slice(&cmd[..n]);
    d
}

fn nt_file(m: &Manifest) -> Vec<u8> {
    let files: Vec<_> = m.maps.iter().filter(|x| x.path.starts_with('/')).collect();
    let mut d = vec![];
    d.extend_from_slice(&(files.len() as u64).to_le_bytes());
    d.extend_from_slice(&4096u64.to_le_bytes());
    for f in &files {
        d.extend_from_slice(&f.start.to_le_bytes());
        d.extend_from_slice(&f.end.to_le_bytes());
        d.extend_from_slice(&(f.offset / 4096).to_le_bytes());
    }
    for f in &files {
        d.extend_from_slice(f.path.as_bytes());
        d.push(0);
    }
    d
}

fn has_anon(pid: i32) -> Vec<(u64, bool)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/smaps")).unwrap_or_default();
    let mut out = vec![];
    let mut cur = None;
    for l in s.lines() {
        if let Some(first) = l.split_whitespace().next()
            && first.contains('-')
            && first.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            if let Some(st) = first.split('-').next() {
                cur = u64::from_str_radix(st, 16).ok();
            }
            continue;
        }
        if let Some(v) = l.strip_prefix("Anonymous:") {
            let kb: u64 = v.trim().trim_end_matches("kB").trim().parse().unwrap_or(0);
            if let Some(c) = cur {
                out.push((c, kb > 0));
            }
        }
    }
    out
}

pub struct DumpStats {
    pub bytes: u64,
    pub segments: usize,
    pub threads: usize,
}

pub fn write_core(fz: &Frozen, m: &Manifest, path: &str) -> Result<DumpStats> {
    let pid = fz.pid;
    let anon = has_anon(pid);
    let mut notes = vec![];
    let auxv = std::fs::read(format!("/proc/{pid}/auxv")).unwrap_or_default();
    for (i, t) in fz.tids.iter().enumerate() {
        let regs = ptrace::getregs(*t)?;
        let blk = m
            .threads
            .iter()
            .find(|x| x.tid == *t)
            .map(|x| x.sigblk)
            .unwrap_or(0);
        note(&mut notes, "CORE", 1, &prstatus(pid, *t, &regs, blk));
        if i == 0 {
            note(&mut notes, "CORE", 3, &prpsinfo(pid, m));
            note(&mut notes, "CORE", 0x53494749, &[0u8; 128]);
            note(&mut notes, "CORE", 6, &auxv);
            note(&mut notes, "CORE", 0x46494c45, &nt_file(m));
        }
        if let Ok(fp) = ptrace::getregset(*t, 2, 512) {
            note(&mut notes, "CORE", 2, &fp);
        }
        if let Ok(x) = ptrace::getregset(*t, 0x202, 65536) {
            note(&mut notes, "LINUX", 0x202, &x);
        }
    }
    struct Seg {
        start: u64,
        end: u64,
        flags: u32,
        dump: u64,
    }
    let mut segs = vec![];
    for mp in &m.maps {
        if mp.start >= 0x8000_0000_0000 {
            continue;
        }
        let b = mp.perms.as_bytes();
        let mut flags = 0;
        if b[0] == b'r' {
            flags |= 4;
        }
        if b[1] == b'w' {
            flags |= 2;
        }
        if b[2] == b'x' {
            flags |= 1;
        }
        let shared = b[3] == b's';
        let len = mp.end - mp.start;
        let file = mp.path.starts_with('/')
            && !mp.path.ends_with(" (deleted)")
            && !mp.path.starts_with("/dev/zero")
            && !mp.path.starts_with("/SYSV");
        let dirty = anon
            .iter()
            .find(|a| a.0 == mp.start)
            .map(|a| a.1)
            .unwrap_or(false);
        let dump = if flags & 4 == 0 || mp.path.starts_with("[vvar") {
            0
        } else if !file {
            len
        } else if shared {
            0
        } else if dirty {
            len
        } else if mp.offset == 0
            && ptrace::mem_read(pid, mp.start, 4)
                .map(|h| h == b"\x7fELF")
                .unwrap_or(false)
        {
            4096
        } else {
            0
        };
        segs.push(Seg {
            start: mp.start,
            end: mp.end,
            flags,
            dump,
        });
    }
    let phnum = segs.len() + 1;
    let hdr_end = 64 + phnum * 56;
    let notes_off = hdr_end as u64;
    let mut off = (notes_off + notes.len() as u64 + 4095) & !4095;
    let mut phdrs = vec![];
    let mut ph = |t: u32, f: u32, o: u64, va: u64, fs: u64, ms: u64, al: u64| {
        let mut p = vec![];
        p.extend_from_slice(&t.to_le_bytes());
        p.extend_from_slice(&f.to_le_bytes());
        p.extend_from_slice(&o.to_le_bytes());
        p.extend_from_slice(&va.to_le_bytes());
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&fs.to_le_bytes());
        p.extend_from_slice(&ms.to_le_bytes());
        p.extend_from_slice(&al.to_le_bytes());
        phdrs.extend_from_slice(&p);
    };
    ph(4, 0, notes_off, 0, notes.len() as u64, 0, 0);
    let mut offsets = vec![];
    for s in &segs {
        ph(1, s.flags, off, s.start, s.dump, s.end - s.start, 4096);
        offsets.push(off);
        off += s.dump;
    }
    let mut eh = vec![0u8; 64];
    eh[0..4].copy_from_slice(b"\x7fELF");
    eh[4] = 2;
    eh[5] = 1;
    eh[6] = 1;
    eh[16..18].copy_from_slice(&4u16.to_le_bytes());
    eh[18..20].copy_from_slice(&62u16.to_le_bytes());
    eh[20..24].copy_from_slice(&1u32.to_le_bytes());
    eh[32..40].copy_from_slice(&64u64.to_le_bytes());
    eh[52..54].copy_from_slice(&64u16.to_le_bytes());
    eh[54..56].copy_from_slice(&56u16.to_le_bytes());
    eh[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
    }
    .with_context(|| format!("create {path}"))?;
    f.write_all(&eh)?;
    f.write_all(&phdrs)?;
    f.write_all(&notes)?;
    let mem = File::open(format!("/proc/{pid}/mem"))?;
    let mut written = 0u64;
    let chunk = 1 << 20;
    let mut buf = vec![0u8; chunk];
    for (s, o) in segs.iter().zip(offsets) {
        let mut done = 0u64;
        while done < s.dump {
            let n = (s.dump - done).min(chunk as u64) as usize;
            let mut got = 0;
            while got < n {
                match mem.read_at(&mut buf[got..n], s.start + done + got as u64) {
                    Ok(k) if k > 0 => got += k,
                    _ => {
                        let e = (got + 4096).min(n);
                        buf[got..e].fill(0);
                        got = e;
                    }
                }
            }
            let mut p = 0;
            while p < n {
                let e = (p + 4096).min(n);
                if buf[p..e].iter().any(|&b| b != 0) {
                    f.write_all_at(&buf[p..e], o + done + p as u64)?;
                    written += (e - p) as u64;
                }
                p = e;
            }
            done += n as u64;
        }
    }
    f.seek(SeekFrom::Start(off))?;
    f.set_len(off)?;
    Ok(DumpStats {
        bytes: written,
        segments: segs.len(),
        threads: fz.tids.len(),
    })
}
