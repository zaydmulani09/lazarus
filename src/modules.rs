use crate::core::{Core, reg};
use gimli::{BaseAddresses, EhFrame, LittleEndian, UnwindSection};
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};
use std::cell::RefCell;
use std::collections::HashMap;

type Range = (u64, u64, u64);

pub struct Module {
    pub path: String,
    pub start: u64,
    pub end: u64,
    pub bias: u64,
    pub data: Vec<u8>,
    ranges: Vec<(u64, u64, u64)>,
    eh_frame: Option<(u64, usize, usize)>,
    fdes: RefCell<Option<Vec<(u64, u64, usize)>>>,
    syms: Vec<(u64, u64, String)>,
    got_names: HashMap<u64, String>,
    plt: Vec<(u64, u64)>,
}

pub struct Space<'a> {
    pub core: &'a Core,
    pub modules: Vec<Module>,
    reach_cache: RefCell<HashMap<(usize, u64), bool>>,
}

pub const BLOCKING: &[&str] = &[
    "epoll_wait",
    "epoll_pwait",
    "epoll_pwait2",
    "poll",
    "__poll",
    "ppoll",
    "select",
    "__select",
    "pselect",
    "accept",
    "accept4",
    "uv_run",
    "event_base_loop",
    "aeMain",
];

fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

impl Module {
    fn load(path: &str, maps: &[(u64, u64, u64)]) -> Option<Module> {
        let clean = path.trim_end_matches(" (deleted)");
        let data = std::fs::read(clean).ok()?;
        if data.len() < 64 || &data[..4] != b"\x7fELF" {
            return None;
        }
        let obj = object::File::parse(&*data).ok()?;
        let (first_start, first_off) = maps.iter().min_by_key(|m| m.0).map(|m| (m.0, m.2))?;
        let mut bias = None;
        for seg in obj.segments() {
            let (off, _) = seg.file_range();
            if off & !0xfff == first_off {
                bias = Some(first_start.wrapping_sub(seg.address() & !0xfff));
                break;
            }
        }
        let bias = bias?;
        let start = maps.iter().map(|m| m.0).min()?;
        let end = maps.iter().map(|m| m.1).max()?;
        let ranges = maps.to_vec();
        let mut eh_frame = None;
        let mut plt = vec![];
        for sec in obj.sections() {
            let name = sec.name().unwrap_or("");
            if name == ".eh_frame"
                && let Some((off, size)) = sec.file_range()
            {
                eh_frame = Some((sec.address(), off as usize, size as usize));
            }
            if name == ".plt" || name == ".plt.sec" || name == ".plt.got" {
                plt.push((sec.address().wrapping_add(bias), sec.size()));
            }
        }
        let mut syms = vec![];
        for s in obj.symbols().chain(obj.dynamic_symbols()) {
            if s.kind() == object::SymbolKind::Text
                && s.address() != 0
                && let Ok(n) = s.name()
            {
                syms.push((s.address().wrapping_add(bias), s.size(), n.to_string()));
            }
        }
        syms.sort_by_key(|s| s.0);
        let mut got_names = HashMap::new();
        if let (Some(rels), Some(dynsyms)) = (obj.dynamic_relocations(), obj.dynamic_symbol_table())
        {
            use object::ObjectSymbolTable;
            for (off, rel) in rels {
                if let object::RelocationTarget::Symbol(idx) = rel.target()
                    && let Ok(sym) = dynsyms.symbol_by_index(idx)
                    && let Ok(n) = sym.name()
                {
                    got_names.insert(
                        off.wrapping_add(bias),
                        n.split('@').next().unwrap_or(n).to_string(),
                    );
                }
            }
        }
        Some(Module {
            path: clean.to_string(),
            start,
            end,
            bias,
            data,
            ranges,
            eh_frame,
            fdes: RefCell::new(None),
            syms,
            got_names,
            plt,
        })
    }

    pub fn prot_for_offset(&self, off: u64) -> Option<i32> {
        let obj = object::File::parse(&*self.data).ok()?;
        for seg in obj.segments() {
            let (fo, fs) = seg.file_range();
            if off >= fo & !0xfff && off < fo + fs.max(1) {
                let mut p = 0;
                if let object::SegmentFlags::Elf { p_flags, .. } = seg.flags() {
                    let p_flags = p_flags.0;
                    if p_flags & 4 != 0 {
                        p |= libc::PROT_READ;
                    }
                    if p_flags & 2 != 0 {
                        p |= libc::PROT_WRITE;
                    }
                    if p_flags & 1 != 0 {
                        p |= libc::PROT_EXEC;
                    }
                }
                return Some(p);
            }
        }
        None
    }

    pub fn file_bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        for (s, e, off) in &self.ranges {
            if addr >= *s && addr + len as u64 <= *e {
                let o = (addr - s + off) as usize;
                return self.data.get(o..o + len);
            }
        }
        None
    }

    fn ehf(&self) -> Option<(EhFrame<gimli::EndianSlice<'_, LittleEndian>>, BaseAddresses)> {
        let (vaddr, off, size) = self.eh_frame?;
        let sec = self.data.get(off..off + size)?;
        let eh = EhFrame::new(sec, LittleEndian);
        let bases = BaseAddresses::default().set_eh_frame(vaddr);
        Some((eh, bases))
    }

    fn fde_list(&self) -> Vec<(u64, u64, usize)> {
        if let Some(v) = self.fdes.borrow().as_ref() {
            return v.clone();
        }
        let mut v = vec![];
        if let Some((eh, bases)) = self.ehf() {
            let mut entries = eh.entries(&bases);
            while let Ok(Some(e)) = entries.next() {
                if let gimli::CieOrFde::Fde(partial) = e
                    && let Ok(fde) = partial.parse(EhFrame::cie_from_offset)
                {
                    let off = fde.offset();
                    v.push((fde.initial_address(), fde.len(), off));
                }
            }
        }
        v.sort_by_key(|x| x.0);
        *self.fdes.borrow_mut() = Some(v.clone());
        v
    }

    pub fn function_range(&self, addr: u64) -> Option<(u64, u64)> {
        let rel = addr.wrapping_sub(self.bias);
        let list = self.fde_list();
        let i = list.partition_point(|x| x.0 <= rel);
        if i == 0 {
            return None;
        }
        let (s, l, _) = list[i - 1];
        if rel < s + l {
            Some((s.wrapping_add(self.bias), s.wrapping_add(self.bias) + l))
        } else {
            None
        }
    }

    pub fn symbol(&self, addr: u64) -> Option<(String, u64)> {
        let i = self.syms.partition_point(|s| s.0 <= addr);
        if i == 0 {
            return None;
        }
        let (s, size, ref n) = self.syms[i - 1];
        if size == 0 || addr < s + size.max(1) {
            Some((n.clone(), addr - s))
        } else {
            None
        }
    }

    pub fn find_symbol(&self, name: &str) -> Option<u64> {
        let obj = object::File::parse(&*self.data).ok()?;
        for s in obj.dynamic_symbols().chain(obj.symbols()) {
            if s.name().ok() == Some(name) && s.address() != 0 {
                return Some(s.address().wrapping_add(self.bias));
            }
        }
        None
    }

    fn in_plt(&self, addr: u64) -> bool {
        self.plt.iter().any(|(s, l)| addr >= *s && addr < s + l)
    }

    fn plt_target(&self, addr: u64) -> Option<String> {
        if !self.in_plt(addr) {
            return None;
        }
        let code = self.file_bytes(addr, 16)?;
        let mut i = 0;
        if code[0..4] == [0xf3, 0x0f, 0x1e, 0xfa] {
            i = 4;
        }
        if code[i] == 0xf2 {
            i += 1;
        }
        if code[i] == 0xff && code[i + 1] == 0x25 {
            let disp = i32::from_le_bytes(code[i + 2..i + 6].try_into().unwrap()) as i64;
            let got = (addr as i64 + i as i64 + 6 + disp) as u64;
            return self.got_names.get(&got).cloned();
        }
        None
    }
}

pub struct Frame {
    pub pc: u64,
    pub regs: [Option<u64>; 17],
    pub signal: Option<SignalFrame>,
}

#[derive(Clone, Debug)]
pub struct SignalFrame {
    pub signo: i32,
    pub code: i32,
    pub mask: u64,
}

const DW: [usize; 16] = [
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
const SC: [u16; 16] = [13, 12, 14, 11, 9, 8, 10, 15, 0, 1, 2, 3, 4, 5, 6, 7];
const CALLEE_SAVED: [u16; 7] = [3, 6, 7, 12, 13, 14, 15];

impl<'a> Space<'a> {
    pub fn new(core: &'a Core) -> Space<'a> {
        let mut by_path: Vec<(String, Vec<Range>)> = vec![];
        for f in &core.files {
            match by_path.iter_mut().find(|(p, _)| *p == f.path) {
                Some((_, v)) => v.push((f.start, f.end, f.offset)),
                None => by_path.push((f.path.clone(), vec![(f.start, f.end, f.offset)])),
            }
        }
        let modules = by_path
            .iter()
            .filter_map(|(p, m)| Module::load(p, m))
            .collect();
        Space {
            core,
            modules,
            reach_cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn module_by_path(&self, path: &str) -> Option<&Module> {
        self.modules
            .iter()
            .find(|m| m.path == path.trim_end_matches(" (deleted)"))
    }

    pub fn module_at(&self, addr: u64) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.ranges.iter().any(|(s, e, _)| addr >= *s && addr < *e))
    }

    pub fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        if let Some(b) = self.core.read(addr, len) {
            return Some(b.to_vec());
        }
        let m = self.module_at(addr)?;
        self.modules[m].file_bytes(addr, len).map(|b| b.to_vec())
    }

    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        self.read(addr, 8).map(|b| le64(&b))
    }

    pub fn module_by_name(&self, needle: &str) -> Option<&Module> {
        self.modules.iter().find(|m| {
            m.path
                .rsplit('/')
                .next()
                .map(|b| b.starts_with(needle))
                .unwrap_or(false)
        })
    }

    pub fn symbolize(&self, addr: u64) -> String {
        match self.module_at(addr) {
            Some(i) => {
                let m = &self.modules[i];
                let base = m.path.rsplit('/').next().unwrap_or(&m.path);
                match m.symbol(addr) {
                    Some((n, off)) => format!("{n}+{off:#x} ({base})"),
                    None => match m.function_range(addr) {
                        Some((s, _)) => format!("fn@{:#x}+{:#x} ({base})", s - m.bias, addr - s),
                        None => format!("{:#x} ({base})", addr - m.bias),
                    },
                }
            }
            None => format!("{addr:#x}"),
        }
    }

    fn eval(
        &self,
        m: &Module,
        expr: &gimli::UnwindExpression<usize>,
        regs: &[Option<u64>; 17],
        initial: Option<u64>,
    ) -> Option<u64> {
        let (eh, _) = m.ehf()?;
        let e = expr.get(&eh).ok()?;
        let enc = gimli::Encoding {
            address_size: 8,
            format: gimli::Format::Dwarf32,
            version: 4,
        };
        let mut ev = e.evaluation(enc);
        if let Some(v) = initial {
            ev.set_initial_value(v);
        }
        let mut res = ev.evaluate().ok()?;
        loop {
            match res {
                gimli::EvaluationResult::Complete => break,
                gimli::EvaluationResult::RequiresMemory { address, .. } => {
                    let v = self.read_u64(address)?;
                    res = ev.resume_with_memory(gimli::Value::Generic(v)).ok()?;
                }
                gimli::EvaluationResult::RequiresRegister { register, .. } => {
                    let v = regs.get(register.0 as usize).copied().flatten()?;
                    res = ev.resume_with_register(gimli::Value::Generic(v)).ok()?;
                }
                _ => return None,
            }
        }
        let pieces = ev.result();
        match pieces.first()?.location {
            gimli::Location::Address { address } => Some(address),
            gimli::Location::Value { value } => Some(value.to_u64(!0).ok()?),
            _ => None,
        }
    }

    fn is_sigreturn(&self, pc: u64) -> bool {
        self.read(pc, 9)
            .map(|b| b == [0x48, 0xc7, 0xc0, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05])
            .unwrap_or(false)
    }

    pub fn unwind(&self, regs: &[u64; 27], max: usize) -> Vec<Frame> {
        let mut cur = [None; 17];
        for (i, slot) in DW.iter().enumerate() {
            cur[i] = Some(regs[*slot]);
        }
        cur[16] = Some(regs[reg::RIP]);
        let mut frames = vec![];
        let mut after_signal = true;
        for _ in 0..max {
            let pc = match cur[16] {
                Some(p) if p != 0 => p,
                _ => break,
            };
            let module = self.module_at(pc);
            if self.is_sigreturn(pc) {
                let sp = match cur[7] {
                    Some(s) => s,
                    None => break,
                };
                let sc = sp + 40;
                let mut next = [None; 17];
                for (dw, idx) in SC.iter().enumerate() {
                    next[dw] = self.read_u64(sc + *idx as u64 * 8);
                }
                next[16] = self.read_u64(sc + 16 * 8);
                let mask = self.read_u64(sp + 296).unwrap_or(0);
                let info = sp + 304;
                let signo = self
                    .read(info, 4)
                    .map(|b| i32::from_le_bytes(b[..4].try_into().unwrap()))
                    .unwrap_or(0);
                let code = self
                    .read(info + 8, 4)
                    .map(|b| i32::from_le_bytes(b[..4].try_into().unwrap()))
                    .unwrap_or(0);
                frames.push(Frame {
                    pc,
                    regs: cur,
                    signal: Some(SignalFrame { signo, code, mask }),
                });
                cur = next;
                after_signal = true;
                continue;
            }
            frames.push(Frame {
                pc,
                regs: cur,
                signal: None,
            });
            let lookup = if after_signal { pc } else { pc - 1 };
            after_signal = false;
            let mut next = [None; 17];
            for r in CALLEE_SAVED {
                next[r as usize] = cur[r as usize];
            }
            let mut ok = false;
            if let Some(mi) = module {
                let m = &self.modules[mi];
                if let Some((eh, bases)) = m.ehf() {
                    let rel = lookup.wrapping_sub(m.bias);
                    let list = m.fde_list();
                    let i = list.partition_point(|x| x.0 <= rel);
                    if i > 0 && rel < list[i - 1].0 + list[i - 1].1 {
                        let mut ctx = gimli::UnwindContext::new();
                        if let Ok(fde) = eh.fde_from_offset(
                            &bases,
                            gimli::EhFrameOffset(list[i - 1].2),
                            EhFrame::cie_from_offset,
                        ) && let Ok(row) =
                            fde.unwind_info_for_address(&eh, &bases, &mut ctx, rel)
                        {
                            let cfa = match row.cfa() {
                                gimli::CfaRule::RegisterAndOffset { register, offset } => {
                                    cur[register.0 as usize].map(|v| (v as i64 + offset) as u64)
                                }
                                gimli::CfaRule::Expression(e) => self.eval(m, e, &cur, None),
                            };
                            if let Some(cfa) = cfa {
                                next[7] = Some(cfa);
                                let mut ra_set = false;
                                for (r, rule) in row.registers() {
                                    let idx = r.0 as usize;
                                    if idx > 16 {
                                        continue;
                                    }
                                    let v = match rule {
                                        gimli::RegisterRule::Undefined => None,
                                        gimli::RegisterRule::SameValue => cur[idx],
                                        gimli::RegisterRule::Offset(o) => {
                                            self.read_u64((cfa as i64 + o) as u64)
                                        }
                                        gimli::RegisterRule::ValOffset(o) => {
                                            Some((cfa as i64 + o) as u64)
                                        }
                                        gimli::RegisterRule::Register(r2) => {
                                            cur.get(r2.0 as usize).copied().flatten()
                                        }
                                        gimli::RegisterRule::Expression(e) => self
                                            .eval(m, e, &cur, Some(cfa))
                                            .and_then(|a| self.read_u64(a)),
                                        gimli::RegisterRule::ValExpression(e) => {
                                            self.eval(m, e, &cur, Some(cfa))
                                        }
                                        gimli::RegisterRule::Constant(c) => Some(*c),
                                        _ => None,
                                    };
                                    if idx == 16 {
                                        ra_set = true;
                                    }
                                    next[idx] = v;
                                }
                                if !ra_set {
                                    next[16] = self.read_u64(cfa - 8);
                                }
                                ok = true;
                            }
                        }
                    }
                }
            }
            if !ok {
                let bp = match cur[6] {
                    Some(b) if b != 0 => b,
                    _ => break,
                };
                next[6] = self.read_u64(bp);
                next[16] = self.read_u64(bp + 8);
                next[7] = Some(bp + 16);
            }
            if next[16].is_none() || next[7].is_none() || next[7] == cur[7] && next[16] == cur[16] {
                break;
            }
            cur = next;
        }
        frames
    }

    pub fn reaches_blocking(&self, addr: u64, depth: u32) -> bool {
        let mi = match self.module_at(addr) {
            Some(m) => m,
            None => return false,
        };
        let m = &self.modules[mi];
        if let Some((n, _)) = m.symbol(addr)
            && BLOCKING.contains(&n.as_str())
        {
            return true;
        }
        let (s, e) = match m.function_range(addr) {
            Some(r) => r,
            None => return false,
        };
        if let Some(v) = self.reach_cache.borrow().get(&(mi, s)) {
            return *v;
        }
        self.reach_cache.borrow_mut().insert((mi, s), false);
        let code = match m.file_bytes(s, (e - s) as usize) {
            Some(c) => c.to_vec(),
            None => return false,
        };
        let mut found = false;
        let mut callees = vec![];
        let mut i = 0;
        while i + 5 <= code.len() {
            if code[i] == 0xe8 {
                let disp = i32::from_le_bytes(code[i + 1..i + 5].try_into().unwrap()) as i64;
                let target = (s as i64 + i as i64 + 5 + disp) as u64;
                if let Some(name) = m.plt_target(target) {
                    if BLOCKING.contains(&name.as_str()) {
                        found = true;
                        break;
                    }
                } else if target >= m.start && target < m.end && (target < s || target >= e) {
                    callees.push(target);
                }
            } else if code[i] == 0xff && i + 6 <= code.len() && code[i + 1] == 0x15 {
                let disp = i32::from_le_bytes(code[i + 2..i + 6].try_into().unwrap()) as i64;
                let got = (s as i64 + i as i64 + 6 + disp) as u64;
                if let Some(name) = m.got_names.get(&got)
                    && BLOCKING.contains(&name.as_str())
                {
                    found = true;
                    break;
                }
            }
            i += 1;
        }
        if !found && depth > 0 {
            callees.sort();
            callees.dedup();
            for c in callees.into_iter().take(64) {
                if m.function_range(c).map(|r| r.0 == c).unwrap_or(false)
                    && self.reaches_blocking(c, depth - 1)
                {
                    found = true;
                    break;
                }
            }
        }
        self.reach_cache.borrow_mut().insert((mi, s), found);
        found
    }
}
