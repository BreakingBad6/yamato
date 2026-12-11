use std::fs;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_386: u16 = 3;
pub const EM_MIPS: u16 = 8;
pub const EM_PPC: u16 = 20;
pub const EM_PPC64: u16 = 21;
pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const PF_W: u32 = 2;
const PF_X: u32 = 1;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_HASH: u32 = 5;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_HASH: u32 = 0x6fff_fff6;
const SHF_WRITE: u32 = 1;
const SHF_ALLOC: u32 = 2;
const SHF_EXECINSTR: u32 = 4;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;
const EF_MIPS_ARCH: u32 = 0xf000_0000;
const EF_MIPS_NAN2008: u32 = 0x400;
const EF_MIPS_ABI2: u32 = 0x20;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub class: u8,
    pub data: u8,
    pub osabi: u8,
    pub etype: u16,
    pub machine: u16,
    pub entry: u64,
    pub flags: u32,
    pub interp: Option<String>,
    pub needed: Vec<String>,
    pub soname: Option<String>,
    pub sections: bool,
    pub load_align: u64,
}
pub trait ReadAt {
    fn read_at(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>>;
}
impl ReadAt for &[u8] {
    fn read_at(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        let start = off.min(self.len() as u64) as usize;
        let end = start.saturating_add(len).min(self.len());
        Ok(self[start..end].to_vec())
    }
}
impl ReadAt for File {
    fn read_at(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        self.seek(SeekFrom::Start(off))?;
        let mut buf = Vec::with_capacity(len.min(1 << 20));
        (&mut *self).take(len as u64).read_to_end(&mut buf)?;
        Ok(buf)
    }
}
impl ReadAt for Vec<u8> {
    fn read_at(&mut self, off: u64, len: usize) -> io::Result<Vec<u8>> {
        self.as_slice().read_at(off, len)
    }
}
fn int(bytes: &[u8], le: bool) -> u64 {
    let mut v = 0u64;
    if le {
        for &b in bytes.iter().rev() {
            v = (v << 8) | b as u64;
        }
    } else {
        for &b in bytes {
            v = (v << 8) | b as u64;
        }
    }
    v
}
fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}
fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
impl ElfInfo {
    pub fn parse(src: &mut impl ReadAt) -> Result<ElfInfo, String> {
        let head = src.read_at(0, 64).map_err(|e| format!("cannot read the file header: {e}"))?;
        if head.len() < 16 || &head[0..4] != b"\x7fELF" {
            return Err("not an ELF file".into());
        }
        let class = head[4];
        let data = head[5];
        if !matches!(class, 1 | 2) {
            return Err(format!("unknown ELF class {class}"));
        }
        if !matches!(data, 1 | 2) {
            return Err(format!("unknown ELF endianness {data}"));
        }
        let wide = class == 2;
        let le = data == 1;
        if head.len() < if wide { 64 } else { 52 } {
            return Err("file header truncated".into());
        }
        let mut info = ElfInfo {
            class,
            data,
            osabi: head[7],
            etype: int(&head[16..18], le) as u16,
            machine: int(&head[18..20], le) as u16,
            entry: if wide { int(&head[24..32], le) } else { int(&head[24..28], le) },
            flags: 0,
            interp: None,
            needed: vec![],
            soname: None,
            sections: false,
            load_align: 0,
        };
        let flags = if wide { int(&head[48..52], le) } else { int(&head[36..40], le) } as u32;
        let (_, _, _, shoff, shnum) = tables(&head, wide, le);
        info.flags = flags;
        info.sections = shnum != 0 || shoff != 0;
        let ph = program_headers(src, &head)?;
        let mut load_gcd: u64 = 0;
        for p in &ph {
            match p.ptype {
                PT_LOAD => {
                    if p.filesz > 0 {
                        load_gcd = gcd(load_gcd, p.vaddr.abs_diff(p.offset));
                    }
                }
                PT_INTERP => {
                    let raw = src.read_at(p.offset, p.filesz as usize).map_err(|e| format!("cannot read the interpreter path: {e}"))?;
                    info.interp = Some(cstr(&raw));
                }
                _ => {}
            }
        }
        info.load_align = load_gcd & load_gcd.wrapping_neg();
        let dynamic = dynamic_entries(src, &ph, wide, le)?;
        let to_off = |addr: u64| -> Option<u64> { to_offset(&ph, addr) };
        if let Some((_, strtab)) = dynamic.iter().find(|(t, _)| *t == DT_STRTAB) {
            let Some(st) = to_off(*strtab) else { return Ok(info) };
            let Ok(table) = src.read_at(st, 1 << 16) else { return Ok(info) };
            let name = |off: u64| -> Option<String> {
                let off = usize::try_from(off).ok()?;
                let rest = table.get(off..)?;
                let end = rest.iter().position(|&b| b == 0)?;
                Some(String::from_utf8_lossy(&rest[..end]).into_owned())
            };
            for (tag, val) in &dynamic {
                match *tag {
                    DT_NEEDED => {
                        if let Some(s) = name(*val) {
                            info.needed.push(s);
                        }
                    }
                    DT_SONAME => info.soname = name(*val),
                    _ => {}
                }
            }
        }
        Ok(info)
    }
    pub fn from_file(path: &Path) -> Result<ElfInfo, String> {
        let mut f = File::open(path).map_err(|e| format!("cannot open: {e}"))?;
        Self::parse(&mut f)
    }
    pub fn arch(&self) -> Option<&'static str> {
        match (self.machine, self.data, self.class) {
            (EM_MIPS, 1, 1) => Some("mipsel"),
            (EM_MIPS, 2, 1) => Some("mipseb"),
            (EM_ARM, _, 1) => Some("armel"),
            _ => None,
        }
    }
    pub fn arch_name(&self) -> String {
        match self.arch() {
            Some(a) => a.to_string(),
            None => match (self.machine, self.class) {
                (EM_MIPS, 2) => "mips64".into(),
                (EM_ARM, 2) => "arm64".into(),
                (EM_AARCH64, _) => "aarch64".into(),
                (EM_X86_64, _) => "x86_64".into(),
                (EM_386, _) => "i386".into(),
                (EM_PPC, _) => "powerpc".into(),
                (EM_PPC64, _) => "ppc64".into(),
                _ => format!("e_machine={}", self.machine),
            },
        }
    }
    pub fn float_abi(&self) -> &'static str {
        if self.machine == EM_ARM {
            if self.flags & EF_ARM_ABI_FLOAT_HARD != 0 {
                "hard"
            } else if self.flags & EF_ARM_ABI_FLOAT_SOFT != 0 {
                "soft"
            } else {
                "unknown"
            }
        } else if self.machine == EM_MIPS {
            if self.flags & EF_MIPS_NAN2008 != 0 { "nan2008" } else { "legacy" }
        } else {
            "n/a"
        }
    }
    pub fn describe(&self) -> String {
        let machine = match self.machine {
            EM_MIPS => "MIPS",
            EM_ARM => "ARM",
            EM_AARCH64 => "AArch64",
            EM_X86_64 => "x86-64",
            EM_386 => "i386",
            EM_PPC => "PowerPC",
            EM_PPC64 => "PowerPC64",
            _ => return format!("e_machine={}", self.machine),
        };
        let endian = if self.data == 1 { "LE" } else { "BE" };
        let bits = if self.class == 1 { 32 } else { 64 };
        let mut s = format!("{machine} {bits}-bit {endian}");
        if self.machine == EM_MIPS {
            s.push_str(match self.flags & EF_MIPS_ARCH {
                0x0000_0000 => " mips1",
                0x1000_0000 => " mips2",
                0x2000_0000 => " mips3",
                0x3000_0000 => " mips4",
                0x4000_0000 => " mips5",
                0x5000_0000 => " mips32",
                0x6000_0000 => " mips64",
                0x7000_0000 => " mips32r2",
                0x8000_0000 => " mips64r2",
                0x9000_0000 => " mips32r6",
                0xa000_0000 => " mips64r6",
                _ => "",
            });
            if self.flags & EF_MIPS_ABI2 != 0 {
                s.push_str(" n32");
            }
        }
        s
    }
}
pub fn scan_dir(root: &Path, out: &mut Vec<(String, u64, ElfInfo)>) -> io::Result<()> {
    fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, u64, ElfInfo)>) -> io::Result<()> {
        let mut names: Vec<_> = fs::read_dir(dir)?.map(|e| e.map(|e| e.file_name())).collect::<Result<_, _>>()?;
        names.sort();
        for name in names {
            let full = dir.join(&name);
            let meta = match fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let path = || -> String {
                if rel.is_empty() { name.to_string_lossy().into_owned() } else { format!("{rel}/{}", name.to_string_lossy()) }
            };
            if meta.is_dir() {
                walk(&full, &path(), out)?;
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let Ok(mut f) = File::open(&full) else { continue };
            let Ok(magic) = f.read_at(0, 4) else { continue };
            if magic != b"\x7fELF" {
                continue;
            }
            if let Ok(info) = ElfInfo::parse(&mut f) {
                out.push((path(), meta.len(), info));
            }
        }
        Ok(())
    }
    walk(root, "", out)
}
#[derive(Debug, Clone, Copy)]
struct Phdr {
    ptype: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}
fn put_int(buf: &mut [u8], at: usize, v: u64, n: usize, le: bool) {
    let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
    buf[at..at + n].copy_from_slice(if le { &b[..n] } else { &b[8 - n..] });
}
fn tables(head: &[u8], wide: bool, le: bool) -> (u64, u16, u16, u64, u16) {
    let n = |range: std::ops::Range<usize>| int(&head[range], le);
    if wide {
        (n(32..40), n(54..56) as u16, n(56..58) as u16, n(40..48), n(60..62) as u16)
    } else {
        (n(28..32), n(42..44) as u16, n(44..46) as u16, n(32..36), n(48..50) as u16)
    }
}
fn program_headers(src: &mut impl ReadAt, head: &[u8]) -> Result<Vec<Phdr>, String> {
    let (wide, le) = (head[4] == 2, head[5] == 1);
    let (phoff, phentsize, phnum, _, _) = tables(head, wide, le);
    let min_ph: u16 = if wide { 56 } else { 32 };
    if phnum == 0 || phoff == 0 || phentsize < min_ph {
        return Ok(vec![]);
    }
    let ph = src.read_at(phoff, phnum as usize * phentsize as usize).map_err(|e| format!("cannot read the program headers: {e}"))?;
    Ok(ph
        .chunks(phentsize as usize)
        .take_while(|p| p.len() >= min_ph as usize)
        .map(|p| {
            let (flags, memsz) = if wide { (int(&p[4..8], le) as u32, int(&p[40..48], le)) } else { (int(&p[24..28], le) as u32, int(&p[20..24], le)) };
            let (offset, vaddr, filesz) = if wide {
                (int(&p[8..16], le), int(&p[16..24], le), int(&p[32..40], le))
            } else {
                (int(&p[4..8], le), int(&p[8..12], le), int(&p[16..20], le))
            };
            Phdr { ptype: int(&p[0..4], le) as u32, flags, offset, vaddr, filesz, memsz }
        })
        .collect())
}
fn dynamic_entries(src: &mut impl ReadAt, ph: &[Phdr], wide: bool, le: bool) -> Result<Vec<(i64, u64)>, String> {
    let tag_size = if wide { 8 } else { 4 };
    let mut dynamic = Vec::new();
    for p in ph.iter().filter(|p| p.ptype == PT_DYNAMIC) {
        let raw = src.read_at(p.offset, p.filesz as usize).map_err(|e| format!("cannot read the dynamic segment: {e}"))?;
        for d in raw.chunks_exact(tag_size * 2) {
            let tag = int(&d[..tag_size], le) as i64;
            if tag == DT_NULL {
                break;
            }
            dynamic.push((tag, int(&d[tag_size..], le)));
        }
    }
    Ok(dynamic)
}
fn to_offset(ph: &[Phdr], addr: u64) -> Option<u64> {
    ph.iter()
        .filter(|p| p.ptype == PT_LOAD)
        .find(|p| addr >= p.vaddr && addr - p.vaddr < p.filesz)
        .map(|p| addr - p.vaddr + p.offset)
}
#[derive(Clone, Copy)]
struct Sec {
    name: &'static str,
    stype: u32,
    flags: u32,
    addr: u64,
    offset: u64,
    size: u64,
    entsize: u64,
    link: u32,
}
struct Part {
    name: &'static str,
    flags: u32,
    addr: u64,
    offset: u64,
    size: u64,
    bss: bool,
}
fn shf(flags: u32) -> u32 {
    SHF_ALLOC | if flags & PF_W != 0 { SHF_WRITE } else { 0 } | if flags & PF_X != 0 { SHF_EXECINSTR } else { 0 }
}
pub fn rebuild_sections(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let (wide, le) = (data[4] == 2, data[5] == 1);
    if (!wide && data[4] != 1) || (!le && data[5] != 2) {
        return None;
    }
    let head = data.get(..if wide { 64 } else { 52 })?;
    let (_, _, _, shoff, shnum) = tables(head, wide, le);
    if shnum != 0 || shoff != 0 {
        return None;
    }
    let ph = program_headers(&mut &data[..], head).ok()?;
    if ph.is_empty() {
        return None;
    }
    let dynamic = dynamic_entries(&mut &data[..], &ph, wide, le).ok()?;
    let get = |tag: i64| dynamic.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let u32at = |off: u64| data.get(off as usize..off as usize + 4).map(|b| int(b, le));
    let mut parts: Vec<Part> = vec![];
    for p in ph.iter().filter(|p| p.ptype == PT_LOAD) {
        let name = if p.flags & PF_X != 0 { ".text" } else if p.flags & PF_W != 0 { ".data" } else { ".rodata" };
        if p.filesz > 0 {
            parts.push(Part { name, flags: p.flags, addr: p.vaddr, offset: p.offset, size: p.filesz, bss: false });
        }
        if p.memsz > p.filesz {
            parts.push(Part { name: ".bss", flags: p.flags, addr: p.vaddr + p.filesz, offset: p.offset + p.filesz, size: p.memsz - p.filesz, bss: true });
        }
    }
    let section = |part: &Part, start: u64, end: u64| Sec {
        name: part.name,
        stype: if part.bss { SHT_NOBITS } else { SHT_PROGBITS },
        flags: shf(part.flags),
        addr: start,
        offset: part.offset + (start - part.addr),
        size: end - start,
        entsize: 0,
        link: 0,
    };
    let mut secs: Vec<Sec> = vec![];
    for (ptype, name, stype, entsize) in [
        (PT_INTERP, ".interp", SHT_PROGBITS, 0u64),
        (PT_DYNAMIC, ".dynamic", SHT_DYNAMIC, if wide { 16u64 } else { 8 }),
    ] {
        if let Some(p) = ph.iter().find(|p| p.ptype == ptype) {
            secs.push(Sec { name, stype, flags: SHF_ALLOC, addr: p.vaddr, offset: p.offset, size: p.filesz, entsize, link: 0 });
        }
    }
    let mut out = data.to_vec();
    let Some(symtab) = get(DT_SYMTAB) else {
        secs.extend(parts.iter().map(|p| section(p, p.addr, p.addr + p.size)));
        return Some(finish(out, &secs, wide, le));
    };
    let sym_off = to_offset(&ph, symtab)?;
    let sym_entsize: u64 = if wide { 24 } else { 16 };
    let mut hash: Option<(&'static str, u32, u64, u64, u64, u64)> = None;
    let nsyms = match (get(DT_HASH), get(DT_GNU_HASH)) {
        (Some(addr), _) => {
            let h = to_offset(&ph, addr)?;
            let (nbucket, nchain) = (u32at(h)?, u32at(h + 4)?);
            hash = Some((".hash", SHT_HASH, addr, h, (2 + nbucket + nchain) * 4, 4));
            nchain
        }
        (None, Some(addr)) => {
            let g = to_offset(&ph, addr)?;
            let (nbuckets, first) = (u32at(g)?, u32at(g + 4)?);
            let buckets = g + 16 + u32at(g + 8)? * if wide { 8 } else { 4 };
            let chains = buckets + nbuckets * 4;
            let mut last = first;
            for i in 0..nbuckets {
                let mut s = u32at(buckets + i * 4)?;
                if s < first {
                    continue;
                }
                while u32at(chains + (s - first) * 4)? & 1 == 0 {
                    s += 1;
                }
                last = last.max(s + 1);
            }
            hash = Some((".gnu.hash", SHT_GNU_HASH, addr, g, chains + (last - first) * 4 - g, 0));
            last
        }
        (None, None) => {
            let strtab = get(DT_STRTAB)?;
            if strtab < symtab {
                return None;
            }
            (strtab - symtab) / sym_entsize
        }
    };
    let sym_end = sym_off.checked_add(nsyms.checked_mul(sym_entsize)?)?;
    if sym_end > data.len() as u64 {
        return None;
    }
    let word = if wide { 8usize } else { 4 };
    let (value_at, shndx_at) = if wide { (8usize, 6usize) } else { (4, 14) };
    let mut used: Vec<(u16, usize, u64, u64)> = vec![];
    let mut slots: Vec<Option<usize>> = vec![];
    for i in 0..nsyms as usize {
        let at = sym_off as usize + i * sym_entsize as usize;
        let shndx = int(&data[at + shndx_at..at + shndx_at + 2], le) as u16;
        let value = int(&data[at + value_at..at + value_at + word], le);
        let end = value + int(&data[at + value_at + word..at + value_at + 2 * word], le);
        let Some(pi) = parts.iter().position(|p| value >= p.addr && value - p.addr < p.size) else {
            continue;
        };
        if shndx == 0 || shndx >= SHN_LORESERVE {
            continue;
        }
        match used.iter_mut().position(|u| u.0 == shndx && u.1 == pi) {
            Some(n) => {
                let u = &mut used[n];
                u.2 = u.2.min(value);
                u.3 = u.3.max(end);
            }
            None => {
                used.push((shndx, pi, value, end));
                slots.push(None);
            }
        }
    }
    for (pi, part) in parts.iter().enumerate() {
        let mut mine: Vec<usize> = (0..used.len()).filter(|&n| used[n].1 == pi).collect();
        mine.sort_by_key(|&n| used[n].2);
        if mine.is_empty() {
            secs.push(section(part, part.addr, part.addr + part.size));
        }
        let mut cursor = part.addr;
        for &n in &mine {
            let u = used[n];
            let limit = part.addr + part.size;
            let end = if n == *mine.last().unwrap() { limit } else { u.3.max(u.2 + word as u64).min(limit) };
            slots[n] = Some(secs.len() + 1);
            secs.push(section(part, cursor, end.max(cursor)));
            cursor = end.max(cursor);
        }
    }
    if let Some(h) = hash {
        secs.push(Sec { name: h.0, stype: h.1, flags: SHF_ALLOC, addr: h.2, offset: h.3, size: h.4, entsize: h.5, link: 0 });
    }
    secs.push(Sec { name: ".dynsym", stype: SHT_DYNSYM, flags: SHF_ALLOC, addr: symtab, offset: sym_off, size: nsyms * sym_entsize, entsize: sym_entsize, link: 0 });
    let strtab = get(DT_STRTAB)?;
    secs.push(Sec {
        name: ".dynstr",
        stype: SHT_STRTAB,
        flags: SHF_ALLOC,
        addr: strtab,
        offset: to_offset(&ph, strtab)?,
        size: get(DT_STRSZ)?,
        entsize: 0,
        link: 0,
    });
    let (symtab_idx, strtab_idx) = (secs.len() - 1, secs.len());
    for s in &mut secs {
        if matches!(s.name, ".dynamic" | ".dynsym") {
            s.link = strtab_idx as u32;
        } else if matches!(s.name, ".hash" | ".gnu.hash") {
            s.link = symtab_idx as u32;
        }
    }
    for i in 0..nsyms as usize {
        let at = sym_off as usize + i * sym_entsize as usize;
        let shndx = int(&out[at + shndx_at..at + shndx_at + 2], le) as u16;
        if shndx == 0 || shndx >= SHN_LORESERVE {
            continue;
        }
        let value = int(&out[at + value_at..at + value_at + word], le);
        let new = parts
            .iter()
            .position(|p| value >= p.addr && value - p.addr < p.size)
            .and_then(|pi| used.iter().position(|u| u.0 == shndx && u.1 == pi))
            .and_then(|n| slots[n])
            .unwrap_or(SHN_ABS as usize);
        put_int(&mut out, at + shndx_at, new as u64, 2, le);
    }
    Some(finish(out, &secs, wide, le))
}
fn finish(mut out: Vec<u8>, secs: &[Sec], wide: bool, le: bool) -> Vec<u8> {
    let mut names = vec![0u8];
    let name_off: Vec<u64> = secs
        .iter()
        .map(|s| {
            let off = names.len() as u64;
            names.extend_from_slice(s.name.as_bytes());
            names.push(0);
            off
        })
        .collect();
    let own = names.len() as u64;
    names.extend_from_slice(b".shstrtab\0");
    let (shentsize, w) = if wide { (64usize, 8usize) } else { (40, 4) };
    let table = (out.len() + 3) & !3;
    out.resize(table + shentsize * (secs.len() + 2), 0);
    let (f, a, o, z, link, entsize) = if wide { (8usize, 16, 24, 32, 40, 56) } else { (8, 12, 16, 20, 24, 36) };
    for (i, s) in secs.iter().enumerate() {
        let at = table + (i + 1) * shentsize;
        put_int(&mut out, at, name_off[i], 4, le);
        put_int(&mut out, at + 4, s.stype as u64, 4, le);
        put_int(&mut out, at + f, s.flags as u64, w, le);
        put_int(&mut out, at + a, s.addr, w, le);
        put_int(&mut out, at + o, s.offset, w, le);
        put_int(&mut out, at + z, s.size, w, le);
        put_int(&mut out, at + link, s.link as u64, 4, le);
        put_int(&mut out, at + entsize, s.entsize, w, le);
    }
    let at = table + (secs.len() + 1) * shentsize;
    put_int(&mut out, at, own, 4, le);
    put_int(&mut out, at + 4, SHT_STRTAB as u64, 4, le);
    put_int(&mut out, at + o, (table + shentsize * (secs.len() + 2)) as u64, w, le);
    put_int(&mut out, at + z, names.len() as u64, w, le);
    out.extend_from_slice(&names);
    put_int(&mut out, if wide { 40 } else { 32 }, table as u64, w, le);
    put_int(&mut out, if wide { 58 } else { 46 }, shentsize as u64, 2, le);
    put_int(&mut out, if wide { 60 } else { 48 }, (secs.len() + 2) as u64, 2, le);
    put_int(&mut out, if wide { 62 } else { 50 }, (secs.len() + 1) as u64, 2, le);
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    fn toy_elf(le: bool, machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        let num = |v: u64, n: usize| -> Vec<u8> {
            let mut out = v.to_le_bytes()[..n].to_vec();
            if !le {
                out.reverse();
            }
            out
        };
        let put = |b: &mut [u8], off: usize, bytes: &[u8]| b[off..off + bytes.len()].copy_from_slice(bytes);
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 1;
        buf[5] = if le { 1 } else { 2 };
        put(&mut buf, 16, &num(ET_EXEC as u64, 2));
        put(&mut buf, 18, &num(machine as u64, 2));
        put(&mut buf, 24, &num(0x400000, 4));
        put(&mut buf, 28, &num(52, 4));
        put(&mut buf, 36, &num(0x70001001, 4));
        put(&mut buf, 42, &num(32, 2));
        put(&mut buf, 44, &num(4, 2));
        let interp = b"/lib/ld-uClibc.so.0\0";
        let strtab = b"\0libc.so.0\0libnvram.so\0busybox\0";
        let mut dynseg = Vec::new();
        let off = |name: &[u8]| u64::try_from(strtab.windows(name.len()).position(|w| w == name).unwrap()).unwrap();
        for (t, v) in [(DT_NEEDED, off(b"libc.so.0")), (DT_NEEDED, off(b"libnvram.so")), (DT_STRTAB, 0x200), (DT_SONAME, off(b"busybox")), (DT_NULL, 0)] {
            dynseg.extend(num(t as u64, 4));
            dynseg.extend(num(v, 4));
        }
        buf[0x200..0x200 + strtab.len()].copy_from_slice(strtab);
        buf[0x240..0x240 + dynseg.len()].copy_from_slice(&dynseg);
        buf[0x280..0x280 + interp.len()].copy_from_slice(interp);
        let mut ph = Vec::new();
        let mut phdr = |ptype: u32, off: u64, vaddr: u64, filesz: u64| {
            ph.extend(num(ptype as u64, 4));
            ph.extend(num(off, 4));
            ph.extend(num(vaddr, 4));
            ph.extend(num(vaddr, 4));
            ph.extend(num(filesz, 4));
            ph.extend(num(filesz, 4));
            ph.extend(num(5, 4));
            ph.extend(num(0x1000, 4));
        };
        phdr(PT_LOAD, 0, 0, 0x300);
        phdr(PT_INTERP, 0x280, 0x280, interp.len() as u64);
        phdr(PT_DYNAMIC, 0x240, 0x240, dynseg.len() as u64);
        phdr(PT_LOAD, 0x300, 0x300000, 0x100);
        buf[52..52 + ph.len()].copy_from_slice(&ph);
        buf
    }
    #[test]
    fn parses_dynamic_elf_both_endian() {
        for le in [true, false] {
            let mut src = toy_elf(le, EM_MIPS);
            let e = ElfInfo::parse(&mut src).unwrap();
            assert_eq!(e.class, 1);
            assert_eq!(e.data, if le { 1 } else { 2 });
            assert_eq!(e.machine, EM_MIPS);
            assert_eq!(e.etype, ET_EXEC);
            assert_eq!(e.entry, 0x400000);
            assert_eq!(e.interp.as_deref(), Some("/lib/ld-uClibc.so.0"));
            assert_eq!(e.needed, ["libc.so.0", "libnvram.so"]);
            assert_eq!(e.soname.as_deref(), Some("busybox"));
            assert_eq!(e.arch(), Some(if le { "mipsel" } else { "mipseb" }));
            assert!(e.describe().contains("mips32r2"), "{}", e.describe());
            assert_eq!(e.float_abi(), "legacy");
        }
    }
    #[test]
    fn rejects_non_elf_and_bad_class() {
        let mut src: &[u8] = b"#!/bin/sh\n";
        assert!(ElfInfo::parse(&mut src).unwrap_err().contains("not an ELF"));
        let mut src: &[u8] = b"\x7fELF\x07\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert!(ElfInfo::parse(&mut src).unwrap_err().contains("class"));
        let mut src: &[u8] = b"\x7fELF\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert!(ElfInfo::parse(&mut src).unwrap_err().contains("truncated"));
    }
    #[test]
    fn no_program_headers_means_no_dynamic_info() {
        let mut src = toy_elf(true, EM_MIPS);
        src[44] = 0;
        src[45] = 0;
        let e = ElfInfo::parse(&mut src).unwrap();
        assert!(e.interp.is_none());
        assert!(e.needed.is_empty());
        assert_eq!(e.arch(), Some("mipsel"));
    }
    #[test]
    fn arm_float_abi_from_flags() {
        let mut soft = toy_elf(true, EM_ARM);
        soft[36..40].copy_from_slice(&0x0500_0200u32.to_le_bytes());
        assert_eq!(ElfInfo::parse(&mut soft).unwrap().float_abi(), "soft");
        let mut hard = toy_elf(true, EM_ARM);
        hard[36..40].copy_from_slice(&0x0500_0400u32.to_le_bytes());
        assert_eq!(ElfInfo::parse(&mut hard).unwrap().float_abi(), "hard");
        assert_eq!(ElfInfo::parse(&mut hard).unwrap().arch(), Some("armel"));
    }
    #[test]
    fn truncated_file_does_not_panic() {
        let mut src = toy_elf(true, EM_MIPS);
        src.truncate(60);
        let e = ElfInfo::parse(&mut src).unwrap();
        assert!(e.needed.is_empty());
    }
    #[test]
    fn strtab_outside_every_load_segment_is_ignored() {
        let mut src = toy_elf(true, EM_MIPS);
        src[0x240 + 2 * 8 + 4..0x240 + 2 * 8 + 8].copy_from_slice(&0x9000u32.to_le_bytes());
        let e = ElfInfo::parse(&mut src).unwrap();
        assert!(e.needed.is_empty());
    }
    fn sections(fixed: &[u8], le: bool) -> Vec<(String, u64, u64, u64, u64, u64, u64)> {
        let n = |at: usize, w: usize| int(&fixed[at..at + w], le);
        let table = n(32, 4) as usize;
        let count = n(48, 2) as usize;
        let shstrtab = table + n(50, 2) as usize * 40;
        let names = &fixed[n(shstrtab + 16, 4) as usize..n(shstrtab + 16, 4) as usize + n(shstrtab + 20, 4) as usize];
        (1..count - 1)
            .map(|i| {
                let at = table + i * 40;
                let name = cstr(&names[n(at, 4) as usize..]);
                (name, n(at + 4, 4), n(at + 8, 4), n(at + 12, 4), n(at + 16, 4), n(at + 20, 4), n(at + 24, 4))
            })
            .collect()
    }
    #[test]
    fn rebuild_sections_without_a_symbol_table_only_adds_the_load_sections() {
        for le in [true, false] {
            let toy = toy_elf(le, EM_MIPS);
            assert!(!ElfInfo::parse(&mut &toy[..]).unwrap().sections);
            let fixed = rebuild_sections(&toy).unwrap();
            assert_eq!(&fixed[52..toy.len()], &toy[52..]);
            let names: Vec<_> = sections(&fixed, le).into_iter().map(|s| s.0).collect();
            assert_eq!(names, [".interp", ".dynamic", ".text", ".text"]);
            let e = ElfInfo::parse(&mut &fixed[..]).unwrap();
            assert!(e.sections);
            assert_eq!(e.needed, ["libc.so.0", "libnvram.so"]);
            assert_eq!(e.interp.as_deref(), Some("/lib/ld-uClibc.so.0"));
            assert!(rebuild_sections(&fixed).is_none());
        }
        assert!(rebuild_sections(b"#!/bin/sh\n").is_none());
        assert!(rebuild_sections(&b"\x7fELF\x01\x02"[..]).is_none());
    }
    fn toy_with_symbols(le: bool, gnu: bool) -> Vec<u8> {
        let mut buf = toy_elf(le, EM_MIPS);
        let num = |v: u64, n: usize| -> Vec<u8> {
            let mut out = v.to_le_bytes()[..n].to_vec();
            if !le {
                out.reverse();
            }
            out
        };
        buf[0x220..0x224].copy_from_slice(b"foo\0");
        let mut sym = vec![0u8; 16];
        sym[0..4].copy_from_slice(&num(0x20, 4));
        sym[4..8].copy_from_slice(&num(0x400100, 4));
        sym[8..12].copy_from_slice(&num(16, 4));
        sym[12] = 2;
        sym[14..16].copy_from_slice(&num(13, 2));
        buf[0x310..0x320].copy_from_slice(&sym);
        let words: Vec<u64> = if gnu { vec![1, 1, 1, 0, 0, 1, 1] } else { vec![1, 2, 1, 0, 0] };
        for (i, v) in words.iter().enumerate() {
            buf[0x340 + i * 4..0x344 + i * 4].copy_from_slice(&num(*v, 4));
        }
        for at in [52 + 8, 52 + 12] {
            buf[at..at + 4].copy_from_slice(&num(0x400000, 4));
        }
        for at in [52 + 16, 52 + 20] {
            buf[at..at + 4].copy_from_slice(&num(0x360, 4));
        }
        let mut dynseg = Vec::new();
        for (t, v) in [
            (DT_NEEDED, 1),
            (DT_NEEDED, 11),
            (DT_STRTAB, 0x400200),
            (DT_STRSZ, 0x24),
            (DT_SYMTAB, 0x400300),
            (if gnu { DT_GNU_HASH } else { DT_HASH }, 0x400340),
            (DT_NULL, 0),
        ] {
            dynseg.extend(num(t as u64, 4));
            dynseg.extend(num(v, 4));
        }
        buf[0x240..0x240 + dynseg.len()].copy_from_slice(&dynseg);
        for at in [52 + 2 * 32 + 16, 52 + 2 * 32 + 20] {
            buf[at..at + 4].copy_from_slice(&num(dynseg.len() as u64, 4));
        }
        buf[52 + 3 * 32 + 20..52 + 3 * 32 + 24].copy_from_slice(&num(0x140, 4));
        buf[52 + 3 * 32 + 24..52 + 3 * 32 + 28].copy_from_slice(&num(6, 4));
        buf
    }
    #[test]
    fn rebuild_sections_restores_the_dynamic_symbol_table() {
        for le in [true, false] {
            for gnu in [false, true] {
                let toy = toy_with_symbols(le, gnu);
                let fixed = rebuild_sections(&toy).unwrap();
                let mut want = toy.clone();
                want[0x310 + 14..0x310 + 16].copy_from_slice(&if le { [3u8, 0] } else { [0, 3] });
                let diff: Vec<usize> = (52..toy.len()).filter(|&i| fixed[i] != want[i]).collect();
                assert!(diff.is_empty(), "le={le} gnu={gnu} changed bytes it must not touch: {diff:?}");
                let secs = sections(&fixed, le);
                let names: Vec<_> = secs.iter().map(|s| s.0.as_str()).collect();
                let hash_name = if gnu { ".gnu.hash" } else { ".hash" };
                assert_eq!(names, [".interp", ".dynamic", ".text", ".data", ".bss", hash_name, ".dynsym", ".dynstr"]);
                let hash_size = if gnu { 28 } else { 20 };
                let (progbits, hash_type, flags) = (SHT_PROGBITS as u64, if gnu { SHT_GNU_HASH as u64 } else { SHT_HASH as u64 }, SHF_ALLOC as u64);
                assert_eq!(secs[2], (".text".into(), progbits, flags | SHF_EXECINSTR as u64, 0x400000, 0, 0x360, 0));
                assert_eq!(secs[3], (".data".into(), progbits, flags | SHF_WRITE as u64, 0x300000, 0x300, 0x100, 0));
                assert_eq!(secs[4], (".bss".into(), SHT_NOBITS as u64, flags | SHF_WRITE as u64, 0x300100, 0x400, 0x40, 0));
                assert_eq!(secs[5], (hash_name.into(), hash_type, flags, 0x400340, 0x340, hash_size, 7));
                assert_eq!(secs[6], (".dynsym".into(), SHT_DYNSYM as u64, flags, 0x400300, 0x300, 32, 8));
                assert_eq!(secs[7], (".dynstr".into(), SHT_STRTAB as u64, flags, 0x400200, 0x200, 0x24, 0));
                assert_eq!(int(&fixed[0x300 + 14..0x300 + 16], le), 0);
            }
        }
    }
    #[test]
    fn symbols_outside_every_load_segment_become_absolute() {
        for le in [true, false] {
            let mut toy = toy_with_symbols(le, false);
            let num = |v: u64, n: usize| -> Vec<u8> {
                let mut out = v.to_le_bytes()[..n].to_vec();
                if !le {
                    out.reverse();
                }
                out
            };
            toy[0x344..0x348].copy_from_slice(&num(4, 4));
            let mut more = vec![0u8; 32];
            more[4..8].copy_from_slice(&num(0x300040, 4));
            more[8..12].copy_from_slice(&num(8, 4));
            more[12] = 2;
            more[14..16].copy_from_slice(&num(13, 2));
            more[16 + 4..16 + 8].copy_from_slice(&num(0x9000, 4));
            more[16 + 12] = 2;
            more[16 + 14..16 + 16].copy_from_slice(&num(13, 2));
            toy[0x320..0x340].copy_from_slice(&more);
            let fixed = rebuild_sections(&toy).unwrap();
            let shndx = |i: usize| int(&fixed[0x300 + i * 16 + 14..0x300 + i * 16 + 16], le);
            let secs = sections(&fixed, le);
            let names: Vec<_> = secs.iter().map(|s| s.0.as_str()).collect();
            assert_eq!(names, [".interp", ".dynamic", ".text", ".data", ".bss", ".hash", ".dynsym", ".dynstr"]);
            assert_eq!(secs[2], (".text".into(), SHT_PROGBITS as u64, 6, 0x400000, 0, 0x360, 0));
            assert_eq!(secs[3], (".data".into(), SHT_PROGBITS as u64, 3, 0x300000, 0x300, 0x100, 0));
            assert_eq!((shndx(0), shndx(1), shndx(2), shndx(3)), (0, 3, 4, SHN_ABS as u64));
        }
    }
    #[test]
    fn parses_a_real_binary_when_one_is_available() {
        if let Ok(e) = ElfInfo::from_file(Path::new("/bin/sh")) {
            assert_eq!(e.machine, EM_X86_64);
            assert_eq!(e.class, 2);
            assert!(e.interp.as_deref().is_some_and(|i| i.starts_with('/')));
        }
    }
}
