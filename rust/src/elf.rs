//! ELF loading: the functions of a linked ELF64 x86-64 file and its data. TRUSTED.
//! A port of load_elf in mcv/contract.py.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use crate::x86::{decode, Insn, Res};

/// A data section as linked: what lies at [addr, addr + size). data is None for .bss.
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub writable: bool,
    pub data: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Image {
    pub sections: Vec<Section>,
    /// data symbol -> (address, size); names defined twice are left out
    pub objects: BTreeMap<String, (u64, u64)>,
}

/// A function's code: its symbol's bytes at addr, and the parts of it the compiler moved
/// elsewhere (gcc's "f.cold"), each (address, bytes). Control may pass between the parts.
pub struct Function {
    pub name: String,
    pub addr: u64,
    pub parts: Vec<(u64, Vec<u8>)>,
    pub image: Rc<Image>,
}

impl Function {
    pub fn spans(&self) -> Vec<(u64, u64)> {
        self.parts.iter().map(|(a, c)| (*a, *a + c.len() as u64)).collect()
    }
    pub fn holds(&self, pc: u64) -> bool {
        self.parts.iter().any(|(a, c)| *a <= pc && pc < *a + c.len() as u64)
    }
    pub fn decode(&self, pc: u64) -> Res<Insn> {
        for (a, c) in &self.parts {
            if *a <= pc && pc < *a + c.len() as u64 {
                return decode(c, (pc - *a) as usize, pc);
            }
        }
        Err(format!("{:x} is not in {}", pc, self.name))
    }
}

fn u16le(d: &[u8], o: usize) -> Res<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| "truncated file".to_string())
}
fn u32le(d: &[u8], o: usize) -> Res<u32> {
    d.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).ok_or_else(|| "truncated file".to_string())
}
fn u64le(d: &[u8], o: usize) -> Res<u64> {
    d.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).ok_or_else(|| "truncated file".to_string())
}

fn cstr(d: &[u8], o: usize) -> Res<String> {
    let rest = d.get(o..).ok_or_else(|| "truncated file".to_string())?;
    let n = rest.iter().position(|b| *b == 0).ok_or_else(|| "unterminated name".to_string())?;
    String::from_utf8(rest[..n].to_vec()).map_err(|_| "bad name".to_string())
}

/// (name index, type, flags, addr, offset, size, link)
struct Sh {
    name: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    off: u64,
    size: u64,
    link: u32,
}

/// "f.cold" or "f.cold.N": the f.
fn cold_home(name: &str) -> Option<&str> {
    let i = name.rfind(".cold")?;
    let (home, rest) = (&name[..i], &name[i + 5..]);
    let ok = rest.is_empty() || (rest.starts_with('.') && rest.len() > 1 && rest[1..].bytes().all(|b| b.is_ascii_digit()));
    if ok && !home.is_empty() {
        Some(home)
    } else {
        None
    }
}

pub fn load_elf(path: &str) -> Res<BTreeMap<String, Function>> {
    let d = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    if d.len() < 0x40 || &d[..6] != b"\x7fELF\x02\x01" || u16le(&d, 18)? != 62 {
        return Err("not a little-endian x86-64 ELF64 file".into());
    }
    let etype = u16le(&d, 16)?;
    let shoff = u64le(&d, 0x28)? as usize;
    let (shentsize, shnum) = (u16le(&d, 0x3A)? as usize, u16le(&d, 0x3C)? as usize);
    let mut secs = Vec::new();
    for i in 0..shnum {
        let o = shoff + i * shentsize;
        secs.push(Sh {
            name: u32le(&d, o)?,
            kind: u32le(&d, o + 4)?,
            flags: u64le(&d, o + 8)?,
            addr: u64le(&d, o + 16)?,
            off: u64le(&d, o + 24)?,
            size: u64le(&d, o + 32)?,
            link: u32le(&d, o + 40)?,
        });
    }
    let shstrndx = u16le(&d, 0x3E)? as usize;
    let shstr = secs.get(shstrndx).ok_or("bad section name table")?.off as usize;
    let mut image = Image::default();
    if etype != 1 {
        for sec in &secs {
            // SHF_ALLOC, not SHF_EXECINSTR or SHF_TLS; PROGBITS or NOBITS
            if sec.flags & 2 != 0 && sec.flags & 0x404 == 0 && (sec.kind == 1 || sec.kind == 8) && sec.size != 0 {
                let nm = cstr(&d, shstr + sec.name as usize)?;
                let data = if sec.kind == 1 {
                    let (a, b) = (sec.off as usize, sec.off as usize + sec.size as usize);
                    Some(d.get(a..b).ok_or("section outside the file")?.to_vec())
                } else {
                    None
                };
                image.sections.push(Section { name: nm, addr: sec.addr, size: sec.size, writable: sec.flags & 1 != 0, data });
            }
        }
        let mut spans: Vec<(u64, u64)> = image.sections.iter().map(|x| (x.addr, x.addr + x.size)).collect();
        spans.sort();
        if spans.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("overlapping data sections".into());
        }
    }
    let mut raw: Vec<(String, u64, Vec<u8>)> = Vec::new(); // a later symbol of a name replaces an earlier one
    let mut place: HashMap<String, usize> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    for sec in &secs {
        if sec.kind != 2 {
            continue; // SHT_SYMTAB
        }
        let stroff = secs.get(sec.link as usize).ok_or("bad string table")?.off as usize;
        let mut o = sec.off as usize;
        while o < (sec.off + sec.size) as usize {
            let name = u32le(&d, o)? as usize;
            let info = *d.get(o + 4).ok_or("truncated file")?;
            let shndx = u16le(&d, o + 6)? as usize;
            let (value, size) = (u64le(&d, o + 8)?, u64le(&d, o + 16)?);
            o += 24;
            if info & 15 == 1 && size != 0 && 0 < shndx && shndx < shnum && etype != 1 {
                let nm = cstr(&d, stroff + name)?; // STT_OBJECT
                if seen.contains(&nm) {
                    image.objects.remove(&nm);
                } else {
                    image.objects.insert(nm.clone(), (value, size));
                }
                seen.insert(nm);
                continue;
            }
            if info & 15 != 2 || size == 0 || !(0 < shndx && shndx < shnum) {
                continue;
            }
            let s = &secs[shndx];
            if s.kind != 1 || s.flags & 4 == 0 {
                continue; // must live in an executable PROGBITS section
            }
            let start = s.off as i128 + if etype == 1 { value as i128 } else { value as i128 - s.addr as i128 };
            if !(s.off as i128 <= start && start + size as i128 <= (s.off + s.size) as i128) {
                return Err("symbol outside its section".into());
            }
            let nm = cstr(&d, stroff + name)?;
            let code = d.get(start as usize..start as usize + size as usize).ok_or("symbol outside the file")?.to_vec();
            match place.get(&nm) {
                Some(at) => raw[*at] = (nm, value, code),
                None => {
                    place.insert(nm.clone(), raw.len());
                    raw.push((nm, value, code));
                }
            }
        }
    }
    let image = Rc::new(image);
    let mut funcs: BTreeMap<String, Function> = BTreeMap::new();
    for (nm, value, code) in raw {
        funcs.insert(nm.clone(), Function { name: nm, addr: value, parts: vec![(value, code)], image: image.clone() });
    }
    // gcc puts rarely run code of f into a symbol "f.cold" (or "f.cold.N"): a part of f, not a function.
    let colds: Vec<String> = funcs.keys().filter(|n| cold_home(n).is_some()).cloned().collect();
    for nm in colds {
        let home = cold_home(&nm).unwrap().to_string();
        if funcs.contains_key(&home) {
            let c = funcs.remove(&nm).unwrap();
            funcs.get_mut(&home).unwrap().parts.push(c.parts.into_iter().next().unwrap());
        }
    }
    Ok(funcs)
}
