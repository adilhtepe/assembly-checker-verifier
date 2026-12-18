//! x86-64 instruction decoder for the supported subset. TRUSTED.
//!
//! A port of mcv/x86.py, kept line for line where it can be: any byte sequence outside the
//! subset is an error, which the verifier turns into a rejection.

use crate::sse_table::{AVX, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, VEX_ONLY, PREDICATES, SHIFTS, TABLE, VEX, VEX_MNEMONICS, VEX_SHIFTS};

pub const REGS: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const CC: [&str; 16] = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"];
const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const MAXLEN: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Base {
    None,
    Rip,
    Reg(u8),
}

/// An operand. Sizes are in bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Op {
    /// register
    R { i: u8, s: u8 },
    /// high byte (bits 8-15) of rax/rcx/rdx/rbx
    H { i: u8 },
    /// immediate, sign-extended as encoded
    I(i64),
    /// memory; with base Rip the displacement is absolute
    M { base: Base, idx: Option<u8>, scale: u8, disp: i64, size: u8 },
    /// memory at an index in a vector register (a gather's): size is one element's, kind b'x' or b'y' the index's
    V { base: Option<u8>, idx: u8, scale: u8, disp: i64, size: u8, kind: u8 },
    /// xmm register
    X(u8),
    /// ymm register
    Y(u8),
    /// x87 register: st(i), or st
    T(Option<u8>),
}

impl Op {
    pub fn is_reg(&self) -> bool {
        matches!(self, Op::R { .. })
    }
    pub fn is_mem(&self) -> bool {
        matches!(self, Op::M { .. })
    }
}

#[derive(Clone, Debug)]
pub struct Insn {
    pub addr: u64,
    pub size: usize,
    pub mnem: &'static str,
    pub ops: Vec<Op>,
    pub w: u8,
    pub cc: Option<u8>,
    pub target: Option<i128>,
}

pub type Res<T> = Result<T, String>;

struct Dec<'a> {
    code: &'a [u8],
    p: usize,
    end: usize,
    rex: u8,
    xb: u8,
    xx: u8,
    xr: u8,
}

impl<'a> Dec<'a> {
    fn u8(&mut self) -> Res<u8> {
        if self.p >= self.end {
            return Err("truncated instruction".into());
        }
        self.p += 1;
        Ok(self.code[self.p - 1])
    }

    fn imm(&mut self, n: usize) -> Res<i64> {
        if self.p + n > self.end {
            return Err("truncated instruction".into());
        }
        let b = &self.code[self.p..self.p + n];
        self.p += n;
        let mut v: u64 = 0;
        for (k, x) in b.iter().enumerate() {
            v |= (*x as u64) << (8 * k);
        }
        let sh = 64 - 8 * n as u32;
        Ok(((v << sh) as i64) >> sh)
    }

    fn r(&self, i: u8, s: u8) -> Op {
        if s == 1 && self.rex == 0 && (4..=7).contains(&i) {
            return Op::H { i: i - 4 }; // ah, ch, dh, bh: only without a REX prefix
        }
        Op::R { i, s }
    }

    /// (raw reg field, r/m operand, extended reg index)
    fn modrm(&mut self, s: u8) -> Res<(u8, Op, u8)> {
        let m = self.u8()?;
        let (md, reg, rm) = (m >> 6, (m >> 3) & 7, m & 7);
        if md == 3 {
            return Ok((reg, self.r(rm | self.xb, s), reg | self.xr));
        }
        let mut base = Base::None;
        let mut idx = None;
        let (mut scale, mut disp) = (1u8, 0i64);
        if rm == 4 {
            let sib = self.u8()?;
            let i = ((sib >> 3) & 7) | self.xx;
            if i != 4 {
                idx = Some(i);
                scale = 1 << (sib >> 6);
            }
            if sib & 7 == 5 && md == 0 {
                disp = self.imm(4)?;
            } else {
                base = Base::Reg((sib & 7) | self.xb);
            }
        } else if rm == 5 && md == 0 {
            base = Base::Rip;
            disp = self.imm(4)?;
        } else {
            base = Base::Reg(rm | self.xb);
        }
        if md == 1 {
            disp = self.imm(1)?;
        } else if md == 2 {
            disp = self.imm(4)?;
        }
        Ok((reg, Op::M { base, idx, scale, disp, size: s }, reg | self.xr))
    }
}

fn sse_entry(pfx: u8, op: u8) -> Option<(&'static str, &'static str, u8)> {
    TABLE.iter().find(|e| e.0 == pfx && e.1 == op).map(|e| (e.2, e.3, e.4))
}

fn x(o: Op) -> Op {
    match o {
        Op::R { i, .. } => Op::X(i),
        o => o,
    }
}

const FA: [&str; 8] = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"];
const FI: [&str; 8] = ["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"];
/// Every x87 mnemonic (sorted).
pub const X87: [&str; 87] = [
    "f2xm1", "fabs", "fadd", "faddp", "fbld", "fbstp", "fchs", "fcmovb", "fcmovbe", "fcmove", "fcmovnb",
    "fcmovnbe", "fcmovne", "fcmovnu", "fcmovu", "fcom", "fcomi", "fcomip", "fcomp", "fcompp", "fcos",
    "fdecstp", "fdiv", "fdivp", "fdivr", "fdivrp", "ffree", "fiadd", "ficom", "ficomp", "fidiv", "fidivr",
    "fild", "fimul", "fincstp", "fist", "fistp", "fisttp", "fisub", "fisubr", "fld", "fld1", "fldcw",
    "fldenv", "fldl2e", "fldl2t", "fldlg2", "fldln2", "fldpi", "fldz", "fmul", "fmulp", "fnclex", "fninit",
    "fnop", "fnsave", "fnstcw", "fnstenv", "fnstsw", "fpatan", "fprem", "fprem1", "fptan", "frndint",
    "frstor", "fscale", "fsin", "fsincos", "fsqrt", "fst", "fstp", "fsub", "fsubp", "fsubr", "fsubrp", "ftst",
    "fucom", "fucomi", "fucomip", "fucomp", "fucompp", "fwait", "fxam", "fxch", "fxtract", "fyl2x", "fyl2xp1",
];

pub fn is_x87(mnem: &str) -> bool {
    X87.binary_search(&mnem).is_ok()
}

/// x87 with a memory operand, by opcode D8 to DF and reg field: (mnemonic, bytes).
fn x87_mem(b: u8, k: usize) -> Option<(&'static str, u8)> {
    let t: [Option<(&'static str, u8)>; 8] = match b {
        0xD8 => return Some((FA[k], 4)),
        0xDC => return Some((FA[k], 8)),
        0xDA => return Some((FI[k], 4)),
        0xDE => return Some((FI[k], 2)),
        0xD9 => [Some(("fld", 4)), None, Some(("fst", 4)), Some(("fstp", 4)), Some(("fldenv", 28)), Some(("fldcw", 2)),
                 Some(("fnstenv", 28)), Some(("fnstcw", 2))],
        0xDB => [Some(("fild", 4)), Some(("fisttp", 4)), Some(("fist", 4)), Some(("fistp", 4)), None, Some(("fld", 10)), None,
                 Some(("fstp", 10))],
        0xDD => [Some(("fld", 8)), Some(("fisttp", 8)), Some(("fst", 8)), Some(("fstp", 8)), Some(("frstor", 108)), None,
                 Some(("fnsave", 108)), Some(("fnstsw", 2))],
        _ => [Some(("fild", 2)), Some(("fisttp", 2)), Some(("fist", 2)), Some(("fistp", 2)), Some(("fbld", 10)), Some(("fild", 8)),
              Some(("fbstp", 10)), Some(("fistp", 8))],
    };
    t[k]
}

/// x87 between registers, by opcode and second byte: (mnemonic, operands) where 'i' is st(i), 's' st, 'a' ax.
fn x87_reg(b: u8, m2: u8) -> Option<(&'static str, &'static str)> {
    let one = |m: &'static str| Some((m, ""));
    match (b, m2) {
        (0xD9, 0xD0) => return one("fnop"),
        (0xD9, 0xE0..=0xFF) => {
            const T: [&str; 32] = ["fchs", "fabs", "", "", "ftst", "fxam", "", "", "fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2",
                                   "fldln2", "fldz", "", "f2xm1", "fyl2x", "fptan", "fpatan", "fxtract", "fprem1", "fdecstp",
                                   "fincstp", "fprem", "fyl2xp1", "fsqrt", "fsincos", "frndint", "fscale", "fsin", "fcos"];
            let m = T[(m2 - 0xE0) as usize];
            return if m.is_empty() { None } else { one(m) };
        }
        (0xDA, 0xE9) => return one("fucompp"),
        (0xDB, 0xE2) => return one("fnclex"),
        (0xDB, 0xE3) => return one("fninit"),
        (0xDE, 0xD9) => return one("fcompp"),
        (0xDF, 0xE0) => return Some(("fnstsw", "a")),
        _ => {}
    }
    let k = ((m2 >> 3) & 7) as usize;
    let e = |m: &'static str, f: &'static str| Some((m, f));
    match (b, k) {
        (0xD8, 2) | (0xD8, 3) => e(FA[k], "i"),
        (0xD8, _) => e(FA[k], "si"),
        (0xD9, 0) => e("fld", "i"),
        (0xD9, 1) => e("fxch", "i"),
        (0xDA, 0..=3) => e(["fcmovb", "fcmove", "fcmovbe", "fcmovu"][k], "si"),
        (0xDB, 0..=3) => e(["fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"][k], "si"),
        (0xDB, 5) => e("fucomi", "si"),
        (0xDB, 6) => e("fcomi", "si"),
        (0xDC, 0) | (0xDC, 1) | (0xDC, 4..=7) => e(["fadd", "fmul", "", "", "fsubr", "fsub", "fdivr", "fdiv"][k], "is"),
        (0xDD, 0) => e("ffree", "i"),
        (0xDD, 2..=5) => e(["fst", "fstp", "fucom", "fucomp"][k - 2], "i"),
        (0xDE, 0) | (0xDE, 1) | (0xDE, 4..=7) => e(["faddp", "fmulp", "", "", "fsubrp", "fsubp", "fdivrp", "fdivp"][k], "is"),
        (0xDF, 5) => e("fucomip", "si"),
        (0xDF, 6) => e("fcomip", "si"),
        _ => None,
    }
}

pub fn is_sse(mnem: &str) -> bool {
    MNEMONICS.binary_search(&mnem).is_ok() || VEX_MNEMONICS.binary_search(&mnem).is_ok() || LEGACY_MNEMONICS.binary_search(&mnem).is_ok()
}

/// An operand of a VEX instruction: a register of the kind given, or memory of the size given.
fn kind(o: Op, k: u8, size: u8, g: u8) -> Op {
    match o {
        Op::R { i, .. } => match k {
            b'r' => Op::R { i, s: g },
            b'y' => Op::Y(i),
            _ => Op::X(i),
        },
        Op::M { base, idx, scale, disp, .. } => Op::M { base, idx, scale, disp, size },
        o => o,
    }
}

fn vreg(k: u8, i: u8) -> Op {
    if k == b'y' {
        Op::Y(i)
    } else {
        Op::X(i)
    }
}

/// An instruction with a VEX prefix (C5: two bytes, C4: three): (mnemonic, operands, width).
fn vex(d: &mut Dec, b: u8) -> Res<(&'static str, Vec<Op>, u8)> {
    let b1 = d.u8()?;
    let (mp, w, b2);
    if b == 0xC5 {
        mp = 1;
        w = 0;
        b2 = b1;
        d.xr = (!b1 >> 4) & 8;
    } else {
        mp = b1 & 31;
        b2 = d.u8()?;
        d.xr = (!b1 >> 4) & 8;
        d.xx = (!b1 >> 3) & 8;
        d.xb = (!b1 >> 2) & 8;
        w = b2 >> 7;
    }
    let op = d.u8()?;
    let (pfx, l, v) = (b2 & 3, (b2 >> 2) & 1, (!b2 >> 3) & 15);
    // BMI1 and BMI2, by (map, prefix, opcode); "" is a group, by the reg field
    let bmi = match (mp, pfx, op) {
        (2, 0, 0xF2) => Some("andn"),
        (2, 0, 0xF3) => Some(""),
        (2, 0, 0xF5) => Some("bzhi"),
        (2, 0, 0xF7) => Some("bextr"),
        (2, 3, 0xF5) => Some("pdep"),
        (2, 2, 0xF5) => Some("pext"),
        (2, 3, 0xF6) => Some("mulx"),
        (2, 2, 0xF7) => Some("sarx"),
        (2, 1, 0xF7) => Some("shlx"),
        (2, 3, 0xF7) => Some("shrx"),
        (3, 3, 0xF0) => Some("rorx"),
        _ => None,
    };
    if let Some(mnem) = bmi {
        // on general registers of 4 or 8 bytes: VEX.vvvv names one of them
        let g: u8 = if w != 0 { 8 } else { 4 };
        if l != 0 {
            return Err(format!("{} with VEX.L = 1", if mnem.is_empty() { "vex group 17" } else { mnem }));
        }
        let (k, rm, reg) = d.modrm(g)?;
        if mnem.is_empty() {
            // group 17: the destination is vvvv
            let m = match k {
                1 => "blsr",
                2 => "blsmsk",
                3 => "blsi",
                _ => return Err(format!("vex group 17 /{}", k)),
            };
            return Ok((m, vec![d.r(v, g), rm], g));
        }
        if mnem == "rorx" {
            if v != 0 {
                return Err("rorx with VEX.vvvv".into());
            }
            let i = d.imm(1)? & 0xFF;
            return Ok((mnem, vec![d.r(reg, g), rm, Op::I(i)], g));
        }
        if matches!(mnem, "andn" | "pdep" | "pext" | "mulx") {
            return Ok((mnem, vec![d.r(reg, g), d.r(v, g), rm], g));
        }
        return Ok((mnem, vec![d.r(reg, g), rm, d.r(v, g)], g)); // bzhi, bextr, sarx, shlx, shrx
    }
    vec(d, mp, pfx, op, w, l, v, false)
}

/// Is this entry of AVX also an instruction without VEX (SSE3, SSSE3, SSE4.1)?
fn legacy_entry(mp: u8, pfx: u8, op: u8, w: u8) -> bool {
    AVX.iter().any(|e| e.0 == mp && e.1 == pfx && e.2 == op && e.3 == w && (e.5 == "xx0" || (e.7).0 != 255 && !VEX_ONLY.contains(&e.4)))
}

/// The instruction of map mp (1: 0F, 2: 0F 38, 3: 0F 3A) after a VEX prefix, or, if legacy, one of
/// SSE3, SSSE3 or SSE4.1 after its mandatory prefix: the same entry without the extra register.
#[allow(clippy::too_many_arguments)]
fn vec(d: &mut Dec, mp: u8, pfx: u8, op: u8, w: u8, l: u8, v: u8, legacy: bool) -> Res<(&'static str, Vec<Op>, u8)> {
    let g: u8 = if w != 0 { 8 } else { 4 };
    let name =
        || format!("opcode {}{}.{}.{:02x}", if legacy { "" } else { "vex." }, mp, ["", "66", "f3", "f2"][pfx as usize], op);
    if legacy {
        if !legacy_entry(mp, pfx, op, w) {
            return Err(name());
        }
    } else if mp == 1 && pfx == 1 && matches!(op, 0x71 | 0x72 | 0x73) {
        let (k, rm, _) = d.modrm(16)?;
        let found = VEX_SHIFTS.iter().find(|e| e.0 == op && e.1 == k).map(|e| e.2);
        return match (found, rm) {
            (Some(m), Op::R { i, .. }) if w == 0 => {
                let yk = if l != 0 { b'y' } else { b'x' };
                Ok((m, vec![vreg(yk, v), vreg(yk, i), Op::I(d.imm(1)?)], 1))
            }
            _ => Err(format!("{} /{}", name(), k)),
        };
    }
    let (mut mnem, form, mut nds, sz): (&'static str, &'static str, u8, (u8, u8, u8));
    if let Some(e) = AVX.iter().find(|e| e.0 == mp && e.1 == pfx && e.2 == op && e.3 == w) {
        mnem = e.4;
        form = e.5;
        nds = e.6;
        sz = if l != 0 { e.8 } else { e.7 };
        if legacy {
            mnem = &mnem[1..];
            nds = 0;
        } else if form == "xx0" {
            return Err(name());
        }
    } else {
        let t = if mp == 1 { TABLE.iter().find(|e| e.0 == pfx && e.1 == op) } else { None };
        match t {
            Some(t) if w == 0 || matches!(t.3, "xr" | "mr" | "rx") => {
                let e = VEX.iter().find(|e| e.0 == pfx && e.1 == op).unwrap();
                mnem = e.2;
                form = t.3;
                nds = e.3;
                sz = if l != 0 { e.4 } else { (t.4, if form == "rxr" { b'r' } else { b'x' }, b'x') };
            }
            _ => return Err(name()),
        }
    }
    if sz.0 == 255 {
        return Err(format!("{} with VEX.L = {}", name(), l));
    }
    let (size, dk, sk) = sz;
    let ops: Vec<Op>;
    if form == "z" {
        if l != 0 {
            mnem = "vzeroall";
        }
        ops = vec![];
    } else if form == "xr" || form == "mr" {
        let (_, rm, reg) = d.modrm(g)?;
        if (op == 0x6E || op == 0x7E) && g == 8 {
            mnem = "vmovq";
        }
        ops = if form == "mr" {
            vec![rm, Op::X(reg)]
        } else if nds != 0 {
            vec![Op::X(reg), Op::X(v), rm]
        } else {
            vec![Op::X(reg), rm]
        };
    } else if form == "rx" {
        let (_, rm, reg) = d.modrm(size)?;
        ops = vec![Op::R { i: reg, s: g }, kind(rm, b'x', size, g)];
    } else if form == "vsib" {
        let (mem, idx, reg) = vsib(d, sk, size, mnem)?;
        if reg == v || reg == idx || v == idx {
            return Err(format!("{} with a register used twice", mnem)); // (an invalid opcode)
        }
        ops = vec![vreg(dk, reg), mem, vreg(dk, v)];
    } else {
        let (_, rm, reg) = d.modrm(16)?;
        if rm.is_reg() {
            if form == "xm" || form == "mxm" || mp == 1 && MEM_ONLY.contains(&(pfx, op)) {
                return Err(format!("{} between registers", mnem));
            }
            if mp == 1 && (op == 0x12 || op == 0x16) {
                mnem = match mnem {
                    "vmovlps" => "vmovhlps",
                    "vmovhps" => "vmovlhps",
                    m => m,
                };
            }
        } else if form == "rxr" || form == "rxi" {
            return Err(format!("{} with a memory operand", mnem));
        }
        if nds == 2 {
            nds = rm.is_reg() as u8;
        }
        let src = kind(rm, sk, size, g);
        let dst = if dk == b'r' { Op::R { i: reg, s: 4 } } else { vreg(dk, reg) };
        let mut o = vec![dst];
        if nds != 0 {
            o.push(vreg(dk, v));
        }
        match form {
            "mx" => {
                o = vec![kind(rm, dk, size, g)];
                if nds != 0 {
                    o.push(Op::X(v));
                }
                o.push(vreg(sk, reg));
            }
            "mxm" => o = vec![kind(rm, dk, size, g), vreg(sk, v), vreg(sk, reg)],
            "mxi" => o = vec![kind(rm, dk, size, g), vreg(sk, reg), Op::I(d.imm(1)?)],
            "ri" => o = vec![kind(rm, b'r', size, g), Op::X(reg), Op::I(d.imm(1)?)],
            "xri" => {
                o.push(kind(rm, b'r', size, g));
                o.push(Op::I(d.imm(1)?));
            }
            "xxi" | "rxi" => {
                o.push(src);
                o.push(Op::I(d.imm(1)?));
            }
            "xx4" => {
                let k = (d.imm(1)? & 0xFF) as u8;
                if k & 15 != 0 {
                    return Err(format!("{} with low bits in its register byte", mnem));
                }
                o.push(src);
                o.push(vreg(dk, k >> 4));
            }
            "cmpi" => {
                let k = (d.imm(1)? & 0xFF) as usize;
                if k >= PREDICATES.len() {
                    return Err(format!("{} predicate {}", mnem, k));
                }
                mnem = vex_name(format!("vcmp{}{}", PREDICATES[k], &mnem[mnem.len() - 2..]));
                o.push(src);
            }
            "xx0" => {
                o.push(src);
                o.push(Op::X(0));
            }
            _ => o.push(src), // xx, xm, rxr, cmp
        }
        ops = o;
    }
    if nds == 0 && v != 0 {
        return Err(format!("{} with VEX.vvvv", mnem)); // (an invalid opcode)
    }
    let width = if matches!(ops.last(), Some(Op::I(_))) { 1 } else { g };
    Ok((mnem, ops, width))
}

/// A memory operand whose index is a vector register, that register, and the reg field.
fn vsib(d: &mut Dec, kind: u8, size: u8, mnem: &str) -> Res<(Op, u8, u8)> {
    let m = d.u8()?;
    let (md, reg, rm) = (m >> 6, (m >> 3) & 7 | d.xr, m & 7);
    if md == 3 || rm != 4 {
        return Err(format!("{} without a vector index", mnem)); // (an invalid opcode)
    }
    let sib = d.u8()?;
    let base = if sib & 7 == 5 && md == 0 { None } else { Some((sib & 7) | d.xb) };
    let disp = if base.is_none() || md == 2 {
        d.imm(4)?
    } else if md == 1 {
        d.imm(1)?
    } else {
        0
    };
    let idx = ((sib >> 3) & 7) | d.xx;
    Ok((Op::V { base, idx, scale: 1 << (sib >> 6), disp, size, kind }, idx, reg))
}

fn vex_name(s: String) -> &'static str {
    match VEX_MNEMONICS.binary_search(&s.as_str()) {
        Ok(k) => VEX_MNEMONICS[k],
        Err(_) => unreachable!(),
    }
}

fn static_name(s: String) -> &'static str {
    // cmp<predicate><suffix>: one of a fixed set (8 predicates x 4 suffixes), found in MNEMONICS
    match MNEMONICS.binary_search(&s.as_str()) {
        Ok(k) => MNEMONICS[k],
        Err(_) => unreachable!(),
    }
}

/// Decode one instruction at code[off], whose address is addr.
const BITS: [&str; 4] = ["bt", "bts", "btr", "btc"];
const LOCKABLE: [&str; 17] = [
    "add", "or", "adc", "sbb", "and", "sub", "xor", "inc", "dec", "neg", "not", "xchg", "bts", "btr", "btc", "cmpxchg", "xadd",
];

pub fn decode(code: &[u8], off: usize, addr: u64) -> Res<Insn> {
    let mut d = Dec { code, p: off, end: code.len(), rex: 0, xb: 0, xx: 0, xr: 0 };
    let (mut p66, mut rep, mut repne, mut seg, mut notrack, mut lock) = (false, false, false, false, false, false);
    let mut b = d.u8()?;
    while matches!(b, 0x66 | 0xF3 | 0xF2 | 0x2E | 0x3E | 0x26 | 0x36 | 0xF0) {
        match b {
            0x66 => p66 = true,
            0xF0 => lock = true,
            0xF3 => rep = true,
            0xF2 => repne = true,
            0x3E => notrack = true, // (on an indirect branch: no endbr64 needed at the target)
            _ => seg = true,
        }
        b = d.u8()?;
    }
    if (0x40..=0x4F).contains(&b) {
        d.rex = b;
        b = d.u8()?;
    }
    let rex = d.rex;
    let w_: u8 = if rex & 8 != 0 { 8 } else if p66 { 2 } else { 4 };
    d.xb = (rex & 1) << 3;
    d.xx = (rex & 2) << 2;
    d.xr = (rex & 4) << 1;
    let xb = d.xb;

    let mut cc: Option<u8> = None;
    let mut w = w_;
    let mnem: &'static str;
    let mut ops: Vec<Op> = Vec::new();
    let mut rel: Option<i64> = None;
    let i4 = |w: u8| -> usize { (if w < 4 { w } else { 4 }) as usize };

    if b < 0x40 && (b & 7) < 6 {
        let form = b & 7;
        w = if matches!(form, 0 | 2 | 4) { 1 } else { w_ };
        if form < 4 {
            let (_, rm, reg) = d.modrm(w)?;
            ops = if form < 2 { vec![rm, d.r(reg, w)] } else { vec![d.r(reg, w), rm] };
        } else {
            let v = d.imm(i4(w))?;
            ops = vec![d.r(0, w), Op::I(v)];
        }
        mnem = ALU[(b >> 3) as usize];
    } else if (0x50..=0x5F).contains(&b) {
        mnem = if b < 0x58 { "push" } else { "pop" };
        ops = vec![d.r((b & 7) | xb, 8)];
        w = 8;
    } else if b == 0x63 && rex & 8 != 0 {
        let (_, rm, reg) = d.modrm(4)?;
        mnem = "movsxd";
        ops = vec![d.r(reg, 8), rm];
    } else if b == 0x68 || b == 0x6A {
        mnem = "push";
        ops = vec![Op::I(d.imm(if b == 0x68 { 4 } else { 1 })?)];
        w = 8;
    } else if b == 0x69 || b == 0x6B {
        let (_, rm, reg) = d.modrm(w_)?;
        let v = d.imm(if b == 0x69 { i4(w_) } else { 1 })?;
        mnem = "imul";
        ops = vec![d.r(reg, w_), rm, Op::I(v)];
    } else if (0x70..=0x7F).contains(&b) {
        mnem = "jcc";
        cc = Some(b & 15);
        rel = Some(d.imm(1)?);
    } else if matches!(b, 0x80 | 0x81 | 0x83) {
        w = if b == 0x80 { 1 } else { w_ };
        let (k, rm, _) = d.modrm(w)?;
        let v = d.imm(if b == 0x81 { i4(w) } else { 1 })?;
        mnem = ALU[k as usize];
        ops = vec![rm, Op::I(v)];
    } else if b == 0x84 || b == 0x85 {
        w = if b == 0x84 { 1 } else { w_ };
        let (_, rm, reg) = d.modrm(w)?;
        mnem = "test";
        ops = vec![rm, d.r(reg, w)];
    } else if b == 0x86 || b == 0x87 {
        w = if b == 0x86 { 1 } else { w_ };
        let (_, rm, reg) = d.modrm(w)?;
        mnem = "xchg";
        ops = vec![rm, d.r(reg, w)];
    } else if (0x88..=0x8B).contains(&b) {
        w = if b == 0x88 || b == 0x8A { 1 } else { w_ };
        let (_, rm, reg) = d.modrm(w)?;
        mnem = "mov";
        ops = if b < 0x8A { vec![rm, d.r(reg, w)] } else { vec![d.r(reg, w), rm] };
    } else if b == 0x8D {
        let (_, rm, reg) = d.modrm(0)?;
        if !rm.is_mem() {
            return Err("lea with register operand".into());
        }
        mnem = "lea";
        ops = vec![d.r(reg, w_), rm];
    } else if b == 0x90 && rex & 1 == 0 {
        mnem = "nop";
    } else if (0xD8..=0xDF).contains(&b) {
        // x87
        if p66 {
            return Err("operand-size prefix on an x87 instruction".into()); // (it would halve fldenv, fnstenv, frstor and fnsave)
        }
        if d.p < d.end && d.code[d.p] >= 0xC0 {
            let m2 = d.u8()?;
            let Some((m, form)) = x87_reg(b, m2) else {
                return Err(format!("opcode {:02x} {:02x}", b, m2));
            };
            mnem = m;
            ops = form
                .chars()
                .map(|c| match c {
                    'i' => Op::T(Some(m2 & 7)),
                    's' => Op::T(None),
                    _ => Op::R { i: RAX, s: 2 },
                })
                .collect();
        } else {
            let (k, rm, _) = d.modrm(0)?;
            let Some((m, size)) = x87_mem(b, k as usize) else {
                return Err(format!("opcode {:02x} /{}", b, k));
            };
            mnem = m;
            ops = vec![match rm {
                Op::M { base, idx, scale, disp, .. } => Op::M { base, idx, scale, disp, size },
                o => o,
            }];
        }
    } else if b == 0x9B {
        mnem = "fwait";
    } else if b == 0xC4 || b == 0xC5 {
        if p66 || rep || repne || lock || rex != 0 {
            return Err("prefix before VEX".into()); // (an invalid opcode)
        }
        let (m, o, width) = vex(&mut d, b)?;
        mnem = m;
        ops = o;
        w = width;
    } else if (0x90..=0x97).contains(&b) {
        // xchg r, rax (90 with REX.B is xchg r8, rax, not nop)
        mnem = "xchg";
        ops = vec![d.r((b & 7) | xb, w_), d.r(0, w_)];
    } else if b == 0x98 && w_ >= 4 {
        mnem = if w_ == 8 { "cdqe" } else { "cwde" };
    } else if b == 0x99 && w_ >= 4 {
        mnem = if w_ == 8 { "cqo" } else { "cdq" };
    } else if b == 0xA8 || b == 0xA9 {
        w = if b == 0xA8 { 1 } else { w_ };
        let v = d.imm(i4(w))?;
        mnem = "test";
        ops = vec![d.r(0, w), Op::I(v)];
    } else if (0xB0..=0xB7).contains(&b) {
        let v = d.imm(1)?;
        mnem = "mov";
        ops = vec![d.r((b & 7) | xb, 1), Op::I(v)];
        w = 1;
    } else if (0xB8..=0xBF).contains(&b) {
        let v = d.imm(w_ as usize)?;
        mnem = "mov";
        ops = vec![d.r((b & 7) | xb, w_), Op::I(v)];
    } else if matches!(b, 0xC0 | 0xC1 | 0xD0 | 0xD1 | 0xD2 | 0xD3) {
        w = if matches!(b, 0xC0 | 0xD0 | 0xD2) { 1 } else { w_ };
        let (k, rm, _) = d.modrm(w)?;
        mnem = match k {
            0 => "rol",
            1 => "ror",
            4 => "shl",
            5 => "shr",
            7 => "sar",
            _ => return Err(format!("shift group /{}", k)),
        };
        let cnt = if b < 0xD0 {
            Op::I(d.imm(1)? & 0xFF)
        } else if b < 0xD2 {
            Op::I(1)
        } else {
            Op::R { i: RCX, s: 1 }
        };
        ops = vec![rm, cnt];
    } else if b == 0xC3 {
        mnem = "ret";
    } else if b == 0xC9 {
        mnem = "leave";
    } else if b == 0xCC {
        mnem = "int3";
    } else if b == 0xC6 || b == 0xC7 {
        w = if b == 0xC6 { 1 } else { w_ };
        let (k, rm, _) = d.modrm(w)?;
        if k != 0 {
            return Err(format!("C6/C7 /{}", k));
        }
        let v = d.imm(i4(w))?;
        mnem = "mov";
        ops = vec![rm, Op::I(v)];
    } else if matches!(b, 0xAA | 0xAB | 0xA4 | 0xA5) && rep {
        // rep stos, rep movs: rcx elements at rdi (from rsi)
        w = if b == 0xAA || b == 0xA4 { 1 } else { w_ };
        let dst = Op::M { base: Base::Reg(RDI), idx: None, scale: 1, disp: 0, size: w };
        if b >= 0xAA {
            mnem = "stos";
            ops = vec![dst, d.r(0, w)];
        } else {
            mnem = "movs";
            ops = vec![dst, Op::M { base: Base::Reg(RSI), idx: None, scale: 1, disp: 0, size: w }];
        }
    } else if matches!(b, 0xAA | 0xAB | 0xA4 | 0xA5 | 0xAC | 0xAD) && !rep {
        // one element: stos, movs, lods
        w = if b & 1 == 0 { 1 } else { w_ };
        let dst = Op::M { base: Base::Reg(RDI), idx: None, scale: 1, disp: 0, size: w };
        let src = Op::M { base: Base::Reg(RSI), idx: None, scale: 1, disp: 0, size: w };
        match b & 0xFE {
            0xAA => {
                mnem = "stos1";
                ops = vec![dst, d.r(0, w)];
            }
            0xA4 => {
                mnem = "movs1";
                ops = vec![dst, src];
            }
            _ => {
                mnem = "lods";
                ops = vec![d.r(0, w), src];
            }
        }
    } else if matches!(b, 0xA6 | 0xA7 | 0xAE | 0xAF) {
        // cmps, scas: one element, or with repe or repne up to rcx of them
        w = if b & 1 == 0 { 1 } else { w_ };
        let dst = Op::M { base: Base::Reg(RDI), idx: None, scale: 1, disp: 0, size: w };
        let src = Op::M { base: Base::Reg(RSI), idx: None, scale: 1, disp: 0, size: w };
        let many = rep || repne;
        if b < 0xA8 {
            mnem = if many { "cmps" } else { "cmps1" };
            ops = vec![src, dst];
        } else {
            mnem = if many { "scas" } else { "scas1" };
            ops = vec![d.r(0, w), dst];
        }
        // (which outcome goes on: equal, or not equal)
        cc = if rep { Some(4) } else if repne { Some(5) } else { None };
        if rep && repne {
            return Err("conflicting prefixes".into());
        }
    } else if matches!(b, 0xF5 | 0xF8 | 0xF9) {
        mnem = match b {
            0xF5 => "cmc",
            0xF8 => "clc",
            _ => "stc",
        };
    } else if b == 0xE8 {
        mnem = "call";
        rel = Some(d.imm(4)?);
    } else if b == 0xE9 || b == 0xEB {
        mnem = "jmp";
        rel = Some(d.imm(if b == 0xE9 { 4 } else { 1 })?);
    } else if b == 0xF6 || b == 0xF7 {
        w = if b == 0xF6 { 1 } else { w_ };
        let (k, rm, _) = d.modrm(w)?;
        if k < 2 {
            let v = d.imm(i4(w))?;
            mnem = "test";
            ops = vec![rm, Op::I(v)];
        } else {
            mnem = ["not", "neg", "mul", "imul1", "div", "idiv"][(k - 2) as usize];
            ops = vec![rm];
        }
    } else if b == 0xFE || b == 0xFF {
        w = if b == 0xFE { 1 } else { w_ };
        let (k, rm, _) = d.modrm(w)?;
        if k < 2 {
            mnem = if k == 0 { "inc" } else { "dec" };
            ops = vec![rm];
        } else if b == 0xFF && matches!(k, 2 | 4 | 6) {
            if p66 {
                return Err("16-bit branch or push".into());
            }
            let rm = match rm {
                Op::R { i, .. } => Op::R { i, s: 8 },
                Op::M { base, idx, scale, disp, .. } => Op::M { base, idx, scale, disp, size: 8 },
                o => o,
            };
            mnem = match k {
                2 => "call_ind",
                4 => "jmp_ind",
                _ => "push",
            };
            ops = vec![rm];
            w = 8;
        } else {
            return Err(format!("FE/FF /{}", k));
        }
    } else if b == 0x0F {
        b = d.u8()?;
        if b == 0x0B {
            mnem = "ud2";
        } else if b == 0x1F {
            let (k, _, _) = d.modrm(w_)?;
            if k != 0 {
                return Err(format!("0F 1F /{}", k));
            }
            mnem = "nop";
        } else if b == 0x1E && rep && rex == 0 && d.u8()? == 0xFA {
            mnem = "endbr64";
        } else if (0x40..=0x4F).contains(&b) {
            let (_, rm, reg) = d.modrm(w_)?;
            mnem = "cmov";
            cc = Some(b & 15);
            ops = vec![d.r(reg, w_), rm];
        } else if (0x80..=0x8F).contains(&b) {
            mnem = "jcc";
            cc = Some(b & 15);
            rel = Some(d.imm(4)?);
        } else if (0x90..=0x9F).contains(&b) {
            let (_, rm, _) = d.modrm(1)?;
            mnem = "set";
            cc = Some(b & 15);
            ops = vec![rm];
            w = 1;
        } else if b == 0xAF {
            let (_, rm, reg) = d.modrm(w_)?;
            mnem = "imul";
            ops = vec![d.r(reg, w_), rm];
        } else if b == 0xA3 && !p66 {
            let (_, rm, reg) = d.modrm(w_)?;
            if rm.is_mem() {
                return Err("bt with a memory operand".into()); // (it may address memory beyond the operand)
            }
            mnem = "bt";
            ops = vec![rm, d.r(reg, w_)];
        } else if b == 0xBA && !p66 {
            // bt, bts, btr, btc r/m, imm8: one bit of the operand itself
            let (k, rm, _) = d.modrm(w_)?;
            if k < 4 {
                return Err(format!("0f ba /{}", k));
            }
            mnem = BITS[(k - 4) as usize];
            ops = vec![rm, Op::I(d.imm(1)? & 0xFF)];
        } else if matches!(b, 0xAB | 0xB3 | 0xBB) && !p66 {
            // bts, btr, btc r, reg
            let (_, rm, reg) = d.modrm(w_)?;
            if rm.is_mem() {
                return Err("bit operation with a memory operand and a register index".into()); // (as bt)
            }
            mnem = BITS[match b {
                0xAB => 1,
                0xB3 => 2,
                _ => 3,
            }];
            ops = vec![rm, d.r(reg, w_)];
        } else if matches!(b, 0xA4 | 0xA5 | 0xAC | 0xAD) && !p66 {
            // shld, shrd r/m, reg, imm8 or cl
            let (_, rm, reg) = d.modrm(w_)?;
            let cnt = if b & 1 == 0 { Op::I(d.imm(1)? & 0xFF) } else { Op::R { i: RCX, s: 1 } };
            mnem = if b < 0xA8 { "shld" } else { "shrd" };
            ops = vec![rm, d.r(reg, w_), cnt];
        } else if matches!(b, 0xB0 | 0xB1 | 0xC0 | 0xC1) {
            // cmpxchg, xadd r/m, reg
            w = if b & 1 == 0 { 1 } else { w_ };
            let (_, rm, reg) = d.modrm(w)?;
            mnem = if b < 0xC0 { "cmpxchg" } else { "xadd" };
            ops = vec![rm, d.r(reg, w)];
        } else if (0xC8..=0xCF).contains(&b) && !p66 {
            mnem = "bswap";
            ops = vec![d.r((b & 7) | xb, w_)];
        } else if (b == 0xBC || b == 0xBD) && !p66 && !repne {
            // with F3: tzcnt, lzcnt, which a processor without them runs as bsf, bsr
            let (_, rm, reg) = d.modrm(w_)?;
            mnem = match (rep, b & 1) {
                (true, 0) => "tzcnt",
                (true, _) => "lzcnt",
                (false, 0) => "bsf",
                (false, _) => "bsr",
            };
            ops = vec![d.r(reg, w_), rm];
        } else if b == 0xB8 && rep && !p66 && !repne {
            let (_, rm, reg) = d.modrm(w_)?;
            mnem = "popcnt";
            ops = vec![d.r(reg, w_), rm];
        } else if matches!(b, 0xB6 | 0xB7 | 0xBE | 0xBF) {
            let (_, rm, reg) = d.modrm(if b & 1 == 0 { 1 } else { 2 })?;
            mnem = if b < 0xBE { "movzx" } else { "movsx" };
            ops = vec![d.r(reg, w_), rm];
        } else {
            // an SSE instruction 0F op
            let op = b;
            if (p66 as u8) + (rep as u8) + (repne as u8) > 1 {
                return Err("conflicting SSE prefixes".into());
            }
            let pfx: u8 = if p66 { 1 } else if rep { 2 } else if repne { 3 } else { 0 };
            let g: u8 = if rex & 8 != 0 { 8 } else { 4 }; // a general register operand: REX.W, never 66
            let shift = pfx == 1 && matches!(op, 0x71 | 0x72 | 0x73);
            let ent = sse_entry(pfx, op);
            let old = if op == 0x38 || op == 0x3A {
                let o2 = d.u8()?;
                if op == 0x38 && matches!(o2, 0xF0 | 0xF1) && matches!(pfx, 0 | 3) {
                    let (_, rm, reg) = d.modrm(if pfx != 0 && o2 == 0xF0 { 1 } else { g })?;
                    if pfx != 0 {
                        // crc32 of a byte, or of 4 or 8: into 32 bits
                        Some(("crc32", vec![d.r(reg, g), rm], g))
                    } else if !matches!(rm, Op::M { .. }) {
                        return Err("movbe between registers".into());
                    } else if o2 == 0xF0 {
                        Some(("movbe", vec![d.r(reg, g), rm], g))
                    } else {
                        Some(("movbe", vec![rm, d.r(reg, g)], g))
                    }
                } else {
                    Some(vec(&mut d, if op == 0x38 { 2 } else { 3 }, pfx, o2, (rex >> 3) & 1, 0, 0, true)?)
                }
            } else if ent.is_none() && legacy_entry(1, pfx, op, (rex >> 3) & 1) {
                Some(vec(&mut d, 1, pfx, op, (rex >> 3) & 1, 0, 0, true)?)
            } else {
                None
            };
            if let Some((m, o, width)) = old {
                mnem = m;
                ops = o;
                w = width;
            } else {
            let bad = || format!("opcode {}0f {:02x}", ["", "66 ", "f3 ", "f2 "][pfx as usize], op);
            if ent.is_none() && !shift {
                return Err(bad());
            }
            if rex & 8 != 0 && (shift || !matches!(ent.unwrap().1, "xr" | "mr" | "rx" | "rxr")) {
                return Err("REX.W where it selects nothing".into());
            }
            if shift {
                let (k, rm, _) = d.modrm(16)?;
                let name = SHIFTS.iter().find(|e| e.0 == op && e.1 == k).map(|e| e.2);
                if !rm.is_reg() || name.is_none() {
                    return Err(format!("66 0f {:02x} /{}", op, k));
                }
                mnem = name.unwrap();
                ops = vec![x(rm), Op::I(d.imm(1)?)];
                w = 1;
            } else {
                let (m0, form, size) = ent.unwrap();
                let mut m = m0;
                if form == "xr" || form == "mr" {
                    let (_, rm, reg) = d.modrm(g)?;
                    if (op == 0x6E || op == 0x7E) && g == 8 {
                        m = "movq";
                    }
                    ops = if form == "xr" { vec![Op::X(reg), rm] } else { vec![rm, Op::X(reg)] };
                    w = g;
                } else if form == "rx" {
                    let (_, rm, reg) = d.modrm(size)?;
                    ops = vec![Op::R { i: reg, s: g }, x(rm)];
                    w = g;
                } else if form == "rxr" {
                    let (_, rm, reg) = d.modrm(16)?;
                    if !rm.is_reg() {
                        return Err(format!("{} with a memory operand", m));
                    }
                    ops = vec![Op::R { i: reg, s: g }, x(rm)];
                    w = g;
                } else {
                    let (_, rm, reg) = d.modrm(size)?;
                    if rm.is_reg() {
                        if MEM_ONLY.iter().any(|e| e.0 == pfx && e.1 == op) {
                            return Err(format!("{} between registers", m));
                        }
                        if op == 0x12 || op == 0x16 {
                            m = match m {
                                "movlps" => "movhlps",
                                "movhps" => "movlhps",
                                o => o,
                            };
                        }
                    }
                    if form == "mx" {
                        ops = vec![x(rm), Op::X(reg)];
                        w = w_;
                    } else if form == "xxi" {
                        ops = vec![Op::X(reg), x(rm), Op::I(d.imm(1)?)];
                        w = 1;
                    } else if form == "cmpi" {
                        let k = (d.imm(1)? & 0xFF) as usize;
                        if k >= PREDICATES.len() {
                            return Err(format!("{} predicate {}", m, k));
                        }
                        m = static_name(format!("cmp{}{}", PREDICATES[k], &m[m.len() - 2..]));
                        ops = vec![Op::X(reg), x(rm)];
                        w = w_;
                    } else {
                        ops = vec![Op::X(reg), x(rm)]; // xx, cmp
                        w = w_;
                    }
                }
                mnem = m;
            }
            }
        }
    } else {
        return Err(format!("opcode {:02x}", b));
    }

    let sse = is_sse(mnem);
    if lock && !(LOCKABLE.contains(&mnem) && ops.first().map_or(false, |o| o.is_mem())) {
        return Err(format!("lock prefix on {}", mnem)); // (elsewhere the prefix is an invalid opcode)
    }
    if repne && !sse && !matches!(mnem, "cmps" | "scas" | "crc32") {
        return Err(format!("repne prefix on {}", mnem));
    }
    if rep && !matches!(mnem, "endbr64" | "ret" | "nop" | "tzcnt" | "lzcnt" | "popcnt" | "stos" | "movs" | "cmps" | "scas") && !sse {
        return Err(format!("rep prefix on {}", mnem));
    }
    if (seg || notrack && !matches!(mnem, "jmp_ind" | "call_ind")) && mnem != "nop" {
        return Err(format!("segment prefix on {}", mnem));
    }
    if p66 && matches!(mnem, "jcc" | "jmp" | "call" | "ret" | "push" | "pop" | "leave" | "movsxd" | "endbr64") {
        return Err(format!("operand-size prefix on {}", mnem));
    }
    let size = d.p - off;
    if size > MAXLEN {
        return Err("instruction too long".into());
    }
    let next = addr as i128 + size as i128;
    let target = rel.map(|r| next + r as i128);
    for o in ops.iter_mut() {
        if let Op::M { base: Base::Rip, disp, .. } = o {
            *disp = (*disp as i128 + next) as i64;
        }
    }
    Ok(Insn { addr, size, mnem, ops, w, cc, target })
}

const R8: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];

pub fn reg_name(i: u8, s: u8) -> String {
    let n = REGS[i as usize];
    if s == 8 {
        return n.to_string();
    }
    if i >= 8 {
        return format!("{}{}", n, if s == 4 { "d" } else if s == 2 { "w" } else { "b" });
    }
    if s == 1 {
        return R8[i as usize].to_string();
    }
    format!("{}{}", if s == 4 { "e" } else { "" }, &n[1..])
}

fn sz(size: u8) -> &'static str {
    match size {
        1 => "byte",
        2 => "word",
        4 => "dword",
        8 => "qword",
        10 => "tbyte",
        16 => "xmmword",
        28 => "x87env",
        32 => "ymmword",
        108 => "x87state",
        _ => "",
    }
}

pub fn fmt_op(o: &Op) -> String {
    match *o {
        Op::R { i, s } => reg_name(i, s),
        Op::X(i) => format!("xmm{}", i),
        Op::Y(i) => format!("ymm{}", i),
        Op::T(None) => "st".to_string(),
        Op::T(Some(i)) => format!("st({})", i),
        Op::H { i } => format!("{}h", ["a", "c", "d", "b"][i as usize]),
        Op::I(v) => v.to_string(),
        Op::M { base, idx, scale, disp, size } => {
            if base == Base::Rip {
                return if disp < 0 {
                    format!("{}[rip:-{:x}]", sz(size), -(disp as i128))
                } else {
                    format!("{}[rip:{:x}]", sz(size), disp)
                };
            }
            let b = if let Base::Reg(b) = base { Some(b) } else { None };
            address(size, b, idx.map(|i| REGS[i as usize].to_string()), scale, disp)
        }
        Op::V { base, idx, scale, disp, size, kind } => {
            address(size, base, Some(format!("{}mm{}", kind as char, idx)), scale, disp)
        }
    }
}

fn address(size: u8, base: Option<u8>, idx: Option<String>, scale: u8, disp: i64) -> String {
    let mut s = base.map_or(String::new(), |b| REGS[b as usize].to_string());
    if let Some(i) = idx {
        if !s.is_empty() {
            s.push('+');
        }
        s.push_str(&format!("{}*{}", i, scale));
    }
    if s.is_empty() {
        s.push_str(&disp.to_string());
    } else if disp != 0 {
        s.push_str(&format!("{:+}", disp));
    }
    format!("{}[{}]", sz(size), s)
}

pub fn fmt(ins: &Insn) -> String {
    let mut m = match ins.mnem {
        "jcc" => format!("j{}", CC[ins.cc.unwrap() as usize]),
        "cmov" | "set" => format!("{}{}", ins.mnem, CC[ins.cc.unwrap() as usize]),
        "imul1" => "imul".to_string(),
        "call_ind" => "call".to_string(),
        "jmp_ind" => "jmp".to_string(),
        "stos1" => "stos".to_string(),
        "movs1" => "movs".to_string(),
        "cmps1" => "cmps".to_string(),
        "scas1" => "scas".to_string(),
        o => o.to_string(),
    };
    let mut ops: Vec<String> = ins.ops.iter().map(fmt_op).collect();
    if let Some(t) = ins.target {
        ops.push(if t < 0 { format!("-{:x}", -t) } else { format!("{:x}", t) });
    }
    if !ops.is_empty() {
        m.push(' ');
        m.push_str(&ops.join(","));
    }
    m
}
