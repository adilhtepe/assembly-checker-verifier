//! x86-64 instruction decoder for the supported subset. TRUSTED.
//!
//! A port of mcv/x86.py, kept line for line where it can be: any byte sequence outside the
//! subset is an error, which the verifier turns into a rejection.

use crate::sse_table::{MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE};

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
    /// xmm register
    X(u8),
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

pub fn is_sse(mnem: &str) -> bool {
    MNEMONICS.binary_search(&mnem).is_ok()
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
    } else {
        return Err(format!("opcode {:02x}", b));
    }

    let sse = is_sse(mnem);
    if lock && !(LOCKABLE.contains(&mnem) && ops.first().map_or(false, |o| o.is_mem())) {
        return Err(format!("lock prefix on {}", mnem)); // (elsewhere the prefix is an invalid opcode)
    }
    if repne && !sse && !matches!(mnem, "cmps" | "scas") {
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
        16 => "xmmword",
        _ => "",
    }
}

pub fn fmt_op(o: &Op) -> String {
    match *o {
        Op::R { i, s } => reg_name(i, s),
        Op::X(i) => format!("xmm{}", i),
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
            let mut s = match base {
                Base::Reg(b) => REGS[b as usize].to_string(),
                _ => String::new(),
            };
            if let Some(i) = idx {
                if !s.is_empty() {
                    s.push('+');
                }
                s.push_str(&format!("{}*{}", REGS[i as usize], scale));
            }
            if disp != 0 || s.is_empty() {
                if s.is_empty() {
                    s.push_str(&disp.to_string());
                } else {
                    s.push_str(&format!("{:+}", disp));
                }
            }
            format!("{}[{}]", sz(size), s)
        }
    }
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
