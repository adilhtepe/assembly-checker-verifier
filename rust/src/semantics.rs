//! Abstract semantics of the instruction subset, and the safety policy. TRUSTED.
//!
//! A port of mcv/semantics.py, function for function, for the verifier only: a policy violation
//! is an error at once (Python's strict mode), so the lenient paths the analyzer uses are left out.

use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::contract::{Callees, Contract};
use crate::domain::*;
use crate::elf::Image;
use crate::sse_table::COMPARES;
use crate::x86::{is_sse, is_x87, Base, Insn, Op, RAX, RBP, RCX, RDI, RDX, REGS, RSI, RSP};

pub const CALLEE_SAVED: [u8; 6] = [3, 5, 12, 13, 14, 15];
pub const CALLER_SAVED: [u8; 9] = [0, 1, 2, 6, 7, 8, 9, 10, 11];
const REDZONE: Int = 128;
const MAX_CASES: Int = 1024;

pub type Res<T> = Result<T, String>;

thread_local! {
    static STACK: Sym = sym("stack");
}

fn stack() -> Sym {
    STACK.with(|s| *s)
}

/// What a flag operand was: nothing known, a register, or a memory operand (as cached).
#[derive(Clone, PartialEq, Debug)]
pub enum Loc {
    None,
    Reg(u8),
    Mem(Op),
}

#[derive(Clone, PartialEq, Debug)]
pub enum Par {
    /// ('sub', a, b): the operands of the subtraction that set the flags
    Sub(Val, Val),
    /// ('bool' | 'both', cc, flags, flag): a setcc byte is tested
    Bool { both: bool, cc: u8, flags: Rc<Flags>, alone: bool },
    /// ('mod', symbol, congruence if zero, congruence if not)
    Mod(Sym, Option<(Int, Int)>, Option<(Int, Int)>),
    /// ('bits', remainder symbol, mask, expression)
    Bits(Sym, Int, Aff),
}

/// (width, regA, valA, regB, valB, kind, parity)
#[derive(Clone, PartialEq, Debug)]
pub struct Flags {
    pub w: u8,
    pub ra: Loc,
    pub va: Val,
    pub rb: Loc,
    pub vb: Val,
    /// true: 'cmp' (the flags compare va with vb); false: 'res' (of a result)
    pub cmp: bool,
    pub par: Vec<Par>,
}

#[derive(Clone)]
pub struct Table {
    pub reg: Sym,
    pub off: Interval,
    pub size: u8,
    pub signed: bool,
    pub base: Option<Int>,
}

#[derive(Clone)]
pub struct State {
    pub regs: Vec<Val>,
    /// entry-rsp-relative offset -> (size, value)
    pub stack: Vec<(Int, (u8, Val))>,
    pub env: Env,
    pub flags: Option<Rc<Flags>>,
    /// register -> (condition code, flags): its low byte is 1 if that condition held on those flags
    pub bools: Vec<(u8, (u8, Rc<Flags>))>,
    /// register -> group: registers of one group hold the same word
    pub copies: Vec<(u8, i64)>,
    /// register -> (e, k): it holds e >> k
    pub quot: Vec<(u8, (Aff, u32))>,
    /// register -> the entry of a read-only table it holds
    pub table: Vec<(u8, Table)>,
    /// memory operand -> what was last read there
    pub mem: Vec<(Op, Val)>,
}

fn get<'a, K: PartialEq, V>(v: &'a [(K, V)], k: &K) -> Option<&'a V> {
    v.iter().find(|e| e.0 == *k).map(|e| &e.1)
}
fn set<K: PartialEq, V>(v: &mut Vec<(K, V)>, k: K, val: V) {
    if let Some(e) = v.iter_mut().find(|e| e.0 == k) {
        e.1 = val;
    } else {
        v.push((k, val));
    }
}
fn del<K: PartialEq, V>(v: &mut Vec<(K, V)>, k: &K) {
    v.retain(|e| e.0 != *k);
}

impl State {
    pub fn new(regs: Vec<Val>, stack: Vec<(Int, (u8, Val))>, env: Env) -> State {
        State { regs, stack, env, flags: None, bools: vec![], copies: vec![], quot: vec![], table: vec![], mem: vec![] }
    }
}

/// What every function of a specification makes of its types, worked out once: the regions
/// '*T', their pointer slots and read-only fields, and the names a value may point into.
pub struct TypeTables {
    regions: HashMap<Sym, (Aff, bool)>,
    layouts: HashMap<Sym, Layout>,
    ro: HashMap<Sym, Vec<(Int, (Int, Val))>>,
    names: std::collections::HashSet<String>,
}

fn type_tables(types: &crate::contract::Types) -> TypeTables {
    let mut tt = TypeTables { regions: HashMap::new(), layouts: HashMap::new(), ro: HashMap::new(), names: std::collections::HashSet::new() };
    for t in &types.types {
        // Objects reached through typed pointers: '*T' is a region of T's size, which a pointer
        // of that type points into; '?T' only a value (a maybe-null pointer), never accessed.
        let r = sym(&format!("*{}", t.name));
        tt.regions.insert(r, (Aff::num(t.size), t.write)); // (a function's has size 0: never accessed)
        tt.layouts.insert(r, Layout::Fields(t.ptrs.clone()));
        tt.names.insert(format!("*{}", t.name));
        tt.names.insert(format!("?{}", t.name));
        // Fields that hold a buffer's address or length: read-only in every object of the type.
        if !t.bufs.is_empty() {
            let mut f: Vec<(Int, (Int, Val))> = Vec::new();
            for (o, _) in &t.bufs {
                set(&mut f, *o, (8, top()));
            }
            for (o, (w, _)) in &t.lens {
                set(&mut f, *o, (*w, top()));
            }
            tt.ro.insert(r, f);
        }
    }
    tt
}

pub enum Layout {
    Fields(Vec<(Int, (String, bool))>),
    Elem(String, bool),
}

pub struct Ctx<'a> {
    pub contract: Rc<Contract>,
    pub bounds: Vec<(u64, u64)>,
    pub split: Cell<bool>,
    pub frame: Int,
    pub regions: Vec<(Sym, (Aff, bool))>,
    pub callees: &'a Callees<'a>,
    pub image: Rc<Image>,
    /// region -> index of its section in the image
    pub data: Vec<(Sym, usize)>,
    pub grants: Vec<(Sym, Vec<(Int, Int, bool)>)>,
    pub layouts: Vec<(Sym, Layout)>,
    /// the same three for the types, shared by the functions
    pub shared: Rc<TypeTables>,
    /// region -> {offset: (width, what a load of exactly that field gives)}
    pub ro: Vec<(Sym, Vec<(Int, (Int, Val))>)>,
    pub objtype: Vec<(Sym, String)>,
    pub names: Vec<Sym>,
}

impl<'a> Ctx<'a> {
    pub fn new(contract: Rc<Contract>, callees: &'a Callees<'a>, image: Rc<Image>, bounds: Vec<(u64, u64)>) -> Res<Ctx<'a>> {
        let mut regions: Vec<(Sym, (Aff, bool))> = Vec::new();
        for (r, v) in &contract.own_regions {
            set(&mut regions, sym(r), v.clone());
        }
        let mut data: Vec<(Sym, usize)> = Vec::new();
        let mut grants: Vec<(Sym, Vec<(Int, Int, bool)>)> = Vec::new();
        for (k, sec) in image.sections.iter().enumerate() {
            let r = sym(&format!("@{}", sec.name));
            set(&mut data, r, k);
            set(&mut regions, r, (Aff::num(sec.size as Int), sec.writable));
            if sec.writable {
                set(&mut grants, r, Vec::new());
            }
        }
        let shared = contract.types.tables.get_or_init(|| Rc::new(type_tables(&contract.types))).clone();
        let mut layouts: Vec<(Sym, Layout)> = Vec::new();
        let mut ro: Vec<(Sym, Vec<(Int, (Int, Val))>)> = Vec::new();
        let mut objtype: Vec<(Sym, String)> = Vec::new();
        for (reg, tn) in &contract.objregions {
            let t = contract.types.get(tn).unwrap();
            let r = sym(reg);
            set(&mut regions, r, (Aff::num(t.size), t.write));
            set(&mut layouts, r, Layout::Fields(t.ptrs.clone()));
            set(&mut objtype, r, tn.clone());
            let mut fields: Vec<(Int, (Int, Val))> = Vec::new();
            for (at, (w, _)) in &t.lens {
                set(&mut fields, *at, (*w, Val { reg: None, iv: exact(Aff::var(sym(&format!("{}f{}", reg, at)), 1)) }));
            }
            for (off, (at, scale, w)) in &t.bufs {
                let buf = sym(&format!("{}f{}", reg, off));
                set(&mut regions, buf, (Aff::var(sym(&format!("{}f{}", reg, at)), *scale), *w));
                set(&mut fields, *off, (8, Val { reg: Some(buf), iv: exact(Aff::num(0)) }));
            }
            if let Some(ch) = contract.children.iter().find(|e| e.0 == *reg) {
                for (off, child) in &ch.1 {
                    // (a field of a read-only type)
                    set(&mut fields, *off, (8, Val { reg: Some(sym(child)), iv: exact(Aff::num(0)) }));
                }
            }
            set(&mut ro, r, fields);
        }
        for (r, (t, null)) in &contract.elems {
            set(&mut layouts, sym(r), Layout::Elem(t.clone(), *null));
        }
        let mut names: Vec<Sym> = regions.iter().map(|e| e.0).collect();
        names.push(stack());
        for (g, w) in &contract.globals {
            let o = image.objects.get(g);
            let sec = o.and_then(|o| {
                // (the last section of a name is the one its region means)
                data.iter().map(|d| &image.sections[d.1]).find(|x| x.addr <= o.0 && o.0 + o.1 <= x.addr + x.size)
            });
            let (o, sec) = match (o, sec) {
                (Some(o), Some(sec)) => (o, sec),
                _ => return Err(format!("the contract names {}, which is not a data object of the file", g)),
            };
            if sec.writable {
                let r = sym(&format!("@{}", sec.name));
                let gr = grants.iter_mut().find(|e| e.0 == r).unwrap();
                gr.1.push(((o.0 - sec.addr) as Int, (o.0 + o.1 - sec.addr) as Int, *w));
            } else if *w {
                return Err(format!("the contract lets {} be written, but it is read-only", g));
            }
        }
        let frame = contract.frame;
        Ok(Ctx { contract, bounds, split: Cell::new(false), frame, regions, callees, image, data, grants, layouts, ro, objtype, shared, names })
    }

    /// Does a jump to target leave the function? (Then it is a tail call.)
    pub fn outside(&self, target: Int) -> bool {
        !self.bounds.iter().any(|(a, b)| (*a as Int) <= target && target < (*b as Int))
    }

    fn region_of(&self, r: Sym) -> Option<&(Aff, bool)> {
        get(&self.regions, &r).or_else(|| self.shared.regions.get(&r))
    }

    fn region(&self, r: Sym) -> &(Aff, bool) {
        self.region_of(r).expect("a region of the context")
    }

    fn layout(&self, r: Sym) -> Option<&Layout> {
        get(&self.layouts, &r).or_else(|| self.shared.layouts.get(&r))
    }

    fn ro_of(&self, r: Sym) -> Option<&Vec<(Int, (Int, Val))>> {
        get(&self.ro, &r).or_else(|| self.shared.ro.get(&r))
    }

    /// May a value point into something of this name? (A region, '?T' or the stack.)
    pub fn is_name(&self, name: &str) -> bool {
        self.names.iter().any(|r| r.0.name == name) || self.shared.names.contains(name)
    }

    fn section(&self, r: Reg) -> Option<&crate::elf::Section> {
        let r = r?;
        get(&self.data, &r).map(|k| &self.image.sections[*k])
    }
}

fn reg_index(name: &str) -> usize {
    REGS.iter().position(|r| *r == name).expect("a register name")
}

pub fn initial_state(contract: &Contract) -> State {
    let mut regs = vec![top(); 16];
    for r in CALLEE_SAVED {
        regs[r as usize] = Val { reg: None, iv: exact(Aff::var(sym(REGS[r as usize]), 1)) };
    }
    regs[RSP as usize] = Val { reg: Some(stack()), iv: exact(Aff::num(0)) };
    for (name, _) in &contract.ints {
        // (a 32-bit argument: the whole entry value, of which only the low half is known)
        regs[reg_index(name)] = Val { reg: None, iv: exact(Aff::var(sym(name), 1)) };
    }
    let mut env = EnvData::default();
    for (s, (lo, hi)) in &contract.entry_env {
        env.items.push((Key::Range(*s), Entry::Pair(*lo, *hi)));
    }
    for (name, _) in &contract.regions {
        regs[reg_index(name)] = Val { reg: Some(sym(name)), iv: exact(Aff::num(0)) };
    }
    for (name, (t, null)) in &contract.objs {
        let r = if contract.objregions.iter().any(|e| e.0 == *name) {
            sym(name)
        } else {
            sym(&format!("{}{}", if *null { "?" } else { "*" }, t))
        };
        regs[reg_index(name)] = Val { reg: Some(r), iv: exact(Aff::num(0)) };
    }
    State::new(regs, vec![], Rc::new(env))
}

/// The values that the loop symbols of invariant i take in state s, or None.
fn instantiate(s: &State, i: &State, defs: &[(Sym, u8)]) -> Option<Vec<(Sym, Aff)>> {
    let mut sub: Vec<(Sym, Aff)> = Vec::new();
    let mut known: Vec<(Sym, Aff)> = Vec::new();
    for (k, v) in &s.env.items {
        if let (Key::Range(x), Entry::Pair(a, b)) = (k, v) {
            if a == b {
                known.push((*x, Aff::num(*a)));
            }
        }
    }
    let mut todo: Vec<(Sym, u8)> = defs.to_vec();
    while !todo.is_empty() {
        // a definition may rest on loop symbols defined by other registers: those first
        let mut order = todo.clone();
        order.sort();
        let mut done = false;
        for (sm, r) in order {
            let (a, b) = (&i.regs[r as usize], &s.regs[r as usize]);
            let k = if a.iv.st == 0 { a.iv.lo.as_ref().unwrap().coef(sm) } else { None };
            let k = match k {
                Some(k) if a.reg == b.reg && b.iv.st == 0 => k,
                _ => return None,
            };
            let rest = a.iv.lo.as_ref().unwrap().sub(&Aff::var(sm, k));
            if rest.t.iter().any(|(x, _)| loop_syms(*x).iter().any(|y| !sub.iter().any(|e| e.0 == *y))) {
                continue;
            }
            let e = b.iv.lo.as_ref().unwrap().sub(&rest.subst(&sub)).subst(&known);
            if !e.divisible(k.abs()) {
                return None;
            }
            sub.push((sm, Aff { c: fdiv(e.c, k), t: e.t.iter().map(|(x, q)| (*x, fdiv(*q, k))).collect() }));
            todo.retain(|e| e.0 != sm);
            done = true;
            break;
        }
        if !done {
            return None;
        }
    }
    Some(sub)
}

/// (condition, width, register) if the low byte of r is 1 exactly when that condition held for
/// `test register, register` at that width, register unchanged since; else None.
pub fn bool_fact(st: &State, r: u8) -> Option<(u8, u8, u8)> {
    let (cc, f) = get(&st.bools, &r)?;
    let reg = match f.ra {
        Loc::Reg(x) => x,
        _ => return None,
    };
    if !f.cmp || f.rb != Loc::None || const_of(&f.vb) != Some(0) || !f.par.is_empty() {
        return None;
    }
    Some((*cc, f.w, reg))
}

/// None if every machine state described by s is described by i, else a reason.
pub fn entails(s: &State, i: &State, defs: &[(Sym, u8)]) -> Option<String> {
    let owned: State;
    let mut i = i;
    if !defs.is_empty() {
        let sub = match instantiate(s, i, defs) {
            Some(sub) => sub,
            None => return Some("the definition of a loop symbol".into()),
        };
        for (sm, e) in &sub {
            let (lo, hi) = srange(*sm, &i.env);
            if !(leq(&Aff::num(lo), e, &s.env) && leq(e, &Aff::num(hi), &s.env)) {
                return Some(format!("range of {}", sm.0));
            }
        }
        let mut env = EnvData::default();
        for (k, val) in &i.env.items {
            match (k, val) {
                (Key::Facts, Entry::Facts(fs)) => {
                    let v: Vec<Aff> = fs.iter().map(|f| f.subst(&sub)).collect();
                    set(&mut env.items, Key::Facts, Entry::Facts(Rc::new(v)));
                }
                (Key::Range(x), Entry::Pair(a, b)) => {
                    if sub.iter().any(|e| e.0 == *x) {
                        continue;
                    }
                    if loop_syms(*x).is_empty() {
                        set(&mut env.items, k.clone(), val.clone());
                        continue;
                    }
                    let e = Aff::var(*x, 1).subst(&sub);
                    if e.t.is_empty() {
                        // a remainder that the replacement turned into a number
                        if !(*a <= e.c && e.c <= *b) {
                            return Some(format!("range of {}", x.0));
                        }
                    } else {
                        // ... or into another remainder: the range is now claimed of that one
                        let y = e.t[0].0;
                        let old = env.range(y).unwrap_or((*a, *b));
                        set(&mut env.items, Key::Range(y), Entry::Pair(old.0.max(*a), old.1.min(*b)));
                    }
                }
                (Key::Cong(x), _) => {
                    // (a congruence is only ever of an entry symbol: kept as it is)
                    if sub.iter().any(|e| e.0.0.name == format!("{}%", x.0)) {
                        continue;
                    }
                    set(&mut env.items, k.clone(), val.clone());
                }
                _ => {}
            }
        }
        let mut o2 = State::new(
            i.regs.iter().map(|v| val_subst(v, &sub)).collect(),
            i.stack.iter().map(|(off, (size, v))| (*off, (*size, val_subst(v, &sub)))).collect(),
            Rc::new(env),
        );
        o2.bools = i.bools.clone(); // (the condition bytes it states are checked below, like the rest)
        owned = o2;
        i = &owned;
    }
    for (k, val) in &i.env.items {
        match (k, val) {
            (Key::Facts, Entry::Facts(fs)) => {
                // inequality facts: each must follow from what s knows
                if !fs.iter().all(|f| leq(f, &Aff::num(0), &s.env)) {
                    return Some("an inequality fact".into());
                }
            }
            (Key::Cong(x), Entry::Pair(lo, hi)) => {
                // congruence: here lo is the modulus, hi the remainder
                let (m, r) = s.env.cong(*x).unwrap_or((1, 0));
                if fmod(m, *lo) != 0 || fmod(r, *lo) != *hi {
                    return Some(format!("congruence of {}", x.0));
                }
            }
            (Key::Range(x), Entry::Pair(lo, hi)) => {
                let (mut slo, mut shi) = srange(*x, &s.env);
                if s.env.range(*x).is_none() {
                    if let Some(d) = derived(*x) {
                        // a remainder s does not name, but may determine
                        if let Some(r) = residue(&d.0, d.1, &s.env) {
                            slo = r;
                            shi = r;
                        } else if 0 <= amin(&d.0, &s.env) && amax(&d.0, &s.env) < d.1 {
                            slo = amin(&d.0, &s.env);
                            shi = amax(&d.0, &s.env);
                        }
                    }
                }
                let xa = Aff::var(*x, 1); // (beyond its own range, the facts may bound it)
                if slo < *lo && !leq(&Aff::num(*lo), &xa, &s.env) || shi > *hi && !leq(&xa, &Aff::num(*hi), &s.env) {
                    return Some(format!("range of {}", x.0));
                }
            }
            _ => {}
        }
    }
    for r in 0..16 {
        if !val_entails(&s.regs[r], &i.regs[r], &s.env) {
            return Some(REGS[r].to_string());
        }
    }
    for (off, (size, v)) in &i.stack {
        match get(&s.stack, off) {
            Some(have) if have.0 == *size && val_entails(&have.1, v, &s.env) => {}
            _ => return Some(format!("stack slot {}", off)),
        }
    }
    for (r, _) in &i.bools {
        if bool_fact(i, *r).is_none() || bool_fact(s, *r) != bool_fact(i, *r) {
            return Some(format!("the condition byte in {}", REGS[*r as usize]));
        }
    }
    None
}

// ---------------------------------------------------------------- helpers

fn num(e: Aff) -> Val {
    Val { reg: None, iv: exact(e) }
}

/// The zero-extended low `size` bytes of v.
pub fn fit(v: &Val, size: u8, env: &EnvData) -> Val {
    if size == 8 {
        return v.clone();
    }
    let m: Int = 1 << (8 * size as u32);
    if v.reg.is_none() {
        if let Some(c) = const_of(v) {
            return vconst(fmod(c, m));
        }
        if within(&v.iv, 0, m - 1, env) {
            return v.clone();
        }
        // The result is v mod m. What v is known to be congruent to, modulo a divisor of m,
        // stays true of it; and if that is modulo m itself and lies in range, it is the result.
        let (an, g) = if v.iv.st == 0 { (v.iv.lo.clone(), m) } else { (v.iv.an.clone(), gcd(v.iv.st, m)) };
        if g == m {
            let an = an.clone().unwrap();
            for e in [an.clone(), flat(&an, m, true)] {
                if within(&exact(e.clone()), 0, m - 1, env) {
                    return num(e);
                }
            }
            if let Some(k) = via_known(&an, m, env) {
                return k;
            }
            match low_bits(&an, m) {
                Low::Int(c) => return vconst(c),
                Low::Name(n) => return num(Aff::var(n, 1)),
                Low::TooLong => {}
            }
        }
        if g > 1 {
            return Val { reg: None, iv: iv(Some(Aff::num(0)), Some(Aff::num(m - 1)), g, an) };
        }
    }
    Val { reg: None, iv: rng(0, m - 1) }
}

/// an mod m in terms of a remainder modulo m that this path has a range for, or None.
fn via_known(an: &Aff, m: Int, env: &EnvData) -> Option<Val> {
    for (k, _) in &env.items {
        let s = match k {
            Key::Range(s) if s.0.starts_with('m') => *s,
            _ => continue,
        };
        let dd = match derived(s) {
            Some(dd) if dd.1 == m => dd,
            _ => continue,
        };
        let t = flat(&an.sub(&dd.0), m, true);
        for kk in [0, -1, 1] {
            let e = t.add(&Aff::of(kk * m, vec![(s, 1)]));
            if within(&exact(e.clone()), 0, m - 1, env) {
                return Some(num(e));
            }
        }
    }
    None
}

/// The sign-extended low `size` bytes of v.
pub fn sext(v: &Val, size: u8, env: &EnvData) -> Val {
    let h: Int = 1 << (8 * size as u32 - 1);
    let m: Int = 1 << (8 * size as u32);
    if v.reg.is_none() && within(&v.iv, -h, h - 1, env) {
        return v.clone();
    }
    if v.reg.is_none() {
        let z = fit(v, size, env);
        if within(&z.iv, 0, h - 1, env) {
            return z; // the sign bit is clear: sign and zero extension agree
        }
        let (an, g) = if v.iv.st == 0 { (v.iv.lo.clone(), m) } else { (v.iv.an.clone(), gcd(v.iv.st, m)) };
        if g == m {
            // the low bytes are those of an: read as signed, they are (an + h) mod m - h
            let an = an.unwrap().addc(h);
            if let Some(k) = via_known(&an, m, env) {
                return num(k.iv.lo.unwrap().addc(-h));
            }
            match low_bits(&an, m) {
                Low::Int(c) => return vconst(c - h),
                Low::Name(n) => return num(Aff::of(-h, vec![(n, 1)])),
                Low::TooLong => {}
            }
        }
    }
    Val { reg: None, iv: rng(-h, h - 1) }
}

fn sp_off(st: &State) -> Res<Int> {
    let v = &st.regs[RSP as usize];
    if v.reg == Some(stack()) && v.iv.st == 0 && v.iv.lo.as_ref().unwrap().t.is_empty() {
        return Ok(v.iv.lo.as_ref().unwrap().c);
    }
    Err("stack pointer is not known exactly".into())
}

fn strip_reg(f: &Rc<Flags>, r: u8) -> Rc<Flags> {
    if f.ra == Loc::Reg(r) || f.rb == Loc::Reg(r) {
        let mut g = (**f).clone();
        if g.ra == Loc::Reg(r) {
            g.ra = Loc::None;
        }
        if g.rb == Loc::Reg(r) {
            g.rb = Loc::None;
        }
        return Rc::new(g);
    }
    f.clone()
}

fn set_reg(st: &mut State, cx: &Ctx, r: u8, v: Val) -> Res<()> {
    if r == RSP {
        let ok = v.reg == Some(stack()) && v.iv.st == 0 && {
            let lo = v.iv.lo.as_ref().unwrap();
            lo.t.is_empty() && -cx.frame <= lo.c && lo.c <= 0
        };
        if ok {
            let floor = v.iv.lo.as_ref().unwrap().c - REDZONE;
            st.stack.retain(|e| e.0 >= floor);
        } else {
            return Err("stack pointer leaves the frame or is not known exactly".into());
        }
    }
    st.regs[r as usize] = v;
    forget_mem(st, Some(r));
    del(&mut st.bools, &r);
    del(&mut st.copies, &r);
    del(&mut st.quot, &r);
    del(&mut st.table, &r);
    if let Some(f) = &st.flags {
        st.flags = Some(strip_reg(f, r));
    }
    for e in st.bools.iter_mut() {
        e.1 .1 = strip_reg(&e.1 .1, r); // (flags kept by setcc forget a register once it changes)
    }
    Ok(())
}

fn uses(op: &Op, r: u8) -> bool {
    match op {
        Op::M { base, idx, .. } => *base == Base::Reg(r) || *idx == Some(r),
        _ => false,
    }
}

/// Memory may have changed (r None), or register r, which operands may use, has: what was read
/// through such operands is no longer known, and flags no longer speak of them.
fn forget_mem(st: &mut State, r: Option<u8>) {
    st.mem.retain(|e| !(r.is_none() || uses(&e.0, r.unwrap())));
    let gone = |x: &Loc| matches!(x, Loc::Mem(o) if r.is_none() || uses(o, r.unwrap()));
    let strip = |f: &Rc<Flags>| -> Rc<Flags> {
        if !(matches!(f.ra, Loc::Mem(_)) || matches!(f.rb, Loc::Mem(_))) {
            return f.clone();
        }
        let mut g = (**f).clone();
        if gone(&g.ra) {
            g.ra = Loc::None;
        }
        if gone(&g.rb) {
            g.rb = Loc::None;
        }
        Rc::new(g)
    };
    if let Some(f) = &st.flags {
        st.flags = Some(strip(f));
    }
    for e in st.bools.iter_mut() {
        e.1 .1 = strip(&e.1 .1);
    }
}

/// Narrow what register r (or memory operand r, as cached) holds to v: the same word.
fn put(st: &mut State, r: &Loc, v: Val) {
    match r {
        Loc::Mem(o) => set(&mut st.mem, *o, v),
        Loc::Reg(x) => st.regs[*x as usize] = v,
        Loc::None => {}
    }
}

/// The address as a pointer into a data section (one past its end included), or None.
fn data_ptr(cx: &Ctx, addr: Int) -> Option<Val> {
    for x in [0, 1] {
        // (an address inside a section first, then one just past one's end)
        for (r, k) in &cx.data {
            let sec = &cx.image.sections[*k];
            if (sec.addr as Int) <= addr && addr < sec.addr as Int + sec.size as Int + x {
                return Some(Val { reg: Some(*r), iv: exact(Aff::num(addr - sec.addr as Int)) });
            }
        }
    }
    None
}

fn ea(st: &State, m: &Op, cx: &Ctx) -> Val {
    let (base, idx, scale, disp) = match m {
        Op::M { base, idx, scale, disp, .. } => (*base, *idx, *scale, *disp as Int),
        _ => unreachable!(),
    };
    let fixed = matches!(base, Base::None | Base::Rip);
    if fixed && idx.is_none() && disp >= 0 {
        if let Some(t) = cx.callees.get(&(disp as u64)).and_then(|c| c.fntype.clone()) {
            // the address of a typed function
            return Val { reg: Some(sym(&format!("*{}", t))), iv: exact(Aff::num(0)) };
        }
    }
    let mut v = match if fixed { data_ptr(cx, disp) } else { None } {
        Some(v) => v,
        None => {
            if base == Base::Rip {
                return top();
            }
            vconst(disp)
        }
    };
    if let Base::Reg(b) = base {
        v = vadd(&v, &st.regs[b as usize]);
    }
    if let Some(i) = idx {
        v = vadd(&v, &scaled(st, i, scale as Int));
    }
    v
}

/// k times register r: exact if r holds e >> q (st.quot) and k is a multiple of 2**q.
fn scaled(st: &State, r: u8, k: Int) -> Val {
    if let Some((e, q)) = get(&st.quot, &r) {
        if fmod(k, 1 << *q) == 0 {
            let rem = match low_bits(e, 1 << *q) {
                Low::Int(c) => Some(Aff::num(c)),
                Low::Name(n) => Some(Aff::var(n, 1)),
                Low::TooLong => None,
            };
            if let Some(rem) = rem {
                return num(e.sub(&rem).scale(k >> *q));
            }
        }
    }
    vscale(&st.regs[r as usize], k)
}

#[derive(PartialEq)]
enum Kind {
    Stack,
    Region,
}

/// Check one memory access.
fn access(st: &State, cx: &Ctx, a: &Val, size: Int, write: bool) -> Res<Kind> {
    let (env, i) = (&st.env, &a.iv);
    let reg = match a.reg {
        None => return Err("memory access through a value that is not a known pointer".into()),
        Some(r) => r,
    };
    if reg.0.starts_with('?') {
        return Err("memory access through a pointer that may be null".into());
    }
    let (lo, hi) = match (&i.lo, &i.hi) {
        (Some(l), Some(h)) => (l, h),
        _ => return Err(format!("memory access with unbounded offset into {}", reg.0)),
    };
    if reg == stack() {
        let sp = sp_off(st)?;
        if amin(lo, env) < (-cx.frame).max(sp - REDZONE) || amax(hi, env) + size > 0 {
            return Err("stack access outside the frame".into());
        }
        return Ok(Kind::Stack);
    }
    let (rsize, writable) = cx.region(reg);
    if write && !*writable {
        return Err(format!("write to read-only region {}", reg.0));
    }
    if !leq(&Aff::num(0), lo, env) || !leq(&hi.addc(size), rsize, env) {
        return Err(format!("access may be outside region {}", reg.0));
    }
    if !granted(cx, reg, lo, &hi.addc(size), write, env) {
        return Err(format!("access to {} outside the data objects the contract grants", reg.0));
    }
    Ok(Kind::Region)
}

/// Is v certainly a pointer to an object of type t (or null, if null may be)?
fn points_to(v: &Val, t: &str, null: bool, cx: &Ctx) -> bool {
    if v.iv.st != 0 || v.iv.lo.as_ref() != Some(&Aff::num(0)) {
        return false;
    }
    match v.reg {
        None => null,
        Some(r) => {
            (r.0.starts_with('*') && &r.0[1..] == t)
                || get(&cx.objtype, &r).map(|x| x.as_str()) == Some(t)
                || (null && r.0.starts_with('?') && &r.0[1..] == t)
        }
    }
}

/// May [lo, end) of region reg be used (written, if write)? Only a writable data section asks.
fn granted(cx: &Ctx, reg: Sym, lo: &Aff, end: &Aff, write: bool, env: &EnvData) -> bool {
    match get(&cx.grants, &reg) {
        None => true,
        Some(g) => g.iter().any(|(s, e, w)| (*w || !write) && leq(&Aff::num(*s), lo, env) && leq(end, &Aff::num(*e), env)),
    }
}

enum Slot {
    None,
    Whole(String, bool),
    Part,
}

/// What the access [a, a+size) does to the pointer slots of its region.
fn ptr_slot(cx: &Ctx, a: &Val, size: Int, env: &EnvData) -> Slot {
    let lay = match a.reg.and_then(|r| cx.layout(r)) {
        None => return Slot::None,
        Some(l) => l,
    };
    let i = &a.iv;
    match lay {
        Layout::Elem(t, null) => {
            // every 8-byte slot of the array: the access must be one, aligned
            let whole = size == 8
                && if i.st == 0 {
                    divisible(i.lo.as_ref().unwrap(), 8, env)
                } else {
                    fmod(i.st, 8) == 0 && divisible(i.an.as_ref().unwrap(), 8, env)
                };
            if whole {
                Slot::Whole(t.clone(), *null)
            } else {
                Slot::Part
            }
        }
        Layout::Fields(fields) => {
            let (lo, end) = (amin(i.lo.as_ref().unwrap(), env), amax(i.hi.as_ref().unwrap(), env) + size);
            let hit: Vec<&(Int, (String, bool))> = fields.iter().filter(|f| f.0 < end && f.0 + 8 > lo).collect();
            if hit.is_empty() {
                return Slot::None;
            }
            if hit.len() == 1 && size == 8 && i.st == 0 && i.lo.as_ref() == Some(&Aff::num(hit[0].0)) {
                return Slot::Whole(hit[0].1 .0.clone(), hit[0].1 .1);
            }
            Slot::Part
        }
    }
}

/// What the access [a, a+size) does to read-only fields: None if it touches none; what a load
/// gives if it is exactly one; TOP if it touches one otherwise.
fn ro_field(cx: &Ctx, a: &Val, size: Int, env: &EnvData) -> Option<Val> {
    let fs = a.reg.and_then(|r| cx.ro_of(r))?;
    if fs.is_empty() {
        return None;
    }
    let (lo, end) = (amin(a.iv.lo.as_ref().unwrap(), env), amax(a.iv.hi.as_ref().unwrap(), env) + size);
    let hit: Vec<&(Int, (Int, Val))> = fs.iter().filter(|f| f.0 < end && f.0 + f.1 .0 > lo).collect();
    if hit.is_empty() {
        return None;
    }
    if hit.len() == 1 && a.iv.st == 0 && a.iv.lo.as_ref() == Some(&Aff::num(hit[0].0)) && size == hit[0].1 .0 {
        return Some(hit[0].1 .1.clone());
    }
    Some(top())
}

fn le_bytes(data: &[u8], o: Int, size: Int, signed: bool) -> Int {
    let (o, size) = (o as usize, size as usize);
    let mut v: u128 = 0;
    for (k, b) in data[o.min(data.len())..(o + size).min(data.len())].iter().enumerate() {
        v |= (*b as u128) << (8 * k);
    }
    if signed && size < 16 && size > 0 && v >> (8 * size - 1) & 1 == 1 {
        v as Int - (1 << (8 * size))
    } else {
        v as Int
    }
}

fn load(st: &State, cx: &Ctx, a: &Val, size: Int) -> Res<Val> {
    let kind = access(st, cx, a, size, false)?;
    if kind == Kind::Region {
        if let Some(f) = ro_field(cx, a, size, &st.env) {
            return Ok(f);
        }
        if let Slot::Whole(t, null) = ptr_slot(cx, a, size, &st.env) {
            // a pointer field holds what its type says
            return Ok(Val { reg: Some(sym(&format!("{}{}", if null { "?" } else { "*" }, t))), iv: exact(Aff::num(0)) });
        }
    }
    if kind == Kind::Stack && a.iv.st == 0 && a.iv.lo.as_ref().unwrap().t.is_empty() {
        if let Some(slot) = get(&st.stack, &a.iv.lo.as_ref().unwrap().c) {
            if slot.0 as Int == size {
                return Ok(slot.1.clone());
            }
        }
    }
    if kind == Kind::Region && size <= 8 {
        if let Some(sec) = cx.section(a.reg) {
            if let (false, Some(data)) = (sec.writable, &sec.data) {
                // Read-only data does not change: what is there is what is read.
                let (lo, hi) = (amin(a.iv.lo.as_ref().unwrap(), &st.env), amax(a.iv.hi.as_ref().unwrap(), &st.env));
                if hi - lo <= 4096 {
                    let vals: Vec<Int> = (lo..=hi).map(|o| le_bytes(data, o, size, false)).collect();
                    return Ok(if lo == hi {
                        vconst(vals[0])
                    } else {
                        Val { reg: None, iv: rng(*vals.iter().min().unwrap(), *vals.iter().max().unwrap()) }
                    });
                }
            }
        }
    }
    Ok(top())
}

fn store(st: &mut State, cx: &Ctx, a: &Val, size: Int, v: &Val) -> Res<()> {
    forget_mem(st, None);
    let kind = access(st, cx, a, size, true)?;
    if kind == Kind::Region {
        let s = ptr_slot(cx, a, size, &st.env);
        if ro_field(cx, a, size, &st.env).is_some() {
            return Err("store to a field that holds a buffer or its length".into());
        }
        match s {
            Slot::Part => return Err("store over part of a pointer field".into()),
            Slot::Whole(t, null) => {
                if !points_to(v, &t, null, cx) {
                    return Err(format!("store of a value that is not a pointer to {}{} into a pointer field", t, if null { " or null" } else { "" }));
                }
            }
            Slot::None => {}
        }
    } else {
        let (lo, hi) = (amin(a.iv.lo.as_ref().unwrap(), &st.env), amax(a.iv.hi.as_ref().unwrap(), &st.env) + size);
        st.stack.retain(|(o, (s, _))| !(*o < hi && *o + *s as Int > lo));
        if a.iv.st == 0 && a.iv.lo.as_ref().unwrap().t.is_empty() && size <= 8 {
            // (a 16-byte store only clears what it covers)
            let f = fit(v, size as u8, &st.env);
            set(&mut st.stack, a.iv.lo.as_ref().unwrap().c, (size as u8, f));
        }
    }
    Ok(())
}

fn read(st: &mut State, cx: &Ctx, op: &Op) -> Res<Val> {
    match op {
        Op::R { i, .. } => Ok(st.regs[*i as usize].clone()),
        Op::I(v) => Ok(vconst(*v as Int)),
        Op::H { i } => Ok(match const_of(&st.regs[*i as usize]) {
            Some(c) => vconst((c >> 8) & 0xFF),
            None => Val { reg: None, iv: rng(0, 255) },
        }),
        Op::M { size, .. } => {
            let v = load(st, cx, &ea(st, op, cx), *size as Int)?;
            // (the access is checked every time; the value is the first read's)
            if let Some(old) = get(&st.mem, op) {
                return Ok(old.clone());
            }
            st.mem.push((*op, v.clone()));
            Ok(v)
        }
        Op::X(_) | Op::Y(_) | Op::T(_) => Ok(top()),
    }
}

fn write(st: &mut State, cx: &Ctx, op: &Op, v: &Val, size: u8) -> Res<()> {
    match op {
        Op::H { i } => {
            // replaces bits 8-15, keeps the rest
            let old = st.regs[*i as usize].clone();
            let new = fit(v, 1, &st.env);
            let r = match (const_of(&old), const_of(&new)) {
                (Some(co), Some(cn)) => vconst((fmod(co, 1 << 64) & !0xFF00) | (cn << 8)),
                _ => {
                    if old.reg.is_none() && within(&old.iv, 0, 0xFFFF, &st.env) {
                        Val { reg: None, iv: rng(0, 0xFFFF) }
                    } else {
                        top()
                    }
                }
            };
            set_reg(st, cx, *i, r)
        }
        Op::R { i, .. } => {
            if size >= 4 {
                let f = fit(v, size, &st.env);
                set_reg(st, cx, *i, f)
            } else {
                // upper bits are preserved: precise only if they are known zero
                let old = &st.regs[*i as usize];
                let keep = old.reg.is_none() && within(&old.iv, 0, (1 << (8 * size as u32)) - 1, &st.env);
                let f = if keep { fit(v, size, &st.env) } else { top() };
                set_reg(st, cx, *i, f)
            }
        }
        _ => {
            let a = ea(st, op, cx);
            store(st, cx, &a, size as Int, v)
        }
    }
}

fn regof(op: &Op) -> Loc {
    match op {
        Op::R { i, .. } if *i != RSP => Loc::Reg(*i),
        _ => Loc::None,
    }
}

fn unsigned_ok(v: &Val, w: u8, env: &EnvData) -> bool {
    v.reg.is_none() && within(&v.iv, 0, (1 << (8 * w as u32)) - 1, env)
}

fn signed_ok(v: &Val, w: u8, env: &EnvData) -> bool {
    let h: Int = 1 << (8 * w as u32 - 1);
    v.reg.is_none() && within(&v.iv, -h, h - 1, env)
}

/// (value, whole) for an operand of a w-byte comparison: what the flags compare.
fn narrow(v: &Val, w: u8, env: &EnvData) -> (Val, bool) {
    if w == 8 || v.reg.is_some() || signed_ok(v, w, env) {
        return (v.clone(), true);
    }
    let (z, x) = (fit(v, w, env), sext(v, w, env)); // (z is v itself if v is already in unsigned range)
    // (narrower first; then one made of symbols this path has a range for)
    let key = |u: &Val| {
        (
            amax(u.iv.hi.as_ref().unwrap(), env) - amin(u.iv.lo.as_ref().unwrap(), env),
            !u.iv.lo.as_ref().unwrap().t.iter().any(|(s, _)| env.range(*s).is_some()),
        )
    };
    if key(&z) <= key(&x) {
        return (z, unsigned_ok(v, w, env));
    }
    (x, false)
}

/// A value covering a (which holds under env ea) and b (under eb).
fn hull(a: &Val, b: &Val, ea: &EnvData, eb: &EnvData) -> Val {
    if a == b {
        return a.clone();
    }
    let r = match meet_reg(a.reg, b.reg) {
        Ok(r) => r,
        Err(()) => return top(),
    };
    let (x, y) = (&a.iv, &b.iv);
    let bound = |p: &Option<Aff>, q: &Option<Aff>, upper: bool| -> Option<Aff> {
        let le = |other: &Option<Aff>, c: &Option<Aff>, env: &EnvData| if upper { hi_le(other, c, env) } else { lo_ge(other, c, env) };
        let mut ok: Vec<&Option<Aff>> = Vec::new();
        for (c, other, env) in [(p, q, eb), (q, p, ea)] {
            if c.is_none() || le(other, c, env) {
                ok.push(c);
            }
        }
        if !ok.is_empty() {
            // a relational bound is worth more than a constant one; then the tighter one
            let tight = |c: &Aff, e: &EnvData| if upper { -amax(c, e) } else { amin(c, e) };
            let key = |c: &Option<Aff>| match c {
                None => (-1i128, 0i128),
                Some(c) => (c.t.len() as i128, tight(c, ea).min(tight(c, eb))),
            };
            let mut best = ok[0];
            for c in &ok[1..] {
                if key(c) > key(best) {
                    best = c;
                }
            }
            return best.clone();
        }
        let (p, q) = (p.as_ref().unwrap(), q.as_ref().unwrap());
        Some(Aff::num(if upper { amax(p, ea).max(amax(q, eb)) } else { amin(p, ea).min(amin(q, eb)) }))
    };
    Val { reg: r, iv: iv(bound(&x.lo, &y.lo, false), bound(&x.hi, &y.hi, true), 1, None) }
}

fn bit_length(x: Int) -> u32 {
    128 - x.abs().leading_zeros()
}

/// v & mask as an exact value, when v is a known expression and the mask keeps or clears the low k bits.
fn and_symbolic(v: &Val, mask: &Val, w: u8, env: &EnvData) -> Option<Val> {
    let c = const_of(mask)?;
    if v.reg.is_some() {
        return None;
    }
    let full: Int = 1 << (8 * w as u32);
    let mk = fmod(c, full);
    let mut wide = mk;
    if unsigned_ok(v, w, env) {
        // bits v cannot have may as well be kept: 0x7ffffff8 acts as -8 on a non-negative int
        wide |= (full - 1) & !((1 << bit_length(amax(v.iv.hi.as_ref().unwrap(), env))) - 1);
    }
    if v.iv.st > 1 && !v.iv.an.as_ref().unwrap().t.is_empty() && mk + 1 >= 2 && fmod(v.iv.st, mk + 1) == 0 && mk & (mk + 1) == 0 {
        // only v's remainder modulo the stride is known: enough for the low bits, if the mask asks for no more
        let name = dsym(v.iv.an.as_ref().unwrap(), mk + 1);
        return if name.chars().count() <= MAX_NAME { Some(num(Aff::var(sym(&name), 1))) } else { None };
    }
    let e = v.iv.lo.as_ref();
    if v.iv.st != 0 || e.unwrap().t.is_empty() {
        return None;
    }
    let e = e.unwrap();
    for (m, low) in [(mk + 1, true), (full - wide, false)] {
        if 2 <= m && m <= 1 << 32 && m & (m - 1) == 0 {
            let name = dsym(e, m); // e mod m: the low bits of the machine word
            if name.chars().count() > MAX_NAME {
                return None;
            }
            let rem = Aff::var(sym(&name), 1);
            if low {
                return Some(num(rem));
            }
            if w == 8 || unsigned_ok(v, w, env) {
                return Some(num(e.sub(&rem)));
            }
        }
    }
    None
}

/// Flag annotation for `v & mask`, when v is a known expression: which remainder symbol decides it.
fn bit_test(v: &Val, mask: &Val, w: u8) -> Option<Par> {
    let c = const_of(mask)?;
    if v.reg.is_some() || v.iv.st != 0 || v.iv.lo.as_ref().unwrap().t.is_empty() {
        return None;
    }
    let e = v.iv.lo.as_ref().unwrap();
    let mk = fmod(c, 1 << (8 * w as u32));
    let m: Int = 1 << bit_length(mk);
    if !(0 < mk && mk < 256) {
        return None;
    }
    let name = dsym(e, m);
    if name.chars().count() > MAX_NAME {
        return None;
    }
    Some(Par::Bits(sym(&name), mk, e.clone()))
}

/// Assume (e & mask == 0) == zero, where the item describes e mod m. Returns env or None.
fn refine_bits(env: &Env, name: Sym, mask: Int, e: &Aff, zero: bool) -> Option<Env> {
    let d = derived(name).unwrap();
    let (expr, m) = (&d.0, d.1);
    let (lo, hi) = srange(name, env);
    let known: Vec<(Int, Option<Int>)> = (1..bit_length(m) as i64 - 1).map(|i| (1 << i, residue(expr, 1 << i, env))).collect();
    let ok: Vec<Int> = (lo..=hi)
        .filter(|x| ((x & mask) == 0) == zero && known.iter().all(|(mm, r)| r.is_none() || fmod(*x, *mm) == r.unwrap()))
        .collect();
    if ok.is_empty() {
        return None;
    }
    let mut env = set_range(env, name, ok[0], ok[ok.len() - 1]);
    if let Some(en) = &env {
        if ok[0] > 0 && leq(&Aff::num(0), e, en) {
            env = Some(add_fact(en, &Aff::num(ok[0]).sub(e))); // e >= 0, so e >= e mod m >= ok[0]
        }
    }
    env
}

fn alu(m: &str, a: &Val, b: &Val, w: u8, same: bool, env: &EnvData) -> Val {
    if m == "add" {
        return vadd(a, b);
    }
    if m == "sub" {
        return if same { zero() } else { vsub(a, b) };
    }
    let (ca, cb) = (const_of(a), const_of(b));
    if let (true, Some(ca), Some(cb)) = (matches!(m, "and" | "or" | "xor"), ca, cb) {
        // two numbers: bit by bit, in w bytes
        let full: Int = 1 << (8 * w as u32);
        let (ca, cb) = (fmod(ca, full), fmod(cb, full));
        let r = if m == "and" { ca & cb } else if m == "or" { ca | cb } else { ca ^ cb };
        return vconst(if w == 8 && r >= full >> 1 { r - full } else { r }); // (a 64-bit word is read as signed)
    }
    if m == "and" {
        if same {
            return a.clone();
        }
        if let Some(r) = and_symbolic(a, b, w, env).or_else(|| and_symbolic(b, a, w, env)) {
            return r;
        }
        let caps: Vec<Int> = [a, b].iter().filter(|x| unsigned_ok(x, w, env)).map(|x| amax(x.iv.hi.as_ref().unwrap(), env)).collect();
        return if caps.is_empty() { top() } else { Val { reg: None, iv: rng(0, *caps.iter().min().unwrap()) } };
    }
    if m == "or" || m == "xor" {
        if same {
            return if m == "xor" { zero() } else { a.clone() };
        }
        for (x, y) in [(a, b), (b, a)] {
            // bits set only where the other operand has zeros: an addition
            if let Some(c) = const_of(y) {
                let cm = fmod(c, 1 << (8 * w as u32));
                if x.reg.is_none() && x.iv.lo.is_some() && 0 < cm && cm < 1 << 32 {
                    let k: Int = 1 << bit_length(cm);
                    if (x.iv.st == 0 && divisible(x.iv.lo.as_ref().unwrap(), k, env))
                        || (x.iv.st > 1 && fmod(x.iv.st, k) == 0 && divisible(x.iv.an.as_ref().unwrap(), k, env))
                    {
                        return vadd(x, &vconst(cm));
                    }
                }
            }
        }
        if unsigned_ok(a, w, env) && unsigned_ok(b, w, env) {
            let t = amax(a.iv.hi.as_ref().unwrap(), env).max(amax(b.iv.hi.as_ref().unwrap(), env));
            return Val { reg: None, iv: rng(0, (1 << bit_length(t)) - 1) };
        }
    }
    top()
}

/// What `v & mask == 0` says about a symbol, when v is k*sym + d exactly.
fn and_parity(v: &Val, mask: &Val, w: u8) -> Option<Par> {
    let c = const_of(mask)?;
    if v.reg.is_some() || v.iv.st != 0 {
        return None;
    }
    let e = v.iv.lo.as_ref().unwrap();
    if e.t.len() != 1 || derived(e.t[0].0).is_some() {
        return None;
    }
    let mk = fmod(c, 1 << (8 * w as u32));
    let ((s, k), d) = (e.t[0], e.c);
    if mk != 0 && mk & (mk + 1) == 0 && k == 1 {
        // low mask 2**j - 1
        let m = mk + 1;
        return Some(Par::Mod(s, Some((m, fmod(-d, m))), if m == 2 { Some((2, fmod(1 - d, 2))) } else { None }));
    }
    if mk != 0 && mk & (mk - 1) == 0 && k == mk && fmod(d, mk) == 0 {
        // single bit of a multiple of that bit
        let q = fdiv(d, mk);
        return Some(Par::Mod(s, Some((2, fmod(-q, 2))), Some((2, fmod(1 - q, 2)))));
    }
    None
}

/// Annotations for the flags of `a & b`: what a zero or non-zero result says about symbols.
fn bit_flags(a: &Val, b: &Val, w: u8) -> Vec<Par> {
    let mut out = Vec::new();
    for (x, y) in [(a, b), (b, a)] {
        if let Some(i) = and_parity(x, y, w) {
            out.push(i);
        }
    }
    for (x, y) in [(a, b), (b, a)] {
        if let Some(i) = bit_test(x, y, w) {
            out.push(i);
        }
    }
    out
}

// ---------------------------------------------------------------- branches

fn rel_of(cc: u8) -> Option<&'static str> {
    Some(match cc {
        2 => "ltu",
        3 => "geu",
        4 => "eq",
        5 => "ne",
        6 => "leu",
        7 => "gtu",
        8 => "s",
        9 => "ns",
        12 => "lt",
        13 => "ge",
        14 => "le",
        15 => "gt",
        _ => return None,
    })
}

fn in_region(cx: &Ctx, reg: Sym, i: &Interval, env: &EnvData) -> bool {
    if reg == stack() {
        return within(i, -cx.frame, 0, env);
    }
    match (&i.lo, &i.hi) {
        (Some(l), Some(h)) => leq(&Aff::num(0), l, env) && leq(h, &cx.region(reg).0, env),
        _ => false,
    }
}

/// Assume condition cc holds. Returns the refined state, or None if impossible.
pub fn refine(mut st: State, cx: &Ctx, cc: u8) -> Option<State> {
    let f = match (&st.flags, rel_of(cc)) {
        (Some(f), Some(_)) => f.clone(),
        _ => return Some(st),
    };
    let mut rel = rel_of(cc).unwrap();
    let (w, kind_cmp) = (f.w, f.cmp);
    let (mut ra, mut va, mut rb, mut vb) = (f.ra.clone(), f.va.clone(), f.rb.clone(), f.vb.clone());
    if rel == "eq" || rel == "ne" {
        for item in &f.par {
            match item {
                Par::Sub(..) => continue,
                Par::Bool { both, cc: icc, flags, alone } => {
                    // A byte left by setcc is zero: its condition did not hold. It is the only byte
                    // tested and not zero: the condition held. ('both': one of two bytes whose AND is
                    // tested: if that is not zero, both conditions held; if zero, nothing.)
                    if *both && rel == "eq" {
                        continue;
                    }
                    if rel == "eq" || *alone {
                        st.flags = Some(flags.clone());
                        st = refine(st, cx, *icc ^ (rel == "eq") as u8)?;
                        st.flags = Some(f.clone());
                    }
                    continue;
                }
                Par::Mod(s, zero, nonzero) => {
                    let fact = if rel == "eq" { zero } else { nonzero };
                    if let Some((m, r)) = fact {
                        st.env = constrain_mod(&st.env, *s, *m, *r)?;
                    }
                }
                Par::Bits(name, mask, e) => {
                    st.env = refine_bits(&st.env, *name, *mask, e, rel == "eq")?;
                }
            }
        }
    }
    if rel == "s" || rel == "ns" {
        if const_of(&vb) != Some(0) {
            return Some(st);
        }
        rel = if rel == "s" { "lt" } else { "ge" };
    } else if !kind_cmp && rel != "eq" && rel != "ne" {
        let sub = f.par.iter().find_map(|p| match p {
            Par::Sub(a, b) => Some((a.clone(), b.clone())),
            _ => None,
        });
        let (sa, sb) = match sub {
            None => return Some(st),
            Some(s) => s,
        };
        // sub sets the flags cmp would: an ordering condition compares the operands as they were
        st.flags = Some(Rc::new(Flags { w, ra: Loc::None, va: sa, rb: Loc::None, vb: sb, cmp: true, par: vec![] }));
        let mut st = refine(st, cx, cc)?;
        st.flags = Some(f);
        return Some(st);
    }
    if typed(va.reg) || typed(vb.reg) {
        return null_test(st, rel, w, &ra, &va, &rb, &vb);
    }
    let signed = !rel.ends_with('u');
    rel = rel.trim_end_matches('u');
    let swap = rel == "gt" || rel == "ge";
    if swap {
        rel = if rel == "gt" { "lt" } else { "le" };
        std::mem::swap(&mut ra, &mut rb);
        std::mem::swap(&mut va, &mut vb);
    }
    if va.reg != vb.reg {
        return Some(st);
    }
    let mut env = st.env.clone();
    let (mut a, b) = (va.iv.clone(), vb.iv.clone());
    let h: Int = 1 << (8 * w as u32 - 1);
    let m: Int = 1 << (8 * w as u32);
    let eqne = rel == "eq" || rel == "ne";
    if va.reg.is_some() && (w != 8 || !eqne) {
        if w != 8 || !(in_region(cx, va.reg.unwrap(), &a, &env) && in_region(cx, vb.reg.unwrap(), &b, &env)) {
            return Some(st);
        }
    } else if eqne {
        // (two pointers into one region are the same word exactly when their offsets are,
        // wherever they point: only ordering needs them to lie inside it)
        if !(within(&a, -h, h - 1, &env) && within(&b, -h, h - 1, &env)) && !(within(&a, 0, m - 1, &env) && within(&b, 0, m - 1, &env)) {
            return Some(st);
        }
    } else if signed {
        if !(within(&a, -h, h - 1, &env) && within(&b, -h, h - 1, &env)) {
            return Some(st);
        }
    } else if within(&a, -h, -1, &env) && within(&b, -h, -1, &env) {
        // (both negative: as unsigned words both are 2**(8*w) more, in the same order)
    } else {
        if !within(&b, 0, m - 1, &env) {
            return Some(st);
        }
        if !within(&a, 0, m - 1, &env) {
            if w != 8 {
                return Some(st);
            }
            a = iv(Some(Aff::num(0)), None, 1, None); // a <u b <= 2**64-1: the word itself is the witness
        }
    }
    let (a2, b2): (Interval, Interval);
    if rel == "lt" || rel == "le" {
        let d: Int = if rel == "lt" { -1 } else { 0 };
        if let (Some(alo), Some(bhi)) = (&a.lo, &b.hi) {
            env = constrain_le0(&alo.sub(bhi).addc(-d), &env)?;
        }
        a2 = with_hi(&a, tighter_hi(&a.hi, &b.hi.as_ref().map(|x| x.addc(d)), &env));
        b2 = with_lo(&b, tighter_lo(&b.lo, &a.lo.as_ref().map(|x| x.addc(-d)), &env));
    } else if rel == "eq" {
        for (x, y) in [(&a, &b), (&b, &a)] {
            if let (Some(xlo), Some(yhi)) = (&x.lo, &y.hi) {
                env = constrain_le0(&xlo.sub(yhi), &env)?;
            }
        }
        if a.st == 0 && b.st == 0 {
            // two known values, and the path now knows they agree
            let (alo, blo) = (a.lo.as_ref().unwrap(), b.lo.as_ref().unwrap());
            env = constrain_eq0(&alo.sub(blo), &env)?;
            // (a plain number takes the other's expression, which says more further on;
            // two expressions each stay as they are)
            if alo.t.is_empty() {
                a2 = b.clone();
                b2 = b.clone();
            } else if blo.t.is_empty() {
                a2 = a.clone();
                b2 = a.clone();
            } else {
                a2 = a.clone();
                b2 = b.clone();
            }
        } else if a.st == 0 || b.st == 0 {
            // equal to a single known value: both are that value
            let one = if a.st == 0 { a.clone() } else { b.clone() };
            a2 = one.clone();
            b2 = one;
        } else {
            a2 = with_lo(&with_hi(&a, tighter_hi(&a.hi, &b.hi, &env)), tighter_lo(&a.lo, &b.lo, &env));
            b2 = with_lo(&with_hi(&b, tighter_hi(&b.hi, &a.hi, &env)), tighter_lo(&b.lo, &a.lo, &env));
        }
    } else {
        // ne
        let (mut x2, mut y2) = (a.clone(), b.clone());
        if a.st == 0 && b.st == 0 {
            let e = a.lo.as_ref().unwrap().sub(b.lo.as_ref().unwrap());
            env = constrain_ne0(&e, &env)?;
            if e.t.len() > 1 {
                // e != 0 and of known sign: it is at least one away from zero
                let (pos, neg) = (leq(&Aff::num(0), &e, &env), leq(&e, &Aff::num(0), &env));
                if pos && neg {
                    return None; // e is zero after all: this branch is not taken
                }
                if pos {
                    env = add_fact(&env, &Aff::num(1).sub(&e));
                } else if neg {
                    env = add_fact(&env, &e.addc(1));
                }
            }
        } else if b.st == 0 {
            x2 = exclude(&a, b.lo.as_ref().unwrap(), &env);
        } else if a.st == 0 {
            y2 = exclude(&b, a.lo.as_ref().unwrap(), &env);
        }
        a2 = x2;
        b2 = y2;
    }
    if empty(&a2, &env) || empty(&b2, &env) {
        return None;
    }
    let (mut va, mut vb) = (Val { reg: va.reg, iv: a2 }, Val { reg: vb.reg, iv: b2 });
    if swap {
        std::mem::swap(&mut ra, &mut rb);
        std::mem::swap(&mut va, &mut vb);
    }
    st.env = env;
    put(&mut st, &ra, va.clone());
    put(&mut st, &rb, vb.clone());
    st.flags = Some(Rc::new(Flags { w, ra, va, rb, vb, cmp: kind_cmp, par: f.par.clone() }));
    Some(st)
}

/// A typed pointer is compared: only whether it is null says anything (objects are never at
/// address 0); its base is not one fixed address, so nothing is learnt from an ordering.
fn null_test(mut st: State, rel: &str, w: u8, ra: &Loc, va: &Val, rb: &Loc, vb: &Val) -> Option<State> {
    if w != 8 || !(rel == "eq" || rel == "ne") {
        return Some(st);
    }
    for (x, r, y) in [(va, ra, vb), (vb, rb, va)] {
        if typed(x.reg) && x.iv.st == 0 && x.iv.lo.as_ref() == Some(&Aff::num(0)) && const_of(y) == Some(0) {
            let name = x.reg.unwrap().0;
            let new = if rel == "eq" {
                if name.starts_with('*') {
                    return None;
                }
                zero()
            } else {
                Val { reg: Some(sym(&format!("*{}", &name[1..]))), iv: x.iv.clone() }
            };
            if *r != Loc::None {
                if let Loc::Reg(rr) = r {
                    if let Some(g) = get(&st.copies, rr).copied() {
                        let others: Vec<u8> = st.copies.iter().filter(|(q, h)| *h == g && q != rr).map(|e| e.0).collect();
                        for q in others {
                            st.regs[q as usize] = new.clone(); // (a copy of the same word: as null, or as not null)
                        }
                    }
                }
                put(&mut st, r, new);
            }
            return Some(st);
        }
    }
    Some(st)
}

/// i with the single value e removed, when e is an end point that is a member.
fn exclude(i: &Interval, e: &Aff, env: &EnvData) -> Interval {
    let step = i.st.max(1);
    if step > 1 && !divisible(&e.sub(i.an.as_ref().unwrap()), step, env) {
        return i.clone();
    }
    if i.hi.as_ref() == Some(e) {
        return with_hi(i, Some(e.addc(-step)));
    }
    if i.lo.as_ref() == Some(e) {
        return with_lo(i, Some(e.addc(step)));
    }
    i.clone()
}

// ---------------------------------------------------------------- calls and returns

/// Checks for ret, or (tail: the callee's contract) for a tail call, whose return is the callee's.
fn check_ret(st: &State, cx: &Ctx, tail: Option<&Contract>) -> Res<()> {
    let what = if tail.is_none() { "ret" } else { "tail call" };
    if sp_off(st)? != 0 {
        return Err(format!("{} with stack pointer not restored", what));
    }
    for r in CALLEE_SAVED {
        if st.regs[r as usize] != (Val { reg: None, iv: exact(Aff::var(sym(REGS[r as usize]), 1)) }) {
            return Err(format!("{} with callee-saved {} not restored", what, REGS[r as usize]));
        }
    }
    let ret = cx.contract.ret;
    if let Some(t) = tail {
        if let Some(ret) = ret {
            if !matches!(t.ret, Some(tr) if ret.0 <= tr.0 && tr.1 <= ret.1) {
                return Err("tail call: the callee does not promise the declared return range".into());
            }
        }
    } else if let Some(ret) = ret {
        let rax = &st.regs[RAX as usize];
        if !(rax.reg.is_none() && within(&rax.iv, ret.0, ret.1, &st.env)) {
            return Err("return value may be outside the declared range".into());
        }
    }
    Ok(())
}

/// The integer that the callee's contract reads from register `name`.
fn arg_value(st: &State, callee: &Contract, name: &str) -> Val {
    let v = &st.regs[reg_index(name)];
    match callee.narrow_of(name) {
        None => v.clone(),
        Some("uint32") => fit(v, 4, &st.env),
        Some(_) => sext(v, 4, &st.env),
    }
}

/// r was just loaded from address a: remember which entry (or entries) of a read-only table it holds.
fn note_entry(st: &mut State, cx: &Ctx, r: u8, a: &Val, size: u8, signed: bool) {
    if let Some(sec) = cx.section(a.reg) {
        if !sec.writable && sec.data.is_some() && a.iv.lo.is_some() && a.iv.hi.is_some() {
            set(&mut st.table, r, Table { reg: a.reg.unwrap(), off: a.iv.clone(), size, signed, base: None });
        }
    }
}

/// r += src was just computed: an entry plus the address of its own section is a target.
fn relative_target(st: &mut State, r: u8, dst_entry: Option<Table>, dst_val: &Val, src_entry: Option<Table>, src_val: &Val) {
    for (entry, ptr) in [(dst_entry, src_val), (src_entry, dst_val)] {
        if let Some(e) = entry {
            if e.base.is_none() && ptr.reg == Some(e.reg) && ptr.iv.st == 0 && ptr.iv.lo.as_ref().unwrap().t.is_empty() {
                let mut e = e;
                e.base = Some(ptr.iv.lo.as_ref().unwrap().c);
                set(&mut st.table, r, e);
                return;
            }
        }
    }
}

/// A jump through a table in read-only data: one successor for each value the index may have,
/// with the index fixed to it, going where that entry says. None if this is not one.
fn table_jump(ins: &Insn, st: &State, cx: &Ctx) -> Res<Option<Vec<(Option<Int>, State)>>> {
    let op = &ins.ops[0];
    let (reg, off, size, signed, base): (Sym, Interval, Int, bool, Option<Int>);
    let entry = match op {
        Op::R { i, .. } => get(&st.table, i).filter(|t| t.base.is_some()),
        _ => None,
    };
    if let Some(t) = entry {
        (reg, off, size, signed, base) = (t.reg, t.off.clone(), t.size as Int, t.signed, t.base); // section address + base + entry
    } else if op.is_mem() {
        let a = ea(st, op, cx); // an entry that is itself the address
        match cx.section(a.reg) {
            Some(sec) if !sec.writable && sec.data.is_some() && a.iv.st == 0 => {}
            _ => return Ok(None),
        }
        if a.iv.lo.is_none() || a.iv.hi.is_none() {
            return Ok(None);
        }
        (reg, off, size, signed, base) = (a.reg.unwrap(), a.iv.clone(), 8, false, None);
    } else {
        return Ok(None);
    }
    let sec = cx.section(Some(reg)).unwrap();
    let data = sec.data.as_ref().unwrap();
    let (saddr, ssize) = (sec.addr as Int, sec.size as Int);
    let target = |e: Int| match base {
        Some(b) => fmod(saddr + b + e, 1 << 64),
        None => e,
    };
    // The offsets the entry may be at: for an offset that is one expression in one symbol, each value
    // of the symbol, which the successor is then told; otherwise each offset in the bounds.
    let mut x: Option<Sym> = None;
    let offsets: Option<Vec<(Option<Int>, Int)>>;
    let lo_e = off.lo.as_ref().unwrap();
    if off.st == 0 && lo_e.t.len() == 1 {
        let xs = lo_e.t[0].0;
        x = Some(xs);
        let (lo, hi) = srange(xs, &st.env);
        offsets = if hi - lo < MAX_CASES {
            Some((lo..=hi).map(|v| (Some(v), lo_e.subst(&[(xs, Aff::num(v))]).c)).collect())
        } else {
            None
        };
    } else if off.st == 0 && lo_e.t.is_empty() {
        // one entry: a jump to where it says, or a tail call (for indirect_callee)
        let e = if 0 <= lo_e.c && lo_e.c <= ssize - size { Some(le_bytes(data, lo_e.c, size, signed)) } else { None };
        let t = match (e, base) {
            (Some(e), Some(_)) => Some(target(e)),
            (e, _) => e,
        };
        return Ok(match t {
            Some(t) if !cx.outside(t) => Some(vec![(Some(t), st.clone())]),
            _ => None,
        });
    } else {
        let (lo, hi) = (amin(lo_e, &st.env), amax(off.hi.as_ref().unwrap(), &st.env));
        let step = if off.st > 1 && off.an.as_ref().unwrap().t.is_empty() { off.st } else { 1 };
        let first = if step > 1 { lo + fmod(off.an.as_ref().unwrap().c - lo, step) } else { lo };
        offsets = if hi - lo < MAX_CASES * size {
            let mut v = Vec::new();
            let mut o = first;
            while o <= hi {
                v.push((None, o));
                o += step;
            }
            Some(v)
        } else {
            None
        };
    }
    let offsets = match offsets {
        None => return Err("a jump through a table with an index that may be too large".into()),
        Some(o) => o,
    };
    let mut out = Vec::new();
    for (v, o) in offsets {
        let env = match (x, v) {
            (Some(xs), Some(v)) => {
                let env = set_range(&st.env, xs, v, v);
                match env {
                    None => continue,
                    Some(env) => {
                        if let Some((m, r)) = env.cong(xs) {
                            if fmod(v, m) != r {
                                continue;
                            }
                        }
                        env
                    }
                }
            }
            _ => st.env.clone(),
        };
        if !(0 <= o && o <= ssize - size) {
            return Err("a jump through a table entry outside its section".into());
        }
        let t = target(le_bytes(data, o, size, signed));
        if cx.outside(t) {
            return Err(format!("a jump through a table to {:x}, outside the function", t));
        }
        let mut s2 = st.clone();
        s2.env = env;
        out.push((Some(t), s2));
    }
    Ok(Some(out))
}

/// The contract of what an indirect call or jump goes to.
fn indirect_callee(st: &mut State, cx: &Ctx, ins: &Insn) -> Res<Rc<Contract>> {
    let v = read(st, cx, &ins.ops[0])?;
    if let Some(c) = const_of(&v) {
        if let Some(callee) = cx.callees.get(&(fmod(c, 1 << 64) as u64)) {
            return Ok(callee.clone());
        }
    }
    if typed(v.reg) && v.iv.st == 0 && v.iv.lo.as_ref() == Some(&Aff::num(0)) {
        let name = v.reg.unwrap().0;
        if let Some(c) = cx.contract.types.fn_contracts.borrow().get(&name[1..]) {
            if name.starts_with('?') {
                return Err(format!("{} through a function pointer that may be null", ins.mnem));
            }
            return Ok(c.clone());
        }
    }
    Err(format!("{} through a value that is not a pointer to a function of known type", ins.mnem))
}

/// A jump to another function's entry: it returns to our caller, so it is checked as a call
/// followed by ret. The callee's frame takes the place of ours, so no pointer into ours may go along.
fn tail_call(ins: &Insn, st: &mut State, cx: &Ctx, callee: Option<Rc<Contract>>) -> Res<()> {
    let callee = callee.or_else(|| ins.target.and_then(|t| if t >= 0 { cx.callees.get(&(t as u64)) } else { None }));
    let callee = match callee {
        None => return Err("jump out of the function to a target without a contract".into()),
        Some(c) => c,
    };
    check_ret(st, cx, Some(&callee))?;
    if callee.frame > cx.frame {
        return Err("tail call would exceed the stack budget".into());
    }
    if sp_off(st)? == 0 {
        check_args(st, cx, &callee, None)?;
    }
    Ok(())
}

fn do_call(ins: &Insn, st: &mut State, cx: &Ctx, callee: Option<Rc<Contract>>) -> Res<()> {
    let callee = callee.or_else(|| {
        if ins.mnem == "call" {
            ins.target.and_then(|t| if t >= 0 { cx.callees.get(&(t as u64)) } else { None })
        } else {
            None
        }
    });
    let sp = sp_off(st)?;
    match &callee {
        None => {
            if ins.mnem == "call" {
                return Err("call to a target without a contract".into());
            }
        }
        Some(c) => {
            if 8 - sp + c.frame > cx.frame {
                return Err("call would exceed the stack budget".into());
            }
            check_args(st, cx, c, Some(sp))?;
        }
    }
    st.stack.retain(|e| e.0 >= sp);
    forget_mem(st, None); // (the callee may store anywhere it may)
    for r in CALLER_SAVED {
        st.regs[r as usize] = top();
        del(&mut st.copies, &r);
        del(&mut st.quot, &r);
        del(&mut st.table, &r);
    }
    if let Some(c) = &callee {
        if let Some((lo, hi)) = c.ret {
            st.regs[RAX as usize] = Val { reg: None, iv: rng(lo, hi) };
        }
    }
    st.flags = None;
    st.bools.clear();
    Ok(())
}

/// Does st satisfy the callee's contract? sp: the stack offset, or None if no pointer into the
/// frame may be passed (a tail call).
fn check_args(st: &mut State, cx: &Ctx, callee: &Contract, sp: Option<Int>) -> Res<()> {
    let env = st.env.clone();
    for (name, (lo, hi)) in &callee.ints {
        if (*lo, *hi) == FULL && callee.narrow_of(name).is_none() {
            continue; // any word is a signed 64-bit integer
        }
        let v = arg_value(st, callee, name);
        if !(v.reg.is_none() && within(&v.iv, *lo, *hi, &env)) {
            return Err(format!("call: argument {} may violate the callee contract", name));
        }
    }
    for (name, (t, null)) in &callee.objs {
        if !points_to(&st.regs[reg_index(name)], t, *null, cx) {
            return Err(format!("call: argument {} may not be a pointer to {}{}", name, t, if *null { " or null" } else { "" }));
        }
    }
    for (name, (size, writable)) in &callee.regions {
        let p = st.regs[reg_index(name)].clone();
        let mut need = Some(Aff::num(size.c));
        for (s, k) in &size.t {
            // upper bound of the callee's size in our terms
            let u = arg_value(st, callee, s.0);
            let b = if *k > 0 { u.iv.hi.clone() } else { u.iv.lo.clone() };
            match b {
                Some(b) if signed_ok(&u, 8, &env) => need = Some(need.unwrap().add(&b.scale(*k))),
                _ => {
                    need = None;
                    break;
                }
            }
        }
        let mut ok = need.is_some() && p.iv.lo.is_some() && p.iv.hi.is_some();
        if ok {
            let (nd, plo, phi) = (need.as_ref().unwrap(), p.iv.lo.as_ref().unwrap(), p.iv.hi.as_ref().unwrap());
            if p.reg == Some(stack()) {
                ok = matches!(sp, Some(sp) if amin(plo, &env) >= sp) && amax(&phi.add(nd), &env) <= 0;
            } else if let Some((rsize, rw)) = p.reg.and_then(|r| cx.region_of(r)) {
                ok = amin(plo, &env) >= 0
                    && leq(&phi.add(nd), rsize, &env)
                    && (*rw || !*writable)
                    && granted(cx, p.reg.unwrap(), plo, &phi.add(nd), *writable, &env);
            } else {
                ok = false;
            }
        }
        // Pointer slots: the callee trusts those of an array it is given, and must not be able to
        // put anything else into ours.
        let mine = p.reg.and_then(|r| cx.layout(r));
        let theirs = callee.elems.iter().find(|e| e.0 == *name).map(|e| &e.1);
        if ok {
            if let Some((tt, tnull)) = theirs {
                ok = match mine {
                    Some(Layout::Elem(mt, mnull)) => {
                        mt == tt
                            && (if *writable { mnull == tnull } else { *tnull || !*mnull })
                            && divisible(p.iv.lo.as_ref().unwrap(), 8, &env)
                            && (p.iv.st == 0 || fmod(p.iv.st, 8) == 0 && divisible(p.iv.an.as_ref().unwrap(), 8, &env))
                    }
                    _ => false,
                };
            } else if mine.is_some() && *writable {
                ok = false;
            }
        }
        if !ok {
            return Err(format!("call: pointer argument {} may violate the callee contract", name));
        } else if p.reg == Some(stack()) {
            let (lo, hi) = (amin(p.iv.lo.as_ref().unwrap(), &env), amax(&p.iv.hi.as_ref().unwrap().add(need.as_ref().unwrap()), &env));
            st.stack.retain(|(o, (s, _))| !(*o < hi && *o + *s as Int > lo));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- transfer function

pub type Succ = Vec<(Option<Int>, State)>;

fn rb(o: &Op) -> Option<u8> {
    match o {
        Op::R { i, .. } => Some(*i),
        _ => None,
    }
}

/// Execute ins on st. Returns [(target, state)]; target None = next instruction.
pub fn step(ins: &Insn, mut st: State, cx: &Ctx) -> Res<Succ> {
    let (m, ops, w) = (ins.mnem, &ins.ops, ins.w);
    let env = st.env.clone();
    match m {
        "nop" | "endbr64" => return Ok(vec![(None, st)]),
        "jmp" => {
            let t = ins.target.unwrap();
            if cx.outside(t) {
                tail_call(ins, &mut st, cx, None)?;
                return Ok(vec![]);
            }
            return Ok(vec![(Some(t), st)]);
        }
        "jcc" => {
            let (t, cc) = (ins.target.unwrap(), ins.cc.unwrap());
            let taken = refine(st.clone(), cx, cc);
            let fall = refine(st, cx, cc ^ 1);
            let mut out = Vec::new();
            if cx.outside(t) {
                // a conditional tail call
                if let Some(mut s) = taken {
                    tail_call(ins, &mut s, cx, None)?;
                }
            } else if let Some(s) = taken {
                out.push((Some(t), s));
            }
            if let Some(s) = fall {
                out.push((None, s));
            }
            return Ok(out);
        }
        "ret" => {
            check_ret(&st, cx, None)?;
            return Ok(vec![]);
        }
        "ud2" | "int3" => return Ok(vec![]),
        "call" => {
            do_call(ins, &mut st, cx, None)?;
            return Ok(vec![(None, st)]);
        }
        "call_ind" => {
            let c = indirect_callee(&mut st, cx, ins)?;
            do_call(ins, &mut st, cx, Some(c))?;
            return Ok(vec![(None, st)]);
        }
        "jmp_ind" => {
            if let Some(cases) = table_jump(ins, &st, cx)? {
                return Ok(cases);
            }
            let c = indirect_callee(&mut st, cx, ins)?;
            tail_call(ins, &mut st, cx, Some(c))?;
            return Ok(vec![]);
        }
        "mov" => {
            let src = if ops[1].is_mem() { Some(ea(&st, &ops[1], cx)) } else { None }; // (before the load may overwrite its index)
            let v = read(&mut st, cx, &ops[1])?;
            write(&mut st, cx, &ops[0], &v, w)?;
            if let (Some(d), Some(src)) = (rb(&ops[0]), &src) {
                if w >= 4 {
                    note_entry(&mut st, cx, d, src, w, false);
                }
            }
            if let (8, Some(d), Some(s)) = (w, rb(&ops[0]), rb(&ops[1])) {
                if d != s {
                    let g = match get(&st.copies, &s) {
                        Some(g) => *g,
                        None => {
                            let g = st.copies.iter().map(|e| e.1).max().unwrap_or(-1) + 1;
                            st.copies.push((s, g));
                            g
                        }
                    };
                    set(&mut st.copies, d, g);
                }
            }
        }
        "lea" => {
            let a = ea(&st, &ops[1], cx);
            write(&mut st, cx, &ops[0], &a, w)?;
        }
        "movzx" | "movsx" | "movsxd" => {
            let s = match &ops[1] {
                Op::M { size, .. } => *size,
                Op::R { s, .. } => *s,
                _ => 1,
            };
            let src = if ops[1].is_mem() { Some(ea(&st, &ops[1], cx)) } else { None };
            let mut v = read(&mut st, cx, &ops[1])?;
            if let Op::R { i, s: 1 } = ops[1] {
                if get(&st.bools, &i).is_some() {
                    v = Val { reg: None, iv: rng(0, 1) }; // (the byte a setcc wrote, the register unchanged since, whatever is above it)
                }
            }
            let r = if m == "movzx" { fit(&v, s, &env) } else { sext(&v, s, &env) };
            write(&mut st, cx, &ops[0], &r, w)?;
            if let (Some(d), Some(src), 8) = (rb(&ops[0]), &src, w) {
                note_entry(&mut st, cx, d, src, s, m != "movzx");
            }
        }
        "cmp" => {
            let operand = |st: &mut State, o: &Op| -> Res<(Val, bool)> {
                // (bytes read from memory at the comparison's width: those bytes, as a number)
                let mut v = read(st, cx, o)?;
                if let Op::M { size, .. } = o {
                    if *size == w {
                        v = fit(&v, w, &env);
                        set(&mut st.mem, *o, v.clone());
                    }
                }
                Ok(narrow(&v, w, &env))
            };
            let (a, wa) = operand(&mut st, &ops[0])?;
            let (b, wb) = operand(&mut st, &ops[1])?;
            let loc = |o: &Op, whole: bool| {
                if !whole {
                    Loc::None
                } else if o.is_mem() {
                    Loc::Mem(*o)
                } else {
                    regof(o)
                }
            };
            let (ra, rb_) = (loc(&ops[0], wa), loc(&ops[1], wb));
            let same = ra != Loc::None && ra == rb_;
            st.flags = Some(Rc::new(Flags {
                w,
                ra: if same { Loc::None } else { ra },
                va: a,
                rb: if same { Loc::None } else { rb_ },
                vb: b,
                cmp: true,
                par: vec![],
            }));
        }
        "test" => {
            let a = read(&mut st, cx, &ops[0])?;
            let b = read(&mut st, cx, &ops[1])?;
            if ops[0] == ops[1] {
                let mut par = Vec::new();
                if let (1, Some(r)) = (w, rb(&ops[0])) {
                    if let Some((cc, f)) = get(&st.bools, &r) {
                        par.push(Par::Bool { both: false, cc: *cc, flags: f.clone(), alone: true });
                    }
                }
                let (a, whole) = narrow(&a, w, &env);
                st.flags = Some(Rc::new(Flags { w, ra: if whole { regof(&ops[0]) } else { Loc::None }, va: a, rb: Loc::None, vb: zero(), cmp: true, par }));
            } else {
                // flags describe a & b, which is not stored anywhere
                let r = fit(&alu("and", &a, &b, w, false, &env), w, &env);
                let mut par = bit_flags(&a, &b, w);
                if ops.iter().all(|o| matches!(rb(o), Some(r) if get(&st.bools, &r).is_some())) {
                    for o in ops.iter() {
                        if w == 1 {
                            let (cc, f) = get(&st.bools, &rb(o).unwrap()).unwrap();
                            par.push(Par::Bool { both: true, cc: *cc, flags: f.clone(), alone: true });
                        }
                    }
                }
                st.flags = Some(Rc::new(Flags { w, ra: Loc::None, va: r, rb: Loc::None, vb: zero(), cmp: true, par }));
            }
        }
        "add" | "or" | "adc" | "sbb" | "and" | "sub" | "xor" | "inc" | "dec" | "neg" => {
            let a = read(&mut st, cx, &ops[0])?;
            let mut par: Vec<Par> = Vec::new();
            let mut r;
            if m == "inc" || m == "dec" {
                r = vadd(&a, &vconst(if m == "inc" { 1 } else { -1 }));
            } else if m == "neg" {
                r = vsub(&zero(), &a);
            } else {
                let b = read(&mut st, cx, &ops[1])?;
                r = alu(m, &a, &b, w, ops[0] == ops[1] && ops[0].is_reg(), &env);
                if m == "and" && ops[0] != ops[1] {
                    par = bit_flags(&a, &b, w);
                }
                if m == "sub" {
                    par = vec![Par::Sub(narrow(&a, w, &env).0, narrow(&b, w, &env).0)];
                }
                if m == "or" && w == 1 && ops[0].is_reg() && ops[1].is_reg() {
                    // the result is zero exactly when both bytes are
                    par = Vec::new();
                    let mut seen: Vec<Op> = Vec::new();
                    for o in ops.iter() {
                        if seen.contains(o) {
                            continue; // (each operand once, in order)
                        }
                        seen.push(*o);
                        if let Some((cc, f)) = get(&st.bools, &rb(o).unwrap()) {
                            par.push(Par::Bool { both: false, cc: *cc, flags: f.clone(), alone: ops[0] == ops[1] });
                        }
                    }
                }
            }
            r = fit(&r, w, &env);
            let before = if m == "add" && w == 8 && ops[0].is_reg() {
                let t = get(&st.table, &rb(&ops[0]).unwrap()).cloned();
                Some((t, read(&mut st, cx, &ops[1])?))
            } else {
                None
            };
            write(&mut st, cx, &ops[0], &r, w)?;
            if let Some((dst_entry, src_val)) = before {
 if let Some(s) = rb(&ops[1]) {
                let src_entry = get(&st.table, &s).cloned();
                relative_target(&mut st, rb(&ops[0]).unwrap(), dst_entry, &a, src_entry, &src_val);
            }
}
            if m == "adc" || m == "sbb" {
                st.flags = None;
            } else {
                let cmp = matches!(m, "and" | "or" | "xor");
                st.flags = Some(Rc::new(Flags { w, ra: if w >= 4 { regof(&ops[0]) } else { Loc::None }, va: r, rb: Loc::None, vb: zero(), cmp, par }));
            }
        }
        "not" => {
            let a = read(&mut st, cx, &ops[0])?;
            let r = fit(&vsub(&vconst(-1), &a), w, &env);
            write(&mut st, cx, &ops[0], &r, w)?;
        }
        "shl" | "shr" | "sar" | "rol" | "ror" => {
            let a = read(&mut st, cx, &ops[0])?;
            let mut r = top();
            let mut quot: Option<(Aff, u32)> = None;
            if let Op::I(imm) = &ops[1] {
                let k = (*imm & (if w == 8 { 63 } else { 31 })) as u32;
                if m == "shl" {
                    r = match rb(&ops[0]) {
                        Some(x) => scaled(&st, x, 1 << k),
                        None => vscale(&a, 1 << k),
                    };
                } else if m == "shr" {
                    if unsigned_ok(&a, w, &env) {
                        r = Val { reg: None, iv: rng(fdiv(amin(a.iv.lo.as_ref().unwrap(), &env), 1 << k), fdiv(amax(a.iv.hi.as_ref().unwrap(), &env), 1 << k)) };
                        if a.iv.st == 0 && k != 0 && ops[0].is_reg() {
                            quot = Some((a.iv.lo.clone().unwrap(), k));
                        }
                        if a.iv.st == 0 && k != 0 {
                            let lo = a.iv.lo.as_ref().unwrap();
                            if let Some(d) = residue(lo, 1 << k, &env) {
                                let e = lo.addc(-d);
                                if e.divisible(1 << k) {
                                    // (e - d) / 2**k exactly, e = d mod 2**k
                                    r = num(Aff { c: fdiv(e.c, 1 << k), t: e.t.iter().map(|(x, q)| (*x, fdiv(*q, 1 << k))).collect() });
                                }
                            }
                        }
                    } else {
                        r = Val { reg: None, iv: rng(0, ((1 << (8 * w as u32)) - 1) >> k) };
                    }
                } else if m == "sar" && signed_ok(&a, w, &env) {
                    r = Val { reg: None, iv: rng(fdiv(amin(a.iv.lo.as_ref().unwrap(), &env), 1 << k), fdiv(amax(a.iv.hi.as_ref().unwrap(), &env), 1 << k)) };
                }
            }
            let r = fit(&r, w, &env);
            write(&mut st, cx, &ops[0], &r, w)?;
            if let Some(q) = quot {
                set(&mut st.quot, rb(&ops[0]).unwrap(), q);
            }
            st.flags = None;
        }
        "imul" => {
            let a = read(&mut st, cx, &ops[1])?;
            let b = if ops.len() == 3 {
                match &ops[2] {
                    Op::I(v) => vconst(*v as Int),
                    _ => top(),
                }
            } else {
                read(&mut st, cx, &ops[0])?
            };
            let (ca, cb) = (const_of(&a), const_of(&b));
            let mut r = top();
            if let Some(cb) = cb {
                r = vscale(&a, cb);
            } else if let Some(ca) = ca {
                r = vscale(&b, ca);
            } else if signed_ok(&a, 8, &env) && signed_ok(&b, 8, &env) {
                let xs = [amin(a.iv.lo.as_ref().unwrap(), &env), amax(a.iv.hi.as_ref().unwrap(), &env)];
                let ys = [amin(b.iv.lo.as_ref().unwrap(), &env), amax(b.iv.hi.as_ref().unwrap(), &env)];
                let c: Vec<Int> = xs.iter().flat_map(|x| ys.iter().map(move |y| x * y)).collect();
                r = Val { reg: None, iv: rng(*c.iter().min().unwrap(), *c.iter().max().unwrap()) };
            }
            let r = fit(&r, w, &env);
            write(&mut st, cx, &ops[0], &r, w)?;
            st.flags = None;
        }
        "mul" | "imul1" | "div" | "idiv" => {
            read(&mut st, cx, &ops[0])?;
            set_reg(&mut st, cx, RAX, top())?;
            set_reg(&mut st, cx, RDX, top())?;
            st.flags = None;
        }
        "cdqe" | "cwde" => {
            let v = fit(&sext(&st.regs[RAX as usize], if m == "cdqe" { 4 } else { 2 }, &env), w, &env);
            set_reg(&mut st, cx, RAX, v)?;
        }
        "cqo" | "cdq" => {
            let a = &st.regs[RAX as usize];
            let nonneg = a.reg.is_none() && within(&a.iv, 0, (1 << (8 * w as u32 - 1)) - 1, &env);
            let v = if nonneg { zero() } else { fit(&top(), w, &env) };
            set_reg(&mut st, cx, RDX, v)?;
        }
        "push" => {
            let v = read(&mut st, cx, &ops[0])?;
            let sp = sp_off(&st)?;
            let a = Val { reg: Some(stack()), iv: exact(Aff::num(sp - 8)) };
            set_reg(&mut st, cx, RSP, a.clone())?;
            store(&mut st, cx, &a, 8, &v)?;
        }
        "pop" | "leave" => {
            let dst = if m == "pop" { ops[0] } else { Op::R { i: RBP, s: 8 } };
            if m == "leave" {
                let v = st.regs[RBP as usize].clone();
                set_reg(&mut st, cx, RSP, v)?;
            }
            let sp = sp_off(&st)?;
            match dst {
                Op::R { i, .. } if i != RSP => {
                    let v = load(&st, cx, &Val { reg: Some(stack()), iv: exact(Aff::num(sp)) }, 8)?;
                    set_reg(&mut st, cx, RSP, Val { reg: Some(stack()), iv: exact(Aff::num(sp + 8)) })?;
                    set_reg(&mut st, cx, i, v)?;
                }
                _ => return Err("unsupported pop operand".into()),
            }
        }
        "cmov" => {
            let cc = ins.cc.unwrap();
            let src = read(&mut st, cx, &ops[1])?;
            let taken = refine(st.clone(), cx, cc);
            let skipped = refine(st.clone(), cx, cc ^ 1);
            let d = rb(&ops[0]).expect("cmov into a register");
            let tv = taken.as_ref().map(|t| match rb(&ops[1]) {
                Some(s) => t.regs[s as usize].clone(),
                None => src.clone(),
            });
            let sv = skipped.as_ref().map(|s| s.regs[d as usize].clone());
            match (taken, skipped) {
                (None, None) => return Ok(vec![]),
                (Some(t), Some(s)) => {
                    let (tv, sv) = (tv.unwrap(), sv.unwrap());
                    if cx.split.get() {
                        // The first cmov of a walk: its two outcomes go on apart, to the next
                        // certified offset (exact, where the hull below may lose a relation).
                        cx.split.set(false);
                        let mut out = Vec::new();
                        for (mut x, v) in [(t, tv), (s, sv)] {
                            x.flags = st.flags.clone(); // (refine may have narrowed what it records; cmov leaves the flags)
                            write(&mut x, cx, &ops[0], &v, w)?;
                            out.push((None, x));
                        }
                        return Ok(out);
                    }
                    let r = hull(&tv, &sv, &t.env, &s.env);
                    write(&mut st, cx, &ops[0], &r, w)?;
                }
                (Some(_), None) => write(&mut st, cx, &ops[0], &tv.unwrap(), w)?,
                (None, Some(_)) => write(&mut st, cx, &ops[0], &sv.unwrap(), w)?,
            }
        }
        "set" => {
            let f = st.flags.clone();
            write(&mut st, cx, &ops[0], &Val { reg: None, iv: rng(0, 1) }, 1)?;
            if let (Some(f), Some(r)) = (f, rb(&ops[0])) {
                // (set_reg drops a register from them once it changes)
                set(&mut st.bools, r, (ins.cc.unwrap(), f));
            }
        }
        "xchg" => {
            let a = read(&mut st, cx, &ops[0])?;
            let b = read(&mut st, cx, &ops[1])?;
            write(&mut st, cx, &ops[0], &b, w)?; // (a memory operand first: its address may use the register)
            write(&mut st, cx, &ops[1], &a, w)?;
        }
        "stos" | "movs" => {
            // With rep: rcx elements of w bytes, upwards (the direction flag is clear: the calling
            // convention says so at entry and nothing accepted here sets it). All of them are
            // checked as one access.
            let n = st.regs[RCX as usize].clone();
            if !unsigned_ok(&n, 8, &env) {
                return Err(format!("rep {} with a count that is not known to be a number in range", m));
            }
            let size = n.iv.hi.as_ref().map(|h| h.scale(w as Int));
            // (from p to the last element: the access adds w)
            let span = |p: &Val| Val {
                reg: p.reg,
                iv: iv(
                    p.iv.lo.clone(),
                    match (&size, &p.iv.hi) {
                        (Some(sz), Some(h)) => Some(h.add(sz).addc(-(w as Int))),
                        _ => None,
                    },
                    1,
                    None,
                ),
            };
            if const_of(&n) != Some(0) {
                if m == "movs" {
                    load(&st, cx, &span(&st.regs[RSI as usize]), w as Int)?;
                }
                let a = span(&st.regs[RDI as usize]);
                store(&mut st, cx, &a, w as Int, &top())?;
            }
            let step = vscale(&n, w as Int);
            if m == "movs" {
                let v = vadd(&st.regs[RDI as usize], &step);
                set_reg(&mut st, cx, RDI, v)?;
                let v = vadd(&st.regs[RSI as usize], &step);
                set_reg(&mut st, cx, RSI, v)?;
            } else {
                let v = vadd(&st.regs[RDI as usize], &step);
                set_reg(&mut st, cx, RDI, v)?;
            }
            set_reg(&mut st, cx, RCX, zero())?;
        }
        "cmps" | "scas" => {
            // With repe or repne: at most rcx elements are read, as one access; how many is not
            // followed, so afterwards rcx is some number up to what it was and the pointers have
            // moved by some such count.
            let n = st.regs[RCX as usize].clone();
            if !unsigned_ok(&n, 8, &env) {
                return Err(format!("{} with a count that is not known to be a number in range", m));
            }
            let size = n.iv.hi.as_ref().map(|h| h.scale(w as Int));
            let ptrs: &[u8] = if m == "cmps" { &[RSI, RDI] } else { &[RDI] };
            if const_of(&n) != Some(0) {
                for r in ptrs {
                    let p = &st.regs[*r as usize];
                    let hi = match (&size, &p.iv.hi) {
                        (Some(sz), Some(h)) => Some(h.add(sz).addc(-(w as Int))),
                        _ => None,
                    };
                    let a = Val { reg: p.reg, iv: iv(p.iv.lo.clone(), hi, 1, None) };
                    load(&st, cx, &a, w as Int)?;
                }
            }
            let done = Val { reg: None, iv: iv(Some(Aff::num(0)), n.iv.hi.clone(), 1, None) };
            let step = vscale(&done, w as Int);
            for r in ptrs {
                let v = vadd(&st.regs[*r as usize], &step);
                set_reg(&mut st, cx, *r, v)?;
            }
            set_reg(&mut st, cx, RCX, done)?;
            st.flags = None;
        }
        "cmps1" | "scas1" => {
            // one element is compared: read, and the pointers move on
            for o in ops.iter() {
                read(&mut st, cx, o)?;
            }
            let ptrs: &[u8] = if m == "cmps1" { &[RSI, RDI] } else { &[RDI] };
            for r in ptrs {
                let v = vadd(&st.regs[*r as usize], &vconst(w as Int));
                set_reg(&mut st, cx, *r, v)?;
            }
            st.flags = None;
        }
        "stos1" | "movs1" | "lods" => {
            // one element, then the pointers move on by its size
            let v = read(&mut st, cx, &ops[1])?;
            write(&mut st, cx, &ops[0], &v, w)?; // (a word moved whole keeps what it is: a pointer, say)
            let moved: &[u8] = match m {
                "stos1" => &[RDI],
                "movs1" => &[RDI, RSI],
                _ => &[RSI],
            };
            for r in moved {
                let v = vadd(&st.regs[*r as usize], &vconst(w as Int));
                set_reg(&mut st, cx, *r, v)?;
            }
        }
        "cmpxchg" => {
            // The operand takes the register's value if it equals rax's, else rax takes the
            // operand's: which, is not followed. (So a pointer field cannot be swapped this way.)
            for o in ops.iter() {
                read(&mut st, cx, o)?;
            }
            match &ops[0] {
                Op::M { .. } => {
                    let v = fit(&top(), w, &env);
                    write(&mut st, cx, &ops[0], &v, w)?;
                }
                Op::R { i, .. } | Op::H { i } => set_reg(&mut st, cx, *i, top())?,
                _ => {}
            }
            set_reg(&mut st, cx, RAX, top())?;
            st.flags = None;
        }
        "xadd" => {
            // the operand becomes the sum, the register what the operand was
            let a = read(&mut st, cx, &ops[0])?;
            let b = read(&mut st, cx, &ops[1])?;
            let r = fit(&vadd(&a, &b), w, &env);
            if ops[0].is_mem() {
                write(&mut st, cx, &ops[0], &r, w)?; // (its address may use the register: before that changes)
                write(&mut st, cx, &ops[1], &a, w)?;
            } else {
                write(&mut st, cx, &ops[1], &a, w)?;
                write(&mut st, cx, &ops[0], &r, w)?; // (of one register with itself: the sum)
            }
            st.flags = None;
        }
        "andn" | "blsr" | "blsi" | "blsmsk" | "bzhi" | "bextr" | "pdep" | "pext" | "shrx" | "sarx" | "shlx" | "rorx" => {
            // Bits taken out of an operand, or put where its bits are, give no more than it, if it is
            // not negative: the second source of andn, pdep and pext (their mask), the first of the others.
            let which = if matches!(m, "andn" | "pdep" | "pext") { 2 } else { 1 };
            let mut a = top();
            for (i, o) in ops.iter().enumerate() {
                if i != 0 && !matches!(o, Op::I(_)) {
                    let v = read(&mut st, cx, o)?;
                    if i == which {
                        a = v;
                    }
                }
            }
            let mut r = top();
            if !matches!(m, "blsmsk" | "sarx" | "shlx" | "rorx") && unsigned_ok(&a, w, &env) {
                r = Val { reg: None, iv: rng(0, amax(a.iv.hi.as_ref().unwrap(), &env)) };
            }
            let v = fit(&r, w, &env);
            write(&mut st, cx, &ops[0], &v, w)?;
            if matches!(m, "andn" | "blsr" | "blsi" | "blsmsk" | "bzhi" | "bextr") {
                st.flags = None; // (the others leave the flags)
            }
        }
        "mulx" => {
            // rdx times the operand: the low half, then the high one (which stays, of one register)
            read(&mut st, cx, &ops[2])?;
            let v = fit(&top(), w, &env);
            write(&mut st, cx, &ops[1], &v, w)?;
            write(&mut st, cx, &ops[0], &v, w)?;
        }
        "movbe" => {
            // a move with the bytes reversed: any value of the width
            read(&mut st, cx, &ops[1])?;
            let v = fit(&top(), w, &env);
            write(&mut st, cx, &ops[0], &v, w)?;
        }
        "crc32" => {
            // 32 bits, whatever the width
            read(&mut st, cx, &ops[1])?;
            write(&mut st, cx, &ops[0], &Val { reg: None, iv: rng(0, (1 << 32) - 1) }, w)?;
        }
        "bswap" => {
            // the same bytes in another order: any value of the width; the flags stay
            let v = fit(&top(), w, &env);
            write(&mut st, cx, &ops[0], &v, w)?;
        }
        "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt" => {
            let a = fit(&read(&mut st, cx, &ops[1])?, w, &env);
            let bits = 8 * w as Int;
            if m == "popcnt" {
                write(&mut st, cx, &ops[0], &Val { reg: None, iv: rng(0, bits) }, w)?;
            } else if a.reg.is_none() && within(&a.iv, 1, (1 << bits) - 1, &env) {
                // a bit's position: there is one
                write(&mut st, cx, &ops[0], &Val { reg: None, iv: rng(0, bits - 1) }, w)?;
            } else {
                // Of zero, bsf and bsr leave the register as it was or undefined, and tzcnt and lzcnt,
                // which give the width, are bsf and bsr to a processor without them: nothing is known,
                // upper half included.
                set_reg(&mut st, cx, rb(&ops[0]).expect("a register"), top())?;
            }
            st.flags = None;
        }
        "bts" | "btr" | "btc" => {
            // one bit of the operand changes (CF: what it was)
            for o in ops.iter() {
                read(&mut st, cx, o)?;
            }
            let v = fit(&top(), w, &env);
            write(&mut st, cx, &ops[0], &v, w)?;
            st.flags = None;
        }
        "shld" | "shrd" => {
            for o in ops.iter() {
                read(&mut st, cx, o)?;
            }
            let k = match &ops[2] {
                Op::I(v) => *v & (if w == 8 { 63 } else { 31 }),
                _ => 0,
            };
            match (rb(&ops[0]), k) {
                // a count of zero, or one in cl that may be: perhaps not written at all
                (Some(r), 0) => set_reg(&mut st, cx, r, top())?,
                _ => {
                    let v = fit(&top(), w, &env);
                    write(&mut st, cx, &ops[0], &v, w)?;
                }
            }
            st.flags = None;
        }
        "cmc" | "clc" | "stc" => st.flags = None,
        "bt" => {
            // reads its operands, sets CF to one bit and leaves the other flags undefined
            for o in ops.iter() {
                read(&mut st, cx, o)?;
            }
            st.flags = None;
        }
        _ if is_sse(m) => return sse_step(ins, st, cx),
        _ if is_x87(m) => return x87_step(ins, st, cx),
        _ => return Err(format!("instruction not allowed by the policy: {}", m)),
    }
    Ok(vec![(None, st)])
}

/// An x87 instruction. The register stack, its control and status words are not tracked: what is
/// checked is the memory operand, at its size, read or written; fnstsw ax leaves 16 unknown bits; the
/// comparisons that set the flags leave them not modelled. (With an exception unmasked by fldcw, fldenv
/// or frstor an instruction may fault: a crash, like ud2, not an unsafe access.)
fn x87_step(ins: &Insn, mut st: State, cx: &Ctx) -> Res<Succ> {
    let m = ins.mnem;
    let stores = matches!(m, "fst" | "fstp" | "fist" | "fistp" | "fisttp" | "fbstp" | "fnstcw" | "fnstsw" | "fnstenv" | "fnsave");
    for o in &ins.ops {
        match *o {
            Op::M { size, .. } => {
                let a = ea(&st, o, cx);
                if stores {
                    store(&mut st, cx, &a, size as Int, &top())?;
                } else {
                    load(&st, cx, &a, size as Int)?;
                }
            }
            Op::R { .. } => write(&mut st, cx, o, &Val { reg: None, iv: rng(0, 0xFFFF) }, 2)?, // fnstsw ax
            _ => {}
        }
    }
    if matches!(m, "fcomi" | "fcomip" | "fucomi" | "fucomip") {
        st.flags = None;
    }
    Ok(vec![(None, st)])
}

/// An SSE instruction. XMM registers are not tracked: what is checked is the memory it reads or
/// writes, at the size it does; a general register it writes becomes unknown (or the range of a
/// sign mask); a floating-point comparison leaves flags that are not modelled.
fn sse_step(ins: &Insn, mut st: State, cx: &Ctx) -> Res<Succ> {
    let (m, ops) = (ins.mnem, &ins.ops);
    if ops.is_empty() {
        return Ok(vec![(None, st)]); // vzeroupper, vzeroall
    }
    let compare = COMPARES.contains(&m);
    let dst = ops[0];
    for o in if compare { &ops[..] } else { &ops[1..] } {
        if let Op::M { size, .. } = o {
            load(&st, cx, &ea(&st, o, cx), *size as Int)?;
        }
    }
    if compare {
        st.flags = None;
        if m.ends_with("stri") {
            // pcmpestri, pcmpistri: an index into 16 bytes, or 16
            write(&mut st, cx, &Op::R { i: RCX, s: 4 }, &Val { reg: None, iv: rng(0, 16) }, 4)?;
        }
    } else if let Op::M { size, .. } = dst {
        let a = ea(&st, &dst, cx);
        store(&mut st, cx, &a, size as Int, &top())?;
    } else if let Op::R { s, .. } = dst {
        let k: Int = match m.strip_prefix('v').unwrap_or(m) {
            "movmskps" => 15,
            "movmskpd" => 3,
            "pmovmskb" => 0xFFFF,
            _ => 0,
        };
        // (a ymm register has twice the sign bits)
        let k = if matches!(ops[1], Op::X(_)) { k } else { (k + 1) * (k + 1) - 1 };
        let v = if k != 0 { Val { reg: None, iv: rng(0, k) } } else { top() };
        write(&mut st, cx, &dst, &v, s)?;
    }
    Ok(vec![(None, st)])
}
