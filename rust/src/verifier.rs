//! The certificate checker. TRUSTED. A port of mcv/verifier.py.
//!
//! A certificate gives one invariant, or several (cases), at chosen code offsets. The checker
//! starts from each, executes the abstract semantics forward until it meets the next certified
//! offset or a terminator, and checks that every state flowing into an offset implies one of
//! the invariants there. A wrong or malicious certificate can only cause rejection.

use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use crate::contract::{Callees, Contract};
use crate::domain::*;
use crate::elf::Function;
use crate::json::Json;
use crate::semantics::{entails, initial_state, step, Ctx, Flags, Lane, Lanes, Loc, State, YMM};
use crate::x86::{fmt, CC, REGS};

const FORKS: u32 = 3; // setccs that may split a walk started from one invariant
const MAX_CASES: usize = 32; // invariants at one certified offset

type Inv = (State, Vec<(Sym, u8)>);

/// Err(reason): the function is rejected.
pub type Verdict = Result<usize, String>;

fn bad<T>(what: &str) -> Result<T, String> {
    Err(format!("malformed certificate ({})", what))
}

fn parse_aff(x: &Json, symbols: &Symbols) -> Result<Aff, String> {
    match x {
        Json::Int(i) => Ok(Aff::num(*i)),
        Json::Str(s) => parse_aff_str(s, symbols),
        _ => Err("bad expression".into()),
    }
}

fn region(j: &Json, cx: &Ctx) -> Result<Reg, String> {
    match j {
        Json::Null => Ok(None),
        Json::Str(s) if cx.is_name(s) => Ok(Some(sym(s))),
        _ => Err(format!("unknown region {}", j.repr())),
    }
}

fn val_from_json(j: &Json, symbols: &Symbols, regions: &Ctx) -> Result<Val, String> {
    let a = match j.arr() {
        Some(a) => a,
        None => return Err("bad value".into()),
    };
    if a.len() == 2 {
        // an exact value
        let reg = region(&a[0], regions)?;
        return Ok(Val { reg, iv: exact(parse_aff(&a[1], symbols)?) });
    }
    if a.len() != 4 && a.len() != 5 {
        return Err("bad value".into());
    }
    let reg = region(&a[0], regions)?;
    let st = match &a[3] {
        Json::Int(st) if 0 <= *st && *st < 1 << 64 => *st,
        _ => return Err("bad stride".into()),
    };
    let opt = |x: &Json| -> Result<Option<Aff>, String> {
        match x {
            Json::Null => Ok(None),
            x => Ok(Some(parse_aff(x, symbols)?)),
        }
    };
    let (lo, hi) = (opt(&a[1])?, opt(&a[2])?);
    let an = if a.len() == 5 { Some(parse_aff(&a[4], symbols)?) } else { None };
    Ok(Val { reg, iv: iv(lo, hi, st, an) })
}

/// The entry symbols a certificate may name: the registers, and the fields of the records the
/// contract names.
fn symbols(contract: &Contract) -> Symbols {
    let mut bases: Vec<String> = REGS.iter().map(|r| r.to_string()).collect();
    bases.extend(contract.fieldsyms.iter().map(|f| f.0.clone()));
    Symbols::new(bases, LOOP_SYMS.iter().map(|s| s.to_string()).collect())
}

/// The number a key of the certificate is: decimal digits with an optional sign, nothing else.
fn offset(key: &str) -> Result<Int, String> {
    let digits = key.strip_prefix(['+', '-']).unwrap_or(key);
    if key.len() > 20 || digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad offset".into());
    }
    key.parse().map_err(|_| "bad offset".to_string())
}

fn state_from_json(j: &Json, cx: &Ctx, syms: &Symbols, init: &[Val]) -> Result<Inv, String> {
    let regions = cx;
    let jregs = j.get("regs").and_then(|r| r.obj()).ok_or("no regs")?;
    if jregs.iter().any(|(k, _)| !REGS.contains(&k.as_str())) {
        return Err("unknown register in certificate".into());
    }
    // A register left out is as it was at entry (null: unknown). Whatever that claims, it is
    // checked like the rest.
    let mut regs: Vec<Val> = Vec::with_capacity(16);
    for (i, n) in REGS.iter().enumerate() {
        regs.push(match jregs.iter().find(|e| e.0 == *n) {
            None => init[i].clone(),
            Some((_, Json::Null)) => top(),
            Some((_, v)) => val_from_json(v, syms, regions)?,
        });
    }
    let mut stack: Vec<(Int, (u8, Val))> = Vec::new();
    let mut used: Vec<(Int, Int)> = Vec::new();
    if let Some(js) = j.get("stack") {
        for (key, sv) in js.obj().ok_or("bad stack")? {
            let off: Int = offset(key)?;
            let sv = sv.arr().filter(|a| a.len() == 2).ok_or("bad stack slot")?;
            let size = match sv[0].int() {
                Some(s) if matches!(s, 1 | 2 | 4 | 8) => s,
                _ => return Err("bad stack slot".into()),
            };
            if off < -cx.frame || off + size > 0 {
                return Err("bad stack slot".into());
            }
            let v = val_from_json(&sv[1], syms, regions)?;
            match stack.iter_mut().find(|e| e.0 == off) {
                Some(e) => e.1 = (size as u8, v),
                None => stack.push((off, (size as u8, v))),
            }
            used.push((off, off + size));
        }
    }
    used.sort();
    if used.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err("overlapping stack slots".into());
    }
    let mut env = EnvData::default();
    if let Some(je) = j.get("env") {
        for (s, val) in je.obj().ok_or("bad env")? {
            if s == "<=" {
                // inequality facts
                let fs = match val.arr() {
                    Some(fs) if fs.len() <= MAX_FACTS => fs,
                    _ => return Err("bad env entry".into()),
                };
                let mut v = Vec::new();
                for f in fs {
                    v.push(parse_aff(f, syms)?);
                }
                env.items.push((Key::Facts, Entry::Facts(Rc::new(v))));
                continue;
            }
            let (lo, hi) = match val.arr() {
                Some(p) if p.len() == 2 => match (p[0].int(), p[1].int()) {
                    (Some(lo), Some(hi)) => (lo, hi),
                    _ => return Err("bad env entry".into()),
                },
                _ => return Err("bad env entry".into()),
            };
            if let Some(base) = s.strip_suffix('%') {
                // congruence (modulus, remainder) of an entry symbol
                if !syms.bases.iter().any(|b| b == base) || !(2 <= lo && lo <= 1 << 32 && 0 <= hi && hi < lo) {
                    return Err("bad env entry".into());
                }
                env.items.push((Key::Cong(sym(base)), Entry::Pair(lo, hi)));
            } else if !syms.contains(s) || lo > hi {
                return Err("bad env entry".into());
            } else {
                env.items.push((Key::Range(sym(s)), Entry::Pair(lo.max(FULL.0), hi.min(FULL.1))));
            }
        }
    }
    // register -> [condition, register tested against 0, width]: its low byte is that test's outcome
    let mut bools: Vec<(u8, (u8, Rc<Flags>))> = Vec::new();
    if let Some(jb) = j.get("bools") {
        for (name, b) in jb.obj().ok_or("bad condition byte")? {
            let r = REGS.iter().position(|x| x == name);
            let b = b.arr().filter(|b| b.len() == 3);
            let (r, b) = match (r, b) {
                (Some(r), Some(b)) => (r, b),
                _ => return Err("bad condition byte".into()),
            };
            let cc = b[0].str().and_then(|c| CC.iter().position(|x| *x == c));
            let t = b[1].str().and_then(|t| REGS.iter().position(|x| *x == t));
            let w = b[2].int().filter(|w| matches!(w, 1 | 2 | 4 | 8));
            let (cc, t, w) = match (cc, t, w) {
                (Some(cc), Some(t), Some(w)) if t != r && REGS[t] != "rsp" => (cc, t, w),
                _ => return Err("bad condition byte".into()),
            };
            let f = Flags { w: w as u8, ra: Loc::Reg(t as u8), va: regs[t].clone(), rb: Loc::None, vb: zero(), cmp: true, par: vec![] };
            match bools.iter_mut().find(|e| e.0 == r as u8) {
                Some(e) => e.1 = (cc as u8, Rc::new(f)),
                None => bools.push((r as u8, (cc as u8, Rc::new(f)))),
            }
        }
    }
    // vector register -> four lanes, each null or [expression, is its sign bit flipped]
    let mut lanes: Vec<(u8, Lanes)> = Vec::new();
    if let Some(jl) = j.get("lanes") {
        for (name, ls) in jl.obj().ok_or("bad vector lanes")? {
            let r = YMM.iter().position(|x| x == name);
            let ls = ls.arr().filter(|ls| ls.len() == 4);
            let (r, ls) = match (r, ls) {
                (Some(r), Some(ls)) => (r as u8, ls),
                _ => return Err("bad vector lanes".into()),
            };
            let mut out: Lanes = [None, None, None, None];
            for (k, t) in ls.iter().enumerate() {
                if matches!(t, Json::Null) {
                    continue;
                }
                let (e, flipped) = match t.arr().map(|t| &t[..]) {
                    Some([e, Json::Bool(b)]) => (e, *b),
                    _ => return Err("bad vector lanes".into()),
                };
                out[k] = Some(Lane::E(parse_aff(e, syms)?, flipped));
            }
            match lanes.iter_mut().find(|e| e.0 == r) {
                Some(e) => e.1 = out,
                None => lanes.push((r, out)),
            }
        }
    }
    // loop symbol -> the register that defines it
    let mut defs: Vec<(Sym, u8)> = Vec::new();
    if let Some(jd) = j.get("def") {
        for (v, r) in jd.obj().ok_or("bad definition")? {
            let reg = r.str().and_then(|r| REGS.iter().position(|x| *x == r));
            match reg {
                Some(reg) if LOOP_SYMS.contains(&v.as_str()) => defs.push((sym(v), reg as u8)),
                _ => return Err("bad definition".into()),
            }
        }
    }
    let mut used: Vec<Sym> = Vec::new();
    for v in regs.iter().chain(stack.iter().map(|e| &e.1 .1)) {
        for e in [&v.iv.lo, &v.iv.hi, &v.iv.an].into_iter().flatten() {
            used.extend(e.t.iter().map(|t| t.0));
        }
    }
    for (k, v) in &env.items {
        match (k, v) {
            (Key::Range(s), _) => used.push(*s),
            (Key::Facts, Entry::Facts(fs)) => {
                for f in fs.iter() {
                    used.extend(f.t.iter().map(|t| t.0));
                }
            }
            _ => {}
        }
    }
    // (a lane may speak of them too)
    for (_, ls) in &lanes {
        for t in ls.iter().flatten() {
            if let Lane::E(e, _) = t {
                used.extend(e.t.iter().map(|t| t.0));
            }
        }
    }
    for x in used {
        for y in loop_syms(x).iter() {
            if !defs.iter().any(|d| d.0 == *y) {
                return Err("loop symbol without a definition".into());
            }
        }
    }
    let mut st = State::new(regs, stack, Rc::new(env));
    st.bools = bools;
    st.lanes = lanes;
    Ok((st, defs))
}

/// Returns the number of instructions checked, or why the function is rejected.
pub fn verify_function(func: &Function, contract: &Rc<Contract>, callees: &Callees, cert: Option<&Json>) -> Verdict {
    let cx = Ctx::new(contract.clone(), callees, func.image.clone(), func.spans())?;
    let lo = func.addr as Int;
    let syms = symbols(contract);
    let init = initial_state(contract);
    let mut points: BTreeMap<u64, Vec<Inv>> = BTreeMap::new();
    let empty = Json::Obj(vec![]);
    let jpoints = match cert {
        None => &empty,
        Some(c) => match c.get("points") {
            Some(p) if p.obj().is_some() => p,
            _ => return bad("no points"),
        },
    };
    for (key, js) in jpoints.obj().unwrap() {
        let k: Int = match offset(key) {
            Ok(k) => k,
            Err(_) => return bad("bad offset"),
        };
        let a = lo + k; // (an offset from the function's address: negative in a part placed before it)
        if a < 0 || a > u64::MAX as Int || !func.holds(a as u64) {
            return Err("certificate point outside the function".into());
        }
        // One invariant, or a list of up to MAX_CASES: the machine state there satisfies one of them.
        let one = [js.clone()];
        let cases: &[Json] = match js {
            Json::Arr(v) => v,
            _ => &one,
        };
        if !(1..=MAX_CASES).contains(&cases.len()) {
            return Err("too many cases at a certificate point".into());
        }
        let mut invs = Vec::new();
        for c in cases {
            match state_from_json(c, &cx, &syms, &init.regs) {
                Ok(i) => invs.push(i),
                Err(e) => return bad(&e),
            }
        }
        points.insert(a as u64, invs);
    }

    // st reaches target: it must imply one of the invariants given there.
    let flow = |points: &BTreeMap<u64, Vec<Inv>>, st: &State, target: Int, src: u64| -> Result<(), String> {
        let cases = if target >= 0 { points.get(&(target as u64)) } else { None };
        let cases = match cases {
            None => return Err(format!("{:x}: jump to {:x}, which has no invariant", src, target)),
            Some(c) => c,
        };
        let mut why = String::new();
        for (inv, defs) in cases {
            match entails(st, inv, defs) {
                None => return Ok(()),
                Some(w) => why = w,
            }
        }
        Err(format!("{:x}: state does not imply the invariant at {:x} ({})", src, target, why))
    };

    if points.contains_key(&func.addr) {
        if let Err(e) = flow(&points, &init, lo, func.addr) {
            let why = e.rsplit_once('(').map_or("", |x| x.1).trim_end_matches(')').to_string();
            return Err(format!("entry state does not imply the entry invariant ({})", why));
        }
    } else {
        points.insert(func.addr, vec![(init, vec![])]);
    }

    // Each invariant of each certified offset starts a walk. Its first cmov may split it in two, and a setcc may three
    // times (the first, and the next one on either way): the second half falls through the instructions the first went over after the split. So an
    // instruction is run at most five times for each invariant of the offset its walk starts from.
    let mut seen: HashSet<u64> = HashSet::new();
    let starts: Vec<u64> = points.keys().copied().collect();
    for start in starts {
        let mut mine: HashSet<u64> = HashSet::new();
        let ncases = points[&start].len();
        for c in 0..ncases {
            let mut walks: Vec<(u64, State)> = vec![(start, points[&start][c].0.clone())];
            cx.split.set(true);
            cx.fork.set(FORKS);
            while let Some((mut pc, mut st)) = walks.pop() {
                loop {
                    if !func.holds(pc) {
                        return Err(format!("control flow leaves the function at {:x}", pc));
                    }
                    if !mine.contains(&pc) {
                        if seen.contains(&pc) {
                            return Err(format!("overlapping instructions at {:x}", pc));
                        }
                        seen.insert(pc);
                        mine.insert(pc);
                    }
                    let ins = match func.decode(pc) {
                        Ok(i) => i,
                        Err(e) => return Err(format!("undecodable or unsupported code: {}", e)),
                    };
                    let succ = match step(&ins, st, &cx) {
                        Ok(s) => s,
                        Err(e) => return Err(format!("{:x}: {}: {}", pc, fmt(&ins), e)),
                    };
                    let mut go: Vec<State> = Vec::new();
                    for (target, s) in succ {
                        match target {
                            None => go.push(s),
                            Some(t) => flow(&points, &s, t, pc)?,
                        }
                    }
                    let next = pc + ins.size as u64;
                    if go.len() == 2 {
                        let second = go.pop().unwrap();
                        if points.contains_key(&next) {
                            flow(&points, &second, next as Int, ins.addr)?;
                        } else {
                            walks.push((next, second)); // (it may go where this one goes from here)
                        }
                    }
                    st = match go.pop() {
                        None => break,
                        Some(s) => s,
                    };
                    pc = next;
                    if points.contains_key(&pc) {
                        flow(&points, &st, pc as Int, ins.addr)?;
                        break;
                    }
                }
            }
        }
    }
    Ok(seen.len())
}
