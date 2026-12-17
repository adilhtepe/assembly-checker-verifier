//! Function contracts: the specification the user trusts. TRUSTED.
//! A port of the contract part of mcv/contract.py (see there for what a contract says).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::domain::{dsym, fdiv, parse_aff_str, sym, Aff, Int, Sym, Symbols, FULL};
use crate::json::Json;

pub const ARG_REGS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const MAX_FRAME: Int = 1 << 20;
const MAX_DEPTH: i32 = 3; // records named from an argument: it and two below it
const MAX_TYPE: Int = 1 << 16;

pub type Res<T> = Result<T, String>;

pub struct Type {
    pub name: String,
    pub size: Int,
    pub write: bool,
    /// offset -> (type name, may be null), in the order given
    pub ptrs: Vec<(Int, (String, bool))>,
    /// offset -> (length offset, scale, writable)
    pub bufs: Vec<(Int, (Int, Int, bool))>,
    /// length offset -> (width, max)
    pub lens: Vec<(Int, (Int, Int))>,
    pub is_fn: bool,
}

pub struct Types {
    pub types: Vec<Type>,
    /// name -> place in `types`
    index: HashMap<String, usize>,
    /// what the semantics makes of the types, once for all the functions (see semantics::TypeTables)
    pub tables: std::cell::OnceCell<Rc<crate::semantics::TypeTables>>,
    /// the contracts of the function types
    pub fn_contracts: RefCell<HashMap<String, Rc<Contract>>>,
}

impl Types {
    pub fn get(&self, name: &str) -> Option<&Type> {
        self.index.get(name).map(|k| &self.types[*k])
    }
}

fn type_name_ok(name: &str) -> bool {
    // [a-z_][a-z0-9_]{0,40}
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 41
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn keys_within(o: &[(String, Json)], allowed: &[&str]) -> bool {
    o.iter().all(|(k, _)| allowed.contains(&k.as_str()))
}

/// Python's str.isdigit() and int(), for the ASCII digits (others are refused).
fn digits(s: &str) -> Option<Int> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// (type name, may be null) from {"to": T, "null": bool}.
fn pointee(f: &Json, names: &dyn Fn(&str) -> bool, whre: &str) -> Res<(String, bool)> {
    let bad = || format!("{}: bad pointer {}", whre, f.repr());
    let o = f.obj().ok_or_else(bad)?;
    if !keys_within(o, &["to", "null"]) {
        return Err(bad());
    }
    let to = f.get("to").and_then(|t| t.str()).ok_or_else(bad)?;
    if !names(to) {
        return Err(bad());
    }
    let null = match f.get("null") {
        None => false,
        Some(Json::Bool(b)) => *b,
        Some(_) => return Err(bad()),
    };
    Ok((to.to_string(), null))
}

fn parse_type(name: &str, spec: &Json, names: &dyn Fn(&str) -> bool) -> Res<(Type, Option<Json>)> {
    if let Some(o) = spec.obj() {
        if type_name_ok(name) && o.len() == 1 && o[0].0 == "fn" {
            // a function: a pointer to one is called, never read; its contract is made by load_types
            if o[0].1.obj().is_none() {
                return Err(format!("type {}: bad fn", name));
            }
            let t = Type { name: name.to_string(), size: 0, write: false, ptrs: vec![], bufs: vec![], lens: vec![], is_fn: true };
            return Ok((t, Some(o[0].1.clone())));
        }
    }
    let o = match spec.obj() {
        Some(o) if type_name_ok(name) && keys_within(o, &["size", "write", "ptrs", "bufs"]) => o,
        _ => return Err(format!("bad type '{}'", name)),
    };
    let _ = o;
    let size = spec.get("size").and_then(|s| s.int());
    let write = match spec.get("write") {
        None => Some(false),
        Some(Json::Bool(b)) => Some(*b),
        Some(_) => None,
    };
    let (size, write) = match (size, write) {
        (Some(s), Some(w)) if (8..=MAX_TYPE).contains(&s) => (s, w),
        _ => return Err(format!("type {}: bad size or write", name)),
    };
    let empty: Vec<(String, Json)> = Vec::new();
    let ptrs_j = match spec.get("ptrs") {
        None => &empty,
        Some(Json::Obj(p)) => p,
        Some(_) => return Err(format!("type {}: bad ptrs", name)),
    };
    let mut ptrs: Vec<(Int, (String, bool))> = Vec::new();
    for (off, f) in ptrs_j {
        let o = match digits(off) {
            Some(o) if o <= size - 8 => o,
            _ => return Err(format!("type {}: bad field offset '{}'", name, off)),
        };
        let p = pointee(f, names, &format!("type {}", name))?;
        if let Some(e) = ptrs.iter_mut().find(|e| e.0 == o) {
            e.1 = p;
        } else {
            ptrs.push((o, p));
        }
    }
    let bufs_j = match spec.get("bufs") {
        None => &empty,
        Some(Json::Obj(p)) => p,
        Some(_) => return Err(format!("type {}: bad bufs", name)),
    };
    let mut bufs: Vec<(Int, (Int, Int, bool))> = Vec::new();
    let mut lens: Vec<(Int, (Int, Int))> = Vec::new();
    for (off, b) in bufs_j {
        let bad = || format!("type {}: bad buffer field '{}'", name, off);
        let o = match digits(off) {
            Some(o) if o <= size - 8 => o,
            _ => return Err(bad()),
        };
        let bo = b.obj().ok_or_else(bad)?;
        if !keys_within(bo, &["len", "scale", "write", "width", "max"]) {
            return Err(bad());
        }
        let at = b.get("len").and_then(|x| x.int());
        let scale = match b.get("scale") {
            None => Some(1),
            Some(x) => x.int(),
        };
        let w = match b.get("write") {
            None => Some(false),
            Some(Json::Bool(x)) => Some(*x),
            Some(_) => None,
        };
        let width = match b.get("width") {
            None => Some(8),
            Some(x) => x.int(),
        };
        let (at, scale, w, width) = match (at, scale, w, width) {
            (Some(at), Some(scale), Some(w), Some(width))
                if (1..=MAX_TYPE).contains(&scale) && (width == 4 || width == 8) && 0 <= at && at <= size - width =>
            {
                (at, scale, w, width)
            }
            _ => return Err(bad()),
        };
        let top: Int = (1 << (8 * width)) - 1;
        let mx = match b.get("max") {
            None => Some(top.min(fdiv((1 << 63) - 1, scale))),
            Some(x) => x.int(),
        };
        let mx = match mx {
            Some(mx) if 0 <= mx && mx <= top && mx * scale <= (1 << 63) - 1 => mx,
            _ => return Err(format!("type {}: bad buffer length bound", name)),
        };
        match lens.iter().find(|e| e.0 == at) {
            Some(e) if e.1 != (width, mx) => return Err(format!("type {}: one length field read two ways", name)),
            Some(_) => {}
            None => lens.push((at, (width, mx))),
        }
        if let Some(e) = bufs.iter_mut().find(|e| e.0 == o) {
            e.1 = (at, scale, w);
        } else {
            bufs.push((o, (at, scale, w)));
        }
    }
    let mut spans: Vec<(Int, Int)> = ptrs.iter().map(|p| (p.0, 8)).chain(bufs.iter().map(|b| (b.0, 8))).collect();
    spans.extend(lens.iter().map(|l| (l.0, l.1 .0)));
    spans.sort();
    if spans.windows(2).any(|w| w[0].0 + w[0].1 > w[1].0) {
        return Err(format!("type {}: overlapping fields", name));
    }
    Ok((Type { name: name.to_string(), size, write, ptrs, bufs, lens, is_fn: false }, None))
}

pub fn load_types(spec: &Json) -> Res<Rc<Types>> {
    let empty: Vec<(String, Json)> = Vec::new();
    let t = match spec.get("types") {
        None => &empty,
        Some(Json::Obj(t)) => t,
        Some(_) => return Err("bad types".into()),
    };
    let all: std::collections::HashSet<&str> = t.iter().map(|e| e.0.as_str()).collect();
    let names = |n: &str| all.contains(n);
    let mut types = Vec::new();
    let mut fns: Vec<(String, Json)> = Vec::new();
    for (n, s) in t {
        let (ty, f) = parse_type(n, s, &names)?;
        if let Some(f) = f {
            fns.push((n.clone(), f));
        }
        types.push(ty);
    }
    let index = types.iter().enumerate().map(|(k, t)| (t.name.clone(), k)).collect();
    let types = Rc::new(Types { types, index, tables: std::cell::OnceCell::new(), fn_contracts: RefCell::new(HashMap::new()) });
    for (n, f) in fns {
        let c = Contract::new(&format!("<{}>", n), &f, types.clone())?;
        types.fn_contracts.borrow_mut().insert(n, Rc::new(c));
    }
    Ok(types)
}

pub struct Contract {
    #[allow(dead_code)] // (as in Python; the messages name the function themselves)
    pub name: String,
    pub types: Rc<Types>,
    /// the function type it implements, if its contract is one
    pub fntype: Option<String>,
    /// register -> (size in argument registers, writable): for callers
    pub regions: Vec<(String, (Aff, bool))>,
    pub ints: Vec<(String, (Int, Int))>,
    /// register -> "int32" or "uint32"
    pub narrow: Vec<(String, &'static str)>,
    /// register -> (type, may be null): an object
    pub objs: Vec<(String, (String, bool))>,
    /// register -> (type, may be null): an array of pointers
    pub elems: Vec<(String, (String, bool))>,
    /// the ranges the entry symbols have at entry, in the order Python's dict has them
    pub entry_env: Vec<(Sym, (Int, Int))>,
    /// the regions restated in entry symbols: for the function itself
    pub own_regions: Vec<(String, (Aff, bool))>,
    /// name -> type: the records that are one object
    pub objregions: Vec<(String, String)>,
    /// symbol -> (register or symbol, offset, width)
    pub fieldsyms: Vec<(String, (String, Int, Int))>,
    /// name -> {offset: name of the record its pointer field there points to}
    pub children: Vec<(String, Vec<(Int, String)>)>,
    pub frame: Int,
    /// At entry rsp is 8 more than a multiple of 16.
    pub aligned: bool,
    pub globals: Vec<(String, bool)>,
    pub ret: Option<(Int, Int)>,
}

fn lookup<'a, T>(v: &'a [(String, T)], k: &str) -> Option<&'a T> {
    v.iter().find(|e| e.0 == k).map(|e| &e.1)
}

impl Contract {
    pub fn narrow_of(&self, reg: &str) -> Option<&'static str> {
        lookup(&self.narrow, reg).copied()
    }

    pub fn new(name: &str, spec: &Json, types: Rc<Types>) -> Res<Contract> {
        if spec.obj().is_none() {
            return Err(format!("{}: bad contract", name));
        }
        let mut c = Contract {
            name: name.to_string(),
            types: types.clone(),
            fntype: None,
            regions: vec![],
            ints: vec![],
            narrow: vec![],
            objs: vec![],
            elems: vec![],
            entry_env: vec![],
            own_regions: vec![],
            objregions: vec![],
            fieldsyms: vec![],
            children: vec![],
            frame: 256,
            aligned: false,
            globals: vec![],
            ret: None,
        };
        let type_names = |n: &str| types.get(n).is_some();
        let empty: Vec<(String, Json)> = Vec::new();
        let args = match spec.get("args") {
            None => &empty,
            Some(Json::Obj(a)) => a,
            Some(_) => return Err(format!("{}: bad arguments", name)),
        };
        let arg_syms = Symbols::plain(ARG_REGS.iter().map(|s| s.to_string()).collect());
        for (reg, a) in args {
            let ao = match a.obj() {
                Some(o) if ARG_REGS.contains(&reg.as_str()) => o,
                _ => return Err(format!("{}: bad argument '{}'", name, reg)),
            };
            let kinds: Vec<&str> = ["int", "int32", "uint32", "ptr", "obj"].iter().copied().filter(|k| a.get(k).is_some()).collect();
            if kinds.len() != 1 {
                return Err(format!("{}: argument {} needs one of \"int\", \"int32\", \"uint32\", \"ptr\" or \"obj\"", name, reg));
            }
            let kind = kinds[0];
            if kind == "obj" {
                if !keys_within(ao, &["obj", "null"]) {
                    return Err(format!("{}: bad argument {}", name, reg));
                }
                let f = Json::Obj(vec![
                    ("to".to_string(), a.get("obj").unwrap().clone()),
                    ("null".to_string(), a.get("null").cloned().unwrap_or(Json::Bool(false))),
                ]);
                c.objs.push((reg.clone(), pointee(&f, &type_names, name)?));
            } else if kind != "ptr" {
                let bounds: (Int, Int) = match kind {
                    "int32" => (-(1 << 31), (1 << 31) - 1),
                    "uint32" => (0, (1 << 32) - 1),
                    _ => FULL,
                };
                let r = a.get(kind).unwrap();
                let pair = match r.arr() {
                    Some(v) if v.len() == 2 => match (v[0].int(), v[1].int()) {
                        (Some(lo), Some(hi)) if bounds.0 <= lo && lo <= hi && hi <= bounds.1 => Some((lo, hi)),
                        _ => None,
                    },
                    _ => None,
                };
                let pair = pair.ok_or_else(|| format!("{}: bad range for {}", name, reg))?;
                c.ints.push((reg.clone(), pair));
                if kind != "int" {
                    c.narrow.push((reg.clone(), if kind == "int32" { "int32" } else { "uint32" }));
                }
            } else {
                let size = match a.get("ptr").unwrap() {
                    Json::Int(i) => Aff::num(*i),
                    Json::Str(s) => parse_aff_str(s, &arg_syms)?,
                    _ => return Err("bad expression".into()),
                };
                let write = a.get("write").map_or(false, |w| w.truthy());
                c.regions.push((reg.clone(), (size.clone(), write)));
                if let Some(e) = a.get("elem") {
                    // an array of pointers: every 8-byte slot holds one
                    c.elems.push((reg.clone(), pointee(e, &type_names, name)?));
                    if !size.divisible(8) {
                        return Err(format!("{}: an array of pointers must have a size divisible by 8", name));
                    }
                }
            }
        }
        for (reg, (size, _)) in &c.regions {
            if size.t.iter().any(|(s, _)| lookup(&c.regions, s.0).is_some()) {
                return Err(format!("{}: size of {} refers to a pointer", name, reg));
            }
        }
        // Each integer argument as an expression in entry symbols, and the ranges those symbols
        // have at entry.
        let mut value: Vec<(Sym, Aff)> = Vec::new();
        for (reg, (lo, hi)) in &c.ints {
            let r = sym(reg);
            match lookup(&c.narrow, reg) {
                None => {
                    value.push((r, Aff::var(r, 1)));
                    c.entry_env.push((r, (*lo, *hi)));
                }
                Some(_) => {
                    let off: Int = if *lo >= 0 { 0 } else { 1 << 31 }; // (a value that may be negative: shift it into range first)
                    let s = sym(&dsym(&Aff::of(off, vec![(r, 1)]), 1 << 32));
                    value.push((r, Aff::of(-off, vec![(s, 1)])));
                    set_env(&mut c.entry_env, s, (*lo + off, *hi + off));
                }
            }
        }
        c.own_regions = c.regions.iter().map(|(reg, (size, w))| (reg.clone(), (size.subst(&value), *w))).collect();
        // A non-null argument of a type with buffer fields is one object, a region named by its
        // register; so is a record it points to through a non-null pointer field of a read-only type.
        let objs = c.objs.clone();
        for (reg, (t, null)) in &objs {
            if !*null && reaches(&types, t, MAX_DEPTH) {
                name_obj(&mut c, &types, reg, t, MAX_DEPTH);
            }
        }
        match spec.get("frame") {
            None => {}
            Some(Json::Int(f)) if 0 <= *f && *f <= MAX_FRAME => c.frame = *f,
            Some(Json::Bool(b)) => c.frame = *b as Int,
            Some(_) => return Err(format!("{}: bad frame", name)),
        }
        match spec.get("aligned") {
            None => {}
            Some(Json::Bool(b)) => c.aligned = *b,
            Some(_) => return Err(format!("{}: bad aligned", name)),
        }
        let g = match spec.get("globals") {
            None => &empty,
            Some(Json::Obj(g)) => g,
            Some(_) => return Err(format!("{}: bad globals", name)),
        };
        for (k, v) in g {
            let w = match v.obj() {
                Some(o) if keys_within(o, &["write"]) => match v.get("write") {
                    None => false,
                    Some(Json::Bool(b)) => *b,
                    Some(_) => return Err(format!("{}: bad globals", name)),
                },
                _ => return Err(format!("{}: bad globals", name)),
            };
            c.globals.push((k.clone(), w));
        }
        match spec.get("ret") {
            None | Some(Json::Null) => {}
            Some(r) => {
                let pair = match r.arr() {
                    Some(v) if v.len() == 2 => match (v[0].int(), v[1].int()) {
                        (Some(lo), Some(hi)) if FULL.0 <= lo && lo <= hi && hi <= FULL.1 => Some((lo, hi)),
                        _ => None,
                    },
                    _ => None,
                };
                c.ret = Some(pair.ok_or_else(|| format!("{}: bad ret", name))?);
            }
        }
        Ok(c)
    }
}

fn set_env(env: &mut Vec<(Sym, (Int, Int))>, s: Sym, r: (Int, Int)) {
    if let Some(e) = env.iter_mut().find(|e| e.0 == s) {
        e.1 = r;
    } else {
        env.push((s, r));
    }
}

/// Does a record of type t lead to a buffer, through non-null fields of read-only types?
fn reaches(types: &Types, t: &str, depth: i32) -> bool {
    let ty = types.get(t).unwrap();
    !ty.bufs.is_empty() || (depth > 1 && !ty.write && ty.ptrs.iter().any(|(_, (u, null))| !*null && reaches(types, u, depth - 1)))
}

fn name_obj(c: &mut Contract, types: &Types, obj: &str, t: &str, depth: i32) {
    let ty = types.get(t).unwrap();
    set_kv(&mut c.objregions, obj, t.to_string());
    for (off, _) in &ty.bufs {
        set_kv(&mut c.fieldsyms, &format!("{}f{}", obj, off), (obj.to_string(), *off, 8));
    }
    for (at, (width, mx)) in &ty.lens {
        let s = format!("{}f{}", obj, at);
        set_kv(&mut c.fieldsyms, &s, (obj.to_string(), *at, *width));
        set_env(&mut c.entry_env, sym(&s), (0, *mx));
    }
    if !ty.write {
        let mut ptrs = ty.ptrs.clone();
        ptrs.sort_by_key(|p| p.0);
        for (off, (u, null)) in &ptrs {
            if !*null && reaches(types, u, depth - 1) {
                let child = format!("{}f{}", obj, off);
                set_kv(&mut c.fieldsyms, &child, (obj.to_string(), *off, 8));
                match c.children.iter_mut().find(|e| e.0 == obj) {
                    Some(e) => e.1.push((*off, child.clone())),
                    None => c.children.push((obj.to_string(), vec![(*off, child.clone())])),
                }
                name_obj(c, types, &child, u, depth - 1);
            }
        }
    }
}

fn set_kv<T>(v: &mut Vec<(String, T)>, k: &str, val: T) {
    if let Some(e) = v.iter_mut().find(|e| e.0 == k) {
        e.1 = val;
    } else {
        v.push((k.to_string(), val));
    }
}

/// The contracts of a specification, in its order. Each is built when first asked for: a thread
/// that checks some of the functions builds theirs and those of what they call, not all of them.
/// (Every contract is asked for by the thread that checks its function, so a bad one is always found.)
pub struct Contracts<'a> {
    spec: &'a Json,
    types: Rc<Types>,
    funcs: &'a Vec<(String, Json)>,
    built: RefCell<Vec<Option<Rc<Contract>>>>,
}

impl<'a> Contracts<'a> {
    pub fn load(spec: &'a Json) -> Res<Contracts<'a>> {
        let types = load_types(spec)?;
        let funcs = spec.get("functions").and_then(|f| f.obj()).ok_or("no functions")?;
        Ok(Contracts { spec, types, funcs, built: RefCell::new(vec![None; funcs.len()]) })
    }

    pub fn len(&self) -> usize {
        self.funcs.len()
    }

    pub fn name(&self, k: usize) -> &'a str {
        &self.funcs[k].0
    }

    pub fn get(&self, k: usize) -> Res<Rc<Contract>> {
        if let Some(c) = &self.built.borrow()[k] {
            return Ok(c.clone());
        }
        let (name, s) = &self.funcs[k];
        let c = match s.get("type") {
            Some(ty) if s.obj().is_some() => {
                // a function of a function type: that type's contract
                let tn = ty.str().unwrap_or("");
                let ok = s.obj().unwrap().len() == 1 && self.types.get(tn).map_or(false, |t| t.is_fn);
                if !ok {
                    return Err(format!("{}: bad type", name));
                }
                let f = self.spec.get("types").unwrap().get(tn).unwrap().get("fn").unwrap();
                let mut c = Contract::new(name, f, self.types.clone())?;
                c.fntype = Some(tn.to_string());
                c
            }
            _ => Contract::new(name, s, self.types.clone())?,
        };
        let c = Rc::new(c);
        self.built.borrow_mut()[k] = Some(c.clone());
        Ok(c)
    }
}

/// The contract of the function at an address, if the specification has one.
pub struct Callees<'a> {
    pub contracts: &'a Contracts<'a>,
    pub by_addr: HashMap<u64, usize>,
}

impl<'a> Callees<'a> {
    pub fn get(&self, addr: &u64) -> Option<Rc<Contract>> {
        self.by_addr.get(addr).and_then(|k| self.contracts.get(*k).ok())
    }
}
