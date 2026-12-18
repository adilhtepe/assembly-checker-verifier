//! Abstract domain: strided intervals whose bounds are affine in entry-state symbols. TRUSTED.
//!
//! A port of mcv/domain.py, function for function. Integers are i128 with overflow checks on (see
//! Cargo.toml): where Python would go on with a larger number, this aborts, which is a rejection.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

pub type Int = i128;

pub const FULL: (Int, Int) = (-(1 << 63), (1 << 63) - 1);
pub const MAX_NAME: usize = 120;
pub const MAX_FACTS: usize = 8;
pub const LOOP_SYMS: [&str; 4] = ["v0", "v1", "v2", "v3"];

/// Python's // and % (rounding towards minus infinity), for any sign of the divisor.
pub fn fdiv(a: Int, b: Int) -> Int {
    let q = a / b;
    if (a % b != 0) && ((a < 0) != (b < 0)) {
        q - 1
    } else {
        q
    }
}
pub fn fmod(a: Int, b: Int) -> Int {
    a - b * fdiv(a, b)
}
pub fn gcd(a: Int, b: Int) -> Int {
    let (mut a, mut b) = (a.abs(), b.abs());
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

// ---------------------------------------------------------------- symbols

/// A symbol: an interned name. Equal names are the same pointer.
#[derive(Clone, Copy)]
pub struct Sym(pub &'static SymData);

/// A name, and what it says, worked out once: the remainder it is, and the loop symbols in it.
pub struct SymData {
    pub name: &'static str,
    derived: std::cell::OnceCell<Option<Rc<(Aff, Int)>>>,
    loops: std::cell::OnceCell<Rc<Vec<Sym>>>,
}
impl std::ops::Deref for SymData {
    type Target = str;
    fn deref(&self) -> &str {
        self.name
    }
}
impl fmt::Display for SymData {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl PartialEq for Sym {
    fn eq(&self, o: &Sym) -> bool {
        std::ptr::eq(self.0, o.0)
    }
}
impl Eq for Sym {}
impl std::hash::Hash for Sym {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        (self.0 as *const SymData as usize).hash(h)
    }
}
impl PartialOrd for Sym {
    fn partial_cmp(&self, o: &Sym) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Sym {
    fn cmp(&self, o: &Sym) -> std::cmp::Ordering {
        self.0.name.cmp(o.0.name) // (as Python orders the names)
    }
}
impl fmt::Debug for Sym {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.0.name)
    }
}

struct Interner {
    names: HashMap<&'static str, Sym>,
}

thread_local! {
    static INTERN: RefCell<Interner> = RefCell::new(Interner { names: HashMap::new() });
}

pub fn sym(name: &str) -> Sym {
    INTERN.with(|i| {
        let mut i = i.borrow_mut();
        if let Some(s) = i.names.get(name) {
            return *s;
        }
        let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
        let s = Sym(Box::leak(Box::new(SymData { name: leaked, derived: std::cell::OnceCell::new(), loops: std::cell::OnceCell::new() })));
        i.names.insert(leaked, s);
        s
    })
}

/// (expression, modulus) for a derived symbol name, else None.
pub fn derived(s: Sym) -> Option<Rc<(Aff, Int)>> {
    if s.0.starts_with("mod") { inside(s) } else { None }
}

/// (expression, divisor) for the name of a quotient, else None.
pub fn quotient(s: Sym) -> Option<Rc<(Aff, Int)>> {
    if s.0.starts_with("div") { inside(s) } else { None }
}

/// The expression and the number in the name of a remainder or a quotient.
fn inside(s: Sym) -> Option<Rc<(Aff, Int)>> {
    if let Some(d) = s.0.derived.get() {
        return d.clone();
    }
    let body = &s.0[3..s.0.len() - 1];
    let k = body.find('(').expect("derived symbol");
    let m: Int = body[..k].parse().expect("derived symbol modulus");
    let inner = parse_aff_str(&body[k + 1..], &Symbols::any()).expect("derived symbol expression");
    let d = Some(Rc::new((inner, m)));
    let _ = s.0.derived.set(d.clone());
    d
}

/// e / m rounded down, as an expression (None if a name in it would be too long and short asks for that):
/// what is a multiple of m in e comes out of the quotient, and what is left of e, if it is no number, has it named.
pub fn divided(e: &Aff, m: Int, short: bool) -> Option<Aff> {
    let out = Aff { c: fdiv(e.c, m), t: e.t.iter().filter(|(_, k)| fmod(*k, m) == 0).map(|(s, k)| (*s, fdiv(*k, m))).collect() };
    let rest = Aff { c: fmod(e.c, m), t: e.t.iter().filter(|(_, k)| fmod(*k, m) != 0).copied().collect() };
    if rest.t.is_empty() {
        return Some(out);
    }
    let name = format!("div{}({})", m, rest);
    if short && name.chars().count() > MAX_NAME {
        return None;
    }
    Some(out.add(&Aff::var(sym(&name), 1)))
}

/// The canonical name of e mod m.
pub fn dsym(e: &Aff, m: Int) -> String {
    let red = Aff::of(fmod(e.c, m), e.t.iter().map(|(s, k)| (*s, fmod(*k, m))).collect());
    format!("mod{}({})", m, red)
}

/// An expression congruent to e modulo m, with remainders modulo multiples of m replaced by their
/// expressions and coefficients reduced modulo m: into [0, m), or centred into [-m/2, m/2).
pub fn flat(e: &Aff, m: Int, centred: bool) -> Aff {
    let mut c = e.c;
    let mut t: Vec<(Sym, Int)> = Vec::new();
    let mut work: Vec<(Sym, Int)> = e.t.to_vec();
    while let Some((s, k)) = work.pop() {
        match derived(s) {
            Some(d) if fmod(d.1, m) == 0 => {
                c += k * d.0.c;
                for (s2, k2) in &d.0.t {
                    work.push((*s2, k * *k2));
                }
            }
            _ => add_term(&mut t, s, k),
        }
    }
    let red = |k: Int| if centred { fmod(k + fdiv(m, 2), m) - fdiv(m, 2) } else { fmod(k, m) };
    Aff::of(red(c), t.into_iter().map(|(s, k)| (s, red(k))).collect())
}

fn add_term(t: &mut Vec<(Sym, Int)>, s: Sym, k: Int) {
    for e in t.iter_mut() {
        if e.0 == s {
            e.1 += k;
            return;
        }
    }
    t.push((s, k));
}

/// e mod m, as an int or as the name of a derived symbol (None if the name is too long).
pub enum Low {
    Int(Int),
    Name(Sym),
    TooLong,
}
pub fn low_bits(e: &Aff, m: Int) -> Low {
    let e = flat(e, m, false);
    if e.t.is_empty() {
        return Low::Int(e.c);
    }
    let name = dsym(&e, m);
    if name.chars().count() <= MAX_NAME {
        Low::Name(sym(&name))
    } else {
        Low::TooLong
    }
}

pub fn is_loop_sym(s: Sym) -> bool {
    LOOP_SYMS.contains(&s.0.name)
}

/// The loop symbols that symbol s is or, for a derived symbol, is made of.
pub fn loop_syms(s: Sym) -> Rc<Vec<Sym>> {
    if let Some(o) = s.0.loops.get() {
        return o.clone();
    }
    let mut out: Vec<Sym> = Vec::new();
    if is_loop_sym(s) {
        out.push(s);
    } else if let Some(d) = derived(s).or_else(|| quotient(s)) {
        for (x, _) in &d.0.t {
            for y in loop_syms(*x).iter() {
                if !out.contains(y) {
                    out.push(*y);
                }
            }
        }
    }
    let out = Rc::new(out);
    let _ = s.0.loops.set(out.clone());
    out
}

/// The set of valid symbol names over the given base symbols.
pub struct Symbols {
    pub bases: Vec<String>,
    pub extra: Vec<String>,
    any: bool,
    plain: bool,
}

impl Symbols {
    pub fn new(bases: Vec<String>, extra: Vec<String>) -> Symbols {
        Symbols { bases, extra, any: false, plain: false }
    }
    pub fn any() -> Symbols {
        Symbols { bases: vec![], extra: vec![], any: true, plain: false }
    }
    /// Just these names: no derived symbols (the sizes in a contract).
    pub fn plain(bases: Vec<String>) -> Symbols {
        Symbols { bases, extra: vec![], any: false, plain: true }
    }
    pub fn contains(&self, name: &str) -> bool {
        if self.any || self.bases.iter().any(|b| b == name) || self.extra.iter().any(|b| b == name) {
            return true;
        }
        if self.plain {
            return false;
        }
        // (mod|div)(\d{1,10})\((.+)\), the whole name; '.' does not match a newline
        let quot = name.starts_with("div");
        let Some(rest) = name.strip_prefix(if quot { "div" } else { "mod" }) else { return false };
        let nd = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=10).contains(&nd) || !rest[nd..].starts_with('(') || !rest.ends_with(')') {
            return false;
        }
        let inner = &rest[nd + 1..rest.len() - 1];
        if inner.is_empty() || inner.contains('\n') || name.chars().count() > MAX_NAME {
            return false;
        }
        let m: Int = rest[..nd].parse().unwrap();
        if !(2 <= m && m <= 1 << 32 && m & (m - 1) == 0) {
            return false;
        }
        match parse_aff_str(inner, self) {
            Ok(e) if quot => divided(&e, m, true) == Some(Aff::var(sym(name), 1)),
            Ok(e) => !e.t.is_empty() && dsym(&e, m) == name, // only the canonical spelling
            Err(_) => false,
        }
    }
}

// ---------------------------------------------------------------- affine expressions

/// c + sum(k * sym). Immutable; the terms are sorted by symbol name and none is zero.
/// The terms of an expression, sorted by name: up to two are held in place (most have no more),
/// so that making and copying expressions seldom allocates.
#[derive(Clone)]
pub enum Terms {
    T0,
    T1([(Sym, Int); 1]),
    T2([(Sym, Int); 2]),
    Heap(Vec<(Sym, Int)>),
}

impl std::ops::Deref for Terms {
    type Target = [(Sym, Int)];
    fn deref(&self) -> &[(Sym, Int)] {
        match self {
            Terms::T0 => &[],
            Terms::T1(a) => &a[..],
            Terms::T2(a) => &a[..],
            Terms::Heap(v) => &v[..],
        }
    }
}
impl PartialEq for Terms {
    fn eq(&self, o: &Terms) -> bool {
        self[..] == o[..]
    }
}
impl Eq for Terms {}
impl std::hash::Hash for Terms {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self[..].hash(h)
    }
}
impl<'a> IntoIterator for &'a Terms {
    type Item = &'a (Sym, Int);
    type IntoIter = std::slice::Iter<'a, (Sym, Int)>;
    fn into_iter(self) -> Self::IntoIter {
        self[..].iter()
    }
}
impl FromIterator<(Sym, Int)> for Terms {
    fn from_iter<I: IntoIterator<Item = (Sym, Int)>>(iter: I) -> Terms {
        let mut it = iter.into_iter();
        let a = match it.next() {
            None => return Terms::T0,
            Some(a) => a,
        };
        let b = match it.next() {
            None => return Terms::T1([a]),
            Some(b) => b,
        };
        match it.next() {
            None => Terms::T2([a, b]),
            Some(c) => {
                let mut v = vec![a, b, c];
                v.extend(it);
                Terms::Heap(v)
            }
        }
    }
}
impl From<Vec<(Sym, Int)>> for Terms {
    fn from(v: Vec<(Sym, Int)>) -> Terms {
        if v.len() > 2 {
            Terms::Heap(v)
        } else {
            v.into_iter().collect()
        }
    }
}

/// Terms in the making: as Terms holds them.
struct Builder {
    n: usize,
    a: [Option<(Sym, Int)>; 2],
    heap: Vec<(Sym, Int)>,
}

impl Builder {
    fn new() -> Builder {
        Builder { n: 0, a: [None, None], heap: Vec::new() }
    }
    fn push(&mut self, e: (Sym, Int)) {
        if self.n < 2 {
            self.a[self.n] = Some(e);
        } else {
            if self.n == 2 {
                self.heap.push(self.a[0].unwrap());
                self.heap.push(self.a[1].unwrap());
            }
            self.heap.push(e);
        }
        self.n += 1;
    }
    fn done(self) -> Terms {
        match self.n {
            0 => Terms::T0,
            1 => Terms::T1([self.a[0].unwrap()]),
            2 => Terms::T2([self.a[0].unwrap(), self.a[1].unwrap()]),
            _ => Terms::Heap(self.heap),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Aff {
    pub c: Int,
    pub t: Terms,
}

fn merge(a: &[(Sym, Int)], b: &[(Sym, Int)], sign: Int) -> Terms {
    let mut out = Builder::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].0 == b[j].0 {
            let k = a[i].1 + sign * b[j].1;
            if k != 0 {
                out.push((a[i].0, k));
            }
            i += 1;
            j += 1;
        } else if a[i].0 < b[j].0 {
            out.push(a[i]);
            i += 1;
        } else {
            out.push((b[j].0, sign * b[j].1));
            j += 1;
        }
    }
    for e in &a[i..] {
        out.push(*e);
    }
    for (s, k) in &b[j..] {
        out.push((*s, sign * *k));
    }
    out.done()
}

impl Aff {
    pub fn num(c: Int) -> Aff {
        Aff { c, t: Terms::T0 }
    }
    pub fn var(s: Sym, k: Int) -> Aff {
        Aff { c: 0, t: if k == 0 { Terms::T0 } else { Terms::T1([(s, k)]) } }
    }
    /// From terms in any order, possibly repeated or zero.
    pub fn of(c: Int, terms: Vec<(Sym, Int)>) -> Aff {
        let mut t: Vec<(Sym, Int)> = Vec::with_capacity(terms.len());
        for (s, k) in terms {
            add_term(&mut t, s, k);
        }
        t.retain(|e| e.1 != 0);
        t.sort_by(|a, b| a.0.cmp(&b.0));
        Aff { c, t: t.into() }
    }
    pub fn add(&self, o: &Aff) -> Aff {
        if o.t.is_empty() {
            return Aff { c: self.c + o.c, t: self.t.clone() };
        }
        if self.t.is_empty() {
            return Aff { c: self.c + o.c, t: o.t.clone() };
        }
        Aff { c: self.c + o.c, t: merge(&self.t, &o.t, 1) }
    }
    pub fn addc(&self, c: Int) -> Aff {
        Aff { c: self.c + c, t: self.t.clone() }
    }
    pub fn neg(&self) -> Aff {
        Aff { c: -self.c, t: self.t.iter().map(|(s, k)| (*s, -*k)).collect() }
    }
    pub fn sub(&self, o: &Aff) -> Aff {
        if o.t.is_empty() {
            return Aff { c: self.c - o.c, t: self.t.clone() };
        }
        if o.t == self.t {
            return Aff::num(self.c - o.c);
        }
        Aff { c: self.c - o.c, t: merge(&self.t, &o.t, -1) }
    }
    pub fn scale(&self, k: Int) -> Aff {
        if k == 0 {
            return Aff::num(0);
        }
        Aff { c: self.c * k, t: self.t.iter().map(|(s, q)| (*s, *q * k)).collect() }
    }
    pub fn divisible(&self, m: Int) -> bool {
        fmod(self.c, m) == 0 && self.t.iter().all(|(_, k)| fmod(*k, m) == 0)
    }
    pub fn coef(&self, s: Sym) -> Option<Int> {
        self.t.iter().find(|e| e.0 == s).map(|e| e.1)
    }

    /// Replace the symbols in sub by their expressions. A derived symbol built on a replaced one
    /// becomes the remainder of the new expression.
    pub fn subst(&self, sub: &[(Sym, Aff)]) -> Aff {
        let hit = |x: Sym| sub.iter().any(|(y, _)| *y == x || (matches!(x.0.as_bytes()[0], b'm' | b'd') && x.0.contains(y.0.name)));
        if !self.t.iter().any(|(x, _)| hit(*x)) {
            return self.clone();
        }
        let mut out = Aff::num(self.c);
        for (x, k) in &self.t {
            if let Some((_, e)) = sub.iter().find(|(y, _)| y == x) {
                out = out.add(&e.scale(*k));
                continue;
            }
            if let Some(d) = derived(*x) {
                let e = d.0.subst(sub);
                if e != d.0 {
                    let e = Aff::of(fmod(e.c, d.1), e.t.iter().map(|(y, q)| (*y, fmod(*q, d.1))).collect());
                    out = if !e.t.is_empty() {
                        out.add(&Aff::var(sym(&dsym(&e, d.1)), *k))
                    } else {
                        out.addc(e.c * *k)
                    };
                    continue;
                }
            }
            if let Some(d) = quotient(*x) {
                let e = d.0.subst(sub);
                if e != d.0 {
                    out = out.add(&divided(&e, d.1, false).unwrap().scale(*k));
                    continue;
                }
            }
            out = out.add(&Aff::var(*x, *k));
        }
        out
    }
}

impl fmt::Display for Aff {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut out = String::new();
        for (s, k) in &self.t {
            if *k < 0 {
                out.push('-');
            } else if !out.is_empty() {
                out.push('+');
            }
            if k.abs() == 1 {
                out.push_str(s.0);
            } else {
                out.push_str(&format!("{}*{}", k.abs(), s.0));
            }
        }
        if self.c != 0 || out.is_empty() {
            if out.is_empty() {
                out.push_str(&self.c.to_string());
            } else {
                out.push_str(&format!("{:+}", self.c));
            }
        }
        f.write_str(&out)
    }
}
impl fmt::Debug for Aff {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Parse a string such as '4*rsi-mod8(rsi)-4'.
pub fn parse_aff_str(x: &str, symbols: &Symbols) -> Result<Aff, String> {
    if x.trim().is_empty() || x.chars().count() > 400 {
        return Err("bad expression".into());
    }
    let s = x.trim().as_bytes();
    let bad = || format!("bad expression {:?}", x);
    let (mut pos, mut c, mut t): (usize, Int, Vec<(Sym, Int)>) = (0, 0, Vec::new());
    while pos < s.len() {
        let mut sign: Int = 1;
        if s[pos] == b'+' || s[pos] == b'-' {
            if s[pos] == b'-' {
                sign = -1;
            }
            pos += 1;
        } else if pos != 0 {
            return Err(bad());
        }
        let nd = s[pos..].iter().take(25).take_while(|b| b.is_ascii_digit()).count();
        let has_num = nd > 0;
        let k: Int = if has_num { std::str::from_utf8(&s[pos..pos + nd]).unwrap().parse().unwrap() } else { 1 };
        pos += nd;
        if has_num && pos < s.len() && s[pos] == b'*' {
            pos += 1;
        }
        let is_start = pos < s.len() && s[pos].is_ascii_lowercase();
        if !is_start {
            if !has_num || s[pos - 1] == b'*' {
                return Err(bad());
            }
            c += sign * k;
            continue;
        }
        let mut end = pos + 1;
        while end < s.len() && (s[end].is_ascii_lowercase() || s[end].is_ascii_digit()) {
            end += 1;
        }
        if end < s.len() && s[end] == b'(' {
            // derived symbol: take everything up to the matching parenthesis
            let mut depth = 0i64;
            let mut found = false;
            let mut e = end;
            while e < s.len() {
                if s[e] == b'(' {
                    depth += 1;
                } else if s[e] == b')' {
                    depth -= 1;
                }
                if depth == 0 {
                    found = true;
                    break;
                }
                e += 1;
            }
            if !found {
                return Err(bad());
            }
            end = e + 1;
        }
        let name = std::str::from_utf8(&s[pos..end]).map_err(|_| bad())?;
        if !symbols.contains(name) {
            return Err(format!("unknown symbol {:?}", name));
        }
        add_term(&mut t, sym(name), sign * k);
        pos = end;
    }
    Ok(Aff::of(c, t))
}

// ---------------------------------------------------------------- path facts

#[derive(Clone, PartialEq, Debug)]
pub enum Key {
    /// symbol -> (lo, hi)
    Range(Sym),
    /// symbol% -> (modulus, remainder)
    Cong(Sym),
    /// '<=' -> expressions each known to be <= 0
    Facts,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Entry {
    Pair(Int, Int),
    Facts(Rc<Vec<Aff>>),
}

/// What is known on the current path, in the order it was learnt (as a Python dict keeps it).
#[derive(Clone, PartialEq, Debug, Default)]
pub struct EnvData {
    pub items: Vec<(Key, Entry)>,
}
pub type Env = Rc<EnvData>;

impl EnvData {
    pub fn range(&self, s: Sym) -> Option<(Int, Int)> {
        for (k, v) in &self.items {
            if let (Key::Range(x), Entry::Pair(a, b)) = (k, v) {
                if *x == s {
                    return Some((*a, *b));
                }
            }
        }
        None
    }
    pub fn cong(&self, s: Sym) -> Option<(Int, Int)> {
        for (k, v) in &self.items {
            if let (Key::Cong(x), Entry::Pair(a, b)) = (k, v) {
                if *x == s {
                    return Some((*a, *b));
                }
            }
        }
        None
    }
    pub fn facts(&self) -> Rc<Vec<Aff>> {
        for (k, v) in &self.items {
            if let (Key::Facts, Entry::Facts(f)) = (k, v) {
                return f.clone();
            }
        }
        Rc::new(Vec::new())
    }
    pub fn has_facts_key(&self) -> bool {
        self.items.iter().any(|(k, _)| *k == Key::Facts)
    }
    /// A copy with key set (in place if it is there, else at the end).
    pub fn with(&self, key: Key, val: Entry) -> Env {
        let mut items = self.items.clone();
        if let Some(e) = items.iter_mut().find(|e| e.0 == key) {
            e.1 = val;
        } else {
            items.push((key, val));
        }
        Rc::new(EnvData { items })
    }
}

/// The range of symbol s on this path.
pub fn srange(s: Sym, env: &EnvData) -> (Int, Int) {
    if let Some(r) = env.range(s) {
        return r;
    }
    if let Some(d) = derived(s) {
        return (0, d.1 - 1);
    }
    match quotient(s) {
        Some(d) => (fdiv(amin(&d.0, env), d.1), fdiv(amax(&d.0, env), d.1)),
        None => FULL,
    }
}

pub fn amin(e: &Aff, env: &EnvData) -> Int {
    let mut v = e.c;
    for (s, k) in &e.t {
        let (lo, hi) = srange(*s, env);
        v += *k * (if *k > 0 { lo } else { hi });
    }
    v
}

pub fn amax(e: &Aff, env: &EnvData) -> Int {
    let mut v = e.c;
    for (s, k) in &e.t {
        let (lo, hi) = srange(*s, env);
        v += *k * (if *k > 0 { hi } else { lo });
    }
    v
}

fn residue0(e: &Aff, m: Int, env: &EnvData) -> Option<Int> {
    let mut c = e.c;
    let mut terms: Vec<(Sym, Int)> = Vec::new();
    let mut work: Vec<(Sym, Int)> = e.t.to_vec();
    while let Some((s, k)) = work.pop() {
        if fmod(k, m) == 0 {
            continue;
        }
        let d = derived(s);
        let r = env.range(s);
        let known = matches!(r, Some((a, b)) if a == b);
        match d {
            None => {
                if known {
                    c += k * r.unwrap().0; // value known on this path
                } else {
                    add_term(&mut terms, s, k);
                }
            }
            Some(d) => {
                if known {
                    c += k * r.unwrap().0;
                } else if fmod(k * d.1, m) != 0 {
                    add_term(&mut terms, s, k); // cannot be rewritten; it may still cancel against other terms
                } else {
                    // s == its defining expression (mod d.1), so k*s == k*expression (mod k*d.1)
                    c += k * d.0.c;
                    for (s2, k2) in &d.0.t {
                        work.push((*s2, k * *k2));
                    }
                }
            }
        }
    }
    for (s, k) in &terms {
        if fmod(*k, m) != 0 {
            let (ms, rs) = if derived(*s).is_some() { (0, 0) } else { env.cong(*s).unwrap_or((0, 0)) };
            if ms == 0 || fmod(*k * ms, m) != 0 {
                return None;
            }
            c += *k * rs;
        }
    }
    Some(fmod(c, m))
}

/// [(expression, value, modulus)]: derived symbols whose value is known on this path.
fn known_residues(env: &EnvData) -> Vec<(Rc<(Aff, Int)>, Int)> {
    let mut out = Vec::new();
    for (k, v) in &env.items {
        if let (Key::Range(s), Entry::Pair(a, b)) = (k, v) {
            if s.0.starts_with("mod") && a == b {
                out.push((derived(*s).unwrap(), *a));
            }
        }
    }
    out
}

/// r such that e == r (mod m) for every valuation allowed by env, or None if unknown.
pub fn residue(e: &Aff, m: Int, env: &EnvData) -> Option<Int> {
    let r = residue0(e, m, env);
    if r.is_none() {
        for (d, value) in known_residues(env) {
            // expr == value (mod mod): add or subtract it once
            if fmod(d.1, m) == 0 {
                for x in [e.add(&d.0).addc(-value), e.sub(&d.0).addc(value)] {
                    let r = residue0(&x, m, env);
                    if r.is_some() {
                        return r;
                    }
                }
            }
        }
    }
    r
}

/// The most that an expression of terms `have`, itself at most `most`, can be less f: only the terms of f change.
fn less(have: &[(Sym, Int)], mut most: Int, f: &Aff, ranges: &[(Int, Int)]) -> Int {
    let end = |k: Int, (lo, hi): (Int, Int)| k * if k > 0 { hi } else { lo };
    most -= f.c;
    for ((s, k), r) in f.t.iter().zip(ranges) {
        let was = have.iter().find(|(x, _)| x == s).map_or(0, |x| x.1);
        most += end(was - k, *r) - end(was, *r);
    }
    most
}

/// An upper bound on d: every fact f is <= 0, so d <= d - f and d <= d - f - g. (At most 0 says enough.)
fn slack(d: &Aff, env: &EnvData, facts: &[&Aff]) -> Int {
    let top = amax(d, env);
    let mut ub = top;
    if ub <= 0 || facts.is_empty() {
        return ub;
    }
    // (asked for once, not for each pair)
    let ranges: Vec<Vec<(Int, Int)>> = facts.iter().map(|f| f.t.iter().map(|(s, _)| srange(*s, env)).collect()).collect();
    for (i, f) in facts.iter().enumerate() {
        let one = less(&d.t, top, f, &ranges[i]);
        ub = ub.min(one);
        if ub <= 0 {
            return ub;
        }
        let e = d.sub(f);
        for (g, r) in facts[i..].iter().zip(&ranges[i..]) {
            ub = ub.min(less(&e.t, one, g, r)); // two facts together (or one fact twice)
        }
        if ub <= 0 {
            return ub;
        }
    }
    ub
}

/// True only if d <= 0 follows from the ranges, one or two facts, and rounding to what d can be.
fn le0(d: &Aff, env: &EnvData, facts: &[&Aff]) -> bool {
    let mut ub = slack(d, env, facts);
    if ub <= 0 {
        return true;
    }
    let mut d = d.clone();
    let mut g = d.c.abs();
    for (_, k) in &d.t {
        g = gcd(g, *k);
    }
    if g > 1 {
        // d <= 0 exactly when d / g <= 0, and the smaller expression rounds better
        d = Aff { c: fdiv(d.c, g), t: d.t.iter().map(|(s, k)| (*s, fdiv(*k, g))).collect() };
        ub = fdiv(ub, g).min(slack(&d, env, facts));
        if ub <= 0 {
            return true;
        }
    }
    let mut mods: Vec<Int> = Vec::new();
    for (s, _) in &d.t {
        if let Some(x) = derived(*s) {
            if !mods.contains(&x.1) {
                mods.push(x.1);
            }
        }
    }
    for (x, _) in known_residues(env) {
        if !mods.contains(&x.1) {
            mods.push(x.1);
        }
    }
    for m in mods {
        // d <= ub and d == r (mod m): round ub down onto that class
        if let Some(r) = residue(&d, m, env) {
            if ub - fmod(ub - r, m) <= 0 {
                return true;
            }
        }
    }
    false
}

/// True only if d <= 0 follows from the ranges and some of the facts, each scaled as needed.
/// As d is an integer, m*d < m will do: d is at least n if what was asked about is positive, so that d < n is needed.
fn combine(d: &Aff, facts: &[&Aff], env: &EnvData, budget: &mut i64, n: Int) -> bool {
    for (i, f) in facts.iter().enumerate() {
        for (s, x) in &d.t {
            let y = match f.coef(*s) {
                Some(y) => y,
                None => continue,
            };
            if (*x > 0) != (y > 0) || *budget <= 0 {
                continue;
            }
            *budget -= 1;
            let (e, m) = cancel(d, f, *x, y, n);
            let mut rest: Vec<&Aff> = Vec::with_capacity(facts.len() - 1);
            rest.extend_from_slice(&facts[..i]);
            rest.extend_from_slice(&facts[i + 1..]);
            if amax(&e, env) < m
                || (e.t.iter().any(|(z, _)| derived(*z).is_some()) && le0(&e.addc(1 - m), env, &rest))
                || combine(&e, &rest, env, budget, m)
            {
                return true;
            }
        }
    }
    false
}

/// (e, m): the next step of a chain, d and f being scaled so that a symbol cancels that has the factors x and y.
fn cancel(d: &Aff, f: &Aff, x: Int, y: Int, n: Int) -> (Aff, Int) {
    let g = gcd(x, y);
    let m = n * (y.abs() / g);
    let e = d.scale(y.abs() / g).sub(&f.scale(x.abs() / g));
    let g = e.t.iter().fold(0, |g, (_, k)| gcd(g, *k));
    if g > 1 {
        // g*x + c < m, for an integer x, says x <= floor((m - 1 - c) / g)
        return (Aff { c: -fdiv(m - 1 - e.c, g), t: e.t.iter().map(|(z, k)| (*z, fdiv(*k, g))).collect() }, 1);
    }
    (e, m)
}

/// combine, and where that spent all it may on long chains, the same steps with the short chains first.
fn proved(d: &Aff, facts: &[&Aff], env: &EnvData, most: i64) -> bool {
    let mut budget = most;
    if combine(d, facts, env, &mut budget, 1) {
        return true;
    }
    if budget > 0 {
        return false; // (it saw them all)
    }
    let mut left = 40;
    let mut todo: std::collections::VecDeque<(Aff, Vec<&Aff>, Int)> = std::collections::VecDeque::new();
    todo.push_back((d.clone(), facts.to_vec(), 1));
    while let Some((d, facts, n)) = todo.pop_front() {
        for (i, f) in facts.iter().enumerate() {
            for (s, x) in &d.t {
                let y = match f.coef(*s) {
                    Some(y) => y,
                    None => continue,
                };
                if (*x > 0) != (y > 0) {
                    continue;
                }
                if left <= 0 {
                    return false;
                }
                left -= 1;
                let (e, m) = cancel(&d, f, *x, y, n);
                if amax(&e, env) < m {
                    return true;
                }
                let mut rest = facts.clone();
                rest.remove(i);
                todo.push_back((e, rest, m));
            }
        }
    }
    false
}

/// d with c*m*div(e) + c*mod(e), by m both, written as the c*e that it is.
fn whole(d: Aff) -> Aff {
    for (x, k) in d.t.iter() {
        if let Some(q) = quotient(*x) {
            if fmod(*k, q.1) == 0 {
                if let Low::Name(low) = low_bits(&q.0, q.1) {
                    let c = fdiv(*k, q.1);
                    if d.coef(low) == Some(c) {
                        return whole(d.sub(&Aff::var(*x, *k)).sub(&Aff::var(low, c)).add(&q.0.scale(c)));
                    }
                }
            }
        }
    }
    d
}

/// True only if a <= b for every symbol valuation allowed by env.
pub fn leq(a: &Aff, b: &Aff, env: &EnvData) -> bool {
    let d = a.sub(b);
    if d.t.is_empty() {
        return d.c <= 0; // (a number: what follows would come to this)
    }
    if amax(&d, env) <= 0 {
        return true; // (the ranges alone: the first thing le0 below would find)
    }
    let d = whole(d);
    if d.t.is_empty() {
        return d.c <= 0;
    }
    let base = env.facts();
    let mut more: Vec<Aff> = Vec::new(); // (what the remainders in d and the facts add to them)
    let mut qs: Vec<Sym> = Vec::new();
    for e in std::iter::once(&d).chain(base.iter()) {
        for (x, _) in &e.t {
            if quotient(*x).is_some() && !qs.contains(x) {
                qs.push(*x);
            }
            // (a remainder of a quotient speaks of it)
            if let Some(inner) = derived(*x) {
                for (y, _) in &inner.0.t {
                    if quotient(*y).is_some() && !qs.contains(y) {
                        qs.push(*y);
                    }
                }
            }
        }
    }
    qs.sort();
    let budget = if qs.is_empty() { 200 } else { 400 };
    for x in qs {
        // m times a quotient is at most what was divided, and less than m below it
        let dx = quotient(x).unwrap();
        let (e, m) = (&dx.0, dx.1);
        let rest = Aff::var(x, m).sub(e);
        more.push(rest.clone());
        more.push(rest.neg().addc(1 - m));
        if let Low::Name(low) = low_bits(e, m) {
            if env.range(low).is_some() || std::iter::once(&d).chain(base.iter()).chain(more.iter()).any(|f| f.coef(low).is_some()) {
                let rest = rest.add(&Aff::var(low, 1)); // (below it by the remainder, where that is spoken of)
                more.push(rest.clone());
                more.push(rest.neg());
            }
        }
    }
    let quots = more.len();
    // a remainder is at most the number it was taken from, if that is not negative,
    // and is that number if it is also below the modulus
    let mut ds: Vec<Sym> = Vec::new();
    for e in std::iter::once(&d).chain(base.iter()).chain(more.iter()) {
        for (x, _) in &e.t {
            if derived(*x).is_some() && !ds.contains(x) {
                ds.push(*x);
            }
        }
    }
    ds.sort();
    // (the remainders the path names a range for, besides)
    let mut named: Vec<Sym> = Vec::new();
    for (k, _) in &env.items {
        if let Key::Range(y) = k {
            if derived(*y).is_some() && !ds.contains(y) {
                named.push(*y);
            }
        }
    }
    named.sort();
    // e mod m + (-e - 1) mod m is m - 1, whatever the integer e: 4095 - n mod 4096 for (4095*n + 4095) mod 4096
    let mut mirror: Vec<Sym> = Vec::new();
    for x in &ds {
        let dx = derived(*x).unwrap();
        let (inner, m) = (&dx.0, dx.1);
        let name = dsym(&inner.neg().addc(-1), m);
        if name.chars().count() <= MAX_NAME {
            let y = sym(&name);
            if y != *x {
                more.push(Aff::of(1 - m, vec![(*x, 1), (y, 1)]));
                more.push(Aff::of(m - 1, vec![(*x, -1), (y, -1)]));
                if !ds.contains(&y) && !named.contains(&y) && !mirror.contains(&y) {
                    mirror.push(y);
                }
            }
        }
    }
    for x in &ds {
        let dx = derived(*x).unwrap();
        let (inner, m) = (&dx.0, dx.1);
        if amin(inner, env) >= 0 {
            more.push(Aff::var(*x, 1).sub(inner));
            if amax(inner, env) < m {
                more.push(inner.sub(&Aff::var(*x, 1)));
            }
        }
        // (what it is congruent to, with small coefficients: n - i - 1 for n + 3*i + 3)
        let near = flat(inner, m, true);
        if near != *inner && !near.t.is_empty() {
            // (the path's own facts, and what the quotients are)
            let holds = |f: &Aff| {
                let given: Vec<&Aff> = base.iter().chain(more[..quots].iter()).collect();
                le0(f, env, &given) || quots > 0 && combine(f, &given, env, &mut 40, 1)
            };
            // 0 <= near < m: it is the remainder
            if holds(&near.neg()) && holds(&near.addc(1 - m)) {
                more.push(Aff::var(*x, 1).sub(&near));
                more.push(near.sub(&Aff::var(*x, 1)));
            }
        }
        for y in ds.iter().chain(named.iter()) {
            // two remainders by m of what the path knows to be the same, modulo m
            let dy = derived(*y).unwrap();
            if dy.1 == m && y != x && residue(&inner.sub(&dy.0), m, env) == Some(0) {
                more.push(Aff::of(0, vec![(*x, 1), (*y, -1)]));
                more.push(Aff::of(0, vec![(*x, -1), (*y, 1)]));
            }
        }
        for y in ds.iter().chain(named.iter()) {
            // e mod m <= e mod M when m divides M: they differ by a multiple of m that is not negative
            let dy = derived(*y).unwrap();
            let (iy, mm) = (&dy.0, dy.1);
            if mm > m && fmod(mm, m) == 0 && flat(inner, m, false) == flat(iy, m, false) {
                more.push(Aff::of(0, vec![(*x, 1), (*y, -1)]));
                let (lo, hi) = srange(*y, env);
                if fdiv(lo, m) == fdiv(hi, m) {
                    // (and which multiple it is, where the range of the larger one says)
                    more.push(Aff::of(-(fdiv(lo, m) * m), vec![(*x, -1), (*y, 1)]));
                    if lo >= m {
                        more.push(Aff::of(fdiv(lo, m) * m, vec![(*x, 1), (*y, -1)]));
                    }
                }
            }
        }
        for y in ds.iter().chain(named.iter()).chain(mirror.iter()) {
            // (a + b) mod m <= a mod m + b, for b not negative
            let dy = derived(*y).unwrap();
            if dy.1 == m && y != x {
                let b = inner.sub(&dy.0);
                let c = flat(&b, m, true);
                // (what is congruent to it, with small coefficients, first)
                let mut bs = Vec::new();
                if c != b {
                    bs.push(c);
                }
                bs.push(b);
                for b in bs {
                    if !b.t.is_empty() && amin(&b, env) >= 0 {
                        more.push(Aff::of(0, vec![(*x, 1), (*y, -1)]).sub(&b));
                    }
                }
            }
        }
    }
    let facts: Vec<&Aff> = base.iter().chain(more.iter()).collect();
    if le0(&d, env, &facts) || proved(&d, &facts, env, budget) {
        return true;
    }
    let g = d.t.iter().fold(0, |g, (_, k)| gcd(g, *k));
    if g == 1 {
        return false;
    }
    // g*x + c <= 0 for an integer x says x <= floor(-c / g): asked so, the facts need no factor, and may be rounded
    let d = Aff { c: -fdiv(-d.c, g), t: d.t.iter().map(|(s, k)| (*s, fdiv(*k, g))).collect() };
    le0(&d, env, &facts) || proved(&d, &facts, env, budget)
}

/// Record that f <= 0 holds on this path.
pub fn add_fact(env: &Env, f: &Aff) -> Env {
    let mut f = f.clone();
    let mut one: Vec<(Sym, Aff)> = Vec::new();
    for (s, _) in &f.t {
        let r = srange(*s, env);
        if r.0 == r.1 {
            one.push((*s, Aff::num(r.0)));
        }
    }
    if !one.is_empty() {
        // symbols with a single possible value count as constants, which lets the rounding below see them
        f = f.subst(&one);
    }
    let mut mods: Vec<Int> = Vec::new();
    for (s, _) in &f.t {
        if let Some(d) = derived(*s) {
            if !mods.contains(&d.1) {
                mods.push(d.1);
            }
        }
    }
    mods.sort(); // (smaller moduli first: a fixed order)
    for m in mods {
        if let Some(r) = residue(&f, m, env) {
            if r != 0 {
                f = f.addc(m - r); // f <= 0 and f == r (mod m): f is at most the largest such value, r - m
            }
        }
    }
    let mut g: Int = 0;
    for (_, k) in &f.t {
        g = gcd(g, *k);
    }
    if g > 1 {
        // g*x + c <= 0 for an integer x means x <= floor(-c / g)
        f = Aff { c: -fdiv(-f.c, g), t: f.t.iter().map(|(s, k)| (*s, fdiv(*k, g))).collect() };
    }
    let facts = env.facts();
    if amax(&f, env) <= 0 {
        return env.clone();
    }
    let mut v: Vec<Aff> = (*facts).clone();
    if let Some(i) = v.iter().position(|g| g.t == f.t) {
        // (the same terms: the one with the larger number says what the other does)
        if f.c <= v[i].c {
            return env.clone();
        }
        v.remove(i);
    }
    if v.len() >= MAX_FACTS {
        return env.clone();
    }
    v.push(f);
    env.with(Key::Facts, Entry::Facts(Rc::new(v)))
}

// ---------------------------------------------------------------- values

/// lo <= v <= hi, and v == an (mod st) when st > 1. A bound of None is infinite.
/// st == 0 means the interval is the single value lo.
#[derive(Clone, PartialEq, Debug)]
pub struct Interval {
    pub lo: Option<Aff>,
    pub hi: Option<Aff>,
    pub st: Int,
    pub an: Option<Aff>,
}

/// A region name: None for a number.
pub type Reg = Option<Sym>;

#[derive(Clone, PartialEq, Debug)]
pub struct Val {
    pub reg: Reg,
    pub iv: Interval,
}

pub fn iv(lo: Option<Aff>, hi: Option<Aff>, st: Int, an: Option<Aff>) -> Interval {
    if let (Some(l), Some(h)) = (&lo, &hi) {
        if l == h {
            return Interval { lo: lo.clone(), hi, st: 0, an: lo };
        }
    }
    let an = if an.is_none() { lo.clone() } else { an };
    if st <= 1 || an.is_none() {
        return Interval { lo, hi, st: 1, an: None };
    }
    // the anchor only matters modulo st: keep one canonical representative
    let a = an.unwrap();
    let a = Aff::of(fmod(a.c, st), a.t.iter().map(|(s, k)| (*s, fmod(*k, st))).collect());
    Interval { lo, hi, st, an: Some(a) }
}

pub fn exact(e: Aff) -> Interval {
    Interval { lo: Some(e.clone()), hi: Some(e.clone()), st: 0, an: Some(e) }
}

/// True only if m divides e for every symbol valuation allowed by env.
pub fn divisible(e: &Aff, m: Int, env: &EnvData) -> bool {
    let r = residue(e, m, env);
    if r.is_none() && !e.t.is_empty() && env.has_facts_key() {
        // nothing known about its remainder, but the facts may say it is zero
        return leq(e, &Aff::num(0), env) && leq(&Aff::num(0), e, env);
    }
    r == Some(0)
}

pub fn rng(lo: Int, hi: Int) -> Interval {
    iv(Some(Aff::num(lo)), Some(Aff::num(hi)), 1, None)
}

pub fn topi() -> Interval {
    Interval { lo: None, hi: None, st: 1, an: None }
}
pub fn top() -> Val {
    Val { reg: None, iv: topi() }
}
pub fn zero() -> Val {
    vconst(0)
}
pub fn vconst(c: Int) -> Val {
    Val { reg: None, iv: exact(Aff::num(c)) }
}

/// Does v say nothing? (A value without bounds may still say what it is congruent to.)
pub fn is_top(v: &Val) -> bool {
    v.reg.is_none() && v.iv.lo.is_none() && v.iv.hi.is_none() && v.iv.st <= 1
}

/// The integer v is known to equal (mod 2**64), or None.
pub fn const_of(v: &Val) -> Option<Int> {
    let i = &v.iv;
    if v.reg.is_none() && i.st == 0 && i.lo.as_ref().unwrap().t.is_empty() {
        return Some(i.lo.as_ref().unwrap().c);
    }
    None
}

pub fn within(i: &Interval, lo: Int, hi: Int, env: &EnvData) -> bool {
    match (&i.lo, &i.hi) {
        (Some(l), Some(h)) => leq(&Aff::num(lo), l, env) && leq(h, &Aff::num(hi), env),
        _ => false,
    }
}

pub fn empty(i: &Interval, env: &EnvData) -> bool {
    match (&i.lo, &i.hi) {
        (Some(l), Some(h)) => amax(&h.sub(l), env) < 0,
        _ => false,
    }
}

pub fn iv_add(a: &Interval, b: &Interval) -> Interval {
    let lo = match (&a.lo, &b.lo) {
        (Some(x), Some(y)) => Some(x.add(y)),
        _ => None,
    };
    let hi = match (&a.hi, &b.hi) {
        (Some(x), Some(y)) => Some(x.add(y)),
        _ => None,
    };
    let st = gcd(a.st, b.st);
    let an = if st > 1 { Some(a.an.as_ref().unwrap().add(b.an.as_ref().unwrap())) } else { None };
    iv(lo, hi, st, an)
}

pub fn iv_neg(a: &Interval) -> Interval {
    iv(a.hi.as_ref().map(|h| h.neg()), a.lo.as_ref().map(|l| l.neg()), a.st, a.an.as_ref().map(|x| x.neg()))
}

pub fn iv_scale(a: &Interval, k: Int) -> Interval {
    if k == 0 {
        return exact(Aff::num(0));
    }
    if k < 0 {
        return iv_neg(&iv_scale(a, -k));
    }
    let lo = a.lo.as_ref().map(|l| l.scale(k));
    let hi = a.hi.as_ref().map(|h| h.scale(k));
    if a.st == 1 {
        return iv(lo, hi, k, Some(Aff::num(0))); // any integer times k is a multiple of k
    }
    iv(lo, hi, a.st * k, Some(a.an.as_ref().unwrap().scale(k)))
}

pub fn with_hi(i: &Interval, hi: Option<Aff>) -> Interval {
    iv(i.lo.clone(), hi, i.st, if i.st > 1 { i.an.clone() } else { None })
}

pub fn with_lo(i: &Interval, lo: Option<Aff>) -> Interval {
    iv(lo, i.hi.clone(), i.st, if i.st > 1 { i.an.clone() } else { None })
}

/// Is reg a pointer to some object of a type ('*T'), or maybe null ('?T')?
pub fn typed(reg: Reg) -> bool {
    matches!(reg, Some(r) if r.0.starts_with('*') || r.0.starts_with('?'))
}

/// The symbol whose value is where region reg starts (the entry value of its register), or None.
pub fn base_sym(reg: Reg) -> Option<Sym> {
    let r = reg?;
    if typed(reg) || r.0.starts_with('@') {
        return None;
    }
    Some(if r.0.name == "stack" { sym("rsp") } else { r })
}

pub fn vadd(a: &Val, b: &Val) -> Val {
    if a.reg.is_some() && b.reg.is_some() {
        return top();
    }
    let reg = if a.reg.is_some() { a.reg } else { b.reg };
    let i = iv_add(&a.iv, &b.iv);
    if let Some(x) = base_sym(reg) {
        let neg1 = |e: &Option<Aff>| matches!(e, Some(e) if e.coef(x) == Some(-1));
        if neg1(&i.lo) && neg1(&i.hi) && (i.st <= 1 || neg1(&i.an)) {
            // (base + offset with -base in it: a number)
            return Val { reg: None, iv: iv_add(&i, &exact(Aff::var(x, 1))) };
        }
    }
    Val { reg, iv: i }
}

pub fn vsub(a: &Val, b: &Val) -> Val {
    if b.reg.is_none() {
        return Val { reg: a.reg, iv: iv_add(&a.iv, &iv_neg(&b.iv)) };
    }
    if typed(b.reg) {
        return top();
    }
    if a.reg == b.reg {
        return Val { reg: None, iv: iv_add(&a.iv, &iv_neg(&b.iv)) };
    }
    if a.reg.is_none() {
        if let Some(x) = base_sym(b.reg) {
            // number minus pointer: the region's base is the entry value of its register
            let base = Aff::var(x, -1);
            return Val { reg: None, iv: iv_add(&iv_add(&a.iv, &iv_neg(&b.iv)), &exact(base)) };
        }
    }
    top()
}

pub fn vscale(a: &Val, k: Int) -> Val {
    if k == 1 {
        return a.clone();
    }
    if a.reg.is_some() {
        return top();
    }
    Val { reg: None, iv: iv_scale(&a.iv, k) }
}

/// Lower bound a is at least lower bound b.
pub fn lo_ge(a: &Option<Aff>, b: &Option<Aff>, env: &EnvData) -> bool {
    match (a, b) {
        (_, None) => true,
        (Some(a), Some(b)) => leq(b, a, env),
        (None, Some(_)) => false,
    }
}

pub fn hi_le(a: &Option<Aff>, b: &Option<Aff>, env: &EnvData) -> bool {
    match (a, b) {
        (_, None) => true,
        (Some(a), Some(b)) => leq(a, b, env),
        (None, Some(_)) => false,
    }
}

pub fn iv_entails(a: &Interval, b: &Interval, env: &EnvData) -> bool {
    if !(lo_ge(&a.lo, &b.lo, env) && hi_le(&a.hi, &b.hi, env)) {
        return false;
    }
    if b.st > 1 {
        let (mut st, mut an) = (a.st, a.an.clone());
        if st == 1 {
            if let (Some(l), Some(h)) = (&a.lo, &a.hi) {
                if leq(h, l, env) {
                    st = 0; // (hi <= lo on this path: the single value lo)
                    an = Some(l.clone());
                }
            }
        }
        // (st == 1 has no anchor: Python's 1 % b.st is not 0 for b.st > 1, so the test fails first)
        return fmod(st, b.st) == 0 && divisible(&an.unwrap().sub(b.an.as_ref().unwrap()), b.st, env);
    }
    true
}

/// Every word described by a (under env) is described by b.
pub fn val_entails(a: &Val, b: &Val, env: &EnvData) -> bool {
    if is_top(b) {
        return true;
    }
    if let Some(br) = b.reg {
        if br.0.starts_with('?') {
            let star = format!("*{}", &br.0[1..]);
            if a.reg.is_none() || a.reg.map(|r| r.0.name) == Some(star.as_str()) {
                return iv_entails(&a.iv, &b.iv, env); // a number, or a pointer to a T, is a maybe-null pointer to a T
            }
        }
    }
    a.reg == b.reg && iv_entails(&a.iv, &b.iv, env)
}

/// The region describing values of regions r1 and r2 alike, if one does (Err: none does).
pub fn meet_reg(r1: Reg, r2: Reg) -> Result<Reg, ()> {
    if r1 == r2 {
        return Ok(r1);
    }
    let mut names: Vec<&str> = Vec::new();
    for r in [r1, r2] {
        if typed(r) {
            let n = &r.unwrap().0[1..];
            if !names.contains(&n) {
                names.push(n);
            }
        }
    }
    if names.len() == 1 && [r1, r2].iter().all(|r| r.is_none() || typed(*r)) {
        return Ok(Some(sym(&format!("?{}", names[0]))));
    }
    Err(())
}

pub fn tighter_hi(old: &Option<Aff>, new: &Option<Aff>, env: &EnvData) -> Option<Aff> {
    match (old, new) {
        (None, _) => new.clone(),
        (Some(_), None) => old.clone(),
        (Some(o), Some(n)) => {
            if leq(o, n, env) {
                old.clone()
            } else {
                new.clone()
            }
        }
    }
}

pub fn tighter_lo(old: &Option<Aff>, new: &Option<Aff>, env: &EnvData) -> Option<Aff> {
    match (old, new) {
        (None, _) => new.clone(),
        (Some(_), None) => old.clone(),
        (Some(o), Some(n)) => {
            if leq(n, o, env) {
                old.clone()
            } else {
                new.clone()
            }
        }
    }
}

pub fn set_range(env: &Env, s: Sym, lo: Int, hi: Int) -> Option<Env> {
    let (m, r) = env.cong(s).unwrap_or((1, 0));
    let lo = lo + fmod(r - lo, m); // move the end points onto values the congruence allows
    let hi = hi - fmod(hi - r, m);
    if lo > hi {
        return None;
    }
    Some(env.with(Key::Range(s), Entry::Pair(lo, hi)))
}

/// Assume e <= 0. Returns a refined env, or None if that is impossible.
pub fn constrain_le0(e: &Aff, env: &Env) -> Option<Env> {
    if amin(e, env) > 0 {
        return None;
    }
    if amax(e, env) <= 0 {
        return Some(env.clone());
    }
    if e.t.len() != 1 {
        if !env.facts().is_empty() && leq(&Aff::num(1), e, env) {
            return None; // (the facts together say otherwise)
        }
        let env = add_fact(env, e);
        // (rounded, what is left of it may be a number, which says that this cannot be)
        if env.facts().iter().any(|f| f.t.is_empty() && f.c > 0) {
            return None;
        }
        return Some(env);
    }
    let (s, k) = e.t[0];
    let (lo, hi) = srange(s, env);
    if k > 0 {
        return set_range(env, s, lo, hi.min(fdiv(-e.c, k)));
    }
    set_range(env, s, lo.max(-fdiv(-e.c, -k)), hi)
}

pub fn constrain_eq0(e: &Aff, env: &Env) -> Option<Env> {
    let env = constrain_le0(e, env)?;
    let env = constrain_le0(&e.neg(), &env)?;
    if e.t.len() == 1 && fmod(e.c, e.t[0].1) != 0 {
        return None;
    }
    Some(env)
}

pub fn constrain_ne0(e: &Aff, env: &Env) -> Option<Env> {
    if e.t.is_empty() {
        return if e.c == 0 { None } else { Some(env.clone()) };
    }
    if e.t.len() != 1 || fmod(e.c, e.t[0].1) != 0 {
        return Some(env.clone());
    }
    let (s, k) = e.t[0];
    let x = fdiv(-e.c, k);
    let (mut lo, mut hi) = srange(s, env);
    if lo == x {
        lo += 1;
    }
    if hi == x {
        hi -= 1;
    }
    set_range(env, s, lo, hi)
}

/// Assume s == r (mod m). Returns a refined env, or None if that is impossible.
pub fn constrain_mod(env: &Env, s: Sym, m: Int, r: Int) -> Option<Env> {
    let (mo, ro) = env.cong(s).unwrap_or((1, 0));
    if fmod(mo, m) == 0 {
        // already known at least as precisely
        return if fmod(ro, m) == r { Some(env.clone()) } else { None };
    }
    if fmod(m, mo) == 0 && fmod(r, mo) != ro {
        return None;
    }
    let env = env.with(Key::Cong(s), Entry::Pair(m, r)); // replacing an unrelated older fact is sound, only less precise
    let (lo, hi) = srange(s, &env);
    set_range(&env, s, lo, hi)
}

pub fn val_subst(v: &Val, sub: &[(Sym, Aff)]) -> Val {
    let i = &v.iv;
    let f = |e: &Option<Aff>| e.as_ref().map(|e| e.subst(sub));
    Val { reg: v.reg, iv: iv(f(&i.lo), f(&i.hi), i.st, f(&i.an)) }
}
