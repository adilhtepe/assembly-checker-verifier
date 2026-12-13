"""Abstract domain: strided intervals whose bounds are affine in entry-state symbols.

TRUSTED. Everything here must be sound; nothing here needs to be clever.

A symbol is the signed 64-bit value a register held at function entry ("rsi").
A derived symbol "rsi_8_3" names (rsi + 3) mod 8, also a function of the entry
state alone; it always lies in [0, 7] and rsi + 3 == rsi_8_3 (mod 8).
`env` maps symbols to integer ranges known to hold on the current path; the key
sym + '%' maps to (m, r), meaning sym == r (mod m).

Val(reg, iv) describes a 64-bit machine word w:
  reg is None : w == v (mod 2**64) for some integer v in iv
  reg == R    : w == base(R) + v (mod 2**64) for some integer v in iv
Interval(lo, hi, st, an): lo <= v <= hi, and v == an (mod st) when st > 1.
A bound of None is infinite. st == 0 means the interval is the single value lo.
"""
import re
from math import gcd
from collections import namedtuple

FULL = (-(1 << 63), (1 << 63) - 1)


_DERIVED = {}


def derived(s):
    """(base, modulus, offset) for a derived symbol name, else None."""
    if '_' not in s:
        return None
    d = _DERIVED.get(s)
    if d is None:
        base, m, off = s.split('_')
        d = _DERIVED[s] = (base, int(m), int(off))
    return d


def dsym(base, m, off):
    return '%s_%d_%d' % (base, m, off % m)


def srange(s, env):
    """The range of symbol s on this path."""
    r = env.get(s)
    if r is not None:
        return r
    d = derived(s)
    return (0, d[1] - 1) if d else FULL


class Symbols:
    """The set of valid symbol names over the given base symbols."""

    def __init__(self, bases):
        self.bases = bases

    def __contains__(self, name):
        if name in self.bases:
            return True
        m = re.fullmatch(r'([a-z0-9]+)_(\d{1,10})_(\d{1,10})', name)
        if not m or m.group(1) not in self.bases:
            return False
        mod, off = int(m.group(2)), int(m.group(3))
        return 2 <= mod <= 1 << 32 and mod & (mod - 1) == 0 and off < mod and dsym(m.group(1), mod, off) == name


class Aff:
    """c + sum(k * sym). Immutable."""
    __slots__ = ('c', 't')

    def __init__(self, c=0, t=()):
        self.c = c
        self.t = t  # sorted tuple of (sym, k), k != 0

    @staticmethod
    def of(c, terms):
        return Aff(c, tuple(sorted((s, k) for s, k in terms.items() if k)))

    def __add__(self, o):
        if isinstance(o, int):
            return Aff(self.c + o, self.t)
        if not o.t:
            return Aff(self.c + o.c, self.t)
        d = dict(self.t)
        for s, k in o.t:
            d[s] = d.get(s, 0) + k
        return Aff.of(self.c + o.c, d)

    def __neg__(self):
        return Aff(-self.c, tuple((s, -k) for s, k in self.t))

    def __sub__(self, o):
        return self + (-o)

    def scale(self, k):
        return Aff(self.c * k, tuple((s, q * k) for s, q in self.t)) if k else Aff(0)

    def __eq__(self, o):
        return isinstance(o, Aff) and self.c == o.c and self.t == o.t

    def __hash__(self):
        return hash((self.c, self.t))

    def divisible(self, m):
        return self.c % m == 0 and all(k % m == 0 for _, k in self.t)

    def __repr__(self):
        out = ''
        for s, k in self.t:
            out += ('-' if k < 0 else '+' if out else '') + (s if abs(k) == 1 else '%d*%s' % (abs(k), s))
        if self.c or not out:
            out += ('%+d' % self.c) if out else str(self.c)
        return out

    def to_json(self):
        return self.c if not self.t else repr(self)


_TERM = re.compile(r'\s*([+-]?)\s*(\d+)?\s*\*?\s*([a-z]\w*)?')


def parse_aff(x, symbols):
    """Parse an int or a string such as '4*rsi-4'. Raises ValueError on anything else."""
    if isinstance(x, bool):
        raise ValueError('bad expression')
    if isinstance(x, int):
        return Aff(x)
    if not isinstance(x, str) or not x.strip() or len(x) > 200:
        raise ValueError('bad expression')
    s, pos, c, t = x.strip(), 0, 0, {}
    while pos < len(s):
        m = _TERM.match(s, pos)
        if not m or m.end() == pos or (m.group(2) is None and m.group(3) is None):
            raise ValueError('bad expression %r' % x)
        if pos and not m.group(1):
            raise ValueError('bad expression %r' % x)
        k = (-1 if m.group(1) == '-' else 1) * (int(m.group(2)) if m.group(2) else 1)
        if m.group(3):
            if m.group(3) not in symbols:
                raise ValueError('unknown symbol %r' % m.group(3))
            t[m.group(3)] = t.get(m.group(3), 0) + k
        else:
            c += k
        pos = m.end()
    return Aff.of(c, t)


def amin(e, env):
    v = e.c
    for s, k in e.t:
        lo, hi = srange(s, env)
        v += k * (lo if k > 0 else hi)
    return v


def amax(e, env):
    v = e.c
    for s, k in e.t:
        lo, hi = srange(s, env)
        v += k * (hi if k > 0 else lo)
    return v


def residue(e, m, env):
    """r such that e == r (mod m) for every valuation allowed by env, or None if unknown."""
    terms, c = dict(e.t), e.c
    for s, k in e.t:
        if k % m == 0 or derived(s):
            continue
        del terms[s]
        for t in e.t:  # s + off == t (mod mt), where t = (s + off) mod mt is itself in e
            d = derived(t[0])
            if d and d[0] == s and (k * d[1]) % m == 0:
                terms[t[0]] += k
                c -= k * d[2]
                break
        else:
            ms, rs = env.get(s + '%', (0, 0))
            if not ms or (k * ms) % m:
                return None
            c += k * rs
    if any(k % m for k in terms.values()):
        return None
    return c % m


def leq(a, b, env):
    """True only if a <= b for every symbol valuation allowed by env."""
    d = a - b
    mx = amax(d, env)
    if mx <= 0:
        return True
    g = gcd(d.c, *(k for _, k in d.t))
    if g > 1:  # d <= 0 exactly when d / g <= 0, and the smaller expression rounds better
        d = Aff(d.c // g, tuple((s, k // g) for s, k in d.t))
        mx = amax(d, env)
    for m in {derived(s)[1] for s, _ in d.t if derived(s)}:
        r = residue(d, m, env)  # d <= mx and d == r (mod m): round mx down onto that class
        if r is not None and mx - (mx - r) % m <= 0:
            return True
    return False


Interval = namedtuple('Interval', 'lo hi st an')
Val = namedtuple('Val', 'reg iv')


def iv(lo, hi, st=1, an=None):
    if lo is not None and hi is not None and lo == hi:
        return Interval(lo, hi, 0, lo)
    if an is None:
        an = lo
    if st <= 1 or an is None:
        return Interval(lo, hi, 1, None)
    # the anchor only matters modulo st: keep one canonical representative
    return Interval(lo, hi, st, Aff.of(an.c % st, {s: k % st for s, k in an.t}))


def exact(e):
    return Interval(e, e, 0, e)


def divisible(e, m, env):
    """True only if m divides e for every symbol valuation allowed by env."""
    return residue(e, m, env) == 0


def rng(lo, hi):
    return iv(Aff(lo), Aff(hi))


TOPI = Interval(None, None, 1, None)
TOP = Val(None, TOPI)
ZERO = Val(None, exact(Aff(0)))


def vconst(c):
    return Val(None, exact(Aff(c)))


def is_top(v):
    return v.reg is None and v.iv.lo is None and v.iv.hi is None


def const_of(v):
    """The integer v is known to equal (mod 2**64), or None."""
    i = v.iv
    if v.reg is None and i.st == 0 and not i.lo.t:
        return i.lo.c
    return None


def within(i, lo, hi, env):
    return i.lo is not None and i.hi is not None and amin(i.lo, env) >= lo and amax(i.hi, env) <= hi


def empty(i, env):
    return i.lo is not None and i.hi is not None and amax(i.hi - i.lo, env) < 0


def iv_add(a, b):
    lo = a.lo + b.lo if a.lo is not None and b.lo is not None else None
    hi = a.hi + b.hi if a.hi is not None and b.hi is not None else None
    st = gcd(a.st, b.st)
    return iv(lo, hi, st, a.an + b.an if st > 1 else None)


def iv_neg(a):
    lo = -a.hi if a.hi is not None else None
    hi = -a.lo if a.lo is not None else None
    return iv(lo, hi, a.st, -a.an if a.an is not None else None)


def iv_scale(a, k):
    if k == 0:
        return exact(Aff(0))
    if k < 0:
        return iv_neg(iv_scale(a, -k))
    lo = a.lo.scale(k) if a.lo is not None else None
    hi = a.hi.scale(k) if a.hi is not None else None
    if a.st == 1:  # any integer times k is a multiple of k
        return iv(lo, hi, k, Aff(0))
    return iv(lo, hi, a.st * k, a.an.scale(k))


def with_hi(i, hi):
    return iv(i.lo, hi, i.st, i.an if i.st > 1 else None)


def with_lo(i, lo):
    return iv(lo, i.hi, i.st, i.an if i.st > 1 else None)


def vadd(a, b):
    if a.reg is not None and b.reg is not None:
        return TOP
    return Val(a.reg if a.reg is not None else b.reg, iv_add(a.iv, b.iv))


def vsub(a, b):
    if b.reg is None:
        return Val(a.reg, iv_add(a.iv, iv_neg(b.iv)))
    if a.reg == b.reg:
        return Val(None, iv_add(a.iv, iv_neg(b.iv)))
    return TOP


def vscale(a, k):
    if k == 1:
        return a
    if a.reg is not None:
        return TOP
    return Val(None, iv_scale(a.iv, k))


def lo_ge(a, b, env):
    """Lower bound a is at least lower bound b."""
    return b is None or (a is not None and leq(b, a, env))


def hi_le(a, b, env):
    return b is None or (a is not None and leq(a, b, env))


def iv_entails(a, b, env):
    if not (lo_ge(a.lo, b.lo, env) and hi_le(a.hi, b.hi, env)):
        return False
    if b.st > 1:
        return a.st % b.st == 0 and divisible(a.an - b.an, b.st, env)
    return True


def val_entails(a, b, env):
    """Every word described by a (under env) is described by b."""
    if is_top(b):
        return True
    return a.reg == b.reg and iv_entails(a.iv, b.iv, env)


def tighter_hi(old, new, env):
    if old is None:
        return new
    if new is None or leq(old, new, env):
        return old
    return new


def tighter_lo(old, new, env):
    if old is None:
        return new
    if new is None or leq(new, old, env):
        return old
    return new


def _set_range(env, s, lo, hi):
    m, r = env.get(s + '%', (1, 0))
    lo += (r - lo) % m  # move the end points onto values the congruence allows
    hi -= (hi - r) % m
    if lo > hi:
        return None
    env = dict(env)
    env[s] = (lo, hi)
    return env


def constrain_le0(e, env):
    """Assume e <= 0. Returns a refined env, or None if that is impossible."""
    if amin(e, env) > 0:
        return None
    if amax(e, env) <= 0 or len(e.t) != 1:
        return env
    (s, k), (lo, hi) = e.t[0], srange(e.t[0][0], env)
    if k > 0:
        return _set_range(env, s, lo, min(hi, (-e.c) // k))
    return _set_range(env, s, max(lo, -((-e.c) // -k)), hi)


def constrain_eq0(e, env):
    env = constrain_le0(e, env)
    if env is not None:
        env = constrain_le0(-e, env)
    if env is not None and len(e.t) == 1 and e.c % e.t[0][1]:
        return None
    return env


def constrain_ne0(e, env):
    if not e.t:
        return None if e.c == 0 else env
    if len(e.t) != 1 or e.c % e.t[0][1]:
        return env
    s, k = e.t[0]
    x, (lo, hi) = -e.c // k, srange(s, env)
    if lo == x:
        lo += 1
    if hi == x:
        hi -= 1
    return _set_range(env, s, lo, hi)


def constrain_mod(env, s, m, r):
    """Assume s == r (mod m). Returns a refined env, or None if that is impossible."""
    mo, ro = env.get(s + '%', (1, 0))
    if mo % m == 0:  # already known at least as precisely
        return env if ro % m == r else None
    if m % mo == 0 and r % mo != ro:
        return None
    env = dict(env)
    env[s + '%'] = (m, r)  # replacing an unrelated older fact is sound, only less precise
    lo, hi = srange(s, env)
    return _set_range(env, s, lo, hi)


def val_to_json(v):
    i = v.iv
    j = [v.reg, i.lo.to_json() if i.lo is not None else None,
         i.hi.to_json() if i.hi is not None else None, i.st]
    return j + [i.an.to_json()] if i.st > 1 else j


def val_from_json(j, symbols, regions):
    if not isinstance(j, list) or len(j) not in (4, 5):
        raise ValueError('bad value')
    reg, lo, hi, st = j[:4]
    if reg is not None and reg not in regions:
        raise ValueError('unknown region %r' % (reg,))
    if isinstance(st, bool) or not isinstance(st, int) or not 0 <= st < (1 << 64):
        raise ValueError('bad stride')
    return Val(reg, iv(parse_aff(lo, symbols) if lo is not None else None,
                       parse_aff(hi, symbols) if hi is not None else None, st,
                       parse_aff(j[4], symbols) if len(j) == 5 else None))
