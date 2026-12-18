"""Abstract domain: strided intervals whose bounds are affine in entry-state symbols.

TRUSTED. Everything here must be sound; nothing here needs to be clever.

A symbol is the signed 64-bit value a register held at function entry ("rsi").
A derived symbol "mod8(rsi+3)" names (rsi + 3) mod 8, also a function of the
entry state alone; it always lies in [0, 7]. The expression inside may use any
symbols, derived ones included. Likewise "div8(rsi+3)" names the quotient that goes
with it, (rsi + 3) / 8 rounded down: 8*div8(e) + mod8(e) == e for any integer e.
`env` maps symbols to integer ranges known to hold on the current path. Two
other kinds of key hold path facts: sym + '%' maps to (m, r), meaning
sym == r (mod m); '<=' maps to a tuple of expressions each known to be <= 0.

Val(reg, iv) describes a 64-bit machine word w:
  reg is None : w == v (mod 2**64) for some integer v in iv
  reg == R    : w == base(R) + v (mod 2**64) for some integer v in iv
  reg == '*T' : as above, base being the address of some object of type T (for
                two such values, perhaps not the same one)
  reg == '?T' : w == v, or as for '*T': a pointer to a T that may be null
Interval(lo, hi, st, an): lo <= v <= hi, and v == an (mod st) when st > 1.
A bound of None is infinite. st == 0 means the interval is the single value lo.
"""
import re
from math import gcd
from collections import namedtuple

FULL = (-(1 << 63), (1 << 63) - 1)


_DERIVED, _QUOTIENT = {}, {}  # (by name)
MAX_NAME = 120


class _Any:
    def __contains__(self, name):
        return True


def _parts(s, kind):
    if not s.startswith(kind):
        return None
    m, inner = s[3:-1].split('(', 1)
    return parse_aff(inner, _Any()), int(m)


def derived(s):
    """(expression, modulus) for a derived symbol name, else None."""
    try:
        return _DERIVED[s]
    except KeyError:
        d = _DERIVED[s] = _parts(s, 'mod')
        return d


def quotient(s):
    """(expression, divisor) for the name of a quotient, else None."""
    try:
        return _QUOTIENT[s]
    except KeyError:
        d = _QUOTIENT[s] = _parts(s, 'div')
        return d


def divided(e, m, short=True):
    """e / m rounded down, as an expression (None if a name in it would be too long): what is a multiple of
    m in e comes out of the quotient, and what is left of e, if it is no number, has it named."""
    out = Aff(e.c // m, tuple((s, k // m) for s, k in e.t if k % m == 0))
    rest = Aff(e.c % m, tuple((s, k) for s, k in e.t if k % m))
    if not rest.t:
        return out
    name = 'div%d(%r)' % (m, rest)
    return out + Aff(0, ((name, 1),)) if not short or len(name) <= MAX_NAME else None


def dsym(e, m):
    """The canonical name of e mod m."""
    return 'mod%d(%r)' % (m, Aff.of(e.c % m, {s: k % m for s, k in e.t}))


def flat(e, m, centred=False):
    """An expression congruent to e modulo m, with remainders modulo multiples of m
    replaced by their expressions (mod4(mod8(x)+1) is x+1) and coefficients reduced
    modulo m: into [0, m), or with centred=True into [-m/2, m/2)."""
    c, t, work = e.c, {}, list(e.t)
    while work:
        s, k = work.pop()
        d = derived(s)
        if d is not None and d[1] % m == 0:
            c += k * d[0].c
            work.extend((s2, k * k2) for s2, k2 in d[0].t)
        else:
            t[s] = t.get(s, 0) + k
    red = (lambda k: (k + m // 2) % m - m // 2) if centred else (lambda k: k % m)
    return Aff.of(red(c), {s: red(k) for s, k in t.items()})


def low_bits(e, m):
    """e mod m, as an int or as the name of a derived symbol (None if the name is too long)."""
    e = flat(e, m)
    if not e.t:
        return e.c
    name = dsym(e, m)
    return name if len(name) <= MAX_NAME else None


def srange(s, env):
    """The range of symbol s on this path."""
    r = env.get(s)
    if r is not None:
        return r
    d = derived(s)
    if d:
        return (0, d[1] - 1)
    d = quotient(s)
    return (amin(d[0], env) // d[1], amax(d[0], env) // d[1]) if d else FULL


MAX_FACTS = 8
LOOP_SYMS = ('v0', 'v1', 'v2', 'v3')  # per-invariant symbols, each defined by a register


_LOOPS = {}


def loop_syms(s):
    """The loop symbols that symbol s is or, for a derived symbol, is made of."""
    out = _LOOPS.get(s)
    if out is None:
        d = derived(s) or quotient(s)
        out = _LOOPS[s] = frozenset((s,) if s in LOOP_SYMS else
                                    (y for x, _ in d[0].t for y in loop_syms(x)) if d else ())
    return out


class Symbols:
    """The set of valid symbol names over the given base symbols."""

    def __init__(self, bases, extra=()):
        self.bases = bases
        self.extra = extra  # loop symbols

    def __contains__(self, name):
        if name in self.bases or name in self.extra:
            return True
        m = re.fullmatch(r'(mod|div)(\d{1,10})\((.+)\)', name)
        if not m or len(name) > MAX_NAME:
            return False
        mod = int(m.group(2))
        if not (2 <= mod <= 1 << 32 and mod & (mod - 1) == 0):
            return False
        try:
            inner = parse_aff(m.group(3), self)
        except ValueError:
            return False
        if m.group(1) == 'div':
            return divided(inner, mod) == Aff(0, ((name, 1),))
        return bool(inner.t) and dsym(inner, mod) == name  # only the canonical spelling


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
        if not self.t:
            return Aff(self.c + o.c, o.t)
        d = dict(self.t)
        for s, k in o.t:
            d[s] = d.get(s, 0) + k
        return Aff.of(self.c + o.c, d)

    def __neg__(self):
        return Aff(-self.c, tuple((s, -k) for s, k in self.t))

    def __sub__(self, o):
        if isinstance(o, int):
            return Aff(self.c - o, self.t)
        if not o.t:
            return Aff(self.c - o.c, self.t)
        if o.t == self.t:  # (the same terms: only the constants differ)
            return Aff(self.c - o.c)
        d = dict(self.t)
        for s, k in o.t:
            d[s] = d.get(s, 0) - k
        return Aff.of(self.c - o.c, d)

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

    def subst(self, sub):
        """Replace the symbols in sub (symbol -> Aff) by their expressions.

        A derived symbol built on a replaced one becomes the remainder of the new
        expression: mod4(v0+1) with v0 := v0+1 is mod4(v0+2), with v0 := 7 it is 0.
        """
        if not any(x in sub or (x[0] in 'md' and any(y in x for y in sub)) for x, _ in self.t):
            return self
        out = Aff(self.c)
        for x, k in self.t:
            if x in sub:
                out = out + sub[x].scale(k)
                continue
            d = derived(x)
            if d:
                e = d[0].subst(sub)
                if e is not d[0]:
                    e = Aff.of(e.c % d[1], {y: q % d[1] for y, q in e.t})
                    out = out + (Aff(0, ((dsym(e, d[1]), k),)) if e.t else Aff(e.c * k))
                    continue
            d = quotient(x)
            if d:
                e = d[0].subst(sub)
                if e is not d[0]:
                    out = out + divided(e, d[1], False).scale(k)
                    continue
            out = out + Aff(0, ((x, k),))
        return out


def parse_aff(x, symbols):
    """Parse an int or a string such as '4*rsi-mod8(rsi)-4'. Raises ValueError on anything else."""
    if isinstance(x, bool):
        raise ValueError('bad expression')
    if isinstance(x, int):
        return Aff(x)
    if not isinstance(x, str) or not x.strip() or len(x) > 400:
        raise ValueError('bad expression')
    s, pos, c, t = x.strip(), 0, 0, {}
    while pos < len(s):
        sign = 1
        if s[pos] in '+-':
            sign = -1 if s[pos] == '-' else 1
            pos += 1
        elif pos:
            raise ValueError('bad expression %r' % x)
        m = re.compile(r'\d{1,25}').match(s, pos)
        k = int(m.group()) if m else 1
        pos = m.end() if m else pos
        if m and s[pos:pos + 1] == '*':
            pos += 1
        m2 = re.compile(r'[a-z][a-z0-9]*').match(s, pos)
        if not m2:
            if not m or s[pos - 1] == '*':
                raise ValueError('bad expression %r' % x)
            c += sign * k
            continue
        end = m2.end()
        if s[end:end + 1] == '(':  # derived symbol: take everything up to the matching parenthesis
            depth = 0
            for end in range(end, len(s)):
                depth += (s[end] == '(') - (s[end] == ')')
                if depth == 0:
                    break
            else:
                raise ValueError('bad expression %r' % x)
            end += 1
        name = s[pos:end]
        if name not in symbols:
            raise ValueError('unknown symbol %r' % name)
        t[name] = t.get(name, 0) + sign * k
        pos = end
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


def _residue(e, m, env):
    c, terms, work = e.c, {}, list(e.t)
    while work:
        s, k = work.pop()
        if k % m == 0:
            continue
        d = derived(s)
        r = env.get(s)
        if d is None:
            if r is not None and r[0] == r[1]:  # value known on this path
                c += k * r[0]
            else:
                terms[s] = terms.get(s, 0) + k
            continue
        if r is not None and r[0] == r[1]:  # value known on this path
            c += k * r[0]
        elif (k * d[1]) % m:  # cannot be rewritten; it may still cancel against other terms
            terms[s] = terms.get(s, 0) + k
        else:  # s == its defining expression (mod d[1]), so k*s == k*expression (mod k*d[1])
            c += k * d[0].c
            work.extend((s2, k * k2) for s2, k2 in d[0].t)
    for s, k in terms.items():
        if k % m:
            ms, rs = (0, 0) if derived(s) else env.get(s + '%', (0, 0))
            if not ms or (k * ms) % m:
                return None
            c += k * rs
    return c % m


def _known_residues(env):
    """[(expression, value, modulus)]: derived symbols whose value is known on this path."""
    return [(derived(s)[0], r[0], derived(s)[1]) for s, r in env.items()
            if s.startswith('mod') and not s.endswith('%') and r[0] == r[1]]


def residue(e, m, env):
    """r such that e == r (mod m) for every valuation allowed by env, or None if unknown."""
    r = _residue(e, m, env)
    if r is None:
        for expr, value, mod in _known_residues(env):  # expr == value (mod mod): add or subtract it once
            if mod % m == 0:
                for x in (e + expr + (-value), e - expr + value):
                    r = _residue(x, m, env)
                    if r is not None:
                        return r
    return r


def _slack(d, env, facts):
    """An upper bound on d: every fact f is <= 0, so d <= d - f and d <= d - f - g. (At most 0 says enough.)"""
    ub = amax(d, env)
    if ub <= 0 or not facts:
        return ub
    of = {s: srange(s, env) for e in (d, *facts) for s, _ in e.t}  # (asked for once, not for each pair)

    def less(have, most, f):
        """The most that an expression of terms `have`, itself at most `most`, can be less f."""
        most -= f.c
        for s, k in f.t:  # (only the terms of f change)
            (lo, hi), was = of[s], have.get(s, 0)
            now = was - k
            most += now * (hi if now > 0 else lo) - was * (hi if was > 0 else lo)
        return most
    dt = dict(d.t)
    top = ub
    for i, f in enumerate(facts):
        one = less(dt, top, f)
        ub = min(ub, one)
        if ub <= 0:
            return ub
        et = dict(dt)
        for s, k in f.t:
            et[s] = et.get(s, 0) - k
        for g in facts[i:]:  # two facts together (or one fact twice)
            ub = min(ub, less(et, one, g))
        if ub <= 0:
            return ub
    return ub


def _le0(d, env, facts):
    """True only if d <= 0 follows from the ranges, one or two facts, and rounding to what d can be."""
    ub = _slack(d, env, facts)
    if ub <= 0:
        return True
    g = gcd(d.c, *(k for _, k in d.t))
    if g > 1:  # d <= 0 exactly when d / g <= 0, and the smaller expression rounds better
        d = Aff(d.c // g, tuple((s, k // g) for s, k in d.t))
        ub = min(ub // g, _slack(d, env, facts))
        if ub <= 0:
            return True
    mods = {derived(s)[1] for s, _ in d.t if derived(s)} | {mod for _, _, mod in _known_residues(env)}
    for m in mods:
        r = residue(d, m, env)  # d <= ub and d == r (mod m): round ub down onto that class
        if r is not None and ub - (ub - r) % m <= 0:
            return True
    return False


def _combine(d, facts, env, budget, n=1):
    """True only if d <= 0 follows from the ranges and some of the facts, each scaled as needed.

    One step picks a fact f that shares a symbol with d, with the same sign, and
    scales both so that the symbol cancels: e = m*d - k*f with m, k > 0. As
    f <= 0, m*d <= e, so d <= 0 whenever e <= 0; and as d is an integer, whenever
    e < m. (Here d is at least n if what was asked about is positive, from the steps
    before: all that is needed is d < n.) Each fact is used at most once per chain and the
    search is bounded, so the cost stays small.
    """
    for i, f in enumerate(facts):
        fk = dict(f.t)
        for s, x in d.t:
            y = fk.get(s)
            if not y or (x > 0) != (y > 0) or budget[0] <= 0:
                continue
            budget[0] -= 1
            e, m = _cancel(d, f, x, y, n)
            rest = facts[:i] + facts[i + 1:]
            if amax(e, env) < m or (any(derived(z) for z, _ in e.t) and _le0(e + (1 - m), env, rest)) \
               or _combine(e, rest, env, budget, m):
                return True
    return False


def _proved(d, facts, env, most):
    """_combine, and where that spent all it may on long chains, the same steps with the short chains first."""
    budget = [most]
    if _combine(d, facts, env, budget):
        return True
    if budget[0] > 0:  # (it saw them all)
        return False
    todo, most = [(d, facts, 1)], 40
    for d, facts, n in todo:
        for i, f in enumerate(facts):
            fk = dict(f.t)
            for s, x in d.t:
                y = fk.get(s)
                if not y or (x > 0) != (y > 0):
                    continue
                if most <= 0:
                    return False
                most -= 1
                e, m = _cancel(d, f, x, y, n)
                if amax(e, env) < m:
                    return True
                todo.append((e, facts[:i] + facts[i + 1:], m))
    return False


def _cancel(d, f, x, y, n):
    """(e, m): the next step of a chain, d and f being scaled so that a symbol cancels that has the factors x and y."""
    g = gcd(x, y)
    m = n * (abs(y) // g)
    e = d.scale(abs(y) // g) - f.scale(abs(x) // g)
    g = gcd(0, *(k for _, k in e.t))
    if g > 1:  # g*x + c < m, for an integer x, says x <= floor((m - 1 - c) / g)
        e, m = Aff(-((m - 1 - e.c) // g), tuple((z, k // g) for z, k in e.t)), 1
    return e, m


_LEQ = {}  # (difference, all of env) -> the answer: the same question is asked over and over
REFUTE = [None]  # a quick test that may answer False before the search is made (the analyzer sets one: a wrong
#                  answer of it could only lose a proof). None while a certificate is checked.


def leq(a, b, env):
    """True only if a <= b for every symbol valuation allowed by env."""
    d = a - b
    if not d.t:  # (a number: what follows would come to this)
        return d.c <= 0
    try:
        key = (d, tuple(env.items()))
        r = _LEQ.get(key)
    except TypeError:  # (an env that cannot be a key: asked anew)
        return _leq(d, env)
    if r is None:
        if len(_LEQ) > 500000:
            _LEQ.clear()
        r = _LEQ[key] = False if REFUTE[0] is not None and REFUTE[0](d, env) else _leq(d, env)
    return r


def whole(d):
    """d with c*m*div(e) + c*mod(e), by m both, written as the c*e that it is."""
    for x, k in d.t:
        q = quotient(x) if x[0] == 'd' else None
        if q is not None and k % q[1] == 0:
            low = low_bits(*q)
            if isinstance(low, str) and dict(d.t).get(low) == k // q[1]:
                return whole(d - Aff.of(0, {x: k, low: k // q[1]}) + q[0].scale(k // q[1]))
    return d


def _leq(d, env):
    if amax(d, env) <= 0:
        return True
    d = whole(d)
    if not d.t:
        return d.c <= 0
    facts = env.get('<=', ())
    names = {x for e in (d,) + facts for x, _ in e.t}
    names |= {y for x in names if derived(x) for y, _ in derived(x)[0].t}  # (a remainder of a quotient speaks of it)
    qs = sorted(x for x in names if x[0] == 'd' and quotient(x))
    for x in qs:
        e, m = quotient(x)  # m times a quotient is at most what was divided, and less than m below it
        rest = Aff(0, ((x, m),)) - e
        facts += (rest, -rest + (1 - m))
        low = low_bits(e, m)
        if isinstance(low, str) and (low in env or any(low == y for f in (d,) + facts for y, _ in f.t)):
            rest = rest + Aff(0, ((low, 1),))  # (below it by the remainder, where that is spoken of)
            facts += (rest, -rest)
    # a remainder is at most the number it was taken from, if that is not negative,
    # and is that number if it is also below the modulus
    given = facts  # (the path's own, and what the quotients are)
    ds = sorted({x for e in (d,) + facts for x, _ in e.t if derived(x)})
    named = sorted(y for y in env if y not in ds and y != '<=' and not y.endswith('%') and derived(y))
    mirror = []
    for x in ds:  # e mod m + (-e - 1) mod m is m - 1, whatever the integer e: 4095 - n mod 4096 for (4095*n + 4095) mod 4096
        inner, m = derived(x)
        y = dsym(-inner + Aff(-1), m)
        if y != x and len(y) <= MAX_NAME:
            facts += (Aff.of(1 - m, {x: 1, y: 1}), Aff.of(m - 1, {x: -1, y: -1}))
            if y not in ds and y not in named and y not in mirror:
                mirror.append(y)
    for x in ds:
        inner, m = derived(x)
        if amin(inner, env) >= 0:
            facts += (Aff(0, ((x, 1),)) - inner,)
            if amax(inner, env) < m:
                facts += (inner - Aff(0, ((x, 1),)),)
        near = flat(inner, m, True)  # (what it is congruent to, with small coefficients: n - i - 1 for n + 3*i + 3)
        if near != inner and near.t:
            if all(_le0(f, env, given) or qs and _combine(f, given, env, [40]) for f in (-near, near + Aff(1 - m))):
                # 0 <= near < m: it is the remainder
                facts += (Aff(0, ((x, 1),)) - near, near - Aff(0, ((x, 1),)))
        for y in ds + named:  # two remainders by m of what the path knows to be the same, modulo m
            iy, M = derived(y)
            if M == m and y != x and residue(inner - iy, m, env) == 0:
                facts += (Aff.of(0, {x: 1, y: -1}), Aff.of(0, {x: -1, y: 1}))
        for y in ds + named:  # e mod m <= e mod M when m divides M: they differ by a multiple of m that is not negative
            iy, M = derived(y)
            if M > m and M % m == 0 and flat(inner, m) == flat(iy, m):
                facts += (Aff.of(0, {x: 1, y: -1}),)
                lo, hi = srange(y, env)
                if lo // m == hi // m:  # (and which multiple it is, where the range of the larger one says)
                    facts += (Aff.of(-(lo // m * m), {x: -1, y: 1}),)
                    if lo >= m:
                        facts += (Aff.of(lo // m * m, {x: 1, y: -1}),)
        for y in ds + named + mirror:  # (a + b) mod m <= a mod m + b, for b not negative
            iy, M = derived(y)
            if M == m and y != x:
                b = inner - iy
                for b in [c for c in (flat(b, m, True),) if c != b] + [b]:  # (what is congruent to it, with small coefficients, first)
                    if b.t and amin(b, env) >= 0:
                        facts += (Aff.of(0, {x: 1, y: -1}) - b,)
    if _le0(d, env, facts) or _proved(d, facts, env, 400 if qs else 200):
        return True
    g = gcd(0, *(k for _, k in d.t))
    if g == 1:
        return False
    # g*x + c <= 0 for an integer x says x <= floor(-c / g): asked so, the facts need no factor, and may be rounded
    d = Aff(-(-d.c // g), tuple((s, k // g) for s, k in d.t))
    return _le0(d, env, facts) or _proved(d, facts, env, 400 if qs else 200)


def add_fact(env, f):
    """Record that f <= 0 holds on this path."""
    one = {s: Aff(r[0]) for s, r in ((s, srange(s, env)) for s, _ in f.t) if r[0] == r[1]}
    if one:  # symbols with a single possible value count as constants, which lets the rounding below see them
        f = f.subst(one)
    for m in sorted({derived(s)[1] for s, _ in f.t if derived(s)}):  # (smaller moduli first: a fixed order)
        r = residue(f, m, env)
        if r:  # f <= 0 and f == r (mod m): f is at most the largest such value, r - m
            f = f + (m - r)
    g = gcd(0, *(k for _, k in f.t))
    if g > 1:  # g*x + c <= 0 for an integer x means x <= floor(-c / g)
        f = Aff(-(-f.c // g), tuple((s, k // g) for s, k in f.t))
    facts = env.get('<=', ())
    if amax(f, env) <= 0:
        return env
    for i, g in enumerate(facts):
        if g.t == f.t:  # (the same terms: the one with the larger number says what the other does)
            if f.c <= g.c:
                return env
            facts = facts[:i] + facts[i + 1:]
            break
    if len(facts) >= MAX_FACTS:
        return env
    env = dict(env)
    env['<='] = facts + (f,)
    return env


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
    r = residue(e, m, env)
    if r is None and e.t and '<=' in env:  # nothing known about its remainder, but the facts may say it is zero
        return leq(e, Aff(0), env) and leq(Aff(0), e, env)
    return r == 0


def rng(lo, hi):
    return iv(Aff(lo), Aff(hi))


TOPI = Interval(None, None, 1, None)
TOP = Val(None, TOPI)
ZERO = Val(None, exact(Aff(0)))


def vconst(c):
    return Val(None, exact(Aff(c)))


def is_top(v):
    """Does v say nothing? (A value without bounds may still say what it is congruent to.)"""
    return v.reg is None and v.iv.lo is None and v.iv.hi is None and v.iv.st <= 1


def const_of(v):
    """The integer v is known to equal (mod 2**64), or None."""
    i = v.iv
    if v.reg is None and i.st == 0 and not i.lo.t:
        return i.lo.c
    return None


def within(i, lo, hi, env):
    return i.lo is not None and i.hi is not None and leq(Aff(lo), i.lo, env) and leq(i.hi, Aff(hi), env)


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


def base_sym(reg):
    """The symbol whose value is where region reg starts (the entry value of its register), or None."""
    if reg is None or typed(reg) or reg.startswith('@'):
        return None
    return 'rsp' if reg == 'stack' else reg


def vadd(a, b):
    if a.reg is not None and b.reg is not None:
        return TOP
    reg, i = a.reg if a.reg is not None else b.reg, iv_add(a.iv, b.iv)
    x = base_sym(reg)
    if x is not None and all(e is not None and dict(e.t).get(x) == -1 for e in (i.lo, i.hi) + ((i.an,) if i.st > 1 else ())):
        return Val(None, iv_add(i, exact(Aff.of(0, {x: 1}))))  # (base + offset with -base in it: a number)
    return Val(reg, i)


def vsub(a, b):
    if b.reg is None:
        return Val(a.reg, iv_add(a.iv, iv_neg(b.iv)))
    if typed(b.reg):
        return TOP
    if a.reg == b.reg:
        return Val(None, iv_add(a.iv, iv_neg(b.iv)))
    if a.reg is None and base_sym(b.reg) is not None:  # number minus pointer: the region's base is the
        base = Aff.of(0, {base_sym(b.reg): -1})          # entry value of its register
        return Val(None, iv_add(iv_add(a.iv, iv_neg(b.iv)), exact(base)))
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
        st, an = a.st, a.an
        if st == 1 and a.lo is not None and a.hi is not None and leq(a.hi, a.lo, env):
            st, an = 0, a.lo  # (hi <= lo on this path: the single value lo)
        return st % b.st == 0 and divisible(an - b.an, b.st, env)
    return True


def val_entails(a, b, env):
    """Every word described by a (under env) is described by b."""
    if is_top(b):
        return True
    if b.reg is not None and b.reg[0] == '?' and a.reg in (None, '*' + b.reg[1:]):
        return iv_entails(a.iv, b.iv, env)  # a number, or a pointer to a T, is a maybe-null pointer to a T
    return a.reg == b.reg and iv_entails(a.iv, b.iv, env)


def typed(reg):
    """Is reg a pointer to some object of a type ('*T'), or maybe null ('?T')? Such bases are not
    one fixed address, so two pointers of the type are never compared or subtracted."""
    return reg is not None and reg[0] in '*?'


def meet_reg(r1, r2):
    """The region describing values of regions r1 and r2 alike, if one does: numbers, pointers to
    T and maybe-null pointers to T are all maybe-null pointers to T."""
    if r1 == r2:
        return r1
    names = {r[1:] for r in (r1, r2) if typed(r)}
    if len(names) == 1 and all(r is None or typed(r) for r in (r1, r2)):
        return '?' + names.pop()
    return False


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
    if amax(e, env) <= 0:
        return env
    if len(e.t) != 1:
        if '<=' in env and leq(Aff(1), e, env):  # (the facts together say otherwise)
            return None
        env = add_fact(env, e)
        # (rounded, what is left of it may be a number, which says that this cannot be)
        return None if any(not f.t and f.c > 0 for f in env.get('<=', ())) else env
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
    """[region, lo, hi, stride] (+ anchor if the stride is more than 1), or [region, value] if exact."""
    i = v.iv
    if i.st == 0:
        return [v.reg, i.lo.to_json()]
    j = [v.reg, i.lo.to_json() if i.lo is not None else None,
         i.hi.to_json() if i.hi is not None else None, i.st]
    return j + [i.an.to_json()] if i.st > 1 else j


def val_subst(v, sub):
    i = v.iv
    f = lambda e: e if e is None else e.subst(sub)
    return Val(v.reg, iv(f(i.lo), f(i.hi), i.st, f(i.an)))


def val_from_json(j, symbols, regions):
    if isinstance(j, list) and len(j) == 2:  # an exact value
        if j[0] is not None and j[0] not in regions:
            raise ValueError('unknown region %r' % (j[0],))
        return Val(j[0], exact(parse_aff(j[1], symbols)))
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
