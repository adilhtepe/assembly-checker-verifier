"""Invariant inference: produces certificates for the verifier.

UNTRUSTED. Nothing here affects soundness. It may use any heuristic; if it
guesses wrong, verification fails, it never wrongly succeeds.

Standard abstract interpretation over the shared transfer function, with
joins at jump targets and widening on back edges. Widening picks loop bounds
from a pool of candidate expressions harvested from comparisons.
"""
import random
from math import gcd
from .domain import (REFUTE, _LEQ, _slack, Aff, flat, dsym, Val, TOP, ZERO, FULL, MAX_FACTS, iv, exact, amin, amax, val_to_json, is_top, divisible,
                     derived, quotient, srange, leq, residue, constrain_le0, add_fact, val_subst, LOOP_SYMS, loop_syms, meet_reg)
from .semantics import State, Ctx, Violation, initial_state, step, _instantiate, bool_fact
from .x86 import REGS, RSP, CC, Insn, decode, Unsupported

DELTAS = (-16, -8, -4, -2, -1, 0, 1, 2, 4, 8, 16)
# Joins that guess harder (a side's bound with what its path pins down substituted; a power-of-two
# stride between two exact values). They help vector loops and hurt some others, so they are a
# second attempt, made only when the first certificate is not accepted.
_BOLD = [False]
TYPE_BOUNDS = [Aff(c) for c in (0, 255, 65535, (1 << 31) - 1, (1 << 32) - 1, -(1 << 31), FULL[0], FULL[1])]


_MODELS = {}  # env -> a few valuations of the symbols that it allows
_RECENT = []  # the last ones found (most envs are an earlier one with a little more known)


def _forget():
    """Drop the answers and valuations left by earlier work, where an outcome could depend on how many there are."""
    _LEQ.clear()
    _MODELS.clear()
    del _RECENT[:]


def _value(x, m):
    """The value of symbol x under m, which keeps it. (A symbol nothing is known of: any number.)"""
    v = m.get(x)
    if v is None:
        d = derived(x)
        q = None if d else quotient(x)
        v = m[x] = _at(d[0], m) % d[1] if d else _at(q[0], m) // q[1] if q else 1 << 20
    return v


def _at(e, m):
    return e.c + sum(k * _value(x, m) for x, k in e.t)


def _moved(m, e, by, mod=0, only=None):
    """The base symbols of m, one of them (of those in only) changed so that e grows by `by` (or by that modulo
    mod), or None. A quotient grows with what is divided."""
    for x, k in sorted(e.t, key=lambda t: quotient(t[0]) is not None):
        if derived(x) or (by % k if not mod else k % 2 == 0):
            continue
        more = by // k if not mod else by * pow(k, -1, mod) % mod
        q = quotient(x)
        if q:
            out = _moved(m, q[0], more * q[1], 0, only)
            if out:
                return out
        elif x in m and (only is None or x in only):
            out = {y: v for y, v in m.items() if not derived(y) and not quotient(y)}
            out[x] += more
            return out
    return None


def _repaired(m, ranges, facts):
    """m changed so as to satisfy the ranges of remainders and quotients, and the facts, if a few steps do it."""
    equal = {f for f in facts if -f in facts}
    within = set().union(*(_bases(Aff(0, ((x, 1),))) for x in {x for x, _ in ranges} | {x for f in facts for x, _ in f.t}
                           if derived(x) or quotient(x))) if equal else ()
    for _ in range(12):
        for x, (lo, hi) in ranges:
            v = _value(x, m)
            if not lo <= v <= hi:
                d, q = derived(x), quotient(x)
                by = (lo if v < lo else hi) - v
                new = _moved(m, d[0], by, d[1]) if d else _moved(m, q[0], by * q[1]) if q else None
                break
        else:
            f = next((f for f in facts if _at(f, m) > 0), None)
            if f is None:
                return m
            if f in equal:  # (by what is missing, and best in a symbol that no remainder or quotient speaks of)
                new = _moved(m, f, -_at(f, m), 0, set(m) - within) or _moved(m, f, -_at(f, m))
            else:
                neg = [(x, k) for x, k in f.t if k < 0]  # (by a multiple of 64, which leaves the remainders as they are)
                new = _moved(m, Aff(0, (neg[0],)), -neg[0][1] * 64 * -(-_at(f, m) // (64 * -neg[0][1]))) if neg else None
        if new is None:
            return None
        m = new
    return None


def _allowed(m, ranges, steps, facts):
    return all(lo <= _value(x, m) <= hi for x, (lo, hi) in ranges) and all(_value(x, m) % k == r for x, (k, r) in steps.items()) \
        and all(_at(f, m) <= 0 for f in facts)


def _models(env):
    """Up to 6 valuations that satisfy env, found by trying 60."""
    key = tuple(env.items())
    out = _MODELS.get(key)
    if out is None:
        if len(_MODELS) > 20000:
            _MODELS.clear()
        rnd, out = random.Random(1), []
        facts = env.get('<=', ())
        ranges = [(x, r) for x, r in env.items() if x != '<=' and not x.endswith('%')]
        steps = {x[:-1]: r for x, r in env.items() if x.endswith('%')}
        base = sorted(set().union(*(_bases(Aff(0, ((x, 1),))) for x, _ in ranges), *(_bases(f) for f in facts)) | set(steps))
        ends = {x: srange(x, env) for x in base}
        for old in reversed(_RECENT):
            if all(x in old for x in base):
                m = {x: old[x] for x in base}
                if m not in out and _allowed(m, ranges, steps, facts):
                    out.append(m)
                    if len(out) == 4:
                        break
        for n in range(6 if len(out) > 1 else 60):
            m = {}
            for x in base:
                lo, hi = ends[x]
                if (lo, hi) == FULL:
                    v = rnd.randrange(1 << 20, 1 << 40)  # (an address, say)
                else:
                    v = rnd.choice((lo, hi, min(hi, lo + rnd.randrange(64)), max(lo, hi - rnd.randrange(64)),
                                    rnd.randint(lo, hi), rnd.randint(lo, min(hi, lo + 4096))))
                k, r = steps.get(x, (1, 0))
                m[x] = v + (r - v) % k
            m = _repaired(m, ranges, facts)
            if m and _allowed(m, ranges, steps, facts):
                out.append(m)
                _RECENT.append({x: m[x] for x in base})
                if len(out) == 6:
                    break
        del _RECENT[:-24]
        _MODELS[key] = out
    return out


def _refuted(d, env):
    """Is d > 0 for some valuation of the symbols that env allows?"""
    return any(_at(d, m) > 0 for m in _models(env)) if d.t else d.c > 0


def _pushed(d, env):
    """The same, looked for: from what satisfies env, towards where each symbol of d makes it the greatest."""
    facts = env.get('<=', ())
    ranges = [(x, r) for x, r in env.items() if x != '<=' and not x.endswith('%')]
    steps = {x[:-1]: r for x, r in env.items() if x.endswith('%')}
    for m in _models(env)[:2]:
        was = _at(d, m)
        for f in facts:  # (as far as a fact lets it)
            new = _moved(m, f, -_at(f, m)) if any(x == y for x, _ in d.t for y, _ in f.t) else None
            if new and _at(d, new) > was and _allowed(new, ranges, steps, facts):
                m, was = new, _at(d, new)
                if was > 0:
                    return True
        for x, k in d.t * 2:
            end, e = srange(x, env), derived(x)
            if quotient(x) or end == FULL:
                continue
            goal = end[k > 0]
            if _value(x, m) == goal:
                continue
            if e:
                new = _moved(m, e[0], goal - _value(x, m), e[1])
            else:
                new = {y: v for y, v in m.items() if not derived(y) and not quotient(y)}
                new[x] = goal
            new = new and _repaired(new, ranges, facts)
            if new and _at(d, new) > was and _allowed(new, ranges, steps, facts):
                m, was = new, _at(d, new)
                if was > 0:
                    return True
    return False


def _le(a, b, env):
    """leq, but first tried on a few numbers: most guesses are wrong, and that is seen at once."""
    return not _refuted(a - b, env) and leq(a, b, env)


def _least(e, env):
    """A number e is at least: by the ranges, or 1 or 0 where the facts say so and they do not."""
    lo = amin(e, env)
    return next((c for c in (1, 0) if lo < c and _le(Aff(c), e, env)), lo) if lo < 0 else lo


def _fewer(env):
    """env, without the facts that another one with the same terms implies (x <= n + 3, next to x <= n)."""
    facts = env.get('<=', ())
    most = {}
    for f in facts:
        most[f.t] = max(f.c, most.get(f.t, f.c))
    if len(most) == len(facts):
        return env
    return dict(env, **{'<=': tuple(f for f in dict.fromkeys(facts) if f.c == most[f.t])})


def _tight(env):
    """env, with the ranges its facts give: n >= 7 where n >= m + 5 and m >= 2."""
    out = env
    for f in env.get('<=', ()):
        for s, k in f.t:
            end = amin(f - Aff(0, ((s, k),)), env)  # (k*s <= -end)
            lo, hi = srange(s, out)
            new = (lo, min(hi, -end // k)) if k > 0 else (max(lo, -(-end // -k)), hi)
            if new != (lo, hi) and new[0] <= new[1]:
                out = dict(out)
                out[s] = new
    return out


def _join_env(a, b, widen=False):
    out, ta, tb = {}, _tight(a), _tight(b)
    for s in set(a) ^ set(b):  # a remainder named on one path that the other determines (n = 1 there)
        d = derived(s) if not s.endswith('%') and s != '<=' else None
        if d is not None:
            here, there = (a, b) if s in a else (b, a)
            r = residue(d[0], d[1], there)
            lo, hi = here[s]
            if r is not None:
                out[s] = (min(lo, r), max(hi, r))
            elif 0 <= amin(d[0], there) and amax(d[0], there) < d[1]:  # (e mod m is e itself there)
                out[s] = (min(lo, amin(d[0], there)), max(hi, amax(d[0], there)))
            elif 0 <= lo and hi < d[1] and '<=' in there and \
                    any(leq(Aff(lo), e, there) and leq(e, Aff(hi), there) for e in (d[0], flat(d[0], d[1], True))):
                out[s] = (lo, hi)  # (the same, of e or of what it is congruent to, where the facts there put it in this range)
            else:  # (or a remainder of the same thing by a multiple, in a range this one follows from)
                for y, val in there.items():
                    dy = derived(y) if y != '<=' and not y.endswith('%') else None
                    if dy and dy[1] % d[1] == 0 and flat(dy[0], d[1]) == flat(d[0], d[1]) and \
                            val[0] // d[1] == val[1] // d[1]:
                        out[s] = (min(lo, val[0] % d[1]), max(hi, val[1] % d[1]))
                        break
    for s in set(a) & set(b):
        if s == '<=':
            continue
        if s.endswith('%'):
            if a[s] == b[s]:
                out[s] = a[s]
            continue
        r = (min(a[s][0], b[s][0]), max(a[s][1], b[s][1]))
        if ta is not a or tb is not b:  # (no tighter than one of them says outright: that much is sure to be provable)
            r = (min(ta[s][0], tb[s][0], max(a[s][0], b[s][0])), max(ta[s][1], tb[s][1], min(a[s][1], b[s][1])))
        if r != FULL:
            out[s] = r
    fa, fb = a.get('<=', ()), b.get('<=', ())
    facts = [f for f in fa if f in fb]
    if not _BOLD[0] and len(facts) < min(len(fa), len(fb)):  # (x <= n - 1 of one path and x <= n - 2 of the other: the weaker holds of both)
        most = {}
        for f in fb:
            most[f.t] = max(f.c, most.get(f.t, f.c))
        for f in _fewer(a).get('<=', ()):
            c = most.get(f.t)
            if c is not None and (c >= f.c or not widen):  # (one that keeps getting weaker round a loop goes)
                g = Aff(min(f.c, c), f.t)
                if g not in facts:
                    facts.append(g)
    if _BOLD[0]:  # (and those the one path has and the other makes true some other way)
        facts += [f for f in fa if f not in fb and _le(f, Aff(0), b)] + [f for f in fb if f not in fa and _le(f, Aff(0), a)]
        facts = [f for f in facts if amax(f, out) > 0]
    if facts:
        out['<='] = tuple(facts[:MAX_FACTS])
    return out


def _smaller(env, seen):
    """env, with the remainders by smaller powers of two that a remainder in it settles the range of
    (n mod 16 in 1..3: so is n mod 4), of those in seen: the ones some path of the function has named.
    A path that tests the smaller one is then seen for what it is. (All of them would crowd the state.)"""
    out = None
    for y, val in env.items():
        d = derived(y) if y != '<=' and not y.endswith('%') else None
        m = d[1] // 2 if d else 0
        while m >= 2:
            x = dsym(d[0], m)
            if x in seen and x not in env and val[0] // m == val[1] // m:
                out = out or dict(env)
                out.setdefault(x, (val[0] % m, val[1] % m))
            m //= 2
    return out or env


def _split(a, b):
    """Symbols the two paths know to be in different residue classes: [(sym, modulus)]."""
    return [(s[:-1], a[s][0]) for s in a if s.endswith('%') and s in b and a[s] != b[s] and a[s][0] == b[s][0]]


def _bases(e):
    """The symbols e is made of, those inside its remainders included."""
    out = set()
    for x, _ in e.t:
        d = derived(x) or quotient(x)
        out |= _bases(d[0]) if d else {x}
    return out


def _bound(old, new, eo, en, ej, mode, pool, upper, g=0, an=None):
    """A bound covering old (under env eo) and new (under env en)."""
    def le(a, b, env):  # the bound a is at least as tight as b
        return b is None or a is not None and (_le(a, b, env) if upper else _le(b, a, env))
    if _BOLD[0] and old is not None and new is not None:  # each side as its own path pins it down, if it covers the
        for a, b, ea, eb in ((old, new, eo, en), (new, old, en, eo)):  # other too: n - n mod 2 is n - 1
            k = a.subst(_known(ea))                                      # where n is odd, and says more joined
            if k != a and k.t and le(b, k, eb):
                return k
    def smaller(bound):
        # One bound covers the other path too, but only through a remainder that path does not pin
        # down (n - n mod 4 for i + 1, where n mod 4 may be 0 there): what the code compares against
        # may cover both and be the smaller.
        if _BOLD[0] and upper and mode == 'join' and old is not None and new is not None and old.t and new.t:
            mine = _bases(old) | _bases(new)
            ok = [c for cands in pool[:2] for c in cands if c.t and _bases(c) <= mine and amax(c, ej) < amax(bound, ej)
                  and le(old, c, eo) and le(new, c, en)]
            if ok:
                return min(ok, key=lambda c: (amax(c, ej), len(c.t), abs(c.c), repr(c)))
        return bound
    if le(new, old, en):
        return smaller(old)
    if mode == 'widen' and upper and g and old is not None and new is not None:
        # A loop counted in steps of g against a bound made of several symbols
        # (e.g. n - n mod 8): the exit test removes the last value, but only once
        # the invariant is in place. Guess one step below what was seen.
        # (not the variable's own value plus a constant: that is no bound)
        # (a candidate off the steps the variable takes, rounded down to one of them: a bound in between
        # would have to move with every step)
        off = [(c, residue(c - an, g, eo)) for c in pool[0]] if an is not None else []
        cands = set(pool[0]) | {c + (-r) for c, r in off if r}
        ok = [c for c in cands if len(c.t) > 1 and (c - old).t and (c - new).t and le(old, c, eo) and le(new, c + g, en)]
        if not ok and _BOLD[0] and g > 1 and an is not None and len(pool) > 1:
            # (the way back to the head may end in a test of something else: then what the tests before it
            # compared against, of the scaled kind only)
            ok = [(c, residue(c - an, g, eo)) for c in pool[1] if len(c.t) == 1 and abs(c.t[0][1]) == g]
            ok = [c + (-r) for c, r in ok if r is not None]
            ok = [c for c in ok if (c - old).t and (c - new).t and le(old, c, eo) and le(new, c + g, en)]
        if ok:
            return min(ok, key=lambda c: (amax(c, ej), repr(c)))
    if mode == 'split' and old is not None and new is not None:
        # The paths differ in a parity fact, typically a peeled loop iteration:
        # a bound relative to what the code compares against may hold on both.
        # (bounds that are just the variable's own value plus a constant say nothing)
        ok = [c for c in pool[0] if (c - old).t and (c - new).t and le(old, c, eo) and le(new, c, en)]
        if ok:
            return min(ok, key=(lambda c: (amax(c, ej), repr(c))) if upper else (lambda c: (-amin(c, ej), repr(c))))
    if mode in ('join', 'split'):
        if _BOLD[0] and upper and mode == 'join' and old is not None and new is not None and not old.t and not new.t \
                and old.c != new.c:
            # Two numbers, each on a path that the test just made has told something else (0 where n >= 1,
            # 1 where n >= 2): what that test compares against may bound both, and says more than their hull
            # does once the paths are one (a loop entered in its middle counts on it).
            ok = [c for c in pool[0] if c.t and le(old, c, eo) and le(new, c, en) and not leq(c, Aff(max(old.c, new.c)), ej)]
            if ok:
                return min(ok, key=lambda c: (amax(c, ej), len(c.t), abs(c.c), repr(c)))
        if le(old, new, eo):
            return smaller(new)
        if mode == 'join' and old is not None and new is not None and \
                (old.subst(_known(eo)).t or new.subst(_known(en)).t):  # (two numbers: their hull is exact)
            # Two relational bounds, neither of which covers the other path: what the code compares
            # against may cover both (n, for i = 1 when n = 1 and i = n - n mod 2 otherwise).
            # (made of the symbols the two bounds are made of: one that holds only because some other
            # symbol happens to be fixed on this path, an earlier loop's length say, is no relation)
            mine = _bases(old) | _bases(new)
            ok = [c for cands in pool[:2] for c in cands if c.t and _bases(c) <= mine and le(old, c, eo) and le(new, c, en)]
            if ok:
                return min(ok, key=(lambda c: (amax(c, ej), repr(c))) if upper else (lambda c: (-amin(c, ej), repr(c))))
        if not upper and min(amin(old, eo), amin(new, en)) < 0:  # (the facts may say what the ranges alone do not)
            for c in (Aff(1), Aff(0)):
                if le(old, c, eo) and le(new, c, en):
                    return c
        return Aff(max(amax(old, eo), amax(new, en)) if upper else min(amin(old, eo), amin(new, en)))
    if mode == 'widen' and old is not None and new is not None:
        ok = []
        for cands in pool:  # pools in priority order; the first with a valid candidate wins
            ok = [c for c in cands if le(old, c, eo) and le(new, c, en)]
            if ok:
                break
        if ok:
            # (the candidates come from sets: a last key that orders them all, so that the choice
            # does not depend on the order the set happens to give them in)
            key = (lambda c: (amax(c, ej), len(c.t), abs(c.c), repr(c))) if upper else \
                  (lambda c: (-amin(c, ej), len(c.t), abs(c.c), repr(c)))
            return min(ok, key=key)
    return None


def _pinned(eo, en):
    """Symbols with a known but different value on the two paths: [(sym, value_old, value_new)]."""
    return [(s, eo[s][0], en[s][0]) for s in eo
            if s in en and s != '<=' and not s.endswith('%')
            and eo[s][0] == eo[s][1] and en[s][0] == en[s][1] and eo[s] != en[s]]


def _known(env):
    """Symbols with a single possible value on this path, as a substitution."""
    return {x: Aff(val[0]) for x, val in env.items() if x != '<=' and not x.endswith('%') and val[0] == val[1]}


def _join_val(a, b, eo, en, ej, mode, pool, unify=False):
    if a == b:
        return a
    r = meet_reg(a.reg, b.reg)
    if r is False:
        return TOP
    a, b = Val(r, a.iv), Val(r, b.iv)
    x, y = a.iv, b.iv
    if unify and x.st == 0 and y.st == 0:
        # Two expressions, one of which also gives the other path's value once the
        # symbols that path has pinned down are filled in: it describes both.
        if (y.lo - x.lo).subst(_known(eo)) == Aff(0) or (leq(y.lo, x.lo, eo) and leq(x.lo, y.lo, eo)):
            return b
        if (x.lo - y.lo).subst(_known(en)) == Aff(0) or (leq(y.lo, x.lo, en) and leq(x.lo, y.lo, en)):
            return a
    if a.reg is None and x.st == 0 and y.st == 0 and not x.lo.t and not y.lo.t:
        # Two different constants that each equal the same symbol on their path
        # (a count chosen by a chain of tests on that symbol): the value is the symbol.
        for sym, vo, vn in _pinned(eo, en):
            if (vo, vn) == (x.lo.c, y.lo.c):
                return Val(a.reg, exact(Aff.of(0, {sym: 1})))
    if x.st == 0 and y.st == 0 and not (y.lo - x.lo).t:
        # Two exact values a number apart, on paths that a remainder tells apart (p where the first turn was
        # skipped, p - 8 where it was taken): a multiple of that remainder is the difference.
        for sym, vo, vn in _pinned(eo, en):
            d = (y.lo - x.lo).c
            if derived(sym) and d % (vn - vo) == 0:
                return Val(a.reg, exact(x.lo + Aff.of(-(d // (vn - vo)) * vo, {sym: d // (vn - vo)})))
    g = 0
    if x.st != 1 and y.st != 1 and not (x.an - y.an).t:
        g = gcd(x.st, y.st, abs((x.an - y.an).c))
    lo = _bound(x.lo, y.lo, eo, en, ej, mode, pool, False)
    hi = _bound(x.hi, y.hi, eo, en, ej, mode, pool, True, g, x.an)
    # stride: both sides agree with a common anchor modulo st
    st, an = gcd(x.st, y.st), x.an
    if x.st == 1 or y.st == 1:
        st = 1
    else:
        d = x.an - y.an
        if not d.t:
            st = gcd(st, abs(d.c))
        elif st == 0 and _BOLD[0]:  # two exact values: in steps of whatever power of two their difference is a multiple of
            st = next((g for g in (64, 32, 16, 8, 4, 2) if divisible(d, g, eo) and divisible(d, g, en)), 1)
        elif not (st and divisible(d, st, en)):
            st = 1
    g = max(st, 1) if x.st != 1 and y.st != 1 else 0
    for sym, m in (_split(eo, en) if g else ()):
        # e.g. offset 0 when n is even, 1 when n is odd: offset == n (mod 2)
        for cand in (Aff.of(0, {sym: g}), Aff.of(0, {sym: -g}), x.an + Aff.of(0, {sym: g})):
            if x.st % (g * m) == 0 and y.st % (g * m) == 0 and \
               divisible(x.an - cand, g * m, eo) and divisible(y.an - cand, g * m, en):
                st, an = g * m, cand
                break
    for sym, vo, vn in (_pinned(eo, en) if x.st != 1 and y.st != 1 else ()):
        # e.g. offset p when a tested bit is clear, p + 8 when it is set: offset == p + (that bit's symbol)
        d = derived(sym)
        cand = x.an + (-vo) + Aff.of(0, {sym: 1})
        if d and x.st % d[1] == 0 and y.st % d[1] == 0 and cand == y.an + (-vn) + Aff.of(0, {sym: 1}):
            st, an = d[1], cand
            break
    return Val(a.reg, iv(lo, hi, st, an if st > 1 else None))


def _bools(st, regs=None):
    """The condition bytes of st that an invariant may state, rebuilt on regs (st's own by default)."""
    regs = regs or st.regs
    out = {}
    for r in st.bools:
        f = bool_fact(st, r)
        if f is not None:
            out[r] = (f[0], (f[1], f[2], regs[f[2]], None, ZERO, 'cmp', None))
    return out


def _join_lane(a, b, ka, kb):
    """Of two lanes the one that the other is too, with what its path has pinned down (ka, kb) filled in."""
    if a == b or a is None or b is None or a[0] != 'e' or b[0] != 'e' or a[2] != b[2]:
        return a if a == b else None
    d = a[1] - b[1]
    if not a[1].t and not b[1].t:  # (two numbers that a symbol is, the one here and the other there)
        for x, e in ka.items():
            if e == a[1] and kb.get(x) == b[1]:
                return ('e', Aff(0, ((x, 1),)), a[2])
    return a if d.subst(kb) == Aff(0) else b if d.subst(ka) == Aff(0) else None


def join(old, new, mode, pool, unify=False):
    ej = _join_env(old.env, new.env, mode == 'widen')
    if mode == 'join' and (_split(old.env, new.env) or _pinned(old.env, new.env)):
        mode = 'split'
    regs = [_join_val(a, b, old.env, new.env, ej, mode, pool, unify) for a, b in zip(old.regs, new.regs)]
    stack = {}
    for off, (size, v) in old.stack.items():
        o = new.stack.get(off)
        if o is not None and o[0] == size:
            stack[off] = (size, _join_val(v, o[1], old.env, new.env, ej, mode, pool, unify))
    bools = {r: b for r, b in _bools(old, regs).items() if bool_fact(new, r) == bool_fact(old, r)}  # (where both agree)
    return State(regs, stack, ej, bools=bools)  # (the vector lanes are joined apart: see lanes_at)


_SCALES = (1, -1, 2, 4, 8, 16, 32, 64, -2, -4, -8, -16, -32, -64)


def _lanes(st, gone=()):
    """The lanes of st an invariant may state: expressions, but not of the loop symbols in gone (nor of
    the analyzer's own probe symbols)."""
    keep = lambda t: t is not None and t[0] == 'e' and not any('qq' in x or set(loop_syms(x)) & set(gone) for x, _ in t[1].t)
    out = {r: tuple(t if keep(t) else None for t in ls) for r, ls in st.lanes.items()}
    return {r: ls for r, ls in out.items() if any(ls)}


def _same(a, b):
    return a.regs == b.regs and a.stack == b.stack and a.env == b.env and a.lanes == b.lanes and \
        {r: bool_fact(a, r) for r in a.bools} == {r: bool_fact(b, r) for r in b.bools}


def _key(st):
    """All that a walk from st depends on."""
    return (tuple(st.regs), st.flags, *(tuple(d.items()) for d in (st.stack, st.env, st.bools, st.copies, st.quot, st.table, st.mem,
                                                                   st.vec, st.lanes, st.small)))


def _loopy(x):
    """Does symbol x involve a loop symbol (or one of the analyzer's own probe symbols)?"""
    return x in LOOP_SYMS or 'qq' in x or (x.startswith(('mod', 'div')) and any(v in x for v in LOOP_SYMS))


def _solve(st, depth=0, syms=LOOP_SYMS):
    """Use what the path has found a loop symbol equal to (typically at a loop exit) to remove it."""
    for f in st.env.get('<=', ()) if depth < 4 else ():
        for x, q in sorted(f.t, key=lambda t: -abs(t[1])):  # (16*v3 = v2 - 16: v3 goes, and v2 stays a name)
            if x in syms and not any(y != x and x in loop_syms(y) for y, _ in f.t) and leq(Aff(0), f, st.env):  # f <= 0 and f >= 0: f is zero
                # (not by a fact that speaks of a remainder of x too: that would outlive x, and say nothing then)
                def drop(e):  # subtract the multiple of f that cancels x
                    k = dict(e.t).get(x, 0) if e is not None else 0
                    return e - f.scale(k // q) if k and k % q == 0 else e
                env = {y: val for y, val in st.env.items() if y != '<='}
                for g in st.env['<=']:
                    g = drop(g)
                    if not leq(g, Aff(0), env) and g != f and g != -f:
                        env = add_fact(env, g)
                fix = lambda v: Val(v.reg, iv(drop(v.iv.lo), drop(v.iv.hi), v.iv.st, v.iv.an))
                new = State([fix(v) for v in st.regs], {o: (size, fix(v)) for o, (size, v) in st.stack.items()}, env)
                if any(x in dict(e.t) for v in new.regs for e in (v.iv.lo, v.iv.hi) if e is not None):
                    env = add_fact(add_fact(env, f), -f)  # still needed
                    new = State(new.regs, new.stack, env)
                    if new.regs == st.regs:
                        continue
                return _solve(new, depth + 1, syms)
    return st


def _project(st, syms):
    """Past the end of a loop its symbol means nothing: replace it by the bounds the path has for it.

    E.g. a pointer at p + 8*v0 - 8*v1 with 0 <= v1 <= v0 becomes one in [p, p + 8*v0], in steps of 8.
    """
    # A remainder of a loop symbol that the path knows the value of is that value (n - (n - v0) mod 2,
    # where (n - v0) mod 2 = 1, is n - 1); one it does not know cannot outlive the symbol.
    sub = {y: e for y, e in _known(st.env).items() if derived(y) and loop_syms(y) & set(syms)}
    if sub:
        st = State([val_subst(v, sub) for v in st.regs], {o: (size, val_subst(v, sub)) for o, (size, v) in st.stack.items()},
                   st.env)
    dangling = lambda y: (derived(y) or quotient(y)) and loop_syms(y) & set(syms)
    inside = lambda e: e is not None and any(dangling(y) for y, _ in e.t)

    def bound(e, upper):  # such a remainder replaced by the end of its range that keeps e a bound
        if not inside(e):
            return e
        out = Aff(e.c)
        for y, k in e.t:
            r = srange(y, st.env)
            out = out + (Aff(k * (r[1] if (k > 0) == upper else r[0])) if dangling(y) else Aff(0, ((y, k),)))
        return out
    cut = lambda v: v if not (inside(v.iv.lo) or inside(v.iv.hi) or inside(v.iv.an)) else \
        Val(v.reg, iv(bound(v.iv.lo, False), bound(v.iv.hi, True)))
    st = State([cut(v) for v in st.regs], {o: (size, cut(v)) for o, (size, v) in st.stack.items()}, st.env)
    for x in syms:
        used = lambda e: e is not None and x in dict(e.t)
        if not any(used(e) for v in list(st.regs) + [v for _, v in st.stack.values()] for e in (v.iv.lo, v.iv.hi)):
            continue
        one = Aff.of(0, {x: 1})
        r = srange(x, st.env)
        los, his = [Aff(r[0])] if r[0] > FULL[0] else [], [Aff(r[1])] if r[1] < FULL[1] else []
        for f in st.env.get('<=', ()):
            q = dict(f.t).get(x)
            if q in (1, -1) and not any(y in syms for y, _ in (f - one.scale(q)).t):
                (his if q == 1 else los).insert(0, -(f - one) if q == 1 else f + one)

        def end(e, upper):  # the bound e with x replaced by whichever of its bounds makes e extreme
            if not used(e):
                return e
            k = dict(e.t)[x]
            pick = his if (k > 0) == upper else los
            if not pick:  # (a fact may bound a multiple of x: 16*x <= n - 16)
                for f in st.env.get('<=', ()):
                    q = dict(f.t).get(x)
                    if q and k % q == 0 and (k // q > 0) == upper and not any(y in syms and y != x for y, _ in f.t):
                        return e - f.scale(k // q)
            return e.subst({x: pick[0]}) if pick else None

        def fix(v):
            i = v.iv
            if not (used(i.lo) or used(i.hi) or used(i.an)):
                return v
            if i.st == 0:  # rest + k*x: between the two ends, in steps of k
                k = dict(i.lo.t)[x]
                return Val(v.reg, iv(end(i.lo, False), end(i.hi, True), abs(k), i.lo - one.scale(k)))
            return Val(v.reg, iv(end(i.lo, False), end(i.hi, True)) if used(i.an) else
                       iv(end(i.lo, False), end(i.hi, True), i.st, i.an))
        env = {y: val for y, val in st.env.items() if y not in (x, '<=')}
        for f in st.env.get('<=', ()):
            if not used(f):
                env = add_fact(env, f)
        st = State([fix(v) for v in st.regs], {o: (size, fix(v)) for o, (size, v) in st.stack.items()}, env)
    return st


def _defs(st, given=None):
    """Defining registers for the loop symbols of st: {symbol: register}, extending the given ones.

    A register can define a symbol if its value is exact and every other loop symbol in
    it is already defined.
    """
    defs = dict(given or {})
    while True:
        best = {}
        for r, v in enumerate(st.regs):
            if v.iv.st == 0 and r != RSP and r not in defs.values():
                loopy = [(x, k) for x, k in v.iv.lo.t if _loopy(x)]
                vs = [(x, k) for x, k in loopy if not (loop_syms(x) and loop_syms(x) <= set(defs))]
                # (fewest other symbols first: a definition that rests on nothing cannot be circular)
                rank = (len(loopy), abs(vs[0][1])) if vs else None
                if len(vs) == 1 and vs[0][0] in LOOP_SYMS and rank < best.get(vs[0][0], (rank, None, (99,)))[2]:
                    best[vs[0][0]] = (r, vs[0][1], rank)
        if not best:
            return defs
        x = min(best, key=lambda x: best[x][2])
        defs[x] = best[x][0]


def _scrub(st, defs=None):
    """(state, defs) fit for a certificate: every loop symbol left in it has a defining register."""
    if defs is None:
        defs = _defs(st)
    fine = lambda x: not _loopy(x) or ('qq' not in x and loop_syms(x) <= set(defs))
    bad = lambda e: e is not None and any(not fine(x) for x, _ in e.t)
    env = {x: val for x, val in st.env.items() if x == '<=' or fine(x.rstrip('%'))}
    if '<=' in env:
        env['<='] = tuple(f for f in env['<='] if not bad(f))
        if not env['<=']:
            del env['<=']

    def fix(v):
        i = v.iv
        if not (bad(i.lo) or bad(i.hi) or bad(i.an)):
            return v
        lo = None if i.lo is None else Aff(amin(i.lo, st.env)) if bad(i.lo) else i.lo
        hi = None if i.hi is None else Aff(amax(i.hi, st.env)) if bad(i.hi) else i.hi
        return Val(v.reg, iv(lo, hi) if bad(i.an) or i.st == 0 else iv(lo, hi, i.st, i.an))
    return State([fix(v) for v in st.regs], {o: (size, fix(v)) for o, (size, v) in st.stack.items()}, env), defs


def state_to_json(st, defs=None, init=None, bools=None, lanes=None):
    """init: the entry state; a register as it was there goes unsaid (and an unknown one is null).
    bools: condition bytes to state ({register: (condition, (width, tested register, ...))})."""
    regs = {}
    for i, v in enumerate(st.regs):
        if init is None or v != init.regs[i]:
            regs[REGS[i]] = None if is_top(v) else val_to_json(v)
    j = {'regs': regs}
    if bools:
        j['bools'] = {REGS[r]: [CC[cc], REGS[f[1]], f[0]] for r, (cc, f) in sorted(bools.items())}
    if defs:
        j['def'] = {x: REGS[r] for x, r in sorted(defs.items())}
    if st.stack:
        j['stack'] = {str(o): [s, val_to_json(v)] for o, (s, v) in sorted(st.stack.items())}
    if st.env:
        j['env'] = {s: [f.to_json() for f in r] if s == '<=' else list(r) for s, r in sorted(st.env.items())}
    if lanes:
        j['lanes'] = {'ymm%d' % r: [t and [t[1].to_json(), t[2]] for t in ls] for r, ls in sorted(lanes.items())}
    return j


def _accepted(fn, contract, callees, cert):
    from .verifier import verify_function, Reject
    quick, REFUTE[0] = REFUTE[0], None
    try:
        verify_function(fn, contract, callees, cert)
        return True
    except Reject:
        return False
    finally:
        REFUTE[0] = quick


def _lockstep(rets, probe, cand):
    """{register: multiple} for the registers that change by different amounts from turn to turn, but always by
    these multiples of what one of them, with 1, changes by (a turn that goes through an inner loop which
    counts on with the same counters). Empty if there are no two such."""
    ds = {}
    for r in cand:
        if all(s.regs[r].iv.st == 0 and s.regs[r].reg == probe.regs[r].reg for s in rets):
            d = [s.regs[r].iv.lo - probe.regs[r].iv.lo for s in rets]
            if any(e != Aff(0) for e in d) and not any('qq' in x for e in d for x, _ in e.t):
                ds[r] = d
    best = {}
    for c in ds:
        found = {r: next((k for k in _SCALES if all(e == f.scale(k) for e, f in zip(ds[r], ds[c]))), None) for r in ds}
        found = {r: k for r, k in found.items() if k is not None}
        if len(found) > max(1, len(best)):
            best = found
    return best


def _propose(sym, base, body, incoming, around, spare=None, own=False):
    """A stronger invariant for a loop head: (state, {sym: defining register}) or None.

    Registers that change by the same constant on every path round the loop are
    induction variables. One of them defines the loop symbol (an iteration count
    where the loop has a single way in); the others become functions of it.
    own: the symbol is the value of its register, not a count from where that starts.
    """
    entries = [s for p, s in incoming if p not in body]
    if not entries:
        return None
    cand = [r for r in range(16) if r != RSP and base.regs[r].iv.st != 0
            and all(e.regs[r].iv.st == 0 and e.regs[r].reg == entries[0].regs[r].reg for e in entries)]
    probe = base.copy()
    for r in cand:
        probe.regs[r] = Val(entries[0].regs[r].reg, exact(Aff.of(0, {'qq' + sym + REGS[r]: 1})))
        # (a modest range, so that an unsigned comparison does not blur the value)
        probe.env = dict(probe.env, **{'qq' + sym + REGS[r]: (0, 1 << 40)})
    probe.flags = None
    # (and the words of the vector registers: a count kept there steps like one in a register)
    words = [(r, k) for r in entries[0].lanes for k in range(4)
             if all(e.lanes.get(r, (None,) * 4)[k] is not None and e.lanes[r][k][0] == 'e' and not e.lanes[r][k][2] for e in entries)]
    for r, k in words:
        ls = list(probe.lanes.get(r, (None,) * 4))
        ls[k] = ('e', Aff.of(0, {'qq%slane%dq%d' % (sym, r, k): 1}), False)
        probe.lanes[r] = tuple(ls)
    rets = around(probe, body)
    if not rets:
        return None
    steps = {}
    for r in cand:
        ds = set()
        for s in rets:
            d = s.regs[r].iv.lo - probe.regs[r].iv.lo if s.regs[r].iv.st == 0 and s.regs[r].reg == probe.regs[r].reg \
                else None
            ds.add(d.c if d is not None and not d.t else None)
        if len(ds) == 1 and None not in ds and 0 not in ds:
            steps[r] = ds.pop()
    if not steps:  # (the amounts speak of the inner loops' symbols, so those are kept from here on)
        steps = _lockstep(around(probe, body, raw=True) or [], probe, cand)
        if not steps:
            return None
        own = True
        plain, around = around, lambda st, body, cmps=None: plain(st, body, cmps, raw=True)
    c = min(steps, key=lambda r: (abs(steps[r]), r))
    def known(e):  # symbols with a single possible value on that path, replaced by it
        return {x: Aff(val[0]) for x, val in e.env.items() if x != '<=' and not x.endswith('%') and val[0] == val[1]}
    first = [e.regs[c].iv.lo for e in entries]
    v = Aff.of(0, {sym: 1})
    x = base.regs[c].iv
    outer = LOOP_SYMS[:LOOP_SYMS.index(sym)]  # (the symbols of the loops around this one)
    counts = False
    if own:
        an, k = Aff(0), 1
    elif all((e - first[0]).divisible(abs(steps[c])) for e in first) and \
            all(z in outer for e in first for y, _ in e.t for z in loop_syms(y)):
        counts = True
        an, k = first[0], steps[c]  # the loop symbol counts iterations (from a start that is known here: not
        #                             one stated through a symbol of the code before, which means nothing inside)
    elif x.st > 1 and steps[c] % x.st == 0 and all((f - x.an).subst(known(e)).divisible(x.st)
                                                   for e, f in zip(entries, first)):
        an, k = x.an, x.st * (1 if steps[c] > 0 else -1)  # ... or steps from the register's known anchor
    else:
        an, k = Aff(0), 1           # ... or is the register's own value
    turns = [(f - an).subst(known(e)) for e, f in zip(entries, first)]
    turns = [Aff(t.c // k, tuple((x, q // k) for x, q in t.t)) for t in turns]
    # (what the state says of the symbol so far is of an earlier loop that had the name: here it starts anew)
    stale = [s for s in (sym, spare) if s is not None]
    old = lambda x: any(s in loop_syms(x) for s in stale)
    st, env = base.copy(), {x: val for x, val in base.env.items() if x == '<=' or not old(x.rstrip('%'))}
    if '<=' in env:
        env['<='] = tuple(f for f in env['<='] if not any(old(x) for x, _ in f.t))
        if not env['<=']:
            del env['<=']
    if k != 1 and all(not t.t and t.c == 0 for t in turns):
        env[sym] = (0, FULL[1])

    hints = set()

    def bounds(val, e):  # the plain analysis may have guessed: these are candidates, like the rest
        hints.update(([val.iv.lo - e] if val.iv.lo is not None else []) + ([e - val.iv.hi] if val.iv.hi is not None else []))
    for r in sorted(steps, key=lambda r: r != c):
        if (steps[r] * k) % steps[c]:
            continue
        kr = steps[r] * k // steps[c]
        rest = {(e.regs[r].iv.lo - t.scale(kr)) if r != c else an for e, t in zip(entries, turns)}
        if len(rest) != 1 or any(x.startswith('mod') and _loopy(x) for x, _ in next(iter(rest)).t):
            if r == c:
                return None
            continue
        e = rest.pop() + v.scale(kr)
        if not is_top(base.regs[r]) and base.regs[r].reg == entries[0].regs[r].reg:
            bounds(base.regs[r], e)  # what the plain analysis knew about this register
        st.regs[r] = Val(entries[0].regs[r].reg, exact(e))
    # Registers that do not step evenly may still do so modulo a power of two (a counter
    # kept in a byte and masked, say): then they are known modulo that, relative to the symbol.
    q = steps[c] // k  # what one turn adds to the loop symbol
    for r in cand:
        if r in steps or entries[0].regs[r].reg is not None:
            continue
        for m in (16, 8, 4, 2):
            if q % m not in (1, m - 1):
                continue
            ds = set()
            for s in rets:
                i = s.regs[r].iv
                ds.add(residue((i.lo if i.st == 0 else i.an) - probe.regs[r].iv.lo, m, s.env)
                       if s.regs[r].reg is None and (i.st == 0 or i.st % m == 0) else None)
            d = ds.pop() if len(ds) == 1 else None
            rest = [e.regs[r].iv.lo - t.scale(d * q) for e, t in zip(entries, turns)] if d else []
            if rest and all(residue(x - rest[0], m, e.env) == 0 for x, e in zip(rest, entries)):
                st.regs[r] = Val(None, iv(None, None, m, rest[0] + v.scale(d * q)))
                break
    moving, changes = {}, {}
    for r, k in words:
        ds = {t[1] - probe.lanes[r][k][1] if t is not None and t[0] == 'e' and not t[2] else None
              for t in (s.lanes.get(r, (None,) * 4)[k] for s in rets)}
        changes[r, k] = ds.pop() if len(ds) == 1 else None
    same = {probe.lanes[r][k][1].t[0][0]: entries[0].lanes[r][k][1] for (r, k), d in changes.items()  # (the step itself)
            if d == Aff(0) and all(e.lanes[r][k] == entries[0].lanes[r][k] for e in entries)}
    for (r, k), d in changes.items():
        d = d and d.subst(same)
        if d is None or d.t or not d.c or d.c % q:
            continue
        rest = [e.lanes[r][k][1] - t.scale(d.c // q) for e, t in zip(entries, turns)]
        if all(x == rest[0] for x in rest) and not any('qq' in x or old(x) for x, _ in rest[0].t):
            moving.setdefault(r, [None] * 4)[k] = ('e', rest[0] + v.scale(d.c // q), False)
    # A register that no turn changes but that is not one value on the way in (a bound a cmov chose,
    # say) is a symbol of its own, spare, defined by it, with the range and bounds every way in gives.
    given = {sym: c}
    if spare is not None:
        for r in cand:
            if r in steps or not all(s.regs[r].iv.st == 0 and s.regs[r].reg == probe.regs[r].reg and
                                     s.regs[r].iv.lo == probe.regs[r].iv.lo for s in rets):
                continue
            w = Aff.of(0, {spare: 1})
            st.regs[r] = Val(entries[0].regs[r].reg, exact(w))
            env[spare] = (min(amin(e.regs[r].iv.lo, e.env) for e in entries), max(amax(e.regs[r].iv.lo, e.env) for e in entries))
            b = base.regs[r].iv
            fs = ([b.lo - w] if b.lo is not None and b.lo.t else []) + ([w - b.hi] if b.hi is not None and b.hi.t else [])
            fs += [f for e in entries for f in (w - e.regs[r].iv.lo, e.regs[r].iv.lo - w)]  # (each way in's own value)
            for f in sorted(set(fs), key=repr):
                if f.t and not any(_loopy(x) for x, _ in f.t if x != spare) and \
                        all(leq(f.subst({spare: e.regs[r].iv.lo}), Aff(0), e.env) for e in entries):
                    env = add_fact(env, f)
            given[spare] = r
            break
    st.env = env
    defs = _defs(st, given)  # symbols of enclosing loops need a definition here too
    if counts and any(z not in defs for r in steps if st.regs[r].iv.st == 0 for x, _ in st.regs[r].iv.lo.t for z in loop_syms(x)):
        # (counted from a start no register here has any more: the register's own value will have to do)
        return _propose(sym, base, body, incoming, around, spare, True)

    # Inequalities between the loop symbol and the rest: guess them from the comparisons
    # that guard the way back to the head, keep those that hold on entry and are preserved.
    def holds(f, x, pin):
        sub = _instantiate(x, pin, defs)
        return sub is not None and leq(f.subst(sub), Aff(0), x.env)

    def with_facts(facts):
        e = st.env
        for f in facts:
            if not leq(f, Aff(0), e):
                e = constrain_le0(f, e) or e
        return State(st.regs, st.stack, e)
    def harvest(start):
        cmps, shifts, out = [], {0}, set()
        for x in around(start, body, cmps) or ():
            sub = _instantiate(x, start, defs)
            if sub is not None and not (sub[sym] - v).t:
                shifts.add((sub[sym] - v).c)  # a comparison may speak about the previous turn
        for a, b in cmps:
            if a.iv.st == 0 and b.iv.st == 0 and a.reg == b.reg:
                for back in shifts:
                    e = (a.iv.lo - b.iv.lo).subst({sym: v - back})
                    out |= {f + d for f in (e, -e) for d in {0, 1} | {abs(q) for q in steps.values()}}
        return out
    cands = hints | harvest(st)
    # A counter kept within a 32-bit type: its comparisons are exact only once it is known to
    # stay in that range. Guess so, and look at the comparisons again in that light.
    # (or one below it: then the next value still fits, where the count is an address's offset)
    typed = {v - c for c in ((1 << 31) - 1, (1 << 32) - 1, (1 << 32) - 2)}
    typed = {f for f in typed if all(holds(f, e, st) for e in entries)}
    if typed:
        cands |= typed | harvest(with_facts(typed | {-v}))
    # A test that compares two values moving in opposite directions (i < n-1-i) speaks
    # of 2*sym; what survives every turn may be the weaker bound with sym once (i <= n).
    for f in list(cands):
        k = dict(f.t).get(sym, 0)
        if abs(k) > 1:
            g = f - v.scale(k) + v.scale(1 if k > 0 else -1)
            cands |= {g + d for d in (-2, -1, 0, 1)}
    cands = {f for f in cands if sym in dict(f.t) and all(x in defs or x not in LOOP_SYMS for x, _ in f.t)
             and all(holds(f, e, st) for e in entries)}
    pin = State(st.regs, st.stack, st.env)
    while cands:
        pin = with_facts(sorted(cands, key=lambda f: (-f.c, repr(f))))
        rets = around(pin, body)
        keep = {f for f in cands if rets is not None and all(holds(f, x, pin) for x in rets)}
        if keep == cands:
            break
        cands, pin = keep, State(st.regs, st.stack, st.env)

    # Registers that do not step evenly but have no bound yet (a count of the elements
    # kept so far, say): try bounding them by an induction variable.
    exprs = sorted({pin.regs[r].iv.lo for r in steps if pin.regs[r].iv.st == 0}, key=repr)
    for r in cand:
        val = pin.regs[r]
        if r in steps or val.reg is not None or is_top(val) or val.iv.st != 1:
            continue
        for upper in (True, False):
            if (val.iv.hi if upper else val.iv.lo) is not None:
                continue
            for b in [e + d for d in ((-1, 0, 1) if upper else (1, 0, -1)) for e in exprs]:
                def covers(x, trial):
                    sub, have = _instantiate(x, trial, defs), x.regs[r]
                    got = have.iv.hi if upper else have.iv.lo
                    return sub is not None and have.reg is None and got is not None and \
                        (leq(got, b.subst(sub), x.env) if upper else leq(b.subst(sub), got, x.env))
                trial = pin.copy()
                trial.regs[r] = Val(None, iv(val.iv.lo, b) if upper else iv(b, val.iv.hi))
                trial.flags = None
                rets = around(trial, body)
                if rets is not None and all(covers(x, trial) for x in entries + rets):
                    pin, val = State(trial.regs, trial.stack, trial.env), trial.regs[r]
                    break
    pin.lanes = {r: tuple(ls) for r, ls in moving.items()}
    return pin, defs


SHORT, LONG = 5000, 300000  # the work a try at relating several counters may take: before the bolder joins, and after


def by_turns(fn, contract, callees, extra):
    """A certificate with a case for each turn of the first loop, if that one is sure to end soon, or None."""
    from .relations import counted
    turns = counted(fn, contract, callees, extra, _HELPERS)
    if turns:
        try:
            cert, notes = analyze(fn, contract, callees, extra=extra, bold=True, cases=turns)
        except _Budget:
            return None
        if notes.get('accepted'):
            return cert, dict(notes, turns=True)
    return None


def related(fn, contract, callees, extra, work):
    """A certificate by relations.py that verifies, with its notes, or None."""
    from .relations import relate
    cert = relate(fn, contract, callees, extra, _HELPERS, work)
    return (cert, {'accepted': True, 'related': True}) if cert is not None and _accepted(fn, contract, callees, cert) else None


def analyze(fn, contract, callees, max_rounds=2000, extra=frozenset(), bold=None, cases=False):
    """Returns (certificate, notes). The certificate may or may not verify.

    extra: jump targets found by running the semantics (through a table), not by reading the code.
    bold: whether the harder-guessing joins are on (None: off; if that is not accepted, several counters
    related to one another; then on, then with cases, then with the turns of a loop as cases, and last the
    counters again, at length).
    cases: keep the ways into a join outside the loops (and the two outcomes of a cmov) apart, as
    cases: the code beyond is analyzed once for each, and a point gets an invariant for each. Given the first
    instructions of loops, the turns of those are the cases."""
    if bold is None:
        cert, notes = analyze(fn, contract, callees, max_rounds, extra, False)
        if notes.get('accepted') or 'error' in notes:
            return cert, notes
        extra = notes.get('targets', extra)
        early = related(fn, contract, callees, extra, SHORT)
        if early:
            return early
        cert2, notes2 = analyze(fn, contract, callees, max_rounds, extra, True)
        if notes2.get('accepted'):
            return cert2, dict(notes2, bold=True)
        try:
            cert3, notes3 = analyze(fn, contract, callees, max_rounds, extra, True, True)
        except _Budget:  # (too much work for a guess: counted in instructions stepped, so the same everywhere)
            notes3 = {}
        if notes3.get('accepted'):
            return cert3, dict(notes3, bold=True, cases=True)
        return by_turns(fn, contract, callees, extra) or related(fn, contract, callees, extra, LONG) or (cert, notes)
    _BOLD[0] = bold
    more = 1 if cases in (False, True) else 5  # (the turns of a loop known to come to an end)
    CASE_STEPS[:] = 0, 30000 * more
    queries = [0]

    def refute(d, env):  # (asked once for each new question to the solver: those are counted too)
        queries[0] += 1
        if cases and queries[0] > CASE_QUERIES * more:
            raise _Budget()
        return _refuted(d, env) or _slack(d, env, env.get('<=', ())) > 0 and _pushed(d, env)  # (before the long search)
    if cases:
        _forget()  # (an answer left by earlier work would not be counted, and the outcome would depend on it)
    REFUTE[0] = refute
    try:
        turns = cases is not True and cases or frozenset()
        splits = turns or (_analyze(fn, contract, callees, max_rounds, extra, bold, None) if cases else frozenset())
        cert, notes = _analyze(fn, contract, callees, max_rounds, extra, bold, splits, bool(cases), 31 if turns else None)
    finally:
        REFUTE[0] = None
    if cases:
        notes['steps'] = CASE_STEPS[0]
    notes['accepted'] = notes.get('accepted', False) or _accepted(fn, contract, callees, cert)
    return cert, notes




class _Budget(Exception):
    pass


CASE_QUERIES = 14000  # questions put to the solver by an analysis with cases, at most
CASE_STEPS = [0, 30000]  # instructions stepped by an analysis with cases, and the most it may (set for each)


BIG = 1 << 48   # a node of the analysis is an address plus BIG times the number of its case
MAX_TAGS = 15   # cases beyond the first (the verifier takes 32 invariants at a point: for the turns of a loop)


def _aligns(i):
    """Is i an alignment of the stack pointer (and rsp, -32)? It may split the walk, as a cmov may."""
    return i.mnem == 'and' and i.ops[0][:2] == ('r', RSP)


def _analyze(fn, contract, callees, max_rounds, extra, bold, splits=frozenset(), cased=False, most=None):
    """cased: keep cases apart, at the joins (addresses) in splits and after a cmov.
    splits None: only find those joins."""
    find, splits, most = splits is None, splits or frozenset(), most or MAX_TAGS
    budget = cased
    cased = cased or contract.aligned  # (the two positions of an aligned stack are never one state)
    try:
        cx = Ctx(contract, callees, strict=False, image=fn.image,
                 bounds=[(a + t * BIG, b + t * BIG) for t in range(most + 1 if cased else 1) for a, b in fn.spans])
    except Violation as e:  # the contract does not fit the file: nothing to certify
        return frozenset() if find else ({'points': {}}, {'error': str(e)})
    lo = fn.addr
    inside = lambda va: fn.holds(va % BIG)
    cache, tags = {}, {}  # tags: (case, address, way) -> the case beyond

    def retag(va, way):
        k = (va // BIG, va % BIG, way)
        if k not in tags and len(tags) < most:
            tags[k] = len(tags) + 1
        return tags.get(k, va // BIG)

    def to(va, t):
        """The node a jump (or a fall) from node va to address t leads to."""
        return t + (retag(va, t) if t in splits else va // BIG) * BIG

    def after(va, i):
        """The node after instruction i at node va."""
        return to(va, (va + i.size) % BIG) if cased else va + i.size

    def other(va, i):
        """The node where the second outcome of a split cmov at va goes on."""
        return (va + i.size) % BIG + retag(va, 'cmov') * BIG if budget or _aligns(i) else va + i.size

    def insn(pc):
        if pc not in cache:
            try:
                i = fn.decode(pc % BIG) if inside(pc) else None
            except Unsupported:
                i = None
            if i is not None and cased:  # the same instruction, at this node, jumping to nodes
                j = Insn()
                for k in Insn.__slots__:
                    setattr(j, k, getattr(i, k))
                j.addr = pc
                if j.mnem in ('jmp', 'jcc') and fn.holds(j.target):
                    j.target = to(pc, j.target)
                i = j
            cache[pc] = i
        return cache[pc]

    # pass 1: find jump targets by plain reachability
    targets, todo, seen = set(), [lo], set()
    while todo:
        pc = todo.pop()
        while pc not in seen and insn(pc) is not None:
            seen.add(pc)
            i = insn(pc)
            if i.mnem in ('jmp', 'jcc') and inside(i.target):  # (a jump out is a tail call)
                targets.add(i.target)
                todo.append(i.target)
            if budget and i.mnem == 'cmov' or cased and _aligns(i):
                todo.append(other(pc, i))
            if i.mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                break
            pc = after(pc, i)
            if cased and pc % BIG in splits:  # (a node of its own for each way in)
                targets.add(pc)
    for t in extra:  # (and what is reachable from them)
        targets.add(t)
        todo, pc = [t], None
        while todo:
            pc = todo.pop()
            while pc not in seen and insn(pc) is not None:
                seen.add(pc)
                i = insn(pc)
                if i.mnem in ('jmp', 'jcc') and inside(i.target):
                    targets.add(i.target)
                    todo.append(i.target)
                if i.mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                    break
                pc = after(pc, i)
    points = targets | {lo}

    # loop back edges between certified points, by depth-first search
    def succs(p):
        out, todo = [], [p]
        while todo:
            pc = todo.pop()
            while insn(pc) is not None:
                i = insn(pc)
                if i.mnem in ('jmp', 'jcc') and inside(i.target):
                    out.append(i.target)
                if i.mnem == 'jmp_ind':  # (a jump through a table: any target found that way, to find the loops)
                    out.extend(sorted(extra))
                if budget and i.mnem == 'cmov' or cased and _aligns(i):
                    todo.append(other(pc, i))
                if i.mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                    break
                pc = after(pc, i)
                if pc in points:
                    out.append(pc)
                    break
        return out

    back, state, stack = set(), {lo: 1}, [(lo, iter(succs(lo)))]
    while stack:
        p, it = stack[-1]
        q = next(it, None)
        if q is None:
            state[p] = 2
            stack.pop()
        elif state.get(q) == 1:
            back.add((p, q))
        elif q not in state:
            state[q] = 1
            stack.append((q, iter(succs(q))))

    rev = {}
    for p in points:
        for q in succs(p):
            rev.setdefault(q, []).append(p)
    heads = {q for _, q in back}

    def natural(head):
        """The body of the loop at head: what reaches a jump back to it without passing it."""
        seen, todo = {head}, [p for p, q in back if q == head]
        while todo:
            p = todo.pop()
            if p not in seen:
                seen.add(p)
                todo += rev.get(p, ())
        return seen

    if find:  # the joins outside every loop: their ways in can be told apart for good
        looped = set().union(*(natural(h) for h in heads)) if heads else set()
        return frozenset(q for q, ps in rev.items() if len(set(ps)) > 1 and q not in looped and q != lo)

    walked, summed = {}, {}  # what a walk, or a loop gone through as a summary, came to: asked again for each new proposal

    def flows(start, st):
        """Run from a certified point to the end of its block: [(target, state)], and the last guard seen.
        (As the verifier does, the first cmov splits the walk in two.)"""
        key = start, _key(st)
        out = walked.get(key)
        if out is None:
            out = walked[key] = walk(start, st)
        return [(target, s.copy(), guard) for target, s, guard in out]

    def walk(start, st):
        out, walks = [], [(start, st, ())]
        cx.split = _BOLD[0]  # (the verifier always may: a hull here is weaker, so what it certifies still holds)
        while walks:
            pc, st, guard = walks.pop()
            _walk(pc, st, guard, out, walks)
        return out

    def _walk(pc, st, guard, out, walks):
        while True:
            i = insn(pc)
            if i is None:
                break
            go = []
            if budget:
                CASE_STEPS[0] += 1
                if CASE_STEPS[0] > CASE_STEPS[1]:
                    raise _Budget()
            for target, s in step(i, st, cx):
                if target is None:
                    go.append(s)
                else:
                    out.append((target, s, guard))
            if len(go) == 2:
                q = other(pc, i)
                if q in points:
                    out.append((q, go[1], guard))
                else:
                    walks.append((q, go[1], guard))
            st = go[0] if go else None
            if st is None:
                break
            # Candidate loop bounds come from what the code compares against:
            # immediates and symbolic operands, never the loop variable's own constants.
            f = st.flags
            if i.mnem == 'cmp' and f is not None:
                found = [Aff(o[1]) for o in i.ops if o[0] == 'i']
                found += [e for v in (f[2], f[4]) for e in (v.iv.lo, v.iv.hi) if e is not None and e.t]
                guard = {e + d for e in found for d in DELTAS}
            elif i.mnem not in ('mov', 'lea', 'movzx', 'movsx', 'movsxd', 'nop', 'jcc', 'cmov', 'set'):
                nx = insn(pc + i.size)  # "dec r; jne": the bound is zero
                zero = f is not None and nx is not None and nx.mnem == 'jcc'
                guard = {Aff(d) for d in DELTAS} if zero else ()
            pc = after(pc, i)
            if pc in points:
                out.append((pc, st, guard))
                break

    owner = []  # (loop symbol, the body of its loop)

    def fixpoint(pins, types_first=False):
        inv, work, count, pool = {lo: pins[lo][0] if lo in pins else initial_state(contract)}, [lo], {}, set()
        named = set()  # the remainders some path has named
        came, turns, owed = {}, {}, set()  # the vector lanes each way into a point brought last

        def lanes_at(q, st, back, way, gone=()):
            """The vector lanes every way into q agrees on, each as it was the last time; st came by way."""
            ways, now = came.setdefault(q, {}), (back, _lanes(st, () if back else gone), _known(st.env), st.stack)
            if not back and (way not in ways or ways[way][1:] != now[1:]):
                for w in [w for w in ways if ways[w][0]]:  # (what came round the loop was made of what came in before:
                    del ways[w]                             # it is owed again, if the change does not lead to it)
                    owed.add(w[0])
            elif way in ways and turns.get(q, 0) > 24:  # (no more changes but losses)
                ways[way] = ways[way][:3] + (st.stack,)
                return {r: ls for r, ls in inv[q].lanes.items() if st.lanes.get(r) == ls} if q in inv else {}
            turns[q] = turns.get(q, 0) + 1
            ways[way] = now
            (_, here, known, _), *more = sorted(ways.values(), key=lambda w: w[0])  # (the ways round the loop last)
            for again, lanes, now, _ in more:
                here = {r: tuple(_join_lane(a, b, known, now) for a, b in zip(ls, lanes[r])) for r, ls in here.items() if r in lanes}
                if not again:  # (round the loop comes what came in, under the weaker facts of the invariant)
                    known = {x: e for x, e in known.items() if now.get(x) == e}
            return {r: ls for r, ls in here.items() if any(ls)}

        def slots_at(q):
            """The stack slots every way into q agrees on, if they speak of no loop: a register saved there, say. (The
            invariants a proposal starts from may have lost them to a store whose address it alone bounds.)"""
            first, *more = [w[3] for w in came[q].values()]
            plain = lambda v: not any(_loopy(x) for e in (v.iv.lo, v.iv.hi, v.iv.an) if e is not None for x, _ in e.t)
            return {o: sv for o, sv in first.items() if plain(sv[1]) and all(stack.get(o) == sv for stack in more)}

        def merge(q, st, back, guard, way):
            if cased:
                named.update(x for x in st.env if x != '<=' and not x.endswith('%') and derived(x))
            env = _fewer(st.env)
            st = State(st.regs, st.stack, _smaller(env, named) if cased else env, bools=_bools(st), lanes=_lanes(st))
            if pins:  # outside a loop, its symbol can go if the path knows what it equals
                out = tuple(x for x in LOOP_SYMS if not any(x == y and q in body for y, body in owner))
                if q not in heads and len(set(rev.get(q, ()))) == 1:  # (but a way out of its own, where the word that
                    # matters is still in a vector register, may go on speaking of the turn it left in)
                    said = {x for ls in _lanes(st).values() for t in ls if t is not None for y, _ in t[1].t for x in loop_syms(y)}
                    known = _defs(st)
                    out = tuple(x for x in out if x not in said or x not in known)
                lanes = _lanes(st, out)  # (a lane that speaks of a loop left behind is no longer stated)
                st = _project(_solve(st, 0, out), out)
                st.lanes = lanes
            if q in pins:  # a proposed loop invariant: taken as it is, the verifier will judge it
                # (but for the vector lanes: the ones proposed with it, as functions of its symbol, and those that
                # every way in agrees on; not one that speaks of this loop's own symbol: that is of an earlier
                # loop with the name)
                none = (None,) * 4
                moving = pins[q][0].lanes
                mine = sorted((x for x in pins[q][1] if x != LOOP_SYMS[-1]), key=LOOP_SYMS.index)[-1:]
                here = lanes_at(q, st, back, way, mine + [x for x in pins[q][1] if x == LOOP_SYMS[-1]])
                here = {r: tuple(p or a for p, a in zip(moving.get(r, none), here.get(r, none))) for r in {**here, **moving}}
                stack = {**slots_at(q), **pins[q][0].stack}
                if q in inv:
                    if here == inv[q].lanes and stack == inv[q].stack:
                        return
                else:
                    inv[q] = pins[q][0].copy()
                inv[q].lanes, inv[q].stack = here, stack
            elif q not in inv:
                inv[q] = st
                st.lanes = lanes_at(q, st, back, way)
            else:
                n = count.get(q, 0)
                mode = 'top' if n > 14 else 'widen' if back or n > 8 else 'join'
                tiers = (TYPE_BOUNDS, guard, pool) if types_first else (guard, pool, TYPE_BOUNDS)
                new = join(inv[q], st, mode, tiers, bool(pins) or cased)
                new.lanes = lanes_at(q, st, back, way)
                if _same(new, inv[q]):
                    return
                inv[q], count[q] = new, n + 1
            if q not in work:
                work.append(q)

        rounds = 0
        while (work or owed) and rounds < max_rounds:
            rounds += 1
            if not work:
                work += sorted(owed)
                owed.clear()
            start = work.pop(0)
            owed.discard(start)
            for k, (target, s, guard) in enumerate(flows(start, inv[start].copy())):
                if len(pool) < 600:
                    pool |= set(guard)
                merge(target, s, (start, target) in back, guard, (start, k))
        return inv, rounds, not work

    def certificate(inv, pins):
        out = {}
        for a in sorted(targets):
            if a in inv:
                js = state_to_json(*_scrub(inv[a], pins[a][1] if a in pins else None),
                                   init=initial_state(contract), bools=_bools(inv[a]),
                                   lanes=_lanes(inv[a], [x for x in LOOP_SYMS if x not in (pins[a][1] if a in pins else _defs(inv[a]))]))
                at = out.setdefault(str(a % BIG - lo), [])
                if js not in at:
                    at.append(js)  # (one for each case that gets there)
        return {'points': {k: v[0] if len(v) == 1 else v for k, v in out.items()}}

    inv, rounds, done = fixpoint({})
    found = {t for p in inv for t, _, _ in flows(p, inv[p].copy()) if inside(t) and t not in points}
    if found and len(extra) < 64:  # targets of a jump through a table: start again, knowing them
        return _analyze(fn, contract, callees, max_rounds, frozenset(extra | found), bold, splits, budget)
    cert, notes = certificate(inv, {}), {'rounds': rounds, 'converged': done, 'targets': extra}
    if not back or _accepted(fn, contract, callees, cert):
        return cert, notes

    # pass 2: a bound taken from an unrelated comparison can lose a counter that a type's
    # range would have kept (a C int counted up to n, which may be negative: [0, 2**31-1]).
    inv2, n2, done2 = fixpoint({}, types_first=True)
    cert2 = certificate(inv2, {})
    if _accepted(fn, contract, callees, cert2):
        return cert2, {'rounds': rounds + n2, 'converged': done2, 'type bounds first': True}
    rounds += n2

    # pass 3: the plain invariants are not enough. Propose, at each loop head, that the
    # registers stepping by a constant are all functions of one loop symbol, and try again.

    def summary(h, st, depth, free):
        """st as it may be after any number of turns of the inner loop at h.

        What a turn changes is forgotten, unless it moves in step: then it is described
        with a spare loop symbol (index `free`), which the walk drops again later.
        """
        key = h, depth, free, _key(st)
        if key not in summed:
            summed[key] = summarize(h, st, depth, free)
        out = summed[key]
        return out and out.copy()

    def summarize(h, st, depth, free):
        cur = State(st.regs, st.stack, st.env)
        for _ in range(8):
            rets = around(h, cur, natural(h), None, depth + 1, len(LOOP_SYMS)) if depth < 3 else None
            if rets is None:
                return None
            regs = [v if all(x.regs[r] == v for x in rets) else TOP for r, v in enumerate(cur.regs)]
            stack = {o: sv for o, sv in cur.stack.items() if all(x.stack.get(o) == sv for x in rets)}
            if regs == cur.regs and stack == cur.stack:
                break
            cur = State(regs, stack, cur.env)
        else:
            return None
        if free < len(LOOP_SYMS):
            pin = _propose(LOOP_SYMS[free], cur, natural(h), [(None, st)],
                           lambda s, body, cmps=None, raw=False: around(h, s, body, cmps, depth + 1, free + 1, raw))
            if pin:
                return pin[0]
        return cur

    def settle(st, free):
        """Remove the spare loop symbols that summaries brought in: by their value if the path knows it."""
        tmp = set(LOOP_SYMS[free:])
        uses = lambda e: e is not None and any(x in tmp for x, _ in e.t)
        if not any(uses(e) for v in st.regs for e in (v.iv.lo, v.iv.hi)) and not tmp & set(st.env):
            return st
        st = _solve(State(st.regs, st.stack, st.env, st.flags), 0, tmp)
        sub = {x: Aff(r[0]) for x, r in st.env.items() if x in tmp and r[0] == r[1]}
        fix = lambda v: val_subst(v, sub)
        gone = lambda v: any(uses(e) for e in (v.iv.lo, v.iv.hi, v.iv.an))
        regs = [TOP if gone(v) else v for v in map(fix, st.regs)]
        stack = {o: (size, v) for o, (size, v) in ((o, (size, fix(v))) for o, (size, v) in st.stack.items()) if not gone(v)}
        env = {x: val for x, val in st.env.items() if x not in tmp and x != '<='}
        for f in st.env.get('<=', ()):
            if not uses(f.subst(sub)):
                env = add_fact(env, f.subst(sub))
        return State(regs, stack, env)

    def around(head, st, body, cmps=None, depth=0, free=len(LOOP_SYMS), raw=False):
        """States coming back to the loop head along every path through the body, or None.

        A loop inside the body is not followed round: at its head the state is replaced
        by a summary, and from there the walk goes once through it and on.
        raw: what comes back may speak of the spare symbols such summaries brought in.
        """
        done = (lambda s: s) if raw else lambda s: settle(s, free)
        out, todo, n = [], [(head, st.copy(), frozenset())], 0
        cx.split = False  # (a cmov in the body: the hull, as a summary)
        while todo:
            pc, st, seen = todo.pop()
            while True:
                n += 1
                i = insn(pc)
                if i is None:
                    break
                if pc in heads and pc != head and pc in seen:
                    break  # round the inner loop: its summary stands for this
                if n > 3000 or pc in seen:
                    return None  # too big, or not a properly nested loop
                if pc in heads and pc != head:
                    st = summary(pc, settle(st, free), depth, free)  # (spare symbols of an earlier loop go first)
                    if st is None:
                        return None
                seen = seen | {pc}
                if cmps is not None and i.mnem == 'jcc' and st.flags is not None:
                    cmps.append((st.flags[2], st.flags[4]))  # what the branch compares
                st2 = None
                if budget:
                    CASE_STEPS[0] += 1
                    if CASE_STEPS[0] > CASE_STEPS[1]:
                        raise _Budget()
                for target, s in step(i, st, cx):
                    if target is None:
                        st2 = s
                    elif target == head:
                        out.append(done(s))
                    elif target in body:
                        todo.append((target, s, seen))
                st = st2
                if st is None:
                    break
                pc = after(pc, i)
                if pc == head:
                    out.append(done(st))
                    break
                if pc in points and pc not in body:
                    break
        return out

    def symbolic(inv, types_first, start=None):
        """Loop symbols proposed head by head, starting from the plain invariants inv (and the pins start)."""
        nonlocal rounds
        pins, done = dict(start or {}), True
        del owner[:]
        for head in sorted(heads, key=lambda h: (-len(natural(h)), h)):  # enclosing loops first
            # A loop's symbol means something only inside the loop, so loops that do not
            # enclose one another can share it: this one takes the first its enclosing loops left.
            n, body = len({x for x, b in owner if head in b}), natural(head)
            if n >= len(LOOP_SYMS) or head not in inv:
                continue
            sym = LOOP_SYMS[n]
            def entering(s):
                out = _project(_solve(s, 0, (sym,)), (sym,))
                out.lanes = _lanes(s, (sym,))
                return out
            incoming = [(p, s if p in body else entering(s))
                        for p in inv for target, s, _ in flows(p, inv[p].copy()) if target == head]
            if head == lo:  # the function starts at the loop head
                incoming.append((None, initial_state(contract)))
            spare = LOOP_SYMS[-1] if _BOLD[0] and n + 1 < len(LOOP_SYMS) - 1 and not (heads & body) - {head} else None
            pin = _propose(sym, inv[head], body, incoming,
                           lambda st, body, cmps=None, raw=False, head=head, free=len(LOOP_SYMS) if spare else n + 1:
                           around(head, st, body, cmps, 0, free, raw), spare)  # (innermost, with a spare: nothing to settle)
            if pin:
                owner.append((sym, body))
                pins[head] = pin
                inv, n, done = fixpoint(pins, types_first)  # later loops are looked at in the light of this one
                rounds += n
        if pins:
            cert3 = certificate(inv, pins)
            if _accepted(fn, contract, callees, cert3):
                return cert3, {'rounds': rounds, 'converged': done, 'loops with a symbol': len(pins)}
            if _BOLD[0] and not start:
                # Relations at the join points inside, which may show only now that the loops around them
                # are stated exactly (the counter of an unrolled tail, entered from two places in a turn of
                # the outer loop: named there, the test of a copy of it plus one bounds it).
                loops = len(pins)
                for _ in range(2):
                    more = join_pins(inv, pins)
                    if not more:
                        break
                    pins.update(more)
                    inv, n, done = fixpoint(pins, types_first)
                    rounds += n
                    cert3 = certificate(inv, pins)
                    if _accepted(fn, contract, callees, cert3):
                        return cert3, {'rounds': rounds, 'converged': done, 'loops with a symbol': loops,
                                       'join points with a symbol': len(pins) - loops}
        return None

    def join_pins(inv, taken):
        """At join points that are not loop heads: registers known exactly on every way in, that all
        differ from one register c by the same expression on each (i = n - rest, entered with i = 0,
        rest = n, or with i = n - n mod 4, rest = n mod 4), stated through a symbol c defines, with the
        bounds those registers have on every way in as facts."""
        pins, into = {}, {}
        for p in inv:
            for t, s, _ in flows(p, inv[p].copy()):
                into.setdefault(t, []).append(s)
        for q in sorted(points):
            if q in heads or q == lo or q not in inv or q in taken:
                continue
            ins = into.get(q, ())
            if len(ins) < 2:
                continue
            val = lambda x, r: x.regs[r].iv.lo.subst(_known(x.env))
            same = [r for r in range(16) if r != RSP and all(x.regs[r].iv.st == 0 and x.regs[r].reg == ins[0].regs[r].reg
                                                             for x in ins)]
            used = {z for x in ins for y in list(x.env) + [y for r in same for y, _ in val(x, r).t] for z in loop_syms(y)}
            free = [x for x in reversed(LOOP_SYMS) if x not in used]
            if not free:
                continue
            sym, v = free[0], Aff.of(0, {free[0]: 1})
            plain = lambda e: not any(loop_syms(y) for y, _ in e.t)  # (an earlier symbol may cancel, not stay)
            first = insn(q)
            dead = first.ops[0][1] if first is not None and first.mnem in ('mov', 'movzx', 'movsx', 'movsxd', 'lea') \
                and first.ops[0][0] == 'r' and not any(o[0] == 'r' and o[1] == first.ops[0][1] or
                                                       o[0] == 'm' and first.ops[0][1] in o[1:3] for o in first.ops[1:]) else None
            if first is not None and first.mnem == 'xor' and len(first.ops) == 2 and first.ops[0][0] == first.ops[1][0] == 'r' \
                    and first.ops[0][1] == first.ops[1][1] and first.ops[0][2] >= 4:
                dead = first.ops[0][1]  # (cleared at once, the same)
            # A symbol of the function's own that every way in has pinned to a different number (n mod 2:
            # 0 where the peeled turn was skipped, 1 where it was taken) may be what tells the registers
            # apart: then they are stated through it, and no new symbol is needed.
            told = [s for s in ins[0].env if s != '<=' and not s.endswith('%') and not _loopy(s) and
                    all(s in x.env and x.env[s][0] == x.env[s][1] for x in ins) and len({x.env[s][0] for x in ins}) > 1]
            through = None
            for c in same:
                if c == dead or all(val(x, c) == val(ins[0], c) for x in ins):
                    continue
                for s in told:
                    base = [val(x, c) - Aff(x.env[s][0]) for x in ins]
                    if all(b == base[0] for b in base) and plain(base[0]):
                        through = (c, base[0] + Aff.of(0, {s: 1}))
                        break
                if through:
                    break
            if through:
                c, e = through
                regs = list(inv[q].regs)
                regs[c] = Val(ins[0].regs[c].reg, exact(e))
                for r in same:
                    for k in (_SCALES if r != c else ()):
                        ds = [val(x, r) - val(x, c).scale(k) for x in ins]
                        if all(d == ds[0] for d in ds) and plain(ds[0]):
                            regs[r] = Val(ins[0].regs[r].reg, exact(ds[0] + e.scale(k)))
                            break
                pins[q] = (State(regs, dict(inv[q].stack), dict(inv[q].env)), {})
                continue
            for c in same:
                if c == dead or all(val(x, c) == val(ins[0], c) for x in ins):  # (not one overwritten at once)
                    continue
                if inv[q].regs[c].iv.st == 0 and _BOLD[0]:  # (nor one the join has an expression for already)
                    continue
                regs, facts, rel = list(inv[q].regs), [], False
                regs[c] = Val(ins[0].regs[c].reg, exact(v))
                b = inv[q].regs[c].iv  # (c's own bounds, as the plain join has them: exact, a test can refine it)
                # (a bound may speak of the loops around, where their symbols are still defined here)
                outer = _defs(State(regs, dict(inv[q].stack), dict(inv[q].env)), {sym: c}) if taken else {sym: c}
                fine = lambda e: plain(e) or all(z in outer and z != sym for y, _ in e.t for z in loop_syms(y))
                facts += ([b.lo - v] if b.lo is not None and b.lo.t and fine(b.lo) else []) + \
                    ([v - b.hi] if b.hi is not None and b.hi.t and fine(b.hi) else [])
                for r in same:
                    for k in (_SCALES if r != c else ()):  # (a pointer moves by the element's size for each one counted)
                        ds = [val(x, r) - val(x, c).scale(k) for x in ins]
                        if all(d == ds[0] for d in ds) and plain(ds[0]):
                            e = ds[0] + v.scale(k)
                            regs[r] = Val(ins[0].regs[r].reg, exact(e))
                            facts += [Aff(min(amin(val(x, r), x.env) for x in ins)) - e,
                                      e - Aff(max(amax(val(x, r), x.env) for x in ins))]
                            rel = True
                            break
                if rel or facts:
                    env = dict(inv[q].env)
                    env[sym] = (min(_least(val(x, c), x.env) for x in ins), max(amax(val(x, c), x.env) for x in ins))
                    for m in (64, 32, 16, 8, 4, 2):  # (what every way in makes it a multiple of: | 1 is then + 1)
                        if all(divisible(val(x, c), m, x.env) for x in ins):
                            env[dsym(v, m)] = (0, 0)
                            break
                    for f in facts:
                        env = add_fact(env, f)
                    pins[q] = (State(regs, dict(inv[q].stack), env), outer)
                    break
        return pins

    # (the type-bounded invariants may give a counter the range its comparisons need)
    found = symbolic(inv, False) or symbolic(inv2, True)
    if found:
        return found
    for base in (inv, inv2):  # relations between registers at join points; one may show only after another
        jp = {}
        for _ in range(4):
            more = join_pins(base, jp)
            if not more:
                break
            jp.update(more)
            base, n3, done3 = fixpoint(jp)
            rounds += n3
            cert3 = certificate(base, jp)
            if _accepted(fn, contract, callees, cert3):
                return cert3, {'rounds': rounds, 'converged': done3, 'join points with a symbol': len(jp)}
        if jp:  # loop symbols on top: a loop entered with an exact value may step in line with something
            found = symbolic(base, False, jp)
            if found:
                return found
    return cert, notes


class _HELPERS:
    """What relations.py uses of this module."""
    TYPE_BOUNDS, join, solve, project = TYPE_BOUNDS, staticmethod(join), staticmethod(_solve), staticmethod(_project)
    defs, refuted, forget = staticmethod(_defs), staticmethod(_refuted), staticmethod(_forget)
    accepted = staticmethod(lambda *a: _accepted(*a))
    pushed = staticmethod(lambda d, env: _slack(d, env, env.get('<=', ())) > 0 and _pushed(d, env))

    @staticmethod
    def known(v, st):
        """v with the symbols that have one possible value in st replaced by it."""
        return val_subst(v, _known(st.env))

    @staticmethod
    def to_json(st, defs, contract):
        return state_to_json(*_scrub(st, defs), init=initial_state(contract))
