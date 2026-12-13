"""Invariant inference: produces certificates for the verifier.

UNTRUSTED. Nothing here affects soundness. It may use any heuristic; if it
guesses wrong, verification fails, it never wrongly succeeds.

Standard abstract interpretation over the shared transfer function, with
joins at jump targets and widening on back edges. Widening picks loop bounds
from a pool of candidate expressions harvested from comparisons.
"""
from math import gcd
from .domain import (Aff, Val, TOP, FULL, iv, exact, amin, amax, lo_ge, hi_le, val_to_json, is_top, divisible,
                     derived, srange)
from .semantics import State, Ctx, initial_state, step
from .x86 import REGS, decode, Unsupported

DELTAS = (-16, -8, -4, -2, -1, 0, 1, 2, 4, 8, 16)
TYPE_BOUNDS = [Aff(c) for c in (0, 255, 65535, (1 << 31) - 1, (1 << 32) - 1, -(1 << 31), FULL[0], FULL[1])]


def _join_env(a, b):
    out = {}
    for s in set(a) & set(b):
        if s == '<=':
            facts = tuple(f for f in a[s] if f in b[s])
            if facts:
                out[s] = facts
            continue
        if s.endswith('%'):
            if a[s] == b[s]:
                out[s] = a[s]
            continue
        r = (min(a[s][0], b[s][0]), max(a[s][1], b[s][1]))
        if r != FULL:
            out[s] = r
    return out


def _split(a, b):
    """Symbols the two paths know to be in different residue classes: [(sym, modulus)]."""
    return [(s[:-1], a[s][0]) for s in a if s.endswith('%') and s in b and a[s] != b[s] and a[s][0] == b[s][0]]


def _bound(old, new, eo, en, ej, mode, pool, upper, g=0):
    """A bound covering old (under env eo) and new (under env en)."""
    le = hi_le if upper else lo_ge
    if le(new, old, en):
        return old
    if mode == 'widen' and upper and g and old is not None and new is not None:
        # A loop counted in steps of g against a bound made of several symbols
        # (e.g. n - n mod 8): the exit test removes the last value, but only once
        # the invariant is in place. Guess one step below what was seen.
        ok = [c for c in pool[0] if len(c.t) > 1 and le(old, c, eo) and le(new, c + g, en)]
        if ok:
            return min(ok, key=lambda c: amax(c, ej))
    if mode == 'split' and old is not None and new is not None:
        # The paths differ in a parity fact, typically a peeled loop iteration:
        # a bound relative to what the code compares against may hold on both.
        # (bounds that are just the variable's own value plus a constant say nothing)
        ok = [c for c in pool[0] if (c - old).t and (c - new).t and le(old, c, eo) and le(new, c, en)]
        if ok:
            return min(ok, key=(lambda c: amax(c, ej)) if upper else (lambda c: -amin(c, ej)))
    if mode in ('join', 'split'):
        if le(old, new, eo):
            return new
        return Aff(max(amax(old, eo), amax(new, en)) if upper else min(amin(old, eo), amin(new, en)))
    if mode == 'widen' and old is not None and new is not None:
        ok = []
        for cands in pool:  # pools in priority order; the first with a valid candidate wins
            ok = [c for c in cands if le(old, c, eo) and le(new, c, en)]
            if ok:
                break
        if ok:
            key = (lambda c: (amax(c, ej), len(c.t), abs(c.c))) if upper else \
                  (lambda c: (-amin(c, ej), len(c.t), abs(c.c)))
            return min(ok, key=key)
    return None


def _pinned(eo, en):
    """Symbols with a known but different value on the two paths: [(sym, value_old, value_new)]."""
    return [(s, eo[s][0], en[s][0]) for s in eo
            if s in en and s != '<=' and not s.endswith('%')
            and eo[s][0] == eo[s][1] and en[s][0] == en[s][1] and eo[s] != en[s]]


def _join_val(a, b, eo, en, ej, mode, pool):
    if a == b:
        return a
    if a.reg != b.reg:
        return TOP
    x, y = a.iv, b.iv
    if a.reg is None and x.st == 0 and y.st == 0 and not x.lo.t and not y.lo.t:
        # Two different constants that each equal the same symbol on their path
        # (a count chosen by a chain of tests on that symbol): the value is the symbol.
        for sym, vo, vn in _pinned(eo, en):
            if (vo, vn) == (x.lo.c, y.lo.c):
                return Val(a.reg, exact(Aff.of(0, {sym: 1})))
    g = 0
    if x.st != 1 and y.st != 1 and not (x.an - y.an).t:
        g = gcd(x.st, y.st, abs((x.an - y.an).c))
    lo = _bound(x.lo, y.lo, eo, en, ej, mode, pool, False)
    hi = _bound(x.hi, y.hi, eo, en, ej, mode, pool, True, g)
    # stride: both sides agree with a common anchor modulo st
    st, an = gcd(x.st, y.st), x.an
    if x.st == 1 or y.st == 1:
        st = 1
    else:
        d = x.an - y.an
        if not d.t:
            st = gcd(st, abs(d.c))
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


def join(old, new, mode, pool):
    ej = _join_env(old.env, new.env)
    if mode == 'join' and (_split(old.env, new.env) or _pinned(old.env, new.env)):
        mode = 'split'
    regs = [_join_val(a, b, old.env, new.env, ej, mode, pool) for a, b in zip(old.regs, new.regs)]
    stack = {}
    for off, (size, v) in old.stack.items():
        o = new.stack.get(off)
        if o is not None and o[0] == size:
            stack[off] = (size, _join_val(v, o[1], old.env, new.env, ej, mode, pool))
    return State(regs, stack, ej)


def _same(a, b):
    return a.regs == b.regs and a.stack == b.stack and a.env == b.env


def state_to_json(st):
    j = {'regs': {REGS[i]: val_to_json(v) for i, v in enumerate(st.regs) if not is_top(v)}}
    if st.stack:
        j['stack'] = {str(o): [s, val_to_json(v)] for o, (s, v) in sorted(st.stack.items())}
    if st.env:
        j['env'] = {s: [f.to_json() for f in r] if s == '<=' else list(r) for s, r in sorted(st.env.items())}
    return j


def analyze(fn, contract, callees, max_rounds=2000):
    """Returns (certificate, notes). The certificate may or may not verify."""
    cx = Ctx(contract, callees, strict=False)
    lo, hi = fn.addr, fn.addr + len(fn.code)
    cache = {}

    def insn(pc):
        if pc not in cache:
            try:
                cache[pc] = decode(fn.code, pc - lo, pc) if lo <= pc < hi else None
            except Unsupported:
                cache[pc] = None
        return cache[pc]

    # pass 1: find jump targets by plain reachability
    targets, todo, seen = set(), [lo], set()
    while todo:
        pc = todo.pop()
        while pc not in seen and insn(pc) is not None:
            seen.add(pc)
            i = insn(pc)
            if i.mnem in ('jmp', 'jcc'):
                targets.add(i.target)
                todo.append(i.target)
            if i.mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                break
            pc += i.size
    points = targets | {lo}

    # loop back edges between certified points, by depth-first search
    def succs(p):
        out, pc = [], p
        while insn(pc) is not None:
            i = insn(pc)
            if i.mnem in ('jmp', 'jcc'):
                out.append(i.target)
            if i.mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                break
            pc += i.size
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

    # pass 2: fixpoint
    inv, work, count, pool = {lo: initial_state(contract)}, [lo], {}, set()

    def merge(q, st, back, guard=()):
        st = State(st.regs, st.stack, st.env)
        if q not in inv:
            inv[q] = st
        else:
            n = count.get(q, 0)
            mode = 'top' if n > 24 else 'widen' if back or n > 8 else 'join'
            new = join(inv[q], st, mode, (guard, pool, TYPE_BOUNDS))
            if _same(new, inv[q]):
                return
            inv[q], count[q] = new, n + 1
        if q not in work:
            work.append(q)

    rounds = 0
    while work and rounds < max_rounds:
        rounds += 1
        start = work.pop(0)
        st, pc, guard = inv[start].copy(), start, ()
        while True:
            i = insn(pc)
            if i is None:
                break
            st2 = None
            for target, s in step(i, st, cx):
                if target is None:
                    st2 = s
                else:
                    merge(target, s, (start, target) in back, guard)
            st = st2
            if st is None:
                break
            # Candidate loop bounds come from what the code compares against:
            # immediates and symbolic operands, never the loop variable's own constants.
            f = st.flags
            if i.mnem == 'cmp' and f is not None:
                found = [Aff(o[1]) for o in i.ops if o[0] == 'i']
                found += [e for v in (f[2], f[4]) for e in (v.iv.lo, v.iv.hi) if e is not None and e.t]
                guard = {e + d for e in found for d in DELTAS}
                if len(pool) < 600:
                    pool |= guard
            elif i.mnem not in ('mov', 'lea', 'movzx', 'movsx', 'movsxd', 'nop', 'jcc', 'cmov', 'set'):
                nx = insn(pc + i.size)  # "dec r; jne": the bound is zero
                zero = f is not None and nx is not None and nx.mnem == 'jcc'
                guard = {Aff(d) for d in DELTAS} if zero else ()
            pc += i.size
            if pc in points:
                merge(pc, st, (start, pc) in back, guard)
                break
    cert = {'points': {str(a - lo): state_to_json(inv[a]) for a in sorted(targets) if a in inv}}
    return cert, {'rounds': rounds, 'converged': not work}
