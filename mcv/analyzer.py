"""Invariant inference: produces certificates for the verifier.

UNTRUSTED. Nothing here affects soundness. It may use any heuristic; if it
guesses wrong, verification fails, it never wrongly succeeds.

Standard abstract interpretation over the shared transfer function, with
joins at jump targets and widening on back edges. Widening picks loop bounds
from a pool of candidate expressions harvested from comparisons.
"""
from math import gcd
from .domain import (Aff, Val, TOP, FULL, iv, amin, amax, lo_ge, hi_le, val_to_json, is_top)
from .semantics import State, Ctx, initial_state, step
from .x86 import REGS, decode, Unsupported

DELTAS = (-16, -8, -4, -2, -1, 0, 1, 2, 4, 8, 16)
TYPE_BOUNDS = [Aff(c) for c in (0, 255, 65535, (1 << 31) - 1, (1 << 32) - 1, -(1 << 31), FULL[0], FULL[1])]


def _join_env(a, b):
    out = {}
    for s in set(a) & set(b):
        r = (min(a[s][0], b[s][0]), max(a[s][1], b[s][1]))
        if r != FULL:
            out[s] = r
    return out


def _bound(old, new, eo, en, ej, mode, pool, upper):
    """A bound covering old (under env eo) and new (under env en)."""
    le = hi_le if upper else lo_ge
    if le(new, old, en):
        return old
    if mode == 'join':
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


def _join_val(a, b, eo, en, ej, mode, pool):
    if a == b:
        return a
    if a.reg != b.reg:
        return TOP
    x, y = a.iv, b.iv
    lo = _bound(x.lo, y.lo, eo, en, ej, mode, pool, False)
    hi = _bound(x.hi, y.hi, eo, en, ej, mode, pool, True)
    st = 1
    if lo is not None and x.lo is not None and y.lo is not None:
        d1, d2 = x.lo - lo, y.lo - lo
        st = gcd(x.st, y.st)
        if not d1.t and not d2.t:
            st = gcd(st, abs(d1.c), abs(d2.c))
        elif not (st and d1.divisible(st) and d2.divisible(st)):
            st = 1
    return Val(a.reg, iv(lo, hi, st))


def join(old, new, mode, pool):
    ej = _join_env(old.env, new.env)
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
        j['env'] = {s: list(r) for s, r in sorted(st.env.items())}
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
                    merge(target, s, target <= pc, guard)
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
            elif i.mnem not in ('mov', 'lea', 'movzx', 'movsx', 'movsxd', 'nop'):
                nx = insn(pc + i.size)  # "dec r; jne": the bound is zero
                zero = f is not None and nx is not None and nx.mnem == 'jcc'
                guard = {Aff(d) for d in DELTAS} if zero else ()
            pc += i.size
            if pc in points:
                merge(pc, st, False, guard)
                break
    cert = {'points': {str(a - lo): state_to_json(inv[a]) for a in sorted(targets) if a in inv}}
    return cert, {'rounds': rounds, 'converged': not work}
