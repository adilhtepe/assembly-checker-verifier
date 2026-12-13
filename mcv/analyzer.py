"""Invariant inference: produces certificates for the verifier.

UNTRUSTED. Nothing here affects soundness. It may use any heuristic; if it
guesses wrong, verification fails, it never wrongly succeeds.

Standard abstract interpretation over the shared transfer function, with
joins at jump targets and widening on back edges. Widening picks loop bounds
from a pool of candidate expressions harvested from comparisons.
"""
from math import gcd
from .domain import (Aff, Val, TOP, FULL, iv, exact, amin, amax, lo_ge, hi_le, val_to_json, is_top, divisible,
                     derived, srange, leq, constrain_le0, add_fact, val_subst, LOOP_SYMS)
from .semantics import State, Ctx, initial_state, step, _instantiate
from .x86 import REGS, RSP, decode, Unsupported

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


def _known(env):
    """Symbols with a single possible value on this path, as a substitution."""
    return {x: Aff(val[0]) for x, val in env.items() if x != '<=' and not x.endswith('%') and val[0] == val[1]}


def _join_val(a, b, eo, en, ej, mode, pool, unify=False):
    if a == b:
        return a
    if a.reg != b.reg:
        return TOP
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


def join(old, new, mode, pool, unify=False):
    ej = _join_env(old.env, new.env)
    if mode == 'join' and (_split(old.env, new.env) or _pinned(old.env, new.env)):
        mode = 'split'
    regs = [_join_val(a, b, old.env, new.env, ej, mode, pool, unify) for a, b in zip(old.regs, new.regs)]
    stack = {}
    for off, (size, v) in old.stack.items():
        o = new.stack.get(off)
        if o is not None and o[0] == size:
            stack[off] = (size, _join_val(v, o[1], old.env, new.env, ej, mode, pool, unify))
    return State(regs, stack, ej)


def _same(a, b):
    return a.regs == b.regs and a.stack == b.stack and a.env == b.env


def _loopy(x):
    """Does symbol x involve a loop symbol (or one of the analyzer's own probe symbols)?"""
    return x in LOOP_SYMS or '?' in x or (x.startswith('mod') and any(v in x for v in LOOP_SYMS))


def _solve(st, depth=0):
    """Use what the path has found a loop symbol equal to (typically at a loop exit) to remove it."""
    for f in st.env.get('<=', ()) if depth < 4 else ():
        for x, q in f.t:
            if x in LOOP_SYMS and leq(Aff(0), f, st.env):  # f <= 0 and f >= 0: f is zero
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
                return _solve(new, depth + 1)
    return st


def _scrub(st, defs=None):
    """(state, defs) fit for a certificate: every loop symbol left in it has a defining register."""
    if defs is None:
        defs = {}
        for r, v in enumerate(st.regs):
            if v.iv.st == 0 and r != RSP:
                vs = [(x, k) for x, k in v.iv.lo.t if _loopy(x)]
                if len(vs) == 1 and vs[0][0] in LOOP_SYMS and abs(vs[0][1]) < abs(defs.get(vs[0][0], (0, 1 << 70))[1]):
                    defs[vs[0][0]] = (r, vs[0][1])
        defs = {x: r for x, (r, _) in defs.items()}
    bad = lambda e: e is not None and any(_loopy(x) and x not in defs for x, _ in e.t)
    env = {x: val for x, val in st.env.items() if x == '<=' or not _loopy(x) or x in defs}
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


def state_to_json(st, defs=None):
    j = {'regs': {REGS[i]: val_to_json(v) for i, v in enumerate(st.regs) if not is_top(v)}}
    if defs:
        j['def'] = {x: REGS[r] for x, r in sorted(defs.items())}
    if st.stack:
        j['stack'] = {str(o): [s, val_to_json(v)] for o, (s, v) in sorted(st.stack.items())}
    if st.env:
        j['env'] = {s: [f.to_json() for f in r] if s == '<=' else list(r) for s, r in sorted(st.env.items())}
    return j


def _accepted(fn, contract, callees, cert):
    from .verifier import verify_function, Reject
    try:
        verify_function(fn, contract, callees, cert)
        return True
    except Reject:
        return False


def _propose(sym, base, body, incoming, around):
    """A stronger invariant for a loop head: (state, {sym: defining register}) or None.

    Registers that change by the same constant on every path round the loop are
    induction variables. One of them defines the loop symbol (an iteration count
    where the loop has a single way in); the others become functions of it.
    """
    entries = [s for p, s in incoming if p not in body]
    if not entries:
        return None
    cand = [r for r in range(16) if r != RSP and base.regs[r].iv.st != 0
            and all(e.regs[r].iv.st == 0 and e.regs[r].reg == entries[0].regs[r].reg for e in entries)]
    probe = base.copy()
    for r in cand:
        probe.regs[r] = Val(entries[0].regs[r].reg, exact(Aff.of(0, {'?' + REGS[r]: 1})))
        # (a modest range, so that an unsigned comparison does not blur the value)
        probe.env = dict(probe.env, **{'?' + REGS[r]: (0, 1 << 40)})
    probe.flags = None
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
    if not steps:
        return None
    c = min(steps, key=lambda r: (abs(steps[r]), r))
    def known(e):  # symbols with a single possible value on that path, replaced by it
        return {x: Aff(val[0]) for x, val in e.env.items() if x != '<=' and not x.endswith('%') and val[0] == val[1]}
    first = [e.regs[c].iv.lo for e in entries]
    v = Aff.of(0, {sym: 1})
    x = base.regs[c].iv
    if all((e - first[0]).divisible(abs(steps[c])) for e in first):
        an, k = first[0], steps[c]  # the loop symbol counts iterations
    elif x.st > 1 and steps[c] % x.st == 0 and all((f - x.an).subst(known(e)).divisible(x.st)
                                                   for e, f in zip(entries, first)):
        an, k = x.an, x.st * (1 if steps[c] > 0 else -1)  # ... or steps from the register's known anchor
    else:
        an, k = Aff(0), 1           # ... or is the register's own value
    turns = [(f - an).subst(known(e)) for e, f in zip(entries, first)]
    turns = [Aff(t.c // k, tuple((x, q // k) for x, q in t.t)) for t in turns]
    st, env = base.copy(), dict(base.env)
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
        if len(rest) != 1 or any(_loopy(x) for x, _ in next(iter(rest)).t):
            if r == c:
                return None
            continue
        e = rest.pop() + v.scale(kr)
        if not is_top(base.regs[r]) and base.regs[r].reg == entries[0].regs[r].reg:
            bounds(base.regs[r], e)  # what the plain analysis knew about this register
        st.regs[r] = Val(entries[0].regs[r].reg, exact(e))
    st.env, defs = env, {sym: c}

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
    cands, cmps, shifts = hints, [], {0}
    for x in around(st, body, cmps) or ():
        sub = _instantiate(x, st, defs)
        if sub is not None and not (sub[sym] - v).t:
            shifts.add((sub[sym] - v).c)  # a comparison may speak about the previous turn
    for a, b in cmps:
        if a.iv.st == 0 and b.iv.st == 0 and a.reg == b.reg:
            for back in shifts:
                e = (a.iv.lo - b.iv.lo).subst({sym: v - back})
                cands |= {f + d for f in (e, -e) for d in {0, 1} | {abs(q) for q in steps.values()}}
    cands = {f for f in cands if sym in dict(f.t) and all(holds(f, e, st) for e in entries)}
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
        if r in steps or val.reg is not None or is_top(val) or val.iv.st == 0:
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
    return pin, defs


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

    def flows(start, st):
        """Run from a certified point to the end of its block: [(target, state)], and the last guard seen."""
        out, pc, guard = [], start, ()
        while True:
            i = insn(pc)
            if i is None:
                break
            st2 = None
            for target, s in step(i, st, cx):
                if target is None:
                    st2 = s
                else:
                    out.append((target, s, guard))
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
            elif i.mnem not in ('mov', 'lea', 'movzx', 'movsx', 'movsxd', 'nop', 'jcc', 'cmov', 'set'):
                nx = insn(pc + i.size)  # "dec r; jne": the bound is zero
                zero = f is not None and nx is not None and nx.mnem == 'jcc'
                guard = {Aff(d) for d in DELTAS} if zero else ()
            pc += i.size
            if pc in points:
                out.append((pc, st, guard))
                break
        return out

    def fixpoint(pins):
        inv, work, count, pool = {lo: initial_state(contract)}, [lo], {}, set()

        def merge(q, st, back, guard):
            st = _solve(State(st.regs, st.stack, st.env)) if pins else State(st.regs, st.stack, st.env)
            if q in pins:  # a proposed loop invariant: taken as it is, the verifier will judge it
                if q in inv:
                    return
                inv[q] = pins[q][0]
            elif q not in inv:
                inv[q] = st
            else:
                n = count.get(q, 0)
                mode = 'top' if n > 24 else 'widen' if back or n > 8 else 'join'
                new = join(inv[q], st, mode, (guard, pool, TYPE_BOUNDS), bool(pins))
                if _same(new, inv[q]):
                    return
                inv[q], count[q] = new, n + 1
            if q not in work:
                work.append(q)

        rounds = 0
        while work and rounds < max_rounds:
            rounds += 1
            start = work.pop(0)
            for target, s, guard in flows(start, inv[start].copy()):
                if len(pool) < 600:
                    pool |= set(guard)
                merge(target, s, (start, target) in back, guard)
        return inv, rounds, not work

    def certificate(inv, pins):
        out = {}
        for a in sorted(targets):
            if a in inv:
                out[str(a - lo)] = state_to_json(*_scrub(inv[a], pins[a][1] if a in pins else None))
        return {'points': out}

    inv, rounds, done = fixpoint({})
    cert, notes = certificate(inv, {}), {'rounds': rounds, 'converged': done}
    if not back or _accepted(fn, contract, callees, cert):
        return cert, notes

    # pass 3: the plain invariants are not enough. Propose, at each loop head, that the
    # registers stepping by a constant are all functions of one loop symbol, and try again.
    graph = {p: succs(p) for p in points}

    def reach(p, g):
        seen, todo = set(), [p]
        while todo:
            for q in g.get(todo.pop(), ()):
                if q not in seen:
                    seen.add(q)
                    todo.append(q)
        return seen

    rev = {}
    for p, qs in graph.items():
        for q in qs:
            rev.setdefault(q, []).append(p)

    def around(head, st, body, cmps=None):
        """States coming back to the loop head along every path through the body, or None."""
        out, todo, n = [], [(head, st.copy(), frozenset())], 0
        while todo:
            pc, st, seen = todo.pop()
            while True:
                n += 1
                i = insn(pc)
                if i is None:
                    break
                if n > 3000 or pc in seen:
                    return None  # too big, or a loop inside the loop
                seen = seen | {pc}
                if cmps is not None and i.mnem == 'jcc' and st.flags is not None:
                    cmps.append((st.flags[2], st.flags[4]))  # what the branch compares
                st2 = None
                for target, s in step(i, st, cx):
                    if target is None:
                        st2 = s
                    elif target == head:
                        out.append(s)
                    elif target in body:
                        todo.append((target, s, seen))
                st = st2
                if st is None:
                    break
                pc += i.size
                if pc == head:
                    out.append(st)
                    break
                if pc in points and pc not in body:
                    break
        return out

    pins = {}
    for head in sorted({q for _, q in back}):
        if len(pins) == len(LOOP_SYMS) or head not in inv:
            continue
        incoming = [(p, s) for p in inv for target, s, _ in flows(p, inv[p].copy()) if target == head]
        pin = _propose(LOOP_SYMS[len(pins)], inv[head], reach(head, graph) & reach(head, rev) | {head},
                       incoming, lambda st, body, cmps=None, head=head: around(head, st, body, cmps))
        if pin:
            pins[head] = pin
            inv, n, done = fixpoint(pins)  # later loops are looked at in the light of this one
            rounds += n
    if pins:
        cert2 = certificate(inv, pins)
        if _accepted(fn, contract, callees, cert2):
            return cert2, {'rounds': rounds, 'converged': done, 'loop symbols': len(pins)}
    return cert, notes
