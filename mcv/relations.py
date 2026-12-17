"""Invariants that relate several counters of a loop (untrusted, like the rest of the analyzer).

The analyzer proper states a loop through one symbol, the registers that step evenly being functions
of it. A binary search, a merge, or a loop that keeps some of what it reads has counters that move
independently, and is safe because of how they compare: lo <= hi <= n, kept <= read. Here each such
register gets a symbol of its own, unless it is a sum of others (the k = i + j of a merge). Which
inequalities hold between them is guessed: all of a simple form that hold on the way in are supposed,
and those that a turn of the loop does not preserve are dropped until the rest is preserved together
(Flanagan and Leino's Houdini). Ways that join inside a loop are kept apart, as cases.

What comes out is a certificate, which the verifier judges as it does any other.
"""
from fractions import Fraction
from math import gcd

from . import domain
from .domain import Aff, Val, TOP, LOOP_SYMS, loop_syms, exact, iv, amin, amax, leq, is_top, val_entails, srange, add_fact, divisible, dsym
from .semantics import State, Ctx, Violation, initial_state, step, entails
from .x86 import REGS, RSP, Unsupported

MAX_CASES = 16
TURNS = 24       # of a loop, each with an invariant of its own, at most
PATHS = 64       # ways round a loop looked at, at most
DEBUG = False
COST = [0]       # (what the last one took: to set the limits by)
FAR = 1 << 62    # a counter is supposed to stay within this
STEPS = 60000    # instructions stepped for one function, at most


class GiveUp(Exception):
    pass


def _exact(v):
    return v.iv.st == 0


class NoName(GiveUp):
    pass


class _Relations:
    def __init__(self, fn, contract, callees, extra, helpers):
        self.fn, self.contract, self.h = fn, contract, helpers
        self.cx = Ctx(contract, callees, strict=False, image=fn.image, bounds=fn.spans)
        self.lo, self.cache, self.steps, self.names = fn.addr, {}, 0, 0
        self.extra = sorted(extra)
        self.graph()

    def insn(self, pc):
        if pc not in self.cache:
            try:
                self.cache[pc] = self.fn.decode(pc) if self.fn.holds(pc) else None
            except Unsupported:
                raise GiveUp()
            if self.cache[pc] is None:
                raise GiveUp()
        return self.cache[pc]

    # ------------------------------------------------------------ the graph of the function

    def graph(self):
        ends = ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind')
        targets, todo, seen = set(self.extra), [self.lo] + self.extra, set()
        while todo:
            pc = todo.pop()
            while pc not in seen:
                seen.add(pc)
                i = self.insn(pc)
                if i.mnem in ('jmp', 'jcc') and self.fn.holds(i.target):
                    targets.add(i.target)
                    todo.append(i.target)
                if i.mnem in ends:
                    break
                pc += i.size
        # A walk may split in two at one cmov only. Where a block has another, under flags set after the first,
        # a point before those flags are set starts a new walk.
        for p in sorted(targets | {self.lo}):
            pc, moved, setter = p, False, None
            while True:
                i = self.insn(pc)
                if i.mnem in ('cmp', 'test', 'sub', 'add', 'dec', 'inc', 'ucomisd', 'ucomiss', 'comisd', 'comiss', 'bt', 'and', 'or', 'xor',
                              'shr', 'sar', 'shl', 'neg'):
                    setter = (pc, moved)
                if i.mnem == 'cmov':
                    if moved and setter and setter[1]:
                        targets.add(setter[0])
                        setter = (setter[0], False)
                    moved = True
                pc += i.size
                if i.mnem in ends or pc in targets:
                    break
        self.points = targets | {self.lo}
        self.succ = {p: self.succs(p) for p in self.points}
        rev = {}
        for p, qs in self.succ.items():
            for q in qs:
                rev.setdefault(q, set()).add(p)
        back, state, order, stack = set(), {self.lo: 1}, [], [(self.lo, iter(self.succ[self.lo]))]
        while stack:
            p, it = stack[-1]
            q = next(it, None)
            if q is None:
                state[p] = 2
                order.append(p)
                stack.pop()
            elif state.get(q) == 1:
                back.add((p, q))
            elif q not in state:
                state[q] = 1
                stack.append((q, iter(self.succ[q])))
        self.order = {p: k for k, p in enumerate(reversed(order))}  # (what comes first, first)
        self.heads = sorted({q for _, q in back}, key=lambda h: self.order[h])
        self.body = {}
        for head in self.heads:
            seen, todo = {head}, [p for p, q in back if q == head]
            while todo:
                p = todo.pop()
                if p not in seen:
                    seen.add(p)
                    todo += rev.get(p, ())
            self.body[head] = seen

    def succs(self, p):
        out, pc = [], p
        while True:
            i = self.insn(pc)
            if i.mnem in ('jmp', 'jcc') and self.fn.holds(i.target):
                out.append(i.target)
            if i.mnem == 'jmp_ind':
                out += self.extra
            if i.mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                return out
            pc += i.size
            if pc in self.points:
                return out + [pc]

    # ------------------------------------------------------------ walking

    def walk(self, p, st, cmps=None):
        """Where the walk from point p in state st leads: [(point, state)]. As the verifier goes, with one cmov split."""
        out, walks = [], [(p, st.copy())]
        self.cx.split = self.cx.fork = True
        while walks:
            pc, st = walks.pop()
            while st is not None:
                i = self.insn(pc)
                self.steps += 1
                if self.steps > STEPS:
                    raise GiveUp()
                if cmps is not None and i.mnem in ('jcc', 'cmov') and st.flags is not None:
                    cmps.append((st.flags[2], st.flags[4]))
                go = []
                for target, s in step(i, st, self.cx):
                    if target is None:
                        go.append(s)
                    elif self.fn.holds(target):
                        out.append((target, s))
                pc += i.size
                if pc in self.points:
                    out += [(pc, s) for s in go]
                    break
                walks += [(pc, s) for s in go[1:]]
                st = go[0] if go else None
        return [(q, s) for q, s in out if not any(amin(f, s.env) > 0 for f in s.env.get('<=', ()))]

    def around(self, head, st, depth, cmps=None):
        """The states coming back to head by each way round its loop; an inner loop is gone through by its own invariant."""
        out, todo, body = [], [(head, st)], self.body[head]
        while todo:
            p, st = todo.pop()
            for q, s in self.walk(p, st, cmps):
                if q == head:
                    out.append(s)
                elif q in body:
                    if q in self.heads:
                        if p in self.body[q]:
                            continue  # (round the inner loop: what it was entered with stands for this)
                        s = self.inner(q, s, depth + 1)
                    todo.append((q, s))
                if len(out) + len(todo) > PATHS:
                    raise GiveUp()
        return out

    def inner(self, q, st, depth):
        if depth > 2:
            raise GiveUp()
        return self.solve(q, [st], depth)[0]

    # ------------------------------------------------------------ one loop

    def fresh(self):
        self.names += 1
        return 'qq%d' % self.names

    def supposed(self, st, syms, facts):
        """st with the facts supposed, and the ranges of the symbols that follow from them."""
        env = {x: r for x, r in st.env.items() if x != '<='}
        old = list(st.env.get('<=', ()))
        for x in syms:
            env[x] = (-FAR, FAR)
        many = [f for f in facts if len(f.t) > 1]
        for _ in range(3):
            for f in facts:
                for x, k in f.t:
                    if x in syms and abs(k) == 1:
                        rest = f - Aff(0, ((x, k),))
                        lo, hi = env[x]
                        if k > 0:
                            hi = min(hi, -amin(rest, env))
                        else:
                            lo = max(lo, amin(rest, env))
                        if lo <= hi:
                            env[x] = (lo, hi)
        have = [f for f in old + many if amax(f, env) > 0]
        if have:
            env['<='] = tuple(have)
        return State(list(st.regs), dict(st.stack), env)

    def guesses(self, vals, others, entries, at):
        """Inequalities of the form x - y + c <= 0 that hold on every way in: {x - y: the c to try, the largest first}."""
        out = {}
        things = list(vals) + [Aff(0)] + list(others)
        for a, x in enumerate(things):
            for b, y in enumerate(things):
                if a != b and (a < len(vals) or b < len(vals)):
                    self.guess(x - y, entries, at, out)
        return out

    def guess(self, f, entries, at, out, near=(1, 0, -1)):
        ds = [f.subst(sub) for sub in at]
        first = [-max(d.c for d in ds)] if all(not d.t for d in ds) else \
            [-max(amax(d, e.env) for d, e in zip(ds, entries))] if len(f.t) == 1 else []
        first = [c for c in first if abs(c) < 1 << 40]
        tries = first + list(near) + ([first[0] - 1] if first else [])
        tries = [c for c in sorted(set(tries), reverse=True) if all(leq(d + c, Aff(0), e.env) for d, e in zip(ds, entries))]
        if tries:
            out[f] = tries

    def solve(self, head, entries, depth=0, names=None, skip=frozenset(), stale=frozenset()):
        """(invariant, {symbol: register}) for the loop at head, entered in the given states.
        names: the symbols it may use; as many new ones as it takes if None. stale: those of them that the states it is
        entered in speak of too, where they mean something else: nothing of that may get into the invariant."""
        h = self.h
        regs0 = entries[0].regs
        cand = [r for r in range(16) if r != RSP and r not in skip and all(_exact(e.regs[r]) and e.regs[r].reg == regs0[r].reg for e in entries)]
        base = entries[0].copy()
        base.flags = None
        for e in entries[1:]:
            base = h.join(base, e, 'join', ((), (), h.TYPE_BOUNDS))
        whole = {r: self.common([(e.regs[r].iv.lo, e) for e in entries]) for r in cand}
        old = lambda e: e is not None and any(y in stale for x, _ in e.t for y in loop_syms(x))
        if stale:
            whole = {r: None if old(e) else e for r, e in whole.items()}
            base = h.project(base, tuple(sorted(stale)))
            base.env = self.without(base.env, set(LOOP_SYMS) - stale)
        # which of them change, and how: each is a symbol, about which everything simple that holds on the way in is supposed
        same = {r for r in cand if whole[r] is not None}
        moving = [r for r in cand if r not in same]
        others = [r for r in range(16) if r != RSP and r not in cand]
        for r in same:
            base.regs[r] = Val(regs0[r].reg, exact(whole[r]))
        st = State(list(base.regs), dict(base.stack), base.env)
        for _ in range(40):
            sym = {r: Aff.of(0, {'qq%sd%d' % (REGS[r], depth): 1}) for r in moving}
            fixed = [whole[r] for r in sorted(same)]
            vals, sub, unit = [], [dict() for _ in entries], {}
            for r in moving:
                st.regs[r] = Val(regs0[r].reg, exact(sym[r]))
                for e, s in zip(entries, sub):
                    s[sym[r].t[0][0]] = e.regs[r].iv.lo
            xs = self.bounds(fixed, base)
            facts = self.guesses([sym[r] for r in moving], xs, entries, sub)
            names1 = [sym[r].t[0][0] for r in moving]
            again = False
            for _ in range(30):
                pin = self.supposed(st, names1, [f + c[0] for f, c in facts.items()])
                rets = self.around(head, pin, depth)
                # a register found to change, or one whose new value is not known exactly
                more = {r for r in same if not all(x.regs[r] == pin.regs[r] for x in rets)}
                lost = {r for r in moving if not all(_exact(x.regs[r]) and x.regs[r].reg == regs0[r].reg for x in rets)}
                if more or lost:
                    if DEBUG: print(hex(head), "more", more, "lost", {r: [(x.regs[r]) for x in rets] for r in lost}, facts)
                    if more:  # (first things first: what is lost may have been so for want of a name)
                        same -= more
                        moving = sorted(set(moving) | more)
                    else:
                        moving = [r for r in moving if r not in lost]
                        others += lost
                        for r in lost:
                            st.regs[r] = base.regs[r]
                    again = True
                    break
                if self.weaken(st, rets, others):
                    continue
                new = [{sym[r].t[0][0]: x.regs[r].iv.lo for r in moving} for x in rets]
                if not self.drop(facts, rets, new):
                    break  # (in these units a bound may be missed: what has none is found out below)
            else:
                raise GiveUp()
            if not again:
                break
        else:
            raise GiveUp()
        if not rets:  # (no way back after all)
            return base, {}
        # Now the shape is known: how much each changes by on each way round. Some are sums of others.
        delta = {r: [x.regs[r].iv.lo - sym[r] for x in rets] for r in moving}
        ids = {sym[r].t[0][0]: r for r in moving}
        number = {r: all(not d.t for d in ds) for r, ds in delta.items()}
        basis, means = [], {}
        after = {r: [x.regs[r].iv.lo for x in rets] for r in moving}
        rank = lambda r: (not number[r], regs0[r].reg is not None, max(abs(q) for e in after[r] for _, q in e.t + ((0, 0),)), r)
        for r in sorted(moving, key=rank):
            m = self.combination(r, basis, delta, number, entries, after, stale)
            if m is None:
                basis.append(r)
            else:
                means[r] = m
        if names is None:
            names = [self.fresh() for _ in basis]
        if len(names) < len(basis):
            raise NoName()
        defs, value, st2 = {}, {}, State(list(st.regs), dict(st.stack), base.env)
        for r, v in zip(basis, names):
            k = 0
            for d in delta[r]:
                d = d if number[r] else d.subst({x: Aff(0) for x in ids})
                k = gcd(k, d.c, *(q for _, q in d.t))
            first = [h.known(e.regs[r], e).iv.lo for e in entries]
            if not k:  # (only the ways in differ)
                k = gcd(0, *(q for f in first for q in [f.c] + [q for _, q in f.t]))
            k = k or 1
            if not number[r] or not all((f - first[0].c).divisible(k) for f in first):
                k = 1
            rest = first[0].c % k
            value[r] = Aff(rest, ((v, k),))
            unit[r] = (k, rest, v)
            defs[v] = r
            st2.regs[r] = Val(regs0[r].reg, exact(value[r]))
        for r, (combo, c) in means.items():
            e = c
            for b, q in combo.items():
                e = e + value[b].scale(q)
            st2.regs[r] = Val(regs0[r].reg, exact(e))
        # the same again, in those symbols (a pointer's counts elements)
        syms = [unit[r][2] for r in basis]

        def at(x):  # what the symbols are in state x
            return {unit[r][2]: self.over(h.known(x.regs[r], x).iv.lo - unit[r][1], unit[r][0]) for r in basis}
        sub = [at(e) for e in entries]
        scales = sorted({abs(unit[r][0]) for r in basis} | {1})
        xs = []
        told = self.told(st2, defs) if depth == 0 else None
        st2.env = self.without(st2.env, told)
        for f in self.bounds(fixed, base) + [h.known(e.regs[r], e).iv.lo for r in basis for e in entries]:
            for k in scales:
                g = f - f.c
                if f.t and g.divisible(k) and self.plain(f, told) and not old(f):
                    g = Aff(f.c // k, tuple((x, q // k) for x, q in g.t))
                    if g not in xs:
                        xs.append(g)
        cmps = []
        facts = self.guesses([Aff.of(0, {v: 1}) for v in syms], xs[:12], entries, sub)
        still = [q for q in moving if number[q] and not any(d.c for d in delta[q])]
        for q in still if len(entries) > 1 else ():  # (set before the loop, in more than one way: what they are multiples of,
            if q in basis:  #                           and how they compare with each other)
                k, v = unit[q][0], Aff.of(0, {unit[q][2]: 1})
                for m in (64, 32, 16, 8, 4, 2):
                    if all(divisible(s[unit[q][2]], m, e.env) for s, e in zip(sub, entries)):
                        st2.env[dsym(v, m)] = (0, 0)
                        break
                for e in (st2.regs[p].iv.lo for p in still if p in means):
                    for j in {1, k} if len(e.t) > 1 and unit[q][2] not in dict(e.t) and self.plain(e, told) else ():
                        if (e - e.c).divisible(j):
                            d = v - Aff(0, tuple((x, c // j) for x, c in e.t))
                            for f in (d, -d):
                                self.guess(f, entries, sub, facts)
        for p in still if len(entries) > 1 else ():
            e = st2.regs[p].iv.lo
            if p in means and sum(x in syms for x, _ in e.t) > 1 and self.plain(e, told):
                for x in [Aff(0)] + xs[:12]:
                    for f in (e - x, x - e):
                        self.guess(f - f.c, entries, sub, facts)
        pin = self.supposed(st2, syms, [f + c[0] for f, c in facts.items()])
        self.around(head, pin, depth, cmps)
        for a, b in cmps:  # (and whatever the loop compares)
            if _exact(a) and _exact(b) and a.reg == b.reg:
                d = a.iv.lo - b.iv.lo
                g = gcd(0, *(q for _, q in d.t))
                if d.t and self.plain(d, told) and any(x in syms for x, _ in d.t) and all(x in syms or not x.startswith('qq') for x, _ in d.t):
                    d = Aff(0, tuple((x, q // g) for x, q in d.t))
                    for f in (d, -d):
                        if f not in facts:
                            self.guess(f, entries, sub, facts, (2, 1, 0, -1, -2))
        for _ in range(60):
            pin = self.supposed(st2, syms, [f + c[0] for f, c in facts.items()])
            rets = self.around(head, pin, depth)
            if self.weaken(st2, rets, others):
                continue
            new = []
            for x in rets:
                if not all(_exact(x.regs[r]) for r in basis):
                    raise GiveUp()
                new.append(at(x))
            if not self.drop(facts, rets, new):
                far = self.far(basis, syms, pin, entries + rets, sub + new)
                if far:
                    return self.solve(head, entries, depth, names, skip | far, stale)
                break
        else:
            raise GiveUp()
        # (no more than an invariant can hold: not what the others say)
        pin = self.supposed(st2, syms, self.few(st2, syms, [f + c[0] for f, c in facts.items()]))
        return pin, defs

    def told(self, st, defs=None):
        """The loop symbols that a register of st tells."""
        return set(self.h.defs(st, defs))

    def plain(self, e, told):
        """Does e speak only of what an invariant can: no loop symbol but those told?"""
        return told is None or not any(y not in told for x, _ in e.t for y in loop_syms(x))

    def without(self, env, told):
        out = {x: r for x, r in env.items() if x == '<=' or told is None or not loop_syms(x.rstrip('%')) - told}
        if '<=' in out:
            out['<='] = tuple(f for f in out['<='] if self.plain(f, told))
            if not out['<=']:
                del out['<=']
        return out

    def few(self, st, syms, facts):
        """The facts without those that follow from the others."""
        kept = sorted(facts, key=lambda f: (len(f.t), repr(f)), reverse=True)
        for f in list(kept):
            rest = [g for g in kept if g is not f]
            if leq(f, Aff(0), self.supposed(st, syms, rest).env):
                kept = rest
        return kept

    def restated(self, st):
        """st with the registers whose values speak of symbols that none tells any more stated through new symbols,
        which they define, and what is then known of those."""
        told = self.told(st)
        free = [v for v in LOOP_SYMS if v not in told]
        new, sub, env0 = [], {}, st.env
        st = State(list(st.regs), dict(st.stack), st.env)
        for r, v in enumerate(st.regs):
            if not _exact(v) or r == RSP or self.plain(v.iv.lo, told) or not free:
                continue
            for w, e in sub.items():
                d = v.iv.lo - e
                if not d.t:
                    st.regs[r] = Val(v.reg, exact(Aff.of(d.c, {w: 1})))
                    break
            else:
                w, e = free.pop(0), v.iv.lo
                k = gcd(0, *(q for _, q in e.t))
                e = Aff(e.c // k, tuple((x, q // k) for x, q in e.t))
                new.append(w)
                sub[w] = e
                st.regs[r] = Val(v.reg, exact(Aff(v.iv.lo.c % k, ((w, k),))))
        if not new:
            return self.h.project(st, tuple(v for v in LOOP_SYMS if v not in told)) if \
                any(loop_syms(x.rstrip('%')) - told for x in env0 if x != '<=') else st
        told2 = told | set(new)
        # (the new names may be old ones: what is asked about them is asked of their values, in the state as it was)
        things = [Aff.of(0, {x: 1}) for x in sorted(told)] + self.bounds([], st)
        facts = {}
        old = State(st.regs, st.stack, env0)
        here = [Aff.of(0, {w: 1}) for w in new]
        for a, x in enumerate(here):
            for y in here[:a] + [Aff(0)] + things:
                for f in (x - y, y - x):
                    self.guess(f, [old], [sub], facts, (2, 1, 0, -1, -2))
        st.env = self.without(env0, told)
        facts = self.few(st, new, [f + c[0] for f, c in facts.items()])
        st = self.supposed(st, new, facts)
        st.env = {x: r for x, r in st.env.items() if x == '<=' or not loop_syms(x.rstrip('%')) - told2}
        gone = lambda v: any(e is not None and not self.plain(e, told2) for e in (v.iv.lo, v.iv.hi, v.iv.an))
        low = lambda v: TOP if gone(v) else v
        st.regs = [low(v) for v in st.regs]
        st.stack = {o: (n, v) for o, (n, v) in st.stack.items() if not gone(v)}
        return st

    def over(self, e, k):
        if not e.divisible(k):
            raise GiveUp()
        return Aff(e.c // k, tuple((x, q // k) for x, q in e.t))

    def bounds(self, fixed, st):
        """What the counters may be compared with: the values that stay, the arguments, the sizes of the regions."""
        out = []
        for e in fixed + [Aff.of(0, {x: 1}) for x in sorted(st.env) if x[0] == 'r' and not x.endswith('%')] + \
                [size for _, (size, _) in sorted(self.cx.regions.items())]:
            if e.t and e not in out:
                out.append(e)
        return out[:10]

    def weaken(self, st, rets, others):
        """What of the other registers and of the stack a turn does not preserve is forgotten. Was there any?"""
        changed = False
        for r in others:
            if not is_top(st.regs[r]) and not all(val_entails(x.regs[r], st.regs[r], x.env) for x in rets):
                v = st.regs[r]
                wide = next((Val(None, iv(Aff(0), Aff(b))) for b in (255, 65535, (1 << 32) - 1) if v.reg is None and all(
                    val_entails(x.regs[r], Val(None, iv(Aff(0), Aff(b))), x.env) for x in rets)
                    and val_entails(v, Val(None, iv(Aff(0), Aff(b))), st.env)), TOP)
                st.regs[r] = wide
                changed = True
        for o in list(st.stack):
            if not all(x.stack.get(o) == st.stack[o] for x in rets):
                del st.stack[o]
                changed = True
        return changed

    def far(self, regs, syms, pin, states, subs):
        """The registers whose symbols leave the range supposed for them, where no fact gives one."""
        return {r for r, x in zip(regs, syms) for s, sub in zip(states, subs)
                if pin.env[x][0] == -FAR and not leq(Aff(-FAR), sub[x], s.env) or
                pin.env[x][1] == FAR and not leq(sub[x], Aff(FAR), s.env)}

    def drop(self, facts, rets, new):
        """Weaken or drop the inequalities that do not hold after a turn. Was there any?"""
        bad = False
        for f, c in list(facts.items()):
            while c and not all(leq(f.subst(s) + c[0], Aff(0), x.env) for x, s in zip(rets, new)):
                bad, c = True, c[1:]
                facts[f] = c
            if not c:
                del facts[f]
        return bad

    def combination(self, r, basis, delta, number, entries, after, stale):
        """({register: factor}, rest) if r is a sum of multiples of the registers in basis, and what stays the same."""
        if not number[r]:
            for b in basis:
                for k in (1, 2, 4, 8, -1):  # (the same multiple and difference on the way in and after each turn)
                    rest = self.entry_rest(r, {b: k}, entries, stale)
                    if not number[b] and rest is not None and all(x - y.scale(k) == rest for x, y in zip(after[r], after[b])):
                        return {b: k}, rest
            return None
        still = lambda a: number[a] and not any(d.c for d in delta[a])
        fixed = [b for b in basis if still(b)]  # (they differ only from one way in to another)
        ones = [{b: k} for b in fixed for k in (1, 2, 4, 8, -1, -2, -4, -8)]

        def with_rest(combo):
            """combo, and what it takes of those that stay, and the rest"""
            for more in ([{}] if combo else []) + ones + [{**x, **y} for x in ones for y in ones if min(x) < min(y)]:
                rest = self.entry_rest(r, {**combo, **more}, entries, stale)
                if rest is not None:
                    return {**combo, **more}, rest
            return None
        if still(r):
            return with_rest({})
        use = [b for b in basis if number[b] and not still(b)]
        rows = [[Fraction(delta[b][w].c) for b in use] + [Fraction(delta[r][w].c)] for w in range(len(delta[r]))]
        n, lead = len(use), []
        for col in range(n):
            p = next((i for i in range(len(lead), len(rows)) if rows[i][col]), None)
            if p is None:
                return None  # (never: the registers of basis are independent)
            k = len(lead)
            rows[k], rows[p] = rows[p], rows[k]
            rows[k] = [x / rows[k][col] for x in rows[k]]
            for i in range(len(rows)):
                if i != k and rows[i][col]:
                    rows[i] = [x - rows[i][col] * y for x, y in zip(rows[i], rows[k])]
            lead.append(col)
        if any(row[n] for row in rows[len(lead):]):
            return None
        combo = {b: rows[i][n] for i, b in enumerate(use) if rows[i][n]}
        if not combo or any(q.denominator != 1 for q in combo.values()):
            return None
        combo = {b: int(q) for b, q in combo.items()}
        return with_rest(combo)

    def entry_rest(self, r, combo, entries, stale):
        rests = []
        for e in entries:
            x = e.regs[r].iv.lo
            for b, q in combo.items():
                x = x - e.regs[b].iv.lo.scale(q)
            rests.append((x, e))
        rest = self.common(rests)
        return None if rest is None or any(y in stale for x, _ in rest.t for y in loop_syms(x)) else rest

    def common(self, exprs):
        """An expression that has each of the values given [(expression, state)] in its state, or None: 0 where n is 0, and
        n where it is not, are both n."""
        in_state = lambda x, e: self.h.known(Val(None, exact(x)), e).iv.lo
        here = [in_state(x, e) for x, e in exprs]
        if all(x == here[0] for x in here):
            return here[0]
        for x in here + [x for x, _ in exprs]:
            if x.t and not any(loop_syms(s) for s, _ in x.t) and all(in_state(x, e) == y for y, (_, e) in zip(here, exprs)):
                return x
        return None

    # ------------------------------------------------------------ the whole function

    def certificate(self):
        pins, used = {}, {}
        while True:
            states, entering = self.expand(pins)
            todo = [h for h in self.heads if h in entering and h not in pins]
            if not todo:
                return states, pins
            head = todo[0]
            around = {v for h, (_, defs) in pins.items() if head in self.body[h] for v in defs}
            ways = entering[head]
            used = {y for s in ways for v in list(s.regs) + [v for _, v in s.stack.values()]
                    for e in (v.iv.lo, v.iv.hi, v.iv.an) if e is not None for x, _ in e.t for y in loop_syms(x)}
            try:
                pin, defs = self.solve(head, ways, 0, [v for v in LOOP_SYMS if v not in around | used])
            except NoName:  # (then those of loops left behind are used again)
                free, out = [v for v in LOOP_SYMS if v not in around], tuple(used - around)
                try:
                    pin, defs = self.solve(head, ways, 0, free, stale=frozenset(out))
                except NoName:  # (or nothing is said any more of what was said in them)
                    ways = [self.h.project(self.h.solve(s, 0, out), out) for s in ways]
                    pin, defs = self.solve(head, ways, 0, free)
            pins[head] = pin, self.h.defs(pin, defs)

    def leave(self, st, target, pins):
        """st without the symbols of the loops that target is not in."""
        out = tuple(v for h, (_, defs) in pins.items() if target not in self.body[h] for v in defs
                    if not any(target in self.body[g] and v in d for g, (_, d) in pins.items()))
        if not out:
            return st
        new = self.h.solve(st, 0, out)
        for f in st.env.get('<=', ()):  # (j = k - n, as i = n: that j was not negative is to be said of k - n)
            for x, q in f.t:
                if x in out and abs(q) == 1 and leq(Aff(0), f, st.env):
                    e, (lo, hi) = Aff(0, ((x, 1),)) - f.scale(q), srange(x, st.env)
                    for g in (Aff(lo) - e, e - hi):
                        if not leq(g, Aff(0), new.env):
                            new.env = add_fact(new.env, g)
        return new

    def expand(self, pins):
        """Every state the points are reached in, from the entry and the invariants of the loops in pins, ways that
        join kept apart: ({point: [state]}, {head of another loop: [state]})."""
        states, entering, todo = {}, {}, []

        def reach(q, st):
            if q in pins:
                if q not in states:
                    states[q] = [pins[q][0]]
                    todo.append((q, pins[q][0]))
                return
            st = self.leave(State(st.regs, st.stack, st.env), q, pins)
            if any(r[0] > r[1] for x, r in st.env.items() if x != '<=' and not x.endswith('%')):
                return
            if q not in self.heads:
                st = self.restated(st)
            have = (entering if q in self.heads else states).setdefault(q, [])
            if any(entails(st, c, self.h.defs(c)) is None for c in have):
                return
            have.append(st)
            if len(have) > MAX_CASES:
                raise GiveUp()
            if q not in self.heads:
                todo.append((q, st))
        reach(self.lo, initial_state(self.contract))
        while todo:
            todo.sort(key=lambda x: -self.order[x[0]])
            p, st = todo.pop()
            before = len(self.cx.violations)
            for q, s in self.walk(p, st):
                reach(q, s)
            if len(self.cx.violations) > before:  # (the verifier would say the same: no need to go on)
                raise GiveUp()
        return states, entering


def counted(fn, contract, callees, extra, helpers):
    """The first loop, as a set, if it is over after a few turns whatever the arguments are (a number divided by
    ten until nothing is left of it): then its turns can be told apart. Else an empty set."""
    try:
        r = _Relations(fn, contract, callees, extra, helpers)
        todo, head, turns = [(r.lo, initial_state(contract))], None, 0
        while todo and r.steps < 4000:
            p, st = todo.pop(0)
            for q, s in r.walk(p, st):
                if any(a > b for x, (a, b) in ((x, i) for x, i in s.env.items() if x != '<=' and not x.endswith('%'))):
                    continue
                if q in r.heads:
                    if head in (None, q):
                        head, turns = q, turns + 1
                        if turns > TURNS:
                            return frozenset()
                    elif q not in r.body[head]:  # (beyond the first; one inside it has to end as well)
                        continue
                if len(todo) > 8:
                    return frozenset()
                todo.append((q, s))
        return frozenset() if todo or head is None else frozenset((head,))
    except (GiveUp, Violation, Unsupported):
        return frozenset()


def relate(fn, contract, callees, extra, helpers, work=1 << 60):
    """A certificate, or None."""
    # (more inequalities are tried at a time than a state of the verifier's keeps)
    most, domain.MAX_FACTS = domain.MAX_FACTS, 64
    asked = [0]

    def refute(d, env):
        if helpers.refuted(d, env):
            return True
        asked[0] += 1 + len(env.get('<=', ())) ** 2 // 8  # (the more there is to go by, the longer it takes)
        if asked[0] > work:
            raise GiveUp()
        return False
    quick, domain.REFUTE[0] = domain.REFUTE[0], refute
    helpers.forget()  # (an answer left by earlier work would not be counted, and the outcome would depend on it)
    try:
        r = _Relations(fn, contract, callees, extra, helpers)
        if not r.heads:
            return None
        states, pins = r.certificate()
        out = {}
        for p, sts in states.items():
            if p == r.lo and p not in r.heads:
                continue
            js = []
            for st in sts:
                j = helpers.to_json(st, pins[p][1] if p in pins else None, r.cx.contract)
                if j not in js:
                    js.append(j)
            out[str(p - r.lo)] = js[0] if len(js) == 1 else js
        return {'points': out}
    except (GiveUp, Violation, Unsupported):
        return None
    finally:
        domain.MAX_FACTS, domain.REFUTE[0] = most, quick
        COST[0] = asked[0]
