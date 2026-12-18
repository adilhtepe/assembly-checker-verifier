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
from .domain import typed, Aff, Val, TOP, LOOP_SYMS, loop_syms, exact, iv, amin, amax, leq, is_top, val_entails, srange, add_fact, divisible, dsym, derived, quotient, val_subst, MAX_NAME
from .semantics import CALLEE_SAVED, State, Ctx, Violation, initial_state, step, entails
from .x86 import REGS, RAX, RSP, Unsupported

MAX_CASES = 16
TURNS = 24       # of a loop, each with an invariant of its own, at most
PATHS = 64       # ways round a loop looked at, at most
WAYS = 3         # into a loop tried as its head, at most
DEBUG = False
COST = [0]       # (what the last one took: to set the limits by)
FAR = 1 << 62    # a counter is supposed to stay within this
STEPS = 100000    # instructions stepped for one function, at most


class GiveUp(Exception):
    pass


def _exact(v):
    return v.iv.st == 0


class NoName(GiveUp):
    pass


# Instructions that read and write what their operands say and no other register. The first operand of those in WRITE
# is written only.
WRITE = {'mov', 'movzx', 'movsx', 'movsxd', 'lea', 'pop'}
PLAIN = WRITE | {'add', 'or', 'and', 'sub', 'xor', 'cmp', 'test', 'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'sar', 'imul',
                 'jmp', 'jcc', 'nop', 'endbr64', 'cmov', 'setcc', 'push', 'bt', 'movq', 'movd', 'movups', 'movaps', 'movupd', 'movapd',
                 'movdqu', 'movdqa', 'paddq', 'paddd', 'pxor', 'por', 'pand', 'vmovdqu', 'vmovdqa', 'vmovups', 'vmovaps',
                 'vmovupd', 'vmovapd', 'vpaddq', 'vpaddd', 'vzeroupper', 'ud2', 'int3'}
PARTS = {'imul', 'shr', 'and', 'tzcnt', 'lzcnt', 'popcnt', 'bsf', 'bsr', 'div'}
SETS_FLAGS = {'cmp', 'test', 'sub', 'add', 'dec', 'inc', 'ucomisd', 'ucomiss', 'comisd', 'comiss', 'bt', 'and', 'or', 'xor', 'shr', 'sar', 'shl',
              'neg', 'imul'}
EVERY = frozenset(range(16))


def alive_before(i, live):
    """The registers whose values may matter before instruction i, if those in live do after it. (Too many, where it
    is not one of the plain ones. A mistake here would lose a proof and no more.)"""
    if i.mnem == 'ret':
        return frozenset((RAX, RSP) + CALLEE_SAVED)
    if i.mnem not in PLAIN:
        return EVERY
    ops, out = i.ops or (), set(live) | {RSP}
    if i.mnem == 'xor' and ops[0] == ops[1] and ops[0][0] == 'r' and ops[0][2] >= 4:
        return frozenset(out - {ops[0][1]})
    if i.mnem in WRITE and ops and ops[0][0] == 'r' and ops[0][2] >= 4:
        out.discard(ops[0][1])
        ops = ops[1:]
    for o in ops:
        if o[0] in 'rh':
            out.add(o[1])
        elif o[0] == 'm':
            out |= {r for r in o[1:3] if isinstance(r, int)}
    return frozenset(out | {RSP})


class _Relations:
    def __init__(self, fn, contract, callees, extra, helpers, way=0, apart=False, named=False):
        self.fn, self.contract, self.h, self.way = fn, contract, helpers, way
        self.apart, self.several = apart, False
        self.cx = Ctx(contract, callees, strict=False, image=fn.image, bounds=fn.spans)
        self.lo, self.cache, self.steps, self.names = fn.addr, {}, 0, 0
        self.extra, self.named, self.births = sorted(extra), named, set()
        self.asked_at = {}
        self.solved, self.hits = {}, [0, 0]
        self.graph()
        self.live = self.alive() if apart else dict.fromkeys(self.points, EVERY)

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
        self.seen = seen
        if self.named:
            self.births = self.unknown(sorted(seen))
            targets |= self.births
        self.points = targets | {self.lo}
        self.succ = {p: self.succs(p) for p in self.points}
        rev = {}
        for p, qs in self.succ.items():
            for q in qs:
                rev.setdefault(q, set()).add(p)
        state, order, stack = {self.lo}, [], [(self.lo, iter(self.succ[self.lo]))]
        while stack:
            p, it = stack[-1]
            q = next(it, None)
            if q is None:
                order.append(p)
                stack.pop()
            elif q not in state:
                state.add(q)
                stack.append((q, iter(self.succ[q])))
        self.order = {p: k for k, p in enumerate(reversed(order))}  # (what comes first, first)
        self.body, self.doors, self.asked = {}, 1, set()
        self.loops(set(self.order), rev)
        self.heads = sorted(self.body, key=lambda h: self.order[h])

    def unknown(self, pcs):
        """The points where a value known by its range only has just come about (a length read from memory, a part of
        a word) and may go into an address, or be compared with what does: there an invariant can name it."""
        insns, use = [self.insn(pc) for pc in pcs], set()
        regs = lambda o: {o[1]} if o[0] in 'rh' else {r for r in o[1:3] if isinstance(r, int)} if o[0] == 'm' else set()
        for i in insns:
            for o in i.ops or ():
                if o[0] == 'm' and i.mnem != 'lea':
                    use |= regs(o)
        while True:
            more = set()
            for i in insns:
                ops = [o for o in i.ops or () if isinstance(o, tuple)]
                if len(ops) > 1 and ops[0][0] == 'r':
                    if ops[0][1] in use and (i.mnem == 'lea' or ops[1][0] == 'r') or i.mnem == 'cmp' and regs(ops[1]) & use:
                        more |= regs(ops[0]) | (regs(ops[1]) if i.mnem == 'lea' or ops[1][0] == 'r' else set())
            if more <= use:
                break
            use |= more
        self.use = use
        out, at = set(), dict(zip(pcs, insns))
        for i in insns:
            ops = i.ops or ()
            if not ops or ops[0][0] != 'r' or ops[0][1] not in use or ops[0][1] == RSP:
                continue
            if not (i.mnem in ('mov', 'movzx', 'movsx', 'movsxd') and len(ops) > 1 and (ops[1][0] == 'm' or i.mnem != 'mov') or i.mnem in PARTS or i.mnem == 'cmov'):  # (cmov: the least of two)
                continue
            pc = p = i.addr + i.size
            while pc in at and at[pc].mnem not in SETS_FLAGS:  # (a comparison made before and used after would be lost)
                if at[pc].mnem in ('jcc', 'cmov', 'setcc', 'adc', 'sbb'):
                    p = pc + at[pc].size
                if at[pc].mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                    break
                pc += at[pc].size
            if p in at and self.needs(i.addr + i.size, ops[0][1]):
                out.add(p)
        return out

    def needs(self, pc, r):
        """May the value register r has at pc go into an address, or be compared, before it is replaced? Not if it is
        only stored, or moved where nothing of that is done (a byte to fill with, in a register that was an index)."""
        if (pc, r) in self.asked_at:
            return self.asked_at[pc, r]
        self.asked_at[pc, r] = out = self._needs(pc, r)
        return out

    def _needs(self, pc, r):
        moves = ('mov', 'movzx', 'movsx', 'movsxd')
        plain = moves + ('lea', 'movd', 'movq')
        known = set(plain) | SETS_FLAGS | PARTS | {'jmp', 'jcc', 'nop', 'cmov', 'setcc'}
        todo, seen = [pc], set()
        while todo:
            pc = todo.pop()
            while pc not in seen:
                seen.add(pc)
                if len(seen) > 400 or not self.fn.holds(pc):
                    return True
                i = self.insn(pc)
                if i.mnem in ('ret', 'ud2', 'int3'):
                    break
                ops = [o for o in i.ops or () if isinstance(o, tuple)]
                gpr = [o for o in ops if o[0] in 'rh']
                if i.mnem in ('div', 'idiv', 'mul') or i.mnem == 'imul' and len(ops) < 2 or i.mnem not in known and (gpr or not ops):
                    return True  # (registers it uses besides those it names)
                if any(o[0] == 'm' and r in (o[1], o[2]) for o in ops):
                    return True  # (an address)
                dst = ops[0] if ops else None
                mine = lambda o: o[0] in 'rh' and o[1] == r
                put = dst is not None and dst[0] == 'r' and dst[1] == r and len(ops) > 1 and (
                    i.mnem in plain and dst[2] >= 4 and not mine(ops[1]) or i.mnem == 'xor' and ops[1] == dst)
                read = any(mine(o) for o in ops[1:]) and not (i.mnem == 'xor' and put) or dst is not None and mine(dst) and not put
                if read and not (i.mnem == 'mov' and dst[0] == 'm' or dst[0] in 'xy' or
                                 i.mnem in moves and dst[0] == 'r' and dst[1] != r and dst[1] not in self.use):
                    return True  # (compared, or worked with, or put where an address is made)
                if put:
                    break
                if i.mnem == 'jmp':
                    pc = i.target
                    continue
                if i.mnem == 'jcc':
                    todo.append(i.target)
                pc += i.size
        return False

    def christen(self, st, q, fresh):
        """st at point q, with a symbol for each value that is known by its range only and may be used again."""
        for r, v in enumerate(st.regs):
            if v.iv.st == 0 or r == RSP or r not in self.live[q] & self.use or v.iv.lo is None or v.iv.hi is None or typed(v.reg):
                continue
            if amax(v.iv.hi, st.env) - amin(v.iv.lo, st.env) > FAR or not self.needs(q, r):
                continue
            w = fresh()
            if w is None:
                break
            lo, hi, x = v.iv.lo, v.iv.hi, Aff(0, ((w, 1),))
            env = dict(st.env)
            env[w] = amin(lo, env), amax(hi, env)
            for f in (lo - x, x - hi):
                env = add_fact(env, f)
            g = st.copies.get(r)
            same = {r} | {p for p, h in st.copies.items() if h == g and st.regs[p].reg == v.reg and st.regs[p].iv.st != 0}
            st = State([Val(v.reg, exact(x)) if p in same else u for p, u in enumerate(st.regs)], st.stack, env)
        return st

    def loops(self, within, rev):
        """Finds the loops among the points within: {head: its points}, in self.body. A loop is a set of points each of
        which leads to each other; what is left of it without its head may have loops inside (Bourdoncle). Where it can
        be entered at more places than one, any of them may be the head: self.way says which is taken."""
        for part in self.parts(within):
            ins = sorted((p for p in part if p == self.lo or any(q not in part and q in self.order for q in rev.get(p, ()))),
                         key=lambda p: self.order[p])
            if len(ins) > 1:
                self.doors = max(self.doors, len(ins))
            head = ins[self.way % len(ins)]
            self.body[head] = part
            self.loops(part - {head}, rev)

    def parts(self, within):
        """The sets of points that lead to each other, staying within (Tarjan), where there is a way round."""
        num, low, held, out = {}, {}, [], []
        for root in sorted(within, key=lambda p: self.order[p]):
            if root in num:
                continue
            num[root] = low[root] = len(num)
            held.append(root)
            stack = [(root, iter(self.succ[root]))]
            while stack:
                p, it = stack[-1]
                q = next(it, None)
                if q is None:
                    stack.pop()
                    if stack:
                        low[stack[-1][0]] = min(low[stack[-1][0]], low[p])
                    if low[p] == num[p]:
                        k = held.index(p)
                        part = set(held[k:])
                        del held[k:]
                        if len(part) > 1 or p in self.succ[p]:
                            out.append(part)
                elif q in within:
                    if q not in num:
                        num[q] = low[q] = len(num)
                        held.append(q)
                        stack.append((q, iter(self.succ[q])))
                    elif q in held:
                        low[p] = min(low[p], num[q])
        return out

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

    def alive(self):
        """{point: the registers whose values may matter there}."""
        live, todo = {p: frozenset() for p in self.points}, True
        while todo:
            todo = False
            for p in sorted(self.points, reverse=True):
                run, pc = [], p
                while not run or pc not in self.points:
                    run.append(self.insn(pc))
                    pc += run[-1].size
                    if run[-1].mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind'):
                        break
                now = frozenset() if run[-1].mnem in ('jmp', 'ret', 'ud2', 'int3', 'jmp_ind') else live[pc]
                for i in reversed(run):
                    if i.mnem in ('jmp', 'jcc'):
                        now |= live[i.target] if i.target in live else EVERY
                    now = alive_before(i, now)
                if now != live[p]:
                    live[p], todo = now, True
        return live

    # ------------------------------------------------------------ walking

    def walk(self, p, st, cmps=None):
        """Where the walk from point p in state st leads: [(point, state)]. As the verifier goes, with one cmov split."""
        out, walks = [], [(p, st.copy())]
        self.cx.split, self.cx.fork = True, 3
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
                        if not self.over_at_once(q, [s], depth):
                            s = self.inner(q, self.christen(s, q, self.fresh) if self.named else s, depth + 1)
                    elif q in self.births:
                        s = self.christen(s, q, self.fresh)
                    todo.append((q, s))
                if len(out) + len(todo) > PATHS:
                    raise GiveUp()
        return out

    def over_at_once(self, q, ways, depth):
        """Is the loop at q, entered so, one in the graph only: come to again it is always left? Then it is none. (What
        is a loop inside another depends on which way into that is taken for its head.)"""
        if self.doors < 2 or q in self.asked:
            return False
        self.asked.add(q)
        todo = ways
        try:
            for _ in range(2):
                todo = [x for s in todo for x in self.around(q, s, depth)]
        except GiveUp:
            return False
        if not todo:
            self.heads = [h for h in self.heads if h != q]
        return not todo

    def inner(self, q, st, depth):
        if depth > 2:
            raise GiveUp()
        # (asked again and again as the loop around is solved, often with nothing changed)
        key = (q, depth, tuple(st.regs), tuple(sorted(st.stack.items())), tuple(sorted(st.env.items(), key=lambda x: x[0])))
        out = self.solved.get(key)
        self.hits[out is not None] += 1
        if out is None:
            try:
                out = self.solve(q, [st], depth)[0]
            except GiveUp:
                if self.steps <= STEPS:
                    self.solved[key] = GiveUp
                raise
            self.solved[key] = out
        elif out is GiveUp:
            raise GiveUp()
        return out.copy()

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
        have = []
        for f in old + many:  # (not what another one says by itself: x < 4*n next to x < n)
            if amax(f, env) > 0 and not any(amax(f - g, env) <= 0 for g in have):
                have = [g for g in have if amax(g - f, env) > 0] + [f]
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
            [-max(amax(d, e.env) for d, e in zip(ds, entries))] if len(f.t) == 1 or self.apart else []
        first = [c for c in first if abs(c) < (1 << 40 if len(f.t) == 1 or all(not d.t for d in ds) else 64)]  # (2 <= n + 2)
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
        most = {}
        for _ in range(40):
            sym = {}
            for r in moving:  # (a pointer goes by whole elements, as far as is known: 8*x is its offset, not x)
                m, c = 1, 0
                for k in (8, 4, 2) if self.apart and st.regs[r].reg is not None else ():
                    c = entries[0].regs[r].iv.lo.c % k
                    if k <= most.get(r, 8) and all((e.regs[r].iv.lo - c).divisible(k) for e in entries):
                        m = k
                        break
                sym[r] = Aff(c if m > 1 else 0, (('qq%sd%d' % (REGS[r], depth), m),))
            count = lambda r, e: self.over(e - sym[r].c, sym[r].t[0][1])
            fixed = [whole[r] for r in sorted(same)]
            vals, sub, unit = [], [dict() for _ in entries], {}
            for r in moving:
                st.regs[r] = Val(regs0[r].reg, exact(sym[r]))
                for e, s in zip(entries, sub):
                    s[sym[r].t[0][0]] = count(r, e.regs[r].iv.lo)
            xs = self.bounds(fixed, base)
            facts = self.guesses([Aff(0, ((sym[r].t[0][0], 1),)) for r in moving], xs, entries, sub)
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
                odd = [r for r in moving if not all((x.regs[r].iv.lo - sym[r].c).divisible(sym[r].t[0][1]) for x in rets)]
                if odd:
                    for r in odd:
                        most[r] = sym[r].t[0][1] // 2
                    again = True
                    break
                new = [{sym[r].t[0][0]: count(r, x.regs[r].iv.lo) for r in moving} for x in rets]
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
        after = {r: [x.regs[r].iv.lo for x in rets] for r in moving}
        rank = lambda r: (not number[r], regs0[r].reg is not None, max(abs(q) for e in after[r] for _, q in e.t + ((0, 0),)))

        def chosen(order):
            basis, means = [], {}
            for r in order:
                m = self.combination(r, basis, delta, number, entries, after, stale)
                if m is None:
                    basis.append(r)
                else:
                    means[r] = m
            return basis, means
        basis, means = chosen(sorted(moving, key=lambda r: (rank(r), r)))
        if sum(number[r] for r in basis) > 1:  # (one up by 16, one down by 8: the first goes by a multiple of the second only)
            pace = lambda r: max(abs(d.c) for d in delta[r]) if number[r] else 0
            other = chosen(sorted(moving, key=lambda r: (rank(r), pace(r), r)))
            if len(other[0]) < len(basis):
                basis, means = other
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
            rest = Aff(first[0].c % k)
            if not number[r]:
                k, rest = 1, Aff(0)
            elif self.apart and len(first) == 1 and first[0].t and amax(first[0], entries[0].env) - amin(first[0], entries[0].env) > FAR and \
                    self.plain(first[0], set()):  # (on from what may be any number: how far it has come since)
                rest = first[0]
            elif not all((f - first[0].c).divisible(k) for f in first):
                if self.apart and len(first) == 1 and self.plain(first[0], self.told(State([st.regs[q] if q in same else TOP for q in range(16)], {}, st.env))):  # (on from n - n mod 32, by 8 at a time)
                    rest = first[0]
                else:
                    k, rest = 1, Aff(0)
            value[r] = rest + Aff(0, ((v, k),))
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
        held, facts = facts, self.guesses([Aff.of(0, {v: 1}) for v in syms], xs[:12], entries, sub)
        if self.apart:  # (what held between the registers, said of the symbols: kept <= 4*read)
            into = {sym[r].t[0][0]: st2.regs[r].iv.lo for r in moving if sym[r].t[0][1] == 1}
            for f, c in held.items():
                f = f.subst(into)
                g = gcd(0, *(q for _, q in f.t))
                if len(f.t) > 1 and g == 1 and not any(x.startswith('qq') for x, _ in f.t) and self.plain(f, told) and any(x in syms for x, _ in f.t):
                    self.guess(f - f.c, entries, sub, facts, {f.c + c[0], f.c, 1, 0, -1})
        if self.apart:  # (kept <= read, counted on from where an earlier loop stopped)
            ends = []
            for z in xs[:8]:
                g = gcd(0, *(q for _, q in z.t))
                z = Aff(0, tuple((x, q // g) for x, q in z.t))
                if z not in ends and not any(v in syms for v, _ in z.t):
                    ends.append(z)
            for x in syms:
                for y in syms:
                    d = Aff.of(0, {x: 1}) - Aff.of(0, {y: 1})
                    if x != y and d not in facts:
                        for z in ends:
                            self.guess(d - z, entries, sub, facts)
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
        back = {}  # (a step that is not a number, as a symbol's value at the head says it: j - g, for j)
        for r in basis:
            ds = {d.subst({x: Aff(0) for x in ids}) for d in delta[r]}
            if not number[r] and len(ds) == 1 and unit[r][0] == 1:
                step = ds.pop()
                if self.plain(step, told) and not any(x in syms for x, _ in step.t):
                    back[unit[r][2]] = Aff.of(0, {unit[r][2]: 1}) - step
        for a, b in [(a, b) for a, b in cmps] + [(Val(a.reg, exact(a.iv.lo.subst({x: e}))), Val(b.reg, exact(b.iv.lo.subst({x: e}))))
                                                  for a, b in cmps if _exact(a) and _exact(b) for x, e in back.items()
                                                  if x in dict((a.iv.lo - b.iv.lo).t)]:  # (and whatever the loop compares)
            if _exact(a) and _exact(b) and a.reg == b.reg:
                d = a.iv.lo - b.iv.lo
                g = gcd(0, *(q for _, q in d.t))
                if d.t and self.plain(d, told) and any(x in syms for x, _ in d.t) and all(x in syms or not x.startswith('qq') for x, _ in d.t):
                    near = d.c // g
                    d = Aff(0, tuple((x, q // g) for x, q in d.t))
                    for f, c in ((d, near), (-d, -near)):
                        if f not in facts or self.apart:
                            tries = {2, 1, 0, -1, -2} | {c + 1, c, c - 1}
                            if self.apart:  # (compared before or after the step)
                                tries |= {c + j * q + i for x, q in f.t if x in syms for j in (1, -1) for i in (1, 0, -1)}
                            self.guess(f, entries, sub, facts, {c for c in tries if abs(c) < (64 if len(f.t) > 1 else 1 << 40)} | set(facts.get(f, ())))
        sums = [4, 8, 1, 2] if any(regs0[r].reg is not None for r in basis) else [1]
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
                if far and self.apart and sums and len(basis) > 1:  # (what one gains another loses: a pointer and the count left)
                    k, n = sums.pop(0), len(facts)
                    for a, x in enumerate(syms):
                        for b, y in enumerate(syms):
                            if a != b and (basis[b] in far or basis[a] in far) and (a < b or regs0[basis[b]].reg is not None):
                                for z in xs[:8]:  # (a pointer's in bytes, the count in elements of k)
                                    self.guess(Aff.of(0, {x: k, y: 1}) - z.scale(k), entries, sub, facts)
                    if len(facts) > n:
                        continue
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
                k = 1
                if self.apart:  # (a multiple of it, and what may be spoken of)
                    x, q = next((x, q) for x, q in e.t if not self.plain(Aff.of(0, {x: 1}), told))
                    k = dict(v.iv.lo.t).get(x, 0)
                    k = k // q if k % q == 0 else 0
                d = v.iv.lo - e.scale(k)
                if k and (not d.t or self.apart and self.plain(d, told)):
                    st.regs[r] = Val(v.reg, exact(d + Aff(0, ((w, k),))))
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
        if self.apart:  # (and with the sums and differences the registers hold)
            for e in [v.iv.lo for v in st.regs if _exact(v)] + things[len(told):]:
                g = gcd(0, *(q for _, q in e.t))
                e = Aff(0, tuple((x, q // g) for x, q in e.t)) if g else e
                if len(e.t) > 1 and self.plain(e, told) and e not in things and -e not in things:
                    things.append(e)
        facts = {}
        old = State(st.regs, st.stack, env0)
        here = [Aff.of(0, {w: 1}) for w in new]
        for a, x in enumerate(here):
            for y in here[:a] + [Aff(0)] + things:
                for f in (x - y, y - x):
                    self.guess(f, [old], [sub], facts, (2, 1, 0, -1, -2))
        if self.apart:  # (a fact that speaks of what is gone may hold of the new ones: 4*n + p <= m, with n/2 for n)
            for f in env0.get('<=', ()):
                out = [(x, k) for x, k in f.t if not self.plain(Aff.of(0, {x: 1}), told)]
                if len(out) == 1 and len(f.t) > 1:  # (g/2 <= n/2, with g's half for g)
                    for w in new:
                        self.guess(f - f.c + Aff.of(0, {out[0][0]: -out[0][1], w: out[0][1]}), [old], [sub], facts, (f.c, 1, 0, -1))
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
        out.sort(key=lambda e: amax(e, st.env) - amin(e, st.env) > FAR)  # (what may be anything, a caller's rbx, comes last)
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
                    if rest is not None and (all(x - y.scale(k) == rest for x, y in zip(after[r], after[b])) or not number[b] and
                                                               all(x == y.scale(k) for x, y in zip(delta[r], delta[b]))):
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
        pins = {}
        while True:
            states, entering = self.expand(pins)
            todo = [h for h in self.heads if h in entering and h not in pins]
            if not todo:
                if self.loose:  # (a way into a loop that was not there when it was solved)
                    raise GiveUp()
                return states, pins
            # (an inner loop that is come to before the head of the one around it, which has several ways in, is
            # solved twice: first for what that head is entered with)
            head = next((h for h in todo if not any(h in self.body[g] and g != h and g not in pins for g in self.heads)), todo[0])
            if self.over_at_once(head, entering[head], 0):
                continue
            around = {v for h, cases in pins.items() if head in self.body[h] for _, defs in cases for v in defs}
            ways = entering[head]
            self.several |= len(ways) > 1
            cases = []
            for some in [[w] for w in ways] if self.apart else [ways]:
                if not (cases and self.apart and any(entails(some[0], *case) is None for case in cases)):
                    cases.append(self.one(head, some, around))
            pins = {h: x for h, x in pins.items() if h not in self.body[head]}
            pins[head] = cases

    def one(self, head, ways, around):
        """The invariant of the loop at head, entered so, and what defines its symbols, those in around being taken."""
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
        return pin, self.h.defs(pin, defs)

    def needed(self, st, q):
        """st without the registers that are not read again from point q on, and without what is said of loop symbols
        that no value speaks of any more."""
        st = State([v if r in self.live[q] else TOP for r, v in enumerate(st.regs)], st.stack, st.env)
        spoken = {y for v in list(st.regs) + [v for _, v in st.stack.values()]
                  for e in (v.iv.lo, v.iv.hi, v.iv.an) if e is not None for x, _ in e.t for y in loop_syms(x)}
        gone = set(LOOP_SYMS) - spoken
        st.env = self.through(st.env, gone)
        env = {x: r for x, r in st.env.items() if x != '<=' and not loop_syms(x.rstrip('%')) & gone}
        for f in st.env.get('<=', ()):
            for x, k in f.t:
                if x in gone and x in st.env:  # (f is the least where k*x is)
                    end = st.env[x][0 if k > 0 else 1]
                    if abs(end) < FAR:
                        f = f.subst({x: Aff(end)})
            if not any(loop_syms(x) & gone for x, _ in f.t):
                env = add_fact(env, f)
        st.env = env
        return st

    def through(self, env, gone):
        """env, and what its facts say of the others through the symbols about to go: i <= n of i <= j and j <= n."""
        for x in sorted(gone):
            up, down = ([(f, k) for f in env.get('<=', ()) for y, k in f.t if y == x and (k > 0) == pos] for pos in (True, False))
            for f, k in up:
                for g, q in down:
                    e = f.scale(-q) + g.scale(k)
                    d = gcd(0, *(c for _, c in e.t))
                    if e.t and len(e.t) <= 3:
                        env = add_fact(env, Aff(-(-e.c // d), tuple((y, c // d) for y, c in e.t)))
        return env

    def leave(self, st, target, pins):
        """st without the symbols of the loops that target is not in."""
        kept = {v for h, cases in pins.items() if target in self.body[h] for _, defs in cases for v in defs}
        out = tuple(v for v in LOOP_SYMS if v not in kept and any(v in defs for cases in pins.values() for _, defs in cases))
        if not out:
            return st
        sub = {x: Aff(r[0]) for x, r in st.env.items() if x != '<=' and r[0] == r[1] and derived(x) and loop_syms(x) & set(out)}
        if sub:  # (a remainder known by now: said as a number, or it would speak of a symbol that is gone)
            env = {x: r for x, r in st.env.items() if x != '<=' and x not in sub}
            for f in st.env.get('<=', ()):
                env = add_fact(env, f.subst(sub))
            st = State([val_subst(v, sub) for v in st.regs], {o: (n, val_subst(v, sub)) for o, (n, v) in st.stack.items()}, env)
        st = State(st.regs, st.stack, self.through(st.env, out))
        new = self.h.solve(st, 0, out)
        for f in st.env.get('<=', ()):  # (j = k - n, as i = n: that j was not negative is to be said of k - n)
            for x, q in f.t:
                if x in out and abs(q) == 1 and leq(Aff(0), f, st.env):
                    e, (lo, hi) = Aff(0, ((x, 1),)) - f.scale(q), srange(x, st.env)
                    for g in (Aff(lo) - e, e - hi):
                        if not leq(g, Aff(0), new.env):
                            new.env = add_fact(new.env, g)
        said = {y for v in list(new.regs) + [v for _, v in new.stack.values()] for e in (v.iv.lo, v.iv.hi) if e is not None
                for x, _ in e.t for y in loop_syms(x)}
        idle = set(out) - said
        if idle and any(loop_syms(x) & idle for x in new.env if x != '<='):  # (what no value speaks of any more: a later loop may
            env = {x: r for x, r in new.env.items() if x != '<=' and not loop_syms(x) & idle}  # give its name another meaning)
            for f in new.env.get('<=', ()):
                if not any(loop_syms(x) & idle for x, _ in f.t):
                    env = add_fact(env, f)
            new = State(new.regs, new.stack, env)
        return new

    def expand(self, pins):
        """Every state the points are reached in, from the entry and the invariants of the loops in pins, ways that
        join kept apart: ({point: [state]}, {head of another loop: [state]})."""
        states, entering, todo, self.loose = {}, {}, [], False

        def reach(q, st):
            odd = [x for x in st.env if x.endswith('%') and (x[:-1] in LOOP_SYMS or quotient(x[:-1]))]
            if odd:  # (an invariant states the remainder of such by its own name only)
                env = {x: r for x, r in st.env.items() if x not in odd}
                for x in odd:
                    m, r = st.env[x]
                    name = dsym(Aff(0, ((x[:-1], 1),)), m)
                    if len(name) <= MAX_NAME:
                        env.setdefault(name, (r, r))
                st = State(st.regs, st.stack, env)
            if q in pins:
                if q not in states:
                    states[q] = [pin for pin, _ in pins[q]]
                    todo.extend((q, pin) for pin in states[q])
                if self.doors > 1 and all(entails(st, *case) is not None for case in pins[q]):
                    self.loose = True
                return
            st = State(st.regs, st.stack, st.env)
            st = self.leave(self.needed(st, q), q, pins) if self.apart else self.leave(st, q, pins)
            if any(r[0] > r[1] for x, r in st.env.items() if x != '<=' and not x.endswith('%')):
                return
            if q not in self.heads or self.apart:
                st = self.restated(st)
            if q in self.births or self.named and q in self.heads:
                told = self.told(st)
                free = [v for v in LOOP_SYMS if v not in told and v not in st.env]
                st = self.christen(st, q, lambda: free.pop(0) if free else None)
            have = (entering if q in self.heads else states).setdefault(q, [])
            if any(entails(st, c, self.h.defs(c)) is None for c in have):
                return
            have.append(st)
            if len(have) > MAX_CASES:
                if not self.apart or q in self.heads or sum((q, x) in todo for x in have[:-1]) < MAX_CASES:
                    raise GiveUp()
                # (none of them gone on from yet: one for all, which is enough where little of them is read again)
                todo[:] = [x for x in todo if x[0] != q]
                st, *more = [self.h.project(x, LOOP_SYMS) for x in have]
                for x in more:
                    st = self.h.join(st, x, 'join', ((), (), self.h.TYPE_BOUNDS))
                have[:] = [st]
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


def _written(r, helpers):
    """The certificate for what r finds."""
    states, pins = r.certificate()
    out = {}
    for p, sts in states.items():
        if p == r.lo and p not in r.heads:
            continue
        js = []
        for k, st in enumerate(sts):
            j = helpers.to_json(st, pins[p][k][1] if p in pins else None, r.cx.contract)
            if j not in js:
                js.append(j)
        out[str(p - r.lo)] = js[0] if len(js) == 1 else js
    return {'points': out}


def relate(fn, contract, callees, extra, helpers, work=1 << 60):
    """A certificate, or None."""
    # (more inequalities are tried at a time than a state of the verifier's keeps)
    most, domain.MAX_FACTS = domain.MAX_FACTS, 64
    asked, may = [0], [work]

    def refute(d, env):
        if helpers.refuted(d, env):
            return True
        asked[0] += 1 + min(len(env.get('<=', ())) ** 2 // 8, 24)  # (the more there is to go by, the longer it takes)
        if asked[0] > may[0]:
            raise GiveUp()
        return helpers.pushed(d, env)  # (before the long search)
    def accepted(cert):
        domain.MAX_FACTS = most
        try:
            return helpers.accepted(fn, contract, callees, cert)
        finally:
            domain.MAX_FACTS = 64
    quick, domain.REFUTE[0] = domain.REFUTE[0], refute
    helpers.forget()  # (an answer left by earlier work would not be counted, and the outcome would depend on it)
    try:
        for way in range(WAYS):  # (for a loop with several ways in, another of them as its head)
            doors = several = 0
            for apart, named in ((True, False), (False, False), (True, True)) if work >= 1 << 16 else ((False, False), (True, False), (True, True)):
                may[0] = max(work, asked[0] + work // 8)  # (the later tries get what the first left, or a little)
                r = _Relations(fn, contract, callees, extra, helpers, way, apart, named)
                if not r.heads:
                    return None
                doors = r.doors
                if apart and not named and not (several or work >= 1 << 16) or named and not r.births:
                    continue
                try:
                    cert = _written(r, helpers)
                    if accepted(cert):
                        return cert
                except (GiveUp, Violation, Unsupported):
                    pass
                several |= r.several  # (a loop come to in several states: an invariant for each)
            if way + 1 >= doors:
                return None
        return None
    except (GiveUp, Unsupported):
        return None
    finally:
        domain.MAX_FACTS, domain.REFUTE[0] = most, quick
        COST[0] = asked[0]
