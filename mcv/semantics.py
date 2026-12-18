"""Abstract semantics of the instruction subset, and the safety policy.

TRUSTED. `step` is the single transfer function shared by the verifier (strict:
any policy violation raises Violation) and the analyzer (lenient: violations
are recorded and the analysis carries on with a sound over-approximation).

Policy enforced here, per instruction:
  * rsp is always a known constant offset from its entry value, inside the frame
  * every load/store hits a contract region within bounds and permissions, or
    the function's own frame; the return address is never read or written
  * only direct jumps/calls; calls go to functions whose contract is satisfied
  * ret happens with rsp restored and callee-saved registers restored
"""
from math import gcd
from .domain import (base_sym, loop_syms, LOOP_SYMS, val_subst, Aff, Val, TOP, ZERO, FULL, iv, exact, rng, vconst, const_of, within, empty, iv_add,
                     vadd, vsub, vscale, amin, amax, leq, with_hi, with_lo, tighter_hi, tighter_lo,
                     constrain_le0, constrain_eq0, constrain_ne0, constrain_mod, divisible, val_entails,
                     derived, dsym, quotient, divided, flat, low_bits, srange, residue, add_fact, _set_range, MAX_NAME,
                     lo_ge, hi_le, typed, meet_reg, is_top)
from .x86 import REGS, RAX, RCX, RDX, RSP, RBP, RSI, RDI, X87_MNEMONICS
from .sse import MNEMONICS as _SSE, VEX_MNEMONICS, LEGACY_MNEMONICS, COMPARES as SSE_COMPARES, GATHERS

SSE = _SSE | VEX_MNEMONICS | LEGACY_MNEMONICS

CALLEE_SAVED = (3, 5, 12, 13, 14, 15)
CALLER_SAVED = (0, 1, 2, 6, 7, 8, 9, 10, 11)
REDZONE = 128
STACK = 'stack'


class Violation(Exception):
    pass


class State:
    __slots__ = ('regs', 'stack', 'env', 'flags', 'bools', 'copies', 'quot', 'table', 'mem', 'vec', 'lanes', 'small', 'past')

    def __init__(self, regs, stack, env, flags=None, bools=None, copies=None, quot=None, table=None, mem=None,
                 vec=None, lanes=None, small=None, past=()):
        self.regs = regs    # 16 Vals
        self.stack = stack  # entry-rsp-relative offset -> (size, Val)
        self.env = env      # symbol -> (lo, hi)
        self.flags = flags  # None | (width, regA, valA, regB, valB, kind, parity)
        # register -> (condition code, flags): its low byte is 1 if that condition held on
        # those flags, else 0 (what setcc left there). Not part of invariants.
        self.bools = bools or {}
        # register -> group: registers of one group hold the same word, one having been moved
        # into the other and neither changed since. Not part of invariants.
        self.copies = copies or {}
        # register -> (e, k): it holds e >> k, for an expression e known not to be negative. Scaling it
        # back by 2**j >= 2**k gives 2**(j-k) * (e - e mod 2**k) exactly. Not part of invariants.
        self.quot = quot or {}
        # register -> (section region, offset, size, signed, base): it holds the entry of `size` bytes at
        # `offset` (exact) of a read-only section, extended as signed or not, plus the section's address
        # and `base` if base is not None (a target from a table of relative offsets). Not part of invariants.
        self.table = table or {}
        # memory operand ('m', base, index, scale, displacement, size) -> what was last read there. The
        # same operand names the same bytes while its registers stay, and they hold it while nothing is
        # stored and nothing called; a comparison of it may narrow it, as it does a register (flags may
        # name an operand in place of a register). Not part of invariants.
        self.mem = mem or {}
        # xmm register -> (low, high): the two 8-byte words of its low 16 bytes, as read from memory
        # and moved around since (two pointers copied or swapped in one go). Kept only from one vector
        # move or shuffle to the next: any other instruction drops it. Not part of invariants.
        self.vec = vec or {}
        # vector register -> four lanes: what each of its four 64-bit words holds, None if unknown, else
        #   ('e', expression, biased)      the expression, with its sign bit flipped if biased
        #   ('r', register, c, biased)     what that general register holds now, plus c, likewise
        #   ('c', x, y, greater, unsigned) all ones if x > y (if not greater: x <= y), else zero, compared
        #                                  as unsigned if so; x and y are ('e', expression) or ('r', register, c)
        #   ('p', low, high)               two halves, each all ones or zero as the lane low or high says
        #                                  (one of the kind above, or the number 0 or -1): four such lanes packed
        # This is what a mask is made of, and what a masked move is checked by. Lanes of the first kind
        # may be stated by an invariant; the others last as long as the registers they speak of.
        self.lanes = lanes or {}
        # vector register -> four numbers: every element of 1, 2, 4 and 8 bytes of it, read as unsigned, is at
        # most that (what a widening move, a mask or a shift leaves). Not part of invariants.
        self.small = small or {}
        # ((width, None, valA, None, valB, 'cmp', None), condition code): unsigned comparisons of two numbers that
        # held on this path and said little when made (a sign was unknown), the most recent four. The symbols
        # stand for the same integers all along a walk, so each still holds of those values: it is applied again
        # whenever the path learns more. Not part of invariants.
        self.past = past

    def copy(self):
        return State(list(self.regs), dict(self.stack), self.env, self.flags, dict(self.bools), dict(self.copies),
                     dict(self.quot), dict(self.table), dict(self.mem), dict(self.vec), dict(self.lanes),
                     dict(self.small), self.past)


class Ctx:
    def __init__(self, contract, callees, strict=True, image=None, bounds=None):
        self.contract = contract
        self.bounds = bounds             # [(start, end)] of the function's code (its parts), if known
        self.split = False               # may the next cmov split the walk in two? (the walker says)
        self.fork = 0                    # how many times may a setcc, from here on?
        self.frame = contract.frame
        self.regions = dict(contract.own_regions)  # name -> (size Aff in entry symbols, writable)
        self.callees = callees           # address -> Contract
        self.strict = strict
        self.violations = []
        # Data sections are regions too, at addresses fixed by the linker: '@.rodata' and so
        # on. A read-only one may be read anywhere; in a writable one, only the objects the
        # contract names may be used, each as it says.
        self.data, self.grants = {}, {}  # region -> Section; region -> [(start, end, writable)]
        for sec in (image.sections if image is not None else ()):
            r = '@' + sec.name
            self.data[r] = sec
            self.regions[r] = (Aff(sec.size), sec.writable)
            if sec.writable:
                self.grants[r] = []
        # Objects reached through typed pointers: '*T' is a region of T's size, which a pointer
        # of that type points into; '?T' only a value (a maybe-null pointer), never accessed.
        # layouts: region -> the 8-byte slots in it that hold pointers, ('fields', {offset:
        # (type, may be null)}) or ('elem', type, may be null) for every slot of an array.
        self.layouts = {}
        for t in contract.types.values():
            self.regions['*' + t.name] = (Aff(t.size), t.write)  # (a function's has size 0: never accessed)
            self.layouts['*' + t.name] = ('fields', t.ptrs)
        # Fields that hold a buffer's address or length: read-only in every object of the type.
        # ro: region -> {offset: (width, what a load of exactly that field gives)}. Of an object
        # named by an argument register (objtype: region -> type) that is its buffer or its length.
        self.ro, self.objtype = {}, {}
        for t in contract.types.values():
            if t.bufs:
                self.ro['*' + t.name] = {o: (w, TOP) for o, w in [(o, 8) for o in t.bufs] + [(o, w) for o, (w, _) in t.lens.items()]}
        for reg, tn in contract.objregions.items():
            t = contract.types[tn]
            self.regions[reg], self.layouts[reg], self.objtype[reg] = (Aff(t.size), t.write), ('fields', t.ptrs), tn
            fields = {at: (w, Val(None, exact(Aff.of(0, {'%sf%d' % (reg, at): 1})))) for at, (w, _) in t.lens.items()}
            for off, (at, scale, w) in t.bufs.items():
                buf = '%sf%d' % (reg, off)
                self.regions[buf] = (Aff.of(0, {'%sf%d' % (reg, at): scale}), w)
                fields[off] = (8, Val(buf, exact(Aff(0))))
            for off, child in contract.children.get(reg, {}).items():  # (a field of a read-only type)
                fields[off] = (8, Val(child, exact(Aff(0))))
            self.ro[reg] = fields
        self.fnptrs = {a: c.fntype for a, c in callees.items() if c.fntype is not None}  # entry -> function type
        for r, (t, null) in contract.elems.items():
            self.layouts[r] = ('elem', t, null)
        self.names = set(self.regions) | {'?' + t for t in contract.types} | {STACK}  # what a value may point into
        for g, w in contract.globals.items():
            o = image.objects.get(g) if image is not None else None
            sec = next((x for x in self.data.values() if o and x.addr <= o[0] and o[0] + o[1] <= x.addr + x.size), None)
            if sec is None:
                raise Violation('the contract names %s, which is not a data object of the file' % g)
            if sec.writable:
                self.grants['@' + sec.name].append((o[0] - sec.addr, o[0] + o[1] - sec.addr, w))
            elif w:
                raise Violation('the contract lets %s be written, but it is read-only' % g)

    def outside(self, target):
        """Does a jump to target leave the function? (Then it is a tail call.)"""
        return self.bounds is not None and not any(a <= target < b for a, b in self.bounds)

    def fail(self, msg):
        if self.strict:
            raise Violation(msg)
        self.violations.append(msg)


def initial_state(contract):
    regs = [TOP] * 16
    for r in CALLEE_SAVED:
        regs[r] = Val(None, exact(Aff.of(0, {REGS[r]: 1})))
    regs[RSP] = Val(STACK, exact(Aff(0)))
    for name in contract.ints:  # (a 32-bit argument: the whole entry value, of which only the low half is known)
        regs[REGS.index(name)] = Val(None, exact(Aff.of(0, {name: 1})))
    env = dict(contract.entry_env)
    for name in contract.regions:
        regs[REGS.index(name)] = Val(name, exact(Aff(0)))
    for name, (t, null) in contract.objs.items():
        regs[REGS.index(name)] = Val(name if name in contract.objregions else ('?' if null else '*') + t, exact(Aff(0)))
    return State(regs, {}, env)


def _instantiate(s, i, defs):
    """The values that the loop symbols of invariant i take in state s, or None.

    A loop symbol v is defined by a register whose value i gives as exactly
    rest + k*v. If s knows that register exactly, as e, then v = (e - rest) / k.
    rest may mention loop symbols that other registers define; those are solved first.
    Symbols whose value s knows are replaced by it first, so that the division works out.
    """
    sub, known = {}, {}
    for x, val in s.env.items():
        if x != '<=' and not x.endswith('%') and val[0] == val[1]:
            known[x] = Aff(val[0])
    todo = dict(defs)
    while todo:  # a definition may rest on loop symbols defined by other registers: those first
        for sym, r in sorted(todo.items()):
            a, b = i.regs[r], s.regs[r]
            k = dict(a.iv.lo.t).get(sym) if a.iv.st == 0 else None
            if not k or a.reg != b.reg or b.iv.st != 0:
                return None
            rest = a.iv.lo - Aff(0, ((sym, k),))
            if any(y not in sub for x, _ in rest.t for y in loop_syms(x)):
                continue
            e = (b.iv.lo - rest.subst(sub)).subst(known)
            if not e.divisible(abs(k)):
                return None
            sub[sym] = Aff(e.c // k, tuple((x, q // k) for x, q in e.t))
            del todo[sym]
            break
        else:
            return None
    return sub


def named(s, i, defs):
    """s with a symbol of its own for each register that defines a loop symbol of i and whose value s does not
    know exactly (a length read from memory, say): wN for the integer that register N holds.

    A word described by an interval is, modulo 2**64, some integer between its ends; any word of a number or
    of a pointer into a region is some integer of FULL (modulo 2**64). So there is an integer to give the name
    to in every machine state that s describes, and what is recorded of it holds. No invariant can speak of
    wN: it is gone once s is compared with i."""
    out = None
    for r in sorted(set(defs.values())):
        v = (out or s).regs[r]
        if v.iv.st == 0 or typed(v.reg) or v.reg != i.regs[r].reg:
            continue
        w, lo, hi = 'w%d' % r, v.iv.lo, v.iv.hi
        if out is None:
            out = State(list(s.regs), s.stack, dict(s.env), bools=s.bools, lanes=s.lanes)
        if lo is None or hi is None:
            out.env[w] = FULL
        else:
            out.env[w] = (amin(lo, s.env), amax(hi, s.env))
            x = Aff(0, ((w, 1),))
            for f in (lo - x, x - hi):
                out.env = dict(add_fact(out.env, f))
        for q in range(16):  # (and for the registers known to hold the same word)
            u = out.regs[q]
            if q == r or q in s.copies and s.copies[q] == s.copies.get(r) and u.reg == v.reg and u.iv.st != 0:
                out.regs[q] = Val(v.reg, exact(Aff(0, ((w, 1),))))
    return out or s


def bool_fact(st, r):
    """(condition, width, register) if the low byte of r is 1 exactly when that condition held for
    `test register, register` (or `cmp register, 0`) at that width, register unchanged since; else None.
    The one kind of setcc byte an invariant may state."""
    b = st.bools.get(r)
    if b is None:
        return None
    cc, f = b
    if f[5] != 'cmp' or not isinstance(f[1], int) or f[3] is not None or const_of(f[4]) != 0 or f[6]:
        return None
    return cc, f[0], f[1]


def entails(s, i, defs=None):
    """None if every machine state described by s is described by i, else a reason.

    i may speak about loop symbols (defs: symbol -> defining register). Each
    stands for some integer in its range; s implies i if the integer can be
    read off s, so the symbols are first replaced by what they equal in s.
    Soundness does not rest on how those replacements are found: whatever
    integer-valued expressions are used, the whole instantiated invariant,
    the defining registers and the symbols' ranges included, is then checked.
    """
    if defs:
        lanes = i.lanes
        s = named(s, i, defs)
        sub = _instantiate(s, i, defs)
        if sub is None:
            return 'the definition of a loop symbol'
        for sym, e in sub.items():
            lo, hi = srange(sym, i.env)
            if not (leq(Aff(lo), e, s.env) and leq(e, Aff(hi), s.env)):
                return 'range of %s' % sym
        env = {}
        for x, val in i.env.items():
            if x == '<=':
                env[x] = tuple(f.subst(sub) for f in val)
            elif x not in sub:
                e = Aff(0, ((x, 1),)).subst(sub) if loop_syms(x) else None
                if e is None:
                    env[x] = val
                elif not e.t:  # a remainder that the replacement turned into a number
                    if not val[0] <= e.c <= val[1]:
                        return 'range of %s' % x
                else:  # ... or into another remainder: the range is now claimed of that one
                    old = env.get(e.t[0][0], val)
                    env[e.t[0][0]] = (max(old[0], val[0]), min(old[1], val[1]))
        i = State([val_subst(v, sub) for v in i.regs],
                  {off: (size, val_subst(v, sub)) for off, (size, v) in i.stack.items()}, env,
                  bools=i.bools)  # (the condition bytes it states are checked below, like the rest)
        # (and so are the lanes, each with the symbols replaced likewise)
        i.lanes = {r: tuple(t and ('e', t[1].subst(sub), t[2]) for t in ls) for r, ls in lanes.items()}
    for sym, val in i.env.items():
        if sym == '<=':  # inequality facts: each must follow from what s knows
            if not all(leq(f, Aff(0), s.env) for f in val):
                return 'an inequality fact'
            continue
        lo, hi = val
        if sym.endswith('%'):  # congruence: here lo is the modulus, hi the remainder
            m, r = s.env.get(sym, (1, 0))
            if m % lo or r % lo != hi:
                return 'congruence of %s' % sym[:-1]
            continue
        slo, shi = srange(sym, s.env)
        d = derived(sym) if sym not in s.env else None
        if d is not None:  # a remainder s does not name, but may determine (n mod 2, where n = 1;
            r = residue(d[0], d[1], s.env)  # n mod 4, where 0 <= n < 4: n itself)
            if r is not None:
                slo = shi = r
            elif 0 <= amin(d[0], s.env) and amax(d[0], s.env) < d[1]:
                slo, shi = amin(d[0], s.env), amax(d[0], s.env)
        x = Aff(0, ((sym, 1),))  # (beyond its own range, the facts may bound it: x <= y + 7, y <= 7)
        if slo < lo and not leq(Aff(lo), x, s.env) or shi > hi and not leq(x, Aff(hi), s.env):
            return 'range of %s' % sym
    for r in range(16):
        if not val_entails(s.regs[r], i.regs[r], s.env):
            return REGS[r]
    for off, (size, v) in i.stack.items():
        have = s.stack.get(off)
        if have is None or have[0] != size or not val_entails(have[1], v, s.env):
            return 'stack slot %d' % off
    for r in i.bools:
        if bool_fact(i, r) is None or bool_fact(s, r) != bool_fact(i, r):
            return 'the condition byte in %s' % REGS[r]
    for r, ls in i.lanes.items():  # each lane stated must be what s has there: the same expression, flipped or not
        have = s.lanes.get(r, (None,) * 4)
        for want, got in zip(ls, have):
            if want is not None and not (got is not None and got[0] == 'e' and got[2] == want[2] and (
                    got[1] == want[1] or leq(got[1], want[1], s.env) and leq(want[1], got[1], s.env))):
                return 'a lane of %s' % YMM[r]
    return None


# ---------------------------------------------------------------- helpers

def fit(v, size, env):
    """The zero-extended low `size` bytes of v."""
    if size == 8:
        return v
    m = 1 << (8 * size)
    if v.reg is None:
        c = const_of(v)
        if c is not None:
            return vconst(c % m)
        if within(v.iv, 0, m - 1, env):
            return v
        # The result is v mod m. What v is known to be congruent to, modulo a divisor
        # of m, stays true of it; and if that is modulo m itself and lies in range,
        # it is the result.
        an, g = (v.iv.lo, m) if v.iv.st == 0 else (v.iv.an, gcd(v.iv.st, m))
        if g == m:  # (tried as it stands, and with remainders modulo multiples of m expanded and
            # coefficients moved to the range around zero: -1 for m - 1)
            for e in (an, flat(an, m, centred=True)):
                if within(exact(e), 0, m - 1, env):
                    return Val(None, exact(e))
            known = via_known(an, m, env)
            if known is not None:
                return known
            low = low_bits(an, m)  # otherwise it is the remainder itself, named as a derived symbol
            if low is not None:
                return vconst(low) if isinstance(low, int) else Val(None, exact(Aff.of(0, {low: 1})))
        if g > 1:
            return Val(None, iv(Aff(0), Aff(m - 1), g, an))
    elif v.iv.st == 0 and v.iv.lo is not None and base_sym(v.reg) is not None:
        # An address, exactly: as a number it is where its region starts plus the offset. Its low bytes are
        # a number in range where that start cancels, against the low half of a count less an address: a
        # remainder modulo a multiple of m that speaks of the start is, modulo m, what it was taken of.
        b = base_sym(v.reg)
        e = Aff(v.iv.lo.c, ((b, 1),))
        for x, c in v.iv.lo.t:
            d = derived(x)
            if d is not None and d[1] % m == 0 and any(y == b for y, _ in d[0].t):
                e = e + d[0].scale(c)
            else:
                e = e + Aff(0, ((x, c),))
        k = dict(e.t).get(b, 0)
        if k % m == 0:  # (a multiple of m times the start is nothing, modulo m)
            e = e - Aff(0, ((b, k),))
            if within(exact(e), 0, m - 1, env):
                return Val(None, exact(e))
    return Val(None, rng(0, m - 1))


def quotients(a, m, lo, env):
    """The numbers a may be, the least being lo, divided by m and rounded down: between what its ends give."""
    lo, hi = lo // m, amax(a.iv.hi, env) // m
    if lo == hi:
        return vconst(lo)
    # (only a quotient by a power of two has a name)
    ends = [None if a.iv.st == 0 or m == 1 or m & (m - 1) or not e.t else divided(e, m) for e in (a.iv.lo, a.iv.hi)]
    return Val(None, iv(*(Aff(c) if e is None else e for e, c in zip(ends, (lo, hi)))))


def number(v):
    """An expression the word v is equal to modulo 2**64, or None: its value, or for an address where its
    region starts plus the offset."""
    if v.iv.st != 0 or v.reg is not None and base_sym(v.reg) is None:
        return None
    return v.iv.lo if v.reg is None else v.iv.lo + Aff(0, ((base_sym(v.reg), 1),))


def via_known(an, m, env):
    """an mod m in terms of a remainder modulo m that this path has a range for, or None.

    If d = (an - t) mod m, then an mod m == d + t (mod m): it is d + t + k*m for
    the k (-1, 0 or 1) that the path shows puts it in [0, m).
    """
    for sym in env:
        dd = derived(sym) if sym[0] == 'm' and not sym.endswith('%') else None
        if dd is None or dd[1] != m:
            continue
        t = flat(an - dd[0], m, centred=True)
        for k in (0, -1, 1):
            e = t + Aff.of(k * m, {sym: 1})
            if within(exact(e), 0, m - 1, env):
                return Val(None, exact(e))
    return None


def sext(v, size, env):
    """The sign-extended low `size` bytes of v."""
    h, m = 1 << (8 * size - 1), 1 << (8 * size)
    if v.reg is None and within(v.iv, -h, h - 1, env):
        return v
    if v.reg is None:
        z = fit(v, size, env)
        if within(z.iv, 0, h - 1, env):  # the sign bit is clear: sign and zero extension agree
            return z
        an, g = (v.iv.lo, m) if v.iv.st == 0 else (v.iv.an, gcd(v.iv.st, m))
        if g == m:  # the low bytes are those of an: read as signed, they are (an + h) mod m - h
            known = via_known(an + h, m, env)
            if known is not None:
                return Val(None, exact(known.iv.lo + (-h)))
            low = low_bits(an + h, m)
            if low is not None:
                return vconst(low - h) if isinstance(low, int) else Val(None, exact(Aff.of(-h, {low: 1})))
    return Val(None, rng(-h, h - 1))


def sp_off(st, cx):
    v = st.regs[RSP]
    if v.reg == STACK and v.iv.st == 0 and not v.iv.lo.t:
        return v.iv.lo.c
    cx.fail('stack pointer is not known exactly')
    return None


def set_reg(st, cx, r, v):
    if r == RSP:
        if v.reg == STACK and v.iv.st == 0 and not v.iv.lo.t and -cx.frame <= v.iv.lo.c <= 0:
            floor = v.iv.lo.c - REDZONE
            for off in [o for o in st.stack if o < floor]:
                del st.stack[off]
        else:
            cx.fail('stack pointer leaves the frame or is not known exactly')
            st.stack.clear()
    st.regs[r] = v
    forget_mem(st, r)
    st.bools.pop(r, None)
    st.copies.pop(r, None)
    st.quot.pop(r, None)
    st.table.pop(r, None)
    forget_lanes(st, r)


def forgotten(f, gone):
    """The flags f, no longer speaking of the registers and memory operands x that have changed: gone(x). The
    flags that a setcc byte tested there stands for are part of them, and may be older than the change."""
    a, b, par = f[1], f[3], f[6]
    if par and any(item[0] in ('bool', 'both') for item in par):
        par = tuple((item[0], item[1], forgotten(item[2], gone), item[3]) if item[0] in ('bool', 'both') else item for item in par)
    elif (a is None or not gone(a)) and (b is None or not gone(b)):
        return f
    return (f[0], None if gone(a) else a, f[2], None if gone(b) else b, f[4], f[5], par)


def flags_forget(st, gone):
    if st.flags is not None:
        st.flags = forgotten(st.flags, gone)
    for b, (cc, f) in list(st.bools.items()):  # (flags kept by setcc forget a register once it changes)
        st.bools[b] = (cc, forgotten(f, gone))


def kept_flags(f, depth=3):
    """The flags f as a setcc byte remembers them: not what was assumed of them since, and bytes of bytes of
    bytes, but no deeper (each may stand for two, so what is kept could double at every step)."""
    par = tuple(item if item[0] not in ('bool', 'both') else (item[0], item[1], kept_flags(item[2], depth - 1), item[3])
                for item in f[6] or () if item[0] != 'cond' and (depth or item[0] not in ('bool', 'both')))
    return f[:6] + (par or None,)


def forget_mem(st, r=None):
    """Memory may have changed (r None), or register r, which operands may use, has: what was read
    through such operands is no longer known, and flags no longer speak of them."""
    for k in [k for k in st.mem if r is None or r in k[1:3]]:
        del st.mem[k]
    flags_forget(st, (lambda x: isinstance(x, tuple)) if r is None else lambda x: r in x[1:3] if isinstance(x, tuple) else x == r)


def forget_lanes(st, r):
    """General register r has changed: the lanes that speak of it are no longer known."""
    uses = lambda t: t is not None and (t[0] == 'r' and t[1] == r or
                                        t[0] == 'c' and any(x[0] == 'r' and x[1] == r for x in t[1:3]) or
                                        t[0] == 'p' and (uses(t[1]) or uses(t[2])))
    for k, ls in list(st.lanes.items()):
        if any(uses(t) for t in ls):
            st.lanes[k] = tuple(None if uses(t) else t for t in ls)


def put(st, r, v):
    """Narrow what register r (or memory operand r, as cached) holds to v: the same word."""
    if isinstance(r, tuple):
        st.mem[r] = v
    else:
        st.regs[r] = v


def data_ptr(cx, addr):
    """The address as a pointer into a data section (one past its end included), or None."""
    for x in (0, 1):  # (an address inside a section first, then one just past one's end)
        for r, sec in cx.data.items():
            if sec.addr <= addr < sec.addr + sec.size + x:
                return Val(r, exact(Aff(addr - sec.addr)))
    return None


def ea(st, m, cx):
    _, base, idx, scale, disp, _ = m
    if base in (None, 'rip') and idx is None and disp in cx.fnptrs:  # the address of a typed function
        return Val('*' + cx.fnptrs[disp], exact(Aff(0)))
    v = data_ptr(cx, disp) if base in (None, 'rip') else None  # a fixed address: perhaps of data
    if v is None:
        if base == 'rip':
            return TOP
        v = vconst(disp)
    if base not in (None, 'rip'):
        v = vadd(v, st.regs[base])
    if idx is not None:
        v = vadd(v, scaled(st, idx, scale))
    return v


def scaled(st, r, k):
    """k times register r: exact if r holds e >> q (st.quot) and k is a multiple of 2**q."""
    q = st.quot.get(r)
    if q is not None and k % (1 << q[1]) == 0:
        low = low_bits(q[0], 1 << q[1])
        rem = Aff(low) if isinstance(low, int) else Aff.of(0, {low: 1}) if low is not None else None
        if rem is not None:
            return Val(None, exact((q[0] - rem).scale(k >> q[1])))
    return vscale(st.regs[r], k)


def access(st, cx, a, size, write):
    """Check one memory access. Returns 'stack', 'region' or 'bad'."""
    env, i = st.env, a.iv
    if a.reg is None:
        cx.fail('memory access through a value that is not a known pointer')
        return 'bad'
    if a.reg[0] == '?':
        cx.fail('memory access through a pointer that may be null')
        return 'bad'
    if i.lo is None or i.hi is None:
        cx.fail('memory access with unbounded offset into %s' % a.reg)
        return 'bad'
    if a.reg == STACK:
        sp = sp_off(st, cx)
        if sp is None:
            return 'bad'
        if amin(i.lo, env) < max(-cx.frame, sp - REDZONE) or amax(i.hi, env) + size > 0:
            cx.fail('stack access outside the frame')
            return 'bad'
        return 'stack'
    rsize, writable = cx.regions[a.reg]
    if write and not writable:
        cx.fail('write to read-only region %s' % a.reg)
        return 'bad'
    if not leq(Aff(0), i.lo, env) or not leq(i.hi + size, rsize, env):
        cx.fail('access may be outside region %s' % a.reg)
        return 'bad'
    if not granted(cx, a.reg, i.lo, i.hi + size, write, env):
        cx.fail('access to %s outside the data objects the contract grants' % a.reg)
        return 'bad'
    return 'region'


def points_to(v, t, null, cx):
    """Is v certainly a pointer to an object of type t (or null, if null may be)?"""
    if v.iv.st != 0 or v.iv.lo != Aff(0):
        return False
    return v.reg == '*' + t or cx.objtype.get(v.reg) == t or (null and v.reg in (None, '?' + t))


def granted(cx, reg, lo, end, write, env):
    """May [lo, end) of region reg be used (written, if write)? Only a writable data section asks."""
    g = cx.grants.get(reg)
    return g is None or any((w or not write) and leq(Aff(s), lo, env) and leq(end, Aff(e), env) for s, e, w in g)


def ptr_slot(cx, a, size, env):
    """What the access [a, a+size) does to the pointer slots of its region: None if it touches
    none, (type, may be null) if it is exactly one whole slot, 'part' otherwise."""
    lay = cx.layouts.get(a.reg)
    if lay is None:
        return None
    i = a.iv
    if lay[0] == 'elem':  # every 8-byte slot of the array: the access must be one, aligned
        whole = size == 8 and (divisible(i.lo, 8, env) if i.st == 0 else i.st % 8 == 0 and divisible(i.an, 8, env))
        return lay[1:] if whole else 'part'
    lo, end = amin(i.lo, env), amax(i.hi, env) + size
    hit = [o for o in lay[1] if o < end and o + 8 > lo]
    if not hit:
        return None
    if len(hit) == 1 and size == 8 and i.st == 0 and i.lo == Aff(hit[0]):
        return lay[1][hit[0]]
    return 'part'


def ro_field(cx, a, size, env):
    """What the access [a, a+size) does to read-only fields: None if it touches none; what a
    load gives if it is exactly one; TOP if it touches one otherwise."""
    fs = cx.ro.get(a.reg)
    if not fs:
        return None
    lo, end = amin(a.iv.lo, env), amax(a.iv.hi, env) + size
    hit = [o for o, (w, _) in fs.items() if o < end and o + w > lo]
    if not hit:
        return None
    if len(hit) == 1 and a.iv.st == 0 and a.iv.lo == Aff(hit[0]) and size == fs[hit[0]][0]:
        return fs[hit[0]][1]
    return TOP


def load(st, cx, a, size):
    kind = access(st, cx, a, size, False)
    if kind == 'region':
        f = ro_field(cx, a, size, st.env)
        if f is not None:
            return f
        s = ptr_slot(cx, a, size, st.env)
        if isinstance(s, tuple):  # a pointer field holds what its type says
            return Val(('?' if s[1] else '*') + s[0], exact(Aff(0)))
    if kind == 'stack' and a.iv.st == 0 and not a.iv.lo.t:
        slot = st.stack.get(a.iv.lo.c)
        if slot is not None and slot[0] == size:
            return slot[1]
    sec = cx.data.get(a.reg) if kind == 'region' else None
    if sec is not None and not sec.writable and sec.data is not None:
        # Read-only data does not change: what is there is what is read. (access has
        # checked that every offset the pointer may have lies inside the section.)
        lo, hi = amin(a.iv.lo, st.env), amax(a.iv.hi, st.env)
        if hi - lo <= 4096:
            vals = [int.from_bytes(sec.data[o:o + size], 'little') for o in range(lo, hi + 1)]
            return vconst(vals[0]) if lo == hi else Val(None, rng(min(vals), max(vals)))
    return TOP


def store(st, cx, a, size, v):
    forget_mem(st)
    kind = access(st, cx, a, size, True)
    if kind == 'region':
        s = ptr_slot(cx, a, size, st.env)
        if ro_field(cx, a, size, st.env) is not None:
            cx.fail('store to a field that holds a buffer or its length')
        elif s == 'part':
            cx.fail('store over part of a pointer field')
        elif s is not None and not points_to(v, *s, cx):
            cx.fail('store of a value that is not a pointer to %s%s into a pointer field' % (s[0], ' or null' * s[1]))
    if kind == 'bad':
        # (only reached when not strict: the analyzer goes on. A store aimed at another
        # region is taken to stay off the stack; the verifier will insist on the bounds.)
        if a.reg is None or a.reg == STACK:
            st.stack.clear()
    elif kind == 'stack':
        lo, hi = amin(a.iv.lo, st.env), amax(a.iv.hi, st.env) + size
        for off in [o for o, (s, _) in st.stack.items() if o < hi and o + s > lo]:
            del st.stack[off]
        if a.iv.st == 0 and not a.iv.lo.t and size <= 8:  # (a 16-byte store only clears what it covers)
            st.stack[a.iv.lo.c] = (size, fit(v, size, st.env))


def read(st, cx, op):
    if op[0] == 'r':
        return st.regs[op[1]]
    if op[0] == 'i':
        return vconst(op[1])
    if op[0] == 'h':  # bits 8-15 of the register
        c = const_of(st.regs[op[1]])
        return vconst((c >> 8) & 0xFF) if c is not None else Val(None, rng(0, 255))
    v = load(st, cx, ea(st, op, cx), op[5])
    return st.mem.setdefault(mkey(op), v)  # (the access is checked every time; the value is the first read's)


def mkey(op):
    """The cache key of a memory operand: all of it, ('m', base, index, scale, displacement, size)."""
    return op[:6]


def write(st, cx, op, v, size):
    if op[0] == 'h':  # replaces bits 8-15, keeps the rest
        old, new = st.regs[op[1]], fit(v, 1, st.env)
        co, cn = const_of(old), const_of(new)
        if co is not None and cn is not None:
            r = vconst((co % (1 << 64)) & ~0xFF00 | cn << 8)
        elif old.reg is None and within(old.iv, 0, 0xFFFF, st.env):
            r = Val(None, rng(0, 0xFFFF))
        else:
            r = TOP
        set_reg(st, cx, op[1], r)
    elif op[0] != 'r':
        store(st, cx, ea(st, op, cx), size, v)
    elif size >= 4:
        set_reg(st, cx, op[1], fit(v, size, st.env))
    else:  # upper bits are preserved: precise only if they are known zero
        old = st.regs[op[1]]
        keep = old.reg is None and within(old.iv, 0, (1 << (8 * size)) - 1, st.env)
        r = fit(v, size, st.env)
        if not keep:  # (of the whole register, that much is known: what it is modulo 2**8 or 2**16)
            r = Val(None, iv(None, None, 1 << (8 * size), r.iv.lo)) if r.iv.st == 0 and r.reg is None else TOP
        set_reg(st, cx, op[1], r)


def regof(op):
    return op[1] if op[0] == 'r' and op[1] != RSP else None


def unsigned_ok(v, w, env):
    return v.reg is None and within(v.iv, 0, (1 << (8 * w)) - 1, env)


def signed_ok(v, w, env):
    h = 1 << (8 * w - 1)
    return v.reg is None and within(v.iv, -h, h - 1, env)


def word_range(v, w, env):
    """The least and the most the low w bytes of v can be, read without a sign."""
    most, c = (1 << (8 * w)) - 1, const_of(v)
    if c is not None:
        return c & most, c & most
    return (max(0, amin(v.iv.lo, env)), min(most, amax(v.iv.hi, env))) if unsigned_ok(v, w, env) else (0, most)


def high_half(a, b, w, env):
    """What the product of two w-byte words has above its low w bytes (how a division by a constant is compiled)."""
    (p, q), (x, y) = word_range(a, w, env), word_range(b, w, env)
    lo, hi = p * x >> (8 * w), q * y >> (8 * w)
    return Val(None, iv(Aff(lo), Aff(hi))) if hi < 1 << 63 else TOP


def narrow(v, w, env):
    """(value, whole) for an operand of a w-byte comparison: what the flags compare.

    whole: the value describes the whole register, so a refinement may be written back.
    Otherwise it describes only the low w bytes, and a refinement may still narrow the
    symbols it is made of. refine reads it as signed or unsigned only when it lies in
    that range, so either extension may be chosen; the one known more tightly is.
    """
    if w == 8 or v.reg is not None or signed_ok(v, w, env):
        return v, True
    z, x = fit(v, w, env), sext(v, w, env)  # (z is v itself if v is already in unsigned range)
    # (narrower first; then one made of symbols this path has a range for)
    key = lambda u: (amax(u.iv.hi, env) - amin(u.iv.lo, env), not any(sym in env for sym, _ in u.iv.lo.t))
    kz = key(z)  # (z lies in unsigned range, if by the path's facts and not its ranges: no wider than that)
    if (min(kz[0], (1 << (8 * w)) - 1), kz[1]) <= key(x):
        return z, unsigned_ok(v, w, env)
    return x, False


def hull(a, b, ea, eb):
    """A value covering a (which holds under env ea) and b (under eb)."""
    if a == b:
        return a
    r = meet_reg(a.reg, b.reg)
    if r is False:
        return TOP
    a, b = Val(r, a.iv), Val(r, b.iv)
    x, y = a.iv, b.iv

    def bound(p, q, upper):
        le = hi_le if upper else lo_ge
        ok = [c for c, other, env in ((p, q, eb), (q, p, ea)) if c is None or le(other, c, env)]
        if ok:  # a relational bound is worth more than a constant one; then the tighter one
            tight = (lambda c, e: -amax(c, e)) if upper else amin
            return max(ok, key=lambda c: (-1, 0) if c is None else (len(c.t), min(tight(c, ea), tight(c, eb))))
        return Aff(max(amax(p, ea), amax(q, eb)) if upper else min(amin(p, ea), amin(q, eb)))
    return Val(a.reg, iv(bound(x.lo, y.lo, False), bound(x.hi, y.hi, True)))


def and_symbolic(v, mask, w, env):
    """v & mask as an exact value, when v is a known expression and the mask keeps or clears the low k bits."""
    c, e = const_of(mask), v.iv.lo
    if c is None or v.reg is not None:
        return None
    full = 1 << (8 * w)
    mk = wide = c % full
    if unsigned_ok(v, w, env):  # bits v cannot have may as well be kept: 0x7ffffff8 acts as -8 on a non-negative int
        wide |= (full - 1) & ~((1 << amax(v.iv.hi, env).bit_length()) - 1)
    if v.iv.st > 1 and v.iv.an.t and mk + 1 >= 2 and v.iv.st % (mk + 1) == 0 and mk & (mk + 1) == 0:
        # only v's remainder modulo the stride is known: enough for the low bits, if the mask asks for no more
        name = dsym(v.iv.an, mk + 1)
        return Val(None, exact(Aff.of(0, {name: 1}))) if len(name) <= MAX_NAME else None
    if v.iv.st != 0 or not e.t:
        return None
    for m, low in ((mk + 1, True), (full - wide, False)):
        if 2 <= m <= 1 << 32 and m & (m - 1) == 0:
            name = low_bits(e, m)  # e mod m: the low bits of the machine word (under its canonical name)
            if name is None:
                return None
            rem = Aff(name) if isinstance(name, int) else Aff.of(0, {name: 1})
            if rem.t and within(exact(flat(e, m)), 0, m - 1, env):
                rem = flat(e, m)  # (what it is congruent to, where that is in range: 7*p for -p, p being 0 or 1)
            if low:
                return Val(None, exact(rem))
            if w == 8 or unsigned_ok(v, w, env):
                return Val(None, exact(e - rem))
    return None


def some_bits(v, mask, w):
    """v & mask as an exact value, where the mask is j ones above k zeros and v is an expression e, or an address
    at one, modulo 2**64: the low j bits of e / 2**k, rounded down, back in their place."""
    c, e = const_of(mask), number(v)
    c = c and c % (1 << (8 * w))
    if not c or e is None or not e.t:
        return None
    k = (c & -c).bit_length() - 1
    m = (c >> k) + 1  # 2**j
    if c >> k & m or m > 1 << 32:
        return None
    e = divided(e, 1 << k) if k else e
    low = low_bits(e, m) if e is not None else None
    if low is None:
        return None
    return vconst(low << k) if isinstance(low, int) else Val(None, exact(Aff(0, ((low, 1 << k),))))


def bit_test(v, mask, w):
    """Flag annotation for `v & mask`, when v is a known expression, or is congruent to one modulo enough:
    which remainder symbol decides it."""
    c, e = const_of(mask), v.iv.an
    if c is None or v.reg is not None or e is None or not e.t:
        return None
    mk = c % (1 << (8 * w))
    m = 1 << mk.bit_length()
    if v.iv.st % m:
        return None
    name = low_bits(e, m) if 0 < mk < 256 else None  # (the canonical name of e mod m)
    if not isinstance(name, str):
        return None
    return ('bits', name, mk, e)


def refine_bits(env, item, zero):
    """Assume (e & mask == 0) == zero, where item describes e mod m. Returns env or None."""
    _, name, mask, e = item
    expr, m = derived(name)
    lo, hi = srange(name, env)
    known = [(mm, residue(expr, mm, env)) for mm in (1 << i for i in range(1, m.bit_length() - 1))]
    ok = [x for x in range(lo, hi + 1) if ((x & mask) == 0) == zero
          and all(r is None or x % mm == r for mm, r in known)]
    if not ok:
        return None
    env = _set_range(env, name, ok[0], ok[-1])
    if env is not None and ok[0] > 0 and leq(Aff(0), e, env):
        env = add_fact(env, Aff(ok[0]) - e)  # e >= 0, so e >= e mod m >= ok[0]
    return env


def low_number(v, w):
    """The low byte or two of v, where that much of it is a known number and nothing is of the rest."""
    if w < 4 and v.reg is None and v.iv.lo is None and v.iv.st > 1 and v.iv.st % (1 << (8 * w)) == 0 and not v.iv.an.t:
        return vconst(v.iv.an.c % (1 << (8 * w)))
    return v


def alu(m, a, b, w, same, env):
    if m == 'add':
        return vadd(a, b)
    if m == 'sub':
        return ZERO if same else vsub(a, b)
    a, b = low_number(a, w), low_number(b, w)
    ca, cb = const_of(a), const_of(b)
    if m in ('and', 'or', 'xor') and ca is not None and cb is not None:  # two numbers: bit by bit, in w bytes
        full = 1 << (8 * w)
        ca, cb = ca % full, cb % full
        r = ca & cb if m == 'and' else ca | cb if m == 'or' else ca ^ cb
        return vconst(r - full if w == 8 and r >= full >> 1 else r)  # (a 64-bit word is read as signed)
    if m == 'and':
        if same:
            return a
        r = and_symbolic(a, b, w, env) or and_symbolic(b, a, w, env) or some_bits(a, b, w) or some_bits(b, a, w)
        if r is not None:
            return r
        caps = [amax(x.iv.hi, env) for x in (a, b) if unsigned_ok(x, w, env)]
        return Val(None, rng(0, min(caps))) if caps else TOP
    if m in ('or', 'xor'):
        if same:
            return ZERO if m == 'xor' else a
        for x, y in ((a, b), (b, a)):  # bits set only where the other operand has zeros: an addition
            c = const_of(y)
            if c is not None and x.reg is None and x.iv.lo is not None and 0 < c % (1 << (8 * w)) < 1 << 32:
                c %= 1 << (8 * w)
                k = 1 << c.bit_length()
                if (x.iv.st == 0 and divisible(x.iv.lo, k, env)) or \
                        (x.iv.st > 1 and x.iv.st % k == 0 and divisible(x.iv.an, k, env)):
                    return vadd(x, vconst(c))
                if m == 'or' and c + 1 == k and x.iv.st == 0 and x.iv.lo.t:  # the low bits, whatever they are, all set
                    low = low_bits(x.iv.lo, k)
                    if low is not None:
                        return Val(None, exact(x.iv.lo - (Aff(low) if isinstance(low, int) else Aff(0, ((low, 1),))) + c))
        if unsigned_ok(a, w, env) and unsigned_ok(b, w, env):
            top = max(amax(a.iv.hi, env), amax(b.iv.hi, env))
            return Val(None, rng(0, (1 << top.bit_length()) - 1))
    return TOP


def and_parity(v, mask, w):
    """What `v & mask == 0` says about a symbol, when v is k*sym + d exactly.

    Returns (sym, congruence if zero, congruence if non-zero); a congruence is
    (m, r) or None. The low bits of the machine word equal those of k*sym + d.
    """
    c = const_of(mask)
    e = v.iv.lo
    if c is None or v.reg is not None or v.iv.st != 0 or len(e.t) != 1 or derived(e.t[0][0]):
        return None
    mk, (s, k), d = c % (1 << (8 * w)), e.t[0], e.c
    if mk and mk & (mk + 1) == 0 and k == 1:  # low mask 2**j - 1
        m = mk + 1
        return ('mod', s, (m, -d % m), (2, (1 - d) % 2) if m == 2 else None)
    if mk and mk & (mk - 1) == 0 and k == mk and d % mk == 0:  # single bit of a multiple of that bit
        q = d // mk
        return ('mod', s, (2, -q % 2), (2, (1 - q) % 2))
    return None


def named_bits(v, mask, w, env):
    """The same for bits of v higher up, where the path has a name for some of them: if v is e modulo 2**64 and
    env speaks of (e / d) mod m, bit i of that is bit i of e / d, the bit d * 2**i of v."""
    c, e = const_of(mask), number(v)
    mk = c and c % (1 << (8 * w))
    if not mk or e is None or not e.t:
        return []
    out = []
    for name in env:
        if name[0] != 'm' or name.endswith('%') or derived(name) is None:
            continue
        inner, m = derived(name)
        if m > 512:  # (the values left are tried one by one)
            continue
        for k in range(1, (mk & -mk).bit_length()):
            q = divided(e, 1 << k) if mk >> k < m else None
            if q is not None and flat(q, m) == flat(inner, m):
                out.append(('bits', name, mk >> k, inner))
                break
    return out


def bit_flags(a, b, w, env):
    """Annotations for the flags of `a & b`: what a zero or non-zero result says about symbols."""
    items = [f(x, y, w) for f in (and_parity, bit_test) for x, y in ((a, b), (b, a))]
    return tuple(i for i in items + named_bits(a, b, w, env) + named_bits(b, a, w, env) if i is not None)


# ---------------------------------------------------------------- branches

REL = {2: 'ltu', 3: 'geu', 4: 'eq', 5: 'ne', 6: 'leu', 7: 'gtu',
       8: 's', 9: 'ns', 12: 'lt', 13: 'ge', 14: 'le', 15: 'gt'}


def _in_region(cx, reg, i, env):
    if reg == STACK:
        return within(i, -cx.frame, 0, env)
    return i.lo is not None and i.hi is not None and leq(Aff(0), i.lo, env) and leq(i.hi, cx.regions[reg][0], env)


def assumed(f, cc):
    """The flags f where condition cc is known to have held on them: ('cond', cc) among the annotations.
    (On the same flags it holds again, and its opposite does not, whatever was compared.)"""
    return f if f is None else f[:6] + ((f[6] or ()) + (('cond', cc),),)


def refine(st, cx, cc):
    """Assume condition cc holds. Returns the refined state, or None if impossible."""
    st = _refine(st, cx, cc, True)
    if st is None or not st.past:
        return st
    f = st.flags
    for g, c in st.past:  # (what was learnt may let an earlier comparison say more: each is assumed again)
        st.flags = g
        st = _refine(st, cx, c, False)
        if st is None:
            return None
    st.flags = f
    return st


def _refine(st, cx, cc, keep):
    """refine, without what st.past says; keep: whether to add this comparison to st.past."""
    f = st.flags
    rel = REL.get(cc)
    if f is None or rel is None:
        return st
    w, ra, va, rb, vb, kind, par = f
    if ('cond', cc ^ 1) in (par or ()):
        return None
    for item in (par or ()) if rel in ('eq', 'ne') else ():
        if item[0] in ('sub', 'cond'):
            continue
        if item[0] in ('bool', 'both'):
            # A byte left by setcc is zero: its condition did not hold. It is the only
            # byte tested and not zero: the condition held. ('both': it is one of two bytes
            # whose AND is tested: if that is not zero, both conditions held; if zero, nothing.)
            if item[0] == 'both' and rel == 'eq':
                continue
            if rel == 'eq' or item[3]:
                st.flags = item[2]
                st = _refine(st, cx, item[1] ^ (rel == 'eq'), keep)
                if st is None:
                    return None
                st.flags = f
            continue
        if item[0] == 'mod':
            fact = item[2] if rel == 'eq' else item[3]
            env = constrain_mod(st.env, item[1], fact[0], fact[1]) if fact is not None else st.env
        else:
            env = refine_bits(st.env, item, rel == 'eq')
        if env is None:
            return None
        st.env = env
    if rel in ('s', 'ns'):
        if const_of(vb) != 0:
            return st
        rel = 'lt' if rel == 's' else 'ge'
    elif kind == 'res' and rel not in ('eq', 'ne'):
        sub = next((item for item in par or () if item[0] == 'sub'), None)
        if sub is None:
            return st
        # sub sets the flags cmp would: an ordering condition compares the operands as they were
        st.flags = (w, None, sub[1], None, sub[2], 'cmp', None)
        st = _refine(st, cx, cc, keep)
        if st is not None:
            st.flags = f
        return st
    if typed(va.reg) or typed(vb.reg):
        return null_test(st, rel, w, ra, va, rb, vb)
    signed = not rel.endswith('u')
    rel = rel.rstrip('u')
    swap = rel in ('gt', 'ge')
    if swap:
        rel = 'lt' if rel == 'gt' else 'le'
        ra, va, rb, vb = rb, vb, ra, va
    if va.reg != vb.reg:
        return st
    env, A, B = st.env, va.iv, vb.iv
    h, m = 1 << (8 * w - 1), 1 << (8 * w)
    if va.reg is not None and (w != 8 or rel not in ('eq', 'ne')):
        if w != 8 or not (_in_region(cx, va.reg, A, env) and _in_region(cx, vb.reg, B, env)):
            return st
    elif rel in ('eq', 'ne'):
        # (two pointers into one region are the same word exactly when their offsets
        # are, wherever they point: only ordering needs them to lie inside it; and where two
        # words differ, so do the integers they are modulo 2**64, whatever the range of those)
        if not (rel == 'ne' and A.st == 0 and B.st == 0) and \
           not (within(A, -h, h - 1, env) and within(B, -h, h - 1, env)) and \
           not (within(A, 0, m - 1, env) and within(B, 0, m - 1, env)):
            return st
    elif signed:
        if not (within(A, -h, h - 1, env) and within(B, -h, h - 1, env)):
            return st
    elif within(A, -h, -1, env) and within(B, -h, -1, env):
        pass  # (both negative: as unsigned words both are 2**(8*w) more, in the same order)
    else:
        if not within(B, 0, m - 1, env) or not within(A, 0, m - 1, env):
            # (says little now: it is kept, to say more once the path knows more of these two numbers)
            g = (w, None, f[2], None, f[4], 'cmp', None)
            if keep and va.reg is None and kind == 'cmp' and (g, cc) not in st.past:
                st.past = (st.past + ((g, cc),))[-4:]
        if not within(B, 0, m - 1, env):
            return st
        if not within(A, 0, m - 1, env):
            if w != 8:
                return st
            if A.st == 0 and within(A, -h, h - 1, env) and within(B, 0, h - 1, env):
                env = constrain_le0(-A.lo, env)  # (below what has no sign bit it has none: it is not negative)
                if env is None:
                    return None
            else:
                A = iv(Aff(0), None)  # a <u b <= 2**64-1: the word itself is the witness

    if rel in ('lt', 'le'):
        d = -1 if rel == 'lt' else 0
        if A.lo is not None and B.hi is not None:
            env = constrain_le0(A.lo - B.hi + (-d), env)
            if env is None:
                return None
        A2 = with_hi(A, tighter_hi(A.hi, B.hi + d if B.hi is not None else None, env))
        B2 = with_lo(B, tighter_lo(B.lo, A.lo + (-d) if A.lo is not None else None, env))
    elif rel == 'eq':
        for x, y in ((A, B), (B, A)):
            if x.lo is not None and y.hi is not None:
                env = constrain_le0(x.lo - y.hi, env)
                if env is None:
                    return None
        if A.st == 0 and B.st == 0:  # two known values, and the path now knows they agree
            env = constrain_eq0(A.lo - B.lo, env)
            if env is None:
                return None
            # (a plain number takes the other's expression, which says more further on;
            # two expressions each stay as they are)
            A2, B2 = (B, B) if not A.lo.t else (A, A) if not B.lo.t else (A, B)
        elif A.st == 0 or B.st == 0:  # equal to a single known value: both are that value
            A2 = B2 = A if A.st == 0 else B
        else:
            A2 = with_lo(with_hi(A, tighter_hi(A.hi, B.hi, env)), tighter_lo(A.lo, B.lo, env))
            B2 = with_lo(with_hi(B, tighter_hi(B.hi, A.hi, env)), tighter_lo(B.lo, A.lo, env))
    else:  # ne
        A2, B2 = A, B
        if A.st == 0 and B.st == 0:
            e = A.lo - B.lo
            env = constrain_ne0(e, env)
            if env is None:
                return None
            if len(e.t) > 1:  # e != 0 and of known sign: it is at least one away from zero
                pos, neg = leq(Aff(0), e, env), leq(e, Aff(0), env)
                if pos and neg:
                    return None  # e is zero after all: this branch is not taken
                if pos or neg:
                    env = constrain_le0(Aff(1) - e if pos else e + 1, env)
                    if env is None:
                        return None
        elif B.st == 0:
            A2 = _exclude(A, B.lo, env)
        elif A.st == 0:
            B2 = _exclude(B, A.lo, env)
    if empty(A2, env) or empty(B2, env):
        return None
    va, vb = Val(va.reg, A2), Val(vb.reg, B2)
    if swap:
        ra, va, rb, vb = rb, vb, ra, va
    st.env = env
    if ra is not None:
        put(st, ra, va)
    if rb is not None:
        put(st, rb, vb)
    st.flags = (w, ra, va, rb, vb, kind, par)
    return st


def null_test(st, rel, w, ra, va, rb, vb):
    """A typed pointer is compared: only whether it is null says anything (objects are never at
    address 0); its base is not one fixed address, so nothing is learnt from an ordering."""
    if w != 8 or rel not in ('eq', 'ne'):
        return st
    for x, r, y in ((va, ra, vb), (vb, rb, va)):
        if typed(x.reg) and x.iv.st == 0 and x.iv.lo == Aff(0) and const_of(y) == 0:
            if rel == 'eq':
                if x.reg[0] == '*':
                    return None
                new = ZERO
            else:
                new = Val('*' + x.reg[1:], x.iv)
            if r is not None:
                g = st.copies.get(r)
                for q in [q for q, h in st.copies.items() if h == g and q != r] if g is not None else ():
                    st.regs[q] = new  # (a copy of the same word: as null, or as not null, as it is)
                put(st, r, new)
            return st
    return st


def _exclude(i, e, env):
    """i with the single value e removed, when e is an end point that is a member."""
    step = max(i.st, 1)
    if step > 1 and not divisible(e - i.an, step, env):
        return i
    if i.hi is not None and i.hi == e:
        return with_hi(i, e + (-step))
    if i.lo is not None and i.lo == e:
        return with_lo(i, e + step)
    return i


# ---------------------------------------------------------------- calls and returns

def check_ret(st, cx, tail=None):
    """Checks for ret, or (tail: the callee's contract) for a tail call, whose return is the callee's."""
    what = 'ret' if tail is None else 'tail call'
    if sp_off(st, cx) != 0:
        cx.fail('%s with stack pointer not restored' % what)
    for r in CALLEE_SAVED:
        if st.regs[r] != Val(None, exact(Aff.of(0, {REGS[r]: 1}))):
            cx.fail('%s with callee-saved %s not restored' % (what, REGS[r]))
    ret = cx.contract.ret
    if tail is not None:
        if ret is not None and not (tail.ret is not None and ret[0] <= tail.ret[0] and tail.ret[1] <= ret[1]):
            cx.fail('tail call: the callee does not promise the declared return range')
    elif ret is not None and not (st.regs[RAX].reg is None and within(st.regs[RAX].iv, ret[0], ret[1], st.env)):
        cx.fail('return value may be outside the declared range')


def arg_value(st, callee, name):
    """The integer that the callee's contract reads from register `name`."""
    v, kind = st.regs[REGS.index(name)], callee.narrow.get(name)
    return v if kind is None else fit(v, 4, st.env) if kind == 'uint32' else sext(v, 4, st.env)


def note_entry(st, cx, r, a, size, signed):
    """r was just loaded from address a: remember which entry (or entries) of a read-only table it holds."""
    sec = cx.data.get(a.reg)
    if sec is not None and not sec.writable and sec.data is not None and a.iv.lo is not None and a.iv.hi is not None:
        st.table[r] = (a.reg, a.iv, size, signed, None)


def relative_target(st, r, dst_entry, dst_val, src_entry, src_val):
    """r += src was just computed: an entry plus the address of its own section is a target."""
    for entry, ptr in ((dst_entry, src_val), (src_entry, dst_val)):
        if entry is not None and entry[4] is None and ptr.reg == entry[0] and ptr.iv.st == 0 and not ptr.iv.lo.t:
            st.table[r] = entry[:4] + (ptr.iv.lo.c,)
            return


MAX_CASES = 1024


def table_jump(ins, st, cx):
    """A jump through a table in read-only data: one successor for each value the index may have,
    with the index fixed to it, going where that entry says. None if this is not one."""
    op = ins.ops[0]
    if op[0] == 'r' and op[1] in st.table and st.table[op[1]][4] is not None:
        reg, off, size, signed, base = st.table[op[1]]   # section address + base + entry
    elif op[0] == 'm':
        a = ea(st, op, cx)                               # an entry that is itself the address
        sec = cx.data.get(a.reg)
        if sec is None or sec.writable or sec.data is None or a.iv.st != 0:
            return None
        if a.iv.lo is None or a.iv.hi is None:
            return None
        reg, off, size, signed, base = a.reg, a.iv, 8, False, None
    else:
        return None
    sec = cx.data[reg]
    # The offsets the entry may be at: for an offset that is one expression in one symbol, each value of the
    # symbol, which the successor is then told; otherwise each offset in the bounds, in steps of the stride.
    if off.st == 0 and len(off.lo.t) == 1:
        x = off.lo.t[0][0]
        lo, hi = srange(x, st.env)
        offsets = [(v, off.lo.subst({x: Aff(v)}).c) for v in range(lo, hi + 1)] if hi - lo < MAX_CASES else None
    elif off.st == 0 and not off.lo.t:  # one entry: a jump to where it says, or a tail call (for indirect_callee)
        e = int.from_bytes(sec.data[off.lo.c:off.lo.c + size], 'little', signed=signed) if 0 <= off.lo.c <= sec.size - size else None
        t = (sec.addr + base + e) % (1 << 64) if e is not None and base is not None else e
        return None if t is None or cx.outside(t) else [(t, st)]
    else:
        x, lo, hi = None, amin(off.lo, st.env), amax(off.hi, st.env)
        step = off.st if off.st > 1 and not off.an.t else 1
        first = lo + (off.an.c - lo) % step if step > 1 else lo
        offsets = [(None, o) for o in range(first, hi + 1, step)] if hi - lo < MAX_CASES * size else None
    if offsets is None:
        cx.fail('a jump through a table with an index that may be too large')
        return []
    out = []
    for v, o in offsets:
        env = _set_range(st.env, x, v, v) if x is not None else st.env
        if env is None or (x is not None and x + '%' in env and v % env[x + '%'][0] != env[x + '%'][1]):
            continue
        if not 0 <= o <= sec.size - size:
            cx.fail('a jump through a table entry outside its section')
            return []
        e = int.from_bytes(sec.data[o:o + size], 'little', signed=signed)
        t = (sec.addr + base + e) % (1 << 64) if base is not None else e
        if cx.outside(t):
            cx.fail('a jump through a table to %x, outside the function' % t)
            return []
        s2 = st.copy()
        s2.env = env
        out.append((t, s2))
    return out


def indirect_callee(st, cx, ins):
    """The contract of what an indirect call or jump goes to, or None (and a failure)."""
    v = read(st, cx, ins.ops[0])
    c = const_of(v)
    if c is not None and c % (1 << 64) in cx.callees:
        return cx.callees[c % (1 << 64)]
    if typed(v.reg) and v.iv.st == 0 and v.iv.lo == Aff(0):
        t = cx.contract.types.get(v.reg[1:])
        if t is not None and t.contract is not None:
            if v.reg[0] == '?':
                cx.fail('%s through a function pointer that may be null' % ins.mnem)
                return None
            return t.contract
    cx.fail('%s through a value that is not a pointer to a function of known type' % ins.mnem)
    return None


def tail_call(ins, st, cx, callee=None):
    """A jump to another function's entry: it returns to our caller, so it is checked as a call
    followed by ret. The callee's frame takes the place of ours, so no pointer into ours may go along."""
    callee = callee or cx.callees.get(ins.target)
    if callee is None:
        cx.fail('jump out of the function to a target without a contract')
        return
    check_ret(st, cx, callee)
    if callee.frame > cx.frame:
        cx.fail('tail call would exceed the stack budget')
    if sp_off(st, cx) == 0:
        check_args(st, cx, callee, None)
        if callee.aligned and stack_low_bits(st, 0, 16) != 8:
            cx.fail('tail call with the stack not aligned as the callee contract says')


def stack_low_bits(st, sp, m):
    """What the stack pointer is modulo m where it is sp above its entry value, or None."""
    return residue(Aff(sp, (('rsp', 1),)), m, st.env)


def align_stack(st, cx, mask):
    """and rsp, -m: down to a multiple of m. How far that is depends on the entry value of rsp: where that
    is known modulo m / 2 only, there are two distances, and the walk goes on apart for each."""
    m, sp = -mask, sp_off(st, cx)
    if sp is None:
        return [(None, st)]
    known = [stack_low_bits(st, sp, m)] if 2 <= m <= 64 and m & (m - 1) == 0 else []
    if known == [None]:
        low = stack_low_bits(st, sp, m // 2)
        known = [] if low is None else [low, low + m // 2]
    if not known:
        cx.fail('stack pointer aligned in a function whose contract does not say "aligned", or too far')
        set_reg(st, cx, RSP, TOP)
        return [(None, st)]
    out = []
    for low in known:
        s = st.copy()
        if len(known) == 2:
            s.env = dict(s.env, **{'rsp%': (m, (low - sp) % m)})
        set_reg(s, cx, RSP, Val(STACK, exact(Aff(sp - low))))
        s.flags = None
        out.append((None, s))
    return out


def do_call(ins, st, cx, callee=None):
    callee = callee or (cx.callees.get(ins.target) if ins.mnem == 'call' else None)
    sp = sp_off(st, cx)
    if callee is None:
        if ins.mnem == 'call':
            cx.fail('call to a target without a contract')
    elif sp is not None:
        if 8 - sp + callee.frame > cx.frame:
            cx.fail('call would exceed the stack budget')
        check_args(st, cx, callee, sp)
        if callee.aligned and stack_low_bits(st, sp, 16) != 0:
            cx.fail('call with the stack not aligned as the callee contract says')
    if sp is not None:
        for off in [o for o in st.stack if o < sp]:
            del st.stack[off]
    else:
        st.stack.clear()
    forget_mem(st)  # (the callee may store anywhere it may)
    for r in CALLER_SAVED:
        st.regs[r] = TOP
        st.copies.pop(r, None)
        st.quot.pop(r, None)
        st.table.pop(r, None)
    if callee is not None and callee.ret is not None:
        st.regs[RAX] = Val(None, rng(*callee.ret))
    st.flags = None
    st.bools = {}
    st.lanes, st.small = {}, {}  # (the vector registers are the callee's to use)


def check_args(st, cx, callee, sp):
    """Does st satisfy the callee's contract? sp: the stack offset, or None if no pointer
    into the frame may be passed (a tail call)."""
    env = st.env
    for name, (lo, hi) in callee.ints.items():
        if (lo, hi) == FULL and name not in callee.narrow:
            continue  # any word is a signed 64-bit integer
        v = arg_value(st, callee, name)
        if not (v.reg is None and within(v.iv, lo, hi, env)):
            cx.fail('call: argument %s may violate the callee contract' % name)
    for name, (t, null) in callee.objs.items():
        if not points_to(st.regs[REGS.index(name)], t, null, cx):
            cx.fail('call: argument %s may not be a pointer to %s%s' % (name, t, ' or null' * null))
    for name, (size, writable) in callee.regions.items():
        p, need = st.regs[REGS.index(name)], Aff(size.c)
        for sym, k in size.t:  # upper bound of the callee's size in our terms
            u = arg_value(st, callee, sym)
            b = u.iv.hi if k > 0 else u.iv.lo
            if b is None or not signed_ok(u, 8, env):
                need = None
                break
            need = need + b.scale(k)
        ok = need is not None and p.iv.lo is not None and p.iv.hi is not None
        if ok and p.reg == STACK:
            ok = sp is not None and amin(p.iv.lo, env) >= sp and amax(p.iv.hi + need, env) <= 0
        elif ok and p.reg in cx.regions:
            rsize, rw = cx.regions[p.reg]
            ok = amin(p.iv.lo, env) >= 0 and leq(p.iv.hi + need, rsize, env) and (rw or not writable) \
                and granted(cx, p.reg, p.iv.lo, p.iv.hi + need, writable, env)
        else:
            ok = False
        # Pointer slots: the callee trusts those of an array it is given, and must not be able to
        # put anything else into ours. So the layouts must agree where the callee sees slots, and
        # where ours has slots it sees none, it may only read.
        mine, theirs = cx.layouts.get(p.reg), callee.elems.get(name)
        if ok and theirs is not None:
            ok = mine is not None and mine[0] == 'elem' and mine[1] == theirs[0] and \
                (mine[2] == theirs[1] if writable else theirs[1] or not mine[2]) and \
                divisible(p.iv.lo, 8, env) and (p.iv.st == 0 or p.iv.st % 8 == 0 and divisible(p.iv.an, 8, env))
        elif ok and mine is not None and writable:
            ok = False
        if not ok:
            cx.fail('call: pointer argument %s may violate the callee contract' % name)
            st.stack.clear()
        elif p.reg == STACK:
            lo, hi = amin(p.iv.lo, env), amax(p.iv.hi + need, env)
            for off in [o for o, (s, _) in st.stack.items() if o < hi and o + s > lo]:
                del st.stack[off]


# ---------------------------------------------------------------- transfer function

def step(ins, st, cx):
    """Execute ins on st (mutated). Returns [(target, state)]; target None = next insn."""
    m, ops, w, env = ins.mnem, ins.ops, ins.w, st.env
    nxt = [(None, st)]
    vec, st.vec = st.vec, {}  # (what the vector registers hold is known only across vector moves)
    if m not in SSE and m not in KEEPS_LANES:
        st.lanes, st.small = {}, {}
    if m in ('nop', 'endbr64'):
        return nxt
    if m == 'jmp':
        if cx.outside(ins.target):
            tail_call(ins, st, cx)
            return []
        return [(ins.target, st)]
    if m == 'jcc':
        out = ((ins.target, refine(st.copy(), cx, ins.cc)), (None, refine(st, cx, ins.cc ^ 1)))
        if cx.outside(ins.target):  # a conditional tail call
            if out[0][1] is not None:
                tail_call(ins, out[0][1], cx)
            out = out[1:]
        return [(t, s) for t, s in out if s is not None]
    if m == 'ret':
        check_ret(st, cx)
        return []
    if m in ('ud2', 'int3'):
        return []
    if m == 'call':
        do_call(ins, st, cx)
        return nxt
    if m == 'call_ind':  # (with no known callee, do_call fails again and still forgets what a call may change)
        do_call(ins, st, cx, indirect_callee(st, cx, ins))
        return nxt
    if m == 'jmp_ind':
        cases = table_jump(ins, st, cx)
        if cases is not None:
            return cases
        callee = indirect_callee(st, cx, ins)
        if callee is not None:
            tail_call(ins, st, cx, callee)
        return []
    if m == 'mov':
        src = ea(st, ops[1], cx) if ops[1][0] == 'm' else None  # (before the load may overwrite its index)
        write(st, cx, ops[0], read(st, cx, ops[1]), w)
        if ops[0][0] == 'r' and ops[1][0] == 'm' and w >= 4:
            note_entry(st, cx, ops[0][1], src, w, False)
        if w == 8 and ops[0][0] == 'r' and ops[1][0] == 'r' and ops[0][1] != ops[1][1]:
            st.copies[ops[0][1]] = st.copies.setdefault(ops[1][1], max(st.copies.values(), default=-1) + 1)
        return nxt
    if m == 'lea':
        write(st, cx, ops[0], ea(st, ops[1], cx), w)
        return nxt
    if m in ('movzx', 'movsx', 'movsxd'):
        s = ops[1][5] if ops[1][0] == 'm' else ops[1][2]
        src = ea(st, ops[1], cx) if ops[1][0] == 'm' else None
        v = read(st, cx, ops[1])
        if ops[1][0] == 'r' and s == 1 and ops[1][1] in st.bools:
            v = Val(None, rng(0, 1))  # (the byte a setcc wrote, the register unchanged since, whatever is above it)
        write(st, cx, ops[0], fit(v, s, env) if m == 'movzx' else sext(v, s, env), w)
        if ops[0][0] == 'r' and ops[1][0] == 'm' and w == 8:
            note_entry(st, cx, ops[0][1], src, s, m != 'movzx')
        return nxt
    if m == 'cmp':
        def operand(o):  # (bytes read from memory at the comparison's width: those bytes, as a number)
            v = read(st, cx, o)
            if o[0] == 'm' and o[5] == w:
                v = st.mem[mkey(o)] = fit(v, w, env)
            return narrow(v, w, env)
        (a, wa), (b, wb) = operand(ops[0]), operand(ops[1])
        ra, rb = ((mkey(o) if o[0] == 'm' else regof(o)) if whole else None for o, whole in ((ops[0], wa), (ops[1], wb)))
        st.flags = (w, None, a, None, b, 'cmp', None) if ra is not None and ra == rb else (w, ra, a, rb, b, 'cmp', None)
        return nxt
    if m == 'test':
        a, b = read(st, cx, ops[0]), read(st, cx, ops[1])
        if ops[0] == ops[1]:
            par = (('bool',) + st.bools[ops[0][1]] + (True,),) if w == 1 and ops[0][0] == 'r' and ops[0][1] in st.bools \
                else None
            a, whole = narrow(a, w, env)
            st.flags = (w, regof(ops[0]) if whole else None, a, None, ZERO, 'cmp', par)
        else:  # flags describe a & b, which is not stored anywhere
            r = fit(alu('and', a, b, w, False, env), w, env)
            both = tuple(('both',) + st.bools[o[1]] + (True,) for o in ops if w == 1 and o[0] == 'r' and o[1] in st.bools) \
                if all(o[0] == 'r' and o[1] in st.bools for o in ops) else ()
            st.flags = (w, None, r, None, ZERO, 'cmp', bit_flags(a, b, w, env) + both)
        return nxt
    if m == 'and' and ops[0] == ('r', RSP, 8) and ops[1][0] == 'i':
        return align_stack(st, cx, ops[1][1])
    if m in ('add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'inc', 'dec', 'neg'):
        a, par, kept = read(st, cx, ops[0]), None, None
        if m in ('inc', 'dec'):
            r = vadd(a, vconst(1 if m == 'inc' else -1))
        elif m == 'neg':
            r = vsub(ZERO, a)
        else:
            b = read(st, cx, ops[1])
            r = alu(m, a, b, w, ops[0] == ops[1] and ops[0][0] == 'r', env)
            if m == 'and' and ops[0] != ops[1]:
                par = bit_flags(a, b, w, env)
            mask = const_of(b) if m == 'and' and w >= 4 and ops[0][0] == 'r' else None
            if mask is not None and unsigned_ok(a, w, env):
                mask %= 1 << (8 * w)
                if mask & (mask + 1) == 0 and amax(a.iv.hi, env) <= mask:
                    # low bits kept, and a has no others: nothing changes, nor what it is a quotient of
                    r, kept = a, st.quot.get(ops[0][1])
            if m == 'sub':
                par = (('sub', narrow(a, w, env)[0], narrow(b, w, env)[0]),)
            if m == 'or' and w == 1 and ops[0][0] == 'r' and ops[1][0] == 'r':
                # the result is zero exactly when both bytes are
                par = tuple(('bool',) + st.bools[o[1]] + (ops[0] == ops[1],) for o in dict.fromkeys(ops) if o[1] in st.bools)  # (each operand once, in order)
        r = fit(r, w, env)
        before = (st.table.get(ops[0][1]), read(st, cx, ops[1])) if m == 'add' and w == 8 and ops[0][0] == 'r' else None
        write(st, cx, ops[0], r, w)
        if kept is not None:
            st.quot[ops[0][1]] = kept
        if before is not None and ops[1][0] == 'r':
            relative_target(st, ops[0][1], before[0], a, st.table.get(ops[1][1]), before[1])
        if m in ('adc', 'sbb'):
            st.flags = None
        else:
            kind = 'cmp' if m in ('and', 'or', 'xor') else 'res'
            st.flags = (w, regof(ops[0]) if w >= 4 else None, r, None, ZERO, kind, par)
        return nxt
    if m == 'not':
        write(st, cx, ops[0], fit(vsub(vconst(-1), read(st, cx, ops[0])), w, env), w)
        return nxt
    if m in ('shl', 'shr', 'sar', 'rol', 'ror'):
        a, r = read(st, cx, ops[0]), TOP
        quot = None
        if ops[1][0] == 'i':
            k = ops[1][1] & (63 if w == 8 else 31)
            if m == 'shl':
                r = scaled(st, ops[0][1], 1 << k) if ops[0][0] == 'r' else vscale(a, 1 << k)
            elif m == 'shr':
                if unsigned_ok(a, w, env):
                    r = quotients(a, 1 << k, max(0, amin(a.iv.lo, env)), env)
                    if a.iv.st == 0 and k and ops[0][0] == 'r':
                        quot = (a.iv.lo, k)
                    d = residue(a.iv.lo, 1 << k, env) if a.iv.st == 0 and k else None
                    if d is not None and (a.iv.lo - Aff(d)).divisible(1 << k):  # (e - d) / 2**k exactly, e = d mod 2**k
                        e = a.iv.lo - Aff(d)
                        r = Val(None, exact(Aff(e.c >> k, tuple((x, q >> k) for x, q in e.t))))
                    elif quot is not None and r.iv.st:
                        e = divided(a.iv.lo, 1 << k)
                        r = r if e is None else Val(None, exact(e))
                else:
                    r = Val(None, rng(0, ((1 << (8 * w)) - 1) >> k))
                    e = number(a) if w == 8 and k else None
                    e = divided(e, 1 << k) if e is not None else None
                    if e is not None:  # (the word is e modulo 2**64, so its upper bits are e / 2**k modulo 2**(64-k))
                        r = Val(None, iv(r.iv.lo, r.iv.hi, 1 << (64 - k), e))
            elif m == 'sar' and signed_ok(a, w, env):
                r = quotients(a, 1 << k, amin(a.iv.lo, env), env)
                e = divided(a.iv.lo, 1 << k) if a.iv.st == 0 and k and r.iv.st else None
                r = r if e is None else Val(None, exact(e))
        write(st, cx, ops[0], fit(r, w, env), w)
        if quot is not None:
            st.quot[ops[0][1]] = quot
        st.flags = None
        return nxt
    if m == 'imul':
        a = read(st, cx, ops[1])
        b = vconst(ops[2][1]) if len(ops) == 3 else read(st, cx, ops[0])
        ca, cb, r = const_of(a), const_of(b), TOP
        if cb is not None:
            r = vscale(a, cb)
        elif ca is not None:
            r = vscale(b, ca)
        elif signed_ok(a, 8, env) and signed_ok(b, 8, env):
            c = [x * y for x in (amin(a.iv.lo, env), amax(a.iv.hi, env))
                 for y in (amin(b.iv.lo, env), amax(b.iv.hi, env))]
            lo, la, lb = Aff(min(c)), a.iv.lo, b.iv.lo
            if amin(la, env) >= 0 and amin(lb, env) >= 0:  # (neither is negative: at least the one, if the other is
                if la.t and (amin(lb, env) > 0 or a == b and a.iv.st == 0):  # not 0, or is the same number)
                    lo = la
                elif lb.t and amin(la, env) > 0:
                    lo = lb
            r = Val(None, iv(lo, Aff(max(c))))
        write(st, cx, ops[0], fit(r, w, env), w)
        st.flags = None
        return nxt
    if m in ('mul', 'imul1', 'div', 'idiv'):
        b, a, quot, rest = read(st, cx, ops[0]), fit(st.regs[RAX], w, env), TOP, TOP
        # What is left of a division is less than what it was by (which is not zero: the processor would have
        # stopped), where both are read without a sign, or neither is negative.
        ok = signed_ok if m == 'idiv' else unsigned_ok
        if m in ('div', 'idiv') and w >= 4 and ok(b, w, env):
            alone = const_of(fit(st.regs[RDX], w, env)) == 0 and ok(a, w, env) and leq(Aff(0), a.iv.lo, env)
            if m == 'div' or alone and leq(Aff(1), b.iv.lo, env):
                rest = Val(None, iv(Aff(0), b.iv.hi - 1))
            by = const_of(b)
            if alone and by is not None and by > 0:
                quot = quotients(a, by, max(0, amin(a.iv.lo, env)), env)
                e = divided(a.iv.lo, by) if a.iv.st == 0 and quot.iv.st and by & (by - 1) == 0 else None
                quot = quot if e is None else Val(None, exact(e))
            elif m == 'div' and by is not None and by > 1 and const_of(fit(st.regs[RDX], w, env)) == 0:
                quot = Val(None, iv(Aff(0), Aff(((1 << (8 * w)) - 1) // by)))  # (of any word)
        if m == 'mul' and w >= 4:
            rest = high_half(a, b, w, env)
        set_reg(st, cx, RAX, quot)
        set_reg(st, cx, RDX, rest)
        st.flags = None
        return nxt
    if m in ('cdqe', 'cwde'):
        set_reg(st, cx, RAX, fit(sext(st.regs[RAX], 4 if m == 'cdqe' else 2, env), w, env))
        return nxt
    if m in ('cqo', 'cdq'):
        a = st.regs[RAX]
        nonneg = a.reg is None and within(a.iv, 0, (1 << (8 * w - 1)) - 1, env)
        set_reg(st, cx, RDX, ZERO if nonneg else fit(TOP, w, env))
        return nxt
    if m == 'push':
        v, sp = read(st, cx, ops[0]), sp_off(st, cx)
        if sp is not None:
            a = Val(STACK, exact(Aff(sp - 8)))
            set_reg(st, cx, RSP, a)
            store(st, cx, a, 8, v)
        return nxt
    if m in ('pop', 'leave'):
        dst = ops[0] if m == 'pop' else ('r', RBP, 8)
        if m == 'leave':
            set_reg(st, cx, RSP, st.regs[RBP])
        sp = sp_off(st, cx)
        if dst[0] != 'r' or dst[1] == RSP:
            cx.fail('unsupported pop operand')
        elif sp is not None:
            v = load(st, cx, Val(STACK, exact(Aff(sp))), 8)
            set_reg(st, cx, RSP, Val(STACK, exact(Aff(sp + 8))))
            set_reg(st, cx, dst[1], v)
        return nxt
    if m == 'cmov':
        src = read(st, cx, ops[1])
        taken, skipped = refine(st.copy(), cx, ins.cc), refine(st.copy(), cx, ins.cc ^ 1)
        vals = []
        if taken is not None:
            vals.append(taken.regs[ops[1][1]] if ops[1][0] == 'r' else src)
        if skipped is not None:
            vals.append(skipped.regs[ops[0][1]])
        if not vals:
            return []
        if len(vals) == 2 and cx.split:
            # The first cmov of a walk: its two outcomes go on apart, to the next certified offset (exact,
            # where the hull below may lose a relation: the smaller of two bounds is below both).
            cx.split = False
            out = []
            for s, v, cc in ((taken, vals[0], ins.cc), (skipped, vals[1], ins.cc ^ 1)):
                s.flags = assumed(st.flags, cc)  # (refine may have narrowed what it records; cmov leaves the flags)
                write(s, cx, ops[0], v, w)
                out.append((None, s))
            return out
        r = vals[0] if len(vals) == 1 else hull(vals[0], vals[1], taken.env, skipped.env)
        write(st, cx, ops[0], r, w)
        return nxt
    if m == 'set':
        f = st.flags
        ways = [(st, Val(None, rng(0, 1)))]
        if f is not None and (cx.fork or any(item[0] == 'cond' for item in f[6] or ())):
            taken, skipped = refine(st.copy(), cx, ins.cc), refine(st.copy(), cx, ins.cc ^ 1)
            if taken is None or skipped is None or cx.fork:  # (as at a cmov)
                cx.fork -= taken is not None and skipped is not None
                ways = [(s, vconst(v)) for s, v in ((taken, 1), (skipped, 0)) if s is not None]
                for s, v in ways:
                    s.flags = assumed(f, ins.cc ^ 1 ^ const_of(v))
        for s, v in ways:
            write(s, cx, ops[0], v, 1)
            if f is not None and ops[0][0] == 'r':  # (the flags as they are now: they may have spoken of this register)
                s.bools[ops[0][1]] = (ins.cc, kept_flags(s.flags))
        return [(None, s) for s, _ in ways]
    if m == 'xchg':
        a, b = read(st, cx, ops[0]), read(st, cx, ops[1])
        write(st, cx, ops[0], b, w)  # (a memory operand first: its address may use the register)
        write(st, cx, ops[1], a, w)
        return nxt
    if m in ('stos', 'movs'):
        # With rep: rcx elements of w bytes, upwards (the direction flag is clear: the calling convention
        # says so at entry and nothing accepted here sets it). All of them are checked as one access.
        n = st.regs[RCX]
        if not unsigned_ok(n, 8, env):
            cx.fail('rep %s with a count that is not known to be a number in range' % m)
            n = Val(None, iv(Aff(0), None))
        size = n.iv.hi.scale(w) if n.iv.hi is not None else None

        def span(p):  # (from p to the last element: the access adds w)
            return Val(p.reg, iv(p.iv.lo, p.iv.hi + size - Aff(w) if size is not None and p.iv.hi is not None else None))
        ptrs = (RDI, RSI) if m == 'movs' else (RDI,)
        if const_of(n) != 0:
            if m == 'movs':
                load(st, cx, span(st.regs[RSI]), w)
            store(st, cx, span(st.regs[RDI]), w, TOP)
        for r in ptrs:
            set_reg(st, cx, r, vadd(st.regs[r], vscale(n, w)))
        set_reg(st, cx, RCX, ZERO)
        return nxt
    if m in ('cmps', 'scas'):
        # With repe or repne: at most rcx elements are read, as one access; how many is not followed, so
        # afterwards rcx is some number up to what it was and the pointers have moved by some such count.
        n = st.regs[RCX]
        if not unsigned_ok(n, 8, env):
            cx.fail('%s with a count that is not known to be a number in range' % m)
            n = Val(None, iv(Aff(0), None))
        size = n.iv.hi.scale(w) if n.iv.hi is not None else None
        ptrs = (RSI, RDI) if m == 'cmps' else (RDI,)
        if const_of(n) != 0:
            for r in ptrs:
                p = st.regs[r]
                load(st, cx, Val(p.reg, iv(p.iv.lo, p.iv.hi + size - Aff(w) if size is not None and p.iv.hi is not None else None)), w)
        done = Val(None, iv(Aff(0), n.iv.hi))
        for r in ptrs:
            set_reg(st, cx, r, vadd(st.regs[r], vscale(done, w)))
        set_reg(st, cx, RCX, done)
        st.flags = None
        return nxt
    if m in ('cmps1', 'scas1'):  # one element is compared: read, and the pointers move on
        for o in ops:
            read(st, cx, o)
        for r in (RSI, RDI) if m == 'cmps1' else (RDI,):
            set_reg(st, cx, r, vadd(st.regs[r], vconst(w)))
        st.flags = None
        return nxt
    if m in ('stos1', 'movs1', 'lods'):  # one element, then the pointers move on by its size
        write(st, cx, ops[0], read(st, cx, ops[1]), w)  # (a word moved whole keeps what it is: a pointer, say)
        for r in {'stos1': (RDI,), 'movs1': (RDI, RSI), 'lods': (RSI,)}[m]:
            set_reg(st, cx, r, vadd(st.regs[r], vconst(w)))
        return nxt
    if m == 'cmpxchg':
        # The operand takes the register's value if it equals rax's, else rax takes the operand's:
        # which, is not followed. (So a pointer field cannot be swapped this way.)
        for o in ops:
            read(st, cx, o)
        if ops[0][0] == 'm':
            write(st, cx, ops[0], fit(TOP, w, env), w)
        else:
            set_reg(st, cx, ops[0][1], TOP)
        set_reg(st, cx, RAX, TOP)
        st.flags = None
        return nxt
    if m == 'xadd':  # the operand becomes the sum, the register what the operand was
        a, b = read(st, cx, ops[0]), read(st, cx, ops[1])
        r = fit(vadd(a, b), w, env)
        if ops[0][0] == 'm':
            write(st, cx, ops[0], r, w)  # (its address may use the register: before that changes)
            write(st, cx, ops[1], a, w)
        else:
            write(st, cx, ops[1], a, w)
            write(st, cx, ops[0], r, w)  # (of one register with itself: the sum)
        st.flags = None
        return nxt
    if m in ('andn', 'blsr', 'blsi', 'blsmsk', 'bzhi', 'bextr', 'pdep', 'pext', 'shrx', 'sarx', 'shlx', 'rorx'):
        vals = {i: read(st, cx, o) for i, o in enumerate(ops) if i and o[0] != 'i'}
        # Bits taken out of an operand, or put where its bits are, give no more than it, if it is not negative:
        # the second source of andn, pdep and pext (their mask), the first of the others.
        a = vals[2 if m in ('andn', 'pdep', 'pext') else 1]
        r = TOP
        if m not in ('blsmsk', 'sarx', 'shlx', 'rorx') and unsigned_ok(a, w, env):
            r = Val(None, rng(0, amax(a.iv.hi, env)))
        write(st, cx, ops[0], fit(r, w, env), w)
        if m in ('andn', 'blsr', 'blsi', 'blsmsk', 'bzhi', 'bextr'):
            st.flags = None  # (the others leave the flags)
        return nxt
    if m == 'mulx':  # rdx times the operand: the low half, then the high one (which stays, of one register)
        high = high_half(fit(st.regs[RDX], w, env), read(st, cx, ops[2]), w, env)
        write(st, cx, ops[1], fit(TOP, w, env), w)
        write(st, cx, ops[0], high, w)
        return nxt
    if m == 'movbe':  # a move with the bytes reversed: any value of the width
        read(st, cx, ops[1])
        write(st, cx, ops[0], fit(TOP, w, env), w)
        return nxt
    if m == 'crc32':  # 32 bits, whatever the width
        read(st, cx, ops[1])
        write(st, cx, ops[0], Val(None, rng(0, (1 << 32) - 1)), w)
        return nxt
    if m == 'bswap':  # the same bytes in another order: any value of the width; the flags stay
        write(st, cx, ops[0], fit(TOP, w, env), w)
        return nxt
    if m in ('bsf', 'bsr', 'tzcnt', 'lzcnt', 'popcnt'):
        a = fit(read(st, cx, ops[1]), w, env)
        if m == 'popcnt':
            write(st, cx, ops[0], Val(None, rng(0, 8 * w)), w)
        elif a.reg is None and within(a.iv, 1, (1 << 8 * w) - 1, env):
            write(st, cx, ops[0], Val(None, rng(0, 8 * w - 1)), w)  # a bit's position: there is one
        else:
            # Of zero, bsf and bsr leave the register as it was or undefined, and tzcnt and lzcnt, which
            # give the width, are bsf and bsr to a processor without them: nothing is known, upper half included.
            set_reg(st, cx, ops[0][1], TOP)
        st.flags = None
        return nxt
    if m in ('bts', 'btr', 'btc'):  # one bit of the operand changes (CF: what it was)
        for o in ops:
            read(st, cx, o)
        write(st, cx, ops[0], fit(TOP, w, env), w)
        st.flags = None
        return nxt
    if m in ('shld', 'shrd'):
        for o in ops:
            read(st, cx, o)
        k = ops[2][1] & (63 if w == 8 else 31) if ops[2][0] == 'i' else 0
        if ops[0][0] == 'r' and not k:  # a count of zero, or one in cl that may be: perhaps not written at all
            set_reg(st, cx, ops[0][1], TOP)
        else:
            write(st, cx, ops[0], fit(TOP, w, env), w)
        st.flags = None
        return nxt
    if m in ('cmc', 'clc', 'stc'):
        st.flags = None
        return nxt
    if m == 'bt':  # reads its operands, sets CF to one bit and leaves the other flags undefined
        for o in ops:
            read(st, cx, o)
        st.flags = None
        return nxt
    if m in SSE:
        return sse_step(ins, st, cx, vec)
    if m in X87_MNEMONICS:
        return x87_step(ins, st, cx)
    cx.fail('instruction not allowed by the policy: %s' % m)
    return []


X87_STORES = {'fst', 'fstp', 'fist', 'fistp', 'fisttp', 'fbstp', 'fnstcw', 'fnstsw', 'fnstenv', 'fnsave'}
X87_FLAGS = {'fcomi', 'fcomip', 'fucomi', 'fucomip'}


def x87_step(ins, st, cx):
    """An x87 instruction. The register stack, its control and status words are not tracked: what is
    checked is the memory operand, at its size, read or written; fnstsw ax leaves 16 unknown bits; the
    comparisons that set the flags leave them not modelled. (With an exception unmasked by fldcw, fldenv
    or frstor an instruction may fault: a crash, like ud2, not an unsafe access.)"""
    m = ins.mnem
    for o in ins.ops:
        if o[0] == 'm' and m in X87_STORES:
            store(st, cx, ea(st, o, cx), o[5], TOP)
        elif o[0] == 'm':
            load(st, cx, ea(st, o, cx), o[5])
        elif o[0] == 'r':  # fnstsw ax
            write(st, cx, o, Val(None, rng(0, 0xFFFF)), 2)
    if m in X87_FLAGS:
        st.flags = None
    return [(None, st)]


MASKS = {'movmskps': 15, 'movmskpd': 3, 'pmovmskb': 0xFFFF, 'pextrb': 0xFF, 'pextrw': 0xFFFF}


# Instructions on general registers and memory that cannot touch a vector register (those that write a
# general register go through set_reg, which drops the lanes that speak of it).
KEEPS_LANES = frozenset(('nop', 'endbr64', 'jmp', 'jcc', 'mov', 'lea', 'add', 'sub', 'cmp', 'test', 'inc', 'dec',
                         'and', 'or', 'xor', 'neg', 'not', 'shl', 'shr', 'sar', 'movzx', 'movsx', 'movsxd', 'imul',
                         'set', 'cmov', 'push', 'pop'))
SIGN = -1 << 63
YMM = tuple('ymm%d' % k for k in range(16))
LANE0 = ('e', Aff(0), False)


def lane_const(t):
    """The number a lane holds, as a signed 64-bit one, if that is what is known of it."""
    return signed64(t[1].c) if t is not None and t[0] == 'e' and not t[1].t and not t[2] else None


def signed64(c):
    return (c + (1 << 63)) % (1 << 64) - (1 << 63)


def word_is(i, env, least=-1 << 63):
    """Is a word that holds some value in i, which says so only modulo 2**64, that value itself, read as a
    signed number? (8*n need not be, for a large n: it wraps round.)"""
    return within(i, least, (1 << 63) - 1, env)


def lane_xor(p, q):
    cp, cq = lane_const(p), lane_const(q)
    if cp is not None and cq is not None:
        return ('e', Aff(signed64(cp ^ cq)), False)
    for x, c in ((p, cq), (q, cp)):
        if x is not None and c == SIGN and x[0] in 'er':  # the sign bit flipped: what turns a signed comparison
            return x[:-1] + (not x[-1],)                  # into an unsigned one
        if x is not None and c == -1 and x[0] == 'c':     # every bit flipped: the comparison's opposite
            return x[:3] + (not x[3], x[4])
    return None


def lane_or(st, p, q):
    """p | q where one is a small number and the other has those bits clear: their sum."""
    for x, c in ((p, lane_const(q)), (q, lane_const(p))):
        if x is not None and c == SIGN and x[0] == 'e' and not x[2] and word_is(exact(x[1]), st.env, 0):
            return ('e', x[1], True)  # (the sign bit set in a number that is not negative: flipped)
        if x is None or c is None or not 0 <= c < 256 or x[0] not in 'er' or x[-1]:
            continue
        if c == 0:
            return x
        k = 1 << c.bit_length()
        if x[0] == 'e':
            if divisible(x[1], k, st.env):
                return ('e', x[1] + Aff(c), False)
        else:
            v = st.regs[x[1]]
            if v.reg is None and v.iv.lo is not None and (
                    v.iv.st == 0 and divisible(v.iv.lo + Aff(x[2]), k, st.env) or
                    v.iv.st > 1 and v.iv.st % k == 0 and divisible(v.iv.an + Aff(x[2]), k, st.env)):
                return ('r', x[1], x[2] + c, False)
    return None


def lane_add(p, q):
    """p + q, as words."""
    for x, c in ((p, lane_const(q)), (q, lane_const(p))):
        if x is not None and c is not None and x[0] == 'r' and not x[3]:
            return ('r', x[1], x[2] + c, False)
    if p is None or q is None or p[0] != 'e' or q[0] != 'e' or p[2] or q[2]:
        return None
    return ('e', p[1] + q[1], False)


def lane_of(v):
    """The lane that holds the word v, if v is known exactly (a number as a signed one)."""
    if v.reg is not None or v.iv.st != 0:
        return None
    return ('e', v.iv.lo if v.iv.lo.t else Aff(signed64(v.iv.lo.c)), False)


def lane_words(st, cx, o, n):
    """The first n 8-byte words of operand o, as lanes: of memory, those of a stack slot or of read-only data."""
    if o[0] != 'm':
        return st.lanes.get(o[1], (None,) * 4)[:n]
    a = ea(st, o, cx)
    if a.reg != STACK and a.reg not in cx.data:
        return (None,) * n
    return tuple(lane_of(load(st, cx, vadd(a, vconst(8 * k)), 8)) for k in range(n))


def word_moves(ins, st, cx):
    """The lanes of the vector register ins writes, where it only moves 8-byte words about or adds them up:
    what a loop counts in a vector with. An instruction without VEX leaves the upper two lanes as they were,
    one with VEX that writes 16 bytes clears them. None for the others."""
    m, ops = ins.mnem, ins.ops
    vex = m[0] == 'v'
    b, wide = m[1:] if vex else m, ops[0][0] == 'y'
    if ops[0][0] not in 'xy':
        return None
    n = 4 if wide else 2
    srcs = ops[1:] if vex else ops  # (of an instruction with two sources)
    if b == 'movq' and not wide and ops[1][0] == 'r' and ops[1][2] == 8 and ops[1][1] != RSP:
        out = (lane_of(st.regs[ops[1][1]]) or ('r', ops[1][1], 0, False), LANE0)
    elif b == 'movq' and not wide and ops[1][0] in 'xm':
        out = lane_words(st, cx, ops[1], 1) + (LANE0,)
    elif b == 'movddup' and not wide or b == 'pbroadcastq':
        out = lane_words(st, cx, ops[1], 1) * n
    elif b in VEC_MOVES and len(ops) == 2:
        out = lane_words(st, cx, ops[1], n)
    elif b in ('pxor', 'xorps', 'xorpd') and srcs[0] == srcs[1]:
        out = (LANE0,) * n
    elif b == 'paddq':
        out = tuple(lane_add(p, q) for p, q in zip(lane_words(st, cx, srcs[0], n), lane_words(st, cx, srcs[1], n)))
    elif b in ('punpcklqdq', 'punpckhqdq') and not wide:
        out = tuple(lane_words(st, cx, o, 2)[b == 'punpckhqdq'] for o in srcs)
    elif b == 'pshufd' and not wide:
        two, imm = lane_words(st, cx, ops[1], 2), ops[2][1]
        out = tuple({0b0100: two[0], 0b1110: two[1]}.get(half) for half in (imm & 15, imm >> 4 & 15))
    else:
        return None
    return out if wide else out + ((LANE0, LANE0) if vex else st.lanes.get(ops[0][1], (None,) * 4)[2:])


def lane_result(ins, st, cx):
    """The four lanes of the vector register ins writes, where it is one of the few instructions followed
    (the ones a compiler makes a mask of loop indices with); None otherwise."""
    m, ops = ins.mnem, ins.ops
    kinds = ''.join(o[0] for o in ops)
    get = lambda o: st.lanes.get(o[1], (None,) * 4)
    moved = word_moves(ins, st, cx)
    if moved is not None:
        return moved
    if m == 'vpmovsxbq' and kinds == 'ym':
        c = const_of(load(st, cx, ea(st, ops[1], cx), ops[1][5]))  # (known if it is read-only data)
        if c is None:
            return None
        return tuple(('e', Aff((b ^ 128) - 128), False) for b in (c % (1 << 32)).to_bytes(4, 'little'))
    if m == 'vpbroadcastd' and kinds in ('ym', 'xm'):  # (twice in each lane; the upper lanes of an xmm are cleared)
        c = const_of(load(st, cx, ea(st, ops[1], cx), 4))
        one = None if c is None else ('e', Aff(signed64(c * ((1 << 32) + 1))), False)
        return (one, one) + ((one, one) if kinds == 'ym' else (LANE0, LANE0))
    if m == 'vpxor' and kinds in ('yyy', 'xxx') and ops[1] == ops[2]:
        return (LANE0,) * 4
    if m == 'vpcmpeqd' and kinds == 'yyy' and ops[1] == ops[2]:
        return (('e', Aff(-1), False),) * 4
    if m == 'vpxor' and kinds == 'yyy':
        return tuple(lane_xor(p, q) for p, q in zip(get(ops[1]), get(ops[2])))
    if m == 'vpor' and kinds == 'yyy':
        return tuple(lane_or(st, p, q) for p, q in zip(get(ops[1]), get(ops[2])))
    if m == 'vpcmpgtq' and kinds == 'yyy':
        def compare(p, q):
            if p is None or q is None or p[0] not in 'er' or q[0] not in 'er':
                return None
            for x, y in ((p, q), (q, p)):  # (a number is itself with the sign bit flipped, flipped)
                if lane_const(x) is not None and y[-1]:
                    x = ('e', Aff(signed64(lane_const(x) ^ SIGN)), True)
                    p, q = (x, y) if y is q else (y, x)
            return ('c', p[:-1], q[:-1], True, p[-1]) if p[-1] == q[-1] else None
        return tuple(compare(p, q) for p, q in zip(get(ops[1]), get(ops[2])))
    if m == 'vpsrlq' and kinds == 'yyi':
        def shifted(t, k=ops[2][1] & 0xFF):  # a number that is not negative, less its remainder, divided
            if t is None or t[0] != 'e' or t[2] or not 0 < k < 64 or not word_is(exact(t[1]), st.env, 0):
                return None
            d = residue(t[1], 1 << k, st.env)
            if d is None or not (t[1] - Aff(d)).divisible(1 << k):
                return None
            e = t[1] - Aff(d)
            return ('e', Aff(e.c >> k, tuple((x, q >> k) for x, q in e.t)), False)
        return tuple(shifted(t) for t in get(ops[1]))
    if m == 'vextracti128' and kinds == 'xyi':  # one half, the upper lanes cleared
        return get(ops[1])[2 * (ops[2][1] & 1):][:2] + (LANE0, LANE0)
    if m == 'vpackssdw' and kinds == 'xxx':
        # Four lanes that are each all ones or zero, as eight halves, each narrowed to 16 bits: all ones
        # stay so and zero stays zero, so the four 32-bit words of the result are those four lanes.
        four = get(ops[1])[:2] + get(ops[2])[:2]
        if all(t is not None and (t[0] == 'c' or lane_const(t) in (0, -1)) for t in four):
            return (('p', four[0], four[1]), ('p', four[2], four[3]), LANE0, LANE0)
    return None


def lane_assume(st, t):
    """The state in which the mask lane t has its top bit set, for what that tells: None if it cannot
    be set, st itself if nothing is learnt."""
    c = lane_const(t)
    if c is not None:
        return st if c < 0 else None
    if t is None or t[0] != 'c' or t[3]:
        return st
    _, x, y, _, unsigned = t  # x <= y, as signed words; as unsigned ones if so: then 0 <= x too, if y is not negative
    if y[0] != 'e' or not word_is(exact(y[1]), st.env, 0 if unsigned else -1 << 63):
        return st
    new = st.copy()
    if x[0] == 'e':
        if not word_is(exact(x[1]), st.env):
            return st
        env = constrain_le0(x[1] - y[1], st.env)
        if env is not None and unsigned:
            env = constrain_le0(Aff(0) - x[1], env)
        if env is None:
            return None
        new.env = env
        return new
    v = st.regs[x[1]]
    lo, hi = Aff(-x[2]) if unsigned else None, y[1] + Aff(-x[2])
    if v.reg is None and word_is(iv_add(v.iv, exact(Aff(x[2]))), st.env):
        i = with_hi(v.iv, tighter_hi(v.iv.hi, hi, st.env))
        if unsigned:
            i = with_lo(i, tighter_lo(i.lo, lo, st.env))
    elif unsigned:  # (whatever was known of the register: its word plus the number is one from 0 to y)
        i = iv(lo, hi)
    else:
        return st
    new.regs[x[1]] = Val(None, i)
    return new


def masked_move(ins, st, cx):
    """vpmaskmovq, vmaskmovpd, vpmaskmovd, vmaskmovps: each element (of 8 bytes, or of 4) is read or written
    only if the top bit of its lane of the mask is set. Where the lanes are known, each element is checked
    under what its lane says, and one whose lane cannot be set not at all. Returns False if this does not
    apply: the whole operand is then checked as for any other instruction."""
    ops = ins.ops
    to_mem = ops[0][0] == 'm'
    mem = ops[0] if to_mem else ops[2]
    lanes = st.lanes.get(ops[1][1], (None,) * 4)[:mem[5] // 8]
    size = 8
    if ins.mnem in ('vpmaskmovd', 'vmaskmovps'):  # two elements to a lane
        size, lanes = 4, tuple(h for t in lanes for h in (t[1:] if t is not None and t[0] == 'p' else (None, None)))
    if all(t is None for t in lanes) or ea(st, mem, cx).reg in (None, STACK):
        return False
    for k, t in enumerate(lanes):
        when = lane_assume(st, t)
        if when is None:
            continue
        when = when.copy()  # (what the access does to the state is taken below, once, for all lanes)
        a = vadd(ea(when, mem, cx), vconst(size * k))
        if to_mem:
            store(when, cx, a, size, TOP)
        else:
            load(when, cx, a, size)
    if to_mem:
        forget_mem(st)
    return True


WIDTHS = (1, 2, 4, 8)
ANY = tuple((1 << (8 * n)) - 1 for n in WIDTHS)
WIDENING = {'b': 0, 'w': 1, 'd': 2, 'q': 3}


def settle(bs):
    """Bounds bs on the elements of 1, 2, 4 and 8 bytes, each made as small as the others allow: an element is
    at most the larger one it is part of, and at most what its two halves at their largest make."""
    bs = [min(b, top) for b, top in zip(bs, ANY)]
    for k in (1, 2, 3):
        bs[k] = min(bs[k], bs[k - 1] * (ANY[k - 1] + 2))
    for k in (2, 1, 0):
        bs[k] = min(bs[k], bs[k + 1])
    return tuple(bs)


def bounds(st, o):
    """What st.small has for the vector operand o, or its lanes if all are constants. Memory: nothing."""
    if o[0] not in 'xy':
        return ANY
    known = st.small.get(o[1], ANY)
    cs = [lane_const(t) for t in st.lanes.get(o[1], (None,) * 4)[:2 if o[0] == 'x' else 4]]
    if None in cs:
        return known
    b = b''.join((c % (1 << 64)).to_bytes(8, 'little') for c in cs)
    return tuple(min(k, max(int.from_bytes(b[i:i + n], 'little') for i in range(0, len(b), n)))
                 for k, n in zip(known, WIDTHS))


# What only moves elements about, whole up to the given size: every element of the result is one of a source
# (all operands between the destination and the immediate).
MOVING = {'vpshuflw': 2, 'vpshufhw': 2, 'vpshufd': 4, 'vpblendd': 4, 'vpermq': 8, 'vinserti128': 8}
UNPACKS = {'vpunpck' + h + m: n for h in 'lh' for m, n in (('bw', 1), ('wd', 2), ('dq', 4), ('qdq', 8))}


def small_result(ins, st):
    """Bounds on the elements of the vector register ins writes (one with VEX: above its 16 bytes are zeros),
    where it is an instruction that leaves them small; None otherwise."""
    m, ops = ins.mnem, ins.ops
    if m.startswith('vpmovzx'):  # zeros above each element
        a, b = WIDENING[m[7]], WIDENING[m[8]]
        return settle([bounds(st, ops[1])[a] if k == b else top for k, top in enumerate(ANY)])
    if m in ('vpand', 'vandps', 'vandpd'):
        return settle([min(p, q) for p, q in zip(bounds(st, ops[1]), bounds(st, ops[2]))])
    if m in ('vpsrlw', 'vpsrld', 'vpsrlq') and ops[2][0] == 'i':
        w = WIDENING[m[5]]
        return settle([bounds(st, ops[1])[w] >> (ops[2][1] & 0xFF) if k == w else top for k, top in enumerate(ANY)])
    if m in ('vmovdqa', 'vmovdqu') and ops[0][0] in 'xy' and ops[1][0] in 'xy' or m == 'vextracti128' and ops[0][0] == 'x':
        return bounds(st, ops[1])
    if m in MOVING:
        return settle([max(bs) if n <= MOVING[m] else top
                       for n, top, *bs in zip(WIDTHS, ANY, *(bounds(st, o) for o in ops[1:] if o[0] != 'i'))])
    if m in UNPACKS:  # elements in pairs: the first source's, then above it the second's
        w, (p, q) = UNPACKS[m], (bounds(st, o) for o in ops[1:])
        return settle([max(p[k], q[k]) if n <= w else p[k - 1] + (q[k - 1] << (8 * w)) if n == 2 * w else ANY[k]
                       for k, n in enumerate(WIDTHS)])
    if m in ('vpsrldq', 'vpslldq', 'vpalignr'):  # by bytes: whole elements where that is a multiple of their size
        return settle([max(bs) if ops[-1][1] % n == 0 else top
                       for n, top, *bs in zip(WIDTHS, ANY, *(bounds(st, o) for o in ops[1:-1]))])
    if m in ('vpor', 'vpxor'):  # no bit above the highest of either
        return settle([(1 << max(p, q).bit_length()) - 1 for p, q in zip(bounds(st, ops[1]), bounds(st, ops[2]))])
    if m in ('vpaddb', 'vpaddw', 'vpaddd', 'vpaddq'):  # (a sum that may not fit wraps round: anything)
        w = WIDENING[m[5]]
        return settle([bounds(st, ops[1])[w] + bounds(st, ops[2])[w] if k == w else top for k, top in enumerate(ANY)])
    if m in ('vpsllw', 'vpslld', 'vpsllq') and ops[2][0] == 'i':  # (nor may a bit be lost at the top)
        w = WIDENING[m[5]]
        return settle([bounds(st, ops[1])[w] << (ops[2][1] & 0xFF) if k == w else top for k, top in enumerate(ANY)])
    return None


def gather(ins, st, cx):
    """vpgatherdd and the like. Every element is checked as if its mask were set: a read of its size at
    the base plus an index between 0 and what st.small has, times the scale. An index is a signed
    number, so one that may have its top bit set is not known at all. Both registers are written."""
    dst, (_, base, idx, scale, disp, size, kind), mask = ins.ops
    k = WIDENING[ins.mnem.split('gather')[1][0]]
    most = bounds(st, (kind, idx))[k]
    at = Val(None, iv(Aff(0), Aff(most * scale), scale)) if most <= ANY[k] >> 1 else TOP
    load(st, cx, vadd(ea(st, ('m', base, None, 1, disp, size), cx), at), size)
    for r in (dst[1], mask[1]):
        st.lanes.pop(r, None)
        st.small.pop(r, None)


VEC_MOVES = ('movdqu', 'movdqa', 'movups', 'movaps', 'movupd', 'movapd')
VEC_SHUFFLES = ('pshufd', 'permilps', 'permilpd', 'shufps', 'shufpd', 'palignr')


def lanes(st, cx, o, vec):
    """The two 8-byte words of the 16 bytes of operand o (an xmm register or memory), as far as known."""
    if o[0] == 'm':
        a = ea(st, o, cx)
        return load(st, cx, a, 8), load(st, cx, vadd(a, vconst(8)), 8)
    return vec.get(o[1], (TOP, TOP))


def shuffle(b, imm, p, q):
    """The words of the result of shuffle b (its name without the v) with immediate imm on first source
    p and second source q, each a pair of words: a word of the result is known where the shuffle takes
    one whole word of a source."""
    half = lambda src, n: src[0] if n == 0b0100 else src[1] if n == 0b1110 else TOP  # two dwords: one word, or not
    if b in ('pshufd', 'permilps'):  # four dwords of the one source
        return half(p, imm & 15), half(p, imm >> 4)
    if b == 'shufps':  # two dwords of the first source, then two of the second
        return half(p, imm & 15), half(q, imm >> 4)
    if b == 'permilpd':  # a word of the one source, twice
        return p[imm & 1], p[imm >> 1 & 1]
    if b == 'shufpd':  # a word of the first source, then one of the second
        return p[imm & 1], q[imm >> 1 & 1]
    return (q[1], p[0]) if imm == 8 else (TOP, TOP)  # palignr: first:second shifted right by imm bytes


def sse_step(ins, st, cx, vec):
    """An SSE instruction. XMM registers are not tracked, except through moves and shuffles of 16
    bytes (vec: what st.vec was before this instruction); what is checked is the memory it reads
    or writes, at the size it does; a general register it writes becomes unknown (or the range of
    a sign mask); a floating-point comparison leaves flags that are not modelled. (An aligned
    access to an address that is not aligned faults before touching memory, like ud2: that is
    a crash, not an unsafe access, and is not ruled out.)"""
    m, ops = ins.mnem, ins.ops
    if not ops:  # vzeroupper, vzeroall
        st.lanes, st.small = {}, {}
        return [(None, st)]
    dst = ops[0]
    if m in ('vpmaskmovq', 'vmaskmovpd', 'vpmaskmovd', 'vmaskmovps') and masked_move(ins, st, cx):
        if dst[0] != 'm':
            st.lanes.pop(dst[1], None)
            st.small.pop(dst[1], None)
        return [(None, st)]
    if m in GATHERS:
        gather(ins, st, cx)
        return [(None, st)]
    found, small = lane_result(ins, st, cx), small_result(ins, st)
    if dst[0] in 'xy':  # (whatever it writes there: what was found above, or nothing known)
        st.lanes.pop(dst[1], None)
        st.small.pop(dst[1], None)
        if found is not None and any(t is not None for t in found):
            st.lanes[dst[1]] = found
        if small is not None:
            st.small[dst[1]] = small
    if m.endswith('strm'):  # pcmpestrm, pcmpistrm: the mask goes to xmm0
        st.lanes.pop(0, None)
        st.small.pop(0, None)
    for o in ops[1:] if m not in SSE_COMPARES else ops:
        if o[0] == 'm':
            load(st, cx, ea(st, o, cx), o[5])
    b = m[1:] if m[0] == 'v' else m
    if all(o[0] in 'xi' or o[0] == 'm' and o[5] == 16 for o in ops):  # 16 bytes, of xmm registers or memory
        if b in VEC_MOVES and len(ops) == 2:
            words = lanes(st, cx, ops[1], vec)
            if dst[0] == 'm':  # what is stored is those two words
                a = ea(st, dst, cx)
                if not (is_top(words[0]) and is_top(words[1])):
                    store(st, cx, a, 8, words[0])
                    store(st, cx, vadd(a, vconst(8)), 8, words[1])
                    st.vec = vec
                    return [(None, st)]
            else:
                st.vec = {**vec, dst[1]: words}
                return [(None, st)]
        elif b in VEC_SHUFFLES and dst[0] == 'x' and ops[-1][0] == 'i' and len(ops) in (3, 4):
            # (with two operands and the immediate, the destination is also the first source, except
            # where there is only one source)
            first = ops[1] if len(ops) == 4 or b in ('pshufd', 'permilps', 'permilpd') else dst
            words = shuffle(b, ops[-1][1] & 0xFF, lanes(st, cx, first, vec), lanes(st, cx, ops[-2], vec))
            st.vec = {**vec, dst[1]: words}
            return [(None, st)]
    if m in SSE_COMPARES:
        st.flags = None
        if m.endswith('stri'):  # pcmpestri, pcmpistri: an index into 16 bytes, or 16
            write(st, cx, ('r', RCX, 4), Val(None, rng(0, 16)), 4)
    elif dst[0] == 'm':
        store(st, cx, ea(st, dst, cx), dst[5], TOP)
    elif dst[0] == 'r':
        k = MASKS.get(m[1:] if m[0] == 'v' else m)  # (a ymm register has twice the sign bits)
        k = k and (k if ops[1][0] == 'x' else (k + 1) ** 2 - 1)
        v = Val(None, rng(0, k)) if k else TOP
        if b in ('movq', 'pextrq') and dst[2] == 8 and ops[1][0] == 'x':  # one of the two words, as it is
            t = st.lanes.get(ops[1][1], (None,) * 4)[ops[2][1] & 1 if b == 'pextrq' else 0]
            if t is not None and t[0] == 'e' and not t[2]:
                v = Val(None, exact(t[1]))
        write(st, cx, dst, v, dst[2])
    return [(None, st)]
