"""Concrete x86-64 interpreter for the decoder's subset, used only by the tests.

It serves as an independent oracle: running a verified function here, in lockstep
with the abstract semantics, checks that every concrete register and stack slot
is inside the abstract value the verifier computed, and that no access leaves
the memory the contract grants.
"""
from math import gcd
from mcv.domain import derived, quotient, srange, Aff, Val, LOOP_SYMS, loop_syms
from mcv.semantics import Ctx, initial_state, step, STACK, bool_fact
from mcv.x86 import REGS, RAX, RCX, RDX, RSP, RBP, RSI, RDI, decode, Insn, X87_MNEMONICS
from mcv.sse import MNEMONICS as SSE_MNEMONICS, VEX_MNEMONICS, COMPARES as SSE_COMPARES, LEGACY, LEGACY_MNEMONICS

LEGACY_NDS = {e[0][1:]: e[2] for e in LEGACY.values()}
import emu_sse
import emu_avx
import emu_x87

M64 = (1 << 64) - 1
SENTINEL = 0xDEAD0000


class Fault(Exception):
    pass


class SoundnessBug(Exception):
    pass


class Mem:
    def __init__(self):
        self.regions = []

    def add(self, base, data, writable):
        self.regions.append((base, bytearray(data), writable))

    def _find(self, addr, size, write):
        for base, buf, w in self.regions:
            if base <= addr and addr + size <= base + len(buf):
                if write and not w:
                    raise Fault('write to read-only memory at %x' % addr)
                return buf, addr - base
        raise Fault('access outside granted memory at %x' % addr)

    def read(self, addr, size):
        buf, o = self._find(addr, size, False)
        return int.from_bytes(buf[o:o + size], 'little')

    def write(self, addr, size, v):
        buf, o = self._find(addr, size, True)
        buf[o:o + size] = (v & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')


class Cpu:
    def __init__(self, regs, xmm=None):
        self.r = list(regs)
        self.x = list(xmm) if xmm is not None else [0] * 16
        self.xh = [v >> 64 | (v & M64) << 64 for v in self.x]  # the high halves of the ymm registers (anything)
        self.zf = self.sf = self.cf = self.of = False
        self.pf = None  # known only after an SSE comparison

    def cond(self, cc):
        v = [self.of, self.cf, self.zf, self.cf or self.zf, self.sf, self.pf,
             self.sf != self.of, self.zf or self.sf != self.of][cc >> 1]
        if v is None:
            raise NotImplementedError('parity flag')
        return v != bool(cc & 1)


def _mask(s):
    return (1 << (8 * s)) - 1


def _sign(v, s):
    return v >> (8 * s - 1) & 1


def _sx(v, s):
    v &= _mask(s)
    return v - (1 << (8 * s)) if _sign(v, s) else v


KEEPS_FLAGS = {'nop', 'endbr64', 'jmp', 'jcc', 'call', 'ret', 'call_ind', 'jmp_ind', 'mov', 'lea', 'movzx', 'movsx',
               'movsxd', 'push', 'pop', 'leave', 'cmov', 'set', 'cdqe', 'cwde', 'cqo', 'cdq', 'xchg', 'bswap',
               'cmc', 'clc', 'stc', 'stos', 'movs', 'stos1', 'movs1', 'lods', 'pdep', 'pext', 'mulx', 'sarx', 'shlx',
               'shrx', 'rorx', 'movbe', 'crc32'} | \
    ((SSE_MNEMONICS | VEX_MNEMONICS | LEGACY_MNEMONICS) - SSE_COMPARES) | (X87_MNEMONICS - emu_x87.FLAGS)


def execute(ins, c, mem):
    """Run one instruction. Returns the next pc, or None after ret."""
    m, ops, w = ins.mnem, ins.ops, ins.w
    nxt = ins.addr + ins.size

    def ea(o):
        a = o[4]
        if o[1] != 'rip':
            a += (c.r[o[1]] if o[1] is not None else 0) + (c.r[o[2]] * o[3] if o[2] is not None else 0)
        return a & M64

    def get(o, s=None):
        if o[0] == 'r':
            return c.r[o[1]] & _mask(o[2])
        if o[0] == 'i':
            return o[1] & _mask(s or w)
        if o[0] == 'h':
            return c.r[o[1]] >> 8 & 0xFF
        return mem.read(ea(o), o[5])

    def put(o, v, s):
        v &= _mask(s)
        if o[0] == 'h':
            c.r[o[1]] = c.r[o[1]] & ~0xFF00 & M64 | v << 8
        elif o[0] != 'r':
            mem.write(ea(o), s, v)
        elif s >= 4:
            c.r[o[1]] = v
        else:
            c.r[o[1]] = (c.r[o[1]] & ~_mask(s) & M64) | v

    def zs(r):
        c.zf, c.sf = r == 0, bool(_sign(r, w))

    def push(v):
        c.r[RSP] = (c.r[RSP] - 8) & M64
        mem.write(c.r[RSP], 8, v)

    def pop():
        v = mem.read(c.r[RSP], 8)
        c.r[RSP] = (c.r[RSP] + 8) & M64
        return v

    if m not in KEEPS_FLAGS:
        c.pf = None  # (the interpreter does not compute parity for integer results)
    if m in X87_MNEMONICS:
        emu_x87.execute(ins, c, mem.read, lambda a, n, v: mem.write(a, n, v), ea)
        return nxt
    if m in SSE_MNEMONICS:
        emu_sse.execute(ins, c, get, put, mem.read, lambda a, n, v: mem.write(a, n, v), ea)
        return nxt
    if m in VEX_MNEMONICS:
        emu_avx.execute(ins, c, get, put, mem.read, lambda a, n, v: mem.write(a, n, v), ea)
        return nxt
    if m in LEGACY_MNEMONICS:  # the VEX form with the destination as the first source; the high half stays
        d = ops[0]
        high = c.xh[d[1]] if d[0] == 'x' else None
        high0 = c.xh[0]  # (pcmpestrm and pcmpistrm write xmm0)
        v = Insn()
        v.addr, v.size, v.w, v.cc, v.target, v.mnem = ins.addr, ins.size, ins.w, None, None, 'v' + m
        v.ops = ops[:1] + ops if LEGACY_NDS[m] else ops  # (blends by xmm0 name it last, as the VEX form does)
        emu_avx.execute(v, c, get, put, mem.read, lambda a, n, v: mem.write(a, n, v), ea)
        if high is not None:
            c.xh[d[1]] = high
        if m in ('pcmpestrm', 'pcmpistrm'):
            c.xh[0] = high0
        return nxt
    if m in ('nop', 'endbr64'):
        pass
    elif m == 'jmp':
        return ins.target
    elif m == 'jcc':
        return ins.target if c.cond(ins.cc) else nxt
    elif m == 'call':
        push(nxt)
        return ins.target
    elif m in ('bt', 'bts', 'btr', 'btc'):
        a, k = get(ops[0]), get(ops[1], 1) % (8 * w)
        c.cf = bool(a >> k & 1)
        if m != 'bt':
            put(ops[0], {'bts': a | 1 << k, 'btr': a & ~(1 << k), 'btc': a ^ 1 << k}[m], w)
    elif m == 'xchg':
        a, b = get(ops[0]), get(ops[1])
        put(ops[0], b, w)
        put(ops[1], a, w)
    elif m in ('stos', 'movs'):  # with rep, the direction flag clear
        while c.r[RCX]:
            v = get(ops[1]) if m == 'stos' else mem.read(c.r[RSI], w)
            mem.write(c.r[RDI], w, v)
            for r in (RDI, RSI) if m == 'movs' else (RDI,):
                c.r[r] = (c.r[r] + w) & M64
            c.r[RCX] -= 1
    elif m in ('cmps', 'scas', 'cmps1', 'scas1'):
        while m[-1] == '1' or c.r[RCX]:
            a, b = get(ops[0]), get(ops[1])
            r = (a - b) & _mask(w)
            c.cf, c.of = a < b, bool(_sign((a ^ b) & (a ^ r), w))
            zs(r)
            for x in (RSI, RDI) if m[:4] == 'cmps' else (RDI,):
                c.r[x] = (c.r[x] + w) & M64
            if m[-1] == '1':
                break
            c.r[RCX] -= 1
            if c.zf != (ins.cc == 4):  # repe goes on while equal, repne while not
                break
    elif m in ('stos1', 'movs1', 'lods'):
        put(ops[0], get(ops[1]), w)
        for r in {'stos1': (RDI,), 'movs1': (RDI, RSI), 'lods': (RSI,)}[m]:
            c.r[r] = (c.r[r] + w) & M64
    elif m == 'cmpxchg':
        a, d = get(('r', RAX, w)), get(ops[0])
        r = (a - d) & _mask(w)  # (the flags of cmp accumulator, operand)
        c.cf, c.of = a < d, bool(_sign((a ^ d) & (a ^ r), w))
        zs(r)
        if a == d:
            put(ops[0], get(ops[1]), w)
        else:
            if ops[0][0] == 'm':
                put(ops[0], d, w)  # (the processor writes the operand in either case: back what was there)
            put(('r', RAX, w), d, w)
    elif m == 'xadd':
        a, b = get(ops[0]), get(ops[1])
        t = a + b
        r = t & _mask(w)
        c.cf, c.of = t > _mask(w), bool(_sign((a ^ r) & (b ^ r), w))
        zs(r)
        put(ops[1], a, w)
        put(ops[0], r, w)
    elif m == 'bswap':
        put(ops[0], int.from_bytes(get(ops[0]).to_bytes(w, 'little'), 'big'), w)
    elif m in ('bsf', 'bsr', 'tzcnt', 'lzcnt'):
        a, bits = get(ops[1]), 8 * w
        if a:
            low, high = (a & -a).bit_length() - 1, a.bit_length() - 1
            put(ops[0], {'bsf': low, 'tzcnt': low, 'bsr': high, 'lzcnt': bits - 1 - high}[m], w)
        elif m in ('tzcnt', 'lzcnt'):
            put(ops[0], bits, w)
        # (bsf, bsr of zero: the register stays as it was, on the processors the tests run on)
        c.zf, c.cf = (a == 0, c.cf) if m in ('bsf', 'bsr') else (get(ops[0]) == 0, a == 0)
    elif m == 'popcnt':
        a = get(ops[1])
        put(ops[0], bin(a).count('1'), w)
        c.zf, c.cf, c.of, c.sf = a == 0, False, False, False
    elif m in ('andn', 'blsr', 'blsmsk', 'blsi', 'bzhi', 'bextr'):
        a, bits = get(ops[1]), 8 * w
        if m == 'andn':
            r, c.cf = ~a & get(ops[2]) & _mask(w), False
        elif m == 'blsr':
            r, c.cf = a & (a - 1) & _mask(w), a == 0
        elif m == 'blsmsk':
            r, c.cf = (a ^ (a - 1)) & _mask(w), a == 0
        elif m == 'blsi':
            r, c.cf = a & -a & _mask(w), a != 0
        elif m == 'bzhi':
            n = get(ops[2]) & 0xFF
            r, c.cf = (a & ((1 << n) - 1) if n < bits else a), n >= bits
        else:
            ctl = get(ops[2])
            r, c.cf = (a >> (ctl & 0xFF)) & ((1 << (ctl >> 8 & 0xFF)) - 1) & _mask(w), False
        zs(r)
        c.of = False
        if m == 'bextr':
            c.sf = None  # (undefined)
        put(ops[0], r, w)
    elif m in ('pdep', 'pext'):
        a, mask, r, k = get(ops[1]), get(ops[2]), 0, 0
        for i in range(8 * w):
            if mask >> i & 1:
                r |= (a >> k & 1) << i if m == 'pdep' else (a >> i & 1) << k
                k += 1
        put(ops[0], r, w)
    elif m == 'mulx':
        t = get(('r', RDX, w)) * get(ops[2])
        put(ops[1], t, w)
        put(ops[0], t >> (8 * w), w)
    elif m in ('sarx', 'shlx', 'shrx'):
        a, k = get(ops[1]), get(ops[2]) & (8 * w - 1)
        if m == 'sarx' and _sign(a, w):
            a -= 1 << (8 * w)
        put(ops[0], a << k if m == 'shlx' else a >> k, w)
    elif m == 'rorx':
        a, k = get(ops[1]), ops[2][1] & (8 * w - 1)
        put(ops[0], a >> k | a << (8 * w - k), w)
    elif m == 'movbe':
        put(ops[0], int.from_bytes(get(ops[1]).to_bytes(w, 'little'), 'big'), w)
    elif m == 'crc32':
        n = ops[1][5] if ops[1][0] == 'm' else 1 if ops[1][0] == 'h' else ops[1][2]
        r = get(ops[0]) & 0xFFFFFFFF ^ get(ops[1])
        for _ in range(8 * n):
            r = r >> 1 ^ (0x82F63B78 if r & 1 else 0)
        put(ops[0], r, w)
    elif m in ('shld', 'shrd'):
        a, b, k, bits = get(ops[0]), get(ops[1]), get(ops[2], 1) & (63 if w == 8 else 31), 8 * w
        r = a
        if k:
            r = ((a << k | b >> (bits - k)) if m == 'shld' else (a >> k | b << (bits - k))) & _mask(w)
            c.cf = bool(a >> (bits - k) & 1 if m == 'shld' else a >> (k - 1) & 1)
            zs(r)
        # (A count of zero changes no flag. The processors tried still write a 32-bit register then, clearing
        # its upper half, as a shift does; the verifier does not count on it, nor on the opposite.)
        put(ops[0], r, w)
    elif m in ('cmc', 'clc', 'stc'):
        c.cf = {'cmc': not c.cf, 'clc': False, 'stc': True}[m]
    elif m == 'call_ind':
        t = get(ops[0])
        push(nxt)
        return t
    elif m == 'jmp_ind':
        return get(ops[0])
    elif m == 'ret':
        return pop()
    elif m == 'mov':
        put(ops[0], get(ops[1]), w)
    elif m == 'lea':
        put(ops[0], ea(ops[1]), w)
    elif m in ('movzx', 'movsx', 'movsxd'):
        s = ops[1][5] if ops[1][0] == 'm' else ops[1][2]
        v = get(ops[1])
        put(ops[0], v if m == 'movzx' else _sx(v, s), w)
    elif m in ('add', 'sub', 'cmp', 'and', 'or', 'xor', 'test', 'inc', 'dec', 'neg'):
        a = get(ops[0])
        b = 1 if m in ('inc', 'dec') else a if m == 'neg' else get(ops[1])
        if m == 'neg':
            a = 0
        if m in ('add', 'inc'):
            r = (a + b) & _mask(w)
            cf, of = a + b > _mask(w), _sign(a, w) == _sign(b, w) != _sign(r, w)
        elif m in ('sub', 'cmp', 'dec', 'neg'):
            r = (a - b) & _mask(w)
            cf, of = a < b, _sign(a, w) != _sign(b, w) and _sign(r, w) != _sign(a, w)
        else:
            r = {'and': a & b, 'test': a & b, 'or': a | b, 'xor': a ^ b}[m]
            cf = of = False
        zs(r)
        c.of = bool(of)
        if m not in ('inc', 'dec'):
            c.cf = bool(cf)
        if m not in ('cmp', 'test'):
            put(ops[0], r, w)
    elif m in ('adc', 'sbb'):
        a, b, cin = get(ops[0]), get(ops[1]), int(c.cf)
        t = a + b + cin if m == 'adc' else a - b - cin
        r = t & _mask(w)
        c.cf = t > _mask(w) or t < 0
        c.of = bool(_sign((a ^ r) & (b ^ r) if m == 'adc' else (a ^ b) & (a ^ r), w))
        zs(r)
        put(ops[0], r, w)
    elif m in ('rol', 'ror'):
        a, k, bits = get(ops[0]), get(ops[1], 1) & (63 if w == 8 else 31), 8 * w
        r = a
        if k:
            k %= bits
            r = ((a << k | a >> (bits - k)) if m == 'rol' else (a >> k | a << (bits - k))) & _mask(w)
            c.cf = bool(r & 1 if m == 'rol' else _sign(r, w))
        put(ops[0], r, w)
    elif m == 'not':
        put(ops[0], ~get(ops[0]), w)
    elif m in ('shl', 'shr', 'sar'):
        a, k = get(ops[0]), get(ops[1], 1) & (63 if w == 8 else 31)
        r = {'shl': a << k, 'shr': a >> k, 'sar': _sx(a, w) >> k}[m] & _mask(w)
        if k:  # a zero count leaves the flags alone but still writes (and zero-extends) the register
            c.cf = bool((a >> max(8 * w - k, 0) if m == 'shl' else _sx(a, w) >> (k - 1)) & 1)
            zs(r)
        put(ops[0], r, w)
    elif m == 'imul':
        a = _sx(get(ops[1]), w)
        b = _sx(ops[2][1], 8) if len(ops) == 3 else _sx(get(ops[0]), w)
        c.cf = c.of = _sx(a * b, w) != a * b
        put(ops[0], a * b, w)
    elif m in ('mul', 'imul1') and w >= 4:
        s = _sx if m == 'imul1' else lambda v, _: v
        t = s(get(('r', RAX, w)), w) * s(get(ops[0]), w)
        put(('r', RAX, w), t & _mask(w), w)
        put(('r', RDX, w), t >> (8 * w) & _mask(w), w)
    elif m in ('div', 'idiv') and w >= 4:
        s = _sx if m == 'idiv' else lambda v, _: v
        n, d = (c.r[RDX] & _mask(w)) << 8 * w | c.r[RAX] & _mask(w), s(get(ops[0]), w)
        if m == 'idiv' and n >> (16 * w - 1):
            n -= 1 << 16 * w
        q = abs(n) // abs(d) if d else 0
        q = -q if (n < 0) != (d < 0) else q
        if not d or not (-(1 << 8 * w - 1) <= q < 1 << 8 * w - 1 if m == 'idiv' else q <= _mask(w)):
            raise Fault('division error')
        c.r[RAX], c.r[RDX] = q & _mask(w), (n - q * d) & _mask(w)
        c.cf = c.of = None  # (undefined)
    elif m in ('cdqe', 'cwde'):
        c.r[RAX] = _sx(c.r[RAX], w // 2) & _mask(w)
    elif m in ('cqo', 'cdq'):
        c.r[RDX] = _mask(w) if _sign(c.r[RAX], w) else 0
    elif m == 'push':
        push(get(ops[0], 8))
    elif m == 'pop':
        put(ops[0], pop(), 8)
    elif m == 'leave':
        c.r[RSP] = c.r[RBP]
        c.r[RBP] = pop()
    elif m == 'cmov':
        v = get(ops[1])
        put(ops[0], v if c.cond(ins.cc) else get(ops[0]), w)
    elif m == 'set':
        put(ops[0], int(c.cond(ins.cc)), 1)
    else:
        raise NotImplementedError(m)
    return nxt


class Syms(dict):
    """Entry values of the registers; derived symbols are computed on demand."""

    def __missing__(self, name):
        d = quotient(name)
        if d is not None:
            return _eval(d[0], self) // d[1]
        expr, m = derived(name)
        return _eval(expr, self) % m


def _eval(e, syms):
    return e.c + sum(k * syms[s] for s, k in e.t)


def contains(v, word, bases, syms):
    """Is the concrete 64-bit word a member of the abstract value v?

    bases: region -> base address, or for a typed region ('*T', '?T') the list of every object
    of the type that the run allocated (and 0 for '?T'): any of them will do.
    """
    if v.reg is not None:
        b = bases[v.reg]
        if isinstance(b, list):
            return any(contains(Val(None, v.iv), (word - x) & M64, bases, syms) for x in b)
        word = (word - b) & M64
    lo = _eval(v.iv.lo, syms) if v.iv.lo is not None else None
    hi = _eval(v.iv.hi, syms) if v.iv.hi is not None else None
    if lo is None:
        return True  # some word + k * 2**64 is always below hi
    cand = word + -((word - lo) // (1 << 64)) * (1 << 64)  # the least word + k * 2**64 that is >= lo
    st = v.iv.st
    if st > 1:  # the least of those that is also == an (mod st): solve k * 2**64 == an - cand (mod st)
        g = gcd(1 << 64, st)
        need = _eval(v.iv.an, syms) - cand
        if need % g:
            return False
        n = st // g
        k = (need // g) * pow((1 << 64) // g, -1, n) % n if n > 1 else 0
        cand += k * (1 << 64)
    return hi is None or cand <= hi


def _covers(st, cpu, mem, bases, syms, where):
    """Raise SoundnessBug unless the concrete machine state is one that st describes."""
    for i in range(16):
        if not contains(st.regs[i], cpu.r[i], bases, syms):
            raise SoundnessBug('%s: %s = %#x is outside %r' % (where, REGS[i], cpu.r[i], st.regs[i]))
    for s, val in st.env.items():
        if s == '<=':
            for f in val:
                if _eval(f, syms) > 0:
                    raise SoundnessBug('%s: fact %r <= 0 is false' % (where, f))
            continue
        lo, hi = val
        if s.endswith('%'):
            if syms[s[:-1]] % lo != hi:
                raise SoundnessBug('%s: symbol %s = %d is not %d mod %d' % (where, s[:-1], syms[s[:-1]], hi, lo))
        elif not lo <= syms[s] <= hi:
            raise SoundnessBug('%s: symbol %s = %d outside [%d, %d]' % (where, s, syms[s], lo, hi))
    for off, (size, v) in st.stack.items():
        if not contains(v, mem.read((bases[STACK] + off) & M64, size), bases, syms):
            raise SoundnessBug('%s: stack slot %d does not match' % (where, off))
    for r, ls in st.lanes.items():  # what the vector registers hold, word by word
        for k, t in enumerate(ls):
            if t is not None and t[0] in 'er':
                word = (cpu.x[r] if k < 2 else cpu.xh[r]) >> (64 * (k % 2)) & M64
                want = _eval(t[1], syms) if t[0] == 'e' else cpu.r[t[1]] + t[2]
                if word != want & M64 ^ (1 << 63 if t[-1] else 0):
                    raise SoundnessBug('%s: word %d of ymm%d = %#x is not %r' % (where, k, r, word, t))
    for r, most in st.small.items():  # ... and what their elements are at most
        data = (cpu.x[r] | cpu.xh[r] << 128).to_bytes(32, 'little')
        for n, b in zip((1, 2, 4, 8), most):
            if max(int.from_bytes(data[i:i + n], 'little') for i in range(0, 32, n)) > b:
                raise SoundnessBug('%s: an element of %d bytes of ymm%d is more than %d' % (where, n, r, b))
    for r in st.bools:  # a condition byte an invariant states: what test t, t would give now
        f = bool_fact(st, r)
        if f is not None:
            cc, w, t = f
            x = cpu.r[t] & _mask(w)
            probe = Cpu([0] * 16)
            probe.zf, probe.sf, probe.cf, probe.of = x == 0, bool(_sign(x, w)), False, False
            if (cpu.r[r] & 0xFF) != int(probe.cond(cc)):
                raise SoundnessBug('%s: the condition byte in %s is not what it says' % (where, REGS[r]))


def _bind(inv, defs, cpu, bases, syms, where):
    """Give the loop symbols of an invariant the values they have in the concrete state."""
    for v in LOOP_SYMS:
        syms.pop(v, None)
    todo = dict(defs)
    while todo:
        # a definition may rest on other loop symbols: bind those first
        v, r = next(((v, r) for v, r in sorted(todo.items())
                     if not any(y in todo and y != v for x, _ in inv.regs[r].iv.lo.t for y in loop_syms(x))), (None, None))
        if v is None:
            raise SoundnessBug('%s: circular loop symbol definitions' % where)
        del todo[v]
        val = inv.regs[r]
        k = dict(val.iv.lo.t)[v]
        rest = _eval(val.iv.lo - Aff(0, ((v, k),)), syms)
        t = (cpu.r[r] - (bases[val.reg] if val.reg is not None else 0) - rest) % (1 << 64)
        lo, hi = srange(v, inv.env)
        ok = [x // k for x in (t, t - (1 << 64)) if x % k == 0 and lo <= x // k <= hi]
        if not ok:
            raise SoundnessBug('%s: no value of %s fits register %s' % (where, v, REGS[r]))
        # An invariant holds if some value of its symbols makes it true: where two fit the register
        # (a symbol with no range, which may be negative), take one the facts allow.
        def allowed(x):
            syms[v] = x
            return all(_eval(f, syms) <= 0 for f in inv.env.get('<=', ())
                       if not any(z in todo or z not in syms for y, _ in f.t for z in loop_syms(y)))
        syms[v] = next((x for x in ok if allowed(x)), ok[0])


def run_checked(funcs, contracts, name, cpu, mem, steps=None, points=None):
    """Run function `name` to its ret, checking the abstract semantics at every step.

    funcs: address -> Function; contracts: address -> Contract.
    points: optionally function address -> {address: (invariant, definitions)}, a parsed
    certificate. Then every invariant met on the way is checked against the machine
    state and the abstract run continues from it, as the verifier's does.
    Raises Fault (memory) or SoundnessBug (abstraction does not cover the execution).
    """
    steps = steps if steps is not None else [0]
    fn = funcs[name]
    contract = contracts[fn.addr]
    # Lenient mode: following one concrete path with constants instead of the certified
    # loop invariants can be less precise than the verifier, so a policy check that
    # cannot be proved here is not an error. Memory safety is checked concretely by Mem.
    cx = Ctx(contract, contracts, strict=False, image=fn.image, bounds=fn.spans)
    st = initial_state(contract)
    syms = Syms({REGS[i]: _sx(cpu.r[i], 8) for i in range(16)})
    bases = {r: cpu.r[REGS.index(r)] for r in list(contract.regions) + [o for o in contract.objregions if o in REGS]}
    for sym, (r, off, width) in sorted(contract.fieldsyms.items(), key=lambda x: len(x[0])):
        # a field of a record an argument points to (or one that one points to, named before it)
        syms[sym] = mem.read(((cpu.r[REGS.index(r)] if r in REGS else syms[r]) + off) & M64, width)
        if sym in cx.regions:  # (a buffer or a record: the region starts where the field points)
            bases[sym] = syms[sym]
    bases.update({r: sec.addr for r, sec in cx.data.items()})
    for t, ty in contract.types.items():
        if ty.fn is not None:  # a pointer to a function of the type: the entry of one that implements it
            objs = [a for a, cc in contracts.items() if cc.fntype == t]
        else:
            objs = getattr(mem, 'objects', {}).get(t, [])
        bases['*' + t], bases['?' + t] = objs, [0] + objs
    bases[STACK] = cpu.r[RSP]
    pc = fn.addr
    cx.split = True  # (as the verifier walks: the first cmov after a certified point splits)
    while True:
        steps[0] += 1
        if steps[0] > 200000:
            raise RuntimeError('step limit')
        ins = fn.decode(pc)
        succ = step(ins, st, cx)
        want = ins.target if ins.mnem == 'jmp' or (ins.mnem == 'jcc' and cpu.cond(ins.cc)) else None
        moved = ins.mnem == 'cmov' and cpu.cond(ins.cc)
        npc = execute(ins, cpu, mem)
        if ins.mnem == 'ret':
            return
        if ins.mnem == 'jmp_ind':
            want = npc
        if want is not None and cx.outside(want):  # a tail call: the callee returns to our caller
            run_checked(funcs, contracts, want, cpu, mem, steps, points)
            return
        if ins.mnem in ('call', 'call_ind'):
            run_checked(funcs, contracts, npc, cpu, mem, steps, points)
            npc = ins.addr + ins.size
        match = [s for t, s in succ if t == want]
        if ins.mnem == 'cmov' and len(match) == 2:  # a split cmov: the outcome that happened
            match = match[:1] if moved else match[1:]
        elif len(match) == 2:  # the stack pointer aligned: the distance it was
            match = [s for s in match if contains(s.regs[RSP], cpu.r[RSP], bases, syms)]
        if not match:
            raise SoundnessBug('%r: concrete execution took a branch the abstraction calls impossible' % ins)
        st, pc = match[0], npc
        _covers(st, cpu, mem, bases, syms, repr(ins))
        mine = points.get(fn.addr, {}) if points else {}
        if pc in mine:
            why = None
            for inv, defs in mine[pc]:  # the cases given there: the machine state must be one of them
                try:
                    _bind(inv, defs, cpu, bases, syms, 'invariant at %x' % pc)
                    _covers(inv, cpu, mem, bases, syms, 'invariant at %x' % pc)
                    why = None
                    break
                except SoundnessBug as e:
                    why = e
            if why is not None:
                raise why
            st = inv.copy()
            cx.split = True


def run_concrete(funcs, addr, cpu, mem, limit=200000):
    """Plain execution with no abstract checking: only Mem can object."""
    pc, depth = addr, 0
    for _ in range(limit):
        fn = next((f for f in funcs.values() if f.holds(pc)), None)
        if fn is None:
            raise Fault('control reaches %x, outside the code' % pc)
        ins = fn.decode(pc)
        pc = execute(ins, cpu, mem)
        depth += (ins.mnem == 'call') - (ins.mnem == 'ret')
        if depth < 0:
            if pc != SENTINEL:
                raise Fault('returned to %x instead of the caller' % pc)
            return
    raise RuntimeError('step limit')
