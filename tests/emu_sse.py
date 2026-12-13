"""SSE/SSE2 for the test emulator (tests/emu.py): XMM registers as 128-bit integers.

Moves, logic and integer arithmetic are exact. Floating point goes through Python
floats: double precision is IEEE binary64 with round-to-nearest, as the CPU's
default; single precision is rounded to binary32 after each operation, which for
+ - * / and sqrt gives the correctly rounded result (binary64 has more than twice
binary32's precision plus two bits).
"""
import math
import struct

M128 = (1 << 128) - 1
INDEFINITE = {4: 0x80000000, 8: 0x8000000000000000}


def lanes(v, n):
    """v split into lanes of n bytes, lowest first."""
    return [(v >> (8 * n * i)) & ((1 << (8 * n)) - 1) for i in range(16 // n)]


def join(ls, n):
    return sum((x & ((1 << (8 * n)) - 1)) << (8 * n * i) for i, x in enumerate(ls))


def sx(x, n):
    h = 1 << (8 * n - 1)
    return (x & (2 * h - 1)) - ((x & h) << 1)


def f_of(bits, n):
    return struct.unpack('<f' if n == 4 else '<d', bits.to_bytes(n, 'little'))[0]


FLT_MAX = float.fromhex('0x1.fffffep+127')
FLT_EDGE = float.fromhex('0x1.ffffffp+127')  # half way from FLT_MAX to the next power: from here up, infinity


def bits_of(x, n):
    try:
        return int.from_bytes(struct.pack('<f' if n == 4 else '<d', x), 'little')
    except OverflowError:  # (struct refuses anything above FLT_MAX; IEEE rounds some of it down to it)
        y = math.copysign(FLT_MAX if abs(x) < FLT_EDGE else math.inf, x)
        return int.from_bytes(struct.pack('<f', y), 'little')


def int_to_f32(v):
    """A 64-bit integer rounded to binary32 in one step (through binary64 it could round twice)."""
    n = abs(v)
    if n.bit_length() > 24:
        shift = n.bit_length() - 24
        q, r = divmod(n, 1 << shift)
        half = 1 << (shift - 1)
        if r > half or (r == half and q & 1):
            q += 1
        n = q << shift
    return bits_of(math.copysign(float(n), v), 4)


def convert(bits, n, k):
    """A float of n bytes converted to k bytes. A NaN keeps its sign and the top of its payload,
    made quiet; a number is rounded (to nearest, ties to even)."""
    x = f_of(bits, n)
    if not math.isnan(x):
        return bits_of(x, k)
    if n == 8:  # binary64 -> binary32
        return (bits >> 63) << 31 | 0x7FC00000 | (bits >> 29) & 0x3FFFFF
    return (bits >> 31) << 63 | 0x7FF8000000000000 | (bits & 0x3FFFFF) << 29


def quiet_nan(n):
    return 0xFFC00000 if n == 4 else 0xFFF8000000000000  # the "QNaN floating-point indefinite"


def fop(op, a, b, n):
    """One lane of a floating-point operation on bit patterns."""
    x, y = f_of(a, n), f_of(b, n)
    if op in ('min', 'max'):  # the second operand if either is NaN, or both are zero
        if math.isnan(x) or math.isnan(y) or (x == 0 and y == 0):
            return b
        return a if (x < y) == (op == 'min') else b
    if op == 'sqrt':
        x = 0.0  # (only the source counts)
    if math.isnan(x) or math.isnan(y):  # a NaN operand: the first NaN, made quiet
        nan = a if math.isnan(x) else b
        return nan | (1 << (22 if n == 4 else 51))
    try:
        if op == 'add':
            r = x + y
        elif op == 'sub':
            r = x - y
        elif op == 'mul':
            r = x * y
        elif op == 'div':
            r = x / y if y != 0 else (math.nan if x == 0 else math.copysign(math.inf, x) * math.copysign(1, y))
        elif op == 'sqrt':
            r = math.sqrt(y) if y >= 0 else math.nan
            if y == 0:
                r = y  # sqrt(-0) is -0
        else:
            raise NotImplementedError(op)
    except OverflowError:
        r = math.copysign(math.inf, x * y if op in ('mul', 'div') else x + y)
    if math.isnan(r):
        return quiet_nan(n)
    return bits_of(r, n)


def to_int(bits, n, size, truncate):
    """cvt(t)s?2si and friends: a float lane to a signed integer of size bytes."""
    x = f_of(bits, n)
    if math.isnan(x) or math.isinf(x):
        return INDEFINITE[size]
    r = math.trunc(x) if truncate else round(x)  # (round(): to nearest, ties to even, as the CPU's default)
    h = 1 << (8 * size - 1)
    return INDEFINITE[size] if not -h <= r < h else r & (2 * h - 1)


def execute(ins, c, read_rm, write_rm, mem_read, mem_write, ea):
    """Run one SSE instruction. read_rm(op) / write_rm(op, v, size) reach GPR or memory operands."""
    m, ops = ins.mnem, ins.ops

    def xget(o, n):
        if o[0] == 'x':
            return c.x[o[1]] & ((1 << (8 * n)) - 1) if n < 16 else c.x[o[1]]
        return mem_read(ea(o), n)

    def xset(o, v, keep=0):
        """Write v to an xmm register (keep: the bytes above v's size left as they were) or memory."""
        if o[0] == 'x':
            if keep:
                c.x[o[1]] = (c.x[o[1]] & ~((1 << (8 * keep)) - 1) & M128) | (v & ((1 << (8 * keep)) - 1))
            else:
                c.x[o[1]] = v & M128
        else:
            mem_write(ea(o), o[5], v)

    d, s = ops[0], ops[1] if len(ops) > 1 else None
    if m in ('movups', 'movupd', 'movaps', 'movapd', 'movdqa', 'movdqu'):
        xset(d, xget(s, 16))
    elif m in ('movss', 'movsd'):
        n = 4 if m == 'movss' else 8
        v = xget(s, n)
        if d[0] == 'x' and s[0] == 'x':
            xset(d, v, keep=n)     # register to register: the rest of the destination stays
        elif d[0] == 'x':
            xset(d, v)             # from memory: the rest is zeroed
        else:
            mem_write(ea(d), n, v)
    elif m in ('movlps', 'movlpd'):
        xset(d, xget(s, 8), keep=8) if d[0] == 'x' else mem_write(ea(d), 8, c.x[s[1]])
    elif m in ('movhps', 'movhpd'):
        if d[0] == 'x':
            c.x[d[1]] = (c.x[d[1]] & ((1 << 64) - 1)) | (xget(s, 8) << 64)
        else:
            mem_write(ea(d), 8, c.x[s[1]] >> 64)
    elif m == 'movhlps':
        c.x[d[1]] = (c.x[d[1]] & ~((1 << 64) - 1) & M128) | (c.x[s[1]] >> 64)
    elif m == 'movlhps':
        c.x[d[1]] = (c.x[d[1]] & ((1 << 64) - 1)) | ((c.x[s[1]] & ((1 << 64) - 1)) << 64)
    elif m in ('movd', 'movq') and d[0] == 'x':
        n = 8 if m == 'movq' else 4
        c.x[d[1]] = xget(s, n) if s[0] in 'xm' else read_rm(s) & ((1 << (8 * n)) - 1)
    elif m in ('movd', 'movq'):  # to a GPR or memory
        n = 8 if m == 'movq' else 4
        v = c.x[s[1]] & ((1 << (8 * n)) - 1)
        write_rm(d, v, n) if d[0] == 'r' else mem_write(ea(d), n, v)
    elif m[:-2] in ('add', 'sub', 'mul', 'div', 'min', 'max', 'sqrt') and m[-2:] in ('ps', 'pd', 'ss', 'sd'):
        op, kind = m[:-2], m[-2:]
        n = 4 if kind[1] == 's' else 8
        if kind[0] == 's':  # scalar: the low lane only
            a = c.x[d[1]] & ((1 << (8 * n)) - 1)
            xset(d, fop(op, a, xget(s, n), n), keep=n)
        else:
            xset(d, join([fop(op, a, b, n) for a, b in zip(lanes(c.x[d[1]], n), lanes(xget(s, 16), n))], n))
    elif m in ('andps', 'andpd', 'pand'):
        xset(d, c.x[d[1]] & xget(s, 16))
    elif m in ('andnps', 'andnpd', 'pandn'):
        xset(d, ~c.x[d[1]] & xget(s, 16))
    elif m in ('orps', 'orpd', 'por'):
        xset(d, c.x[d[1]] | xget(s, 16))
    elif m in ('xorps', 'xorpd', 'pxor'):
        xset(d, c.x[d[1]] ^ xget(s, 16))
    elif m in ('cvtsi2ss', 'cvtsi2sd'):
        n = 4 if m == 'cvtsi2ss' else 8
        v = sx(read_rm(s) if s[0] == 'r' else mem_read(ea(s), s[5]), s[2] if s[0] == 'r' else s[5])
        xset(d, int_to_f32(v) if n == 4 else bits_of(float(v), n), keep=n)
    elif m in ('cvttss2si', 'cvttsd2si', 'cvtss2si', 'cvtsd2si'):
        n = 4 if 'ss' in m else 8
        write_rm(d, to_int(xget(s, n), n, d[2], m.startswith('cvtt')), d[2])
    elif m in ('cvtss2sd', 'cvtsd2ss'):
        n, k = (4, 8) if m == 'cvtss2sd' else (8, 4)
        xset(d, convert(xget(s, n), n, k), keep=k)
    elif m == 'cvtps2pd':
        xset(d, join([convert(x, 4, 8) for x in lanes(xget(s, 8), 4)[:2]], 8))
    elif m == 'cvtpd2ps':
        xset(d, join([convert(x, 8, 4) for x in lanes(xget(s, 16), 8)] + [0, 0], 4))
    elif m == 'cvtdq2ps':
        xset(d, join([bits_of(float(sx(x, 4)), 4) for x in lanes(xget(s, 16), 4)], 4))
    elif m in ('cvtps2dq', 'cvttps2dq'):
        xset(d, join([to_int(x, 4, 4, m == 'cvttps2dq') for x in lanes(xget(s, 16), 4)], 4))
    elif m == 'cvtdq2pd':
        xset(d, join([bits_of(float(sx(x, 4)), 8) for x in lanes(xget(s, 8), 4)[:2]], 8))
    elif m in ('cvttpd2dq', 'cvtpd2dq'):
        xset(d, join([to_int(x, 8, 4, m == 'cvttpd2dq') for x in lanes(xget(s, 16), 8)] + [0, 0], 4))
    elif m in ('ucomiss', 'comiss', 'ucomisd', 'comisd'):
        n = 4 if m.endswith('ss') else 8
        x, y = f_of(c.x[d[1]] & ((1 << (8 * n)) - 1), n), f_of(xget(s, n), n)
        if math.isnan(x) or math.isnan(y):
            c.zf = c.pf = c.cf = True
        else:
            c.zf, c.pf, c.cf = x == y, False, x < y
        c.of = c.sf = False
    elif m in ('movmskps', 'movmskpd'):
        n = 4 if m == 'movmskps' else 8
        write_rm(d, sum(((x >> (8 * n - 1)) & 1) << i for i, x in enumerate(lanes(c.x[s[1]], n))), 4)
    elif m == 'pmovmskb':
        write_rm(d, sum(((x >> 7) & 1) << i for i, x in enumerate(lanes(c.x[s[1]], 1))), 4)
    elif m in ('unpcklps', 'unpckhps', 'unpcklpd', 'unpckhpd', 'punpcklbw', 'punpcklwd', 'punpckldq', 'punpcklqdq',
               'punpckhbw', 'punpckhwd', 'punpckhdq', 'punpckhqdq'):
        n = {'ps': 4, 'pd': 8, 'bw': 1, 'wd': 2, 'dq': 4, 'qdq': 8}[m[-3:] if m.endswith('qdq') else m[-2:]]
        a, b = lanes(c.x[d[1]], n), lanes(xget(s, 16), n)
        half = len(a) // 2
        lo = 'l' in m[m.index('unpck') + 5]
        a, b = (a[:half], b[:half]) if lo else (a[half:], b[half:])
        xset(d, join([x for pair in zip(a, b) for x in pair], n))
    elif m in ('packsswb', 'packssdw', 'packuswb'):
        n = 2 if m != 'packssdw' else 4
        k = n // 2
        lo, hi = ((-(1 << (8 * k - 1)), (1 << (8 * k - 1)) - 1) if m.startswith('packss') else (0, (1 << (8 * k)) - 1))
        vals = [sx(x, n) for x in lanes(c.x[d[1]], n) + lanes(xget(s, 16), n)]
        xset(d, join([min(max(v, lo), hi) for v in vals], k))
    elif m in ('pcmpeqb', 'pcmpeqw', 'pcmpeqd', 'pcmpgtb', 'pcmpgtw', 'pcmpgtd'):
        n = {'b': 1, 'w': 2, 'd': 4}[m[-1]]
        a, b = lanes(c.x[d[1]], n), lanes(xget(s, 16), n)
        t = (lambda x, y: x == y) if 'eq' in m else (lambda x, y: sx(x, n) > sx(y, n))
        xset(d, join([(1 << (8 * n)) - 1 if t(x, y) else 0 for x, y in zip(a, b)], n))
    elif m in ('paddb', 'paddw', 'paddd', 'paddq', 'psubb', 'psubw', 'psubd', 'psubq'):
        n = {'b': 1, 'w': 2, 'd': 4, 'q': 8}[m[-1]]
        f = (lambda x, y: x + y) if m.startswith('padd') else (lambda x, y: x - y)
        xset(d, join([f(x, y) for x, y in zip(lanes(c.x[d[1]], n), lanes(xget(s, 16), n))], n))
    elif m in ('paddsb', 'paddsw', 'psubsb', 'psubsw', 'paddusb', 'paddusw', 'psubusb', 'psubusw'):
        n = 1 if m[-1] == 'b' else 2
        signed = not m[4:].startswith('us') and not m[5:].startswith('us')
        lo, hi = (-(1 << (8 * n - 1)), (1 << (8 * n - 1)) - 1) if signed else (0, (1 << (8 * n)) - 1)
        cv = (lambda x: sx(x, n)) if signed else (lambda x: x)
        f = (lambda x, y: x + y) if m.startswith('padd') else (lambda x, y: x - y)
        xset(d, join([min(max(f(cv(x), cv(y)), lo), hi) for x, y in zip(lanes(c.x[d[1]], n), lanes(xget(s, 16), n))], n))
    elif m in ('pminub', 'pmaxub', 'pminsw', 'pmaxsw'):
        n = 1 if m[-1] == 'b' else 2
        cv = (lambda x: x) if m[-2] == 'u' else (lambda x: sx(x, n))
        pick = min if 'min' in m else max
        xset(d, join([pick(cv(x), cv(y)) for x, y in zip(lanes(c.x[d[1]], n), lanes(xget(s, 16), n))], n))
    elif m in ('pavgb', 'pavgw'):
        n = 1 if m[-1] == 'b' else 2
        xset(d, join([(x + y + 1) >> 1 for x, y in zip(lanes(c.x[d[1]], n), lanes(xget(s, 16), n))], n))
    elif m in ('pmullw', 'pmulhw', 'pmulhuw'):
        cv = (lambda x: x) if m == 'pmulhuw' else (lambda x: sx(x, 2))
        sh = 0 if m == 'pmullw' else 16
        xset(d, join([(cv(x) * cv(y)) >> sh for x, y in zip(lanes(c.x[d[1]], 2), lanes(xget(s, 16), 2))], 2))
    elif m == 'pmuludq':
        a, b = lanes(c.x[d[1]], 8), lanes(xget(s, 16), 8)
        xset(d, join([(x & 0xFFFFFFFF) * (y & 0xFFFFFFFF) for x, y in zip(a, b)], 8))
    elif m == 'pmaddwd':
        a, b = lanes(c.x[d[1]], 2), lanes(xget(s, 16), 2)
        p = [sx(x, 2) * sx(y, 2) for x, y in zip(a, b)]
        xset(d, join([p[2 * i] + p[2 * i + 1] for i in range(4)], 4))
    elif m == 'psadbw':
        a, b = lanes(c.x[d[1]], 1), lanes(xget(s, 16), 1)
        xset(d, join([sum(abs(x - y) for x, y in zip(a[8 * i:8 * i + 8], b[8 * i:8 * i + 8])) for i in range(2)], 8))
    elif m in ('psrlw', 'psrld', 'psrlq', 'psraw', 'psrad', 'psllw', 'pslld', 'psllq'):
        n = {'w': 2, 'd': 4, 'q': 8}[m[-1]]
        k = s[1] & 0xFF if s[0] == 'i' else xget(s, 16) & ((1 << 64) - 1)
        out = []
        for x in lanes(c.x[d[1]], n):
            if m.startswith('psll'):
                out.append(x << k if k < 8 * n else 0)
            elif m.startswith('psrl'):
                out.append(x >> k if k < 8 * n else 0)
            else:
                out.append(sx(x, n) >> min(k, 8 * n - 1))
        xset(d, join(out, n))
    elif m in ('psrldq', 'pslldq'):
        k = min(s[1] & 0xFF, 16)
        xset(d, (c.x[d[1]] >> (8 * k)) if m == 'psrldq' else (c.x[d[1]] << (8 * k)))
    elif m == 'pshufd':
        a, k = lanes(xget(s, 16), 4), ops[2][1] & 0xFF
        xset(d, join([a[(k >> (2 * i)) & 3] for i in range(4)], 4))
    elif m in ('pshuflw', 'pshufhw'):
        a, k = lanes(xget(s, 16), 2), ops[2][1] & 0xFF
        part = a[:4] if m == 'pshuflw' else a[4:]
        new = [part[(k >> (2 * i)) & 3] for i in range(4)]
        xset(d, join(new + a[4:] if m == 'pshuflw' else a[:4] + new, 2))
    elif m == 'shufps':
        a, b, k = lanes(c.x[d[1]], 4), lanes(xget(s, 16), 4), ops[2][1] & 0xFF
        xset(d, join([a[k & 3], a[(k >> 2) & 3], b[(k >> 4) & 3], b[(k >> 6) & 3]], 4))
    elif m == 'shufpd':
        a, b, k = lanes(c.x[d[1]], 8), lanes(xget(s, 16), 8), ops[2][1] & 0xFF
        xset(d, join([a[k & 1], b[(k >> 1) & 1]], 8))
    elif m.startswith('cmp') and m[-2:] in ('ps', 'pd', 'ss', 'sd'):
        pred, kind = m[3:-2], m[-2:]
        n = 4 if kind[1] == 's' else 8

        def test(a, b):
            x, y = f_of(a, n), f_of(b, n)
            un = math.isnan(x) or math.isnan(y)
            r = {'eq': not un and x == y, 'lt': not un and x < y, 'le': not un and x <= y, 'unord': un,
                 'neq': un or x != y, 'nlt': un or not x < y, 'nle': un or not x <= y, 'ord': not un}[pred]
            return (1 << (8 * n)) - 1 if r else 0
        if kind[0] == 's':
            xset(d, test(c.x[d[1]] & ((1 << (8 * n)) - 1), xget(s, n)), keep=n)
        else:
            xset(d, join([test(a, b) for a, b in zip(lanes(c.x[d[1]], n), lanes(xget(s, 16), n))], n))
    else:
        raise NotImplementedError(m)
