"""AVX/AVX2 for the test emulator: YMM registers as c.x (low half) and c.xh (high half).

A VEX form of an SSE instruction runs the SSE one (emu_sse) once for each 128-bit half, on
scratch registers: the first source is copied to the destination first, as the VEX form does,
and what is above the result is cleared. The instructions that exist only with VEX, or do not
work half by half, are written out here.
"""
import emu_sse
from emu_sse import lanes, join, sx, M128
from mcv.sse import MNEMONICS as SSE_MNEMONICS

M64 = (1 << 64) - 1
MASK_BITS = {'movmskps': 4, 'movmskpd': 2, 'pmovmskb': 16}
WIDEN = ('cvtps2pd', 'cvtdq2pd')
NARROW = ('cvtpd2ps', 'cvttpd2dq', 'cvtpd2dq')
IMM_SHIFTS = ('psrlw', 'psraw', 'psllw', 'psrld', 'psrad', 'pslld', 'psrlq', 'psrldq', 'psllq', 'pslldq')


class _Ins:
    pass


def execute(ins, c, read_rm, write_rm, mem_read, mem_write, ea):
    m, ops = ins.mnem, ins.ops
    base = m[1:]
    if base in SSE_MNEMONICS:
        return legacy(ins, c, read_rm, write_rm, mem_read, mem_write, ea)

    def full(o, size=None):
        """The value of a vector operand: a register (both halves if ymm) or memory of its size."""
        if o[0] == 'x':
            return c.x[o[1]]
        if o[0] == 'y':
            return c.x[o[1]] | c.xh[o[1]] << 128
        return mem_read(ea(o), size or o[5])

    def setv(o, v):
        if o[0] == 'm':
            mem_write(ea(o), o[5], v)
        else:
            c.x[o[1]], c.xh[o[1]] = v & M128, (v >> 128 if o[0] == 'y' else 0) & M128

    d = ops[0] if ops else None
    wide = d is not None and d[0] == 'y'
    nb = 32 if wide else 16

    def L(v, n, count=None):
        return [(v >> (8 * n * i)) & ((1 << (8 * n)) - 1) for i in range(count or nb // n)]

    def J(ls, n):
        return sum((x & ((1 << (8 * n)) - 1)) << (8 * n * i) for i, x in enumerate(ls))

    def halves(f, *vs):
        """f applied to the 128-bit halves of the operands."""
        return J([f(*[(v >> (128 * i)) & M128 for v in vs]) for i in range(2 if wide else 1)], 16)

    if m in ('vmaskmovps', 'vmaskmovpd', 'vpmaskmovd', 'vpmaskmovq'):
        # element by element: one whose mask has its top bit clear is not read or written (it may not be there)
        n = 8 if m[-1] in 'dq' and m != 'vpmaskmovd' else 4
        mem = ops[0] if ops[0][0] == 'm' else ops[2]
        mask = L(full(ops[1]), n, (32 if ops[1][0] == 'y' else 16) // n)
        sel = [i for i, k in enumerate(mask) if k >> (8 * n - 1)]
        if ops[0][0] == 'm':
            src = L(full(ops[2]), n, len(mask))
            for i in sel:
                mem_write(ea(mem) + n * i, n, src[i])
        else:
            setv(d, sum(mem_read(ea(mem) + n * i, n) << (8 * n * i) for i in sel))
    elif 'gather' in m:
        # element by element, by the top bit of its element of the mask; the mask is cleared, and what is
        # above the last element
        _, base, idx, scale, disp, n, kind = ops[1]
        k = 4 if m.split('gather')[1][0] == 'd' else 8
        index = [sx(x, k) for x in L(full((kind, idx)), k, (32 if kind == 'y' else 16) // k)]
        old, mask = L(full(d), n), L(full(ops[2]), n)
        at = ea(('m', base, None, 1, disp, n))
        out = [mem_read((at + i * scale) % (1 << 64), n) if t >> (8 * n - 1) else o for i, o, t in zip(index, old, mask)]
        setv(d, J(out, n))
        c.x[ops[2][1]] = c.xh[ops[2][1]] = 0
    elif m == 'vzeroupper':
        c.xh = [0] * 16
    elif m == 'vzeroall':
        c.x, c.xh = [0] * 16, [0] * 16
    elif m in ('vbroadcastss', 'vbroadcastsd', 'vpbroadcastb', 'vpbroadcastw', 'vpbroadcastd', 'vpbroadcastq'):
        n = {'ss': 4, 'sd': 8, 'tb': 1, 'tw': 2, 'td': 4, 'tq': 8}[m[-2:]]
        setv(d, J([full(ops[1], n) & ((1 << (8 * n)) - 1)] * (nb // n), n))
    elif m in ('vlddqu', 'vmovntdqa'):
        setv(d, full(ops[1]))
    elif m == 'vphminposuw':
        q = lanes(full(ops[1]), 2)
        setv(d, min(q) | q.index(min(q)) << 16)
    elif m in ('vroundps', 'vroundpd', 'vroundss', 'vroundsd'):
        import math
        n = 4 if m[-1] == 's' else 8
        k = ops[-1][1]
        how = round if k & 4 else (round, math.floor, math.ceil, math.trunc)[k & 3]

        def one(bits):
            x = emu_sse.f_of(bits, n)
            if math.isnan(x):
                return bits | 1 << (8 * n - (10 if n == 4 else 13))  # made quiet
            if math.isinf(x) or abs(x) >= 2.0 ** (23 if n == 4 else 52):
                return bits
            return emu_sse.bits_of(math.copysign(float(how(x)), x), n)
        if m[-2] == 's':  # the low element of the last operand, the rest from the one before
            low = one(full(ops[2], n) & ((1 << (8 * n)) - 1))
            setv(d, c.x[ops[1][1]] & ~((1 << (8 * n)) - 1) | low)
        else:
            setv(d, J([one(x) for x in L(full(ops[1]), n)], n))
    elif m in ('vmovddup', 'vmovsldup', 'vmovshdup'):
        n = 8 if m == 'vmovddup' else 4
        if m == 'vmovddup' and not wide:
            q = [full(ops[1], 8) & M64, 0]
        else:
            q = L(full(ops[1]), n)
        k = 1 if m == 'vmovshdup' else 0
        setv(d, J([q[i - i % 2 + k] for i in range(nb // n)], n))
    elif m in ('vbroadcastf128', 'vbroadcasti128'):
        v = full(ops[1])
        setv(d, v | v << 128)
    elif m in ('vextractf128', 'vextracti128'):
        setv(d, (full(ops[1]) >> (128 * (ops[2][1] & 1))) & M128)
    elif m in ('vinsertf128', 'vinserti128'):
        v, k = full(ops[1]), ops[3][1] & 1
        setv(d, v & ~(M128 << (128 * k)) | full(ops[2], 16) << (128 * k))
    elif m in ('vperm2f128', 'vperm2i128'):
        a, b, k = full(ops[1]), full(ops[2]), ops[3][1]
        pick = lambda s: 0 if s & 8 else (((a, b)[s >> 1 & 1]) >> (128 * (s & 1))) & M128
        setv(d, pick(k & 15) | pick(k >> 4 & 15) << 128)
    elif m in ('vpermq', 'vpermpd'):
        q = L(full(ops[1]), 8)
        setv(d, J([q[ops[2][1] >> (2 * i) & 3] for i in range(4)], 8))
    elif m in ('vpermd', 'vpermps'):
        idx, q = L(full(ops[1]), 4), L(full(ops[2]), 4)
        setv(d, J([q[i & 7] for i in idx], 4))
    elif m in ('vpermilps', 'vpermilpd'):
        n = 4 if m[-1] == 's' else 8
        k = ops[2][1]

        def f(v):
            q = lanes(v, n)
            return join([q[k >> (2 * i) & 3] for i in range(4)] if n == 4 else [q[k >> i & 1] for i in range(2)], n)
        if n == 8 and wide:  # (the high half takes the next two bits of the immediate)
            lo, hi = lanes(full(ops[1]) & M128, 8), lanes(full(ops[1]) >> 128, 8)
            setv(d, join([lo[k & 1], lo[k >> 1 & 1]], 8) | join([hi[k >> 2 & 1], hi[k >> 3 & 1]], 8) << 128)
        else:
            setv(d, halves(f, full(ops[1])))
    elif m in ('vpblendd', 'vblendps', 'vblendpd', 'vpblendw'):
        n = {'vpblendd': 4, 'vblendps': 4, 'vblendpd': 8, 'vpblendw': 2}[m]
        a, b, k = L(full(ops[1]), n), L(full(ops[2]), n), ops[3][1]
        setv(d, J([b[i] if k >> (i % 8) & 1 else a[i] for i in range(len(a))], n))
    elif m in ('vpblendvb', 'vblendvps', 'vblendvpd'):
        n = {'vpblendvb': 1, 'vblendvps': 4, 'vblendvpd': 8}[m]
        a, b, k = L(full(ops[1]), n), L(full(ops[2]), n), L(full(ops[3]), n)
        setv(d, J([b[i] if k[i] >> (8 * n - 1) else a[i] for i in range(len(a))], n))
    elif m == 'vpshufb':
        def f(a, b):
            q = lanes(a, 1)
            return join([0 if k & 0x80 else q[k & 15] for k in lanes(b, 1)], 1)
        setv(d, halves(f, full(ops[1]), full(ops[2])))
    elif m == 'vpalignr':
        k = ops[3][1] & 0xFF
        setv(d, halves(lambda a, b: ((a << 128 | b) >> (8 * k)) & M128 if k < 32 else 0, full(ops[1]), full(ops[2])))
    elif m in ('vpabsb', 'vpabsw', 'vpabsd'):
        n = {'b': 1, 'w': 2, 'd': 4}[m[-1]]
        setv(d, J([abs(sx(x, n)) for x in L(full(ops[1]), n)], n))
    elif m[:5] in ('vpmin', 'vpmax') or m in ('vpmulld', 'vpcmpeqq', 'vpcmpgtq', 'vpsllvd', 'vpsllvq', 'vpsrlvd',
                                               'vpsrlvq', 'vpsravd', 'vpsignb', 'vpsignw', 'vpsignd'):
        n = {'b': 1, 'w': 2, 'd': 4, 'q': 8}[m[-1]]
        a, b = L(full(ops[1]), n), L(full(ops[2]), n)
        bits = 8 * n
        if m[:5] in ('vpmin', 'vpmax'):
            key = (lambda x: sx(x, n)) if m[5] == 's' else (lambda x: x)
            r = [(min if m[3:5] == 'in' else max)(x, y, key=key) for x, y in zip(a, b)]
        elif m == 'vpmulld':
            r = [x * y for x, y in zip(a, b)]
        elif m == 'vpcmpeqq':
            r = [-(x == y) for x, y in zip(a, b)]
        elif m == 'vpcmpgtq':
            r = [-(sx(x, n) > sx(y, n)) for x, y in zip(a, b)]
        elif m[:6] == 'vpsign':
            r = [0 if y == 0 else -x if sx(y, n) < 0 else x for x, y in zip(a, b)]
        elif m[:6] == 'vpsllv':
            r = [x << y if y < bits else 0 for x, y in zip(a, b)]
        elif m[:6] == 'vpsrlv':
            r = [x >> y if y < bits else 0 for x, y in zip(a, b)]
        else:
            r = [sx(x, n) >> min(y, bits - 1) for x, y in zip(a, b)]
        setv(d, J(r, n))
    elif m[:7] in ('vpmovzx', 'vpmovsx'):
        a, b = {'b': 1, 'w': 2, 'd': 4}[m[7]], {'w': 2, 'd': 4, 'q': 8}[m[8]]
        src = full(ops[1], nb // b * a)
        setv(d, J([sx(x, a) if m[5] == 's' else x for x in L(src, a, nb // b)], b))
    elif m in ('vpcmpestrm', 'vpcmpestri', 'vpcmpistrm', 'vpcmpistri'):
        k = ops[2][1] & 0xFF
        n = 8 if k & 1 else 16
        e = 16 // n
        val = (lambda x: sx(x, e)) if k & 2 else (lambda x: x)
        a, b = [val(x) for x in L(c.x[d[1]], e, n)], [val(x) for x in L(full(ops[1]), e, n)]
        if m[5] == 'e':  # explicit lengths: the sizes of eax and edx, at most all of it
            la, lb = (min(abs(sx(c.r[r] & 0xFFFFFFFF, 4)), n) for r in (0, 2))
        else:  # implicit: up to the first zero
            la, lb = (next((i for i, x in enumerate(v) if x == 0), n) for v in (a, b))
        agg, res = k >> 2 & 3, 0
        for j in range(n):
            if agg == 0:  # equal any
                bit = j < lb and any(b[j] == a[i] for i in range(la))
            elif agg == 1:  # ranges
                bit = j < lb and any(a[i] <= b[j] <= a[i + 1] for i in range(0, la - 1, 2))
            elif agg == 2:  # equal each
                bit = a[j] == b[j] if j < la and j < lb else j >= la and j >= lb
            else:  # equal ordered: the first operand found at j of the second
                bit = all(i >= la or (j + i < lb and a[i] == b[j + i]) for i in range(n - j))
            res |= bit << j
        if k & 0x10:
            res ^= ((1 << lb) - 1) if k & 0x20 else ((1 << n) - 1)
        if m[-1] == 'i':
            c.r[1] = n if res == 0 else res.bit_length() - 1 if k & 0x40 else (res & -res).bit_length() - 1
        else:
            c.x[0] = J([(1 << (8 * e)) - 1 if res >> j & 1 else 0 for j in range(n)], e) if k & 0x40 else res
            c.xh[0] = 0
        c.cf, c.zf, c.sf, c.of, c.pf = res != 0, lb < n, la < n, bool(res & 1), False
    elif m == 'vptest':
        a, b = full(ops[0]), full(ops[1])
        c.zf, c.cf, c.sf, c.of, c.pf = a & b == 0, b & ~a == 0, False, False, False
    elif m[1:-2] in ('hadd', 'hsub', 'addsub'):
        n = 4 if m[-1] == 's' else 8

        def f(a, b):
            if m[1:-2] == 'addsub':  # (the even elements are subtracted)
                return join([emu_sse.fop('add' if i % 2 else 'sub', x, y, n) for i, (x, y) in enumerate(zip(lanes(a, n), lanes(b, n)))], n)
            q = lanes(a, n) + lanes(b, n)
            return join([emu_sse.fop(m[2:5], q[i], q[i + 1], n) for i in range(0, len(q), 2)], n)
        setv(d, halves(f, full(ops[1]), full(ops[2])))
    elif m in ('vpextrb', 'vpextrw', 'vpextrd', 'vpextrq', 'vextractps'):
        n = {'b': 1, 'w': 2, 'd': 4, 'q': 8, 's': 4}[m[-1]]
        v = lanes(c.x[ops[1][1]], n)[ops[2][1] % (16 // n)]
        write_rm(d, v, d[5] if d[0] == 'm' else d[2])
    elif m in ('vpinsrb', 'vpinsrw', 'vpinsrd', 'vpinsrq'):
        n = {'b': 1, 'w': 2, 'd': 4, 'q': 8}[m[-1]]
        q = lanes(c.x[ops[1][1]], n)
        q[ops[3][1] % (16 // n)] = read_rm(ops[2]) & ((1 << (8 * n)) - 1)
        setv(d, join(q, n))
    elif m in ('vphaddw', 'vphaddd', 'vphaddsw', 'vphsubw', 'vphsubd', 'vphsubsw'):
        n = 4 if m[-1] == 'd' else 2
        sign = -1 if 'sub' in m else 1
        sat = (lambda v: max(-32768, min(32767, v))) if m[-2] == 's' else (lambda v: v)

        def f(a, b):
            q = [sx(v, n) for v in lanes(a, n) + lanes(b, n)]
            return join([sat(q[2 * i] + sign * q[2 * i + 1]) for i in range(len(q) // 2)], n)
        setv(d, halves(f, full(ops[1]), full(ops[2])))
    elif m == 'vpmaddubsw':
        a, b = L(full(ops[1]), 1), L(full(ops[2]), 1)
        setv(d, J([max(-32768, min(32767, a[i] * sx(b[i], 1) + a[i + 1] * sx(b[i + 1], 1)))
                   for i in range(0, len(a), 2)], 2))
    elif m == 'vpmulhrsw':
        setv(d, J([((sx(x, 2) * sx(y, 2) >> 14) + 1) >> 1 for x, y in zip(L(full(ops[1]), 2), L(full(ops[2]), 2))], 2))
    elif m == 'vpmuldq':
        setv(d, J([sx(x, 4) * sx(y, 4) for x, y in zip(L(full(ops[1]), 8), L(full(ops[2]), 8))], 8))
    elif m == 'vpackusdw':
        f = lambda a, b: join([max(0, min(65535, sx(v, 4))) for v in lanes(a, 4) + lanes(b, 4)], 2)
        setv(d, halves(f, full(ops[1]), full(ops[2])))
    elif m == 'vinsertps':
        k = ops[3][1]
        q = lanes(c.x[ops[1][1]], 4)
        q[k >> 4 & 3] = lanes(c.x[ops[2][1]], 4)[k >> 6 & 3] if ops[2][0] == 'x' else mem_read(ea(ops[2]), 4)
        setv(d, join([0 if k >> i & 1 else q[i] for i in range(4)], 4))
    elif m.startswith(('vfm', 'vfnm')):
        n, scalar, order, name = (4 if m[-1] == 's' else 8), m[-2] == 's', m[-5:-2], m[1:-5]
        x1, x2, x3 = full(ops[0]), full(ops[1]), full(ops[2], n if scalar else None)
        a, b, e = {'132': (x1, x3, x2), '213': (x2, x1, x3), '231': (x2, x3, x1)}[order]
        count = 1 if scalar else nb // n
        out = []
        for i, (p, q, r) in enumerate(zip(L(a, n, count), L(b, n, count), L(e, n, count))):
            sub = {'fmaddsub': i % 2 == 0, 'fmsubadd': i % 2 == 1}.get(name, name.endswith('sub'))
            out.append(fma(p, q, r, n, name.startswith('fnm'), sub))
        r = J(out, n)
        setv(d, x1 & M128 & ~((1 << (8 * n)) - 1) | r if scalar else r)
    else:
        raise NotImplementedError(m)


def fma(a, b, c, n, negp, negc):
    """a * b + c on the bits of floats of n bytes, rounded once (to nearest, ties to even); the product or
    the addend negated first. A NaN operand comes back (the first one, quiet); an invalid one gives the default."""
    from fractions import Fraction
    bits, p = 8 * n, (24 if n == 4 else 53)
    eb = bits - p
    emax, bias = (1 << eb) - 1, (1 << (eb - 1)) - 1
    top = 1 << (bits - 1)

    def parts(v):
        s, e, f = v >> (bits - 1), v >> (p - 1) & emax, v & ((1 << (p - 1)) - 1)
        if e == emax:
            return s, ('nan' if f else 'inf')
        return s, Fraction(f | (1 << (p - 1) if e else 0)) * Fraction(2) ** (max(e, 1) - bias - (p - 1))
    (sa, va), (sb, vb), (sc, vc) = parts(a), parts(b), parts(c)
    for v, k in ((a, va), (b, vb), (c, vc)):
        if k == 'nan':
            return v | 1 << (p - 2)
    default = top | emax << (p - 1) | 1 << (p - 2)
    ps, cs = sa ^ sb ^ negp, sc ^ negc
    inf = lambda s: s << (bits - 1) | emax << (p - 1)
    if va == 'inf' or vb == 'inf':
        if va == 0 or vb == 0 or vc == 'inf' and cs != ps:
            return default
        return inf(ps)
    if vc == 'inf':
        return inf(cs)
    q = (-1) ** ps * va * vb + (-1) ** cs * vc
    if q == 0:
        return (ps if ps == cs else 0) << (bits - 1)
    s, q = int(q < 0), abs(q)
    e = q.numerator.bit_length() - q.denominator.bit_length()
    e -= Fraction(2) ** e > q   # 2**e <= q < 2**(e + 1)
    u = max(e - p + 1, 1 - bias - (p - 1))  # the exponent of the last place kept
    m = round(q / Fraction(2) ** u)  # (half to even)
    if m >> p:
        m, u = m >> 1, u + 1
    if not m >> (p - 1):
        return s << (bits - 1) | m  # (subnormal, or zero)
    field = u + (p - 1) + bias
    if field >= emax:
        return inf(s)
    return s << (bits - 1) | field << (p - 1) | m & ((1 << (p - 1)) - 1)


def legacy(ins, c, read_rm, write_rm, mem_read, mem_write, ea):
    m, ops = ins.mnem, ins.ops
    base = m[1:]
    two = any(o[0] == 'y' or o[0] == 'm' and o[5] == 32 for o in ops)
    d = ops[0]
    imm = [o for o in ops if o[0] == 'i']
    srcs = [o for o in ops[1:] if o[0] != 'i']
    if base in ('ucomiss', 'ucomisd', 'comiss', 'comisd'):
        first, rest = d, srcs                # both are read
    elif base in IMM_SHIFTS and imm:
        first, rest = srcs[0], []            # dst = src shifted
    elif d[0] in 'xy' and len(srcs) == 2:
        first, rest = srcs[0], srcs[1:]      # dst = op(src1, src2)
    else:
        first, rest = None, srcs             # dst = op(src), or a store, or to a general register
    saved, out, gpr = c.x, [], []
    for i in range(2 if two else 1):
        def half(o):
            if o[0] == 'x' and two and base in WIDEN:
                return saved[o[1]] >> (64 * i) & M64
            if o[0] == 'x':
                return saved[o[1]]
            return c.xh[o[1]] if i else saved[o[1]]

        def mem(o):
            if two and base in WIDEN:
                return o[:4] + (o[4] + 8 * i, 8)
            return o[:4] + (o[4] + 16 * i, 16) if o[5] == 32 else o
        scratch = [half(first) if first is not None else 0]
        lops = [('x', 0)] if d[0] in 'xy' else [mem(d) if d[0] == 'm' else d]
        for o in rest:
            if o[0] in 'xy':
                scratch.append(half(o))
                lops.append(('x', len(scratch) - 1))
            else:
                lops.append(mem(o) if o[0] == 'm' else o)
        li = _Ins()
        limm = [('i', imm[0][1] >> (2 * i))] if base == 'shufpd' else imm  # (two bits of it for each half)
        li.mnem, li.ops, li.w, li.addr, li.size = base, tuple(lops + limm), ins.w, ins.addr, ins.size
        c.x = scratch + [0] * 16
        try:
            emu_sse.execute(li, c, read_rm, write_rm, mem_read, mem_write, ea)
            out.append(c.x[0])
        finally:
            c.x = saved
        if d[0] == 'r':
            gpr.append(c.r[d[1]])
    if base in ('ucomiss', 'ucomisd', 'comiss', 'comisd'):
        pass
    elif d[0] in 'xy':
        if two and d[0] == 'x':  # each half gave eight bytes
            out = [out[0] & M64 | (out[1] & M64) << 64]
        c.x[d[1]], c.xh[d[1]] = out[0], (out[1] if len(out) == 2 else 0)
    elif d[0] == 'r' and two:
        c.r[d[1]] = gpr[0] | gpr[1] << MASK_BITS[base]
