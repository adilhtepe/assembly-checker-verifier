"""x86-64 instruction decoder for the supported integer subset.

TRUSTED. Fail closed: any byte sequence outside the subset raises Unsupported,
which the verifier turns into a rejection.

Operands are tuples:
  ('r', index, size)                      register, size in bytes
  ('h', index, 1)                         high byte (bits 8-15) of rax/rcx/rdx/rbx
  ('i', value)                            immediate, sign-extended as encoded
  ('m', base, index, scale, disp, size)   memory; base is a register index,
                                          None, or 'rip' (disp then absolute)
  ('x', index)                            xmm register (SSE: see sse.py)
"""
from .sse import VEX as SSE_VEX, AVX, VEX_MNEMONICS, LEGACY, LEGACY_MNEMONICS, TABLE as SSE, SHIFTS as SSE_SHIFTS, MEM_ONLY as SSE_MEM_ONLY, MNEMONICS as SSE_MNEMONICS, \
    PREDICATES as SSE_PREDICATES
REGS = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'] + ['r%d' % i for i in range(8, 16)]
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
CC = ['o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a', 's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g']
ALU = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp']
SHIFT = {0: 'rol', 1: 'ror', 4: 'shl', 5: 'shr', 7: 'sar'}
GRP3 = {2: 'not', 3: 'neg', 4: 'mul', 5: 'imul1', 6: 'div', 7: 'idiv'}
BITS = ['bt', 'bts', 'btr', 'btc']
# BMI1 and BMI2, by (map, prefix, opcode) after VEX (None: a group, by the reg field)
BMI = {(2, '', 0xF2): 'andn', (2, '', 0xF3): None, (2, '', 0xF5): 'bzhi', (2, '', 0xF7): 'bextr',
       (2, 'F2', 0xF5): 'pdep', (2, 'F3', 0xF5): 'pext', (2, 'F2', 0xF6): 'mulx', (2, 'F3', 0xF7): 'sarx',
       (2, '66', 0xF7): 'shlx', (2, 'F2', 0xF7): 'shrx', (3, 'F2', 0xF0): 'rorx'}
# x87, by opcode D8 to DF. With a memory operand: by the reg field, (mnemonic, bytes). Between registers:
# by the second byte, (mnemonic, operands) where 'i' is st(i), 's' st, 'a' ax; or by the row of eight it is in.
_FA = ['fadd', 'fmul', 'fcom', 'fcomp', 'fsub', 'fsubr', 'fdiv', 'fdivr']
X87_MEM = {0xD8: [(m, 4) for m in _FA], 0xDC: [(m, 8) for m in _FA],
           0xDA: [('fi' + m[1:], 4) for m in _FA], 0xDE: [('fi' + m[1:], 2) for m in _FA],
           0xD9: [('fld', 4), None, ('fst', 4), ('fstp', 4), ('fldenv', 28), ('fldcw', 2), ('fnstenv', 28), ('fnstcw', 2)],
           0xDB: [('fild', 4), ('fisttp', 4), ('fist', 4), ('fistp', 4), None, ('fld', 10), None, ('fstp', 10)],
           0xDD: [('fld', 8), ('fisttp', 8), ('fst', 8), ('fstp', 8), ('frstor', 108), None, ('fnsave', 108), ('fnstsw', 2)],
           0xDF: [('fild', 2), ('fisttp', 2), ('fist', 2), ('fistp', 2), ('fbld', 10), ('fild', 8), ('fbstp', 10), ('fistp', 8)]}
X87_ROW = {0xD8: [(m, 'i' if m.startswith('fcom') else 'si') for m in _FA],
           0xD9: [('fld', 'i'), ('fxch', 'i')] + [None] * 6,
           0xDA: [('fcmovb', 'si'), ('fcmove', 'si'), ('fcmovbe', 'si'), ('fcmovu', 'si')] + [None] * 4,
           0xDB: [('fcmovnb', 'si'), ('fcmovne', 'si'), ('fcmovnbe', 'si'), ('fcmovnu', 'si'), None, ('fucomi', 'si'), ('fcomi', 'si'), None],
           0xDC: [('fadd', 'is'), ('fmul', 'is'), None, None, ('fsubr', 'is'), ('fsub', 'is'), ('fdivr', 'is'), ('fdiv', 'is')],
           0xDD: [('ffree', 'i'), None, ('fst', 'i'), ('fstp', 'i'), ('fucom', 'i'), ('fucomp', 'i'), None, None],
           0xDE: [('faddp', 'is'), ('fmulp', 'is'), None, None, ('fsubrp', 'is'), ('fsubp', 'is'), ('fdivrp', 'is'), ('fdivp', 'is')],
           0xDF: [None] * 5 + [('fucomip', 'si'), ('fcomip', 'si'), None]}
X87_ONE = {(0xD9, 0xD0 + k): (m, '') for k, m in {
    0: 'fnop', 0x10: 'fchs', 0x11: 'fabs', 0x14: 'ftst', 0x15: 'fxam', 0x18: 'fld1', 0x19: 'fldl2t', 0x1A: 'fldl2e',
    0x1B: 'fldpi', 0x1C: 'fldlg2', 0x1D: 'fldln2', 0x1E: 'fldz', 0x20: 'f2xm1', 0x21: 'fyl2x', 0x22: 'fptan',
    0x23: 'fpatan', 0x24: 'fxtract', 0x25: 'fprem1', 0x26: 'fdecstp', 0x27: 'fincstp', 0x28: 'fprem', 0x29: 'fyl2xp1',
    0x2A: 'fsqrt', 0x2B: 'fsincos', 0x2C: 'frndint', 0x2D: 'fscale', 0x2E: 'fsin', 0x2F: 'fcos'}.items()}
X87_ONE.update({(0xDA, 0xE9): ('fucompp', ''), (0xDB, 0xE2): ('fnclex', ''), (0xDB, 0xE3): ('fninit', ''),
                (0xDE, 0xD9): ('fcompp', ''), (0xDF, 0xE0): ('fnstsw', 'a')})
X87_MNEMONICS = ({e[0] for t in (X87_MEM, X87_ROW) for row in t.values() for e in row if e}
                 | {e[0] for e in X87_ONE.values()} | {'fwait'})
LOCKABLE = {'add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'inc', 'dec', 'neg', 'not', 'xchg', 'bts', 'btr', 'btc',
            'cmpxchg', 'xadd'}
MAXLEN = 15


class Unsupported(Exception):
    pass


class Insn:
    __slots__ = ('addr', 'size', 'mnem', 'ops', 'w', 'cc', 'target')

    def __repr__(self):
        return '%x: %s' % (self.addr, fmt(self))


def decode(code, off, addr, end=None):
    """Decode one instruction at code[off], whose address is addr."""
    end = len(code) if end is None else end
    p = off

    def u8():
        nonlocal p
        if p >= end:
            raise Unsupported('truncated instruction')
        p += 1
        return code[p - 1]

    def imm(n):
        nonlocal p
        if p + n > end:
            raise Unsupported('truncated instruction')
        p += n
        return int.from_bytes(code[p - n:p], 'little', signed=True)

    p66 = rep = repne = seg = notrack = lock = False
    rex = 0
    b = u8()
    while b in (0x66, 0xF3, 0xF2, 0x2E, 0x3E, 0x26, 0x36, 0xF0):
        if b == 0x66:
            p66 = True
        elif b == 0xF0:
            lock = True
        elif b == 0xF3:
            rep = True
        elif b == 0xF2:
            repne = True
        elif b == 0x3E:
            notrack = True  # (on an indirect branch: no endbr64 needed at the target; elsewhere a segment)
        else:
            seg = True
        b = u8()
    if 0x40 <= b <= 0x4F:
        rex, b = b, u8()
    W = 8 if rex & 8 else 2 if p66 else 4
    xb, xx, xr = (rex & 1) << 3, (rex & 2) << 2, (rex & 4) << 1

    def R(i, s):
        if s == 1 and not rex and 4 <= i <= 7:
            return ('h', i - 4, 1)  # ah, ch, dh, bh: only without a REX prefix
        return ('r', i, s)

    def modrm(s):
        """Returns (raw reg field, r/m operand, extended reg index)."""
        m = u8()
        mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
        if mod == 3:
            return reg, R(rm | xb, s), reg | xr
        base = idx = None
        scale, disp = 1, 0
        if rm == 4:
            sib = u8()
            i = ((sib >> 3) & 7) | xx
            if i != 4:
                idx, scale = i, 1 << (sib >> 6)
            if sib & 7 == 5 and mod == 0:
                disp = imm(4)
            else:
                base = (sib & 7) | xb
        elif rm == 5 and mod == 0:
            base, disp = 'rip', imm(4)
        else:
            base = rm | xb
        if mod == 1:
            disp = imm(1)
        elif mod == 2:
            disp = imm(4)
        return reg, ('m', base, idx, scale, disp, s), reg | xr

    def vsib(kind, s, mnem):
        """A memory operand whose index is a vector register: ('v', base, index, scale, displacement, size
        of one element, kind of the index register), and the reg field."""
        m = u8()
        mod, reg, rm = m >> 6, (m >> 3) & 7 | xr, m & 7
        if mod == 3 or rm != 4:
            raise Unsupported('%s without a vector index' % mnem)  # (an invalid opcode)
        sib = u8()
        base = None if sib & 7 == 5 and mod == 0 else (sib & 7) | xb
        disp = imm(4) if base is None or mod == 2 else imm(1) if mod == 1 else 0
        return ('v', base, ((sib >> 3) & 7) | xx, 1 << (sib >> 6), disp, s, kind), reg

    def sse(op):
        """An SSE instruction 0F op: (mnemonic, operands, width of an immediate or GPR)."""
        if p66 + rep + repne > 1:
            raise Unsupported('conflicting SSE prefixes')
        pfx = '66' if p66 else 'F3' if rep else 'F2' if repne else ''
        if op in (0x38, 0x3A):
            op2 = u8()
            if op == 0x38 and op2 in (0xF0, 0xF1) and pfx in ('', 'F2'):
                g = 8 if rex & 8 else 4
                _, rm, reg = modrm(1 if pfx and op2 == 0xF0 else g)
                if pfx:  # crc32 of a byte, or of 4 or 8: into 32 bits
                    return 'crc32', (R(reg, g), rm), g
                if rm[0] != 'm':
                    raise Unsupported('movbe between registers')
                return 'movbe', ((R(reg, g), rm) if op2 == 0xF0 else (rm, R(reg, g))), g
            return vec(2 if op == 0x38 else 3, pfx, op2, rex >> 3 & 1, 0, 0, True)
        if (pfx, op) not in SSE and (1, pfx, op, rex >> 3 & 1) in LEGACY:
            return vec(1, pfx, op, rex >> 3 & 1, 0, 0, True)
        g = 8 if rex & 8 else 4  # a general register operand: REX.W, never 66
        X = lambda o: ('x', o[1]) if o[0] == 'r' else o
        if not (pfx, op) in SSE and not (pfx == '66' and op in (0x71, 0x72, 0x73)):
            raise Unsupported('opcode %s0f %02x' % (pfx and pfx.lower() + ' ', op))
        if rex & 8 and (pfx == '66' and op in (0x71, 0x72, 0x73) or SSE[(pfx, op)][1] not in ('xr', 'mr', 'rx', 'rxr')):
            raise Unsupported('REX.W where it selects nothing')  # (the CPU ignores it; refused, to stay closed)
        if pfx == '66' and op in (0x71, 0x72, 0x73):
            k, rm, _ = modrm(16)
            if rm[0] != 'r' or (op, k) not in SSE_SHIFTS:
                raise Unsupported('66 0f %02x /%d' % (op, k))
            return SSE_SHIFTS[(op, k)], (X(rm), ('i', imm(1))), 1
        if (pfx, op) not in SSE:
            raise Unsupported('opcode %s0f %02x' % (pfx and pfx.lower() + ' ', op))
        mnem, form, size = SSE[(pfx, op)]
        if form in ('xr', 'mr'):  # with a general register or memory of its size
            _, rm, reg = modrm(g)
            if op in (0x6E, 0x7E) and g == 8:
                mnem = 'movq'
            return mnem, ((('x', reg), rm) if form == 'xr' else (rm, ('x', reg))), g
        if form == 'rx':
            _, rm, reg = modrm(size)
            return mnem, (('r', reg, g), X(rm)), g
        if form == 'rxr':
            _, rm, reg = modrm(16)
            if rm[0] != 'r':
                raise Unsupported('%s with a memory operand' % mnem)
            return mnem, (('r', reg, g), X(rm)), g
        _, rm, reg = modrm(size)
        if rm[0] == 'r':
            if (pfx, op) in SSE_MEM_ONLY:
                raise Unsupported('%s between registers' % mnem)
            mnem = {'movlps': 'movhlps', 'movhps': 'movlhps'}.get(mnem, mnem) if op in (0x12, 0x16) else mnem
        if form == 'mx':
            return mnem, (X(rm), ('x', reg)), W
        if form == 'xxi':
            return mnem, (('x', reg), X(rm), ('i', imm(1))), 1
        if form == 'cmpi':
            k = imm(1) & 0xFF
            if k >= len(SSE_PREDICATES):
                raise Unsupported('%s predicate %d' % (mnem, k))
            return 'cmp' + SSE_PREDICATES[k] + mnem[-2:], (('x', reg), X(rm)), W
        return mnem, (('x', reg), X(rm)), W  # xx, cmp

    def vex(b):
        """An instruction with a VEX prefix (C5: two bytes, C4: three): as sse()."""
        nonlocal xb, xx, xr
        if p66 or rep or repne or lock or rex:
            raise Unsupported('prefix before VEX')  # (an invalid opcode)
        b1 = u8()
        if b == 0xC5:
            mp, w, b2 = 1, 0, b1
            xr = (~b1 >> 4) & 8
        else:
            mp, b2 = b1 & 31, u8()
            xr, xx, xb, w = (~b1 >> 4) & 8, (~b1 >> 3) & 8, (~b1 >> 2) & 8, b2 >> 7
        pfx, op, L, v = ('', '66', 'F3', 'F2')[b2 & 3], u8(), (b2 >> 2) & 1, (~b2 >> 3) & 15
        if (mp, pfx, op) in BMI:
            return bmi(BMI[(mp, pfx, op)], 8 if w else 4, L, v)
        return vec(mp, pfx, op, w, L, v, False)

    def bmi(mnem, g, L, v):
        """A BMI1 or BMI2 instruction, on general registers of 4 or 8 bytes: VEX.vvvv names one of them."""
        if L:
            raise Unsupported('%s with VEX.L = 1' % (mnem or 'vex group 17'))
        k, rm, reg = modrm(g)
        if mnem is None:  # group 17: the destination is vvvv
            if k not in (1, 2, 3):
                raise Unsupported('vex group 17 /%d' % k)
            return ('blsr', 'blsmsk', 'blsi')[k - 1], (R(v, g), rm), g
        if mnem == 'rorx':
            if v:
                raise Unsupported('rorx with VEX.vvvv')
            return mnem, (R(reg, g), rm, ('i', imm(1) & 0xFF)), g
        if mnem in ('andn', 'pdep', 'pext', 'mulx'):
            return mnem, (R(reg, g), R(v, g), rm), g
        return mnem, (R(reg, g), rm, R(v, g)), g  # bzhi, bextr, sarx, shlx, shrx

    def vec(mp, pfx, op, w, L, v, legacy):
        """The instruction of map mp (1: 0F, 2: 0F 38, 3: 0F 3A) after a VEX prefix, or, if legacy, one
        of SSE3, SSSE3 or SSE4.1 after its mandatory prefix: the same entry without the extra register."""
        g = 8 if w else 4
        name = 'opcode %s%d.%s.%02x' % ('' if legacy else 'vex.', mp, pfx.lower(), op)

        def K(o, kind, size):
            if o[0] == 'r':
                return ('r', o[1], g) if kind == 'r' else (kind, o[1])
            return o[:5] + (size,)

        if legacy:
            if (mp, pfx, op, w) not in LEGACY:
                raise Unsupported(name)
        elif mp == 1 and pfx == '66' and op in (0x71, 0x72, 0x73):
            k, rm, _ = modrm(16)
            if w or rm[0] != 'r' or (op, k) not in SSE_SHIFTS:
                raise Unsupported('%s /%d' % (name, k))
            return 'v' + SSE_SHIFTS[(op, k)], (('xy'[L], v), ('xy'[L], rm[1]), ('i', imm(1))), 1
        if (mp, pfx, op, w) in AVX:
            mnem, form, nds, l0, l1 = AVX[(mp, pfx, op, w)]
            sz = l1 if L else l0
            if legacy:
                mnem, nds = mnem[1:], 0
            elif form == 'xx0':
                raise Unsupported(name)
        elif mp == 1 and (pfx, op) in SSE and (not w or SSE[(pfx, op)][1] in ('xr', 'mr', 'rx')):
            mnem, form, size = SSE[(pfx, op)]
            nds, l1 = SSE_VEX[(pfx, op)]
            mnem, sz = 'v' + mnem, (l1 if L else (size, 'r' if form == 'rxr' else 'x', 'x'))
        else:
            raise Unsupported(name)
        if sz is None:
            raise Unsupported('%s with VEX.L = %d' % (name, L))
        size, dk, sk = sz
        if form == 'z':
            mnem, ops = ('vzeroall' if L else mnem), ()
        elif form in ('xr', 'mr'):
            _, rm, reg = modrm(g)
            if op in (0x6E, 0x7E) and g == 8:
                mnem = 'vmovq'
            ops = (('x', reg),) + ((('x', v),) if nds else ()) + (rm,) if form == 'xr' else (rm, ('x', reg))
        elif form == 'rx':
            _, rm, reg = modrm(size)
            ops = (('r', reg, g), K(rm, 'x', size))
        elif form == 'vsib':
            mem, reg = vsib(sk, size, mnem)
            if len({reg, v, mem[2]}) < 3:  # (an invalid opcode)
                raise Unsupported('%s with a register used twice' % mnem)
            ops = ((dk, reg), mem, (dk, v))
        else:
            _, rm, reg = modrm(16)
            if rm[0] == 'r':
                if form in ('xm', 'mxm') or mp == 1 and (pfx, op) in SSE_MEM_ONLY:
                    raise Unsupported('%s between registers' % mnem)
                if mp == 1 and op in (0x12, 0x16):
                    mnem = {'vmovlps': 'vmovhlps', 'vmovhps': 'vmovlhps'}.get(mnem, mnem)
            elif form in ('rxr', 'rxi'):
                raise Unsupported('%s with a memory operand' % mnem)
            if nds == 2:
                nds = int(rm[0] == 'r')
            src, dst = K(rm, sk, size), (('r', reg, 4) if dk == 'r' else (dk, reg))
            extra = ((dk, v),) if nds else ()
            if form == 'mx':
                ops = (K(rm, dk, size),) + ((('x', v),) if nds else ()) + ((sk, reg),)
            elif form == 'mxm':
                ops = (K(rm, dk, size), (sk, v), (sk, reg))
            elif form == 'mxi':
                ops = (K(rm, dk, size), (sk, reg), ('i', imm(1)))
            elif form == 'ri':
                ops = (K(rm, 'r', size), ('x', reg), ('i', imm(1)))
            elif form == 'xri':
                ops = (dst,) + extra + (K(rm, 'r', size), ('i', imm(1)))
            elif form in ('xxi', 'rxi'):
                ops = (dst,) + extra + (src, ('i', imm(1)))
            elif form == 'xx4':
                k = imm(1) & 0xFF
                if k & 15:
                    raise Unsupported('%s with low bits in its register byte' % mnem)
                ops = (dst,) + extra + (src, (dk, k >> 4))
            elif form == 'cmpi':
                k = imm(1) & 0xFF
                if k >= len(SSE_PREDICATES):
                    raise Unsupported('%s predicate %d' % (mnem, k))
                mnem, ops = 'vcmp' + SSE_PREDICATES[k] + mnem[-2:], (dst,) + extra + (src,)
            else:  # xx, xm, rxr, cmp, xx0
                ops = (dst,) + extra + (src,) + ((('x', 0),) if form == 'xx0' else ())
        if not nds and v:
            raise Unsupported('%s with VEX.vvvv' % mnem)  # (an invalid opcode)
        return mnem, ops, (1 if ops and ops[-1][0] == 'i' else g)

    ins = Insn()
    ins.addr, ins.cc, ins.target, ins.w = addr, None, None, W
    mnem, ops, rel = None, (), None

    if b < 0x40 and (b & 7) < 6:
        form = b & 7
        w = 1 if form in (0, 2, 4) else W
        if form < 4:
            _, rm, reg = modrm(w)
            ops = (rm, R(reg, w)) if form < 2 else (R(reg, w), rm)
        else:
            ops = (R(0, w), ('i', imm(min(w, 4))))
        mnem, ins.w = ALU[b >> 3], w
    elif 0x50 <= b <= 0x5F:
        mnem, ops, ins.w = ('push' if b < 0x58 else 'pop'), (R((b & 7) | xb, 8),), 8
    elif b == 0x63 and rex & 8:
        _, rm, reg = modrm(4)
        mnem, ops = 'movsxd', (R(reg, 8), rm)
    elif b in (0x68, 0x6A):
        mnem, ops, ins.w = 'push', (('i', imm(4 if b == 0x68 else 1)),), 8
    elif b in (0x69, 0x6B):
        _, rm, reg = modrm(W)
        mnem, ops = 'imul', (R(reg, W), rm, ('i', imm(min(W, 4) if b == 0x69 else 1)))
    elif 0x70 <= b <= 0x7F:
        mnem, ins.cc, rel = 'jcc', b & 15, imm(1)
    elif b in (0x80, 0x81, 0x83):
        w = 1 if b == 0x80 else W
        k, rm, _ = modrm(w)
        mnem, ops, ins.w = ALU[k], (rm, ('i', imm(min(w, 4) if b == 0x81 else 1))), w
    elif b in (0x84, 0x85):
        w = 1 if b == 0x84 else W
        _, rm, reg = modrm(w)
        mnem, ops, ins.w = 'test', (rm, R(reg, w)), w
    elif b in (0x86, 0x87):
        w = 1 if b == 0x86 else W
        _, rm, reg = modrm(w)
        mnem, ops, ins.w = 'xchg', (rm, R(reg, w)), w
    elif 0x88 <= b <= 0x8B:
        w = 1 if b in (0x88, 0x8A) else W
        _, rm, reg = modrm(w)
        mnem, ins.w = 'mov', w
        ops = (rm, R(reg, w)) if b < 0x8A else (R(reg, w), rm)
    elif b == 0x8D:
        _, rm, reg = modrm(0)
        if rm[0] != 'm':
            raise Unsupported('lea with register operand')
        mnem, ops = 'lea', (R(reg, W), rm)
    elif b == 0x90 and not rex & 1:
        mnem = 'nop'
    elif 0xD8 <= b <= 0xDF:  # x87
        if p66:  # (it would halve fldenv, fnstenv, frstor and fnsave)
            raise Unsupported('operand-size prefix on an x87 instruction')
        if p < end and code[p] >= 0xC0:
            m2 = u8()
            e = X87_ONE.get((b, m2)) or X87_ROW[b][m2 >> 3 & 7]
            if e is None:
                raise Unsupported('opcode %02x %02x' % (b, m2))
            mnem = e[0]
            ops = tuple({'i': ('t', m2 & 7), 's': ('t', None), 'a': ('r', RAX, 2)}[k] for k in e[1])
        else:
            k, rm, _ = modrm(0)
            if X87_MEM[b][k] is None:
                raise Unsupported('opcode %02x /%d' % (b, k))
            mnem, ops = X87_MEM[b][k][0], (rm[:5] + (X87_MEM[b][k][1],),)
    elif b == 0x9B:
        mnem = 'fwait'
    elif b in (0xC4, 0xC5):
        mnem, ops, ins.w = vex(b)
    elif 0x90 <= b <= 0x97:  # xchg r, rax (90 with REX.B is xchg r8, rax, not nop)
        mnem, ops = 'xchg', (R((b & 7) | xb, W), R(0, W))
    elif b == 0x98 and W >= 4:
        mnem = 'cdqe' if W == 8 else 'cwde'
    elif b == 0x99 and W >= 4:
        mnem = 'cqo' if W == 8 else 'cdq'
    elif b in (0xA8, 0xA9):
        w = 1 if b == 0xA8 else W
        mnem, ops, ins.w = 'test', (R(0, w), ('i', imm(min(w, 4)))), w
    elif 0xB0 <= b <= 0xB7:
        mnem, ops, ins.w = 'mov', (R((b & 7) | xb, 1), ('i', imm(1))), 1
    elif 0xB8 <= b <= 0xBF:
        mnem, ops = 'mov', (R((b & 7) | xb, W), ('i', imm(W)))
    elif b in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
        w = 1 if b in (0xC0, 0xD0, 0xD2) else W
        k, rm, _ = modrm(w)
        if k not in SHIFT:
            raise Unsupported('shift group /%d' % k)
        cnt = ('i', imm(1) & 0xFF) if b < 0xD0 else ('i', 1) if b < 0xD2 else ('r', RCX, 1)
        mnem, ops, ins.w = SHIFT[k], (rm, cnt), w
    elif b == 0xC3:
        mnem = 'ret'
    elif b == 0xC9:
        mnem = 'leave'
    elif b == 0xCC:
        mnem = 'int3'
    elif b in (0xC6, 0xC7):
        w = 1 if b == 0xC6 else W
        k, rm, _ = modrm(w)
        if k:
            raise Unsupported('C6/C7 /%d' % k)
        mnem, ops, ins.w = 'mov', (rm, ('i', imm(min(w, 4)))), w
    elif b in (0xAA, 0xAB, 0xA4, 0xA5) and rep:  # rep stos, rep movs: rcx elements at rdi (from rsi)
        w = 1 if b in (0xAA, 0xA4) else W
        dst = ('m', RDI, None, 1, 0, w)
        mnem, ins.w = ('stos' if b >= 0xAA else 'movs'), w
        ops = (dst, R(0, w) if b >= 0xAA else ('m', RSI, None, 1, 0, w))
    elif b in (0xAA, 0xAB, 0xA4, 0xA5, 0xAC, 0xAD) and not rep:  # one element: stos, movs, lods
        w = 1 if b & 1 == 0 else W
        dst, src = ('m', RDI, None, 1, 0, w), ('m', RSI, None, 1, 0, w)
        mnem, ins.w = {0xAA: 'stos1', 0xA4: 'movs1', 0xAC: 'lods'}[b & 0xFE], w
        ops = {'stos1': (dst, R(0, w)), 'movs1': (dst, src), 'lods': (R(0, w), src)}[mnem]
    elif b in (0xA6, 0xA7, 0xAE, 0xAF):  # cmps, scas: one element, or with repe or repne up to rcx of them
        w = 1 if b & 1 == 0 else W
        dst, src = ('m', RDI, None, 1, 0, w), ('m', RSI, None, 1, 0, w)
        mnem, ins.w = ('cmps' if b < 0xA8 else 'scas') + ('' if rep or repne else '1'), w
        ops = (src, dst) if b < 0xA8 else (R(0, w), dst)
        ins.cc = 4 if rep else 5 if repne else None  # (which outcome goes on: equal, or not equal)
        if rep and repne:
            raise Unsupported('conflicting prefixes')
    elif b in (0xF5, 0xF8, 0xF9):
        mnem = {0xF5: 'cmc', 0xF8: 'clc', 0xF9: 'stc'}[b]
    elif b == 0xE8:
        mnem, rel = 'call', imm(4)
    elif b in (0xE9, 0xEB):
        mnem, rel = 'jmp', imm(4 if b == 0xE9 else 1)
    elif b in (0xF6, 0xF7):
        w = 1 if b == 0xF6 else W
        k, rm, _ = modrm(w)
        ins.w = w
        if k < 2:
            mnem, ops = 'test', (rm, ('i', imm(min(w, 4))))
        else:
            mnem, ops = GRP3[k], (rm,)
    elif b in (0xFE, 0xFF):
        w = 1 if b == 0xFE else W
        k, rm, _ = modrm(w)
        ins.w = w
        if k < 2:
            mnem, ops = ('inc', 'dec')[k], (rm,)
        elif b == 0xFF and k in (2, 4, 6):
            if p66:
                raise Unsupported('16-bit branch or push')
            rm = rm[:-1] + (8,)
            mnem, ops, ins.w = {2: 'call_ind', 4: 'jmp_ind', 6: 'push'}[k], (rm,), 8
        else:
            raise Unsupported('FE/FF /%d' % k)
    elif b == 0x0F:
        b = u8()
        if b == 0x0B:
            mnem = 'ud2'
        elif b == 0x1F:
            k, rm, _ = modrm(W)
            if k:
                raise Unsupported('0F 1F /%d' % k)
            mnem = 'nop'
        elif b == 0x1E and rep and not rex and u8() == 0xFA:
            mnem = 'endbr64'
        elif 0x40 <= b <= 0x4F:
            _, rm, reg = modrm(W)
            mnem, ins.cc, ops = 'cmov', b & 15, (R(reg, W), rm)
        elif 0x80 <= b <= 0x8F:
            mnem, ins.cc, rel = 'jcc', b & 15, imm(4)
        elif 0x90 <= b <= 0x9F:
            _, rm, _ = modrm(1)
            mnem, ins.cc, ops, ins.w = 'set', b & 15, (rm,), 1
        elif b == 0xAF:
            _, rm, reg = modrm(W)
            mnem, ops = 'imul', (R(reg, W), rm)
        elif b == 0xA3 and not p66:  # bt r/m, reg: copies one bit into CF
            _, rm, reg = modrm(W)
            if rm[0] == 'm':
                raise Unsupported('bt with a memory operand')  # (it may address memory beyond the operand)
            mnem, ops = 'bt', (rm, R(reg, W))
        elif b == 0xBA and not p66:  # bt, bts, btr, btc r/m, imm8: one bit of the operand itself
            k, rm, _ = modrm(W)
            if k < 4:
                raise Unsupported('0f ba /%d' % k)
            mnem, ops = BITS[k - 4], (rm, ('i', imm(1) & 0xFF))
        elif b in (0xAB, 0xB3, 0xBB) and not p66:  # bts, btr, btc r, reg
            _, rm, reg = modrm(W)
            if rm[0] == 'm':
                raise Unsupported('bit operation with a memory operand and a register index')  # (as bt)
            mnem, ops = BITS[{0xAB: 1, 0xB3: 2, 0xBB: 3}[b]], (rm, R(reg, W))
        elif b in (0xA4, 0xA5, 0xAC, 0xAD) and not p66:  # shld, shrd r/m, reg, imm8 or cl
            _, rm, reg = modrm(W)
            cnt = ('i', imm(1) & 0xFF) if b & 1 == 0 else ('r', RCX, 1)
            mnem, ops = ('shld' if b < 0xA8 else 'shrd'), (rm, R(reg, W), cnt)
        elif b in (0xB0, 0xB1, 0xC0, 0xC1):  # cmpxchg, xadd r/m, reg
            w = 1 if b & 1 == 0 else W
            _, rm, reg = modrm(w)
            mnem, ops, ins.w = ('cmpxchg' if b < 0xC0 else 'xadd'), (rm, R(reg, w)), w
        elif 0xC8 <= b <= 0xCF and not p66:
            mnem, ops = 'bswap', (R((b & 7) | xb, W),)
        elif b in (0xBC, 0xBD) and not p66 and not repne:
            # with F3: tzcnt, lzcnt, which a processor without them runs as bsf, bsr
            _, rm, reg = modrm(W)
            mnem, ops = (('tzcnt', 'lzcnt') if rep else ('bsf', 'bsr'))[b & 1], (R(reg, W), rm)
        elif b == 0xB8 and rep and not p66 and not repne:
            _, rm, reg = modrm(W)
            mnem, ops = 'popcnt', (R(reg, W), rm)
        elif b in (0xB6, 0xB7, 0xBE, 0xBF):
            _, rm, reg = modrm(1 if b & 1 == 0 else 2)
            mnem, ops = ('movzx' if b < 0xBE else 'movsx'), (R(reg, W), rm)
        else:
            mnem, ops, ins.w = sse(b)
    else:
        raise Unsupported('opcode %02x' % b)

    is_sse = mnem in SSE_MNEMONICS or mnem in VEX_MNEMONICS or mnem in LEGACY_MNEMONICS
    if lock and not (mnem in LOCKABLE and ops[0][0] == 'm'):  # (elsewhere the prefix is an invalid opcode)
        raise Unsupported('lock prefix on %s' % mnem)
    if repne and not is_sse and mnem not in ('cmps', 'scas', 'crc32'):
        raise Unsupported('repne prefix on %s' % mnem)
    if rep and mnem not in ('endbr64', 'ret', 'nop', 'tzcnt', 'lzcnt', 'popcnt', 'stos', 'movs', 'cmps', 'scas') and not is_sse:
        raise Unsupported('rep prefix on %s' % mnem)
    if (seg or notrack and mnem not in ('jmp_ind', 'call_ind')) and mnem != 'nop':
        raise Unsupported('segment prefix on %s' % mnem)
    if p66 and mnem in ('jcc', 'jmp', 'call', 'ret', 'push', 'pop', 'leave', 'movsxd', 'endbr64'):
        raise Unsupported('operand-size prefix on %s' % mnem)
    ins.size = p - off
    if ins.size > MAXLEN:
        raise Unsupported('instruction too long')
    if rel is not None:
        ins.target = addr + ins.size + rel
    ins.mnem = mnem
    ins.ops = tuple(o[:4] + (o[4] + addr + ins.size,) + o[5:] if o[0] == 'm' and o[1] == 'rip' else o
                    for o in ops)
    return ins


_R8 = ['al', 'cl', 'dl', 'bl', 'spl', 'bpl', 'sil', 'dil']
_SZ = {0: '', 1: 'byte', 2: 'word', 4: 'dword', 8: 'qword', 10: 'tbyte', 16: 'xmmword', 28: 'x87env', 32: 'ymmword',
       108: 'x87state'}


def reg_name(i, s):
    if s == 8:
        return REGS[i]
    if i >= 8:
        return REGS[i] + {4: 'd', 2: 'w', 1: 'b'}[s]
    if s == 1:
        return _R8[i]
    return ('e' if s == 4 else '') + REGS[i][1:]


def fmt_op(o):
    if o[0] == 'r':
        return reg_name(o[1], o[2])
    if o[0] == 'x':
        return 'xmm%d' % o[1]
    if o[0] == 'y':
        return 'ymm%d' % o[1]
    if o[0] == 'h':
        return 'acdb'[o[1]] + 'h'
    if o[0] == 't':
        return 'st' if o[1] is None else 'st(%d)' % o[1]
    if o[0] == 'i':
        return str(o[1])
    _, base, idx, scale, disp, size = o[:6]
    if base == 'rip':
        return '%s[rip:%x]' % (_SZ[size], disp)
    s = REGS[base] if base is not None else ''
    if idx is not None:
        s += ('+' if s else '') + '%s*%d' % (REGS[idx] if o[0] == 'm' else '%smm%d' % (o[6], idx), scale)
    if disp or not s:
        s += ('%+d' % disp) if s else str(disp)
    return '%s[%s]' % (_SZ[size], s)


def fmt(ins):
    m = ins.mnem
    if m in ('jcc', 'cmov', 'set'):
        m = {'jcc': 'j'}.get(m, m) + CC[ins.cc]
    m = {'imul1': 'imul', 'call_ind': 'call', 'jmp_ind': 'jmp', 'stos1': 'stos', 'movs1': 'movs', 'cmps1': 'cmps', 'scas1': 'scas'}.get(m, m)
    ops = [fmt_op(o) for o in ins.ops]
    if ins.target is not None:
        ops.append('%x' % ins.target)
    return m + (' ' + ','.join(ops) if ops else '')
