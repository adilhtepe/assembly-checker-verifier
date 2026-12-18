"""The SSE/SSE2 instructions the decoder accepts (legacy encodings: no VEX, no MMX).

TRUSTED: the decoder reads operands by this table. XMM contents are not tracked by
the semantics; what matters is which operand is written, and how many bytes a
memory operand covers.

TABLE[(prefix, opcode)] = (mnemonic, form, memory size), prefix being '', '66', 'F3'
or 'F2' and opcode the byte after 0F. Forms (the first operand is the destination):
  xx   xmm <- xmm/m           mx   xmm/m <- xmm (a store)
  xr   xmm <- r/m (GPR)       rx   r <- xmm/m          mr   r/m <- xmm
  rxr  r <- xmm (register only)                          xxi  xmm <- xmm/m, imm8
  cmp  compares xmm with xmm/m and sets flags; writes nothing
  cmpi xmm <- xmm/m compared by the predicate in an imm8 (see PREDICATES)
SHIFTS[(opcode, reg field)] = mnemonic for 66 0F 71/72/73 (xmm, imm8; register only).
"""

TABLE = {}


def _add(op, form, names):
    """names: {prefix: (mnemonic, memory size)}"""
    for pfx, (mnem, size) in names.items():
        TABLE[(pfx, op)] = (mnem, form, size)


def _arith(op, base, prefixes=('', '66', 'F3', 'F2')):
    sizes = {'': ('ps', 16), '66': ('pd', 16), 'F3': ('ss', 4), 'F2': ('sd', 8)}
    _add(op, 'xx', {p: (base + sizes[p][0], sizes[p][1]) for p in prefixes})


_add(0x10, 'xx', {'': ('movups', 16), '66': ('movupd', 16), 'F3': ('movss', 4), 'F2': ('movsd', 8)})
_add(0x11, 'mx', {'': ('movups', 16), '66': ('movupd', 16), 'F3': ('movss', 4), 'F2': ('movsd', 8)})
_add(0x12, 'xx', {'': ('movlps', 8), '66': ('movlpd', 8)})   # (0F 12 between registers is movhlps)
_add(0x13, 'mx', {'': ('movlps', 8), '66': ('movlpd', 8)})
_add(0x14, 'xx', {'': ('unpcklps', 16), '66': ('unpcklpd', 16)})
_add(0x15, 'xx', {'': ('unpckhps', 16), '66': ('unpckhpd', 16)})
_add(0x16, 'xx', {'': ('movhps', 8), '66': ('movhpd', 8)})   # (0F 16 between registers is movlhps)
_add(0x17, 'mx', {'': ('movhps', 8), '66': ('movhpd', 8)})
_add(0x28, 'xx', {'': ('movaps', 16), '66': ('movapd', 16)})
_add(0x29, 'mx', {'': ('movaps', 16), '66': ('movapd', 16)})
_add(0x2A, 'xr', {'F3': ('cvtsi2ss', 0), 'F2': ('cvtsi2sd', 0)})     # (size: of the GPR operand)
_add(0x2C, 'rx', {'F3': ('cvttss2si', 4), 'F2': ('cvttsd2si', 8)})
_add(0x2D, 'rx', {'F3': ('cvtss2si', 4), 'F2': ('cvtsd2si', 8)})
_add(0x2E, 'cmp', {'': ('ucomiss', 4), '66': ('ucomisd', 8)})
_add(0x2F, 'cmp', {'': ('comiss', 4), '66': ('comisd', 8)})
_add(0x50, 'rxr', {'': ('movmskps', 0), '66': ('movmskpd', 0)})
_arith(0x51, 'sqrt')
_arith(0x54, 'and', ('', '66'))
_arith(0x55, 'andn', ('', '66'))
_arith(0x56, 'or', ('', '66'))
_arith(0x57, 'xor', ('', '66'))
_arith(0x58, 'add')
_arith(0x59, 'mul')
_add(0x5A, 'xx', {'': ('cvtps2pd', 8), '66': ('cvtpd2ps', 16), 'F3': ('cvtss2sd', 4), 'F2': ('cvtsd2ss', 8)})
_add(0x5B, 'xx', {'': ('cvtdq2ps', 16), '66': ('cvtps2dq', 16), 'F3': ('cvttps2dq', 16)})
_arith(0x5C, 'sub')
_arith(0x5D, 'min')
_arith(0x5E, 'div')
_arith(0x5F, 'max')
for _op, _m in zip(range(0x60, 0x6E), ['punpcklbw', 'punpcklwd', 'punpckldq', 'packsswb', 'pcmpgtb', 'pcmpgtw',
                                       'pcmpgtd', 'packuswb', 'punpckhbw', 'punpckhwd', 'punpckhdq', 'packssdw',
                                       'punpcklqdq', 'punpckhqdq']):
    _add(_op, 'xx', {'66': (_m, 16)})
_add(0x6E, 'xr', {'66': ('movd', 0)})          # movq with REX.W
_add(0x6F, 'xx', {'66': ('movdqa', 16), 'F3': ('movdqu', 16)})
_add(0x70, 'xxi', {'66': ('pshufd', 16), 'F2': ('pshuflw', 16), 'F3': ('pshufhw', 16)})
_add(0x74, 'xx', {'66': ('pcmpeqb', 16)})
_add(0x75, 'xx', {'66': ('pcmpeqw', 16)})
_add(0x76, 'xx', {'66': ('pcmpeqd', 16)})
_add(0x7E, 'mr', {'66': ('movd', 0)})          # movq with REX.W
_add(0x7E, 'xx', {'F3': ('movq', 8)})
_add(0x7F, 'mx', {'66': ('movdqa', 16), 'F3': ('movdqu', 16)})
_add(0xC6, 'xxi', {'': ('shufps', 16), '66': ('shufpd', 16)})
_add(0xD6, 'mx', {'66': ('movq', 8)})
_add(0xD7, 'rxr', {'66': ('pmovmskb', 0)})
_add(0xE6, 'xx', {'66': ('cvttpd2dq', 16), 'F3': ('cvtdq2pd', 8), 'F2': ('cvtpd2dq', 16)})
for _op, _m in {0xD1: 'psrlw', 0xD2: 'psrld', 0xD3: 'psrlq', 0xD4: 'paddq', 0xD5: 'pmullw', 0xD8: 'psubusb',
                0xD9: 'psubusw', 0xDA: 'pminub', 0xDB: 'pand', 0xDC: 'paddusb', 0xDD: 'paddusw', 0xDE: 'pmaxub',
                0xDF: 'pandn', 0xE0: 'pavgb', 0xE1: 'psraw', 0xE2: 'psrad', 0xE3: 'pavgw', 0xE4: 'pmulhuw',
                0xE5: 'pmulhw', 0xE8: 'psubsb', 0xE9: 'psubsw', 0xEA: 'pminsw', 0xEB: 'por', 0xEC: 'paddsb',
                0xED: 'paddsw', 0xEE: 'pmaxsw', 0xEF: 'pxor', 0xF1: 'psllw', 0xF2: 'pslld', 0xF3: 'psllq',
                0xF4: 'pmuludq', 0xF5: 'pmaddwd', 0xF6: 'psadbw', 0xF8: 'psubb', 0xF9: 'psubw', 0xFA: 'psubd',
                0xFB: 'psubq', 0xFC: 'paddb', 0xFD: 'paddw', 0xFE: 'paddd'}.items():
    _add(_op, 'xx', {'66': (_m, 16)})

# 0F C2 cmpps / cmppd / cmpss / cmpsd with a predicate byte, named by it as objdump does (cmpltpd ...):
# the decoder turns ('', 0xC2) into 'cmp' + PREDICATES[imm] + suffix; predicates above 7 are refused.
_add(0xC2, 'cmpi', {'': ('cmpps', 16), '66': ('cmppd', 16), 'F3': ('cmpss', 4), 'F2': ('cmpsd', 8)})
PREDICATES = ['eq', 'lt', 'le', 'unord', 'neq', 'nlt', 'nle', 'ord']

SHIFTS = {(0x71, 2): 'psrlw', (0x71, 4): 'psraw', (0x71, 6): 'psllw',
          (0x72, 2): 'psrld', (0x72, 4): 'psrad', (0x72, 6): 'pslld',
          (0x73, 2): 'psrlq', (0x73, 3): 'psrldq', (0x73, 6): 'psllq', (0x73, 7): 'pslldq'}

# 0F 13 / 17 and the 66 forms of 12 / 16 exist only with a memory operand
MEM_ONLY = {(p, op) for p in ('', '66') for op in (0x13, 0x17)} | {('66', 0x12), ('66', 0x16)}
COMPARES = {m for m, form, _ in TABLE.values() if form == 'cmp'}
MNEMONICS = {m for m, form, _ in TABLE.values() if form != 'cmpi'} | set(SHIFTS.values()) | \
    {'movq', 'movhlps', 'movlhps'} | {'cmp' + p + k for p in PREDICATES for k in ('ps', 'pd', 'ss', 'sd')}


# ---- AVX / AVX2: the VEX encodings (C5 and C4 prefixes) ----
# A VEX instruction of the 0F map is the TABLE entry of its opcode, named with a leading 'v',
# with L choosing XMM (0) or YMM (1) and, for most, one more source register (vvvv) before the
# last operand. VEX[(prefix, opcode)] = (nds, l1):
#   nds  0: no extra register (vvvv must be 1111); 1: one; 2: one, but only between registers
#   l1   None if L = 1 is refused, else (memory size, destination kind, source kind), kinds
#        being 'x' (xmm), 'y' (ymm) or 'r' (general register)
# At L = 0 the sizes and kinds are those of the legacy form.
VEX = {}
_COUNT_SHIFTS = (0xD1, 0xD2, 0xD3, 0xE1, 0xE2, 0xF1, 0xF2, 0xF3)  # the count is an xmm or 16 bytes, at either L


def _vex_entry(pfx, op, form, size):
    scalar = pfx in ('F3', 'F2')
    yy = (32, 'y', 'y')
    if op in (0x10, 0x11):
        return (2, None) if scalar else (0, yy)
    if op in (0x12, 0x16):
        return 1, None
    if op in (0x14, 0x15, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F, 0xC2, 0xC6):
        return 1, (None if scalar else yy)
    if op == 0x51:
        return (1, None) if scalar else (0, yy)
    if op in (0x28, 0x29, 0x5B, 0x6F, 0x7F, 0x70):
        return 0, yy
    if op == 0x2A:
        return 1, None
    if op in (0x50, 0xD7):
        return 0, (0, 'r', 'y')
    if op == 0x5A:
        return {'': (0, (16, 'y', 'x')), '66': (0, (32, 'x', 'y'))}.get(pfx, (1, None))
    if op == 0xE6:
        return 0, ((16, 'y', 'x') if pfx == 'F3' else (32, 'x', 'y'))
    if form == 'xx' and pfx == '66' and (0x60 <= op <= 0x6D or 0x74 <= op <= 0x76 or op >= 0xD1):
        return 1, ((16, 'y', 'x') if op in _COUNT_SHIFTS else yy)
    return 0, None  # 13, 17, 2C, 2D, 2E, 2F, 6E, 7E, D6


for (_pfx, _op), (_m, _form, _size) in TABLE.items():
    VEX[(_pfx, _op)] = _vex_entry(_pfx, _op, _form, _size)

# The instructions of the 0F 38 and 0F 3A maps, and those that exist only with VEX.
# AVX[(map, prefix, opcode, W)] = (mnemonic, form, nds, l0, l1); map 1 is 0F, 2 is 0F 38, 3 is 0F 3A;
# l0 and l1 are None (refused) or (memory size, destination kind, source kind). Forms, besides
# xx, xxi and cmp as above:
#   rxi  r <- xmm (register only), imm8
#   z    no operands (L names it)                  xm   xmm <- memory only
#   mxi  x/m <- xmm, imm8 (a store)      ri   r/m (GPR) <- xmm, imm8
#   xri  xmm <- [vvvv,] r/m (GPR), imm8  xx4  xmm <- vvvv, xmm/m, xmm named by an imm8
#   xx0  xmm <- xmm/m, by xmm0 (not a VEX form)
#   mxm  memory <- xmm, by the mask in vvvv (memory only)
#   vsib xmm <- memory at the indices in a vector register, by the mask in vvvv
# For ri and xri the size is that of the memory operand; the register is 32 bits, 64 with W.
AVX = {}


def _avx(mp, op, mnem, form='xx', nds=1, l0=(16, 'x', 'x'), l1=(32, 'y', 'y'), pfx='66', w=0):
    AVX[(mp, pfx, op, w)] = (mnem, form, nds, l0, l1)


_avx(1, 0x77, 'vzeroupper', 'z', 0, (0, 'x', 'x'), (0, 'x', 'x'), pfx='')  # with L = 1: vzeroall
_avx(1, 0x12, 'vmovddup', 'xx', 0, (8, 'x', 'x'), pfx='F2')      # SSE3, in its VEX forms only
_avx(1, 0x12, 'vmovsldup', 'xx', 0, pfx='F3')
_avx(1, 0x16, 'vmovshdup', 'xx', 0, pfx='F3')
for _op, _m in {0x7C: 'vhadd', 0x7D: 'vhsub', 0xD0: 'vaddsub'}.items():
    _avx(1, _op, _m + 'pd')
    _avx(1, _op, _m + 'ps', pfx='F2')
_avx(1, 0xC4, 'vpinsrw', 'xri', 1, (2, 'x', 'r'), None)
_avx(1, 0xC5, 'vpextrw', 'rxi', 0, (0, 'r', 'x'), None)
_avx(1, 0xF0, 'vlddqu', 'xm', 0, (16, 'x', 'x'), pfx='F2')
for _op, _m in {0x00: 'pshufb', 0x01: 'phaddw', 0x02: 'phaddd', 0x03: 'phaddsw', 0x04: 'pmaddubsw', 0x05: 'phsubw',
                0x06: 'phsubd', 0x07: 'phsubsw', 0x08: 'psignb', 0x09: 'psignw', 0x0A: 'psignd', 0x0B: 'pmulhrsw',
                0x28: 'pmuldq', 0x29: 'pcmpeqq', 0x2B: 'packusdw', 0x37: 'pcmpgtq', 0x38: 'pminsb', 0x39: 'pminsd',
                0x3A: 'pminuw', 0x3B: 'pminud', 0x3C: 'pmaxsb', 0x3D: 'pmaxsd', 0x3E: 'pmaxuw', 0x3F: 'pmaxud',
                0x40: 'pmulld'}.items():
    _avx(2, _op, 'v' + _m)
for _op, _m in {0x1C: 'pabsb', 0x1D: 'pabsw', 0x1E: 'pabsd'}.items():
    _avx(2, _op, 'v' + _m, nds=0)
_avx(2, 0x17, 'vptest', 'cmp', 0)
for _op, (_m, _s) in {0x20: ('bw', 8), 0x21: ('bd', 4), 0x22: ('bq', 2), 0x23: ('wd', 8), 0x24: ('wq', 4),
                      0x25: ('dq', 8)}.items():
    _avx(2, _op, 'vpmovsx' + _m, 'xx', 0, (_s, 'x', 'x'), (2 * _s, 'y', 'x'))
    _avx(2, _op + 0x10, 'vpmovzx' + _m, 'xx', 0, (_s, 'x', 'x'), (2 * _s, 'y', 'x'))
_avx(2, 0x18, 'vbroadcastss', 'xx', 0, (4, 'x', 'x'), (4, 'y', 'x'))
_avx(2, 0x19, 'vbroadcastsd', 'xx', 0, None, (8, 'y', 'x'))
_avx(2, 0x1A, 'vbroadcastf128', 'xm', 0, None, (16, 'y', 'x'))
_avx(2, 0x5A, 'vbroadcasti128', 'xm', 0, None, (16, 'y', 'x'))
for _op, (_m, _s) in {0x58: ('d', 4), 0x59: ('q', 8), 0x78: ('b', 1), 0x79: ('w', 2)}.items():
    _avx(2, _op, 'vpbroadcast' + _m, 'xx', 0, (_s, 'x', 'x'), (_s, 'y', 'x'))
_avx(2, 0x16, 'vpermps', l0=None)
_avx(2, 0x36, 'vpermd', l0=None)
for _w in (0, 1):
    _avx(2, 0x45, 'vpsrlv' + 'dq'[_w], w=_w)
    _avx(2, 0x47, 'vpsllv' + 'dq'[_w], w=_w)
_avx(2, 0x46, 'vpsravd')
_avx(3, 0x00, 'vpermq', 'xxi', 0, None, w=1)
_avx(3, 0x01, 'vpermpd', 'xxi', 0, None, w=1)
_avx(3, 0x04, 'vpermilps', 'xxi', 0)
_avx(3, 0x05, 'vpermilpd', 'xxi', 0)
_avx(3, 0x06, 'vperm2f128', 'xxi', 1, None)
_avx(3, 0x46, 'vperm2i128', 'xxi', 1, None)
for _op, _m in {0x02: 'vpblendd', 0x0C: 'vblendps', 0x0D: 'vblendpd', 0x0E: 'vpblendw', 0x0F: 'vpalignr'}.items():
    _avx(3, _op, _m, 'xxi')
_avx(3, 0x18, 'vinsertf128', 'xxi', 1, None, (16, 'y', 'x'))
_avx(3, 0x38, 'vinserti128', 'xxi', 1, None, (16, 'y', 'x'))
_avx(3, 0x19, 'vextractf128', 'mxi', 0, None, (16, 'x', 'y'))
_avx(3, 0x39, 'vextracti128', 'mxi', 0, None, (16, 'x', 'y'))
_avx(3, 0x14, 'vpextrb', 'ri', 0, (1, 'r', 'x'), None)
_avx(3, 0x15, 'vpextrw', 'ri', 0, (2, 'r', 'x'), None)
_avx(3, 0x16, 'vpextrd', 'ri', 0, (4, 'r', 'x'), None)
_avx(3, 0x16, 'vpextrq', 'ri', 0, (8, 'r', 'x'), None, w=1)
_avx(3, 0x17, 'vextractps', 'ri', 0, (4, 'r', 'x'), None)
_avx(3, 0x20, 'vpinsrb', 'xri', 1, (1, 'x', 'r'), None)
_avx(3, 0x22, 'vpinsrd', 'xri', 1, (4, 'x', 'r'), None)
_avx(3, 0x22, 'vpinsrq', 'xri', 1, (8, 'x', 'r'), None, w=1)
_avx(3, 0x21, 'vinsertps', 'xxi', 1, (4, 'x', 'x'), None)
_avx(3, 0x4A, 'vblendvps', 'xx4')
_avx(3, 0x4B, 'vblendvpd', 'xx4')
_avx(3, 0x4C, 'vpblendvb', 'xx4')

for _op, _m in {0x10: 'vpblendvb', 0x14: 'vblendvps', 0x15: 'vblendvpd'}.items():
    _avx(2, _op, _m, 'xx0', 1, l1=None)   # without VEX only: the mask is xmm0, named as a third operand
_avx(2, 0x2A, 'vmovntdqa', 'xm', 0)
_avx(2, 0x41, 'vphminposuw', 'xx', 0, l1=None)
_avx(3, 0x08, 'vroundps', 'xxi', 0)
_avx(3, 0x09, 'vroundpd', 'xxi', 0)
_avx(3, 0x0A, 'vroundss', 'xxi', 1, (4, 'x', 'x'), None)
_avx(3, 0x0B, 'vroundsd', 'xxi', 1, (8, 'x', 'x'), None)

# FMA: the first operand is a source too; the scalar forms read 4 or 8 bytes.
FMA = set()
for _k, _order in enumerate(('132', '213', '231')):
    for _w in (0, 1):
        for _o, _m in {6: 'vfmaddsub', 7: 'vfmsubadd', 8: 'vfmadd', 10: 'vfmsub', 12: 'vfnmadd', 14: 'vfnmsub'}.items():
            _avx(2, 0x90 + 16 * _k + _o, _m + _order + 'p' + 'sd'[_w], w=_w)
            if _o >= 8:
                _avx(2, 0x91 + 16 * _k + _o, _m + _order + 's' + 'sd'[_w], l0=(4 << _w, 'x', 'x'), l1=None, w=_w)
# SSE4.2 string comparisons: flags and an index in ecx (0 to 16) or a mask in xmm0. With a memory operand
# all 16 bytes are read, whatever the lengths say.
STRINGS = {'pcmpestrm', 'pcmpestri', 'pcmpistrm', 'pcmpistri'}
for _op, _m in zip(range(0x60, 0x64), ('pcmpestrm', 'pcmpestri', 'pcmpistrm', 'pcmpistri')):
    _avx(3, _op, 'v' + _m, 'xxi', 0, l1=None)
# Masked moves: the elements whose mask (vvvv) has its top bit set are read or written, the others are not
# touched. The mask is not tracked: the access is checked as all of its 16 or 32 bytes.
for _op, _m, _w in ((0x2C, 'vmaskmovps', 0), (0x2D, 'vmaskmovpd', 0), (0x8C, 'vpmaskmovd', 0), (0x8C, 'vpmaskmovq', 1)):
    _avx(2, _op, _m, 'xm', 1, w=_w)
    _avx(2, _op + 2, _m, 'mxm', 1, w=_w)
MASKED = {'vmaskmovps', 'vmaskmovpd', 'vpmaskmovd', 'vpmaskmovq'}
# Gathers: each element is read at base + its index (an element of a vector register) * scale + disp, where
# the top bit of its element of the mask (vvvv) is set; the mask is then cleared. Form vsib: reg <- memory,
# by the mask; here the sizes are (one element's, destination and mask kind, index kind).
GATHERS = {'vpgatherdd', 'vpgatherdq', 'vpgatherqd', 'vpgatherqq', 'vgatherdps', 'vgatherdpd', 'vgatherqps', 'vgatherqpd'}
for _op, _ms in ((0x90, ('vpgatherdd', 'vpgatherdq')), (0x92, ('vgatherdps', 'vgatherdpd'))):
    _avx(2, _op, _ms[0], 'vsib', 1, (4, 'x', 'x'), (4, 'y', 'y'))
    _avx(2, _op, _ms[1], 'vsib', 1, (8, 'x', 'x'), (8, 'y', 'x'), w=1)
for _op, _ms in ((0x91, ('vpgatherqd', 'vpgatherqq')), (0x93, ('vgatherqps', 'vgatherqpd'))):
    _avx(2, _op, _ms[0], 'vsib', 1, (4, 'x', 'x'), (4, 'x', 'y'))
    _avx(2, _op, _ms[1], 'vsib', 1, (8, 'x', 'x'), (8, 'y', 'y'), w=1)
FMA = {e[0] for e in AVX.values() if e[0].startswith(('vfm', 'vfnm'))}

# (The shifts by an immediate, SHIFTS, take vvvv as the destination, at either L.)
# SSE3, SSSE3 and SSE4.1 without VEX: the entries of AVX that are not in VEX_ONLY, at L = 0, named
# without the 'v', and with the destination as the first source where VEX names another register.
VEX_ONLY = {'vzeroupper', 'vbroadcastss', 'vbroadcastsd', 'vbroadcastf128', 'vbroadcasti128', 'vpbroadcastb',
            'vpbroadcastw', 'vpbroadcastd', 'vpbroadcastq', 'vpermps', 'vpermd', 'vpsrlvd', 'vpsrlvq', 'vpsllvd',
            'vpsllvq', 'vpsravd', 'vpermq', 'vpermpd', 'vpermilps', 'vpermilpd', 'vperm2f128', 'vperm2i128',
            'vpblendd', 'vinsertf128', 'vinserti128', 'vextractf128', 'vextracti128', 'vblendvps', 'vblendvpd',
            'vpblendvb'} | FMA | MASKED | GATHERS
LEGACY = {k: e for k, e in AVX.items() if e[1] == 'xx0' or e[0] not in VEX_ONLY and e[3] is not None}
LEGACY_MNEMONICS = {e[0][1:] for e in LEGACY.values()}
COMPARES |= {'ptest'} | STRINGS
COMPARES |= {'v' + m for m in COMPARES}
VEX_MNEMONICS = {'v' + m for m in MNEMONICS} | {e[0] for e in AVX.values()} | {'vzeroall'}
