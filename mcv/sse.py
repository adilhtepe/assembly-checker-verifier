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
