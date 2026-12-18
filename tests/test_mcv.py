"""Test suite. Run with:  python3 -m unittest discover -s tests -v

  DecoderTest    the trusted decoder agrees with GNU objdump, instruction by instruction
  GoodTest       safe compiler output is certified and verified (completeness)
  BadTest        unsafe code is rejected whatever certificate accompanies it
  HalfTest       32-bit (C int and unsigned) arguments, whose upper half is undefined
  DataTest       global data through rip-relative addresses, and tail calls
  PtrTest        pointers kept in memory: typed objects, null checks, arrays of pointers
  CallTest       calls through function pointers of declared function types
  VecTest        SSE: memory operands of 4, 8 and 16 bytes, flags from floating-point comparisons
  TableTest      jumps through tables in read-only data (switch statements)
  HistoryTest    bugs that other sandboxing toolchains and verifiers have had are rejected
  TamperTest     corrupted or forged certificates never crash and never help unsafe code
  SoundnessTest  verified functions run in a concrete emulator in lockstep with the
                 abstract semantics; the abstraction must cover every execution
"""
import copy
import struct
import json
import os
import platform
import random
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import PROGRAMS, KNOWN_GAPS, FP_BASE, build, configs, have, _dir  # noqa: E402
HERE_ROOT = os.path.abspath(__file__)  # (its directory's parent is the repository)
from emu import Cpu, Mem, Fault, SENTINEL, run_checked, run_concrete, M64  # noqa: E402
from mcv.__main__ import certify_all, verify_all  # noqa: E402
from mcv.contract import load_contracts, load_elf  # noqa: E402
from mcv.semantics import CALLEE_SAVED  # noqa: E402
from mcv.verifier import verify_function, Reject  # noqa: E402
from mcv.x86 import REGS, RSP, decode, fmt, fmt_op, CC, Unsupported  # noqa: E402


def load(elf, spec):
    contracts, funcs = load_contracts(os.path.join(PROGRAMS, spec)), load_elf(elf)
    return contracts, funcs, {funcs[n].addr: c for n, c in contracts.items()}


def parsed(cert, contracts, funcs, callees):
    """A certificate as the verifier reads it: function address -> {address: (invariant, definitions)}."""
    from mcv.verifier import state_from_json
    from mcv.semantics import Ctx
    return {funcs[n].addr: {funcs[n].addr + int(k): [state_from_json(j, Ctx(contracts[n], callees, image=funcs[n].image))
                                                     for j in (js if isinstance(js, list) else [js])]
                            for k, js in c['points'].items()}
            for n, c in cert['functions'].items()}


def bad_elf():
    return build('bad', ['bad.s', 'bad.c'], ['gcc', '-O2'])


# ------------------------------------------------------------------ decoder

_PREFIX = {'data16', 'cs', 'ds', 'es', 'ss', 'rep', 'repz', 'repnz', 'notrack', 'bnd', 'lock'}
_SIZE = {'BYTE': 'byte', 'WORD': 'word', 'DWORD': 'dword', 'QWORD': 'qword', 'XMMWORD': 'xmmword', 'YMMWORD': 'ymmword', 'TBYTE': 'tbyte'}


def _canon_mem(size, expr):
    base = idx = None
    scale, disp = 1, 0
    for sign, term in re.findall(r'([+-]?)([^+-]+)', expr):
        if '*' in term:
            idx, scale = term.split('*')[0], int(term.split('*')[1])
        elif term[0].isdigit():
            disp += (-1 if sign == '-' else 1) * int(term, 16 if term.startswith('0x') else 10)
        elif base is None:
            base = term
        else:
            idx = term
    if base == 'rip':
        disp = 0
    return ('m', size, base, idx, scale, disp & M64)


def canon_objdump(text):
    text = re.sub(r'<[^>]*>', '', text.split('#')[0]).strip()
    words = text.split()
    while words[0] in _PREFIX:
        words.pop(0)
    mnem, rest = words[0], ' '.join(words[1:])
    if mnem.startswith('nop') or (mnem == 'xchg' and rest == 'ax,ax'):
        return ('nop',)
    mnem = {'movabs': 'mov', 'sal': 'shl'}.get(mnem, mnem)
    ops = []
    for o in filter(None, (x.strip() for x in rest.split(','))):
        if mnem in ('stos', 'movs', 'lods', 'cmps', 'scas'):  # (older binutils name the segments a string instruction always uses)
            o = re.sub(r'\b[ed]s:\[', '[', o)
        m = re.match(r'(?:(\w+) PTR )?\[(.*)\]$', o)
        if m:
            ops.append(_canon_mem(_SIZE.get(m.group(1), ''), m.group(2)))
        elif re.match(r'(0x)?[0-9a-f]+$', o) and not o.startswith('r'):
            ops.append(int(o, 16))
        else:
            ops.append(o)
    return (mnem,) + tuple(ops)


def canon_mine(ins):  # (objdump prints no size for the operand of vlddqu)
    m = ins.mnem
    if m in ('nop',):
        return ('nop',)
    if m in ('jcc', 'cmov', 'set'):
        m = {'jcc': 'j'}.get(m, m) + CC[ins.cc]
    m = {'imul1': 'imul', 'call_ind': 'call', 'jmp_ind': 'jmp', 'stos1': 'stos', 'movs1': 'movs', 'cmps1': 'cmps', 'scas1': 'scas'}.get(m, m)
    ops = []
    for o in ins.ops:
        if o[0] in 'rhxyt':
            ops.append(fmt_op(o))
        elif o[0] == 'i':
            ops.append(o[1] & ((1 << (8 * ins.w)) - 1))
        else:
            size = '' if ins.mnem in ('lea', 'vlddqu', 'lddqu') else {1: 'byte', 2: 'word', 4: 'dword', 8: 'qword', 10: 'tbyte', 16: 'xmmword', 28: '', 32: 'ymmword', 108: ''}[o[5]]
            base = o[1] if o[1] in (None, 'rip') else REGS[o[1]]
            ops.append(('m', size, base, '%smm%d' % (o[6], o[2]) if o[0] == 'v' else
                        REGS[o[2]] if o[2] is not None else None, o[3],
                        0 if o[1] == 'rip' else o[4] & M64))
    if ins.target is not None:
        ops.append(ins.target)
    return (m,) + tuple(ops)


def avx_lines(rnd):
    """Every VEX form the decoder accepts, as raw bytes (so that objdump names each one): with the
    two-byte prefix where it can say the same, and the three-byte one with high registers."""
    from mcv.sse import TABLE, SHIFTS, MEM_ONLY, VEX, AVX
    pp = {'': 0, '66': 1, 'F3': 2, 'F2': 3}
    out = []

    def emit(mp, pfx, op, w, L, nds, modrms, imm):
        for modrm in modrms:
            tail = {0x44: [0x24, 0x08], 0x8E: [0x00, 0x10, 0x00, 0x00]}.get(modrm, [])  # [rsp+8], [rsi+0x1000]
            for v in ([0, 3, 9, 15] if nds else [0]):
                last = (~v & 15) << 3 | L << 2 | pp[pfx]
                heads = [[0xC4, rxb << 5 | mp, w << 7 | last] for rxb in (7, 3, 6, 5, 0)]
                if mp == 1 and not w:
                    heads += [[0xC5, 0x80 | last], [0xC5, last]]
                for head in heads:
                    out.append('.byte ' + ','.join('0x%02x' % b for b in head + [op, modrm] + tail + imm()))

    for (pfx, op), (m, form, size) in sorted(TABLE.items()):
        nds, l1 = VEX[(pfx, op)]
        for L in (0, 1) if l1 else (0,):
            regs = [0xC1, 0xFA] if (pfx, op) not in MEM_ONLY else []
            mems = [0x07, 0x44, 0x8E] if form != 'rxr' else []
            imm = lambda: [rnd.randrange(256)] if form == 'xxi' else [rnd.randrange(8)] if form == 'cmpi' else []
            for w in (0, 1) if form in ('xr', 'mr', 'rx') else (0,):
                if nds == 2:
                    emit(1, pfx, op, w, L, 1, regs, imm)
                    emit(1, pfx, op, w, L, 0, mems, imm)
                else:
                    emit(1, pfx, op, w, L, nds, regs + mems, imm)
    for (op, k) in sorted(SHIFTS):
        for L in (0, 1):
            emit(1, '66', op, 0, L, 1, [0xC0 | k << 3 | 3], lambda: [rnd.randrange(256)])
    for (mp, pfx, op, w), (m, form, nds, l0, l1) in sorted(AVX.items()):
        for L in (0, 1):
            if (l1 if L else l0) is None or form == 'xx0':  # (xx0: not a VEX form)
                continue
            if form == 'z':
                out.append('.byte 0xc5,0x%02x,0x77' % (0xF8 | L << 2))
                continue
            if form == 'vsib':  # destination 0 or 8, masks 3 and 9, every base and index, each displacement
                for rxb in range(8):
                    for modrm, tail in ((0x04, []), (0x44, [0x88]), (0x84, [0x78, 0x56, 0x34, 0x92])):
                        for v in (3, 9):
                            for k in range(0, 64):
                                idx = k >> 3 | (0 if rxb & 2 else 8)
                                if idx in (v, 0 if rxb & 4 else 8):  # (a register used twice: not an instruction)
                                    continue
                                more = [0x10, 0, 0, 0x80] if modrm == 4 and k & 7 == 5 else tail
                                head = [0xC4, rxb << 5 | mp, w << 7 | (~v & 15) << 3 | L << 2 | pp[pfx], op, modrm]
                                out.append('.byte ' + ','.join('0x%02x' % b for b in head + [rnd.randrange(4) << 6 | k] + more))
                continue
            imm = lambda: [rnd.randrange(256)] if form in ('xxi', 'mxi', 'ri', 'xri', 'rxi') else \
                [rnd.randrange(16) << 4] if form == 'xx4' else []
            emit(mp, pfx, op, w, L, nds, ([0xC1, 0xFA] if form not in ('xm', 'mxm') else []) + ([0x07, 0x44, 0x8E] if form != 'rxi' else []), imm)
    # SSE3, SSSE3 and SSE4.1 without VEX
    from mcv.sse import LEGACY
    for (mp, pfx, op, w), (m, form, nds, l0, l1) in sorted(LEGACY.items()):
        for rex in ([0x48], [0x4D]) if w else ([], [0x41], [0x44]):
            for modrm in ([0xC1, 0xFA] if form != 'xm' else []) + ([0x07, 0x44, 0x8E] if form != 'rxi' else []):
                tail = {0x44: [0x24, 0x08], 0x8E: [0x00, 0x10, 0x00, 0x00]}.get(modrm, [])
                imm = [rnd.randrange(256)] if form in ('xxi', 'ri', 'xri', 'rxi') else []
                esc = {1: [0x0F], 2: [0x0F, 0x38], 3: [0x0F, 0x3A]}[mp]
                out.append('.byte ' + ','.join('0x%02x' % b for b in [int(pfx, 16)] + rex + esc + [op, modrm] + tail + imm))
    return out


def objdump(elf):
    """{address: canonical instruction} for every instruction objdump prints."""
    out = subprocess.run(['objdump', '-d', '-z', '-M', 'intel', '--no-show-raw-insn', elf],
                         check=True, capture_output=True, text=True).stdout
    insns = {}
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\t(.+)$', line)
        if m and '(bad)' not in m.group(2):
            insns[int(m.group(1), 16)] = m.group(2)
    return insns


def bmi_lines(rnd):
    """BMI1, BMI2, movbe and crc32, between registers and with memory, at both widths."""
    out = []
    mems = ['[rdi]', '[rsp+8]', '[rbp+r12*4-64]', '[rip+0x100]', '[r13]', '[rax+rcx*8+0x1000]']
    for regs, ptr in ((['eax', 'ecx', 'ebx', 'esi', 'r8d', 'r13d', 'r15d', 'esp', 'ebp'], 'dword ptr '),
                      (['rax', 'rcx', 'rbx', 'rdi', 'r9', 'r12', 'r14', 'rsp', 'rbp'], 'qword ptr ')):
        r = lambda: rnd.choice(regs)
        for _ in range(12):
            for rm in (r(), ptr + rnd.choice(mems)):
                out += ['%s %s, %s, %s' % (m, r(), r(), rm) for m in ('andn', 'pdep', 'pext', 'mulx')]
                out += ['%s %s, %s, %s' % (m, r(), rm, r()) for m in ('bzhi', 'bextr', 'sarx', 'shlx', 'shrx')]
                out += ['%s %s, %s' % (m, r(), rm) for m in ('blsr', 'blsmsk', 'blsi')]
                out += ['rorx %s, %s, %d' % (r(), rm, rnd.randrange(256)), 'crc32 %s, %s' % (r(), rm)]
            m = ptr + rnd.choice(mems)
            out += ['movbe %s, %s' % (r(), m), 'movbe %s, %s' % (m, r()),
                    'crc32 %s, %s' % (r(), rnd.choice(['al', 'cl', 'sil', 'r9b', 'spl'] + ['byte ptr ' + x for x in mems]))]
    return out + ['crc32 eax, ah', 'crc32 ecx, bh']


def x87_lines():
    """Every x87 opcode with every second byte, as raw bytes: between registers, and with [rax], [rsi+8],
    [rsp+8], [rip+0x100] and [r13+0x1000]. (Not what objdump names differently: the ones nothing accepts.)"""
    from mcv.x86 import X87_MEM, X87_ROW, X87_ONE
    out = []
    for op in range(0xD8, 0xE0):
        for k in range(8):
            if X87_MEM[op][k]:
                for modrm, tail, rex in ((0, [], []), (0x46, [8], []), (0x44, [0x24, 8], []), (5, [0, 1, 0, 0], []),
                                         (0x85, [0, 0x10, 0, 0], [0x41]), (0x04, [0x88], [0x43])):
                    out.append('.byte ' + ','.join('0x%02x' % b for b in rex + [op, modrm | k << 3] + tail))
        out += ['.byte 0x%02x,0x%02x' % (op, m2) for m2 in range(0xC0, 0x100) if (op, m2) in X87_ONE or X87_ROW[op][m2 >> 3 & 7]]
    return out + ['.byte 0x9b', 'nop']


def sse_lines(rnd, mems):
    """Every SSE form the decoder accepts, between registers (REX ones too) and with memory."""
    from mcv.sse import TABLE, SHIFTS, MEM_ONLY
    ptr = {4: 'dword ptr', 8: 'qword ptr', 16: 'xmmword ptr'}
    x = lambda: rnd.choice(['xmm0', 'xmm3', 'xmm7', 'xmm8', 'xmm15'])
    g = lambda s: rnd.choice({4: ['eax', 'ecx', 'esi', 'r9d', 'r15d'], 8: ['rax', 'rdx', 'rbp', 'r8', 'r13']}[s])
    out = []
    for (pfx, op), (m, form, size) in sorted(TABLE.items()):
        for _ in range(3):
            mem = rnd.choice(mems)
            if form in ('xx', 'cmp'):
                if (pfx, op) not in MEM_ONLY:
                    out.append('%s %s, %s' % ({'movlps': 'movhlps', 'movhps': 'movlhps'}.get(m, m), x(), x()))
                out.append('%s %s, %s %s' % (m, x(), ptr[size], mem))
            elif form == 'mx':
                out.append('%s %s %s, %s' % (m, ptr[size], mem, x()))
            elif form == 'xxi':
                out += ['%s %s, %s, %d' % (m, x(), x(), rnd.randrange(256)), '%s %s, %s %s, 0x1b' % (m, x(), ptr[size], mem)]
            elif form in ('xr', 'mr'):
                for s in (4, 8):
                    n = 'movq' if m == 'movd' and s == 8 else m
                    a, b = (x(), g(s)) if form == 'xr' else (g(s), x())
                    out.append('%s %s, %s' % (n, a, b))
                    out.append('%s %s, %s %s' % (n, x(), ptr[s], mem) if form == 'xr' else '%s %s %s, %s' % (n, ptr[s], mem, x()))
            elif form == 'rx':
                for s in (4, 8):
                    out += ['%s %s, %s' % (m, g(s), x()), '%s %s, %s %s' % (m, g(s), ptr[size], mem)]
            elif form == 'rxr':
                out.append('%s %s, %s' % (m, g(4), x()))
            elif form == 'cmpi':
                k = rnd.randrange(8)
                out += ['%s %s, %s, %d' % (m, x(), x(), k), '%s %s, %s %s, %d' % (m, x(), ptr[size], mem, k)]
    for (op, k), m in sorted(SHIFTS.items()):
        out += ['%s %s, %d' % (m, x(), rnd.randrange(256)) for _ in range(3)]
    # The same opcodes as raw bytes, so that objdump, not the table, names what each one is.
    pfx_byte = {'': [], '66': [0x66], 'F3': [0xF3], 'F2': [0xF2]}
    for (pfx, op), (m, form, size) in sorted(TABLE.items()):
        for rex in ([], [0x41], [0x44]) + (([0x48], [0x4D]) if form in ('xr', 'mr', 'rx', 'rxr') else ()):
            for modrm in ([0xC1] if (pfx, op) not in MEM_ONLY else []) + ([0x07, 0x44, 0x8E] if form != 'rxr' else []):
                tail = {0x44: [0x24, 0x08], 0x8E: [0x00, 0x10, 0x00, 0x00]}.get(modrm, [])  # [rsp+8], [rsi+0x1000]
                imm = [rnd.randrange(256)] if form == 'xxi' else [rnd.randrange(8)] if form == 'cmpi' else []
                out.append('.byte ' + ','.join('0x%02x' % b for b in pfx_byte[pfx] + rex + [0x0F, op, modrm] + tail + imm))
    for (op, k) in sorted(SHIFTS):
        out.append('.byte 0x66,0x0f,0x%02x,0x%02x,0x05' % (op, 0xC0 | k << 3 | 3))
    return out


@unittest.skipUnless(have('objdump') and have('gcc'), 'needs gcc and objdump')
class DecoderTest(unittest.TestCase):
    def check_elf(self, elf, must_decode):
        ref, n = objdump(elf), 0
        for part in (p for fn in load_elf(elf).values() for p in fn.parts):
            base, code = part
            off = 0
            while off < len(code):
                addr = base + off
                try:
                    ins = decode(code, off, addr)
                except Unsupported:
                    self.assertFalse(must_decode, 'cannot decode %s at %x' % (ref.get(addr), addr))
                    break
                self.assertIn(addr, ref)
                self.assertEqual(canon_mine(ins), canon_objdump(ref[addr]), '%x: %s' % (addr, ref[addr]))
                off += ins.size
                n += 1
            else:
                self.assertEqual(off, len(code))
        return n

    def test_compiled_programs(self):
        for tag, cmd in configs().items():
            self.check_elf(build('good-' + tag, ['good.c'], cmd), must_decode=True)
        self.check_elf(bad_elf(), must_decode=False)
        self.check_elf(build('hist', ['hist.s'], ['gcc']), must_decode=False)
        self.check_elf(build('half', ['half.s'], ['gcc']), must_decode=True)
        self.check_elf(build('data', ['data.s'], ['gcc']), must_decode=True)
        self.check_elf(build('ptrs', ['ptrs.s'], ['gcc']), must_decode=True)
        self.check_elf(build('calls', ['calls.s'], ['gcc']), must_decode=True)
        self.check_elf(build('vec', ['vec.s'], ['gcc']), must_decode=True)
        self.check_elf(build('jt', ['jt.s'], ['gcc']), must_decode=True)
        self.check_elf(build('fields_s', ['fields.s'], ['gcc']), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('switch-' + tag, ['switch.c'], cmd), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('fp-' + tag, ['fp.c'], cmd, FP_BASE), must_decode=True)
            self.check_elf(build('ld-' + tag, ['ld.c'], cmd, FP_BASE), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('fnptr-' + tag, ['fnptr.c'], cmd), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('heap-' + tag, ['heap.c'], cmd), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('narrow-' + tag, ['narrow.c'], cmd), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('fields-' + tag, ['fields.c'], cmd), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('cold-' + tag, ['cold.c'], cmd), must_decode=True)
        self.check_elf(build('cold_s', ['cold.s'], ['gcc']), must_decode=True)
        for tag, cmd in configs().items():
            self.check_elf(build('clamp-' + tag, ['clamp.c'], cmd), must_decode=True)
        self.check_elf(build('clamp_s', ['clamp.s'], ['gcc']), must_decode=True)
        self.check_elf(build('reload_s', ['reload.s'], ['gcc']), must_decode=True)
        self.check_elf(build('bits_s', ['bits.s'], ['gcc']), must_decode=True)
        self.check_elf(build('str_s', ['str.s'], ['gcc']), must_decode=True)

    def test_generated_encodings(self):
        """Thousands of register/memory/immediate combinations, assembled by GNU as."""
        r64 = ['rax', 'rcx', 'rbx', 'rsp', 'rbp', 'rsi', 'r8', 'r12', 'r13', 'r15']
        sub = {8: lambda r: r,
               4: lambda r: r + 'd' if r[1].isdigit() else 'e' + r[1:],
               2: lambda r: r + 'w' if r[1].isdigit() else r[1:],
               1: lambda r: r + 'b' if r[1].isdigit() else
               {'rax': 'al', 'rcx': 'cl', 'rbx': 'bl', 'rsp': 'spl', 'rbp': 'bpl', 'rsi': 'sil'}[r]}
        ptr = {8: 'qword ptr', 4: 'dword ptr', 2: 'word ptr', 1: 'byte ptr'}
        mems = []
        for b in r64:
            mems += ['[%s]' % b, '[%s+8]' % b, '[%s-0x1234]' % b]
            for i in ('rcx', 'rbp', 'r9', 'r12', 'r13'):
                mems += ['[%s+%s*4]' % (b, i), '[%s+%s*8+0x40]' % (b, i), '[%s+%s]' % (b, i)]
        mems += ['[rdx*8+0x100]', '[r14*2-8]']
        rnd = random.Random(1)
        lines = ['.intel_syntax noprefix', '.text', '.globl f', '.type f, @function', 'f:']
        for s in (8, 4, 2, 1):
            for a in r64:
                for op in ('add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp', 'mov', 'test'):
                    b, m = rnd.choice(r64), rnd.choice(mems)
                    lines += ['%s %s, %s' % (op, sub[s](a), sub[s](b)),
                              '%s %s %s, %s' % (op, ptr[s], m, sub[s](a)),
                              '%s %s, 0x12' % (op, sub[s](a)),
                              '%s %s %s, -3' % (op, ptr[s], m)]
                    if op != 'test':
                        lines.append('%s %s, %s %s' % (op, sub[s](a), ptr[s], m))
                    if s > 1:
                        lines.append('%s %s, 0x1234' % (op, sub[s](a)))
                for op in ('inc', 'dec', 'neg', 'not', 'mul', 'imul', 'div', 'idiv'):
                    lines += ['%s %s' % (op, sub[s](a)), '%s %s %s' % (op, ptr[s], rnd.choice(mems))]
                for op in ('shl', 'shr', 'sar', 'rol', 'ror'):
                    lines += ['%s %s, 5' % (op, sub[s](a)), '%s %s, 1' % (op, sub[s](a)),
                              '%s %s, cl' % (op, sub[s](a)), '%s %s %s, 3' % (op, ptr[s], rnd.choice(mems))]
                if s > 1:
                    b, m = rnd.choice(r64), rnd.choice(mems)
                    lines += ['imul %s, %s' % (sub[s](a), sub[s](b)), 'imul %s, %s %s' % (sub[s](a), ptr[s], m),
                              'imul %s, %s, 7' % (sub[s](a), sub[s](b)), 'imul %s, %s, -0x1000' % (sub[s](a), sub[s](b)),
                              'movzx %s, %s' % (sub[s](a), sub[1](b)), 'movsx %s, %s' % (sub[s](a), sub[1](b)),
                              'movzx %s, byte ptr %s' % (sub[s](a), m), 'movsx %s, byte ptr %s' % (sub[s](a), m),
                              'lea %s, %s' % (sub[s](a), m)]
                    for cc in CC:
                        lines.append('cmov%s %s, %s' % (cc, sub[s](a), sub[s](b)))
                if s > 2:
                    lines += ['movzx %s, %s' % (sub[s](a), sub[2](rnd.choice(r64))),
                              'movsx %s, word ptr %s' % (sub[s](a), rnd.choice(mems))]
                    b, m = rnd.choice(r64), rnd.choice(mems)
                    lines.append('bswap %s' % sub[s](a))
                    for op in ('bsf', 'bsr', 'tzcnt', 'lzcnt', 'popcnt'):
                        lines += ['%s %s, %s' % (op, sub[s](a), sub[s](b)), '%s %s, %s %s' % (op, sub[s](a), ptr[s], m)]
                    for op in ('bts', 'btr', 'btc', 'bt'):
                        lines += ['%s %s, %s' % (op, sub[s](a), sub[s](b)), '%s %s, 5' % (op, sub[s](a)),
                                  '%s %s, 63' % (op, sub[s](a)), '%s %s %s, 9' % (op, ptr[s], m)]
                    for op in ('shld', 'shrd'):
                        lines += ['%s %s, %s, 7' % (op, sub[s](a), sub[s](b)), '%s %s, %s, cl' % (op, sub[s](a), sub[s](b)),
                                  '%s %s %s, %s, 33' % (op, ptr[s], m, sub[s](a)), '%s %s %s, %s, cl' % (op, ptr[s], m, sub[s](a))]
                b, m = rnd.choice(r64), rnd.choice(mems)
                for op in ('cmpxchg', 'xadd'):
                    lines += ['%s %s, %s' % (op, sub[s](a), sub[s](b)), '%s %s %s, %s' % (op, ptr[s], m, sub[s](a)),
                              'lock %s %s %s, %s' % (op, ptr[s], m, sub[s](a))]
                for op in ('add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'xchg'):
                    lines.append('lock %s %s %s, %s' % (op, ptr[s], m, sub[s](a)))
                for op in ('inc', 'dec', 'neg', 'not'):
                    lines.append('lock %s %s %s' % (op, ptr[s], m))
                if s > 2:
                    lines += ['lock %s %s %s, 3' % (op, ptr[s], m) for op in ('bts', 'btr', 'btc')]
                lines += ['xchg %s, %s' % (sub[s](a), sub[s](b)), 'xchg %s, %s' % (sub[s](b), sub[s](a)),
                          'xchg %s %s, %s' % (ptr[s], m, sub[s](a)), 'xchg %s, %s %s' % (sub[s](a), ptr[s], m)]
                if s > 1:
                    lines += ['xchg %s, %s' % (sub[s]('rax'), sub[s](a)), 'xchg %s, %s' % (sub[s](a), sub[s]('rax'))]
        for a in r64:
            lines += ['push %s' % a, 'pop %s' % a, 'movsxd %s, %s' % (a, sub[4](rnd.choice(r64))),
                      'movsxd %s, dword ptr %s' % (a, rnd.choice(mems)), 'movabs %s, 0x1122334455667788' % a,
                      'mov %s, -1' % a, 'call %s' % a, 'jmp %s' % a, 'push qword ptr %s' % rnd.choice(mems)]
            for cc in CC:
                lines += ['set%s %s' % (cc, sub[1](a)), 'set%s byte ptr %s' % (cc, rnd.choice(mems))]
        high, low = ['ah', 'ch', 'dh', 'bh'], ['al', 'cl', 'dl', 'bl']
        for h in high:  # high-byte registers: never together with a REX prefix
            for op in ('add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp', 'mov', 'test'):
                lines += ['%s %s, %s' % (op, h, rnd.choice(low + high)), '%s %s, %s' % (op, rnd.choice(low), h),
                          '%s %s, 0x7f' % (op, h), '%s byte ptr [rbx+rsi*2+4], %s' % (op, h)]
            lines += ['mov %s, byte ptr [rdi]' % h, 'movzx eax, %s' % h, 'movsx edx, %s' % h, 'movzx cx, %s' % h,
                      'inc %s' % h, 'neg %s' % h, 'not %s' % h, 'shl %s, 3' % h, 'shr %s, cl' % h, 'mul %s' % h,
                      'sete %s' % h]
        lines += ['rep stosb', 'rep stosw', 'rep stosd', 'rep stosq', 'rep movsb', 'rep movsw', 'rep movsd', 'rep movsq',
                  'stosb', 'stosw', 'stosd', 'stosq', 'movsb', 'movsw', 'movsd', 'movsq', 'lodsb', 'lodsw', 'lodsd', 'lodsq']
        for p in ('', 'repe ', 'repne '):
            lines += [p + x for x in ('cmpsb', 'cmpsw', 'cmpsd', 'cmpsq', 'scasb', 'scasw', 'scasd', 'scasq')]
        lines += ['cmc', 'clc', 'stc', 'xchg ah, bl', 'xchg cl, dh', 'xchg byte ptr [rdi], ch']
        for cc in CC:
            lines += ['j%s f' % cc, 'j%s 1f' % cc, '.skip 300, 0x90', '1:']
        for a in r64:  # bit tests, and indirect branches that need no endbr64 at their target
            lines += ['bt %s, %s' % (a, rnd.choice(r64)), 'bt %s, %s' % (sub[4](a), sub[4](rnd.choice(r64))),
                      'bt %s, %d' % (a, rnd.randrange(64)), 'notrack jmp %s' % a, 'notrack call %s' % a]
        lines += ['jmp f', 'jmp 2f', '2:', 'call f', 'cdqe', 'cwde', 'cqo', 'cdq', 'leave', 'ret', 'ud2', 'int3',
                  'endbr64', 'push 5', 'push 0x12345', 'nop', 'nop dword ptr [rax+rax]',
                  'lea rax, [rip+f]', 'mov eax, dword ptr [rip+f]', 'test al, 1', 'test eax, 0x100',
                  '.size f, .-f']
        lines[-1:-1] = sse_lines(rnd, mems) + avx_lines(rnd) + bmi_lines(rnd) + x87_lines()  # (inside f: before its .size)
        src = os.path.join(_dir.name, 'enc.s')
        with open(src, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        elf = os.path.join(_dir.name, 'enc.elf')
        subprocess.run(['gcc', '-nostdlib', '-static', '-Wl,-e,0', '-Wl,--build-id=none', '-o', elf, src], check=True)
        n = self.check_elf(elf, must_decode=True)
        self.assertGreater(n, 3000)

    def test_rejects_outside_subset(self):
        for code in (b'\x0f\x05', b'\x64\x48\x8b\x04\x25\0\0\0\0', b'\x67\x8b\x07',
                     b'\x0f\x6f\x07', b'\x66\x0f\x38\x18\xc1', b'\x0f\x38\x00\xc1', b'\x66\x48\x0f\x38\x00\xc1', b'\x66\x0f\x3a\x4c\xc1\x00', b'\x66\xf2\x0f\x58\xc1', b'\x0f\x13\xc1',
                     b'\x66\x0f\xd7\x07', b'\xf2\x48\x01\x07', b'\x0f\x77', b'\x48\x0f\x10\xc1',
                     b'\x66\x0f\xc2\xc1\x08', b'\x48\x0f\xa3\x07', b'\x48\x0f\xba\x07\x05', b'\x3e\x48\x8b\x07',
                     b'\xc5\xf9\x77', b'\xf4', b'\xcd\x80', b'\x48', b'\x48\x8b',
                     b'\x66' * 15 + b'\x90', b'\xc2\x08\x00', b'\x0f\x01\xd0', b'\x0f\xc7\x0f',
                     b'\xf0\x48\x01\xc8', b'\xf0\x48\x89\x07', b'\xf0\x48\x3b\x07', b'\xf0\x90',  # lock: add to a register, mov, cmp, nop
                     b'\xf2\xa4', b'\xf2\xaa', b'\xf3\xf2\xa6', b'\xf3\xac', b'\xf2\xac', b'\xfd', b'\xf0\xa6',  # repne movs, stos; both prefixes; rep lods; std; lock cmps
                     b'\x2e\xf3\xa4', b'\x67\xf3\xa4',
                     # VEX: after another prefix; vvvv where it names nothing; a scalar or a shift with what it
                     # cannot have (L, W, a predicate above 7, low bits in a register byte); a form that is
                     # memory only between registers, and the other way round; W on a move; a map that is not there
                     b'\x66\xc5\xf8\x10\x07', b'\x48\xc5\xf8\x10\x07', b'\xf0\xc5\xf8\x10\x07', b'\xc5\xf0\x10\x07',
                     b'\xc5\xf6\x58\xc1', b'\xc4\xe1\xf1\x71\xd0\x05', b'\xc5\xf0\xc2\xc1\x08',
                     b'\xc4\xe3\x71\x4c\xc2\x31', b'\xc4\xe2\x7d\x5a\xc1', b'\xc5\xf8\x13\xc1', b'\xc5\xf8\x50\x07', b'\xc4\xe2\x71\x10\xc2',
                     b'\xc4\xe1\xf8\x10\x07', b'\xc4\xe4\x78\x10\x07', b'\xc5\xf8\x71\xd0\x05'):                                                  # a segment or 32-bit addresses on a string
            with self.assertRaises(Unsupported, msg=code.hex()):
                decode(code, 0, 0)

    def test_never_crashes(self):
        rnd = random.Random(7)
        for _ in range(20000):
            code = bytes(rnd.randrange(256) for _ in range(16))
            try:
                ins = decode(code, 0, 0x1000)
                self.assertTrue(1 <= ins.size <= 15)
            except Unsupported:
                pass


# ------------------------------------------------------------------ domain

class DomainTest(unittest.TestCase):
    """Direct checks of the congruence reasoning that proofs about unrolled loops rest on."""

    def test_a_loop_exit_keeps_the_name_of_the_length(self):
        # (the analyzer, untrusted: past a loop by 16 over n - n mod 16, n is still named, and the counter goes)
        from mcv.analyzer import _solve
        from mcv.domain import Aff, Val, TOP, exact, add_fact
        from mcv.semantics import State
        n, m, k = (Aff.of(0, {x: 1}) for x in ('v2', 'mod16(v2)', 'v3'))
        f = k.scale(16) + 16 - n + m  # 16*k + 16 = n - n mod 16
        env = add_fact(add_fact({'v2': (16, 255), 'mod16(v2)': (1, 3), 'v3': (0, 1 << 62)}, f), -f)
        env = add_fact(env, k.scale(16) + m - 239)  # (what the counter's bound said)
        regs = [TOP] * 16
        regs[9], regs[14] = Val(None, exact(n)), Val(None, exact(k.scale(16) + 16))
        st = _solve(State(regs, {}, env), 0, ('v2', 'v3'))
        self.assertEqual(st.regs[9], Val(None, exact(n)))
        self.assertEqual(st.regs[14], Val(None, exact(n - m)))
        # and with the remainder known, by the larger multiple: n stays
        env = add_fact(add_fact({'v2': (16, 255), 'v3': (0, 1 << 62)}, k.scale(16) + 16 - n), n - k.scale(16) - 16)
        st = _solve(State(regs, {}, env), 0, ('v2', 'v3'))
        self.assertEqual(st.regs[9], Val(None, exact(n)))
        self.assertEqual(st.regs[14], Val(None, exact(n)))

    def test_divisible(self):
        from mcv.domain import Aff, divisible
        n = Aff.of(0, {'rsi': 1})
        self.assertTrue(divisible(Aff(6), 2, {}))
        self.assertFalse(divisible(Aff(7), 2, {}))
        self.assertTrue(divisible(n.scale(4) + 8, 4, {}))
        self.assertFalse(divisible(n.scale(4) + 6, 4, {}))
        self.assertFalse(divisible(n, 2, {}))                    # parity of n unknown
        self.assertTrue(divisible(n, 2, {'rsi%': (2, 0)}))
        self.assertFalse(divisible(n, 2, {'rsi%': (2, 1)}))
        self.assertTrue(divisible(n + 1, 2, {'rsi%': (2, 1)}))
        self.assertTrue(divisible(n.scale(8) + 8, 16, {'rsi%': (2, 1)}))
        self.assertFalse(divisible(n.scale(8), 16, {'rsi%': (2, 1)}))
        self.assertFalse(divisible(n, 4, {'rsi%': (2, 0)}))      # even does not mean multiple of 4

    def test_constrain_mod(self):
        from mcv.domain import constrain_mod
        env = constrain_mod({'rsi': (1, 10)}, 'rsi', 2, 0)
        self.assertEqual(env, {'rsi': (2, 10), 'rsi%': (2, 0)})  # end points move onto even values
        self.assertEqual(constrain_mod({'rsi': (1, 10)}, 'rsi', 2, 1)['rsi'], (1, 9))
        self.assertIsNone(constrain_mod({'rsi': (3, 3)}, 'rsi', 2, 0))
        self.assertIs(constrain_mod(env, 'rsi', 2, 0), env)
        self.assertEqual(constrain_mod(env, 'rsi', 4, 2)['rsi%'], (4, 2))
        self.assertIsNone(constrain_mod(env, 'rsi', 4, 1))       # odd contradicts even

    def test_quotients(self):
        """div8(rsi+3) names (rsi + 3) / 8 rounded down: its names, its values, and what is concluded of it."""
        from mcv.domain import Aff, Symbols, leq, amin, amax, parse_aff, divided, loop_syms, add_fact
        syms = Symbols(REGS, ('v0',))
        for good in ('div8(rsi)', 'div4(rsi+3)', 'div4(-rdi+rsi)', 'div2(-mod2(div8(rdi))+rsi)', 'mod4(3*div4(rdi))'):
            self.assertIn(good, syms)
        for bad in ('div3(rsi)', 'div8(rsi+8)', 'div8(rsi-1)', 'div4(rdi+4*rsi)', 'div8(5)', 'div08(rsi)', 'div1(rsi)', 'div8(x)',
                    'div8(rsi)x', 'div8589934592(rsi)', 'div8(rdi+rsi', 'div8(' * 60 + 'rsi' + ')' * 60):
            self.assertNotIn(bad, syms)
        self.assertEqual(loop_syms('div4(rsi+v0)'), {'v0'})
        rnd = random.Random(8)

        def value(e, m):  # (worked out here from the names, not by the code under test)
            total = e.c
            for x, k in e.t:
                if x not in m:
                    n, inner = re.fullmatch(r'...(\d+)\((.*)\)', x).groups()
                    v = value(parse_aff(inner, syms), m)
                    m[x] = v // int(n) if x.startswith('div') else v % int(n)
                total += k * m[x]
            return total
        true = claimed = 0
        for _ in range(300):
            hi = rnd.choice((7, 12, 20))
            env = {'rsi': (rnd.randrange(-5, 4), hi), 'rdi': (0, 9)}
            m = rnd.choice((2, 4, 8))
            e = Aff.of(rnd.randrange(-9, 9), {'rsi': rnd.choice((1, 1, 2, 4, -1)), 'rdi': rnd.choice((0, 0, 1, -1, 4))})
            q, r = divided(e, m), parse_aff('mod%d(rsi)' % m, syms)
            d = q.scale(rnd.choice((m, m, 1, -m, 2 * m))) + e.scale(rnd.choice((-1, 0, 1))) + r.scale(rnd.choice((0, 0, 1))) + rnd.randrange(-9, 9)
            f = q + Aff.of(rnd.randrange(-6, 3), {'rdi': rnd.choice((0, -1))})
            if rnd.random() < 0.5:
                env = add_fact(env, f)
            points = [p for p in ({'rsi': a, 'rdi': b} for a in range(env['rsi'][0], hi + 1) for b in range(10))
                      if all(value(g, dict(p)) <= 0 for g in env.get('<=', ()))]
            for p in points:
                self.assertEqual(value(q, dict(p)), value(e, dict(p)) // m, (e, m, p))
                sub = {'rsi': Aff.of(p['rsi'], {'v0': m})}  # (another multiple of m more: as many more in the quotient)
                self.assertEqual(value(q.subst(sub), {'v0': 3, **p}), (value(e, {**p, 'rsi': p['rsi'] + 3 * m})) // m)
            most = max((value(d, dict(p)) for p in points), default=0)
            true += most <= 0
            if leq(d, Aff(0), env):
                claimed += 1
                self.assertLessEqual(most, 0, (d, env))
            if points and '<=' not in env:
                self.assertTrue(amin(q, env) <= min(value(q, dict(p)) for p in points) and
                                max(value(q, dict(p)) for p in points) <= amax(q, env), (q, env))
        self.assertGreater(claimed, true // 2)  # (and it is not for want of claiming anything)

    def test_derived_symbols(self):
        """mod8(rsi+3) names (rsi + 3) mod 8; the expression inside may be any affine one."""
        from mcv.domain import Aff, Symbols, residue, leq, amax, parse_aff, vconst, Val, exact
        from mcv.semantics import and_symbolic
        syms = Symbols(REGS)
        for good in ('rsi', 'mod8(rsi)', 'mod4(rsi+3)', 'mod2(r12+1)', 'mod4294967296(rdi+5)', 'mod8(7*rdi)',
                     'mod8(7*mod8(7*rdi)+rsi)', 'mod16(15*mod8(7*mod8(7*rdi)+rsi)+15*mod8(7*rdi)+rsi)'):
            self.assertIn(good, syms)
        for bad in ('mod3(rsi)', 'mod8(rsi+8)', 'mod08(rsi)', 'mod8(rsi+03)', 'mod8(x)', 'mod1(rsi)', 'mod8(rsi', 'mod8()',
                    'mod8(5)', 'mod8(-rdi)', 'mod8(rsi+rdi)', 'mod8(rsi)x', 'mod8589934592(rsi)', 'mod8(stack)', 'rsi_8_0',
                    'mod8(' * 60 + 'rsi' + ')' * 60):
            self.assertNotIn(bad, syms)
        n, q, p = (parse_aff(x, syms) for x in ('rsi', 'mod8(rsi)', 'mod4(rsi+3)'))
        self.assertEqual(amax(q, {}), 7)
        self.assertEqual(residue(n - q, 8, {}), 0)               # n - n mod 8 is a multiple of 8
        self.assertEqual(residue(n - q + 3, 8, {}), 3)
        self.assertIsNone(residue(n, 8, {}))
        self.assertIsNone(residue(n - q, 16, {}))
        self.assertEqual(residue(n - p, 4, {}), 1)               # p = (n + 3) mod 4, so n - p == -3 == 1
        self.assertIsNone(residue(n.scale(2) - q, 8, {}))
        env = {'rsi': (8, 1000)}
        self.assertTrue(leq(Aff(0), n - q + (-8), env))          # n >= 8 gives n - n mod 8 >= 8
        self.assertFalse(leq(Aff(0), n - q + (-9), env))
        self.assertFalse(leq(Aff(0), n - q + (-8), {'rsi': (7, 1000)}))
        self.assertTrue(leq(q, n, {'rsi': (1, 7)}))              # n mod 8 <= n for small positive n
        self.assertFalse(leq(q, n, {'rsi': (-1, 7)}))
        self.assertTrue(leq(Aff(8), n.scale(8) - q.scale(8), env))
        self.assertFalse(leq(Aff(8), n.scale(8) - p.scale(8) + (-32), {'rsi': (2, 4)}))
        # a remainder, from the range the path gives a remainder of the same thing by a multiple
        one = lambda k: Aff(k)
        for big, small in ((16, 4), (16, 8), (8, 2), (32, 4)):
            qb, qs = parse_aff('mod%d(rsi)' % big, syms), parse_aff('mod%d(rsi)' % small, syms)
            for lo in range(big):
                for hi in range(lo, big):
                    env = {'mod%d(rsi)' % big: (lo, hi)}
                    seen = {v % small for v in range(lo, hi + 1)}
                    for k in range(small):  # what is claimed of the smaller one is true of every number in the range
                        if leq(one(k), qs, env):
                            self.assertGreaterEqual(min(seen), k, (big, small, lo, hi))
                        if leq(qs, one(k), env):
                            self.assertLessEqual(max(seen), k, (big, small, lo, hi))
                    if lo // small == hi // small:  # ... and is all there is to know where the range settles it
                        self.assertTrue(leq(one(lo % small), qs, env) and leq(qs, one(hi % small), env))
                        self.assertTrue(leq(qb, qs + lo // small * small, env) and leq(qs + lo // small * small, qb, env))
                    else:
                        self.assertFalse(leq(one(1), qs, env), (big, small, lo, hi))
        self.assertFalse(leq(Aff(1), p, {'mod16(rsi)': (1, 3)}))
        # a remainder of an expression with large coefficients is the congruent one with small ones, where
        # the facts put that one in [0, m): (n + 3*i + 3) mod 4 is n - i - 1 if 0 <= n - i - 1 <= 3
        from mcv.domain import add_fact, dsym
        rem, near = Aff.of(0, {dsym(parse_aff('rsi+3*rdx+3', syms), 4): 1}), parse_aff('rsi-rdx-1', syms)
        inside = add_fact(add_fact({}, Aff(1) - near), near - Aff(3))     # 1 <= n - i - 1 <= 3
        self.assertTrue(leq(rem, near, inside) and leq(near, rem, inside))
        self.assertTrue(leq(Aff(1), rem, inside))
        self.assertFalse(leq(Aff(2), rem, inside))
        wider = add_fact(add_fact({}, Aff(1) - near), near - Aff(4))      # ... <= 4: it may be 4, the remainder 0
        self.assertFalse(leq(Aff(1), rem, wider))
        self.assertFalse(leq(near, rem, wider))
        below = add_fact(add_fact({}, Aff(-1) - near), near - Aff(3))     # -1 <= ...: it may be -1, the remainder 3
        self.assertFalse(leq(rem, near, below))
        for count in range(0, 12):  # (and it is so: for every n and i with n - i - 1 in 0..3)
            for done in range(0, 12):
                if 0 <= count - done - 1 <= 3:
                    self.assertEqual((count + 3 * done + 3) % 4, count - done - 1)  # (n + 3) mod 4 is another matter
        self.assertTrue(leq(Aff(1), parse_aff('mod4(rsi+1)', syms), {'mod16(rsi+5)': (1, 3)}))
        v = Val(None, exact(n + (-1)))
        self.assertEqual(and_symbolic(v, vconst(3), 4, {}), Val(None, exact(p)))
        self.assertEqual(and_symbolic(v, vconst(-4), 8, {}), Val(None, exact(n + (-1) - p)))
        self.assertIsNone(and_symbolic(v, vconst(-4), 4, {}))    # 32-bit: needs v to fit, unknown here
        self.assertIsNone(and_symbolic(v, vconst(5), 8, {}))
        self.assertEqual(and_symbolic(Val(None, exact(n.scale(2))), vconst(7), 8, {}),
                         Val(None, exact(parse_aff('mod8(2*rsi)', syms))))
        self.assertIsNone(and_symbolic(vconst(12), vconst(7), 8, {}))
        self.assertIsNone(and_symbolic(Val('rdi', exact(n)), vconst(7), 8, {}))

    def test_inequality_facts(self):
        """Path facts of the form `expression <= 0`, and what leq may conclude from them."""
        from mcv.domain import Aff, Symbols, parse_aff, leq, add_fact, residue, constrain_le0
        syms = Symbols(REGS)
        n, i = parse_aff('rsi', syms), parse_aff('rdx', syms)
        a = parse_aff('mod8(7*rdi)', syms)                       # (-rdi) mod 8
        d1 = parse_aff('mod8(7*mod8(7*rdi)+rsi)', syms)          # (n - a) mod 8
        r10 = n - a - d1                                         # n - a rounded down to a multiple of 8
        e16 = 'mod16(15*mod8(7*mod8(7*rdi)+rsi)+15*mod8(7*rdi)+rsi)'
        self.assertIn(e16, syms)
        base = {'rsi': (1, 10 ** 9)}
        self.assertFalse(leq(i, n, base))
        env = add_fact(base, i - n)                              # i <= n
        self.assertTrue(leq(i, n, env))
        self.assertTrue(leq(i.scale(8), n.scale(8), env))
        self.assertFalse(leq(i + 1, n, env))
        self.assertFalse(leq(n, i, env))
        self.assertIs(add_fact(env, i - n), env)                 # already there
        self.assertIs(add_fact(env, Aff(-1)), env)               # trivially true: not stored
        self.assertEqual(constrain_le0(i - n, base), env)        # a two-symbol constraint becomes a fact
        self.assertIsNone(constrain_le0(Aff(1), base))
        many = base
        for k in range(10):
            many = add_fact(many, i.scale(k + 2) - n)
        self.assertEqual(len(many['<=']), 8)                     # bounded
        # a new fact is rounded onto its residue class: n - n mod 8 >= 1 means >= 8
        q = parse_aff('mod8(rsi)', syms)
        self.assertEqual(add_fact(base, Aff(1) - n + q)['<='], (Aff(8) - n + q,))
        # the GCC -O3 fill proof: with n >= a + 8 the rounded remainder is positive ...
        env = add_fact(base, a + 8 - n)
        self.assertTrue(leq(Aff(1), r10, env))
        self.assertTrue(leq(Aff(8), r10, env))                   # ... hence at least 8
        self.assertFalse(leq(Aff(9), r10, env))
        self.assertFalse(leq(Aff(1), r10, base))
        # ... and at least 16 once bit 3 is known clear, 8 (mod 16) once it is known set
        self.assertTrue(leq(Aff(16), r10, dict(env, **{e16: (0, 0)})))
        self.assertFalse(leq(Aff(16), r10, dict(env, **{e16: (8, 8)})))
        self.assertFalse(leq(Aff(16), r10, env))
        self.assertEqual(residue(r10, 16, {e16: (8, 8)}), 8)
        self.assertEqual(residue(r10, 16, {e16: (0, 0)}), 0)
        self.assertIsNone(residue(r10, 16, {}))
        self.assertEqual(residue(n.scale(3), 8, {'rsi%': (8, 3)}), 1)   # 3 * 3 mod 8
        self.assertEqual(residue(parse_aff('3*mod8(rsi)+1', syms), 16, {'mod8(rsi)': (5, 5)}), 0)   # a known remainder, scaled
        self.assertEqual(residue(n.scale(3) + i.scale(8) + 2, 8, {'rsi%': (16, 5)}), 1)
        self.assertEqual(residue(r10, 8, {}), 0)
        self.assertEqual(residue(n - parse_aff(e16, syms) - a - d1, 16, {}), 0)   # terms that only cancel together

    def test_bit_tests(self):
        from mcv.domain import Aff, Symbols, parse_aff, Val, exact, vconst, leq
        from mcv.semantics import bit_test, refine_bits
        syms = Symbols(REGS)
        n = parse_aff('rsi', syms)
        item = bit_test(Val(None, exact(n)), vconst(8), 1)
        self.assertEqual(item[:3], ('bits', 'mod16(rsi)', 8))
        env = {'rsi': (0, 1000)}
        clear, set_ = refine_bits(env, item, True), refine_bits(env, item, False)
        self.assertEqual(clear['mod16(rsi)'], (0, 7))
        self.assertEqual(set_['mod16(rsi)'], (8, 15))
        self.assertTrue(leq(Aff(8), n, set_))                    # n >= 0 and bit 3 set: n >= 8
        self.assertFalse(leq(Aff(9), n, set_))
        self.assertFalse(leq(Aff(1), n, clear))
        self.assertNotIn('<=', refine_bits({'rsi': (-5, 1000)}, item, False))   # sign unknown: no bound on n
        self.assertIsNone(refine_bits({'rsi': (0, 1000), 'mod16(rsi)': (0, 7)}, item, False))
        r = n - parse_aff('mod8(rsi)', syms)                     # a multiple of 8: its low four bits are 0 or 8
        item = bit_test(Val(None, exact(r)), vconst(8), 8)
        self.assertEqual(refine_bits(env, item, False)[item[1]], (8, 8))
        self.assertEqual(refine_bits(env, item, True)[item[1]], (0, 0))
        self.assertIsNone(bit_test(vconst(12), vconst(8), 8))
        self.assertIsNone(bit_test(Val(None, exact(n)), vconst(256), 8))
        self.assertIsNone(bit_test(Val('rdi', exact(n)), vconst(8), 8))

    def test_a_value_known_by_its_range_has_a_name(self):
        """A register that defines a loop symbol need not be known exactly: the symbol is whatever it holds, of which
        the state says no more than it says of the register."""
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, iv, exact, TOP, FULL
        from mcv.semantics import initial_state, entails
        n, v = Aff.of(0, {'rsi': 1}), Aff.of(0, {'v0': 1})
        contract = Contract('f', {'args': {'rsi': {'int': [5, 100]}, 'rdi': {'ptr': 'rsi'}}})

        def ask(have, want, lo, hi, facts=(), copy=None, also=None):
            s, i = initial_state(contract), initial_state(contract)
            s.regs[0], i.regs[0] = have, want
            if also is not None:
                s.regs[1], i.regs[1] = also, want
            if copy:
                s.copies = {0: 0, 1: 0}
            i.env = dict(i.env, v0=(lo, hi), **({'<=': tuple(facts)} if facts else {}))
            return entails(s, i, {'v0': 0}) is None
        num, some = Val(None, exact(v)), Val(None, iv(Aff(2), n - 1))
        self.assertTrue(ask(some, num, 2, 99, [v - n + 1]))
        self.assertFalse(ask(some, num, 3, 99))
        self.assertFalse(ask(some, num, 2, 98))
        self.assertFalse(ask(some, num, 2, 99, [v - n + 2]))
        self.assertFalse(ask(some, num, 2, 99, [n - v]))
        self.assertFalse(ask(some, Val(None, exact(v.scale(2))), 1, 50))        # (nothing says that it is even)
        self.assertTrue(ask(some, Val(None, exact(v + 1)), 1, 98))
        self.assertTrue(ask(TOP, num, *FULL))
        self.assertFalse(ask(TOP, num, 0, FULL[1]))
        self.assertFalse(ask(TOP, num, FULL[0], FULL[1] - 1))
        self.assertFalse(ask(Val(None, iv(Aff(2), None)), num, 2, FULL[1]))     # (2 or more as a word: perhaps -1 as a number)
        self.assertFalse(ask(some, Val('rdi', exact(v)), 2, 99))                # a number is no pointer, nor the other way round
        self.assertTrue(ask(Val('rdi', iv(Aff(0), n)), Val('rdi', exact(v)), 0, 100, [v - n]))
        self.assertFalse(ask(Val('rdi', iv(Aff(0), n)), num, 0, 100))
        self.assertTrue(ask(some, num, 2, 99, copy=True, also=some))            # two registers that hold the same word
        self.assertFalse(ask(some, num, 2, 99, also=some))                      # and two that may not
        self.assertFalse(ask(some, num, 2, 99, copy=True, also=Val('rdi', some.iv)))
        near = Val(None, iv(n - 3, n))                                           # (ends that are not numbers: the range is
        self.assertTrue(ask(near, num, 2, 100, [n - 3 - v, v - n]))               #  from the least of the one to the most of the other)
        self.assertFalse(ask(near, num, 3, 100))
        self.assertFalse(ask(near, num, 2, 99))

    def test_what_leq_says_holds_of_numbers(self):
        """Random questions about quotients, remainders and facts: where the answer is yes, no numbers say otherwise."""
        from mcv.domain import Aff, leq, derived, quotient, low_bits, divided
        rnd, yes = random.Random(5), 0
        for _ in range(4000):
            m = rnd.choice((2, 4, 8))
            x, y, z = (Aff.of(0, {r: 1}) for r in ('rsi', 'rdx', 'rcx'))
            e = rnd.choice((x, x + 1, x + y, x - y))
            q, r = divided(e, m), low_bits(e, m)
            terms = [x, y, z, q, Aff.of(0, {r: 1})]
            mix = lambda n: sum((t.scale(rnd.choice((-8, -4, -2, -1, 1, 2, 4, 8))) for t in rnd.sample(terms, n)), Aff(rnd.randint(-9, 9)))
            env = {r: (0, rnd.choice((3, 12, 30))) for r in ('rsi', 'rdx', 'rcx')}
            facts = tuple(mix(rnd.choice((2, 2, 3))) for _ in range(rnd.randint(0, 3)))
            k = rnd.choice((1, 2, 4, -1, -2, -4))
            d = mix(rnd.randint(1, 4)) if rnd.random() < .6 else q.scale(k * m) + Aff.of(rnd.randint(-2, 2), {r: k}) - e.scale(k) + mix(1)
            if rnd.random() < .5 and facts:
                d = d + facts[0].scale(rnd.choice((1, 2)))
            if rnd.random() < .2:  # (so many that the search by long chains runs out)
                facts += tuple(mix(3) - 40 for _ in range(9))
            if facts:
                env['<='] = facts
            if not leq(d, Aff(0), env):
                continue
            yes += 1
            for _ in range(60):
                at = {r: rnd.randint(*env[r]) for r in ('rsi', 'rdx', 'rcx')}

                def value(f):
                    return f.c + sum(k * (at[s] if s in at else value(derived(s)[0]) % derived(s)[1] if derived(s) else
                                          value(quotient(s)[0]) // quotient(s)[1]) for s, k in f.t)
                if all(value(f) <= 0 for f in facts):
                    self.assertLessEqual(value(d), 0, (d, env, at))
        self.assertGreater(yes, 500)

    def test_remainders_of_related_numbers(self):
        """e mod m + (-e-1) mod m is m - 1, and (a + b) mod m is at most a mod m + b for b not negative: where leq
        says yes of such remainders, no numbers say otherwise, and some answers are yes only through them."""
        from mcv.domain import Aff, leq, derived, dsym
        n, i = Aff.of(0, {'rsi': 1}), Aff.of(0, {'rdx': 1})
        r = lambda e, m: Aff.of(0, {dsym(e, m): 1})
        env = {'rsi': (-10 ** 6, 10 ** 6), 'rdx': (0, 3)}
        self.assertTrue(leq(r(n, 16) + r(n.scale(15) + 15, 16), Aff(15), env))     # 15 - n mod 16 is (-n - 1) mod 16
        self.assertTrue(leq(Aff(15), r(n, 16) + r(-n - 1, 16), env))
        self.assertFalse(leq(r(n, 16) + r(-n - 1, 16), Aff(14), env))
        self.assertFalse(leq(r(n, 16) + r(-n, 16), Aff(14), env))                  # (-n mod 16 is 0 with n mod 16)
        self.assertTrue(leq(r(n + i.scale(4), 16), r(n, 16) + i.scale(4), env))     # (n + 4i) mod 16 <= n mod 16 + 4i
        self.assertFalse(leq(r(n + i.scale(4), 16), r(n, 16) + i.scale(4) - 1, env))
        self.assertFalse(leq(r(n - i.scale(4), 16), r(n, 16) - i.scale(4), env))   # (b negative: it wraps)
        self.assertFalse(leq(r(n + i.scale(4), 16), r(n, 16) + i.scale(4), dict(env, rdx=(-3, 3))))
        # the store into a ring that clang checks so: (~head mod 4096) >= (k - 1) mod 4096, and k <= 4096 at most
        k = Aff.of(0, {'rcx': 1})
        ring = {'rsi': (-10 ** 6, 10 ** 6), 'rcx': (32, 4096), 'rdx': (0, 1 << 40),
                '<=': (r(k + 4095, 4096) - r(n.scale(4095) + 4095, 4096), i.scale(32) + 32 - k)}
        self.assertTrue(leq(r(n + i.scale(32), 4096) + 32, Aff(4096), ring))
        self.assertFalse(leq(r(n + i.scale(32), 4096) + 33, Aff(4096), ring))
        rnd, yes = random.Random(7), 0
        for _ in range(3000):
            m = rnd.choice((4, 8, 16))
            e = rnd.choice((n, n + 1, n - i, n.scale(3) + 2))
            terms = [n, i, r(e, m), r(-e - 1, m), r(e + i, m), r(e + i.scale(rnd.choice((1, 2, -1))), m)]
            mix = lambda c: sum((t.scale(rnd.choice((-2, -1, 1, 2))) for t in rnd.sample(terms, c)), Aff(rnd.randint(-m, m)))
            env = {'rsi': (-20, 20), 'rdx': rnd.choice(((0, 5), (-3, 3), (-1, 4), (0, 0)))}
            facts = tuple(mix(2) for _ in range(rnd.randint(0, 2)))
            if facts:
                env['<='] = facts
            d = mix(rnd.randint(1, 3))
            if not leq(d, Aff(0), env):
                continue
            yes += 1
            for a in range(*env['rsi']):
                for b in range(env['rdx'][0], env['rdx'][1] + 1):
                    at = {'rsi': a, 'rdx': b}

                    def value(f):
                        return f.c + sum(k * (at[s] if s in at else value(derived(s)[0]) % derived(s)[1]) for s, k in f.t)
                    if all(value(f) <= 0 for f in facts):
                        self.assertLessEqual(value(d), 0, (d, env, at))
        self.assertGreater(yes, 300)

    def test_two_facts_combine(self):
        """leq may combine facts, each scaled by a positive factor, and never with the wrong sign."""
        from mcv.domain import Aff, Symbols, parse_aff, leq, add_fact
        syms = Symbols(REGS)
        n, i, j, k = (parse_aff(r, syms) for r in ('rsi', 'rdx', 'rcx', 'r8'))
        base = {r: (0, 10 ** 9) for r in ('rsi', 'rdx', 'rcx', 'r8')}
        env = add_fact(add_fact(base, i - j + 1), j - n)         # i < j, j <= n
        self.assertTrue(leq(i + 1, n, env))
        self.assertFalse(leq(i + 2, n, env))
        self.assertFalse(leq(n, i, env))
        self.assertFalse(leq(j, i, env))
        self.assertFalse(leq(i + 1, n, add_fact(base, i - j + 1)))   # either fact alone is not enough
        self.assertFalse(leq(i + 1, n, add_fact(base, j - n)))
        self.assertFalse(leq(i + 1, n, add_fact(add_fact(base, i - j + 1), n - j)))   # j >= n instead
        self.assertTrue(leq(i.scale(8) + 8, n.scale(8), env))    # after dividing by the common factor
        self.assertFalse(leq(i.scale(8) + 9, n.scale(8), env))
        twice = add_fact(base, i - n + 1)                        # i < n, used twice: 2i + 2 <= 2n
        self.assertTrue(leq(i.scale(2) + 2 - j, n.scale(2) - j, twice))
        self.assertTrue(leq(i.scale(2) + 2, n.scale(2) + j, twice))
        self.assertFalse(leq(i.scale(2) + 3, n.scale(2) + j, twice))
        three = add_fact(add_fact(add_fact(base, i - j + 1), j - k + 1), k - n)   # i < j < k <= n
        self.assertTrue(leq(i + 2, k, three))
        self.assertTrue(leq(j + 1, n, three))
        self.assertTrue(leq(i + 2, n, three))                    # all three
        self.assertFalse(leq(i + 3, n, three))
        self.assertFalse(leq(n, i + 2, three))
        m = parse_aff('r9', syms)
        four = add_fact(dict(three, r9=(0, 10 ** 9)), n - m + 5)     # ... and n + 5 <= m
        self.assertTrue(leq(i + 7, m, four))
        self.assertFalse(leq(i + 8, m, four))
        scaled = add_fact(add_fact(base, i.scale(3) - j), j.scale(2) - n.scale(5))   # 3i <= j, 2j <= 5n
        self.assertTrue(leq(i.scale(6), n.scale(5), scaled))     # twice the first plus three times the second
        self.assertFalse(leq(i.scale(6) + 1, n.scale(5), scaled))
        self.assertFalse(leq(i.scale(7), n.scale(5), scaled))
        self.assertFalse(leq(n.scale(5), i.scale(6), scaled))
        # a remainder is at most its (non-negative) number, and equal to it below the modulus
        q4 = parse_aff('mod4(rsi)', syms)
        self.assertTrue(leq(q4, n, {'rsi': (0, 100)}))
        self.assertFalse(leq(q4, n, {'rsi': (-5, 100)}))
        self.assertFalse(leq(n, q4, {'rsi': (0, 100)}))
        self.assertFalse(leq(n, q4, {'rsi': (0, 4)}))
        self.assertTrue(leq(n, q4, {'rsi': (0, 3)}))
        self.assertFalse(leq(n, q4, {'rsi': (-1, 7)}))
        self.assertTrue(leq(i + q4, n, add_fact({'rsi': (0, 100), 'rdx': (0, 100)}, i)))          # i <= 0
        self.assertFalse(leq(i + q4, n, add_fact({'rsi': (-1, 100), 'rdx': (0, 100)}, i)))
        self.assertTrue(leq(i + 1, n, add_fact({'rsi': (0, 100), 'rdx': (0, 100)}, i + 1 - q4)))  # i < n mod 4
        self.assertFalse(leq(i + 2, n, add_fact({'rsi': (0, 100), 'rdx': (0, 100)}, i + 1 - q4)))
        # a new fact over integers is tightened: 8i + 1 <= 8n means i + 1 <= n
        self.assertEqual(add_fact(base, i.scale(8) - n.scale(8) + 1)['<='], (i - n + 1,))
        self.assertEqual(add_fact(base, i.scale(8) - n.scale(8) - 1)['<='], (i - n,))
        self.assertEqual(add_fact(base, i.scale(8) - n.scale(8) + 8)['<='], (i - n + 1,))

    def test_leq_against_brute_force(self):
        """Whatever leq accepts must hold for every valuation that satisfies the ranges and facts."""
        from itertools import product
        from mcv.domain import Aff, leq, add_fact
        rnd = random.Random(7)
        names = ('rsi', 'rdx', 'rcx')
        accepted = with_two = 0
        for _ in range(8000):
            env = {}
            for s in names:
                lo = rnd.randint(-3, 3)
                env[s] = (lo, lo + rnd.randint(0, 5))
            aff = lambda: Aff.of(rnd.randint(-4, 4), {s: rnd.randint(-2, 2) for s in names})
            facts = tuple(aff() for _ in range(rnd.randint(0, 4)))
            if facts:
                env['<='] = facts
            a, b = aff(), aff()
            val = lambda e, v: e.c + sum(k * v[s] for s, k in e.t)
            worlds = [v for v in (dict(zip(names, xs)) for xs in product(*(range(env[s][0], env[s][1] + 1)
                                                                             for s in names)))
                      if all(val(f, v) <= 0 for f in facts)]
            if leq(a, b, env):
                accepted += 1
                for v in worlds:
                    self.assertLessEqual(val(a, v), val(b, v), (a, b, env, v))
                one = [dict(env, **{'<=': (f,)}) for f in facts] + [{s: env[s] for s in names}]
                with_two += not any(leq(a, b, e) for e in one)
            if facts:                                            # add_fact may only store what is true
                stored = {s: env[s] for s in names}
                for f in facts:
                    stored = add_fact(stored, f)
                for g in stored.get('<=', ()):
                    for v in worlds:
                        self.assertLessEqual(val(g, v), 0, (facts, g, v))
        self.assertGreater(accepted, 600)
        self.assertGreater(with_two, 20)                         # the two-fact path really is exercised

    def test_low_half_of_an_address(self):
        """A count less the low half of an address, added to the address again: the count, in 32 bits.
        low32(low32(-p) + p + i) is i, where i is in range; nothing follows where p does not cancel."""
        from mcv.domain import Aff, Val, exact, iv, rng, dsym, add_fact
        from mcv.semantics import fit, narrow
        W = 1 << 32
        var = lambda x, k=1: Aff(0, ((x, k),))
        neg = var(dsym(var('rdi', W - 1), W))                  # low32(-p), as the verifier names it
        n, tail = var(dsym(var('rsi'), W)), var(dsym(var('rsi'), 32))
        env = {'v0': (0, 100)}
        wide = Val(None, rng(0, W - 1))
        self.assertEqual(fit(Val('rdi', exact(neg + var('v0') + Aff(1))), 4, env), Val(None, exact(var('v0') + Aff(1))))
        self.assertEqual(fit(Val('rdi', exact(neg + var('v0') + Aff(1))), 2, env), Val(None, exact(var('v0') + Aff(1))))
        self.assertEqual(fit(Val('rdi', exact(neg + var('v0') + Aff(1))), 4, {'v0': (0, W)}), wide)     # may be 2**32
        self.assertEqual(fit(Val('rdi', exact(neg + var('v0') + Aff(-1))), 4, env), wide)              # may be -1
        self.assertEqual(fit(Val('rdi', exact(neg.scale(2) + var('v0'))), 4, env), wide)               # -2p + p
        self.assertEqual(fit(Val('rdi', exact(var('v0'))), 4, env), wide)                              # p alone
        self.assertEqual(fit(Val('rsi', exact(neg + var('v0'))), 4, env), wide)                        # another region
        self.assertEqual(fit(Val('*node', exact(neg + var('v0'))), 4, env), wide)                      # no one address
        self.assertEqual(fit(Val('rdi', rng(0, 8)), 4, env), wide)                                     # not exact
        self.assertEqual(fit(Val('rdi', iv(neg, neg + Aff(8), 1)), 4, env), wide)                      # ... the start cancels
        odd = var(dsym(var('rdi', W - 1), 3 << 31))            # a remainder modulo something 2**32 does not divide
        self.assertEqual(fit(Val('rdi', exact(odd + var('v0'))), 4, env), wide)
        half = var(dsym(var('rdi', W - 1), 1 << 16))           # ... or modulo 2**16: the low 16 bits only
        self.assertEqual(fit(Val('rdi', exact(half + var('v0'))), 4, env), wide)
        self.assertEqual(fit(Val('rdi', exact(half + var('v0'))), 2, env), Val(None, exact(var('v0'))))  # (which do cancel)
        self.assertEqual(fit(Val('rdi', exact(half + var('v0'))), 2, {'v0': (0, 1 << 16)}), Val(None, rng(0, 65535)))
        # other remainders stay as they are: n - n mod 32 + i + 1, in range by the facts and not by the ranges
        facts = add_fact({n.t[0][0]: (1, W - 1), tail.t[0][0]: (1, 31), 'v0': (0, (1 << 63) - 1)}, var('v0') - tail + Aff(1))
        e = n - tail + var('v0') + Aff(1)
        self.assertEqual(fit(Val('rdi', exact(neg + e)), 4, facts), Val(None, exact(e)))
        self.assertEqual(fit(Val('rdi', exact(neg + e)), 4, {k: v for k, v in facts.items() if k != '<='}), wide)
        # and a comparison reads such a value as it is: the whole register, unsigned
        self.assertEqual(narrow(Val(None, exact(e)), 4, facts), (Val(None, exact(e)), True))
        got, whole = narrow(Val(None, exact(e)), 4, {k: v for k, v in facts.items() if k != '<='})
        self.assertFalse(whole)
        self.assertNotEqual(got, Val(None, exact(e)))
        for p in (0, 1, W - 1, W, 0x7fff12345678, (1 << 47) - 1):  # (and it is so)
            for i in (0, 1, 31, W - 1):
                self.assertEqual((((-p) % W) + p + i) % W, i)
                self.assertEqual((((-p) % (1 << 16)) + p + i) % (1 << 16), i % (1 << 16))

    def test_low_bits_through_a_known_remainder(self):
        """(rsi+1) mod 2**32 is mod4294967296(rsi) + 1, if that cannot reach 2**32; else it wraps."""
        from mcv.domain import Symbols, parse_aff, Val, exact, LOOP_SYMS, low_bits
        from mcv.semantics import fit, sext
        P = lambda x: parse_aff(x, Symbols(REGS, LOOP_SYMS))
        num = lambda x: Val(None, exact(P(x)))
        W, U = 1 << 32, 'mod4294967296(rsi)'
        self.assertEqual(fit(num('rsi+1'), 4, {U: (0, W - 2)}), num(U + '+1'))
        self.assertEqual(fit(num('rsi+1'), 4, {U: (0, W - 1)}), num(low_bits(P('rsi+1'), W)))
        self.assertEqual(fit(num('rsi-1'), 4, {U: (1, 9)}), num(U + '-1'))
        self.assertEqual(fit(num('rsi-1'), 4, {U: (0, 9)}), num(low_bits(P('rsi-1'), W)))
        S = 'mod4294967296(rsi+2147483648)'  # read as signed: (rsi+1) sign-extended is S - 2**31 + 1 below 2**31 - 1
        self.assertEqual(sext(num('rsi+1'), 4, {S: (0, W - 2)}), num(S + '-2147483647'))

    def test_remainders_entailed_and_ordered(self):
        """n mod 4 is n where 0 <= n < 4, and e mod 4 <= e mod 16; neither for anything else."""
        from mcv.domain import Symbols, parse_aff, leq, iv, iv_entails, Aff, LOOP_SYMS
        from mcv.semantics import State, entails
        from mcv.domain import TOP
        P = lambda x: parse_aff(x, Symbols(REGS, LOOP_SYMS))
        s = lambda env: State([TOP] * 16, {}, env)
        self.assertIsNone(entails(s({'rsi': (1, 3)}), s({'mod4(rsi)': (1, 3)})))
        self.assertIsNotNone(entails(s({'rsi': (1, 4)}), s({'mod4(rsi)': (1, 3)})))  # (4 mod 4 is 0)
        self.assertIsNotNone(entails(s({'rsi': (1, 4)}), s({'mod4(rsi)': (1, 4)})))
        self.assertIsNone(entails(s({'rsi': (5, 5)}), s({'mod4(rsi)': (1, 1)})))
        self.assertTrue(leq(P('mod4(rsi)'), P('mod16(rsi)'), {}))
        self.assertTrue(leq(P('mod4(rsi)'), P('mod16(rsi+8)'), {}))     # (the same modulo 4)
        self.assertFalse(leq(P('mod4(rsi)'), P('mod16(rdx)'), {}))
        self.assertFalse(leq(P('mod4(rsi+1)'), P('mod16(rsi)'), {}))
        # an interval known to hold one value satisfies a stride as that value would, no more
        n = {'rsi': (3, 3)}
        self.assertTrue(iv_entails(iv(P('rsi-3'), Aff(0)), iv(Aff(0), Aff(8), 4, Aff(0)), n))
        self.assertFalse(iv_entails(iv(P('rsi-3'), Aff(1)), iv(Aff(0), Aff(8), 4, Aff(0)), n))

    def test_residue_through_a_known_remainder(self):
        """rsi + 1 mod 8 is unknown, unless the path knows rsi mod 8: then it is that plus 1."""
        from mcv.domain import residue, Symbols, parse_aff, LOOP_SYMS
        P = lambda x: parse_aff(x, Symbols(REGS, LOOP_SYMS))
        self.assertIsNone(residue(P('rsi+1'), 8, {}))
        self.assertEqual(residue(P('rsi+1'), 8, {'mod8(rsi)': (3, 3)}), 4)
        self.assertEqual(residue(P('5-rsi'), 8, {'mod8(rsi)': (3, 3)}), 2)
        self.assertEqual(residue(P('rsi+1'), 4, {'mod8(rsi)': (7, 7)}), 0)
        self.assertEqual(residue(P('rsi'), 2, {'rsi': (1, 1)}), 1)          # a symbol the path pins down
        self.assertEqual(residue(P('3*rsi+rdx'), 4, {'rsi': (3, 3), 'rdx': (5, 9)}), None)
        self.assertEqual(residue(P('3*rsi+rdx'), 4, {'rsi': (3, 3), 'rdx': (6, 6)}), 3)

    def test_congruences_survive_truncation(self):
        """What is known of a value modulo a power of two: kept when it is cut to 8 or 32 bits,
        used when it is masked, and never taken for more than it is."""
        from mcv.domain import Aff, Symbols, parse_aff, Val, TOP, exact, iv, is_top, val_entails, divisible, leq, LOOP_SYMS, low_bits
        from mcv.semantics import fit, and_symbolic
        P = lambda x: parse_aff(x, Symbols(REGS, LOOP_SYMS))
        num = lambda x: Val(None, exact(P(x)))
        env = {'rsi': (1, 1000), 'rdx': (0, 1000), '<=': (P('rdx-rsi+1'),)}       # rdx < rsi
        W = 1 << 32
        # ~i in 32 bits is not -i-1, but it is that modulo 2**32: the remainder, by name ...
        low = fit(num('-rdx-1'), 4, env)
        self.assertEqual(low, num(low_bits(P('-rdx-1'), W)))
        # ... so adding n and cutting again gives n-i-1 itself, which is in range
        self.assertEqual(fit(Val(None, exact(low.iv.lo + P('rsi'))), 4, env), num('rsi-rdx-1'))
        self.assertEqual(fit(Val(None, iv(P('rsi'), P('rsi') + (W - 1), W, P('rsi-rdx-1'))), 4, env), num('rsi-rdx-1'))
        # never taken for the value itself when that may be negative: only for its remainder
        rem = lambda x: num(low_bits(P(x), W))
        self.assertEqual(fit(Val(None, iv(P('rsi'), P('rsi') + (W - 1), W, P('rsi-rdx-2'))), 4, env), rem('rsi-rdx-2'))  # may be -1
        self.assertEqual(fit(num('rsi-5'), 4, env), rem('rsi-5'))                  # negative for small rsi
        self.assertEqual(fit(num('rsi-5'), 4, {'rsi': (5, 1000)}), num('rsi-5'))
        self.assertEqual(fit(num('rsi+%d' % W), 4, env), num('rsi'))               # the same low 32 bits
        # a byte of a value known modulo 4 is still known modulo 4, not modulo 256
        four = Val(None, iv(None, None, 4, P('rsi+3*v0+3')))
        self.assertEqual(fit(four, 1, env), Val(None, iv(Aff(0), Aff(255), 4, P('rsi+3*v0+3'))))
        self.assertEqual(fit(Val(None, iv(None, None, 3, P('rsi'))), 1, env), Val(None, iv(Aff(0), Aff(255))))
        self.assertEqual(fit(Val('rdi', exact(P('rsi'))), 1, env), Val(None, iv(Aff(0), Aff(255))))   # a pointer: unknown
        # masking: the low bits are those of the anchor, if the stride covers the mask
        self.assertEqual(and_symbolic(four, num('3'), 4, env), num('mod4(rsi+3*v0+3)'))
        self.assertEqual(and_symbolic(four, num('1'), 4, env), num('mod2(rsi+v0+1)'))
        self.assertIsNone(and_symbolic(four, num('7'), 4, env))                    # asks for a bit that is not known
        self.assertIsNone(and_symbolic(Val(None, iv(None, None, 2, P('rsi'))), num('3'), 4, env))
        self.assertIsNone(and_symbolic(four, num('-4'), 4, env))
        # a value without bounds but with a congruence is a claim like any other
        self.assertFalse(is_top(four))
        self.assertTrue(is_top(TOP))
        self.assertFalse(val_entails(num('rsi'), four, env))
        self.assertFalse(val_entails(TOP, four, env))
        self.assertFalse(val_entails(num('3'), Val(None, iv(None, None, 4, Aff(0))), {}))
        self.assertTrue(val_entails(num('8'), Val(None, iv(None, None, 4, Aff(0))), {}))
        self.assertTrue(val_entails(num('mod4(rsi+3*v0+3)+4*rdx'), four, env))
        self.assertTrue(val_entails(num('mod4(rsi+3*v0)+3'), Val(None, iv(None, None, 4, P('rsi+3*v0+3'))), env))
        self.assertFalse(val_entails(num('mod4(rsi+3*v0)+2'), Val(None, iv(None, None, 4, P('rsi+3*v0+3'))), env))
        # divisibility may rest on facts that pin an expression to zero
        same = {'rsi': (0, 9), 'rdx': (0, 9), '<=': (P('rsi-rdx'), P('rdx-rsi'))}
        self.assertTrue(divisible(P('rsi-rdx'), 4, same))
        self.assertFalse(divisible(P('rsi-rdx+1'), 4, same))
        self.assertFalse(divisible(P('rsi-rdx'), 4, {'rsi': (0, 9), 'rdx': (0, 9), '<=': (P('rsi-rdx'),)}))
        self.assertFalse(divisible(P('rsi-rdx'), 4, {'rsi': (0, 9), 'rdx': (0, 9)}))
        # a remainder met half way through a chain of facts still rounds: with i < r <= n - 1 - v, r = (n-1-v) mod 4
        chain = {'rsi': (1, 1000), 'v0': (0, 1000), 'rdx': (0, 1000),
                 '<=': (P('rdx+1-mod4(rsi+3*v0+3)'), P('v0+2-rsi'))}
        self.assertTrue(leq(P('v0+rdx+2'), P('rsi'), chain))
        self.assertFalse(leq(P('v0+rdx+3'), P('rsi'), chain))
        self.assertFalse(leq(P('v0+rdx+2'), P('rsi'), dict(chain, **{'<=': chain['<='][:1]})))

    def test_loop_symbol_entailment(self):
        """An invariant may speak about a loop symbol; what it then demands of an incoming state."""
        from mcv.domain import Aff, Symbols, parse_aff, Val, TOP, exact, iv, LOOP_SYMS
        from mcv.semantics import State, entails
        syms = Symbols(REGS, LOOP_SYMS)
        self.assertIn('v0', syms)
        self.assertNotIn('v4', syms)
        self.assertIn('mod8(v0)', syms)                          # also inside a remainder
        self.assertIn('mod8(rsi+v0)', syms)
        self.assertNotIn('mod8(v4)', syms)
        self.assertNotIn('mod8(v0)', Symbols(REGS))
        self.assertNotIn('v0', Symbols(REGS))
        P = lambda x: parse_aff(x, syms)
        num = lambda x: Val(None, exact(P(x)))
        ptr = lambda x: Val('rdi', exact(P(x)))

        def st(env, **regs):
            r = [TOP] * 16
            for n, v in regs.items():
                r[REGS.index(n)] = v
            return State(r, {}, env)
        env = {'rsi': (1, 100)}
        rax, rdi = REGS.index('rax'), REGS.index('rdi')
        # i = v0, j = n - v0, p = base + 8*v0, with 0 <= v0 < n
        inv = st({'rsi': (1, 100), 'v0': (0, 100), '<=': (P('v0-rsi+1'),)},
                 rax=num('v0'), rcx=num('rsi-v0'), rdi=ptr('8*v0'))
        d = {'v0': rax}
        self.assertIsNone(entails(st(env, rax=num('0'), rcx=num('rsi'), rdi=ptr('0')), inv, d))
        self.assertIsNone(entails(st(env, rax=num('rsi-1'), rcx=num('1'), rdi=ptr('8*rsi-8')), inv, d))
        self.assertEqual(entails(st(env, rax=num('0'), rcx=num('rsi-1'), rdi=ptr('0')), inv, d), 'rcx')
        self.assertEqual(entails(st(env, rax=num('0'), rcx=num('rsi'), rdi=ptr('8')), inv, d), 'rdi')
        self.assertEqual(entails(st({'rsi': (5, 100)}, rax=num('2'), rcx=num('rsi-2'), rdi=ptr('8')), inv, d), 'rdi')
        self.assertEqual(entails(st(env, rax=num('rsi'), rcx=num('0'), rdi=ptr('8*rsi')), inv, d),
                         'an inequality fact')                   # v0 = n is one too many
        self.assertEqual(entails(st(env, rax=num('-1'), rcx=num('rsi+1'), rdi=ptr('-8')), inv, d), 'range of v0')
        blurred = st(env, rax=Val(None, iv(P('0'), P('0'), 1)), rcx=num('rsi'), rdi=ptr('0'))
        blurred.regs[rax] = Val(None, iv(P('0'), P('5')))
        self.assertEqual(entails(blurred, inv, d), 'an inequality fact')  # (some number up to 5, and n may be less)
        self.assertIsNotNone(entails(st(env, rax=num('0'), rcx=num('rsi'), rdi=ptr('0')), inv))   # no definition
        # round the loop: the state reached from the invariant itself
        again = dict(inv.env)
        step = dict(rax=num('v0+1'), rcx=num('rsi-v0-1'), rdi=ptr('8*v0+8'))
        self.assertEqual(entails(st(again, **step), inv, d), 'an inequality fact')   # nothing says v0 + 1 < n
        again['<='] = (P('v0-rsi+2'),)
        self.assertIsNone(entails(st(again, **step), inv, d))
        self.assertEqual(entails(st(again, **dict(step, rcx=num('rsi-v0'))), inv, d), 'rcx')
        self.assertEqual(entails(st(again, **dict(step, rdi=ptr('8*v0+16'))), inv, d), 'rdi')
        self.assertEqual(entails(st(again, **dict(step, rdi=Val(None, exact(P('8*v0+8'))))), inv, d), 'rdi')
        # the defining register may hold a multiple of the symbol, also a negative one
        inv4 = st({'rsi': (1, 100), 'v0': (0, 50)}, rax=num('rsi-4*v0'), rcx=num('v0'))
        self.assertIsNone(entails(st(env, rax=num('rsi-12'), rcx=num('3')), inv4, d))
        self.assertEqual(entails(st(env, rax=num('rsi-12'), rcx=num('-3')), inv4, d), 'rcx')
        self.assertEqual(entails(st(env, rax=num('rsi+12'), rcx=num('-3')), inv4, d), 'range of v0')
        self.assertEqual(entails(st(env, rax=num('rsi-240'), rcx=num('60')), inv4, d), 'range of v0')
        self.assertIsNone(entails(st(env, rax=num('rsi-200'), rcx=num('50')), inv4, d))
        self.assertEqual(entails(st(env, rax=num('rsi-10'), rcx=num('3')), inv4, d), 'the definition of a loop symbol')
        self.assertEqual(entails(st(env, rax=num('2*rsi-12'), rcx=num('3')), inv4, d), 'the definition of a loop symbol')
        # a symbol whose value the incoming path knows counts as that value
        invm = st({'rsi': (1, 100), 'v0': (0, 50)}, rax=num('mod2(rsi)+2*v0'), rcx=num('v0'))
        self.assertIsNone(entails(st({'rsi': (1, 100), 'mod2(rsi)': (1, 1)}, rax=num('5'), rcx=num('2')), invm, d))
        self.assertIsNotNone(entails(st({'rsi': (1, 100), 'mod2(rsi)': (0, 1)}, rax=num('5'), rcx=num('2')), invm, d))
        self.assertIsNotNone(entails(st({'rsi': (1, 100), 'mod2(rsi)': (0, 0)}, rax=num('5'), rcx=num('2')), invm, d))
        self.assertIsNotNone(entails(st({'rsi': (1, 100), 'mod2(rsi)': (1, 1)}, rax=num('5'), rcx=num('3')), invm, d))
        # a pointer can define a symbol only against a pointer into the same region
        invp = st({'v0': (0, 50)}, rdi=ptr('v0'), rcx=num('v0'))
        self.assertIsNone(entails(st(env, rdi=ptr('7'), rcx=num('7')), invp, {'v0': rdi}))
        self.assertIsNotNone(entails(st(env, rdi=num('7'), rcx=num('7')), invp, {'v0': rdi}))
        self.assertIsNotNone(entails(st(env, rdi=Val('rsi', exact(P('7'))), rcx=num('7')), invp, {'v0': rdi}))
        # one definition may rest on another symbol, whose own definition is then used first
        tri = st({'v0': (0, 50), 'v1': (0, 50), '<=': (P('v1-v0'),)}, rax=num('v0'), rdx=num('v0-v1+1'), rcx=num('v1'))
        two = {'v1': REGS.index('rdx'), 'v0': rax}
        self.assertIsNone(entails(st(env, rax=num('5'), rdx=num('6'), rcx=num('0')), tri, two))
        self.assertIsNone(entails(st(env, rax=num('5'), rdx=num('1'), rcx=num('5')), tri, two))
        self.assertIsNone(entails(st({'rsi': (3, 40)}, rax=num('rsi'), rdx=num('rsi-1'), rcx=num('2')), tri, two))
        self.assertEqual(entails(st(env, rax=num('rsi'), rdx=num('rsi-1'), rcx=num('2')), tri, two), 'range of v0')
        self.assertEqual(entails(st(env, rax=num('5'), rdx=num('1'), rcx=num('4')), tri, two), 'rcx')
        self.assertEqual(entails(st(env, rax=num('5'), rdx=num('0'), rcx=num('6')), tri, two), 'an inequality fact')
        self.assertEqual(entails(st(env, rax=num('5'), rdx=num('7'), rcx=num('-1')), tri, two), 'range of v1')
        self.assertEqual(entails(st(env, rax=num('5'), rdx=num('1'), rcx=num('5')), tri, {'v1': REGS.index('rdx')}),
                         'the definition of a loop symbol')      # v0 is left without one
        ring = st({}, rax=num('v0+v1'), rdx=num('v0-v1'))        # each would need the other first
        self.assertEqual(entails(st(env, rax=num('4'), rdx=num('2')), ring, two), 'the definition of a loop symbol')
        # the names in the incoming state are its own: v0 there is not v0 here
        self.assertIsNone(entails(st({'v0': (0, 9), 'v1': (0, 9), '<=': (P('v1-v0'),)},
                                     rax=num('v0+1'), rdx=num('v0-v1+1'), rcx=num('v1+1')), tri, two))
        self.assertEqual(entails(st({'v0': (0, 9), 'v1': (0, 9)},
                                    rax=num('v0+1'), rdx=num('v0-v1+1'), rcx=num('v1+1')), tri, two), 'an inequality fact')
        # a remainder of a loop symbol follows the symbol: mod4(v0) becomes the remainder of what v0 is
        self.assertEqual(P('mod4(v0+1)+v0').subst({'v0': P('v0+1')}), P('mod4(v0+2)+v0+1'))
        self.assertEqual(P('3*mod4(v0+1)+v0').subst({'v0': P('6')}), P('15'))
        self.assertEqual(P('mod4(v0+1)').subst({'v0': P('rsi-1')}), P('mod4(rsi)'))
        self.assertEqual(P('mod4(v0+1)').subst({'v0': P('4*rsi+2')}), P('3'))
        self.assertEqual(P('mod4(rsi+1)+v0').subst({'v0': P('2')}), P('mod4(rsi+1)+2'))
        rem = st({'v0': (0, 50), 'mod4(v0)': (1, 3)}, rax=num('v0'), rcx=num('v0-mod4(v0)'))
        self.assertIsNone(entails(st(env, rax=num('6'), rcx=num('4')), rem, d))
        self.assertEqual(entails(st(env, rax=num('6'), rcx=num('6')), rem, d), 'rcx')
        self.assertEqual(entails(st(env, rax=num('8'), rcx=num('8')), rem, d), 'range of mod4(v0)')
        self.assertIsNone(entails(st({'rsi': (1, 40), 'mod4(rsi)': (2, 3)}, rax=num('rsi'), rcx=num('rsi-mod4(rsi)')), rem, d))
        self.assertEqual(entails(st({'rsi': (1, 40)}, rax=num('rsi'), rcx=num('rsi-mod4(rsi)')), rem, d),
                         'range of mod4(rsi)')
        self.assertEqual(entails(st({'rsi': (1, 40), 'mod4(rsi)': (2, 3)}, rax=num('rsi'), rcx=num('rsi')), rem, d), 'rcx')
        self.assertEqual(entails(st({'rsi': (1, 40), 'mod4(rsi)': (2, 3)}, rax=num('rsi+1'), rcx=num('rsi+1-mod4(rsi+1)')),
                         rem, d), 'range of mod4(rsi+1)')        # what is known is about rsi, not rsi + 1
        self.assertIsNotNone(entails(st(env, rax=num('6'), rcx=num('4')), rem, {}))     # no definition
        # two symbols cannot share a defining register; an unbounded symbol still has the default range
        inv2 = st({}, rax=num('v0+v1'))
        self.assertIsNotNone(entails(st(env, rax=num('3')), inv2, {'v0': rax, 'v1': rax}))
        # stack slots of the invariant are instantiated like registers
        slot = st({'v0': (0, 50)}, rax=num('v0'))
        slot.stack[-8] = (8, num('v0+1'))
        have = st(env, rax=num('3'))
        have.stack[-8] = (8, num('4'))
        self.assertIsNone(entails(have, slot, d))
        have.stack[-8] = (8, num('5'))
        self.assertEqual(entails(have, slot, d), 'stack slot -8')
        # only loop symbols can be defined, and only by registers
        from mcv.verifier import state_from_json
        from mcv.contract import Contract
        from mcv.semantics import Ctx
        cx = Ctx(Contract('f', {'args': {'rsi': {'int': [0, 9]}}}), {})
        state_from_json({'regs': {'rax': [None, 'v0', 'v0', 0]}, 'def': {'v0': 'rax'}}, cx)
        for wrong in ({'regs': {'rax': [None, 'rsi', 'rsi', 0]}, 'def': {'rsi': 'rax'}},
                      {'regs': {'rax': [None, 'v0', 'v0', 0]}, 'def': {'v0': 'rax', 'rsi': 'rax'}},
                      {'regs': {'rax': [None, 'v0', 'v0', 0]}, 'def': {'v0': 'v0'}},
                      {'regs': {'rax': [None, 'v0', 'v0', 0]}},
                      {'regs': {'rax': [None, 0, 'v0', 1]}},
                      {'regs': {}, 'env': {'v0': [0, 1]}},
                      {'regs': {}, 'env': {'<=': ['v0-1']}},
                      {'regs': {}, 'stack': {'-8': [8, [None, 'v1', 'v1', 0]]}, 'def': {'v0': 'rax'}}):
            with self.assertRaises(ValueError, msg=wrong):
                state_from_json(wrong, cx)
        free = st({}, rax=num('v0'))
        self.assertIsNone(entails(st(env, rax=num('rsi')), free, d))
        self.assertIsNone(entails(st(env, rax=num('rbx')), free, d))
        self.assertEqual(entails(st(env, rax=num('2*rbx')), free, d), 'range of v0')

    def test_relational_hull_and_pointer_difference(self):
        from mcv.domain import Aff, Symbols, parse_aff, Val, exact, vconst, vsub, add_fact
        from mcv.semantics import hull
        syms = Symbols(REGS)
        n, i = parse_aff('rsi', syms), parse_aff('rdx', syms)
        base = {'rsi': (1, 10 ** 9), 'rdx': (0, 2 * 10 ** 9)}
        lt, ge = add_fact(base, i - n + 2), add_fact(base, n - 1 - i)   # i < n - 1  /  i >= n - 1
        lo = Val(None, exact(i))
        hi = Val(None, exact(n + (-1)))
        self.assertEqual(hull(lo, hi, lt, ge).iv.hi, n + (-1))   # min(i, n-1): at most n-1
        self.assertEqual(hull(hi, lo, ge, lt).iv.hi, n + (-1))
        self.assertEqual(hull(hi, lo, lt, ge).iv.lo, n + (-1))   # max(i, n-1): at least n-1 ...
        self.assertNotEqual(hull(hi, lo, lt, ge).iv.hi, n + (-1))   # ... and not at most
        self.assertEqual(hull(vconst(3), vconst(9), {}, {}).iv[:2], (Aff(3), Aff(9)))
        p = Val('rdi', exact(Aff(4)))
        self.assertEqual(vsub(vconst(0), p), Val(None, exact(parse_aff('-rdi-4', syms))))
        self.assertEqual(vsub(vconst(0), Val('stack', exact(Aff(-8)))), Val(None, exact(parse_aff('-rsp+8', syms))))

    def test_expression_parser_is_total(self):
        """Certificate text is untrusted: any string either parses or raises ValueError."""
        from mcv.domain import Symbols, parse_aff
        syms, rnd = Symbols(REGS), random.Random(9)
        alphabet = ['rsi', 'rdi', 'mod8(', 'mod16(', 'mod3(', ')', '+', '-', '*', '7', '8', '0', ' ', 'x', '(', '%', '<=']
        parsed = 0
        for _ in range(20000):
            text = ''.join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 12)))
            try:
                e = parse_aff(text, syms)
                parsed += 1
                self.assertEqual(parse_aff(repr(e), syms), e)    # printing and re-reading is stable
            except ValueError:
                pass
        self.assertGreater(parsed, 500)
        for bad in ('rsi rdi', '2**rsi', '*rsi', 'rsi*2', '2*', '--rsi', 'rsi+', '(rsi)', '1e3', 'rsi/2', '0x10', '2*3'):
            with self.assertRaises(ValueError, msg=bad):
                parse_aff(bad, syms)

    def test_strided_entailment_and_exclusion(self):
        from mcv.domain import Aff, iv, exact, iv_entails
        from mcv.semantics import _exclude
        n = Aff.of(0, {'rsi': 1})
        even, odd = {'rsi': (2, 100), 'rsi%': (2, 0)}, {'rsi': (3, 99), 'rsi%': (2, 1)}
        inv = iv(Aff(0), n + (-2), 2, n)                         # offset in [0, n-2], same parity as n
        self.assertTrue(iv_entails(exact(Aff(0)), inv, even))
        self.assertFalse(iv_entails(exact(Aff(0)), inv, odd))
        self.assertTrue(iv_entails(exact(Aff(1)), inv, odd))
        self.assertFalse(iv_entails(exact(Aff(0)), inv, {'rsi': (2, 100)}))
        self.assertFalse(iv_entails(iv(Aff(0), n + (-2)), inv, even))   # no stride known
        after = iv(Aff(2), n, 2, n)                              # after "add 2": n is a member
        self.assertEqual(_exclude(after, n, even).hi, n + (-2))
        wrong = iv(Aff(2), n, 2, n + 1)                          # n is not a member: nothing to exclude
        self.assertEqual(_exclude(wrong, n, even), wrong)
        self.assertEqual(_exclude(iv(Aff(1), Aff(9), 2, Aff(1)), Aff(9), {}).hi, Aff(7))
        self.assertEqual(_exclude(iv(Aff(1), Aff(8), 2, Aff(1)), Aff(8), {}).hi, Aff(8))


# ------------------------------------------------------------------ verification

@unittest.skipUnless(have('gcc'), 'needs gcc')
class GoodTest(unittest.TestCase):
    def test_safe_code_is_verified(self):
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('good-' + tag, ['good.c'], cmd), 'good.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))  # as read from disk
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertGreater(total, 0)

    def test_two_variable_loops_are_verified(self):
        """rel.c: loops whose safety rests on how two variables move together."""
        total = with_symbols = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('rel-' + tag, ['rel.c'], cmd), 'rel.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                total += 1
                with_symbols += any('def' in p for p in cert['functions'][name]['points'].values())
        self.assertGreater(total, 5)
        self.assertGreater(with_symbols, total // 2)

    def test_nested_loops_are_verified(self):
        """nest.c: loops inside loops. Enclosing and inner loop each get a symbol where needed."""
        total = nested = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('nest-' + tag, ['nest.c'], cmd), 'nest.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
                    nested += any(len(c.get('def', ())) > 1 for p in cert['functions'][name]['points'].values()
                                  for c in (p if isinstance(p, list) else [p]))
        self.assertGreater(total, 7)
        self.assertGreater(nested, total // 3)                   # points that speak about two loops at once

    def test_early_exits_are_verified(self):
        """search.c: loops that end early, plain and vectorized."""
        for tag, cmd in configs().items():
            for extra in ([], ['-march=x86-64-v2'], ['-march=x86-64-v3']):
                contracts, funcs, callees = load(build('search-%s%s' % (tag, ''.join(extra)), ['search.c'], cmd + extra, FP_BASE), 'search.json')
                cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
                for name, why in verify_all(contracts, funcs, callees, cert, out=None).items():
                    if name.startswith('bad_'):
                        self.assertIn('outside region', (why or 'accepted').replace('unbounded offset', 'outside region'), (tag, extra, name))
                    else:
                        self.assertIsNone(why, '%s%s/%s: %s' % (tag, extra, name, why))

    def test_related_counters_are_verified(self):
        """relate.c: loops with several counters, and indices that come from a division."""
        for tag, cmd in configs().items():
            contracts, funcs, callees, cert = related(tag, cmd)
            for name, why in verify_all(contracts, funcs, callees, cert, out=None).items():
                if name.startswith('bad_'):
                    self.assertRegex(why or 'accepted', 'outside region|unbounded offset|may violate the callee', (tag, name))
                else:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))

    def test_tails_of_vectorized_loops_are_verified(self):
        """tails.c and the filters and the merge of relate.c, vectorized: a loop goes on where another stopped, come to
        in several ways, each with an invariant of its own."""
        jobs = [(tag, ext, 'tails', None) for tag in ('gcc-O2', 'clang-O2', 'clang-O3') for ext in ('-msse2', '-march=x86-64-v3')]
        jobs += [('clang-O2', '-msse2', 'relate', ('merge',)), ('clang-O2', '-march=x86-64-v3', 'relate', ('merge',)),
                 ('clang-O3', '-march=x86-64-v3', 'relate', ('keep_pos', 'dedupe'))]
        for tag, ext, prog, names in jobs:
            if tag not in configs():
                continue
            contracts, funcs, callees = load(build('%s-vec-%s%s' % (prog, tag, ext), [prog + '.c'], configs()[tag] + [ext], FP_BASE),
                                             prog + '.json')
            contracts = {n: c for n, c in contracts.items() if names is None or n in names}
            if (tag, ext) == ('clang-O3', '-march=x86-64-v3'):
                contracts.pop('evens', None)  # (not yet: two remainders of one quotient that cannot be so together)
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees, jobs=min(16, os.cpu_count() or 1))))
            for name, why in verify_all(contracts, funcs, callees, cert, out=None).items():
                if name.startswith('bad_'):
                    self.assertRegex(why or 'accepted', 'outside region|unbounded offset|not a known pointer', (tag, ext, name))
                else:
                    self.assertIsNone(why, '%s%s/%s: %s' % (tag, ext, name, why))

    def test_everyday_loops_are_verified(self):
        """everyday.c: how far a loop goes is read from memory, or is a part or a product of what is known."""
        for tag in EVERYDAY:
            if tag not in configs():
                continue
            contracts, funcs, callees, cert = everyday(tag)
            for name, why in verify_all(contracts, funcs, callees, cert, out=None).items():
                if name.startswith('bad_'):
                    self.assertRegex(why or 'accepted', 'outside region|unbounded offset|not a known pointer', (tag, name))
                else:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))

    def test_cheap_attempts_come_first(self):
        """nest.c's pairs: the first attempt settles it, and its outer loop is not taken for one that soon ends (the
        turns of the loop inside were once not looked at, and a minute spent on them)."""
        from mcv.analyzer import analyze, _HELPERS
        from mcv.relations import counted
        seen = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('nest-' + tag, ['nest.c'], cmd), 'nest.json')
            job = funcs['pairs'], contracts['pairs'], callees
            self.assertEqual(counted(*job, frozenset(), _HELPERS), frozenset(), tag)
            if tag in ('clang-O1', 'clang-O2', 'clang-Os'):
                self.assertTrue(analyze(*job, bold=False)[1].get('accepted'), tag)
                seen += 1
        self.assertTrue(seen or not any(t.startswith('clang') for t in configs()))

    def test_32bit_arguments_are_verified(self):
        """narrow.c: int and unsigned arguments, of which only the low half of the register is defined."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('narrow-' + tag, ['narrow.c'], cmd), 'narrow.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertGreater(total, 8)

    def test_global_data_is_verified(self):
        """globals.c: a constant table, a counter, a global array, a string literal, a pointer to a
        global passed on (by a tail call, at -O2), each through rip-relative addresses."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('globals-' + tag, ['globals.c'], cmd), 'globals.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                total += 1
        self.assertGreater(total, 6)

    def test_pointers_in_memory_are_verified(self):
        """heap.c: linked lists walked, cleared and spliced, an array of row pointers, a record of
        two non-null pointers."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('heap-' + tag, ['heap.c'], cmd), 'heap.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertGreater(total, 60)

    def test_lengths_in_fields_are_verified(self):
        """fields.c: buffers whose length another field of the record holds, summed, cleared, indexed,
        walked by pointer, two records compared, a record passed on to callees, and records reached
        through read-only pointer fields, two deep."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('fields-' + tag, ['fields.c'], cmd), 'fields.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                total += 1
        self.assertEqual(total, 12 * len(configs()))

    def test_lengths_in_fields_with_vectors(self):
        """fields.c built with SSE: the compilers vectorize the sums, by index and by pointer. Only
        gcc -O2's byte count is left (it counts with the low half of a pointer)."""
        total, left = 0, {('gcc-O2', 'bcount')}
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('fields-fp-' + tag, ['fields.c'], cmd, FP_BASE), 'fields.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in left:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertGreaterEqual(total, 107 if len(configs()) == 9 else 1)

    def test_certificates_do_not_depend_on_hash_order(self):
        """The analyzer picks among candidates kept in sets, whose order changes with the interpreter's
        hash seed: the certificate must not (two records of one type make candidates that tie)."""
        tag = 'clang-O2' if 'clang-O2' in configs() else next(iter(configs()))
        elf = build('fields-fp-' + tag, ['fields.c'], configs()[tag], FP_BASE)
        certs = []
        for seed in ('1', '2', '3'):
            out = os.path.join(_dir.name, 'seed%s.json' % seed)
            subprocess.run([sys.executable, '-m', 'mcv', 'certify', elf, os.path.join(PROGRAMS, 'fields.json'), '-o', out],
                           cwd=os.path.dirname(os.path.dirname(HERE_ROOT)), env=dict(os.environ, PYTHONHASHSEED=seed),
                           stdout=subprocess.DEVNULL)
            with open(out) as f:
                certs.append(f.read())
        self.assertEqual(certs[0], certs[1])
        self.assertEqual(certs[0], certs[2])

    def test_min_bounds_are_verified(self):
        """clamp.c: loops to the smaller of two lengths, or of a length and a constant (a cmov)."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('clamp-' + tag, ['clamp.c'], cmd), 'clamp.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertEqual(total, 3 * len(configs()))

    def test_cold_parts_are_verified(self):
        """cold.c: paths gcc -O2 and above moves into "f.cold" symbols, which are parts of f: a loop
        that goes on there, an error return, a store."""
        total, split = 0, 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('cold-' + tag, ['cold.c'], cmd), 'cold.json')
            self.assertFalse([n for n in funcs if '.cold' in n])
            split += sum(len(f.parts) > 1 for f in funcs.values())
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                total += 1
        self.assertEqual(total, 5 * len(configs()))
        if 'gcc-O2' in configs():
            self.assertGreaterEqual(split, 6)  # (gcc -O2 and -O3 split all three)

    def test_function_pointers_are_verified(self):
        """fnptr.c: callbacks passed in, kept in a record, chosen by a test, possibly null."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('fnptr-' + tag, ['fnptr.c'], cmd), 'fnptr.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                total += 1
        self.assertGreater(total, 80)

    def test_floating_point_and_vectors_are_verified(self):
        """fp.c, built without -mgeneral-regs-only: double and float arithmetic, comparisons,
        conversions, and loops the compilers vectorize with SSE2."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('fp-' + tag, ['fp.c'], cmd, FP_BASE), 'fp.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertGreater(total, 60)

    def test_long_double_is_verified(self):
        """ld.c: long double, which the compilers do with x87: loads and stores of 10 bytes, integers in
        and out through the stack, the control word changed to truncate, comparisons into the flags."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('ld-' + tag, ['ld.c'], cmd, FP_BASE), 'ld.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                if (tag, name) not in KNOWN_GAPS:
                    self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                    total += 1
        self.assertGreater(total, 70)

    def test_jump_tables_are_verified(self):
        """switch.c: switch statements the compilers turn into jump tables (or bit tests)."""
        total = 0
        for tag, cmd in configs().items():
            contracts, funcs, callees = load(build('switch-' + tag, ['switch.c'], cmd), 'switch.json')
            cert = json.loads(json.dumps(certify_all(contracts, funcs, callees)))
            results = verify_all(contracts, funcs, callees, cert, out=None)
            for name, why in results.items():
                self.assertIsNone(why, '%s/%s: %s' % (tag, name, why))
                total += 1
        self.assertEqual(total, 3 * len(configs()))

    def test_empty_certificate_suffices_only_without_jumps(self):
        contracts, funcs, callees = load(build('good-gcc-O1', ['good.c'], configs()['gcc-O1']), 'good.json')
        verify_function(funcs['first'], contracts['first'], callees, {'points': {}})
        with self.assertRaises(Reject):
            verify_function(funcs['sum'], contracts['sum'], callees, {'points': {}})

    def test_contract_matters(self):
        """The same code is rejected when the caller promises less."""
        contracts, funcs, callees = load(build('good-gcc-O1', ['good.c'], configs()['gcc-O1']), 'good.json')
        from mcv.contract import Contract
        from mcv.analyzer import analyze
        for weaker in ({'args': {'rdi': {'ptr': '4*rsi-1'}, 'rsi': {'int': [0, 100]}}},   # region one byte short
                       {'args': {'rdi': {'ptr': '4*rsi'}, 'rsi': {'int': [-1, 100]}}},    # length may be negative
                       {'args': {'rdi': {'ptr': '2*rsi'}, 'rsi': {'int': [0, 100]}}},
                       {'args': {'rsi': {'int': [0, 100]}}}):                              # rdi not a pointer
            c = Contract('sum', weaker)
            with self.assertRaises(Reject):
                verify_function(funcs['sum'], c, callees, analyze(funcs['sum'], c, callees)[0])


@unittest.skipUnless(have('gcc'), 'needs gcc')
class PairTest(unittest.TestCase):
    """extra.s: hand-written safe functions next to near-identical unsafe ones."""

    NEVER_FAULT = {}  # unsafe functions the emulator cannot catch, with the reason

    def setUp(self):
        self.elf = build('extra', ['extra.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'extra.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertGreater(len(results), 12)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)

    def test_against_the_emulator(self):
        by_addr = {f.addr: f for f in self.funcs.values()}
        points = parsed(certify_all(self.contracts, self.funcs, self.callees), self.contracts, self.funcs, self.callees)
        for name in self.contracts:
            faults = 0
            for seed in range(60):
                cpu, mem, _, _ = make_run(self.contracts, self.funcs, name, random.Random(seed), small=40)
                try:
                    if name.startswith('ok_'):
                        run_checked(by_addr, self.callees, self.funcs[name].addr, cpu, mem, points=points)
                    else:
                        run_concrete(by_addr, self.funcs[name].addr, cpu, mem)
                except Fault:
                    faults += 1
            if name.startswith('ok_'):
                self.assertEqual(faults, 0, name)
            elif name not in self.NEVER_FAULT:
                self.assertGreater(faults, 0, '%s never went wrong in 60 runs' % name)


class WordTest(unittest.TestCase):
    """Shifts and masks of numbers and addresses, and what a branch on bits tells, run next to the emulator."""

    def test_random_programs(self):
        from emu import Syms, SoundnessBug, _covers, _eval, execute
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, exact
        from mcv.semantics import Ctx, initial_state, step
        rnd = random.Random(21)
        contract = Contract('f', {'args': {'rdi': {'ptr': 4096}, 'rsi': {'int': [-40, 1 << 20]}, 'rdx': {'int': [0, 100]}}})
        told = exact_shifts = 0
        for _ in range(3000):
            st, cx = initial_state(contract), Ctx(contract, {}, strict=False)
            entry = {'rdi': rnd.choice((0, 1 << 40, M64 - 5000)) + rnd.randrange(300), 'rdx': rnd.randrange(101),
                     'rsi': rnd.choice((rnd.randrange(-40, 60), rnd.randrange(1 << 20)))}
            cpu = Cpu([entry.get(r, rnd.getrandbits(64)) & M64 for r in REGS])
            syms = Syms({r: (v + (1 << 63)) % (1 << 64) - (1 << 63) for r, v in zip(REGS, cpu.r)})
            e = Aff.of(rnd.randrange(-20, 20), {'rsi': rnd.choice((0, 1, 1, 4, 8, -1)), 'rdx': rnd.choice((0, 0, 1, 8))})
            reg = rnd.choice((None, 'rdi'))
            for r in (0, 1):  # rax and rcx start out the same
                st.regs[r] = Val(reg, exact(e))
                cpu.r[r] = (_eval(e, syms) + (entry['rdi'] if reg else 0)) & M64
            for _ in range(rnd.randrange(2, 8)):
                r, wide = rnd.randrange(2), rnd.random() < .7
                op = rnd.choice(('shr', 'shr', 'sar', 'shl', 'and', 'and', 'and', 'test', 'or', 'neg'))
                k = rnd.choice((1, 2, 3, 3, 4, 5, 31, 63 if wide else 7))
                mask = rnd.choice((1, 2, 3, 4, 7, 8, 12, 15, 16, 24, 31, 48, 255, -2, -4, -8, -16, -32, 5, 0x7FFFFFF8))
                code = {'shr': bytes((0xC1, 0xE8 + r, k)), 'sar': bytes((0xC1, 0xF8 + r, k)), 'shl': bytes((0xC1, 0xE0 + r, k)),
                        'and': bytes((0x81, 0xE0 + r)) + struct.pack('<i', mask), 'test': bytes((0xF7, 0xC0 + r)) + struct.pack('<i', mask),
                        'or': bytes((0x83, 0xC8 + r, rnd.choice((1, 3, 7, 5, 8)))), 'neg': bytes((0xF7, 0xD8 + r))}[op]
                ins = decode((b'\x48' if wide else b'') + code, 0, 0x1000)
                (_, st), = step(ins, st, cx)
                execute(ins, cpu, Mem())
                before = dict(st.env)
                _covers(st, cpu, Mem(), {'rdi': entry['rdi'], 'stack': cpu.r[RSP]}, syms, repr(ins))
                exact_shifts += op == 'shr' and st.regs[r].iv.st == 0 and bool(st.regs[r].iv.lo.t)
                if op in ('and', 'test') and rnd.random() < .8:
                    jump = decode(b'\x74\x10', 0, 0x1000)
                    taken = {t is not None: s for t, s in step(jump, st, cx)}
                    self.assertIn(cpu.zf, taken, (fmt(ins), before))  # (the way it goes is not called impossible)
                    st = taken[cpu.zf]
                    _covers(st, cpu, Mem(), {'rdi': entry['rdi'], 'stack': cpu.r[RSP]}, syms, 'after %r' % ins)
                    told += st.env != before
        self.assertGreater(told, 1000)
        self.assertGreater(exact_shifts, 200)  # (the others give a number)

    def test_divisions(self):
        """What a division leaves and gives, and a right shift of what is only bounded, against the arithmetic."""
        from emu import Cpu, Mem, Fault, execute, Syms, _eval
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, exact, iv, rng
        from mcv.semantics import Ctx, State, initial_state, step
        rnd = random.Random(5)
        contract = Contract('f', {'args': {'rsi': {'int': [-9, 50]}, 'rcx': {'int': [-3, 12]}}})
        # div and idiv by rcx and by ecx; shr and sar of rax by 1 and by 3, and of eax by 2
        codes = [bytes.fromhex(x) for x in ('48f7f1', 'f7f1', '48f7f9', 'f7f9', '48d1e8', '48c1e803', '48c1f803', '48d1f8', 'c1e802', 'c1f802')]
        told = {0: 0, 2: 0}
        for _ in range(12000):
            code = rnd.choice(codes)
            ins = decode(code, 0, 0)
            rsi = (rnd.randrange(-9, 3), rnd.randrange(3, 51))
            env = dict(initial_state(contract).env, rsi=rsi, rcx=(rnd.choice((-3, 0, 1, 2)), 12))
            x = Aff.of(rnd.randrange(-4, 9), {'rsi': rnd.choice((0, 1, 1, 2, 4))})
            a = rnd.choice((exact(x), iv(Aff(rnd.randrange(-2, 2)), x), iv(x, x + rnd.randrange(1, 9)), iv(None, x), iv(Aff(0), x)))
            y = Aff.of(0, {'rcx': 1})
            d = rnd.choice((exact(y), exact(Aff(rnd.choice((1, 2, 3, 4, 7, 8, -2)))), iv(Aff(rnd.randrange(-1, 3)), y), iv(Aff(1), Aff(9))))
            top = rnd.choice((exact(Aff(0)), exact(Aff(0)), exact(Aff(1)), iv(None, None)))
            m = Syms({'rsi': rnd.randint(*env['rsi']), 'rcx': rnd.randint(*env['rcx'])})
            cpu, regs = Cpu([rnd.getrandbits(64) for _ in range(16)]), {}
            for r, i in ((0, a), (1, d), (2, top)):
                lo = _eval(i.lo, m) if i.lo is not None else -20
                hi = _eval(i.hi, m) if i.hi is not None else lo + 20
                if lo > hi:
                    break
                cpu.r[r], regs[r] = rnd.randint(lo, hi) & M64, Val(None, i)
            else:
                st = initial_state(contract)
                st.env = env
                for r, v in regs.items():
                    st.regs[r] = v
                was = (list(cpu.r), regs)
                try:
                    execute(ins, cpu, Mem())
                except Fault:
                    continue
                (_, st), = step(ins, st, Ctx(contract, {}))
                for r in (0, 2):
                    i = st.regs[r].iv
                    self.assertIsNone(st.regs[r].reg)
                    told[r] += i.hi is not None and bool(i.hi.t)
                    got = cpu.r[r]
                    self.assertTrue(any((i.lo is None or _eval(i.lo, m) <= v) and (i.hi is None or v <= _eval(i.hi, m)) and
                                        (i.st <= 1 or (v - _eval(i.an, m)) % i.st == 0) for v in (got, got - (1 << 64))),
                                    (code.hex(), was, m, r, st.regs[r], got))
        self.assertGreater(min(told.values()), 500)

    def test_high_halves_of_products(self):
        """What mul and mulx leave above the low half, and a quotient of any word by a constant, against the arithmetic."""
        from emu import Cpu, Mem, Fault, execute
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, TOP, iv, exact
        from mcv.semantics import Ctx, initial_state, step
        rnd, told, num = random.Random(8), 0, lambda c: Val(None, exact(Aff(c)))
        contract = Contract('f', {'args': {'rsi': {'int': [0, 9]}}})
        # mul rcx, mul ecx; imul rcx, imul ecx (signed: another high half); mulx rbx, rax, rcx and the same of 32 bits; div rcx, div ecx
        codes = {'48f7e1': (0, 2, 2, 8), 'f7e1': (0, 2, 2, 4),
                 '48f7e9': (0, 2, 2, 8), 'f7e9': (0, 2, 2, 4), 'c4e2fbf6d9': (2, 3, 3, 8), 'c4e27bf6d9': (2, 3, 3, 4),
                 '48f7f1': (0, 2, 0, 8), 'f7f1': (0, 2, 0, 4)}

        def operand():
            """A range of words (or any, or one), and a word in it."""
            kind, size = rnd.randrange(4), 1 << rnd.choice((3, 8, 31, 32, 33, 62, 63))
            if kind == 0:
                return TOP, rnd.choice((rnd.getrandbits(64), M64, 1 << 63))
            if kind == 1:
                c = rnd.choice((0xCCCCCCCCCCCCCCCD, 0xCCCCCCCD, 10, 1, 0, 3, M64, rnd.getrandbits(64)))
                return Val(None, exact(Aff(c - (1 << 64) if c >> 63 else c))), c
            lo = rnd.randrange(size) if kind == 2 else -rnd.randrange(1, 5)
            hi = min(lo + rnd.randrange(size), (1 << 63) - 1)
            return Val(None, iv(Aff(lo), Aff(hi))), rnd.choice((lo, hi, rnd.randint(lo, hi))) & M64
        for _ in range(15000):
            code = rnd.choice(sorted(codes))
            one, scratch, out, w = codes[code]
            st, cpu = initial_state(contract), Cpu([rnd.getrandbits(64) for _ in range(16)])
            (a, x), (b, y) = operand(), operand()
            st.regs[one], cpu.r[one], st.regs[1], cpu.r[1] = a, x, b, y
            if 'f7f1' in code:
                st.regs[2], cpu.r[2] = rnd.choice(((num(0), 0), (num(0), 0), (num(1), 1), (TOP, 2)))
            try:
                execute(decode(bytes.fromhex(code), 0, 0), cpu, Mem())
            except Fault:
                continue
            (_, st), = step(decode(bytes.fromhex(code), 0, 0), st, Ctx(contract, {}))
            v, got = st.regs[out], cpu.r[out]
            self.assertIsNone(v.reg)
            lo, hi = v.iv.lo, v.iv.hi
            if lo is not None and hi is not None:
                told += hi.c < (1 << (8 * w - 1))
                self.assertTrue(any(lo.c <= g <= hi.c for g in (got, got - (1 << 64))), (code, a, x, b, y, v, got))
        self.assertGreater(told, 4000)

    def test_an_earlier_unsigned_comparison_says_more_later(self):
        """from >=u to, when neither sign is known, says nothing of the integers; once n >=u from bounds from,
        it does: to is in [0, from]. (gcc tests from <= n and to <= n by one cmp of max(from, to), made by cmov.)"""
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, FULL, exact, leq
        from mcv.semantics import Ctx, initial_state, step
        contract = Contract('f', {'args': {'rsi': {'int': [0, 700]}}})
        n, a, b = (Aff.of(0, {r: 1}) for r in ('rsi', 'rdx', 'rcx'))

        def run(codes, ways):
            cx, st = Ctx(contract, {}), initial_state(contract)
            st.env = dict(st.env, rdx=FULL, rcx=FULL)
            st.regs[2], st.regs[1] = Val(None, exact(a)), Val(None, exact(b))
            for c, way in zip(codes, ways):
                nxt = [s for target, s in step(decode(c, 0, 0), st, cx) if (target is not None) == way]
                if not nxt:
                    return None
                st = nxt[0]
            return st.env
        jb, cmp_ab, cmp_na, cmp_nb = bytes([0x72, 0x10]), bytes([0x48, 0x39, 0xCA]), bytes([0x48, 0x39, 0xD6]), bytes([0x48, 0x39, 0xCE])
        env = run([cmp_ab, jb, cmp_na, jb], [False, False, False, False])   # rdx >=u rcx, then rsi >=u rdx
        self.assertTrue(leq(Aff(0), b, env) and leq(b, a, env) and leq(a, n, env))
        env = run([cmp_ab, jb, cmp_na, bytes([0x73, 0x10])], [False, False, False, True])   # the same, on a jump taken
        self.assertTrue(leq(Aff(0), b, env) and leq(b, a, env) and leq(a, n, env))
        env = run([cmp_ab, jb, cmp_nb, jb], [False, True, False, False])    # rdx <u rcx, then rsi >=u rcx
        self.assertTrue(leq(Aff(0), a, env) and leq(a + 1, b, env) and leq(b, n, env))
        env = run([cmp_ab, jb, cmp_nb, jb], [False, False, False, False])   # rdx >=u rcx, rsi >=u rcx: rdx may be
        self.assertFalse(leq(a, n, env))                                     # anything as big
        self.assertFalse(leq(Aff(0), a, env))                                # (or as a negative integer, more still)
        self.assertIsNone(run([cmp_ab, jb, cmp_nb, jb, cmp_ab, jb], [False, True, False, False, False, False]))  # (and not both)

    def test_condition_bytes_on_every_path(self):
        """Comparisons, setcc bytes, tests of them, cmov and branches, with what they spoke of overwritten in between:
        what a path knows holds of every run that takes it."""
        from emu import Cpu, Mem, execute
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, TOP, FULL, iv, exact, derived, quotient
        from mcv.semantics import Ctx, initial_state, step
        rnd, contract = random.Random(11), Contract('f', {'args': {'rsi': {'int': [0, 700]}, 'rdi': {'ptr': 16, 'write': True}}})
        conds, told, decided = (2, 3, 4, 5, 6, 7, 12, 13, 14, 15), 0, 0

        def code():
            """One instruction about rax, rcx and rdx."""
            a, b, k, cc = rnd.randrange(3), rnd.randrange(3), rnd.randrange(13), rnd.choice(conds)
            rm = 0xC0 | b << 3 | a
            if k == 12:  # imul, a byte moved, or add (2*rbx: an integer past the signed range)
                return rnd.choice((bytes([0x48, 0x0F, 0xAF, 0xC0 | a << 3 | a if rnd.random() < .5 else rm]), bytes([0x88, rm]), bytes([0xB0 | a, rnd.choice((0, 1, 200))]), bytes([0x48, 0x01, rm])))
            if k < 2:
                return bytes([0x48, 0x81, 0xF8 | a]) + rnd.choice((0, 1, 200, 500)).to_bytes(4, 'little')
            if k == 2:
                return bytes([0x48, 0x39, rm])
            if k < 5:
                return bytes([0x0F, 0x90 | cc, 0xC0 | a])
            if k < 7:
                return bytes([rnd.choice((0x84, 0x84, 0x20, 0x08)), 0xC0 | a << 3 | a if rnd.random() < .6 else rm])
            if k == 7:
                return bytes([0xB8 | a]) + rnd.choice((0, 1, 300)).to_bytes(4, 'little')
            if k == 8:
                return bytes([0x48, 0x0F, 0xB6, 0xC0 | a << 3 | b])
            if k == 9:
                return bytes([0x48, 0x0F, 0x40 | cc, 0xC0 | a << 3 | b])
            if k == 10:
                return rnd.choice((bytes([0x48, 0x89, rm]), bytes([0x48, 0x3B, 0x07 | a << 3]), bytes([0x48, 0x89, 0x07 | a << 3])))
            return bytes([0x70 | rnd.choice((4, 5, 4, 5, cc)), 0x10])
        for _ in range(6000):
            insns = [decode(c, 0, 0) for c in [code() for _ in range(rnd.randint(3, 8))] + [bytes([0x70 | rnd.choice((4, 5)), 0x10])]]
            cx, st, start = Ctx(contract, {}), initial_state(contract), []
            cx.split, cx.fork, st.env = rnd.random() < .5, rnd.choice((0, 1, 3)), dict(st.env, rbx=FULL)
            for r in range(3):
                kind, hi = rnd.randrange(5), rnd.choice((1, 255, 600, 1000))
                st.regs[r] = TOP if not kind else Val(None, exact(Aff.of(0, {'rsi': 1}))) if kind == 1 else Val(None, exact(Aff.of(0, {'rbx': 1}))) if kind == 4 else Val(None, iv(Aff(0), Aff(hi)))
                start.append((kind, hi))
            states = [((), st)]  # (which way each branch went, the state there)
            for i in insns:
                out = []
                for way, s in states:
                    for target, s2 in step(i, s, cx):
                        out.append((way + ((target is not None),) if i.mnem == 'jcc' else way, s2))
                states = out
            for _ in range(12):
                cpu, mem, way = Cpu([rnd.getrandbits(64) for _ in range(16)]), Mem(), ()
                cpu.r[6] = rnd.choice((0, 1, 200, 500, 700, rnd.randint(0, 700)))
                cpu.r[7], cpu.r[4] = 0x10000, 0x20000
                cpu.r[3] = rnd.choice((0, 1, 200, 500, 1 << 63, (1 << 63) - 1, (1 << 64) - 1, (1 << 64) - rnd.randint(1, 600), cpu.r[6]))
                rbx = (cpu.r[3] + (1 << 63)) % (1 << 64) - (1 << 63)
                mem.add(0x10000, rnd.choice((0, 1, 200, 500)).to_bytes(8, 'little') + bytes(8), True)
                for r, (kind, hi) in enumerate(start):
                    cpu.r[r] = cpu.r[6] if kind == 1 else cpu.r[3] if kind == 4 else rnd.choice((0, 1, 500, 256)) if not kind else rnd.choice((0, hi, min(500, hi), rnd.randint(0, hi)))
                rsi = cpu.r[6]
                for i in insns:
                    cpu.rip = 0
                    if i.mnem == 'jcc':
                        way += (cpu.cond(i.cc),)
                    else:
                        execute(i, cpu, mem)

                def sym(x):
                    d, q = derived(x), quotient(x)
                    return value(d[0]) % d[1] if d else value(q[0]) // q[1] if q else {'rsi': rsi, 'rbx': rbx}[x]

                def value(e):
                    return e.c + sum(k * sym(x) for x, k in e.t)

                def holds(s):
                    if any(sym(x[:-1]) % v[0] != v[1] if x[-1] == '%' else not v[0] <= sym(x) <= v[1]
                           for x, v in s.env.items() if 'rsi' in x or 'rbx' in x) or \
                            any(value(f) > 0 for f in s.env.get('<=', ())):
                        return False
                    return all(v.reg is None and within(v.iv, cpu.r[r]) for r, v in enumerate(s.regs[:3]))

                def within(i, g):
                    """Is the word g some integer of i, modulo 2**64?"""
                    if i.st > 1 and (g - value(i.an)) % min(i.st, 1 << 64) and i.st & (i.st - 1) == 0:
                        return False
                    if i.lo is None or i.hi is None:
                        return (i.lo is None or g >= value(i.lo)) and (i.hi is None or g - (1 << 64) <= value(i.hi))
                    return value(i.lo) + (g - value(i.lo)) % (1 << 64) <= value(i.hi)
                here = [s for w, s in states if w == way]
                self.assertTrue(any(map(holds, here)), ([fmt(i) for i in insns], start, way, rsi, cpu.r[:3], [(s.env, s.regs[:3]) for s in here]))
                told += any(v.iv.hi is not None for s in here for v in s.regs[:3])
                decided += len({w for w, _ in states}) < 1 << len(way)
        self.assertGreater(told, 30000)
        self.assertGreater(decided, 10000)
        for second, fork, ways in (('0f9dc0', 1, 2), ('480f4dc6', 1, 2), ('0f9dc0', 3, 3)):  # (one cmov parts a walk in two, and as many setccs as are let)
            cx, states = Ctx(contract, {}), [initial_state(contract)]
            cx.split, cx.fork = True, fork
            for i in ('4881fef4010000', second, '4881fe2c010000', second):  # cmp rsi, 500; setge al; cmp rsi, 300; setge al
                states = [s2 for s in states for _, s2 in step(decode(bytes.fromhex(i), 0, 0), s, cx)]
            self.assertEqual(len(states), ways)

    def test_lane_sums_and_reads(self):
        """What is added to a lane, and what a general register gets from one."""
        from mcv.contract import Contract
        from mcv.domain import Aff, Val, exact, TOP
        from mcv.semantics import Ctx, initial_state, lane_add, step
        x, y = Aff.of(1, {'rsi': 1}), Aff.of(2, {'rdx': 4})
        self.assertEqual(lane_add(('e', x, False), ('e', y, False)), ('e', x + y, False))
        for code, most in (('660fc5c007', 0xFFFF), ('c5f9c5c007', 0xFFFF), ('660f3a14c007', 0xFF), ('660fd7c0', 0xFFFF)):  # pextrw, pextrb, pmovmskb
            (_, st), = step(decode(bytes.fromhex(code), 0, 0), initial_state(Contract('f', {'args': {}})), Ctx(Contract('f', {'args': {}}), {}))
            self.assertEqual((st.regs[0].iv.lo, st.regs[0].iv.hi), (Aff(0), Aff(most)), code)
        for p, q in ((True, False), (False, True), (True, True)):  # (a flipped sign bit is no part of a sum)
            self.assertIsNone(lane_add(('e', x, p), ('e', y, q)))
        self.assertEqual(lane_add(('r', 3, 2, False), ('e', Aff(5), False)), ('r', 3, 7, False))
        self.assertEqual(lane_add(('e', Aff(-5), False), ('r', 3, 2, False)), ('r', 3, -3, False))
        self.assertIsNone(lane_add(('r', 3, 2, True), ('e', Aff(5), False)))
        self.assertIsNone(lane_add(('r', 3, 2, False), ('e', x, False)))
        contract = Contract('f', {'args': {'rsi': {'int': [0, 9]}}})
        for code, lane in (('66480f7ec8', 0), ('c4e1f97ec8', 0), ('66480f3a16c800', 0), ('66480f3a16c801', 1), ('c4e3f916c801', 1)):
            for flipped in (False, True):  # movq rax, xmm1 and pextrq rax, xmm1, 0 or 1, with VEX and without
                st = initial_state(contract)
                st.lanes = {1: (('e', x, flipped), ('e', y, flipped), None, None)}
                (_, st), = step(decode(bytes.fromhex(code), 0, 0), st, Ctx(contract, {}))
                self.assertEqual(st.regs[0], TOP if flipped else Val(None, exact((x, y)[lane])), (code, flipped))

    def test_split_before_a_point(self):
        """A cmov right before a certificate point: both outcomes must be what the invariant there says."""
        from mcv.contract import Contract, Function
        code = bytes.fromhex('31c0' '4883fe05' '480f47c6' '488b04c7' 'c3')  # rax = rsi > 5 ? rsi : 0; return rdi[rax]
        fn = Function('f', 0x1000, code)
        contract = Contract('f', {'args': {'rdi': {'ptr': '8*rsi'}, 'rsi': {'int': [1, 100]}}})
        zero, same = ({'regs': {'rax': [None, v]}, 'env': {'rsi': [1, 100]}} for v in (0, 'rsi'))
        wide = Contract('f', {'args': {'rdi': {'ptr': '8*rsi+8'}, 'rsi': {'int': [1, 100]}}})
        self.assertEqual(verify_function(fn, wide, {}, {'points': {'10': [zero, same]}}), 5)
        for one in (zero, same):
            self.assertRaisesRegex(Reject, 'does not imply the invariant', verify_function, fn, wide, {}, {'points': {'10': one}})
        self.assertRaisesRegex(Reject, 'outside region', verify_function, fn, contract, {}, {'points': {'10': [zero, same]}})

    def test_vector_words(self):
        """The words of vector registers that moves, shuffles and additions leave, against the emulator."""
        from emu import execute
        from types import SimpleNamespace
        from mcv.domain import Aff
        from mcv.semantics import word_moves, lane_const
        rnd, seen = random.Random(5), {}
        two = ('paddq', 'punpcklqdq', 'punpckhqdq', 'pxor', 'xorps')
        one = ('movdqa', 'movups', 'movapd', 'movq', 'movddup')
        for _ in range(6000):
            vex, wide = rnd.random() < .5, rnd.random() < .4
            b = rnd.choice(two + one + ('pshufd', 'pbroadcastq'))
            if b == 'pbroadcastq':
                vex = True
            w = 'y' if vex and wide and b not in ('movq', 'movddup') else 'x'
            d, p, q = rnd.randrange(3), rnd.randrange(3), rnd.randrange(3)
            ops = [(w, d), ('x' if b == 'pbroadcastq' else w, p)]
            if b in two:
                ops = [(w, d), (w, p), (w, q)] if vex else [(w, d), (w, q)]
            if b == 'pshufd':
                ops.append(('i', rnd.choice((0x44, 0xEE, 0x4E, 0xE4, 0x1B, 0x40))))
            words = [[rnd.choice((0, 1, -1, 1 << 62, -(1 << 63), rnd.getrandbits(40))) for _ in range(4)] for _ in range(3)]
            known = [tuple(('e', Aff(x), False) if rnd.random() < .8 else None for x in ws) for ws in words]
            c = Cpu([0] * 16)
            for r, ws in enumerate(words):
                c.x[r], c.xh[r] = (ws[0] & M64) | (ws[1] & M64) << 64, (ws[2] & M64) | (ws[3] & M64) << 64
            ins = SimpleNamespace(mnem='v' * vex + b, ops=tuple(ops), w=0, addr=0, size=0, target=None, cc=None)
            got = word_moves(ins, SimpleNamespace(lanes=dict(enumerate(known)), env={}, regs=None), None)
            execute(ins, c, Mem())
            if got is None:
                continue
            self.assertEqual(len(got), 4)
            for k, t in enumerate(got):
                word = (c.x[d] if k < 2 else c.xh[d]) >> 64 * (k % 2) & M64
                if t is not None:
                    self.assertEqual(lane_const(t) & M64, word, (ins.mnem, ops, k))
                    seen[ins.mnem, k] = True
        for b in two + one + ('pshufd',):
            self.assertTrue(all((b, k) in seen for k in range(2)) and ('v' + b, 1) in seen, b)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class AlignTest(PairTest):
    """align.s: pairs for a stack pointer rounded down to a multiple of 32, and for calls of such functions."""
    NEVER_FAULT = {'bad_no_promise': 'the test enters it with the stack the frame is just enough for',
                   'bad_too_far': 'the frame is enough: it is the verifier that does not follow it',
                   'bad_call_off': 'the callee moves the stack pointer by another distance, for which the frame is enough too',
                   'bad_call_unpromised': 'the same', 'bad_tail_unpromised': 'the same'}

    def setUp(self):
        self.elf = build('align', ['align.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'align.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 15)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
        for name, text in (('bad_no_promise', 'does not say "aligned"'), ('bad_frame', 'leaves the frame'), ('bad_too_far', 'too far'),
                           ('bad_return_address', 'outside the frame'), ('bad_old_slot', 'through'), ('bad_branches', 'region rdi'),
                           ('bad_call_off', 'call with the stack not aligned'), ('bad_call_unpromised', 'call with the stack not aligned'),
                           ('bad_tail_unpromised', 'tail call with the stack not aligned')):
            self.assertIn(text, results[name] or 'accepted', name)

    def test_contract(self):
        from mcv.contract import Contract
        self.assertFalse(Contract('f', {}).aligned)
        self.assertEqual(Contract('f', {'aligned': True}).entry_env, {'rsp%': (16, 8)})
        for bad in (1, 'yes', None, 16):
            self.assertRaisesRegex(ValueError, 'bad aligned', Contract, 'f', {'aligned': bad})


@unittest.skipUnless(have('gcc'), 'needs gcc')
class HalfTest(PairTest):
    """half.s: pairs for 32-bit arguments; and what such a contract promises, and to whom."""

    def setUp(self):
        self.elf = build('half', ['half.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'half.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 10)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)

    def test_contracts(self):
        from mcv.contract import Contract
        for bad in ({'int32': [0, 1 << 31]}, {'int32': [-(1 << 31) - 1, 0]}, {'uint32': [-1, 5]},
                    {'uint32': [0, 1 << 32]}, {'int32': [5, 4]}, {'int32': [0, 1], 'int': [0, 1]}, {'int32': [0, True]}):
            with self.assertRaises(ValueError, msg=str(bad)):
                Contract('f', {'args': {'rsi': bad}})
        c = Contract('f', {'args': {'rdi': {'ptr': '8*rsi'}, 'rsi': {'int32': [-5, 9]}}})
        self.assertEqual(c.ints['rsi'], (-5, 9))                                   # what callers must pass
        self.assertEqual(repr(c.own_regions['rdi'][0]), '8*mod4294967296(rsi+2147483648)-17179869184')
        self.assertEqual(c.entry_env, {'mod4294967296(rsi+2147483648)': ((1 << 31) - 5, (1 << 31) + 9)})

    @unittest.skipUnless('gcc-Os' in configs(), 'needs gcc')
    def test_int_min(self):
        """gcc -Os computes n-1 for irev in 32 bits before it tests n: for n = INT_MIN that wraps to
        INT_MAX and the loop runs. The full int range is rejected, and the code does go wrong."""
        from mcv.contract import Contract
        from mcv.analyzer import analyze
        contracts, funcs, callees = load(build('narrow-gcc-Os', ['narrow.c'], configs()['gcc-Os']), 'narrow.json')
        full = Contract('irev', {'args': {'rdi': {'ptr': '8*rsi', 'write': True}, 'rsi': {'int32': [-(1 << 31), (1 << 31) - 1]}}})
        with self.assertRaises(Reject):
            verify_function(funcs['irev'], full, callees, analyze(funcs['irev'], full, callees)[0])
        cpu, mem, _, _ = make_run(contracts, funcs, 'irev', random.Random(1))
        cpu.r[REGS.index('rsi')] = 0x1234567880000000                              # INT_MIN, under garbage
        with self.assertRaises(Fault):
            run_concrete({f.addr: f for f in funcs.values()}, funcs['irev'].addr, cpu, mem)

    def test_calls_check_the_low_half(self):
        """both() passes n-1 to at(), whose contract bounds its int argument: the caller must show the
        low half of the register in range, and need not care about the upper half."""
        from mcv.contract import Contract
        from mcv.analyzer import analyze
        contracts, funcs, callees = load(build('narrow-gcc-O1', ['narrow.c'], configs()['gcc-O1']), 'narrow.json')
        cert = analyze(funcs['both'], contracts['both'], callees)[0]
        verify_function(funcs['both'], contracts['both'], callees, cert)
        tight = dict(callees)
        tight[funcs['at'].addr] = Contract('at', {'args': {'rdi': {'ptr': 16}, 'rsi': {'int32': [0, 1]}}, 'frame': 0})
        with self.assertRaises(Reject):
            verify_function(funcs['both'], contracts['both'], tight, analyze(funcs['both'], contracts['both'], tight)[0])


@unittest.skipUnless(have('gcc'), 'needs gcc')
class DataTest(PairTest):
    """data.s: pairs for global data (read-only tables, granted objects) and for tail calls."""
    NEVER_FAULT = {'bad_tail_stack': 'the frame it passes on is dead after the jump, but still mapped',
                   'bad_tail_ret': 'it breaks a promise about its result, not about memory'}

    def setUp(self):
        self.elf = build('data', ['data.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'data.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 22)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_count', 'outside the data objects'), ('bad_ungranted', 'outside the data objects'),
                           ('bad_rodata_write', 'read-only'), ('bad_code_read', 'not a known pointer'),
                           ('bad_tail_frame', 'stack pointer not restored'), ('bad_tail_stack', 'pointer argument'),
                           ('bad_tail_ret', 'return range'), ('bad_tail_cond', 'pointer argument'),
                           ('bad_tail_budget', 'stack budget')):
            self.assertIn(text, results[name], name)

    def test_contracts_must_fit_the_file(self):
        from mcv.contract import Contract
        for g in ({'nosuch': {}}, {'perm': {'write': True}}, {'ok_perm': {}}):
            c = Contract('ok_small', {'globals': g, 'frame': 0})   # (a function that uses no data at all)
            with self.assertRaises(Reject, msg=str(g)):
                verify_function(self.funcs['ok_small'], c, self.callees, {'points': {}})
        verify_function(self.funcs['ok_small'], Contract('ok_small', {'globals': {'perm': {}, 'count': {'write': True}},
                                                                     'frame': 0}), self.callees, {'points': {}})
        with self.assertRaises(ValueError):
            Contract('f', {'globals': {'count': {'write': 1}}})

    def test_read_only_data_is_read(self):
        """A load from read-only data at known offsets gives what is there."""
        from mcv.semantics import Ctx, initial_state, load, Val
        from mcv.domain import iv, exact, Aff, rng, vconst
        from mcv.contract import Contract
        cx = Ctx(Contract('f', {}), {}, image=self.funcs['ok_perm'].image)
        st, perm = initial_state(cx.contract), self.funcs['ok_perm'].image.objects['perm'][0] - cx.data['@.rodata'].addr
        self.assertEqual(load(st, cx, Val('@.rodata', exact(Aff(perm + 2))), 1), vconst(7))
        self.assertEqual(load(st, cx, Val('@.rodata', iv(Aff(perm), Aff(perm + 7))), 1), Val(None, rng(0, 7)))
        self.assertEqual(load(st, cx, Val('@.rodata', exact(Aff(perm))), 2), vconst(3))


@unittest.skipUnless(have('gcc'), 'needs gcc')
class PtrTest(PairTest):
    """ptrs.s: pairs for pointers kept in memory, under the types of ptrs.json."""
    NEVER_FAULT = {'bad_wipe_node': 'zeroing next makes it null: only a function relying on the field would suffer',
                   'bad_vec_call': 'this callee leaves xmm0 alone: one that did not would spoil the pair'}

    def setUp(self):
        self.elf = build('ptrs', ['ptrs.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'ptrs.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 38)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_unchecked', 'may be null'), ('bad_link_int', 'not a pointer to node'),
                           ('bad_link_part', 'part of a pointer field'), ('bad_link_type', 'not a pointer to node'),
                           ('bad_rows_skew', 'not a known pointer'), ('bad_pair_null', 'not a pointer to node'),
                           ('bad_wipe_node', 'pointer argument'), ('bad_pass_bytes', 'pointer argument'),
                           ('bad_node_skew', 'not a known pointer'), ('bad_call_obj', 'may not be a pointer to pair'),
                           ('bad_vec_rev', 'part of a pointer field'), ('bad_vec_half', 'not a pointer to node'),
                           ('bad_vec_changed', 'part of a pointer field'), ('bad_vec_node', 'not a pointer to node'),
                           ('bad_vec_null', 'not a pointer to node'), ('bad_vec_call', 'part of a pointer field'),
                           ('bad_vec_align', 'part of a pointer field'), ('bad_vec_shufps', 'not a pointer to node'),
                           ('bad_vec_mix', 'not a pointer to node')):
            self.assertIn(text, results[name], name)

    @unittest.skipUnless('clang-O2' in configs(), 'needs clang')
    def test_condition_bytes_are_checked(self):
        """clang's nth keeps "p is not null" in a byte across a jump target: the certificate says so,
        and saying the opposite, or of another register, is refused."""
        contracts, funcs, callees = load(build('heap-clang-O2', ['heap.c'], configs()['clang-O2']), 'heap.json')
        cert = certify_all(contracts, funcs, callees)['functions']['nth']
        verify_function(funcs['nth'], contracts['nth'], callees, cert)
        stated = [(k, r, b) for k, p in cert['points'].items() for r, b in p.get('bools', {}).items()]
        self.assertTrue(stated)
        for k, r, b in stated:
            for odd in ([b[0], r, b[2]], [b[0], 'rsp', b[2]], ['xx', b[1], b[2]], [b[0], b[1], 3]):
                forged = copy.deepcopy(cert)  # (the parser refuses these before anything is checked)
                forged['points'][k]['bools'][r] = odd
                with self.assertRaisesRegex(Reject, 'bad condition byte', msg=str(odd)):
                    verify_function(funcs['nth'], contracts['nth'], callees, forged)
            for wrong in ([{'ne': 'e', 'e': 'ne'}.get(b[0], 'e')] + b[1:], [b[0], 'rsi', b[2]], [b[0], b[1], 4]):
                forged = copy.deepcopy(cert)
                forged['points'][k]['bools'][r] = wrong
                with self.assertRaises(Reject, msg=str(wrong)):
                    verify_function(funcs['nth'], contracts['nth'], callees, forged)

    def test_types(self):
        from mcv.contract import Contract, load_types
        for bad in ({'node': {'size': 4}}, {'node': {'size': 16, 'ptrs': {'12': {'to': 'node'}}}},
                    {'node': {'size': 16, 'ptrs': {'0': {'to': 'node'}, '4': {'to': 'node'}}}},
                    {'node': {'size': 16, 'ptrs': {'8': {'to': 'leaf'}}}}, {'Node': {'size': 8}},
                    {'node': {'size': 16, 'ptrs': {'8': {'to': 'node', 'null': 1}}}}):
            with self.assertRaises(ValueError, msg=str(bad)):
                load_types({'types': bad})
        t = load_types({'types': {'row': {'size': 8}}})
        for bad in ({'obj': 'leaf'}, {'obj': 'row', 'size': 8}, {'ptr': 12, 'elem': {'to': 'row'}}, {'ptr': 8, 'obj': 'row'}):
            with self.assertRaises(ValueError, msg=str(bad)):
                Contract('f', {'args': {'rdi': bad}}, t)

    def test_buffer_fields(self):
        """A buffer field names where its length is, which no other field may overlap; the length
        bound must fit the field's width and keep the buffer's size below 2**63."""
        from mcv.contract import Contract, load_types
        v = lambda **b: {'v': {'size': 24, 'bufs': {'0': dict({'len': 8}, **b)}}}
        for bad in (v(len=20), v(len=4), v(len=0), v(width=2), v(width=True), v(scale=0), v(scale=1 << 17),
                    v(max=1 << 64), v(scale=8, max=1 << 61), v(width=4, max=1 << 32), v(write=1), v(len='8'), v(size=8),
                    {'v': {'size': 24, 'bufs': {'20': {'len': 8}}}},
                    {'v': {'size': 24, 'bufs': {'0': {'len': 8}}, 'ptrs': {'8': {'to': 'v'}}}},
                    {'v': {'size': 24, 'bufs': {'0': {'len': 16}, '8': {'len': 16, 'width': 4}}}},
                    {'v': {'size': 24, 'bufs': {'0': {'len': 16}, '8': {'len': 16, 'max': 5}}}},
                    {'v': {'size': 24, 'bufs': {'0': {'len': 12, 'width': 4}, '8': {'len': 16}}}},
                    {'v': {'size': 24, 'bufs': []}}):
            with self.assertRaises(ValueError, msg=str(bad)):
                load_types({'types': bad})
        t = load_types({'types': {'v': {'size': 24, 'bufs': {'0': {'len': 16, 'scale': 8}, '8': {'len': 16, 'scale': 8}}}}})
        self.assertEqual(t['v'].lens, {16: (8, ((1 << 63) - 1) // 8)})
        c = Contract('f', {'args': {'rsi': {'obj': 'v'}, 'rdi': {'obj': 'v', 'null': True}}}, t)
        self.assertEqual(c.objregions, {'rsi': 'v'})  # (a maybe-null one is not named)
        self.assertEqual(c.fieldsyms, {'rsif0': ('rsi', 0, 8), 'rsif8': ('rsi', 8, 8), 'rsif16': ('rsi', 16, 8)})
        self.assertEqual(c.entry_env, {'rsif16': (0, ((1 << 63) - 1) // 8)})
        # records below a named one: through non-null fields of read-only types, three deep at most
        t = load_types({'types': {'v': {'size': 16, 'bufs': {'0': {'len': 8}}},
                                  'p': {'size': 24, 'ptrs': {'0': {'to': 'v'}, '8': {'to': 'v', 'null': True}, '16': {'to': 'w'}}},
                                  'w': {'size': 8, 'write': True, 'ptrs': {'0': {'to': 'v'}}},
                                  'b': {'size': 8, 'ptrs': {'0': {'to': 'p'}}}, 'c': {'size': 8, 'ptrs': {'0': {'to': 'b'}}}}})
        c = Contract('f', {'args': {'rdi': {'obj': 'p'}, 'rsi': {'obj': 'c'}}}, t)
        # (not the maybe-null field's, nor through the writable w, nor rsi's: c, b, p, v is four deep)
        self.assertEqual(c.objregions, {'rdi': 'p', 'rdif0': 'v'})
        self.assertEqual(c.children, {'rdi': {0: 'rdif0'}})
        self.assertEqual(c.fieldsyms['rdif0f8'], ('rdif0', 8, 8))
        c = Contract('f', {'args': {'rsi': {'obj': 'b'}}}, t)  # (three deep: b, p, v)
        self.assertEqual(c.objregions, {'rsi': 'b', 'rsif0': 'p', 'rsif0f0': 'v'})

    def test_field_symbols_are_the_contracts(self):
        """A certificate may name the fields of the objects its contract names, and no others."""
        contracts, funcs, callees = load(build('fields_s', ['fields.s'], ['gcc']), 'fields_s.json')
        cert = certify_all(contracts, funcs, callees)['functions']['ok_sum']
        k = next(iter(cert['points']))
        verify_function(funcs['ok_sum'], contracts['ok_sum'], callees, cert)
        for sym in ('rsif8', 'rdif4', 'rdif'):
            forged = copy.deepcopy(cert)
            forged['points'][k]['env'][sym] = [0, 5]
            with self.assertRaisesRegex(Reject, 'malformed', msg=sym):
                verify_function(funcs['ok_sum'], contracts['ok_sum'], callees, forged)
        # a congruence may be stated of a field the contract names (and must then be implied), of no other
        forged = copy.deepcopy(cert)
        forged['points'][k]['env']['rdif8%'] = [2, 0]
        with self.assertRaisesRegex(Reject, 'congruence of rdif8'):
            verify_function(funcs['ok_sum'], contracts['ok_sum'], callees, forged)
        for sym in ('rsif8%', 'v0%', 'mod2(rdif8)%'):
            forged = copy.deepcopy(cert)
            forged['points'][k]['env'][sym] = [2, 0]
            with self.assertRaisesRegex(Reject, 'malformed', msg=sym):
                verify_function(funcs['ok_sum'], contracts['ok_sum'], callees, forged)
        forged = copy.deepcopy(cert)  # a length smaller than the contract's: not implied at entry... nor true
        forged['points'][k]['env']['rdif8'] = [0, 5]
        with self.assertRaisesRegex(Reject, 'does not imply'):
            verify_function(funcs['ok_sum'], contracts['ok_sum'], callees, forged)

    def test_two_numbers_are_combined_bit_by_bit(self):
        """and, or, xor of two known numbers: of their low bytes, whatever multiple of the word's
        size the numbers carry; a 64-bit result is read as signed."""
        from mcv.semantics import alu
        from mcv.domain import vconst, const_of
        for m, a, b, w, want in (('and', 0xF0, 0x3C, 4, 0x30), ('or', 0xF0, 0x0C, 4, 0xFC), ('xor', 0xFF, 0x0F, 4, 0xF0),
                                 ('and', -1, 0x1FF, 1, 0xFF), ('xor', -1, 0, 4, 0xFFFFFFFF), ('xor', -1, 0, 8, -1),
                                 ('and', (1 << 64) + 5, -1, 8, 5), ('or', (1 << 64) + 5, 2, 8, 7), ('or', 1 << 63, 1, 8, 1 - (1 << 63)),
                                 ('and', (1 << 32) + 7, (1 << 40) + 5, 4, 5), ('xor', (1 << 63) + 1, (1 << 63) + 3, 8, 2)):
            self.assertEqual(const_of(alu(m, vconst(a), vconst(b), w, False, {})), want, (m, a, b, w))

    def test_a_contract_is_an_object(self):
        """A function whose contract is not an object is refused, not read as one with no arguments."""
        from mcv.contract import Contract
        for spec in ('rsi', ['rdi', 8], 1.5, None, 0, True):
            self.assertRaisesRegex(ValueError, 'f: bad contract', Contract, 'f', spec)
        self.assertEqual(Contract('f', {}).frame, 256)

    def test_certificate_numbers_are_plain(self):
        """Offsets are decimal digits with an optional sign, and sizes are integers: what int() or
        a comparison would also let through (spaces, underscores, other digits, true, 8.0) is refused."""
        from mcv.verifier import offset
        self.assertEqual([offset(k) for k in ('0', '12', '-8', '+5', '007')], [0, 12, -8, 5, 7])
        for k in (' 5', '5 ', '1_0', '\uff11\uff12', '\u0663', '', '-', '+-3', '--3', '9' * 21, 5, None):
            self.assertRaises(ValueError, offset, k)
        contracts, funcs, callees = load(build('good-gcc-O1', ['good.c'], configs()['gcc-O1']), 'good.json')
        tried, certs = set(), certify_all(contracts, funcs, callees)['functions']
        for name in contracts:
            cert = certs[name]
            check = lambda c: verify_function(funcs[name], contracts[name], callees, json.loads(json.dumps(c)))
            check(cert)
            for key, inv in cert['points'].items():
                forged = copy.deepcopy(cert)
                forged['points'][' ' + key] = forged['points'].pop(key)
                self.assertRaisesRegex(Reject, 'malformed', check, forged)
                tried.add('offset')
                top = [None, None, None, 1]
                for slot, size, malformed in (('-8', 8, False), ('-8', 8.0, True), ('-1', True, True), ('-8 ', 8, True),
                                              ('-0x8', 8, True)):
                    forged = copy.deepcopy(cert)
                    target = forged['points'][key]
                    (target[0] if isinstance(target, list) else target)['stack'] = {slot: [size, top]}
                    try:
                        check(forged)
                        why = None
                    except Reject as e:
                        why = str(e)
                    self.assertEqual(malformed, why is not None and why.startswith('malformed'), (slot, size, why))
                    tried.add((type(size), malformed))
                for width, malformed in ((1, False), (True, True), (8.0, True)):  # (a condition byte's width)
                    forged = copy.deepcopy(cert)
                    target = forged['points'][key]
                    (target[0] if isinstance(target, list) else target)['bools'] = {'rcx': ['e', 'rdx', width]}
                    try:
                        check(forged)
                        why = None
                    except Reject as e:
                        why = str(e)
                    self.assertEqual(malformed, why is not None and why.startswith('malformed'), (width, why))
                    tried.add(('width', type(width)))
        self.assertEqual(tried, {'offset', (int, False), (float, True), (bool, True), (int, True),
                                 ('width', int), ('width', bool), ('width', float)})

    def test_condition_bytes_are_checked_with_loop_symbols(self):
        """An invariant that defines a loop symbol states its condition bytes like any other: a state
        that knows nothing of the byte does not imply it. (They once went unchecked at such points.)"""
        from mcv.semantics import State, entails
        from mcv.domain import Val, exact, Aff, TOP, ZERO
        s = State([TOP] * 16, {}, {})
        s.regs[0] = Val(None, exact(Aff(5)))
        claim = {1: (4, (8, 2, TOP, None, ZERO, 'cmp', None))}  # cl is 1 exactly if "test rdx, rdx" gave 'e'
        plain = State([TOP] * 16, {}, {}, bools=dict(claim))
        self.assertEqual(entails(s, plain), 'the condition byte in rcx')
        sym = State([TOP] * 16, {}, {'v0': (0, 10)}, bools=dict(claim))
        sym.regs[0] = Val(None, exact(Aff.of(0, {'v0': 1})))
        self.assertEqual(entails(s, sym, {'v0': 0}), 'the condition byte in rcx')
        s.bools = dict(claim)
        self.assertIsNone(entails(s, sym, {'v0': 0}))

    def test_typed_values(self):
        """A number or a pointer to a T is a maybe-null pointer to a T; two pointers to a T need
        not be into the same object, so they are neither subtracted nor ordered."""
        from mcv.domain import Val, exact, Aff, ZERO, TOP, val_entails, meet_reg, vsub, vconst
        p, q = Val('*node', exact(Aff(0))), Val('?node', exact(Aff(0)))
        self.assertTrue(val_entails(p, q, {}) and val_entails(ZERO, q, {}))
        self.assertFalse(val_entails(q, p, {}) or val_entails(Val('*row', exact(Aff(0))), q, {}))
        self.assertEqual(meet_reg('*node', None), '?node')
        self.assertIs(meet_reg('*node', '*row'), False)
        self.assertIs(meet_reg('*node', 'rdi'), False)
        self.assertEqual(vsub(p, p), TOP)
        self.assertEqual(vsub(vconst(5), p), TOP)
        self.assertEqual(vsub(p, vconst(8)), Val('*node', exact(Aff(-8))))


@unittest.skipUnless(have('gcc'), 'needs gcc')
class CallTest(PairTest):
    """calls.s: pairs for calls through function pointers, under the types of calls.json."""

    def setUp(self):
        self.elf = build('calls', ['calls.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'calls.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 15)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_call_int', 'not a pointer to a function'), ('bad_call_null', 'may be null'),
                           ('bad_call_reader', 'pointer argument'), ('bad_install', 'not a pointer to unop'),
                           ('bad_install_peek', 'not a pointer to unop')):
            self.assertIn(text, results[name], name)

    def test_function_types(self):
        from mcv.contract import load_types
        t = load_types({'types': {'f': {'fn': {'args': {'rdi': {'obj': 'f'}}}}}})  # (may take itself)
        self.assertEqual(t['f'].contract.objs, {'rdi': ('f', False)})
        for bad in ({'f': {'fn': 5}}, {'f': {'fn': {}, 'size': 8}}, {'f': {'fn': {'args': {'rdi': {'obj': 'g'}}}}}):
            with self.assertRaises(ValueError, msg=str(bad)):
                load_types({'types': bad})
        path = os.path.join(_dir.name, 'badtype.json')
        for fn in ({'type': 'nope'}, {'type': 'row'}, {'type': 'f', 'frame': 8}):
            with open(path, 'w') as f:
                json.dump({'types': {'f': {'fn': {}}, 'row': {'size': 8}}, 'functions': {'g': fn}}, f)
            with self.assertRaises(ValueError, msg=str(fn)):
                load_contracts(path)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class VecTest(PairTest):
    """vec.s: pairs for SSE instructions."""

    def setUp(self):
        self.elf = build('vec', ['vec.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'vec.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 14)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_load16', 'movups'), ('bad_store16', 'movups'), ('bad_fp_branch', 'outside region'),
                           ('bad_ret16', 'outside the frame')):
            self.assertIn(text, results[name], name)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class BmiTest(PairTest):
    """bmi.s: pairs for BMI1, BMI2, movbe, crc32 and FMA."""
    NEVER_FAULT = {'bad_movbe_ro': 'the test gives the function memory it can write'}

    def setUp(self):
        self.elf = build('bmi', ['bmi.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'bmi.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 43)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_movbe_load', 'movbe'), ('bad_movbe_ro', 'read-only'), ('bad_crc', 'crc32'),
                           ('bad_mulx', 'mulx'), ('bad_fma32', 'vfmadd231ps'), ('bad_fma_ss', 'vfnmsub213ss'),
                           ('bad_flags', 'region'), ('bad_andn', 'region')):
            self.assertIn(text, results[name], name)

@unittest.skipUnless(have('gcc') and platform.machine() == 'x86_64', 'needs gcc on an x86-64 host (the emulator runs x87 on it)')
class X87Test(PairTest):
    """x87.s: pairs for every x87 instruction with a memory operand, and what the rest leave alone."""
    NEVER_FAULT = {'bad_redzone': 'the test stack goes further down'}

    def setUp(self):
        self.elf = build('x87', ['x87.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'x87.json')
        self.NEVER_FAULT = dict(X87Test.NEVER_FAULT, **{n: 'the test gives the function memory it can write'
                                                        for n in self.contracts if n.endswith('_ro')})

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 156)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
            if name.endswith('_ro'):
                self.assertIn('read-only', why, name)
        for name, text in (('bad_fld10', 'fld'), ('bad_fnsave108', 'fnsave'), ('bad_fldenv', 'fldenv'), ('bad_sw', 'region'),
                           ('bad_flags_fcomip', 'region'), ('bad_slot', 'rdi'), ('bad_redzone', 'stack')):
            self.assertIn(text, results[name], name)

    def test_sizes_on_this_processor(self):
        """Each instruction with a memory operand, run on the processor with and without REX.W (which the
        decoder ignores): a store writes exactly the bytes the decoder says, and what a load leaves in
        the x87 state does not depend on the bytes after them."""
        import ctypes
        import mmap
        import emu_x87
        from mcv.x86 import X87_MEM
        code = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        base = ctypes.addressof(ctypes.c_char.from_buffer(code))

        def run(insn, data, fill):  # fninit; fld1; the instruction on [rdi]; fnsave [rsi]; ret
            body = bytes.fromhex('dbe3d9e8') + insn + bytes.fromhex('dd36c3')
            code[0:len(body)] = body
            buf, state = ctypes.create_string_buffer(data + bytes([fill]) * 64, len(data) + 64), ctypes.create_string_buffer(108)
            ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(base)(ctypes.addressof(buf), ctypes.addressof(state))
            return buf.raw, state.raw[:12] + state.raw[28:]  # (without the addresses of the instruction and its operand)
        n = 0
        for op, row in X87_MEM.items():
            for k, e in enumerate(row):
                for rex in (b'', b'\x48') if e else ():
                    mnem, size = e
                    insn = rex + bytes([op, k << 3 | 7])
                    if mnem in emu_x87.STORES:
                        a, b = run(insn, bytes(size), 0)[0], run(insn, b'\xff' * size, 0xFF)[0]
                        self.assertEqual(max(i + 1 for i in range(size + 64) if a[i] != 0 or b[i] != 0xFF), size, insn.hex())
                    else:
                        data = (emu_x87.INIT + bytes(range(1, 109)))[:size] if size > 10 or mnem == 'fldcw' else bytes(range(1, size + 1))
                        a, b = run(insn, data, 0), run(insn, data, 0xFF)
                        self.assertEqual(a[1], b[1], insn.hex())
                        self.assertEqual((a[0][:size], b[0][:size]), (data, data), insn.hex())
                    n += 1
        self.assertEqual(n, 2 * 60)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class AvxTest(PairTest):
    """avx.s: pairs for AVX and AVX2 (VEX encodings, ymm registers), and for SSSE3 and SSE4.1 without VEX."""
    NEVER_FAULT = {'bad_store_ro': 'the test gives the function memory it can write',
                   'bad_maskstore_ro': 'the test gives the function memory it can write'}

    def setUp(self):
        self.elf = build('avx', ['avx.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'avx.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 58)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_stri_mem', 'pcmpistri'), ('bad_strm', 'pcmpistrm'), ('bad_stri', 'outside region'),
                           ('bad_maskload', 'vmaskmovps'), ('bad_maskstore', 'vmaskmovpd'), ('bad_maskstore_ro', 'read-only'),
                           ('bad_load32', 'vmovdqu'), ('bad_store32', 'vmovups'), ('bad_test', 'outside region'),
                           ('bad_spill', 'outside the frame'), ('bad_store_ro', 'read-only'),
                           ('bad_mask32', 'outside region'), ('bad_narrow', 'vcvtpd2ps')):
            self.assertIn(text, results[name], name)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class MaskTest(PairTest):
    """mask.s: pairs for masked moves whose mask is made of loop indices, lane by lane."""
    NEVER_FAULT = {'bad_fill_ro': 'the test gives the function memory it can write',
                   'bad_fill_ptr': 'numbers stored over pointers: only a function reading them back would suffer',
                   'bad_loop_call': 'this callee leaves the vector registers alone: one that did not would spoil the mask'}

    def setUp(self):
        self.elf = build('mask', ['mask.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'mask.json')

    def test_sign_bit_set_is_flipped(self):
        """... only where it was clear: in a number below 2**63."""
        from types import SimpleNamespace
        from mcv.domain import Aff
        from mcv.semantics import lane_or, SIGN
        x, sign = Aff.of(0, {'rsi': 2}), ('e', Aff(SIGN), False)
        for least, most, want in ((0, (1 << 62) - 1, ('e', x, True)), (0, 1 << 62, None), (-1, 7, None)):
            self.assertEqual(lane_or(SimpleNamespace(env={'rsi': (least, most)}, regs=None), ('e', x, False), sign), want)

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 32)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_tails', 'vpmaskmovq'), ('bad_shift_less', 'outside region'), ('bad_shift_zero', 'outside region'),
                           ('bad_first_odd', 'outside region'), ('bad_first_zero', 'outside region'),
                           ('bad_loop_bound', 'outside region'), ('bad_first_bound', 'outside region'), ('bad_first_opposite', 'outside region'),
                           ('bad_first_signs', 'outside region'), ('bad_first_moved', 'outside region'),
                           ('bad_loop_moved', 'outside region'), ('bad_loop_step', 'outside region'),
                           ('bad_loop_call', 'outside region'), ('bad_fill_ro', 'read-only'),
                           ('bad_fill_ptr', 'not a pointer to row'), ('bad_narrow_twice', 'outside region'),
                           ('bad_narrow_wide', 'outside region')):
            self.assertIn(text, results[name], name)

    def lanes_of_a_loop_symbol(self):
        """ok_tails: the bound of the inner, masked loop is n - 1 - i, set up in the outer loop, so the inner
        loop's invariant states a lane through the outer loop's symbol. It is checked like any other."""
        fn, contract = self.funcs['ok_tails'], self.contracts['ok_tails']
        cert = certify_all(self.contracts, self.funcs, self.callees)['functions']['ok_tails']
        verify_function(fn, contract, self.callees, cert)
        said = [(k, r, n) for k, p in cert['points'].items() if isinstance(p, dict) for r, ls in p.get('lanes', {}).items()
                for n, t in enumerate(ls) if t and isinstance(t[0], str) and 'v0' in t[0]]
        self.assertTrue(said)
        k, r, n = said[0]
        expr, flipped = cert['points'][k]['lanes'][r][n]
        for wrong, why in (([expr + '+1', flipped], 'a lane of ' + r), ([expr, not flipped], 'a lane of ' + r),
                           ([expr.replace('v0', 'v3'), flipped], 'loop symbol without a definition'),
                           ([expr.replace('v0', '2*v0'), flipped], 'a lane of ' + r)):
            forged = copy.deepcopy(cert)
            forged['points'][k]['lanes'][r][n] = wrong
            with self.assertRaisesRegex(Reject, why, msg=str(wrong)):
                verify_function(fn, contract, self.callees, forged)

    def test_lanes_in_invariants_are_checked(self):
        """The loop's invariant states what the vector registers set up before it hold, lane by lane.
        Stating anything else there, or in any other shape, is refused."""
        cert = certify_all(self.contracts, self.funcs, self.callees)['functions']['ok_loop']
        fn, contract = self.funcs['ok_loop'], self.contracts['ok_loop']
        verify_function(fn, contract, self.callees, cert)
        stated = [(k, r) for k, p in cert['points'].items() for r in p.get('lanes', {})]
        self.assertEqual(sorted({r for _, r in stated}), ['ymm0', 'ymm1', 'ymm2', 'ymm3'])
        head = stated[0][0]
        self.assertEqual(cert['points'][head]['lanes']['ymm2'], [['rsi-1', True]] * 4)
        self.assertEqual(cert['points'][head]['lanes']['ymm0'], [[k, False] for k in range(4)])
        for reg, lane, wrong in (('ymm2', 3, ['rsi', True]), ('ymm2', 0, ['rsi-1', False]), ('ymm0', 1, [0, False]),
                                 ('ymm3', 2, [0, False]), ('ymm1', 0, [-1, False]), ('ymm0', 2, ['rsi', False])):
            forged = copy.deepcopy(cert)
            forged['points'][head]['lanes'][reg][lane] = wrong
            with self.assertRaisesRegex(Reject, 'a lane of ' + reg, msg=str((reg, lane, wrong))):
                verify_function(fn, contract, self.callees, forged)
        forged = copy.deepcopy(cert)  # a register the code never set: nothing is known of it
        forged['points'][head]['lanes']['ymm9'] = [[0, False]] * 4
        with self.assertRaisesRegex(Reject, 'a lane of ymm9'):
            verify_function(fn, contract, self.callees, forged)
        for odd in ([['rsi-1', True]] * 3, [['rsi-1', 1]] * 4, [['rsi-1']] * 4, 'ymm2',
                    [['rsi-1', True, 0]] * 4, {'0': ['rsi-1', True]}):
            forged = copy.deepcopy(cert)
            forged['points'][head]['lanes']['ymm2'] = odd
            with self.assertRaisesRegex(Reject, 'bad vector lanes', msg=str(odd)):
                verify_function(fn, contract, self.callees, forged)
        for odd in ([['v0', False]] * 4, [['mod8(v0)', True]] * 4, [['rsi-v1', True]] * 4):  # (a loop symbol nothing defines)
            forged = copy.deepcopy(cert)
            forged['points'][head]['lanes']['ymm2'] = odd
            with self.assertRaisesRegex(Reject, 'loop symbol without a definition', msg=str(odd)):
                verify_function(fn, contract, self.callees, forged)
        forged = copy.deepcopy(cert)
        forged['points'][head]['lanes'] = {'xmm2': [None] * 4}
        with self.assertRaises(Reject):
            verify_function(fn, contract, self.callees, forged)
        self.lanes_of_a_loop_symbol()
        less = copy.deepcopy(cert)  # saying less is fine as long as the mask can still be worked out: here it cannot
        del less['points'][head]['lanes']['ymm2']
        with self.assertRaisesRegex(Reject, 'outside region'):
            verify_function(fn, contract, self.callees, less)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class GatherTest(PairTest):
    """gather.s: reads of a table at the indices in a vector register, bounded by what made them small."""

    def setUp(self):
        self.elf = build('gather', ['gather.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'gather.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 34)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertRegex(why or '%s was accepted' % name, 'gather.*(outside region|unbounded offset)')

    def test_index_is_signed(self):
        """An index of 4 bytes that may be anything may be negative, so no table is large enough for it."""
        spec = os.path.join(_dir.name, 'huge.json')
        for name, table, fine in (('bad_any', 4 << 32, False), ('bad_shift_signed', 4 << 32, False), ('bad_shift', 32, True)):
            with open(spec, 'w') as f:
                json.dump({'functions': {name: {'args': {'rdi': {'ptr': table}, 'rsi': {'ptr': 32}}}}}, f)
            contracts, funcs, callees = load(self.elf, spec)
            cert = certify_all(contracts, {name: funcs[name]}, callees)
            why = verify_all(contracts, {name: funcs[name]}, callees, cert, out=None)[name]
            if fine:
                self.assertIsNone(why)
            else:
                self.assertIn('unbounded offset', why or 'accepted')

    def test_decoding(self):
        for code, text in (('c4 e2 6d 90 04 8f', 'vpgatherdd ymm0,dword[rdi+ymm1*4],ymm2'),
                           ('c4 e2 69 90 04 8f', 'vpgatherdd xmm0,dword[rdi+xmm1*4],xmm2'),
                           ('c4 e2 ed 90 04 cf', 'vpgatherdq ymm0,qword[rdi+xmm1*8],ymm2'),
                           ('c4 e2 6d 91 04 8f', 'vpgatherqd xmm0,dword[rdi+ymm1*4],xmm2'),
                           ('c4 e2 ed 93 44 cf 08', 'vgatherqpd ymm0,qword[rdi+ymm1*8+8],ymm2'),
                           ('c4 e2 ed 92 04 cf', 'vgatherdpd ymm0,qword[rdi+xmm1*8],ymm2'),
                           ('c4 e2 69 93 04 a7', 'vgatherqps xmm0,dword[rdi+xmm4*4],xmm2'),   # (index 4 is xmm4, not none)
                           ('c4 02 35 90 04 c8', 'vpgatherdd ymm8,dword[r8+ymm9*8],ymm9'),
                           ('c4 02 2d 90 04 c8', 'vpgatherdd ymm8,dword[r8+ymm9*8],ymm10'),
                           ('c4 e2 6d 92 04 8d 10 00 00 00', 'vgatherdps ymm0,dword[ymm1*4+16],ymm2')):
            code = bytes.fromhex(code)
            if 'ymm9*8],ymm9' in text:  # one register as index and mask
                with self.assertRaisesRegex(Unsupported, 'used twice'):
                    decode(code, 0, 0)
                continue
            ins = decode(code, 0, 0)
            self.assertEqual((fmt(ins), ins.size), (text, len(code)))
        for code, why in (('c4 e2 75 90 04 8f', 'used twice'), ('c4 e2 7d 90 04 8f', 'used twice'),
                          ('c4 e2 6d 90 04 87', 'used twice'),                              # the destination as index
                          ('c4 e2 6d 90 c1', 'without a vector index'), ('c4 e2 6d 90 07', 'without a vector index'),
                          ('c4 e2 6c 90 04 8f', 'opcode'), ('66 0f 38 90 04 8f', 'opcode')):  # no 66; no VEX
            with self.assertRaisesRegex(Unsupported, why, msg=code):
                decode(bytes.fromhex(code), 0, 0)

    def test_bounds(self):
        """settle, bounds and small_result against registers of small widths, byte by byte."""
        from types import SimpleNamespace
        from mcv.domain import Aff
        from mcv.semantics import settle, bounds, small_result, ANY, WIDTHS
        rnd = random.Random(3)
        most = lambda b: tuple(max(int.from_bytes(b[i:i + n], 'little') for i in range(0, len(b), n)) for n in WIDTHS)
        under = lambda b, bs, msg: self.assertTrue(all(x <= y for x, y in zip(most(b), bs)), (msg, b.hex(), bs))
        lanes = lambda b: tuple(('e', Aff(int.from_bytes(b[i:i + 8], 'little', signed=True)), False) for i in range(0, 32, 8))
        reg = lambda: bytes(rnd.choice((0, 0, 1, 3, 15, 127, 128, 255)) for _ in range(32))
        join = lambda es, n: b''.join(e.to_bytes(n, 'little') for e in es)
        elems = lambda b, n: [int.from_bytes(b[i:i + n], 'little') for i in range(0, len(b), n)]
        for _ in range(3000):
            p, q = reg(), reg()
            self.assertEqual(bounds(SimpleNamespace(small={}, lanes={1: lanes(p)}), ('y', 1)), most(p))
            self.assertEqual(bounds(SimpleNamespace(small={}, lanes={1: lanes(p)}), ('x', 1)), most(p[:16]))
            k = rnd.randrange(4)  # one of the true bounds alone, and what follows from it
            small = {r: settle([m if j == k else top for j, (m, top) in enumerate(zip(most(b), ANY))]) for r, b in ((1, p), (2, q))}
            under(p, small[1], 'settle')
            st = SimpleNamespace(small=small, lanes={})
            run = lambda m, *ops: small_result(SimpleNamespace(mnem=m, ops=ops), st)
            under(bytes(x & y for x, y in zip(p, q)), run('vpand', ('y', 0), ('y', 1), ('y', 2)), 'vpand')
            under(p[16:], run('vextracti128', ('x', 0), ('y', 1), ('i', 1)), 'vextracti128')
            for m, a, b in (('bw', 1, 2), ('bd', 1, 4), ('bq', 1, 8), ('wd', 2, 4), ('wq', 2, 8), ('dq', 4, 8)):
                under(join(elems(p[:32 * a // b], a), b), run('vpmovzx' + m, ('y', 0), ('x', 1)), m)
            for m, n in (('w', 2), ('d', 4), ('q', 8)):
                c = rnd.choice((0, 1, 7, 8, 8 * n - 1, 8 * n, 200))
                under(join([x >> c for x in elems(p, n)], n), run('vpsrl' + m, ('y', 0), ('y', 1), ('i', c)), (m, c))
        self.assertEqual(bounds(SimpleNamespace(small={}, lanes={}), ('m', 7, None, 1, 0, 32)), ANY)
        # the others against the emulator (which test_fuzz holds against qemu)
        import emu_avx
        two = ['vpunpck%s%s' % (h, n) for h in 'lh' for n in ('bw', 'wd', 'dq', 'qdq')] + \
              ['vpor', 'vpxor', 'vpaddb', 'vpaddw', 'vpaddd', 'vpaddq']
        imm = ['vpshuflw', 'vpshufhw', 'vpshufd', 'vpsrldq', 'vpslldq', 'vpsllw', 'vpslld', 'vpsllq']
        useful = set()
        for _ in range(120):
            p, q = (bytes(x & rnd.choice((0, 1, 7, 127, 255)) if i % n == 0 else 0 for i, x in enumerate(reg()))
                    for n in (rnd.choice((1, 2, 4, 8)),) * 2)
            for w, size in (('x', 16), ('y', 32)):
                a, b = p[:size], q[:size]
                forms = [(m, (w, 0), (w, 1), (w, 2)) for m in two]
                forms += [(m, (w, 0), (w, 1), ('i', rnd.choice((0, 1, 2, 4, 6, 8, 12, 16, 27, 78, 200, 255)))) for m in imm]
                forms += [(m, (w, 0), (w, 1), (w, 2), ('i', rnd.choice((0, 2, 4, 8, 12, 15, 20, 24, 33, 170)))) for m in ('vpalignr', 'vpblendd')]
                if w == 'y':
                    forms += [('vpermq', ('y', 0), ('y', 1), ('i', rnd.randrange(256))),
                              ('vinserti128', ('y', 0), ('y', 1), ('x', 2), ('i', rnd.randrange(2)))]
                for m, *ops in forms:
                    c = SimpleNamespace(x=[0] * 3, xh=[0] * 3)
                    for r, v in ((1, a), (2, b)):
                        c.x[r], c.xh[r] = int.from_bytes(v[:16], 'little'), int.from_bytes(v[16:], 'little')
                    ins = SimpleNamespace(mnem=m, ops=tuple(ops), w=0, addr=0, size=0)
                    emu_avx.execute(ins, c, None, None, None, None, None)
                    k = rnd.randrange(4)
                    st = SimpleNamespace(lanes={}, small={r: settle([x if j == k else top for j, (x, top) in enumerate(zip(most(v), ANY))])
                                                          for r, v in ((1, a), (2, b))})
                    got = small_result(ins, st)
                    under(c.x[0].to_bytes(16, 'little') + c.xh[0].to_bytes(16, 'little'), got, (m, ops))
                    if got != ANY:
                        useful.add(m)
        self.assertEqual(useful, set(two + imm) | {'vpalignr', 'vpblendd', 'vpermq', 'vinserti128'})
        for m in ('vpaddsb', 'vpsubd', 'vpsrad', 'vpmovsxbd', 'pand', 'vpandn', 'por', 'vpermd'):
            self.assertIsNone(small_result(SimpleNamespace(mnem=m, ops=(('y', 0), ('y', 1), ('i', 1))), st), m)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class TableTest(PairTest):
    """jt.s: pairs for jumps through tables of relative offsets and of addresses (and bit tests)."""
    NEVER_FAULT = {'bad_writable_table': 'the table is as written; the point is that it might not have been',
                   'bad_rel_writable': 'the same, for offsets'}

    def setUp(self):
        self.elf = build('jt', ['jt.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'jt.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 9)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_rel_off_by_one', 'outside the function'), ('bad_abs_elsewhere', 'outside the function'),
                           ('bad_writable_table', 'not a pointer to a function'),
                           ('bad_rel_writable', 'not a pointer to a function')):
            self.assertIn(text, results[name], name)
        self.assertTrue(any('def' not in p and len(cert['functions']['ok_rel']['points']) >= 5
                            for p in cert['functions']['ok_rel']['points'].values()))  # (a point for each case)


class ReloadTest(PairTest):
    """reload.s: pairs for a byte compared in memory and read again, as compilers do before a jump
    table. The two reads are the same only with no store, call or change of address in between."""

    def setUp(self):
        self.elf = build('reload_s', ['reload.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'reload_s.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 8)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
                self.assertIn('outside region rsi', why, name)


class BitsTest(PairTest):
    """bits.s: pairs for xchg, bswap, bit scans and counts, single bits, double shifts and the
    carry flag. What these compute is not followed, only what any result must satisfy: a count is at
    most the width, a position below it if there is a bit to find, and the flags are forgotten."""

    NEVER_FAULT = {'bad_scan_ptr': 'the buffer would have to end at the top of the address space for the sum to be '
                                   'zero; the verifier does not reason about where a region lies',
                   'bad_dshift_cl': 'the processors tried clear the upper half of a 32-bit register even when the '
                                    'count is zero; the verifier relies on neither that nor the opposite'}

    def setUp(self):
        self.elf = build('bits_s', ['bits.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'bits.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 40)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        self.assertIn('read-only', results['bad_swap_mem'])
        self.assertIn('not a known pointer', results['bad_swap_ptr'])


    def test_refused_forms(self):
        """A bit operation on memory with the bit number in a register may reach beyond its operand;
        the 16-bit forms and conflicting prefixes are not in the subset."""
        for code in ('48 0f a3 07', '48 0f ab 07', '48 0f b3 07', '48 0f bb 07',   # bt, bts, btr, btc [rdi], rax
                     '66 0f ab c8', '66 0f a4 c8 03', '66 0f c8', '66 0f bc c1',   # 16-bit bts, shld, bswap, bsf
                     '66 f3 0f b8 c1', 'f2 0f bc c1', 'f2 48 0f b8 c1', '48 0f b8 c1',  # prefixes that mean something else, or none
                     '0f ba 07 05', '0f ba c8', 'f2 48 0f 12 c1',
                     'c4 e2 74 f2 c2', 'c4 e2 74 f3 ca', 'c4 e2 70 f3 c2', 'c4 e2 70 f3 e2',   # andn, blsr with L; group 17 /0, /4
                     'c4 e3 73 f0 c1 05', 'c4 e3 7f f0 c1 05', 'c4 e2 72 f6 c1',   # rorx with vvvv, with L; mulx with F3
                     '0f 38 f0 c1', '0f 38 f1 c1', '66 0f 38 f0 07', 'f3 0f 38 f0 07',   # movbe between registers, 16-bit, F3
                     '66 f2 0f 38 f1 07', 'f0 0f 38 f1 07',   # 16-bit crc32; lock movbe
                     'c4 e2 75 99 c2', 'c4 e2 71 95 c2', '66 0f 38 98 c1',
                     # x87: forms that are not there (D9 /1, DB /4 and /6, DD /5; d9 d1, d9 e2, d9 ef, da e8, db e0,
                     # dc d0, dd c8, de d0, de d8, df c0, df e1, df f8); a prefix that would change the size
                     # of the environment, or is not allowed; cut short
                     'd9 08', 'db 20', 'db 30', 'dd 28', 'd9 d1', 'd9 e2', 'd9 ef', 'da e8', 'db e0', 'dc d0',
                     'dd c8', 'de d0', 'de d8', 'df c0', 'df e1', 'df f8', '66 d9 00', '66 dd 30', 'f3 d9 c0', 'f2 d9 c0',
                     'f0 d9 00', 'f0 d9 18', '2e d9 00', 'd9', 'db 2c', 'f3 9b', '66 d9 e8',
                     # masked moves between registers, with W where it selects nothing, without VEX
                     'c4 e2 75 2c c1', 'c4 e2 75 2e c1', 'c4 e2 7d 8e c1', 'c4 e2 f5 2c 07', 'c4 e2 f5 2f 07',
                     '66 0f 38 2c 07', '66 0f 38 2e 07', '66 0f 38 8c 07', '66 48 0f 38 8e 07',
                     # string comparisons with L, with vvvv, with REX.W (64-bit lengths), without their prefix
                     'c4 e3 7d 63 c1 00', 'c4 e3 71 63 c1 00', '66 48 0f 3a 61 c1 00', 'c4 e3 f9 61 c1 00', '0f 3a 63 c1 00',
                     'f3 0f 3a 60 c1 00'):   # a scalar FMA with L; no such FMA                                   # 0F BA /0; a missing bit number
            with self.assertRaises(Unsupported, msg=code):
                decode(bytes.fromhex(code.replace(' ', '')), 0, 0x1000)
        for code, text in (('48 0f ba 2f 05', 'bts qword[rdi],5'), ('0f ba f0 1f', 'btr eax,31'), ('f3 48 0f bc c1', 'tzcnt rax,rcx'),
                           ('f3 0f bd c1', 'lzcnt eax,ecx'), ('f3 4c 0f b8 07', 'popcnt r8,qword[rdi]'), ('41 90', 'xchg r8d,eax'),
                           ('90', 'nop'), ('48 91', 'xchg rcx,rax'), ('86 e1', 'xchg cl,ah'), ('49 0f cf', 'bswap r15'),
                           ('c4 e2 f0 f2 07', 'andn rax,rcx,qword[rdi]'), ('c4 c2 78 f3 d9', 'blsi eax,r9d'),
                           ('c4 e3 fb f0 c1 c8', 'rorx rax,rcx,200'), ('c4 e2 e3 f6 c2', 'mulx rax,rbx,rdx'),
                           ('c4 e2 e8 f5 c1', 'bzhi rax,rcx,rdx'), ('c4 e2 6b f7 c1', 'shrx eax,ecx,edx'),
                           ('48 0f 38 f0 07', 'movbe rax,qword[rdi]'), ('0f 38 f1 07', 'movbe dword[rdi],eax'),
                           ('f2 0f 38 f0 c4', 'crc32 eax,ah'), ('f2 48 0f 38 f1 07', 'crc32 rax,qword[rdi]'),
                           ('c4 e2 f1 b9 07', 'vfmadd231sd xmm0,xmm1,qword[rdi]'),
                           ('c4 e2 75 a6 c2', 'vfmaddsub213ps ymm0,ymm1,ymm2'),
                           ('d9 07', 'fld dword[rdi]'), ('dd 07', 'fld qword[rdi]'), ('db 2f', 'fld tbyte[rdi]'),
                           ('db 7c 24 f0', 'fstp tbyte[rsp-16]'), ('df 2f', 'fild qword[rdi]'), ('df 3f', 'fistp qword[rdi]'),
                           ('dd 0f', 'fisttp qword[rdi]'), ('d9 2f', 'fldcw word[rdi]'), ('d9 3f', 'fnstcw word[rdi]'),
                           ('dd 3f', 'fnstsw word[rdi]'), ('df e0', 'fnstsw ax'), ('d9 37', 'fnstenv x87env[rdi]'),
                           ('dd 27', 'frstor x87state[rdi]'), ('41 d8 04 24', 'fadd dword[r12]'), ('de 07', 'fiadd word[rdi]'),
                           ('d8 c1', 'fadd st,st(1)'), ('dc c1', 'fadd st(1),st'), ('dc e1', 'fsubr st(1),st'),
                           ('de e9', 'fsubp st(1),st'), ('de f1', 'fdivrp st(1),st'), ('db e9', 'fucomi st,st(1)'),
                           ('df f2', 'fcomip st,st(2)'), ('da d3', 'fcmovbe st,st(3)'), ('d9 cf', 'fxch st(7)'),
                           ('48 d9 e8', 'fld1'), ('9b', 'fwait'), ('dd 05 10 00 00 00', 'fld qword[rip:1016]'),
                           ('c4 e2 75 2c 07', 'vmaskmovps ymm0,ymm1,ymmword[rdi]'), ('c4 e2 f1 8e 07', 'vpmaskmovq xmmword[rdi],xmm1,xmm0'),
                           ('c4 e2 6d 2f 0f', 'vmaskmovpd ymmword[rdi],ymm2,ymm1'), ('c4 e2 71 8c 07', 'vpmaskmovd xmm0,xmm1,xmmword[rdi]'),
                           ('66 0f 3a 63 c1 0c', 'pcmpistri xmm0,xmm1,12'), ('66 44 0f 3a 60 07 40', 'pcmpestrm xmm8,xmmword[rdi],64'),
                           ('c4 e3 79 61 ca 01', 'vpcmpestri xmm1,xmm2,1'), ('c4 e3 79 62 07 00', 'vpcmpistrm xmm0,xmmword[rdi],0'),
                           ('66 0f 38 10 c1', 'pblendvb xmm0,xmm1,xmm0'), ('66 44 0f 38 14 07', 'blendvps xmm8,xmmword[rdi],xmm0'),
                           ('66 0f 38 15 ca', 'blendvpd xmm1,xmm2,xmm0')):   # the blends that select by xmm0
            self.assertEqual(fmt(decode(bytes.fromhex(code.replace(' ', '')), 0, 0x1000)), text)


class StringTest(PairTest):
    """str.s: pairs for rep stos and rep movs (all their elements are one access, and the registers
    end where the instruction leaves them), the lock prefix, cmpxchg and xadd."""

    def setUp(self):
        self.elf = build('str_s', ['str.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'str.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 52)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        self.assertIn('read-only', results['bad_fill_ro'])
        self.assertIn('count', results['bad_count'])
        self.assertIn('count', results['bad_neg'])
        self.assertIn('frame', results['bad_frame'])


class ClampTest(PairTest):
    """clamp.s: pairs for a bound chosen by cmov. Its two outcomes go on apart, so the one where it
    does not move is checked too."""

    def setUp(self):
        self.elf = build('clamp_s', ['clamp.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'clamp_s.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 8)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        self.cases_are_checked()
        # the safe twin's certificate (same layout) against the unsafe one: refused where the cmov stays
        with self.assertRaisesRegex(Reject, 'does not imply'):
            verify_function(self.funcs['bad_head'], self.contracts['bad_head'], self.callees, cert['functions']['ok_head'])


    def cases_are_checked(self):
        """A point may carry several invariants (cases), of which a state reaching it must imply one.
        clang's unrolled head32 needs them: the bound is n on one side of the cmov and 32 on the other."""
        if 'clang-O3' not in configs():
            return
        contracts, funcs, callees = load(build('clamp-clang-O3', ['clamp.c'], configs()['clang-O3']), 'clamp.json')
        fn, c = funcs['head32'], contracts['head32']
        cert = certify_all(contracts, funcs, callees)['functions']['head32']
        verify_function(fn, c, callees, cert)
        many = {k: p for k, p in cert['points'].items() if isinstance(p, list)}
        self.assertTrue(many)
        needed = 0
        for k, cases in many.items():
            for drop in range(len(cases)):  # without a case that is needed, some state implies none of the rest
                forged = copy.deepcopy(cert)
                forged['points'][k] = cases[:drop] + cases[drop + 1:]
                try:
                    verify_function(fn, c, callees, forged)
                except Reject as e:
                    self.assertIn('does not imply', str(e))
                    needed += 1
        self.assertGreaterEqual(needed, 4)  # (some are implied by another, at the returns)
        for k, cases in many.items():
            for bad, text in (([], 'too many cases'), ((cases * 33)[:33], 'too many cases'), ([cases[0], 7], 'malformed')):
                forged = copy.deepcopy(cert)
                forged['points'][k] = bad
                with self.assertRaisesRegex(Reject, text):
                    verify_function(fn, c, callees, forged)
            forged['points'][k] = (cases * 32)[:32]  # (as many as there may be)
            verify_function(fn, c, callees, forged)
        k = next(iter(many))  # a case that is not true is harmless only if nothing has to imply it: adding a
        forged = copy.deepcopy(cert)  # false one (an impossible range) changes nothing, as no state implies it
        false = copy.deepcopy(many[k][0])
        false.setdefault('env', {})['rsi'] = [5, 5]
        forged['points'][k] = many[k] + [false]
        try:
            verify_function(fn, c, callees, forged)
        except Reject:
            pass  # (its own walk may fail a check: also fine)


class ColdTest(PairTest):
    """cold.s: pairs for code in "f.cold" symbols, which belong to f and to no other function."""

    def setUp(self):
        self.elf = build('cold_s', ['cold.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'cold_s.json')

    def test_safe_accepted_unsafe_rejected(self):
        self.assertEqual({n: len(f.parts) for n, f in self.funcs.items() if len(f.parts) > 1},
                         {'ok_get': 2, 'bad_get': 2, 'ok_back': 2, 'bad_back': 2})
        self.assertIn('lost.cold', self.funcs)  # (no function "lost": it stays a symbol of its own)
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 6)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name in ('bad_borrow', 'bad_orphan'):
            self.assertIn('without a contract', results[name], name)
        self.assertTrue(any(int(k) < 0 for k in cert['functions']['ok_get']['points']) or
                        any(int(k) >= len(self.funcs['ok_get'].code) for k in cert['functions']['ok_get']['points']))
        forged = copy.deepcopy(cert['functions']['ok_get'])  # a point between the parts is refused
        lo, hi = sorted(self.funcs['ok_get'].spans)
        forged['points'][str(lo[1] - self.funcs['ok_get'].addr)] = {'regs': {}}
        with self.assertRaisesRegex(Reject, 'outside the function'):
            verify_function(self.funcs['ok_get'], self.contracts['ok_get'], self.callees, forged)


class FieldTest(PairTest):
    """fields.s: pairs for buffers whose length another field of the record holds."""
    NEVER_FAULT = {'bad_child_alias': 'the runs never make the two records one; the point is that they may be'}

    def setUp(self):
        self.elf = build('fields_s', ['fields.s'], ['gcc'])
        self.contracts, self.funcs, self.callees = load(self.elf, 'fields_s.json')

    def test_safe_accepted_unsafe_rejected(self):
        cert = certify_all(self.contracts, self.funcs, self.callees)
        results = verify_all(self.contracts, self.funcs, self.callees, cert, out=None)
        self.assertEqual(len(results), 24)
        for name, why in results.items():
            if name.startswith('ok_'):
                self.assertIsNone(why, '%s: %s' % (name, why))
            else:
                self.assertIsNotNone(why, '%s was accepted' % name)
        for name, text in (('bad_grow', 'holds a buffer or its length'), ('bad_grow_top', 'holds a buffer or its length'),
                           ('bad_wrong_type', 'argument rdi may not be a pointer to wide'), ('bad_grow_byte', 'holds a buffer or its length'),
                           ('bad_repoint', 'holds a buffer or its length'), ('bad_clear_ro', 'read-only region rdif0'),
                           ('bad_pass_bytes', 'pointer argument rdi'), ('bad_grow_other', 'holds a buffer or its length'),
                           ('bad_maybe_null', 'argument rdi may not be a pointer to vec')):
            self.assertIn(text, results[name], name)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class BadTest(unittest.TestCase):
    def test_unsafe_code_is_rejected(self):
        contracts, funcs, callees = load(bad_elf(), 'bad.json')
        cert = certify_all(contracts, funcs, callees)
        results = verify_all(contracts, funcs, callees, cert, out=None)
        self.assertIsNone(results.pop('first8'))
        self.assertGreater(len(results), 20)
        for name, why in results.items():
            self.assertIsNotNone(why, '%s was accepted' % name)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class HistoryTest(unittest.TestCase):
    """hist.s: unsafe code modelled on bugs of MiSFIt, PittSFIeld, Native Client, Lucet and VeriWasm."""
    FAULTS = ('h_alloca', 'h_creep', 'h_caller_frame', 'h_guard_skip', 'h_check_late', 'h_check_narrow',
              'h_no_base', 'h_opsize', 'h_trusts_rbx')
    REFUSED = ('h_halt', 'h_string', 'h_segment', 'h_addr32')   # the decoder does not accept these at all

    def setUp(self):
        self.contracts, self.funcs, self.callees = load(build('hist', ['hist.s'], ['gcc']), 'hist.json')
        self.cert = certify_all(self.contracts, self.funcs, self.callees)

    def test_each_is_rejected(self):
        results = verify_all(self.contracts, self.funcs, self.callees, self.cert, out=None)
        self.assertEqual(len(results), 19)
        self.assertIsNone(results.pop('h_ok'))
        self.assertIsNone(results.pop('h_trusts_rbx'))           # see test_a_caller_is_only_as_good_as_its_callees
        for name, why in results.items():
            self.assertIsNotNone(why, '%s was accepted' % name)
            self.assertEqual('unsupported' in why, name in self.REFUSED, '%s: %s' % (name, why))
        # the reasons are the intended ones, not accidents
        for name, text in (('h_alloca', 'stack pointer'), ('h_creep', 'stack pointer'), ('h_guard_skip', 'stack pointer'),
                           ('h_caller_frame', 'outside the frame'), ('h_check_late', 'outside region'),
                           ('h_check_narrow', 'outside region'), ('h_data_as_code', 'jmp_ind'),
                           ('h_call_checked', 'call_ind'), ('h_call_mid', 'without a contract'),
                           ('h_table_jump', 'not a known pointer'),  # (its table is in .text: not data) ('h_no_base', 'callee contract'),
                           ('h_breaks_rbx', 'callee-saved'), ('h_opsize', 'read-only')):
            self.assertIn(text, results[name], name)

    def test_no_certificate_helps(self):
        rnd, tried = random.Random(5), 0
        for name, c in self.cert['functions'].items():
            if name in ('h_ok', 'h_trusts_rbx'):
                continue
            for forged in [{'points': {}}] + [mutate(c, rnd) for _ in range(60)]:
                tried += 1
                try:
                    verify_function(self.funcs[name], self.contracts[name], self.callees, forged)
                except Reject:
                    continue
                self.fail('%s accepted with %s' % (name, json.dumps(forged)))
        self.assertGreater(tried, 1000)

    def test_they_do_go_wrong(self):
        by_addr = {f.addr: f for f in self.funcs.values()}
        for name in self.FAULTS:
            faults = 0
            for seed in range(40):
                cpu, mem, _, _ = make_run(self.contracts, self.funcs, name, random.Random(seed))
                try:
                    run_concrete(by_addr, self.funcs[name].addr, cpu, mem)
                except Fault:
                    faults += 1
            self.assertGreater(faults, 0, name)

    def test_a_caller_is_only_as_good_as_its_callees(self):
        """A function is checked against the contracts of what it calls, and against the calling
        convention. Alone, a caller of a function that breaks the convention verifies; the
        program does not, and the command line says so."""
        verify_function(self.funcs['h_trusts_rbx'], self.contracts['h_trusts_rbx'], self.callees,
                        self.cert['functions']['h_trusts_rbx'])
        with self.assertRaises(Reject):
            verify_function(self.funcs['h_breaks_rbx'], self.contracts['h_breaks_rbx'], self.callees,
                            self.cert['functions']['h_breaks_rbx'])
        path = os.path.join(_dir.name, 'hist.cert.json')
        with open(path, 'w') as f:
            json.dump(self.cert, f)
        run = subprocess.run([sys.executable, '-m', 'mcv', 'verify', build('hist', ['hist.s'], ['gcc']),
                              os.path.join(PROGRAMS, 'hist.json'), path], capture_output=True, text=True,
                             cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn('2 of 19 functions verified', run.stdout)


def mutate(cert, rnd):
    """A randomly damaged copy of a certificate."""
    cert = copy.deepcopy(cert)
    junk = [0, 1, -1, 8, 4096, -(1 << 63), 1 << 70, None, True, 1.5, [], {}, 'rsi', 'rdi', 'stack', '4*rsi-4',
            'rsi+1', '8*rsi', 'nonsense', '', [2, 0], [2, 1], ['rdi', 0, 'rsi-2', 2, 'rsi'], 'mod8(rsi)', 'rsi-mod8(rsi)-8', 'mod3(rsi)', ['-rsi+8'], ['rdx-rsi'], 'mod8(7*rdi)', 'mod8(rsi', 'rsi_8_9', 'mod08(rsi)', 'x_8_0', [None, None, None, 1], [None, 0, 0, 0], ['rdi', 0, 0, 0],
            ['rdi', 0, '8*rsi-8', 8], ['stack', 0, 0, 0], [None, 'rsi', 'rsi', 0],
            'v0', 'v0+1', 'rsi-v0', '8*v0', [None, 'v0', 'v0', 0], [None, 0, 'v0', 1], {'v0': 'rax'}, {'v0': 'rcx'},
            ['rdi', 8], [None, 'rsi'], ['stack', -8], [None, 'v0'], ['nowhere', 0], [None], [None, 1, 2],
            ['v0-rsi+1'], ['-v0'], 'mod8(v0)', False, ['rsi-1', True], [0, False], [[0, False], None, None, None],
            [['rsi-1', True]] * 4, [['rsi-1', True], ['rsi', True], ['rsi-1', False], ['v0', True]],
            {'ymm2': [['rsi-1', True]] * 4}, {'ymm0': [[0, False]] * 4, 'ymm16': [None] * 4}]
    for _ in range(rnd.randint(1, 3)):
        node, path = cert, []
        while isinstance(node, (dict, list)) and node and (not path or rnd.random() < 0.85):
            key = rnd.choice(list(node)) if isinstance(node, dict) else rnd.randrange(len(node))
            path.append((node, key))
            node = node[key]
        if not path:
            continue
        parent, key = path[-1]
        op = rnd.random()
        if op < 0.25 and isinstance(parent, dict):
            del parent[key]
        elif op < 0.4 and isinstance(parent[key], int) and not isinstance(parent[key], bool):
            parent[key] += rnd.choice((-8, -4, -1, 1, 4, 8))
        elif op < 0.5 and isinstance(parent, dict):
            parent[rnd.choice(['0', '5', '-8', 'rax', 'rsp', 'regs', 'env', 'stack', '99999', 'rsi%', 'rsi', '<=', 'mod8(rsi)', 'def', 'v0', 'v1', 'lanes', 'ymm0', 'ymm2', 'ymm5'])] = rnd.choice(junk)
        elif op < 0.75 and isinstance(parent[key], str):  # a near miss: the same expression, slightly off
            parent[key] = rnd.choice((parent[key] + '+1', parent[key] + '-1', parent[key] + '+v0', parent[key] + '-8',
                                      '2*' + parent[key], parent[key].replace('v0', 'v1'),
                                      parent[key].replace('rsi', 'rdx'), parent[key].replace('8*', '4*')))
        else:
            parent[key] = rnd.choice(junk)
    return cert


@unittest.skipUnless(have('gcc'), 'needs gcc')
class TamperTest(unittest.TestCase):
    def test_forged_certificates_never_help_unsafe_code(self):
        contracts, funcs, callees = load(bad_elf(), 'bad.json')
        cert = certify_all(contracts, funcs, callees)['functions']
        rnd = random.Random(3)
        for name in contracts:
            if name == 'first8':
                continue
            for _ in range(150):
                with self.assertRaises(Reject, msg=name):  # any other exception is a verifier bug
                    verify_function(funcs[name], contracts[name], callees, mutate(cert[name], rnd))

    def test_wishful_invariants_are_refuted(self):
        """Certificates that assert exactly the facts unsafe code would need.

        For every certified point and register, try a pool of plausible-looking
        but false invariants (index below the length, pointer inside its region,
        stack pointer at its entry value, ...). The verifier must notice that the
        code does not establish them.
        """
        contracts, funcs, callees = load(bad_elf(), 'bad.json')
        cert = certify_all(contracts, funcs, callees)['functions']
        his = [0, 7, 'rsi-1', 'rsi', '4*rsi-4', '8*rsi-8', '4*rsi', '8*rsi']
        pool = [[None, lo, hi, st] for lo in (0, 1) for hi in his for st in (1, 4, 8)]
        pool += [['rdi', lo, hi, st] for lo in (0, 4, 8) for hi in his for st in (1, 4, 8)]
        pool += [['stack', 0, 0, 0], ['stack', -8, -8, 0], ['rdi', 0, 'rsi-2', 2, 'rsi'], ['rdi', 0, 'rsi-1', 2, 'rsi+1'],
                 ['rdi', 8, '8*rsi-16', 16, '8*rsi'], [None, 0, 'rsi-2', 2, 'rsi'],
                 [None, 0, 'rsi-mod4(rsi)-4', 4, 0], [None, 0, 'rsi-4', 4, 0], [None, 0, 'rsi-mod8(rsi)-4', 4, 0],
                 ['rdi', 0, '8*rsi-8*mod4(rsi)', 8, 0], ['rdi', 0, '8*rsi-8*mod8(rsi)', 8, 0],
                 [None, 'mod4(rsi)', 'mod4(rsi)', 0], [None, 0, 'mod4(rsi)-1', 1], [None, 0, 'mod8(rsi)-1', 1]]
        tried = 0
        for name, c in cert.items():
            for point in c['points']:
                for reg in REGS:
                    for v in pool:
                        forged = copy.deepcopy(c)
                        forged['points'][point]['regs'][reg] = v
                        tried += 1
                        with self.assertRaises(Reject, msg='%s@%s %s=%s' % (name, point, reg, v)):
                            verify_function(funcs[name], contracts[name], callees, forged)
        self.assertGreater(tried, 5000)

    def test_forged_inequality_facts_are_refuted(self):
        """A certificate may not simply assert the inequality unsafe code would need."""
        facts = ['-rsi+8', '-rsi+16', 'rdx-rsi+1', 'rcx-rsi+1', 'mod8(7*rdi)-rsi+8', '-rsi+mod8(rsi)+8', 'rsi', '1',
                 '8*rdx-8*rsi+8', 'rax-rsi+1', '-rdi']
        tried = 0
        for elf, spec in ((bad_elf(), 'bad.json'), (build('extra', ['extra.s'], ['gcc']), 'extra.json')):
            contracts, funcs, callees = load(elf, spec)
            cert = certify_all(contracts, funcs, callees)['functions']
            for name, c in cert.items():
                if name == 'first8' or name.startswith('ok_'):
                    continue
                for point in c['points']:
                    for k in range(len(facts)):
                        forged = copy.deepcopy(c)
                        forged['points'][point].setdefault('env', {})['<='] = facts[k:k + 2]
                        tried += 1
                        with self.assertRaises(Reject, msg='%s@%s %s' % (name, point, facts[k:k + 2])):
                            verify_function(funcs[name], contracts[name], callees, forged)
        self.assertGreater(tried, 250)

    def test_forged_parity_fact_is_refuted(self):
        """A certificate may not simply assert that the length is even."""
        contracts, funcs, callees = load(bad_elf(), 'bad.json')
        name = 'fill_pairs'
        cert = certify_all(contracts, funcs, callees)['functions'][name]
        head = min(cert['points'], key=int)
        for parity in (0, 1):
            forged = copy.deepcopy(cert)
            forged['points'][head]['regs']['rdi'] = ['rdi', 0, 'rsi-2', 2]
            forged['points'][head]['env'] = {'rsi': [2, 1000000000], 'rsi%': [2, parity]}
            with self.assertRaises(Reject) as cm:
                verify_function(funcs[name], contracts[name], callees, forged)
            self.assertIn('congruence', str(cm.exception))

    def test_ranges_bounded_by_facts(self):
        """gcc -O3's fill: after a split cmov, one way into a point knows n <= m + 7 with m <= 7 only as
        facts. The point's range for n is implied through them; one less than that is not."""
        if 'gcc-O3' not in configs():
            self.skipTest('needs gcc')
        contracts, funcs, callees = load(build('good-gcc-O3', ['good.c'], configs()['gcc-O3']), 'good.json')
        cert = certify_all(contracts, funcs, callees)['functions']['fill']
        verify_function(funcs['fill'], contracts['fill'], callees, cert)
        tight = [k for k, p in cert['points'].items() if p.get('env', {}).get('rsi', [0, 0])[1] == 14]
        self.assertTrue(tight)
        for k in tight:
            forged = copy.deepcopy(cert)
            forged['points'][k]['env']['rsi'] = [forged['points'][k]['env']['rsi'][0], 13]
            with self.assertRaises(Reject, msg=k):
                verify_function(funcs['fill'], contracts['fill'], callees, forged)

    def test_loop_symbol_certificates_are_checked(self):
        """Malformed or wishful uses of loop symbols in a certificate."""
        contracts, funcs, callees = load(build('extra', ['extra.s'], ['gcc']), 'extra.json')
        cert = certify_all(contracts, funcs, callees)['functions']
        tried = 0
        for ok in ('ok_countdown', 'ok_spread', 'ok_pack', 'ok_meet', 'ok_tri', 'ok_tridown', 'ok_block', 'ok_borrow'):
            good = cert[ok]
            verify_function(funcs[ok], contracts[ok], callees, good)
            heads = [k for k, p in good['points'].items() if 'def' in p]
            self.assertEqual(bool(heads), ok != 'ok_meet', ok)   # that one needs no loop symbol

            def variants():
                for k in heads:
                    p = good['points'][k]
                    yield k, {x: y for x, y in p.items() if x != 'def'}
                    for change in ({}, [], 'rax'):
                        yield k, dict(p, **{'def': change})
                    spare = next(v for v in ('v0', 'v1', 'v2', 'v3') if v not in p['def'])
                    for sym, reg in p['def'].items():
                        for change in ({sym: 'cs'}, {'v9': reg}, {spare: reg}, {sym: 7}, {'rax': reg}):
                            yield k, dict(p, **{'def': dict(p['def'], **change)})
                        yield k, dict(p, **{'def': {x: y for x, y in p['def'].items() if x != sym}})
                        if len(p['def']) > 1:                        # every symbol defined by the same register
                            yield k, dict(p, **{'def': {x: reg for x in p['def']}})
                        yield k, dict(p, env=dict(p.get('env', {}), **{sym + '%': [2, 0]}))
                        yield k, dict(p, env=dict(p.get('env', {}), **{sym: [1, 5]}))            # not true on entry
                        yield k, dict(p, env=dict(p.get('env', {}), **{'<=': [sym]}))            # not kept by the loop
                        yield k, dict(p, env=dict(p.get('env', {}), **{'<=': ['mod8(%s)-1' % sym]}))
                        for r, val in p['regs'].items():
                            if not isinstance(val, list):
                                continue
                            for i in (1, 2) if len(val) > 2 else (1,):  # (an exact value is a pair)
                                if isinstance(val[i], str) and sym in val[i] and r != reg:
                                    for wrong in (val[i] + '+1', val[i] + '-1', val[i] + '+' + sym, val[i] + '-rsi'):
                                        new = list(val)
                                        new[1:3] = [wrong] * (len(new[1:3]))
                                        yield k, dict(p, regs=dict(p['regs'], **{r: new}))
                                    break
            for k, p in variants():
                forged = copy.deepcopy(good)
                forged['points'][k] = p
                tried += 1
                with self.assertRaises(Reject, msg='%s@%s %s' % (ok, k, json.dumps(p))):
                    verify_function(funcs[ok], contracts[ok], callees, forged)
            # the unsafe twin has the same layout: neither the safe one's certificate nor
            # variations of its numbers may be accepted for it
            bad = 'bad_' + ok[3:]
            self.assertEqual(len(funcs[bad].code), len(funcs[ok].code))
            text = json.dumps(good)
            numbers = sorted(set(re.findall(r'(?<![\w.])-?\d+(?=[*+\-"])', text)))
            trials = [text] + [re.sub(r'(?<![\w.])%s(?=[*+\-"])' % re.escape(n), str(int(n) + delta), text)
                               for n in numbers for delta in (-2, -1, 1, 2, 8)]
            for t in trials:
                tried += 1
                with self.assertRaises(Reject, msg='%s: %s' % (bad, t)):
                    verify_function(funcs[bad], contracts[bad], callees, json.loads(t))
        self.assertGreater(tried, 400)

    def test_accepted_certificates_are_true(self):
        """Damage certificates of safe code at random; whatever the verifier still accepts
        must describe every concrete run (each invariant is checked as execution passes it)."""
        accepted = 0
        for prog, elf, spec in (('rel', build('rel-gcc-O1', ['rel.c'], configs()['gcc-O1']), 'rel.json'),
                                ('nest', build('nest-gcc-O2', ['nest.c'], configs()['gcc-O2']), 'nest.json'),
                                ('extra', build('extra', ['extra.s'], ['gcc']), 'extra.json'),
                                ('good', build('good-gcc-O2', ['good.c'], configs()['gcc-O2']), 'good.json')):
            contracts, funcs, callees = load(elf, spec)
            cert = certify_all(contracts, funcs, callees)
            by_addr = {f.addr: f for f in funcs.values()}
            rnd = random.Random(21)
            for name in contracts:
                if name.startswith('bad_') or not cert['functions'][name]['points']:
                    continue
                for _ in range(60):
                    damaged = mutate(cert['functions'][name], rnd)
                    try:
                        verify_function(funcs[name], contracts[name], callees, damaged)
                    except Reject:
                        continue
                    accepted += 1
                    whole = dict(cert, functions=dict(cert['functions'], **{name: damaged}))
                    points = parsed(whole, contracts, funcs, callees)
                    for _ in range(4):
                        cpu, mem, _, _ = make_run(contracts, funcs, name, rnd)
                        run_checked(by_addr, callees, funcs[name].addr, cpu, mem, points=points)
        self.assertGreater(accepted, 50)

    def test_damaged_certificates_never_crash(self):
        contracts, funcs, callees = load(build('good-gcc-O1', ['good.c'], configs()['gcc-O1']), 'good.json')
        cert = certify_all(contracts, funcs, callees)['functions']
        rnd, rejected = random.Random(4), 0
        for name in contracts:
            for _ in range(150):
                try:
                    verify_function(funcs[name], contracts[name], callees, mutate(cert[name], rnd))
                except Reject:
                    rejected += 1
        self.assertGreater(rejected, 100)


# ------------------------------------------------------------------ dynamic cross-check

def reaches(funcs, name):
    """The functions that name calls or jumps to, directly or through others, and itself."""
    by_addr = {f.addr: n for n, f in funcs.items()}
    out, todo = set(), [name]
    while todo:
        n = todo.pop()
        if n in out:
            continue
        out.add(n)
        for base, code in funcs[n].parts:
            off = 0
            while off < len(code):
                try:
                    i = decode(code, off, base + off)
                except Unsupported:
                    break
                if i.mnem in ('call', 'jmp', 'jcc') and i.target in by_addr:
                    todo.append(by_addr[i.target])
                off += i.size
    return out


_RELATED = {}


def related(tag, cmd):
    """relate.c built by cmd and certified, once for all tests: without the known gaps, and with the unsafe
    functions at two settings only (a rejection is what takes the analyzer long)."""
    if tag not in _RELATED:
        contracts, funcs, callees = load(build('relate-' + tag, ['relate.c'], cmd), 'relate.json')
        contracts = {n: c for n, c in contracts.items()
                     if (tag, n) not in KNOWN_GAPS and (not n.startswith('bad_') or tag in ('gcc-O2', 'clang-O2'))}
        _RELATED[tag] = contracts, funcs, callees, json.loads(json.dumps(certify_all(contracts, funcs, callees, jobs=min(16, os.cpu_count() or 1))))
    return _RELATED[tag]


# which functions of everyday.c at which settings (None: all but the slow one, three loops in each other; ALL: all)
ALL = ('*',)
EVERYDAY = {'gcc-O1': ALL, 'gcc-O2': None, 'gcc-Os': ('shell',), 'clang-O1': ALL, 'clang-Os': None, 'clang-O2': ('words', 'upperb', 'unrle', 'bad_unrle', 'counting', 'bad_counting', 'ringput', 'bad_ringput')}
_EVERYDAY = {}


def everyday(tag):
    """everyday.c at a setting, certified, once for all tests."""
    if tag not in _EVERYDAY:
        contracts, funcs, callees = load(build('everyday-' + tag, ['everyday.c'], configs()[tag] + ['-msse2'], FP_BASE), 'everyday.json')
        names = EVERYDAY[tag]
        contracts = {n: c for n, c in contracts.items() if (names == ALL or (n in names if names else n != 'shell')) and (tag, n) not in KNOWN_GAPS}
        _EVERYDAY[tag] = contracts, funcs, callees, json.loads(json.dumps(certify_all(contracts, funcs, callees, jobs=min(16, os.cpu_count() or 1))))
    return _EVERYDAY[tag]


def make_run(contracts, funcs, name, rnd, small=24):
    """Random concrete entry state satisfying the contract. Returns (cpu, mem, buffers, ints)."""
    c = contracts[name]
    cpu, mem = Cpu([rnd.getrandbits(64) for _ in range(16)], [rnd.getrandbits(128) for _ in range(16)]), Mem()
    ints = {r: rnd.randint(lo, min(hi, max(lo, small))) for r, (lo, hi) in c.ints.items()}
    for r, v in ints.items():
        # (a 32-bit argument: the upper half is whatever the caller left there)
        cpu.r[REGS.index(r)] = rnd.getrandbits(32) << 32 | (v & 0xFFFFFFFF) if r in c.narrow else v & M64
    bufs, base = {}, 0x10000000 + rnd.randrange(16)  # any alignment
    heap, mem.objects = [0x30000000], {}

    def new_obj(t, depth):
        """A fresh object of type t whose pointer fields hold what the type says: nullable chains
        end in null after a few links, a non-null field may close a cycle."""
        ty = c.types[t]
        if ty.fn is not None:  # a function of the type: one that implements it
            return funcs[rnd.choice(sorted(n for n, cc in contracts.items() if cc.fntype == t))].addr
        a = heap[0] + rnd.randrange(8) * 8
        heap[0] = a + ty.size + 0x1000                                  # unmapped gap after each
        data = bytearray(rnd.getrandbits(8) for _ in range(ty.size))
        mem.add(a, data, ty.write)
        mem.objects.setdefault(t, []).append(a)
        buf = next(b for x, b, _ in mem.regions if x == a)
        for at, (width, mx) in sorted(ty.lens.items()):  # a length, and the buffers that hold that many
            n = rnd.randint(0, min(mx, small))
            buf[at:at + width] = n.to_bytes(width, 'little')
            for off, (_, scale, w) in sorted((o, b) for o, b in ty.bufs.items() if b[0] == at):
                b = heap[0] + rnd.randrange(16)
                heap[0] = b + scale * n + 0x1000
                mem.add(b, bytes(rnd.getrandbits(8) for _ in range(scale * n)), w)
                buf[off:off + 8] = b.to_bytes(8, 'little')
        for off, (u, null) in sorted(ty.ptrs.items()):
            if null and (depth >= 4 or rnd.random() < 0.25):
                p = 0
            elif depth >= 4 and mem.objects.get(u):
                p = rnd.choice(mem.objects[u])
            else:
                p = new_obj(u, depth + 1)
            buf = next(b for x, b, _ in mem.regions if x == a)
            buf[off:off + 8] = p.to_bytes(8, 'little')
        return a

    for r, (size, writable) in c.regions.items():
        n = size.c + sum(k * ints[s] for s, k in size.t)
        data = bytearray(rnd.getrandbits(8) for _ in range(n))
        if r in c.elems:  # an array of pointers
            t, null = c.elems[r]
            for o in range(0, n - 7, 8):
                p = 0 if null and rnd.random() < 0.25 else new_obj(t, 1)
                data[o:o + 8] = p.to_bytes(8, 'little')
        data = bytes(data)
        mem.add(base, data, writable)
        cpu.r[REGS.index(r)] = base
        bufs[r] = (base, data)
        base += 0x100000 + rnd.randrange(16)  # unmapped gap after every buffer
    for r, (t, null) in c.objs.items():
        cpu.r[REGS.index(r)] = 0 if null and rnd.random() < 0.2 else new_obj(t, 0)
    # Data: read-only sections whole; of the writable ones, the objects that the function and those
    # it calls are granted, with their contents (.bss is zero).
    image = funcs[name].image
    used = [contracts[n] for n in reaches(funcs, name) if n in contracts]
    named = {g for cc in used for g in cc.globals}
    granted = {g: any(cc.globals.get(g, False) for cc in used) for g in named}  # name -> writable
    for sec in image.sections:
        if not sec.writable:
            mem.add(sec.addr, sec.data or bytes(sec.size), False)
            continue
        for g, w in sorted(granted.items()):
            a, size = image.objects.get(g, (None, 0))
            if a is not None and sec.addr <= a < sec.addr + sec.size:
                o = a - sec.addr
                mem.add(a, sec.data[o:o + size] if sec.data else bytes(size), w)
    top = 0x7fff0000 + (8 + 16 * rnd.randrange(2) if c.aligned else 0)
    mem.add(top - c.frame, bytes(c.frame) + SENTINEL.to_bytes(8, 'little'), True)  # exactly the frame + return address
    cpu.r[RSP] = top
    return cpu, mem, bufs, ints


@unittest.skipUnless(have('gcc'), 'needs gcc')
class SoundnessTest(unittest.TestCase):
    def run_all(self, prog, tag, cmd, runs=40, base=None, given=None):
        if given is None:
            given = load(build('%s-%s' % (prog, tag), [prog + '.c'], cmd, *([base] if base else [])), prog + '.json')
            given += (certify_all(*given),)
        contracts, funcs, callees, cert = given
        results = verify_all(contracts, funcs, callees, cert, out=None)
        by_addr = {f.addr: f for f in funcs.values()}
        points = parsed(cert, contracts, funcs, callees)
        rnd = random.Random(11)
        self.verified = getattr(self, 'verified', 0) + sum(why is None for why in results.values())
        for name, why in results.items():
            if why is not None:
                continue
            for _ in range(runs):
                cpu, mem, bufs, ints = make_run(contracts, funcs, name, rnd)
                before = list(cpu.r)
                # raises on any discrepancy, including a certified invariant that does not hold
                run_checked(by_addr, callees, funcs[name].addr, cpu, mem, points=points)
                self.assertEqual(cpu.r[RSP], (before[RSP] + 8) & M64, name)
                for r in CALLEE_SAVED:
                    self.assertEqual(cpu.r[r], before[r], name)
                self.check_result(name, cpu, mem, bufs, ints, before)

    def check_result(self, name, cpu, mem, bufs, ints, before):
        """The emulator also has to compute what the C source says."""
        def words(reg, size, signed=True):
            base, data = bufs[reg]
            return [int.from_bytes(data[i:i + size], 'little', signed=signed) for i in range(0, len(data), size)]
        rax = cpu.r[0]
        if name == 'sum':
            self.assertEqual(rax, sum(words('rdi', 4)) & M64)
        elif name == 'max':
            self.assertEqual(rax, max(words('rdi', 8)) & M64)
        elif name == 'count':
            self.assertEqual(rax, bufs['rdi'][1].count(before[2] & 0xFF))
        elif name == 'get':
            a, i = words('rdi', 8, False), before[2]
            self.assertEqual(rax, a[i] if i < len(a) else M64)
        elif name == 'fill':
            self.assertEqual(bytes(mem.regions[0][1]), bytes([before[2] & 0xFF]) * ints['rsi'])
        elif name == 'copy':
            self.assertEqual(bytes(mem.regions[0][1]), bufs['rsi'][1])
        elif name == 'pair':
            self.assertEqual(rax, sum(words('rdi', 8)) & M64)
        elif name == 'local':
            self.assertEqual(rax, 4)
        out = lambda size: [int.from_bytes(bytes(mem.regions[0][1])[i:i + size], 'little', signed=True)
                            for i in range(0, len(mem.regions[0][1]), size)]
        if name == 'zero_down':
            self.assertEqual(out(8), [0] * ints['rsi'])
        elif name == 'spread':
            self.assertEqual(out(8)[::2], words('rsi', 8))
            self.assertEqual(out(8)[1::2], words('rdi', 8)[1::2])
        elif name == 'reverse':
            self.assertEqual(out(8), words('rdi', 8)[::-1])
        elif name == 'copy_back':
            self.assertEqual(out(8), words('rsi', 8)[::-1])
        elif name == 'interleave':
            self.assertEqual(out(8)[::2], words('rsi', 8))
            self.assertEqual(out(8)[1::2], words('rdx', 8))
        elif name == 'pack':
            kept = bytes(b for b in bufs['rsi'][1] if b)
            self.assertEqual(rax, len(kept))
            self.assertEqual(bytes(mem.regions[0][1])[:len(kept)], kept)
        wrap = lambda x: (x + (1 << 63)) % (1 << 64) - (1 << 63)
        if name == 'sums_down':
            self.assertEqual(out(8), [wrap(sum(words('rsi', 8)))] * ints['rdx'])
        elif name == 'spread_sums':
            t = sum(words('rdx', 8))
            self.assertEqual(out(8)[::2], [wrap(x + t) for x in words('rsi', 8)])
            self.assertEqual(out(8)[1::2], words('rdi', 8)[1::2])
        elif name in ('find4', 'find8', 'find1'):
            size, low = int(name[4]), 15 if name == 'find4' else (1 << 8 * int(name[4])) - 1
            a = [x & low for x in words('rdi', size, False)] + [before[2] & low]
            self.assertEqual(rax, a.index(before[2] & low))
        elif name == 'last8':
            a = [before[2]] + words('rdi', 8, False)
            self.assertEqual(rax, (len(a) - a[::-1].index(before[2]) - 2) & M64)
        elif name == 'eq4':
            self.assertEqual(rax & 0xFFFFFFFF, words('rdi', 4) == words('rsi', 4))
        elif name == 'sorted':
            self.assertEqual(rax & 0xFFFFFFFF, words('rdi', 4) == sorted(words('rdi', 4)))
        elif name in ('lower', 'bsearch4'):  # (the data are in no order: the search still goes one way)
            a, x, lo, hi = words('rdi', 8 if name == 'lower' else 4), before[2], 0, ints['rsi']
            x = x - (1 << 64) * (x >> 63) if name == 'lower' else (x & 0xFFFFFFFF) - (1 << 32) * (x >> 31 & 1)
            if name == 'lower':
                while lo < hi:
                    m = lo + (hi - lo) // 2
                    lo, hi = (m + 1, hi) if a[m] < x else (lo, m)
            else:
                hi, found = hi - 1, -1
                while lo <= hi and found < 0:
                    m = (lo + hi) // 2
                    lo, hi, found = (lo, hi, m) if a[m] == x else (m + 1, hi, -1) if a[m] < x else (lo, m - 1, -1)
                lo = found
            self.assertEqual(rax, lo & M64)
        elif name == 'merge':
            a, b, want = words('rsi', 8), words('rdx', 8), []
            while a and b:
                want.append(a.pop(0) if a[0] <= b[0] else b.pop(0))
            self.assertEqual(out(8), want + a + b)
        elif name == 'dedupe':
            a = words('rdi', 8)
            want = [x for i, x in enumerate(a) if not i or x != a[i - 1]]
            self.assertEqual((rax, out(8)[:len(want)]), (len(want), want))
        elif name == 'keep_pos':
            want = [x for x in words('rsi', 4) if x > 0]
            self.assertEqual((rax, out(4)[:len(want)]), (len(want), want))
        elif name == 'hex':
            self.assertEqual(bytes(mem.regions[0][1]).decode(), bufs['rsi'][1].hex())
        elif name == 'rev1':
            self.assertEqual(bytes(mem.regions[0][1]), bufs['rdi'][1][::-1])
        elif name in ('bubble', 'selsort'):
            size = 4 if name == 'bubble' else 8
            self.assertEqual(out(size), sorted(words('rdi', size)))
        elif name == 'popc':
            self.assertEqual(rax, int.from_bytes(bufs['rdi'][1], 'little').bit_count())
        elif name in ('xorkey', 'xorkey2'):
            d, k = bufs['rdi'][1], bufs['rdx'][1]
            self.assertEqual(bytes(mem.regions[0][1]), bytes(x ^ k[i % len(k)] for i, x in enumerate(d)) if k else d)
        elif name == 'memfind':
            h, p = bufs['rdi'][1], bufs['rdx'][1]
            at = h.find(p)
            self.assertEqual(rax, at if at >= 0 else len(h))
        elif name == 'adler':
            import zlib
            self.assertEqual(rax & 0xFFFFFFFF, zlib.adler32(bufs['rdi'][1]))
        elif name == 'rot':
            a = words('rdi', 8)
            self.assertEqual(out(8), a[1:] + a[:1])
        elif name == 'upto':
            a = words('rsi', 4) + [0]
            self.assertEqual(out(4)[:a.index(0)], a[:a.index(0)])
        elif name == 'block4':
            self.assertEqual(out(8), [wrap(x + j) for x in words('rsi', 8) for j in range(4)])
        elif name == 'fill_rows':
            self.assertEqual(out(8), [ints['rdx'] - 1] * ints['rsi'] if ints['rdx'] else words('rdi', 8))
        elif name == 'tri':
            a = words('rdi', 8)
            for i in range(len(a)):
                for j in range(i + 1):
                    a[j] = wrap(a[j] + a[i])
            self.assertEqual(out(8), a)
        elif name == 'isort':
            self.assertEqual(out(8), sorted(words('rdi', 8)))
        elif name == 'rev_rows':
            a, t = words('rdi', 8), wrap(sum(words('rsi', 8)))
            i, j = 0, len(a) - 1
            while i < j:
                a[i], a[j] = wrap(a[j] + t), a[i]
                i, j = i + 1, j - 1
            self.assertEqual(out(8), a)
        elif name == 'pairs':
            a = words('rdi', 8)
            self.assertEqual(rax, sum(a[i] == a[j] for i in range(len(a)) for j in range(i + 1, len(a))))
        # heap.c: walk the lists as built
        def chain(p):
            out = []
            while p:
                out.append(p)
                p = mem.read(p + 8, 8)
            return out
        val = lambda p: mem.read(p, 8)
        if name in ('list_sum', 'list_len'):
            ps = chain(before[7])
            self.assertEqual(rax, (sum(map(val, ps)) & M64) if name == 'list_sum' else len(ps))
        elif name == 'list_clear':
            self.assertTrue(all(val(p) == 0 for p in chain(before[7])))
        elif name == 'push':
            self.assertEqual(mem.read(before[7] + 8, 8), before[6])
        elif name == 'nth':
            ps = chain(before[7])
            self.assertEqual(rax, val(ps[before[6]]) if before[6] < len(ps) else M64)
        # fp.c (the interpreter's floating point is itself checked against the CPU by the fuzzer)
        f64 = lambda reg: [struct.unpack('<d', bufs[reg][1][i:i + 8])[0] for i in range(0, len(bufs[reg][1]), 8)]
        if name == 'dsum':
            s = 0.0
            for x in f64('rdi'):
                s += x
            got = struct.unpack('<d', (cpu.x[0] & M64).to_bytes(8, 'little'))[0]
            self.assertTrue(got == s or (got != got and s != s), (got, s))
        elif name == 'count_pos':
            self.assertEqual(rax, sum(x > 0 for x in f64('rdi')))
        elif name == 'iadd':
            self.assertEqual(out(4), [((x + y + (1 << 31)) % (1 << 32)) - (1 << 31) for x, y in zip(words('rsi', 4), words('rdx', 4))])
        elif name == 'bcopy16':
            self.assertEqual(bytes(mem.regions[0][1]), bytes(b ^ 0x5A for b in bufs['rsi'][1]))
        # switch.c
        if name == 'dispatch':
            a, k = words('rsi', 8), before[7]
            want = [a[0], a[1] + 1, a[2] * 3, a[3] - 7, a[4] ^ 5, a[5] + a[0]][k] if k < 6 else a[6] - a[1]
            self.assertEqual(rax, want & M64)
        elif name == 'classify':
            ch = ints['rdi']
            kind = 1 if ch in set(b'aeiou') else 2 if ch in set(b' \t\n') else 3 if ch in set(b'012345') \
                else 4 if ch in set(b'.,;') else 0
            self.assertEqual(rax & 0xFFFFFFFF, kind)
        elif name == 'interp':
            x, r, sx = 0, words('rdx', 8), lambda v: (v + (1 << 63)) % (1 << 64) - (1 << 63)
            for op in bufs['rdi'][1]:
                if op == 0: x = sx(x + 1)
                elif op == 1: x = sx(x * 3)
                elif op == 2: x = sx(x - r[0])
                elif op == 3: r[1] = x
                elif op == 4: x ^= r[2]
                elif op == 5: x = r[3]
                elif op == 6: r[0] = sx(r[0] + x)
                else: x = sx(-x)
            self.assertEqual(rax, x & M64)
            self.assertEqual(bytes(mem.regions[1][1]), b''.join((v & M64).to_bytes(8, 'little') for v in r))
        # clamp.c
        if name == 'mdot':
            a, b = words('rdi', 8), words('rdx', 8)
            self.assertEqual(rax, sum(x * y for x, y in zip(a, b)) & M64)
        elif name == 'head32':
            self.assertEqual(rax, sum(words('rdi', 8)[:min(ints['rsi'], 32)]) & M64)
        elif name == 'copy_min':
            n = min(ints['rsi'], ints['rcx'])
            self.assertEqual(bytes(mem.regions[0][1])[:8 * n], bufs['rdx'][1][:8 * n])
        # cold.c
        sx = lambda x: x - (1 << 64) if x >> 63 else x
        if name == 'csum':
            self.assertEqual(rax, sum(x * 8 + 1 if x < 0 else x for x in words('rdi', 8)) & M64)
        elif name == 'checked_get':
            a, i = words('rdi', 8), before[2]
            self.assertEqual(rax, (a[i] if i < len(a) else -22) & M64)
        elif name == 'cfill':
            v = sx(before[2])
            self.assertEqual(bytes(mem.regions[0][1]), b''.join(((v * 7 + 1 if v < 0 else v) & M64).to_bytes(8, 'little')
                                                                for _ in range(ints['rsi'])))
        # fields.c: rdi (and rsi) point to records whose buffers the run built
        def vec(p, at=8, width=8, scale=8, off=0, signed=True):
            n, b = mem.read(p + at, width), mem.read(p + off, 8)
            return [int.from_bytes(mem.read(b + scale * i, scale).to_bytes(scale, 'little'), 'little', signed=signed)
                    for i in range(n)]
        if name in ('vsum', 'vsum_ptr'):
            self.assertEqual(rax, sum(vec(before[7])) & M64)
        elif name == 'vlast':
            v = vec(before[7])
            self.assertEqual(rax, (v[-1] if v else -1) & M64)
        elif name == 'vget':
            v, i = vec(before[7]), ints['rsi']
            self.assertEqual(rax, (v[i] if 0 <= i < len(v) else 0) & M64)
        elif name == 'vclear':
            self.assertEqual(vec(before[7]), [0] * len(vec(before[7])))
        elif name == 'vdot':
            a, b = vec(before[7]), vec(before[6])
            self.assertEqual(rax, (sum(x * y for x, y in zip(a, b)) if len(a) == len(b) else 0) & M64)
        elif name == 'vtwice':
            v = vec(before[7])
            self.assertEqual(rax, (sum(v) + (v[-1] if v else -1)) & M64)
        elif name == 'bcount':
            self.assertEqual(rax & 0xFFFFFFFF, vec(before[7], width=4, scale=1, signed=False).count(ints['rsi']))
        elif name in ('psum', 'pdot'):  # rdi -> pair -> two vecs
            a, b = vec(mem.read(before[7], 8)), vec(mem.read(before[7] + 8, 8))
            want = sum(a) + sum(b) if name == 'psum' else sum(x * y for x, y in zip(a, b)) if len(a) == len(b) else 0
            self.assertEqual(rax, want & M64)
        elif name == 'bsum':  # rdi -> box -> pair -> vec
            k, a = mem.read(before[7] + 8, 8), vec(mem.read(mem.read(before[7], 8), 8))
            self.assertEqual(rax, sum(k * x for x in a) & M64)
        # fnptr.c
        if name == 'pick':
            self.assertEqual(rax, (2 * before[6] if before[7] else -before[6]) & M64)
        # globals.c
        table = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3]
        if name == 'lookup':
            self.assertEqual(rax, table[before[7]] if before[7] < 16 else M64)
        elif name == 'greet':
            self.assertEqual(bytes(mem.regions[0][1]), b'hello\0')
        elif name == 'sum_buf':
            self.assertEqual(rax, 0)  # buf is in .bss
        # narrow.c: int results fill only eax
        n = ints.get('rsi')
        if name == 'isum':
            self.assertEqual(rax, sum(words('rdi', 4)) & M64)
        elif name == 'ufill':
            self.assertEqual(bytes(mem.regions[0][1]), bytes([before[2] & 0xFF]) * n)
        elif name in ('iget', 'uget'):
            a, i = words('rdi', 8, False), ints['rdx']
            self.assertEqual(rax, a[i] if 0 <= i < n else M64)
        elif name == 'icount':
            self.assertEqual(rax & 0xFFFFFFFF, bufs['rdi'][1].count(ints['rdx']) if 0 <= ints['rdx'] < 256 else 0)
        elif name == 'irev':
            self.assertEqual(out(8), words('rdi', 8)[::-1])
        elif name == 'ilast':
            self.assertEqual(rax, words('rdi', 8, False)[n - 1] if n > 0 else 0)
        elif name == 'both':
            a = words('rdi', 8, False)
            self.assertEqual(rax, (a[0] + a[n - 1]) & M64 if n >= 2 else 0)

    def test_abstraction_covers_concrete_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('good', tag, cmd)

    def test_loop_symbol_invariants_hold_in_concrete_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('rel', tag, cmd)

    def test_nested_loop_invariants_hold_in_concrete_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('nest', tag, cmd, runs=25)

    def test_early_exit_runs(self):
        for tag, cmd in configs().items():
            for extra in ([], ['-march=x86-64-v2'], ['-march=x86-64-v3']):
                with self.subTest('%s %s' % (tag, extra)):
                    self.run_all('search', '%s%s' % (tag, ''.join(extra)), cmd + extra, base=FP_BASE)

    def test_related_counters_run(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('relate', tag, cmd, given=related(tag, cmd))

    def test_everyday_loops_run(self):
        for tag in EVERYDAY:
            if tag in configs():
                with self.subTest(tag):
                    self.run_all('everyday', tag, None, given=everyday(tag))

    def test_32bit_argument_invariants_hold_in_concrete_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('narrow', tag, cmd)

    def test_global_data_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('globals', tag, cmd)

    def test_pointers_in_memory_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('heap', tag, cmd)

    def test_function_pointer_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('fnptr', tag, cmd)

    def test_floating_point_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('fp', tag, cmd, base=FP_BASE)

    @unittest.skipUnless(platform.machine() == 'x86_64', 'the emulator runs x87 on the processor')
    def test_long_double_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('ld', tag, cmd, runs=12, base=FP_BASE)

    def test_avx2_runs(self):
        """The programs with loops built for AVX2: what verifies (not everything does: see the README)
        runs in the emulator like the rest, and computes what the C source says."""
        tags = [t for t in ('gcc-O2', 'gcc-O3', 'clang-O2', 'clang-O3') if t in configs()]
        for tag in tags:
            for prog in ('fp', 'fields', 'narrow', 'good', 'nest'):
                with self.subTest(tag + ' ' + prog):
                    self.run_all(prog, 'avx2-' + tag, configs()[tag] + ['-mavx2'], runs=12, base=FP_BASE)
        if len(tags) == 4:
            self.assertGreaterEqual(self.verified, 150)  # (169 with gcc 15 and clang 21)

    def test_min_bound_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('clamp', tag, cmd)

    def test_cold_part_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('cold', tag, cmd)

    def test_lengths_in_fields_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('fields', tag, cmd)
                self.run_all('fields', 'fp-' + tag, cmd, base=FP_BASE)  # (vectorized)

    def test_jump_table_runs(self):
        for tag, cmd in configs().items():
            with self.subTest(tag):
                self.run_all('switch', tag, cmd)

    def test_emulator_catches_real_violations(self):
        """Sanity check of the oracle: rejected functions do go wrong when run."""
        contracts, funcs, callees = load(bad_elf(), 'bad.json')
        by_addr = {f.addr: f for f in funcs.values()}
        for name in ('loop_jbe', 'sum_off_by_one', 'ret_overwrite', 'write_ro', 'below_frame', 'smash'):
            faults = 0
            for seed in range(20):
                cpu, mem, _, _ = make_run(contracts, funcs, name, random.Random(seed))
                try:
                    run_concrete(by_addr, funcs[name].addr, cpu, mem)
                except Fault:
                    faults += 1
            self.assertGreater(faults, 0, name)


class RustTest(unittest.TestCase):
    """The Rust port of the trusted verifier (rust/) says what the Python one says: the same
    verdict on every function, and the same reason word for word. Skipped where there is no cargo.
    (tests/rust_diff.py runs the same comparisons over every program and compiler setting.)"""

    @classmethod
    def setUpClass(cls):
        import rust_diff
        if rust_diff.rust_binary() is None:
            raise unittest.SkipTest('no cargo: the Rust verifier is not built')
        cls.diff = rust_diff

    def test_same_verdicts(self):
        self.assertEqual(self.diff.verify(['_s', 'bad', 'good-gcc-O2', 'nest-clang-O2', 'fields-fp-gcc-O2']), 0)

    def test_same_verdicts_on_damaged_certificates(self):
        self.assertEqual(self.diff.tamper(['extra_s', 'jt_s', 'fields_s', 'clamp_s', 'ptrs_s', 'mask_s'], per_function=6), 0)

    def test_same_decoding_of_random_bytes(self):
        self.assertEqual(self.diff.fuzz(count=40000), 0)

    def test_same_reading_of_damaged_specifications(self):
        self.assertEqual(self.diff.spec_tamper(['data_s', 'ptrs_s', 'fields_s', 'half_s'], per_program=40), 0)

    def test_same_reading_of_json(self):
        self.assertEqual(self.diff.json_fuzz(count=10000), 0)


@unittest.skipUnless(have('gcc'), 'needs gcc')
class JobsTest(unittest.TestCase):
    def test_certificates_do_not_depend_on_the_number_of_processes(self):
        """Functions are analyzed one by one, in one process or shared out among several: the certificate
        is the same, byte for byte, and so is what the command writes."""
        for prog, spec in (('extra', 'extra.json'), ('mask', 'mask.json')):
            contracts, funcs, callees = load(build(prog, [prog + '.s'], ['gcc']), spec)
            alone = certify_all(contracts, funcs, callees)
            self.assertEqual(json.dumps(alone), json.dumps(certify_all(contracts, funcs, callees, jobs=min(16, os.cpu_count() or 1))))
            self.assertEqual(json.dumps(alone), json.dumps(certify_all(contracts, funcs, callees, jobs=1000)))
        for tag in ('gcc-O3', 'clang-O2'):  # (compiled loops: some need the analyzer's second or third attempt)
            if tag in configs():
                contracts, funcs, callees = load(build('narrow-fp-' + tag, ['narrow.c'], configs()[tag], FP_BASE), 'narrow.json')
                self.assertEqual(json.dumps(certify_all(contracts, funcs, callees)),
                                 json.dumps(certify_all(contracts, funcs, callees, jobs=8)), tag)
        if 'clang-O1' in configs():  # (nor on what was analyzed before: an answer kept from then once saved an attempt its price)
            contracts, funcs, callees = load(build('nest-v3-clang-O1', ['nest.c'], configs()['clang-O1'] + ['-march=x86-64-v3'], FP_BASE), 'nest.json')
            one = {'pairs': contracts['pairs']}
            first = json.dumps(certify_all(one, funcs, callees))
            self.assertEqual(first, json.dumps(certify_all(one, funcs, callees)))
        elf = build('mask', ['mask.s'], ['gcc'])
        outs = []
        for jobs in ('1', '3'):
            out = os.path.join(_dir.name, 'jobs-%s.json' % jobs)
            subprocess.run([sys.executable, '-m', 'mcv', 'certify', elf, os.path.join(PROGRAMS, 'mask.json'), '-o', out,
                            '-j', jobs], stdout=subprocess.DEVNULL, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            outs.append(open(out).read())
        self.assertEqual(outs[0], outs[1])
        self.assertIn('ok_loop', json.loads(outs[0])['functions'])


if __name__ == '__main__':
    unittest.main()
