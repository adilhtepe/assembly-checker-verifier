"""Randomized cross-check of the trusted semantics.

Random register-only functions are assembled with GNU as and then executed
three ways on the same inputs:

  1. natively on this CPU (through ctypes),
  2. in the test emulator (tests/emu.py),
  3. abstractly, by mcv.semantics.step, in lockstep with the emulator.

(1) == (2) grounds the decoder and the emulator in real hardware.
(2) inside (3) at every instruction is the soundness property the verifier
relies on: the abstract value of each register always contains the concrete one,
and a branch the abstraction calls impossible is never taken.
"""
import ctypes
import os
import platform
import random
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import have, _dir  # noqa: E402
from emu import Cpu, Mem, SENTINEL, run_checked, run_concrete, M64  # noqa: E402
from mcv.contract import Contract, load_elf  # noqa: E402
from mcv.x86 import REGS, RSP, CC, reg_name, fmt  # noqa: E402

try:  # what the processor has beyond the baseline: tzcnt, lzcnt and popcnt are generated only where it runs them
    with open('/proc/cpuinfo') as _f:
        CPU = set(next((line.split(':', 1)[1] for line in _f if line.startswith('flags')), '').split())
except OSError:
    CPU = set()
POOL = ['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11']
ARGS = ['rdi', 'rsi', 'rdx', 'rcx']
CCS = [c for c in CC if c not in ('p', 'np')]
EDGE = [0, 1, -1, 2, 7, 8, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x7fffffff, -0x80000000, -0x7f, -0x100]
BIG = [0x7fffffffffffffff, 0x8000000000000000, 0xffffffff, 0x100000000, 0x80000000, 0xfffffffffffffff0]
RANGES = [(0, 10), (-4, 4), (1, 1), (0, 255), (-128, 127), (100, 70000),
          (2**31 - 3, 2**31 + 3), (2**32 - 3, 2**32 + 3), (-2**31 - 2, -2**31 + 2),
          (-2**63, -2**63 + 5), (2**63 - 6, 2**63 - 1), (0, 2**62), (-2**40, 2**40), None, None]


def R(rnd, size):
    return reg_name(REGS.index(rnd.choice(POOL)), size)


XMM = ['xmm0', 'xmm1', 'xmm2', 'xmm9']
SSE_RR = ['paddb', 'paddw', 'paddd', 'paddq', 'psubb', 'psubd', 'psubq', 'pand', 'pandn', 'por', 'pxor',
          'pcmpeqb', 'pcmpeqd', 'pcmpgtb', 'pcmpgtd', 'pmullw', 'pmulhw', 'pmulhuw', 'pmuludq', 'pmaddwd', 'psadbw',
          'punpcklbw', 'punpckhwd', 'punpckldq', 'punpckhqdq', 'packsswb', 'packssdw', 'packuswb', 'paddsb',
          'psubusw', 'paddusb', 'psubsw', 'pminub', 'pmaxsw', 'pavgb', 'pavgw', 'psrlw', 'psrad', 'psllq',
          'unpcklps', 'unpckhpd', 'andps', 'xorpd', 'orps', 'andnpd', 'movaps', 'movdqa', 'movq', 'movss', 'movsd',
          'movhlps', 'movlhps']
SSE_FP = [op + k for op in ('add', 'sub', 'mul', 'div', 'min', 'max', 'sqrt', 'cmplt', 'cmpunord', 'cmpnle', 'cmpeq')
          for k in ('ss', 'sd', 'ps', 'pd')]
SSE_CVT = ['cvtss2sd', 'cvtsd2ss', 'cvtps2pd', 'cvtpd2ps', 'cvtdq2ps', 'cvtps2dq', 'cvttps2dq', 'cvtdq2pd',
           'cvttpd2dq', 'cvtpd2dq']


def gen_sse(rnd, R, branch):
    """A few SSE instructions, with what they compute brought back into general registers."""
    x = lambda: rnd.choice(XMM)
    k = rnd.random()
    if k < 0.15:
        return ['movq %s, %s' % (x(), R(rnd, 8)) if rnd.random() < 0.6 else 'movd %s, %s' % (x(), R(rnd, 4))]
    if k < 0.3:
        return ['%s %s, %s' % (rnd.choice(SSE_RR), x(), x())]
    if k < 0.45:
        return ['%s %s, %s' % (rnd.choice(SSE_FP), x(), x())]
    if k < 0.52:
        return ['%s %s, %s' % (rnd.choice(SSE_CVT), x(), x())]
    if k < 0.6:
        return [rnd.choice(['pshufd %s, %s, %d', 'shufps %s, %s, %d', 'shufpd %s, %s, %d', 'pshuflw %s, %s, %d',
                            'pshufhw %s, %s, %d']) % (x(), x(), rnd.randrange(256))]
    if k < 0.66:
        return ['%s %s, %d' % (rnd.choice(['psrlw', 'psraw', 'pslld', 'psrad', 'psrlq', 'psllq', 'psrldq', 'pslldq']),
                               x(), rnd.choice([0, 1, 3, 7, 8, 15, 16, 31, 33, 63, 64]))]
    if k < 0.74:
        return ['%s %s, %s' % (rnd.choice(['cvtsi2sd', 'cvtsi2ss']), x(), R(rnd, rnd.choice([4, 8])))]
    if k < 0.82:
        return ['%s %s, %s' % (rnd.choice(['cvttsd2si', 'cvtsd2si', 'cvttss2si', 'cvtss2si']), R(rnd, rnd.choice([4, 8])), x())]
    if k < 0.9:
        return ['%s %s, %s' % (rnd.choice(['pmovmskb', 'movmskps', 'movmskpd']), R(rnd, 4), x()),
                'movq %s, %s' % (R(rnd, 8), x()) if rnd.random() < 0.5 else 'movd %s, %s' % (R(rnd, 4), x())]
    return ['%s %s, %s' % (rnd.choice(['ucomisd', 'comisd', 'ucomiss', 'comiss']), x(), x()),
            'j%s %s' % (rnd.choice(['p', 'np', 'b', 'ae', 'e', 'ne', 'be', 'a']), branch())]


def gen_function(rnd, name):
    out = ['.globl %s' % name, '.type %s, @function' % name, '%s:' % name]
    out += ['movq %s, %s' % (xm, g) for xm, g in zip(XMM, ['rdi', 'rsi', 'rdx', 'rcx'])]  # (no garbage from the caller)
    out += ['mov rax, rdx', 'mov r8, rsi', 'mov r9, rcx', 'mov r10, rdi', 'mov r11, rsi']
    pending, flags, nlabel = [], False, 0

    def branch():
        nonlocal nlabel
        nlabel += 1
        lab = '.L%s_%d' % (name, nlabel)
        pending.append(lab)
        return lab

    for _ in range(rnd.randint(8, 32)):
        if pending and rnd.random() < 0.25:
            out.append(pending.pop(0) + ':')
            flags = False
        s = rnd.choice([8, 8, 8, 4, 4, 4, 2, 1])
        kind = rnd.choice(['alu', 'alu', 'alu', 'cmpj', 'cmpj', 'cmpj', 'bitj', 'bitj', 'high', 'high', 'mov', 'mov', 'lea', 'ext', 'shift',
                           'imul', 'un', 'cx', 'set', 'cmov', 'jcc', 'jcc', 'sse', 'sse', 'sse', 'bits', 'bits', 'bits'])
        if kind == 'sse':
            body = gen_sse(rnd, R, branch)
            out += body
            flags = False if body[-1].startswith('j') else flags  # (a jump after an SSE compare: parity is fine)
            continue
        if kind == 'alu':
            op = rnd.choice(['add', 'sub', 'and', 'or', 'xor'] + (['adc', 'sbb'] if flags else []))
            imm = rnd.choice(EDGE)
            if s == 1:
                imm = (imm & 0xff) - (256 if imm & 0x80 else 0)
            elif s == 2:
                imm = (imm & 0xffff) - (65536 if imm & 0x8000 else 0)
            out.append('%s %s, %s' % (op, R(rnd, s), R(rnd, s) if rnd.random() < 0.6 else imm))
            flags = True
        elif kind == 'high':  # ah/ch/dh: bits 8-15, usable only with the legacy byte registers
            hi, lo8 = rnd.choice(['ah', 'ch', 'dh']), rnd.choice(['al', 'cl', 'dl', 'ah', 'ch', 'dh'])
            k = rnd.random()
            if k < 0.25:
                out.append('movzx %s, %s' % (R(rnd, 4).replace('r8d', 'eax').replace('r9d', 'ecx').replace('r10d', 'edx').replace('r11d', 'esi'), hi))
            elif k < 0.5:
                out.append('mov %s, %s' % (hi, lo8 if rnd.random() < 0.6 else rnd.choice([0, 1, 0x7f, -1, -128])))
            else:
                op = rnd.choice(['add', 'sub', 'and', 'or', 'xor', 'cmp', 'test'])
                a, b = (hi, lo8) if rnd.random() < 0.5 else (lo8, hi)
                out.append('%s %s, %s' % (op, a, b if rnd.random() < 0.7 else rnd.choice([1, 0x7f, -1, 0x10])))
                flags = True
        elif kind == 'bits':  # byte swaps, exchanges, bit scans and counts, single bits, double shifts, the carry flag
            s, k = rnd.choice([8, 4]), rnd.random()
            if k < 0.12:
                out.append('bswap %s' % R(rnd, s))
            elif k < 0.27:
                s = rnd.choice([8, 4, 2, 1])
                op = rnd.choice(['xchg', 'xchg', 'xadd', 'cmpxchg'])
                out.append('%s %s, %s' % (op, R(rnd, s), R(rnd, s)))
                if op != 'xchg':
                    flags = True  # (of the sum; of the comparison with the accumulator)
            elif k < 0.5:
                op = rnd.choice(['bsf', 'bsr'] + [o for o, f in (('tzcnt', 'bmi1'), ('lzcnt', 'abm')) if f in CPU])
                src = R(rnd, s)
                if rnd.random() < 0.6:  # (of zero, bsf and bsr leave the register: both cases are run)
                    out.append('or %s, %d' % (src, rnd.choice([1, 2, 0x100, 0x40000000])))
                out.append('%s %s, %s' % (op, R(rnd, s), src))
                if rnd.random() < 0.5:  # ZF: the source was zero (bsf, bsr) or the result is (tzcnt, lzcnt, with CF)
                    out.append('j%s %s' % (rnd.choice(['e', 'ne'] if op in ('bsf', 'bsr') else ['e', 'ne', 'b', 'ae']), branch()))
                flags = False
            elif k < 0.62 and 'popcnt' in CPU:
                out.append('popcnt %s, %s' % (R(rnd, s), R(rnd, s)))
                if rnd.random() < 0.5:
                    out.append('j%s %s' % (rnd.choice(['e', 'ne', 'b', 'ae', 's', 'o']), branch()))
                flags = False
            elif k < 0.8:
                out.append('%s %s, %s' % (rnd.choice(['bts', 'btr', 'btc']), R(rnd, s),
                                          rnd.choice([R(rnd, s), str(rnd.randrange(64))])))
                if rnd.random() < 0.5:
                    out.append('j%s %s' % (rnd.choice(['b', 'ae']), branch()))
                flags = False
            elif k < 0.93:
                # (a 32-bit register and a count of zero: whether the upper half is cleared is not relied on)
                out.append('%s %s, %s, %s' % (rnd.choice(['shld', 'shrd']), R(rnd, s), R(rnd, s),
                                              rnd.choice(['cl', '0', '1', '7', '31', '32', '33', '63'] if s == 8 else
                                                         ['1', '7', '31', '33', '63'])))
                flags = False
            else:
                out.append(rnd.choice(['cmc', 'clc', 'stc']))
                if out[-1] != 'cmc' or flags:
                    out.append('j%s %s' % (rnd.choice(['b', 'ae']), branch()))
        elif kind == 'bitj' and rnd.random() < 0.2:  # bt: CF is one bit, the other flags undefined
            out.append('bt %s, %s' % (R(rnd, 8), rnd.choice([R(rnd, 8), str(rnd.randrange(64))])))
            out.append('j%s %s' % (rnd.choice(['b', 'ae']), branch()))
            flags = False
        elif kind == 'bitj':  # bit tests on (often symbolic) values, then a branch on the outcome
            s = rnd.choice([8, 4, 4, 1])
            if rnd.random() < 0.4:
                out.append('lea %s, [%s*%d%+d]' % (R(rnd, 8), R(rnd, 8), rnd.choice([1, 2, 4, 8]), rnd.choice([0, 1, 4, 8, -8, 3])))
            out.append('%s %s, %d' % (rnd.choice(['and', 'test']), R(rnd, s), rnd.choice([1, 1, 2, 3, 4, 7, 8, 15, 16, 0x80] + ([-2, -4, -8, -16] if s > 1 else []))))
            out.append('j%s %s' % (rnd.choice(['e', 'ne', 'e', 'ne', 'a', 'be', 's', 'g']), branch()))
            flags = True
        elif kind == 'cmpj':
            s = rnd.choice([8, 8, 4, 4, 1])
            imm = rnd.choice(EDGE[:9])
            if rnd.random() < 0.3:
                a = R(rnd, s)
                out.append('test %s, %s' % (a, a))
            else:
                out.append('cmp %s, %s' % (R(rnd, s), R(rnd, s) if rnd.random() < 0.6 else imm))
            if rnd.random() < 0.3:
                out.append('mov %s, %s' % (R(rnd, 8), R(rnd, 8)))  # flags survive a mov
            out.append('j%s %s' % (rnd.choice(CCS), branch()))
            flags = True
        elif kind == 'mov':
            if rnd.random() < 0.5:
                out.append('mov %s, %s' % (R(rnd, s), R(rnd, s)))
            elif s == 8 and rnd.random() < 0.5:
                out.append('movabs %s, %d' % (R(rnd, 8), rnd.choice(BIG)))
            else:
                out.append('mov %s, %d' % (R(rnd, max(s, 4)), rnd.choice(EDGE)))
        elif kind == 'lea':
            out.append('lea %s, [%s+%s*%d%+d]' % (R(rnd, rnd.choice([8, 4])), R(rnd, 8), R(rnd, 8),
                                                  rnd.choice([1, 2, 4, 8]), rnd.choice(EDGE)))
        elif kind == 'ext':
            k = rnd.random()
            if k < 0.3:
                out.append('movsxd %s, %s' % (R(rnd, 8), R(rnd, 4)))
            else:
                out.append('%s %s, %s' % ('movzx' if k < 0.65 else 'movsx', R(rnd, rnd.choice([4, 8])),
                                          R(rnd, rnd.choice([1, 2]))))
        elif kind == 'shift':
            out.append('%s %s, %d' % (rnd.choice(['shl', 'shr', 'sar', 'rol', 'ror']), R(rnd, s),
                                      rnd.choice([0, 1, 1, 2, 3, 4, 7, 8, 16, 31, 32, 33, 63])))
            flags = False
        elif kind == 'imul':
            s = max(s, 4)
            if rnd.random() < 0.5:
                out.append('imul %s, %s' % (R(rnd, s), R(rnd, s)))
            else:
                out.append('imul %s, %s, %d' % (R(rnd, s), R(rnd, s), rnd.choice(EDGE)))
            flags = False
        elif kind == 'un':
            op = rnd.choice(['neg', 'not', 'inc', 'dec'])
            out.append('%s %s' % (op, R(rnd, s)))
            flags = True if op == 'neg' else flags
        elif kind == 'cx':
            out.append(rnd.choice(['cdqe', 'cqo', 'cdq', 'cwde']))
        elif kind == 'set' and flags:
            a = rnd.choice(POOL)
            out.append('set%s %s' % (rnd.choice(CCS), reg_name(REGS.index(a), 1)))
            if rnd.random() < 0.5:
                out.append('movzx %s, %s' % (reg_name(REGS.index(a), 4), reg_name(REGS.index(a), 1)))
        elif kind == 'cmov' and flags:
            s = max(s, 2)
            out.append('cmov%s %s, %s' % (rnd.choice(CCS), R(rnd, s), R(rnd, s)))
        elif kind == 'jcc' and flags:
            out.append('j%s %s' % (rnd.choice(CCS), branch()))
    out += [lab + ':' for lab in pending]
    out += ['add rax, rcx', 'xor rax, rdx', 'add rax, rsi', 'xor rax, rdi', 'add rax, r8', 'xor rax, r9',
            'add rax, r10', 'xor rax, r11']
    for xm in XMM:  # what the vector registers hold counts too
        out += ['movq rcx, %s' % xm, 'add rax, rcx', 'psrldq %s, 8' % xm, 'movq rcx, %s' % xm, 'xor rax, rcx']
    out += ['ret', '.size %s, .-%s' % (name, name)]
    spec = {'args': {}}
    for a in ARGS:
        if rnd.random() < 0.3:  # a C int or unsigned: only the low half of the register is promised
            kind = rnd.choice(['int32', 'uint32'])
            spec['args'][a] = {kind: list(rnd.choice(RANGES32[kind]))}
            continue
        r = rnd.choice(RANGES)
        if r is not None:
            spec['args'][a] = {'int': list(r)}
    return out, spec


RANGES32 = {'int32': [(0, 10), (-4, 4), (-2**31, 2**31 - 1), (-2**31, -2**31 + 3), (2**31 - 4, 2**31 - 1), (1, 1000)],
            'uint32': [(0, 10), (0, 2**32 - 1), (2**31 - 2, 2**31 + 2), (2**32 - 4, 2**32 - 1), (5, 70000)]}


def pick(rnd, r, narrow=None):
    if r is None:
        return rnd.choice([rnd.getrandbits(64), rnd.getrandbits(32), rnd.getrandbits(8), 0, M64, 1 << 63, (1 << 63) - 1])
    lo, hi = r
    v = rnd.choice([lo, hi, rnd.randint(lo, hi), rnd.randint(lo, min(hi, lo + 3))])
    if narrow:  # the upper half is whatever the caller left there
        return rnd.choice([0, M64 >> 32, rnd.getrandbits(32)]) << 32 | (v & 0xFFFFFFFF)
    return v & M64


@unittest.skipUnless(have('gcc') and platform.machine() == 'x86_64', 'needs gcc on an x86-64 host')
class SemanticsFuzzTest(unittest.TestCase):
    FUNCTIONS = 400
    RUNS = 8

    def test_native_emulator_and_abstraction_agree(self):
        run_native_fuzz(self, random.Random(2024), gen_function, self.FUNCTIONS, self.RUNS)

    def test_x87(self):
        run_native_fuzz(self, random.Random(87), gen_x87_function, 300, 6)

    @unittest.skipUnless('sse4_2' in CPU, 'needs SSE4.2')
    def test_string_comparisons(self):
        """pcmpestri, pcmpestrm, pcmpistri and pcmpistrm with every control byte, on strings over a few
        letters with zeros among them and lengths from -20 to 20: the index or the mask, and the flags."""
        rnd = random.Random(42)
        lines, names = ['.intel_syntax noprefix', '.text'], []
        for mnem in ('pcmpestri', 'pcmpestrm', 'pcmpistri', 'pcmpistrm'):
            for k in range(256):
                name = '%s_%d' % (mnem, k)
                names.append(name)
                lines += ['.globl %s' % name, '.type %s, @function' % name, '%s:' % name,
                          'movdqu xmm0, [rdi]', 'movdqu xmm3, [rsi]', 'movdqu xmm1, [rsi]', 'mov eax, edx', 'mov edx, ecx', 'xor ecx, ecx',
                          '%s %s, %s, %d' % (mnem, 'xmm3' if mnem[-1] == 'm' else 'xmm0', rnd.choice(['xmm1', 'xmmword ptr [rsi]']), k),
                          'setb r8b', 'sete r9b', 'sets r10b', 'seto r11b', 'movzx r8d, r8b', 'movzx r9d, r9b', 'movzx r10d, r10b',
                          'movzx r11d, r11b', 'movq rax, xmm0', 'pextrq rdx, xmm0, 1', 'lea rax, [rax+rdx*2]', 'lea rax, [rax+rcx*8]',
                          'lea rax, [rax+r8*2]', 'lea rax, [rax+r9*4]', 'lea rax, [rax+r10*8]', 'lea r11, [r11+r11*4]',
                          'lea rax, [rax+r11*8]', 'ret', '.size %s, .-%s' % (name, name)]
        src, lib = os.path.join(_dir.name, 'str42.s'), os.path.join(_dir.name, 'str42.so')
        with open(src, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        subprocess.run(['gcc', '-shared', '-nostdlib', '-Wl,-z,noexecstack', '-o', lib, src], check=True)
        funcs, native = load_elf(lib), ctypes.CDLL(lib)
        by_addr = {f.addr: f for f in funcs.values()}
        for name in names:
            fn = getattr(native, name)
            fn.restype, fn.argtypes = ctypes.c_uint64, [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int64, ctypes.c_int64]
            for _ in range(6):
                alphabet = rnd.choice([b'ab', b'abc\0', b'az\x80\xff\0', bytes(range(256)), b'a'])
                a, b = (bytes(rnd.choice(alphabet) for _ in range(16)) for _ in 'ab')
                if rnd.random() < 0.4:  # the first somewhere in the second
                    at, n = rnd.randrange(16), rnd.randrange(1, 8)
                    b = (b[:at] + a[:n] + b[at + n:])[:16]
                la, lb = (rnd.choice([rnd.randint(-20, 20), rnd.randint(0, 16), 16, 8, -(1 << 31), (1 << 31) - 1]) for _ in 'ab')
                cpu, mem = Cpu([rnd.getrandbits(64) for _ in range(16)]), Mem()
                mem.add(0x10000, a, False)
                mem.add(0x20000, b, False)
                mem.add(0x7fff0000, SENTINEL.to_bytes(8, 'little'), True)
                cpu.r[RSP], cpu.r[REGS.index('rdi')], cpu.r[REGS.index('rsi')] = 0x7fff0000, 0x10000, 0x20000
                cpu.r[REGS.index('rdx')], cpu.r[REGS.index('rcx')] = la & M64, lb & M64
                run_concrete(by_addr, funcs[name].addr, cpu, mem)
                self.assertEqual(cpu.r[0], fn(a, b, la, lb), '%s(%r, %r, %d, %d)' % (name, a, b, la, lb))


def run_native_fuzz(test, rnd, gen, functions, runs):
    lines, specs = ['.intel_syntax noprefix', '.text'], {}
    for i in range(functions):
        name = 'f%d' % i
        body, specs[name] = gen(rnd, name)
        lines += body
    src, lib = os.path.join(_dir.name, 'fuzz%d.s' % functions), os.path.join(_dir.name, 'fuzz%d.so' % functions)
    with open(src, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    subprocess.run(['gcc', '-shared', '-nostdlib', '-Wl,-z,noexecstack', '-o', lib, src], check=True)
    funcs = load_elf(lib)
    native = ctypes.CDLL(lib)
    by_addr = {f.addr: f for f in funcs.values()}
    steps = [0]
    for name, spec in specs.items():
        contract = Contract(name, spec)
        fn = getattr(native, name)
        fn.restype, fn.argtypes = ctypes.c_uint64, [ctypes.c_uint64] * 4
        for _ in range(runs):
            args = [pick(rnd, contract.ints.get(a), contract.narrow.get(a)) for a in ARGS]
            cpu, mem = Cpu([rnd.getrandbits(64) for _ in range(16)]), Mem()
            for a, v in zip(ARGS, args):
                cpu.r[REGS.index(a)] = v
            mem.add(0x7fff0000 - 256, bytes(256) + SENTINEL.to_bytes(8, 'little'), True)
            cpu.r[RSP] = 0x7fff0000
            steps[0] = 0
            run_checked(by_addr, {funcs[name].addr: contract}, funcs[name].addr, cpu, mem, steps)
            test.assertEqual(cpu.r[0], fn(*args), '%s%r: emulator and CPU disagree' % (name, args))


X87_CC = ['a', 'ae', 'b', 'be', 'e', 'ne', 'p', 'np']
X87_CW = [0x37F, 0x77F, 0xB7F, 0xF7F, 0x27F, 0x07F, 0xE7F]  # rounding to nearest, down, up, to zero; 53 and 24 bits


def gen_x87_function(rnd, name):
    """x87 between the general registers and the red zone: values go in and out through memory, the flags
    and ax take the comparisons, and integer instructions in between show what x87 leaves alone. (Nothing
    turns the register stack without a push or a pop: fxam would then tell the sign of what an earlier
    call left in an empty register, which fninit does not clear and the emulator does not know.)"""
    out = ['.globl %s' % name, '.type %s, @function' % name, '%s:' % name,
           'mov rax, rdx', 'mov r8, rsi', 'mov r9, rcx', 'mov r10, rdi', 'mov r11, rsi']
    depth, nlabel, labels = 0, 0, []
    r64 = lambda: rnd.choice(POOL)
    r = lambda s: R(rnd, s)
    ptr = {2: 'word', 4: 'dword', 8: 'qword', 10: 'tbyte'}
    slot = lambda: rnd.choice([-16, -24, -32, -48, -20, -30])

    def load(s, at):  # what a store left, into a register
        if s == 10:
            return ['mov %s, [rsp%d]' % (r64(), at), 'movzx %s, word ptr [rsp%d]' % (r(4), at + 8)]
        return ['movzx %s, word ptr [rsp%d]' % (r(4), at)] if s == 2 else ['mov %s, %s ptr [rsp%d]' % (r(s), ptr[s], at)]

    for _ in range(rnd.randint(6, 18)):
        k, at = rnd.random(), slot()
        if k < 0.22 or depth == 0:  # a value in
            c = rnd.random()
            if c < 0.2:
                out.append(rnd.choice(['fld1', 'fldz', 'fldpi', 'fldl2e', 'fldl2t', 'fldlg2', 'fldln2']))
            elif c < 0.3 and depth:
                out.append('fld st(%d)' % rnd.randrange(depth))
            elif c < 0.4:
                out += ['mov [rsp%d], %s' % (at, r64()), 'mov [rsp%d], %s' % (at + 8, r64()), 'fld tbyte ptr [rsp%d]' % at]
            else:
                s = rnd.choice([2, 4, 8])
                out += ['mov [rsp%d], %s' % (at, r64()),
                        '%s %s ptr [rsp%d]' % (rnd.choice(['fild', 'fild', 'fld'] if s > 2 else ['fild']), ptr[s], at)]
            depth += 1
        elif k < 0.4:  # arithmetic
            op = rnd.choice(['add', 'sub', 'subr', 'mul', 'div', 'divr'])
            c = rnd.random()
            if c < 0.3 and depth >= 2:
                out.append('f%sp st(%d), st' % (op, rnd.randrange(1, depth)))
                depth -= 1
            elif c < 0.5:
                i = rnd.randrange(depth)
                out.append(rnd.choice(['f%s st, st(%d)', 'f%s st(%d), st']) % (op, i))
            elif c < 0.7:
                s = rnd.choice([2, 4, 4, 8])
                out += ['mov [rsp%d], %s' % (at, r64()),
                        '%s%s %s ptr [rsp%d]' % ('fi' if s == 2 or s == 4 and rnd.random() < 0.5 else 'f', op, ptr[s], at)]
            else:
                out.append(rnd.choice(['fchs', 'fabs', 'fsqrt', 'frndint', 'fsin', 'fcos', 'fxch st(%d)' % rnd.randrange(depth),
                                       'fscale', 'fprem', 'fxtract', 'fnop', 'fwait']))
                depth += out[-1] == 'fxtract'
        elif k < 0.55:  # a comparison into the flags, and what reads them
            i = rnd.randrange(depth)
            op = rnd.choice(['fcomi', 'fucomi', 'fcomip', 'fucomip'])
            out.append('%s st, st(%d)' % (op, i))
            depth -= op.endswith('p')
            if rnd.random() < 0.5:
                out.append('set%s %s' % (rnd.choice(X87_CC), reg_name(REGS.index(r64()), 1)))
            else:
                nlabel += 1
                labels.append('.L%s_%d' % (name, nlabel))
                out += ['j%s %s' % (rnd.choice(X87_CC), labels[-1]), rnd.choice(['inc', 'not', 'neg']) + ' ' + r64()]
            if depth >= 2 and rnd.random() < 0.4:
                out.append('fcmov%s st, st(%d)' % (rnd.choice(['b', 'e', 'be', 'u', 'nb', 'ne', 'nbe', 'nu']), rnd.randrange(depth)))
        elif k < 0.68:  # a comparison into the status word, and the word out
            out.append(rnd.choice(['fcom st(%d)' % rnd.randrange(depth), 'fucom st(%d)' % rnd.randrange(depth), 'ftst', 'fxam', 'fnclex']))
            c = rnd.random()
            if c < 0.5:
                out.append('fnstsw ax')
            elif c < 0.8:
                wide = rnd.random() < 0.4  # (into a slot that holds a register: two of its bytes change)
                out += ['mov [rsp%d], %s' % (at, r64())] * wide + ['fnstsw word ptr [rsp%d]' % at] + load(8 if wide else 2, at)
        elif k < 0.86:  # a value out
            s = rnd.choice([2, 4, 8, 10])
            op = rnd.choice(['fstp', 'fst'] if s in (4, 8) else ['fstp']) if s == 10 or s > 2 and rnd.random() < 0.4 else \
                rnd.choice(['fistp', 'fisttp', 'fistp'] + (['fist'] if s < 8 else []))
            if rnd.random() < 0.08:
                s, op = 10, 'fbstp'
            out += ['%s %s ptr [rsp%d]' % (op, ptr[s], at)] + load(s, at)
            depth -= op not in ('fst', 'fist')
        elif k < 0.93:  # the flags of an integer comparison, across x87
            cc = rnd.choice(CCS)
            out += ['cmp %s, %s' % (r64(), r64()), rnd.choice(['fld1', 'fldz']), rnd.choice(['fchs', 'fsqrt', 'fabs', 'ftst']),
                    'fstp st(0)', 'set%s %s' % (cc, reg_name(REGS.index(r64()), 1))]
        else:  # the control word: out, or another rounding or precision in
            if rnd.random() < 0.4:
                wide = rnd.random() < 0.4
                out += ['mov [rsp%d], %s' % (at, r64())] * wide + ['fnstcw word ptr [rsp%d]' % at] + load(4 if wide else 2, at)
            else:
                out += ['mov word ptr [rsp%d], %d' % (at, rnd.choice(X87_CW)), 'fldcw word ptr [rsp%d]' % at]
    out += [lab + ':' for lab in labels]
    out += ['fninit', 'add rax, rcx', 'xor rax, rdx', 'add rax, rsi', 'xor rax, rdi', 'add rax, r8', 'xor rax, r9',
            'add rax, r10', 'xor rax, r11', 'ret', '.size %s, .-%s' % (name, name)]
    spec = {'args': {}}
    for a in ARGS:
        rg = rnd.choice(RANGES)
        if rg is not None:
            spec['args'][a] = {'int': list(rg)}
    return out, spec


# ------------------------------------------------------------------ AVX: the emulator against qemu

VR = [0, 1, 2, 9]  # the vector registers used
FP_BITS = [0x3FF8000000000000, 0xC000000000000000, 0x4059000000000000, 0x3FC0000040490FDB, 0xBF80000042C80000,
           0x7FF0000000000000, 0x7FF8000000000000, 0x0000000000000001, 0x8000000000000000, 0x41DFFFFFFFC00000,
           0x4F0000004F000001, 0x000000037FFFFFFF]


def vex_bytes(rnd, mp, pfx, op, w, L, nds, reg, rm, tail=()):
    """One VEX instruction: reg and rm are register numbers; rm None means the 32 bytes at [rsp-88]."""
    v = rnd.choice(VR) if nds else 0
    last = (~v & 15) << 3 | L << 2 | {'': 0, '66': 1, 'F3': 2, 'F2': 3}[pfx]
    b = 0 if rm is None else rm >> 3
    modrm = [0x44 | (reg & 7) << 3, 0x24, 0xA8] if rm is None else [0xC0 | (reg & 7) << 3 | rm & 7]
    if mp == 1 and not w and not b and rnd.random() < 0.5:
        head = [0xC5, (~reg >> 3 & 1) << 7 | last]
    else:
        head = [0xC4, (~reg >> 3 & 1) << 7 | 1 << 6 | (~b & 1) << 5 | mp, w << 7 | last]
    return '.byte ' + ','.join('0x%02x' % x for x in head + [op] + modrm + list(tail))


def gen_bmi(rnd):
    """One random BMI1, BMI2, movbe or crc32 instruction, and a use of the flags it defines."""
    s = rnd.choice([4, 8])
    G = {4: ['eax', 'r8d', 'r9d', 'r10d', 'r11d', 'edx'], 8: ['rax', 'r8', 'r9', 'r10', 'r11', 'rdx']}[s]
    r = lambda: rnd.choice(G)
    d = lambda: rnd.choice(G[:5])
    rm = lambda: rnd.choice([r(), r(), '%s ptr [rsp-88]' % {4: 'dword', 8: 'qword'}[s]])
    m = rnd.choice(['andn', 'pdep', 'pext', 'mulx', 'bzhi', 'bextr', 'sarx', 'shlx', 'shrx', 'blsr', 'blsmsk', 'blsi',
                    'rorx', 'movbe', 'crc32'])
    pre, cc = [], []
    if m in ('andn', 'pdep', 'pext', 'mulx'):
        line = '%s %s, %s, %s' % (m, d(), r() if m != 'mulx' else d(), rm())
    elif m in ('bzhi', 'bextr', 'sarx', 'shlx', 'shrx'):
        c = r()
        if m in ('bzhi', 'bextr') and rnd.random() < 0.7:  # (a count that selects something)
            pre = ['mov %s, %d' % (c, rnd.choice([0, 1, 5, 31, 32, 33, 63, 64, 200, 0x0804, 0x2010, 0x4000, 0x0520]))]
        line = '%s %s, %s, %s' % (m, d(), rm(), c)
    elif m in ('blsr', 'blsmsk', 'blsi'):
        line = '%s %s, %s' % (m, d(), rm())
    elif m == 'rorx':
        line = 'rorx %s, %s, %d' % (d(), rm(), rnd.randrange(256))
    elif m == 'movbe':
        mem = '%s ptr [rsp-88]' % {4: 'dword', 8: 'qword'}[s]
        line = 'movbe %s, %s' % ((d(), mem) if rnd.random() < 0.5 else (mem, r()))
    else:
        line = 'crc32 %s, %s' % (d(), rnd.choice([rm(), 'r9b', 'al', 'byte ptr [rsp-88]']))
    if m in ('andn', 'blsr', 'blsmsk', 'blsi', 'bzhi', 'bextr'):
        cc = ['set%s r11b' % rnd.choice(['e', 'ne', 'b', 'ae', 'o'] + ([] if m == 'bextr' else ['s', 'l', 'a', 'g']))]
    return pre + [line] + cc


def gen_avx(rnd, avx2):
    """One random VEX instruction (and what brings its flags or its general register into the result)."""
    from mcv.sse import TABLE, SHIFTS, MEM_ONLY, VEX, AVX, LEGACY, FMA
    x = lambda: rnd.choice(VR)
    forms = [('t', k) for k in sorted(TABLE)] + [('s', k) for k in sorted(SHIFTS)] + [('a', k) for k in sorted(AVX)] + \
        [('l', k) for k in sorted(LEGACY)]
    while True:
        kind, key = rnd.choice(forms)
        mem = rnd.random() < 0.3
        if avx2 and rnd.random() < 0.15:
            return gen_bmi(rnd)
        if kind == 's':
            L = rnd.randrange(2) if avx2 else 0
            return [vex_bytes(rnd, 1, '66', key[0], 0, L, 1, key[1], x(), [rnd.choice([0, 1, 3, 8, 15, 17, 33, 64, 200])])]
        if kind == 't':
            pfx, op = key
            m, form, size = TABLE[key]
            nds, l1 = VEX[key]
            integer = m[0] == 'p' or m in ('movdqa', 'movdqu')
            L = rnd.randrange(2) if l1 and (avx2 or not integer) else 0
            if form == 'mx' and nds != 2:
                mem = mem or key in MEM_ONLY
            if key in MEM_ONLY:
                mem = True
            if form == 'rxr':
                mem = False
            if nds == 2:
                nds = int(not mem)
            imm = [rnd.randrange(256)] if form == 'xxi' else [rnd.randrange(8)] if form == 'cmpi' else []
            if form in ('xr', 'mr'):
                w = rnd.randrange(2)
                if mem:
                    continue
                g = rnd.choice([7, 6, 2] if form == 'xr' else [0, 8, 9])
                return [vex_bytes(rnd, 1, pfx, op, w, 0, nds, x(), g)]
            if form in ('rx', 'rxr'):
                w = rnd.randrange(2) if form == 'rx' else 0
                return [vex_bytes(rnd, 1, pfx, op, w, L, 0, rnd.choice([0, 8, 9]), None if mem else x())]
            line = vex_bytes(rnd, 1, pfx, op, 0, L, nds, x(), None if mem else x(), imm)
            if form == 'cmp':
                return [line, 'setb r10b', 'sete r11b', 'setp al']
            return [line] + (['vmovdqu ymm2, [rsp-88]'] if form == 'mx' and mem and avx2 else
                             ['vmovups ymm2, [rsp-88]'] if form == 'mx' and mem else [])
        mp, pfx, op, w = key
        m, form, nds, l0, l1 = AVX[key]
        if kind == 'l':  # without VEX: registers 0-2 (9 would need a REX prefix: the decoder test has those)
            reg, rm = rnd.randrange(3), rnd.randrange(3)
            if form == 'rxi':
                return ['.byte ' + ','.join('0x%02x' % b for b in [int(pfx, 16), 0x0F, op, 0xC0 | rnd.choice([0, 2]) << 3 | rm, rnd.randrange(256)])]
            if form in ('ri', 'xri'):
                rm = rnd.choice([0, 1] if form == 'ri' else [7, 6, 2])
                mem = False
            mem = mem or form == 'xm'
            modrm = [0x44 | reg << 3, 0x24, 0xA8] if mem else [0xC0 | reg << 3 | rm]
            esc = {1: [0x0F], 2: [0x0F, 0x38], 3: [0x0F, 0x3A]}[mp]
            imm = [rnd.randrange(256)] if form in ('xxi', 'ri', 'xri') else []
            line = '.byte ' + ','.join('0x%02x' % b for b in [int(pfx, 16)] + ([0x48] if w else []) + esc + [op] + modrm + imm)
            return [line] + (['setb r10b', 'sete r11b'] if form == 'cmp' else
                             ['setb r10b', 'sete r11b', 'sets al', 'seto dl'] if 'str' in m else [])
        if form == 'xx0':
            continue  # (not a VEX form)
        if form == 'z':
            return [m]
        if form == 'vsib':  # (the indices made -2 to 1, or 0 to 3 where they are 8 bytes: within the red zone)
            if not avx2:
                continue
            size, dk, ik = rnd.choice([l0, l1])
            dst, mask, idx = rnd.sample(VR, 3)
            shift = 'vpsrad' if m.split('gather')[1][0] == 'd' else 'vpsrlq'
            scale = rnd.choice([1, 2, 4, 8])
            return ['%s ymm%d, ymm%d, %d' % (shift, idx, idx, 30 if shift == 'vpsrad' else 62),
                    '%s %smm%d, [rsp%+d+%smm%d*%d], %smm%d' % (m, dk, dst, -72 if shift == 'vpsrad' else -88,
                                                             ik, idx, scale, dk, mask)]
        fp = m in ('vbroadcastss', 'vbroadcastsd', 'vbroadcastf128', 'vpermilps', 'vpermilpd', 'vperm2f128',
                   'vblendps', 'vblendpd', 'vinsertf128', 'vextractf128', 'vextractps', 'vinsertps', 'vblendvps',
                   'vblendvpd', 'vptest', 'vhaddps', 'vhaddpd', 'vhsubps', 'vhsubpd', 'vaddsubps', 'vaddsubpd', 'vmovddup', 'vmovsldup', 'vmovshdup', 'vlddqu', 'vmaskmovps', 'vmaskmovpd')
        Ls = [L for L in (0, 1) if (l1 if L else l0) is not None and (avx2 or fp or L == 0)]
        if m in ('vpermps', 'vpermd', 'vpermq', 'vpermpd', 'vpsrlvd', 'vpsrlvq', 'vpsllvd', 'vpsllvq', 'vpsravd',
                 'vpbroadcastb', 'vpbroadcastw', 'vpbroadcastd', 'vpbroadcastq', 'vpblendd', 'vpmaskmovd', 'vpmaskmovq') and not avx2 \
                or m in FMA and not avx2:
            continue
        if not Ls or avx2 and m[:3] in ('vha', 'vhs', 'vad'):  # (qemu's choice between two NaNs is not a processor's)
            continue
        L = rnd.choice(Ls)
        if m in ('vbroadcastss', 'vbroadcastsd') and not avx2:
            mem = True  # (from a register: AVX2)
        if form in ('xm', 'mxm'):
            mem = True
        if form == 'rxi':
            return [vex_bytes(rnd, mp, pfx, op, w, L, nds, rnd.choice([0, 8, 9]), x(), [rnd.randrange(256)])]
        if form in ('ri', 'xri'):
            g = rnd.choice([0, 8, 9]) if form == 'ri' else rnd.choice([7, 6, 2])
            return [vex_bytes(rnd, mp, pfx, op, w, L, nds, x(), g, [rnd.randrange(256)])]
        imm = [rnd.randrange(256)] if form in ('xxi', 'mxi') else [x() << 4] if form == 'xx4' else []
        line = vex_bytes(rnd, mp, pfx, op, w, L, nds, x(), None if mem else x(), imm)
        if form == 'cmp':
            return [line, 'setb r10b', 'sete r11b']
        if 'str' in m:  # the string comparisons: every flag they set
            return [line, 'setb r10b', 'sete r11b', 'sets al', 'seto dl']
        return [line] + (['vmovups ymm2, [rsp-88]'] if form in ('mxi', 'mxm') and mem else [])


def gen_avx_function(rnd, name, avx2, most=14):
    out = ['%s:' % name,
           'vmovq xmm0, rdi', 'vpinsrq xmm0, xmm0, rsi, 1', 'vmovq xmm1, rdx', 'vpinsrq xmm1, xmm1, rcx, 1',
           'vinsertf128 ymm0, ymm0, xmm1, 1', 'vpshufd xmm2, xmm0, 0x1b', 'vinsertf128 ymm1, ymm1, xmm2, 1',
           'vpaddq xmm2, xmm0, xmm1', 'vinsertf128 ymm2, ymm2, xmm0, 1', 'vpsubq xmm9, xmm1, xmm0',
           'vinsertf128 ymm9, ymm9, xmm1, 1', 'vmovups [rsp-88], ymm2',
           'mov rax, rdi', 'mov r8, rsi', 'mov r9, rdx', 'mov r10, rcx', 'mov r11, rdi']
    for _ in range(rnd.randint(min(4, most), most)):
        out += gen_avx(rnd, avx2)
    for r in VR:
        out += ['vextractf128 xmm3, ymm%d, 1' % r, 'vpxor xmm3, xmm3, xmm%d' % r, 'vmovq rdi, xmm3',
                'vpextrq rsi, xmm3, 1', 'rol rax, 7', 'xor rax, rdi', 'rol rax, 9', 'xor rax, rsi']
    out += ['vmovups ymm2, [rsp-88]', 'vextractf128 xmm3, ymm2, 1', 'vpxor xmm3, xmm3, xmm2', 'vmovq rdi, xmm3',
            'xor rax, rdi', 'xor rax, r8', 'rol rax, 11', 'xor rax, r9', 'rol rax, 5', 'xor rax, r10',
            'rol rax, 3', 'xor rax, r11', 'vzeroupper', 'ret']
    return out


def run_avx_fuzz(test, seed, functions, runs, avx2, runner, most=14):
    """Random VEX functions, run by runner (a command prefix) and by the emulator: the results must agree."""
    rnd = random.Random(seed)
    lines = ['.intel_syntax noprefix', '.text']
    calls, main = [], ['.globl _start', '_start:', 'and rsp, -32']
    for i in range(functions):
        name = 'v%d' % i
        lines += ['.globl %s' % name, '.type %s, @function' % name] + gen_avx_function(rnd, name, avx2, most) + \
            ['.size %s, .-%s' % (name, name)]
        for _ in range(runs):
            args = [rnd.choice([rnd.getrandbits(64), rnd.choice(FP_BITS), rnd.choice(FP_BITS), rnd.getrandbits(8)])
                    for _ in range(4)]
            if runner:  # (qemu does not choose between two NaN operands as processors do: no NaN goes in)
                args = [a & 0xFF7FFFFFFF7FFFFF for a in args]
            main += ['movabs %s, %d' % (r, a) for r, a in zip(ARGS, args)]
            main += ['call %s' % name, 'mov [rip+out+%d], rax' % (8 * len(calls))]
            calls.append((name, args))
    main += ['mov eax, 1', 'mov edi, 1', 'lea rsi, [rip+out]', 'mov edx, %d' % (8 * len(calls)), 'syscall',
             'mov eax, 60', 'xor edi, edi', 'syscall', '.bss', 'out: .skip %d' % (8 * len(calls))]
    tag = 'avx%d_%d' % (avx2, seed)
    src, exe = os.path.join(_dir.name, tag + '.s'), os.path.join(_dir.name, tag)
    with open(src, 'w') as f:
        f.write('\n'.join(lines + main) + '\n')
    subprocess.run(['gcc', '-nostdlib', '-static', '-o', exe, src], check=True)
    got = subprocess.run(runner + [exe], check=True, capture_output=True).stdout
    test.assertEqual(len(got), 8 * len(calls))
    funcs = load_elf(exe)
    wrong = {}
    for k, (name, args) in enumerate(calls):
        cpu, mem = Cpu([rnd.getrandbits(64) for _ in range(16)]), Mem()
        for a, v in zip(ARGS, args):
            cpu.r[REGS.index(a)] = v
        mem.add(0x7fff0000 - 256, bytes(256) + SENTINEL.to_bytes(8, 'little'), True)
        cpu.r[RSP] = 0x7fff0000
        run_concrete(funcs, funcs[name].addr, cpu, mem)
        want = int.from_bytes(got[8 * k:8 * k + 8], 'little')
        if cpu.r[0] != want and name not in wrong:
            pc, text = funcs[name].addr, []
            while not text or not text[-1].startswith('ret'):
                text.append(fmt(funcs[name].decode(pc)))
                pc += funcs[name].decode(pc).size
            wrong[name] = '%s%r: emulator %x, processor %x\n  %s' % (name, args, cpu.r[0], want, '\n  '.join(text[17:-46]))
    test.assertFalse(wrong, '%d functions differ\n%s' % (len(wrong), '\n'.join(list(wrong.values())[:12])))


@unittest.skipUnless(have('gcc') and platform.machine() == 'x86_64', 'needs gcc on an x86-64 host')
class AvxFuzzTest(unittest.TestCase):
    """The emulator's AVX against a processor: this one for AVX if it has it, qemu's for AVX2."""

    @unittest.skipUnless(os.path.exists('/proc/cpuinfo') and ' avx ' in open('/proc/cpuinfo').read(), 'needs AVX')
    def test_avx_on_this_processor(self):
        run_avx_fuzz(self, 11, 300, 4, False, [])

    @unittest.skipUnless(have('qemu-x86_64'), 'needs qemu-x86_64')
    def test_avx2_on_qemu(self):
        run_avx_fuzz(self, 12, 600, 3, True, ['qemu-x86_64', '-cpu', 'max'], most=3)


if __name__ == '__main__':
    unittest.main()
