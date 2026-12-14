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
from emu import Cpu, Mem, SENTINEL, run_checked, M64  # noqa: E402
from mcv.contract import Contract, load_elf  # noqa: E402
from mcv.x86 import REGS, RSP, CC, reg_name  # noqa: E402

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
        rnd = random.Random(2024)
        lines, specs = ['.intel_syntax noprefix', '.text'], {}
        for i in range(self.FUNCTIONS):
            name = 'f%d' % i
            body, specs[name] = gen_function(rnd, name)
            lines += body
        src, lib = os.path.join(_dir.name, 'fuzz.s'), os.path.join(_dir.name, 'fuzz.so')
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
            for _ in range(self.RUNS):
                args = [pick(rnd, contract.ints.get(a), contract.narrow.get(a)) for a in ARGS]
                cpu, mem = Cpu([rnd.getrandbits(64) for _ in range(16)]), Mem()
                for a, v in zip(ARGS, args):
                    cpu.r[REGS.index(a)] = v
                mem.add(0x7fff0000, SENTINEL.to_bytes(8, 'little'), True)
                cpu.r[RSP] = 0x7fff0000
                steps[0] = 0
                run_checked(by_addr, {funcs[name].addr: contract}, funcs[name].addr, cpu, mem, steps)
                self.assertEqual(cpu.r[0], fn(*args), '%s%r: emulator and CPU disagree' % (name, args))


if __name__ == '__main__':
    unittest.main()
