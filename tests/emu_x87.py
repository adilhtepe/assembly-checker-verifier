"""x87 for the test emulator (tests/emu.py).

The 80-bit register stack is not interpreted here: each instruction is run on this processor, between
frstor and fnsave of the emulated state, with its memory operand replaced by a private copy of the bytes
the decoder says it touches. What the hardware then did is checked against that: the bytes after the
operand must neither be read (the outcome is the same whatever they hold) nor written, and only a store
may change the operand. So the sizes and directions the verifier trusts are grounded in the processor,
transcendental instructions included, without an 80-bit arithmetic of our own.
"""
import ctypes
import mmap
import platform

from mcv.x86 import decode, Unsupported

STORES = {'fst', 'fstp', 'fist', 'fistp', 'fisttp', 'fbstp', 'fnstcw', 'fnstsw', 'fnstenv', 'fnsave'}
FLAGS = {'fcomi', 'fcomip', 'fucomi', 'fucomip'}
INIT = (0x37F).to_bytes(4, 'little') + bytes(4) + (0xFFFF).to_bytes(4, 'little') + bytes(96)  # as fninit leaves it
PAD = 64

ENC = {}  # (mnemonic, operands between registers, or the size in memory) -> opcode, second byte with [rdi]
for _op in range(0xD8, 0xE0):
    for _m2 in range(256):
        try:
            _i = decode(bytes([_op, _m2 & 0x38 | 7 if _m2 < 0xC0 else _m2, 0, 0, 0, 0]), 0, 0)
        except Unsupported:
            continue
        ENC[_i.mnem, _i.ops[0][5] if _m2 < 0xC0 else _i.ops] = (_op, _m2 & 0x38 | 7 if _m2 < 0xC0 else _m2)

_code = _stubs = None


def _stub(op, m2):
    """frstor [rsi+16]; flags and rax from [rsi+8], [rsi]; the instruction; rax, flags back; fnsave [rsi+16]."""
    global _code, _stubs
    if platform.machine() != 'x86_64':
        raise NotImplementedError('x87 is emulated by running it: needs an x86-64 host')
    if _code is None:
        _code = mmap.mmap(-1, 1 << 16, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        _stubs = {}
    if (op, m2) not in _stubs:
        body = bytes.fromhex('dd6610 ff7608 9d 488b06') + bytes([op, m2]) + bytes.fromhex('488906 9c 8f4608 dd7610 c3')
        at = 32 * len(_stubs)
        _code[at:at + len(body)] = body
        base = ctypes.addressof(ctypes.c_char.from_buffer(_code))
        _stubs[op, m2] = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p)(base + at)
    return _stubs[op, m2]


def _run(fn, state, flags, rax, data, fill):
    ctx = ctypes.create_string_buffer(rax.to_bytes(8, 'little') + flags.to_bytes(8, 'little') + state, 16 + 108)
    buf = ctypes.create_string_buffer(data + bytes([fill]) * PAD, len(data) + PAD)
    fn(ctypes.addressof(buf), ctypes.addressof(ctx))
    out = ctx.raw  # (without where the last instruction and its operand were: addresses of ours)
    return out[:16 + 12] + bytes(16) + out[16 + 28:], buf.raw


def execute(ins, c, mem_read, mem_write, ea):
    m, ops = ins.mnem, ins.ops
    if not hasattr(c, 'fpu'):
        c.fpu = INIT
    if c.fpu[0] & 0x3F != 0x3F:
        raise NotImplementedError('x87 with an exception unmasked')
    if m == 'fwait':  # (nothing to wait for: every exception is masked)
        return
    mem = ops and ops[0][0] == 'm'
    size = ops[0][5] if mem else 0
    fn = _stub(*ENC[m, size if mem else ops])
    data = mem_read(ea(ops[0]), size).to_bytes(size, 'little') if mem else b''
    flags = 0x202 | c.cf | bool(c.pf) << 2 | c.zf << 6 | c.sf << 7 | c.of << 11
    rax = c.r[0]
    out, buf = _run(fn, c.fpu, flags, rax, data, 0)
    if mem:
        other = _run(fn, c.fpu, flags, rax, data, 0xFF)
        assert other[0] == out and other[1][:size] == buf[:size], '%s reads more than %d bytes' % (m, size)
        assert buf[size:] == bytes(PAD) and other[1][size:] == b'\xff' * PAD, '%s writes more than %d bytes' % (m, size)
        if m in STORES:
            mem_write(ea(ops[0]), size, int.from_bytes(buf[:size], 'little'))
        else:
            assert buf[:size] == data, '%s writes its operand' % m
    c.fpu = out[16:]
    new = int.from_bytes(out[:8], 'little')
    if ops and ops[0][0] == 'r':  # fnstsw ax
        c.r[0] = new
    else:
        assert new == rax, '%s changes rax' % m
    f = int.from_bytes(out[8:16], 'little')
    if m in FLAGS:
        c.cf, c.pf, c.zf, c.sf, c.of = bool(f & 1), bool(f & 4), bool(f & 0x40), bool(f & 0x80), bool(f & 0x800)
    else:
        assert (f ^ flags) & 0x8D5 == 0, '%s changes the flags' % m
