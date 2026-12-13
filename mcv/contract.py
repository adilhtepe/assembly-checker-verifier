"""Function contracts (the specification the user trusts) and ELF loading.

TRUSTED. A contract states what the caller guarantees at entry:

  {"functions": {"sum": {
      "args":  {"rdi": {"ptr": "4*rsi", "write": false},   # region size in bytes
                "rsi": {"int": [0, 1000000]}},            # signed 64-bit range
      "frame": 64,          # stack bytes below the entry rsp the function may use
      "ret":   [0, 255]     # optional promise about rax
  }}}
"""
import json
import struct
from .domain import parse_aff, FULL
from .x86 import REGS

ARG_REGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
MAX_FRAME = 1 << 20


class Contract:
    def __init__(self, name, spec):
        self.name = name
        self.regions, self.ints = {}, {}
        for reg, a in spec.get('args', {}).items():
            if reg not in ARG_REGS or not isinstance(a, dict):
                raise ValueError('%s: bad argument %r' % (name, reg))
            if 'int' in a:
                lo, hi = a['int']
                if not (isinstance(lo, int) and isinstance(hi, int) and FULL[0] <= lo <= hi <= FULL[1]):
                    raise ValueError('%s: bad range for %s' % (name, reg))
                self.ints[reg] = (lo, hi)
            elif 'ptr' in a:
                self.regions[reg] = (parse_aff(a['ptr'], ARG_REGS), bool(a.get('write', False)))
            else:
                raise ValueError('%s: argument %s needs "int" or "ptr"' % (name, reg))
        for reg, (size, _) in self.regions.items():
            if any(s in self.regions for s, _ in size.t):
                raise ValueError('%s: size of %s refers to a pointer' % (name, reg))
        self.frame = spec.get('frame', 256)
        if not (isinstance(self.frame, int) and 0 <= self.frame <= MAX_FRAME):
            raise ValueError('%s: bad frame' % name)
        ret = spec.get('ret')
        self.ret = tuple(ret) if ret is not None else None
        if ret is not None and not (len(ret) == 2 and FULL[0] <= ret[0] <= ret[1] <= FULL[1]):
            raise ValueError('%s: bad ret' % name)


def load_contracts(path):
    with open(path) as f:
        spec = json.load(f)
    return {name: Contract(name, s) for name, s in spec['functions'].items()}


class Function:
    def __init__(self, name, addr, code):
        self.name, self.addr, self.code = name, addr, code


def load_elf(path):
    """Functions (STT_FUNC symbols with a size) of a linked ELF64 x86-64 file, by name."""
    with open(path, 'rb') as f:
        d = f.read()
    if d[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', d, 18)[0] != 62:
        raise ValueError('not a little-endian x86-64 ELF64 file')
    etype = struct.unpack_from('<H', d, 16)[0]
    shoff, = struct.unpack_from('<Q', d, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', d, 0x3A)
    secs = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
    funcs = {}
    for sec in secs:
        if sec[1] != 2:  # SHT_SYMTAB
            continue
        stroff = secs[sec[6]][4]
        for o in range(sec[4], sec[4] + sec[5], 24):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', d, o)
            if info & 15 != 2 or size == 0 or not 0 < shndx < shnum:
                continue
            s = secs[shndx]
            if s[1] != 1 or not s[2] & 4:  # must live in an executable PROGBITS section
                continue
            start = s[4] + (value if etype == 1 else value - s[3])
            if not s[4] <= start <= start + size <= s[4] + s[5]:
                raise ValueError('symbol outside its section')
            nm = d[stroff + name:d.index(b'\0', stroff + name)].decode()
            funcs[nm] = Function(nm, value, d[start:start + size])
    return funcs
