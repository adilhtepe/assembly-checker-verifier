"""Function contracts (the specification the user trusts) and ELF loading.

TRUSTED. A contract states what the caller guarantees at entry:

  {"functions": {"sum": {
      "args":  {"rdi": {"ptr": "4*rsi", "write": false},   # region size in bytes
                "rsi": {"int": [0, 1000000]}},            # signed 64-bit range
      "frame": 64,          # stack bytes below the entry rsp the function may use
      "ret":   [0, 255],    # optional promise about rax
      "aligned": true       # the caller promises the stack alignment of the ABI
  }}}

"aligned": at entry rsp is 8 more than a multiple of 16 (so it was a multiple of 16 before the
call, as the ABI has it). Only a function that aligns its stack further needs it (and rsp, -32),
and whoever calls such a function: each call is then checked for it.

"globals": {"counter": {"write": true}, "table": {}} names the data objects (ELF
symbols) the function may use through their addresses: it may write those marked
"write" and read the others. Read-only data (constant tables, string literals) may
be read anywhere within its section without being named.

Memory may hold pointers. Top-level "types" declares records and which of their
8-byte fields hold pointers, to what, and whether they may be null:

  {"types": {"node": {"size": 16, "write": true, "ptrs": {"8": {"to": "node", "null": true}}}},
   "functions": {"list_sum": {"args": {"rdi": {"obj": "node", "null": true}}}}}

A type may instead be a function: {"cmp": {"fn": {"args": ..., "ret": ...}}}, and a
function may implement it ({"type": "cmp"} as its contract). A pointer to a
function of that type may then be called, or kept wherever a pointer to a cmp
may be: it is never read through.

{"obj": T} says the register points to an object of type T (or is null, with
"null": true); a region may be an array of such pointers: {"ptr": "8*rsi",
"elem": {"to": T, "null": false}}. The caller promises that every pointer field
reachable this way holds what its type says, and that no other granted region
overlaps an object reached through a typed pointer. The function must keep it so.

A type may say where the size of a buffer it points to is kept: in

  {"vec": {"size": 16, "bufs": {"0": {"len": 8, "scale": 8, "write": true}}}}

the field at offset 0 points to a buffer of 8 * len bytes (writable), len being the unsigned
field at offset 8 ("width": 4 for a 32-bit one; "max" bounds it). The caller promises this of
every object of the type, and that no buffer overlaps a typed object, a granted region, a data
object or the stack. Both fields are read-only: no verified function may store to them, in any object of the
type, so the promise is kept. For a non-null argument of such a type the buffer may be used;
an object reached any other way (through a pointer field, say) is not one the function can
tell apart from others of its type, and its buffer is not.

A C `int` or `unsigned` argument fills only the low 32 bits of its register; the
ABI leaves the upper half undefined. {"int32": [lo, hi]} and {"uint32": [lo, hi]}
promise only the low half, read as signed or unsigned. The argument is then the
derived symbol mod4294967296(rsi), or mod4294967296(rsi+2147483648) - 2**31 if it
may be negative, and a region size that mentions rsi means that value.
"""
import json
import re
import struct
from .domain import parse_aff, dsym, Aff, FULL
from .x86 import REGS, decode

ARG_REGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
MAX_FRAME = 1 << 20
MAX_DEPTH = 3  # records named from an argument: it and two below it
NARROW = {'int32': (-(1 << 31), (1 << 31) - 1), 'uint32': (0, (1 << 32) - 1)}


COLD = re.compile(r'(.+)\.cold(\.\d+)?')
TYPE_NAME = re.compile(r'[a-z_][a-z0-9_]{0,40}')
MAX_TYPE = 1 << 16


class Type:
    def __init__(self, name, spec, names):
        self.fn = self.contract = None
        if TYPE_NAME.fullmatch(name) and isinstance(spec, dict) and set(spec) == {'fn'}:
            # a function: a pointer to one is called, never read; contract is filled in by load_types
            if not isinstance(spec['fn'], dict):
                raise ValueError('type %s: bad fn' % name)
            self.name, self.size, self.write, self.ptrs, self.fn = name, 0, False, {}, spec['fn']
            self.bufs, self.lens = {}, {}
            return
        if not TYPE_NAME.fullmatch(name) or not isinstance(spec, dict) or set(spec) - {'size', 'write', 'ptrs', 'bufs'}:
            raise ValueError('bad type %r' % (name,))
        self.name, self.size, self.write = name, spec.get('size'), spec.get('write', False)
        if type(self.size) is not int or not 8 <= self.size <= MAX_TYPE or not isinstance(self.write, bool):
            raise ValueError('type %s: bad size or write' % name)
        ptrs = spec.get('ptrs', {})
        if not isinstance(ptrs, dict):
            raise ValueError('type %s: bad ptrs' % name)
        self.ptrs = {}  # offset -> (type name, may be null)
        for off, f in ptrs.items():
            if not (isinstance(off, str) and off.isdigit() and 0 <= int(off) <= self.size - 8):
                raise ValueError('type %s: bad field offset %r' % (name, off))
            self.ptrs[int(off)] = pointee(f, names, 'type %s' % name)
        bufs = spec.get('bufs', {})
        if not isinstance(bufs, dict):
            raise ValueError('type %s: bad bufs' % name)
        self.bufs, self.lens = {}, {}  # offset -> (length offset, scale, writable); length offset -> (width, max)
        for off, b in bufs.items():
            if not (isinstance(off, str) and off.isdigit() and 0 <= int(off) <= self.size - 8) \
                    or not isinstance(b, dict) or set(b) - {'len', 'scale', 'write', 'width', 'max'}:
                raise ValueError('type %s: bad buffer field %r' % (name, off))
            at, scale, w, width = b.get('len'), b.get('scale', 1), b.get('write', False), b.get('width', 8)
            if type(scale) is not int or not 1 <= scale <= MAX_TYPE or not isinstance(w, bool) or width not in (4, 8) \
                    or type(width) is not int or type(at) is not int or not 0 <= at <= self.size - width:
                raise ValueError('type %s: bad buffer field %r' % (name, off))
            mx = b.get('max', min((1 << 8 * width) - 1, ((1 << 63) - 1) // scale))
            if type(mx) is not int or not 0 <= mx <= (1 << 8 * width) - 1 or mx * scale > (1 << 63) - 1:
                raise ValueError('type %s: bad buffer length bound' % name)
            if self.lens.setdefault(at, (width, mx)) != (width, mx):
                raise ValueError('type %s: one length field read two ways' % name)
            self.bufs[int(off)] = (at, scale, w)
        spans = sorted([(o, 8) for o in list(self.ptrs) + list(self.bufs)] + [(o, w) for o, (w, _) in self.lens.items()])
        if any(a + n > b for (a, n), (b, _) in zip(spans, spans[1:])):
            raise ValueError('type %s: overlapping fields' % name)


def pointee(f, names, where):
    """(type name, may be null) from {"to": T, "null": bool}."""
    if not isinstance(f, dict) or set(f) - {'to', 'null'} or f.get('to') not in names \
            or not isinstance(f.get('null', False), bool):
        raise ValueError('%s: bad pointer %r' % (where, f))
    return f['to'], f.get('null', False)


def load_types(spec):
    t = spec.get('types', {})
    if not isinstance(t, dict):
        raise ValueError('bad types')
    types = {n: Type(n, s, t) for n, s in t.items()}
    for ty in types.values():
        if ty.fn is not None:
            ty.contract = Contract('<%s>' % ty.name, ty.fn, types)
    return types


class Contract:
    def __init__(self, name, spec, types=None):
        if not isinstance(spec, dict):
            raise ValueError('%s: bad contract' % name)
        self.name = name
        self.types = types or {}
        self.fntype = None  # the function type it implements, if its contract is one
        self.regions, self.ints, self.narrow = {}, {}, {}
        self.objs, self.elems = {}, {}  # register -> (type, may be null): an object; an array of pointers
        for reg, a in spec.get('args', {}).items():
            if reg not in ARG_REGS or not isinstance(a, dict):
                raise ValueError('%s: bad argument %r' % (name, reg))
            kinds = [k for k in ('int', 'int32', 'uint32', 'ptr', 'obj') if k in a]
            if len(kinds) != 1:
                raise ValueError('%s: argument %s needs one of "int", "int32", "uint32", "ptr" or "obj"' % (name, reg))
            kind = kinds[0]
            if kind == 'obj':
                if set(a) - {'obj', 'null'}:
                    raise ValueError('%s: bad argument %s' % (name, reg))
                self.objs[reg] = pointee({'to': a['obj'], 'null': a.get('null', False)}, self.types, name)
            elif kind != 'ptr':
                r = a[kind]
                bounds = NARROW.get(kind, FULL)
                if not (isinstance(r, list) and len(r) == 2 and all(type(x) is int for x in r)
                        and bounds[0] <= r[0] <= r[1] <= bounds[1]):
                    raise ValueError('%s: bad range for %s' % (name, reg))
                self.ints[reg] = (r[0], r[1])
                if kind != 'int':
                    self.narrow[reg] = kind
            else:
                self.regions[reg] = (parse_aff(a['ptr'], ARG_REGS), bool(a.get('write', False)))
                if 'elem' in a:  # an array of pointers: every 8-byte slot holds one
                    self.elems[reg] = pointee(a['elem'], self.types, name)
                    if not self.regions[reg][0].divisible(8):
                        raise ValueError('%s: an array of pointers must have a size divisible by 8' % name)
        for reg, (size, _) in self.regions.items():
            if any(s in self.regions for s, _ in size.t):
                raise ValueError('%s: size of %s refers to a pointer' % (name, reg))
        # Each integer argument as an expression in entry symbols, and the ranges those
        # symbols have at entry. Region sizes are restated in those terms for the function
        # itself; self.regions keeps them in terms of argument registers, for callers.
        self.value, self.entry_env = {}, {}
        for reg, (lo, hi) in self.ints.items():
            kind = self.narrow.get(reg)
            if kind is None:
                self.value[reg], self.entry_env[reg] = Aff(0, ((reg, 1),)), (lo, hi)
            else:
                off = 0 if lo >= 0 else 1 << 31  # (a value that may be negative: shift it into range first)
                sym = dsym(Aff.of(off, {reg: 1}), 1 << 32)
                self.value[reg], self.entry_env[sym] = Aff.of(-off, {sym: 1}), (lo + off, hi + off)
        self.own_regions = {reg: (size.subst(self.value), w) for reg, (size, w) in self.regions.items()}
        # A non-null argument of a type with buffer fields is one object, a region named by its
        # register. The entry value of each of its buffer and length fields is a symbol ("rdif8": the
        # field at offset 8 of the object rdi points to), and the buffer that the field at offset 0
        # points to is a region of the same name, "rdif0", of scale * rdif8 bytes (as the region "rdi"
        # starts at the entry value of rdi, "rdif0" starts at the entry value of that field).
        # A record a named one points to through a non-null pointer field of a read-only type is one
        # object too, as no store can change that field: "rdif0", where the field's entry value (a
        # symbol of that name) points, its own fields "rdif0f8" and so on, MAX_DEPTH records deep.
        self.objregions, self.fieldsyms = {}, {}  # name -> type; symbol -> (register or symbol, offset, width)
        self.children = {}  # name -> {offset: name of the record its pointer field there points to}

        def reaches(t, depth):  # (does a record of type t lead to a buffer, through such fields?)
            ty = self.types[t]
            return bool(ty.bufs) or depth > 1 and not ty.write and \
                any(not null and reaches(u, depth - 1) for u, null in ty.ptrs.values())

        def name(obj, t, depth):
            ty = self.types[t]
            self.objregions[obj] = t
            for off in ty.bufs:
                self.fieldsyms['%sf%d' % (obj, off)] = (obj, off, 8)
            for at, (width, mx) in ty.lens.items():
                sym = '%sf%d' % (obj, at)
                self.fieldsyms[sym], self.entry_env[sym] = (obj, at, width), (0, mx)
            if not ty.write:
                for off, (u, null) in sorted(ty.ptrs.items()):
                    if not null and reaches(u, depth - 1):
                        child = '%sf%d' % (obj, off)
                        self.fieldsyms[child] = (obj, off, 8)
                        self.children.setdefault(obj, {})[off] = child
                        name(child, u, depth - 1)
        for reg, (t, null) in self.objs.items():
            if not null and reaches(t, MAX_DEPTH):
                name(reg, t, MAX_DEPTH)
        self.frame = spec.get('frame', 256)
        if not (isinstance(self.frame, int) and 0 <= self.frame <= MAX_FRAME):
            raise ValueError('%s: bad frame' % name)
        self.aligned = spec.get('aligned', False)
        if not isinstance(self.aligned, bool):
            raise ValueError('%s: bad aligned' % name)
        if self.aligned:
            self.entry_env['rsp%'] = (16, 8)
        g = spec.get('globals', {})
        if not isinstance(g, dict) or not all(isinstance(k, str) and isinstance(v, dict) and set(v) <= {'write'}
                                              and isinstance(v.get('write', False), bool) for k, v in g.items()):
            raise ValueError('%s: bad globals' % name)
        self.globals = {k: v.get('write', False) for k, v in g.items()}
        ret = spec.get('ret')
        self.ret = tuple(ret) if ret is not None else None
        if ret is not None and not (len(ret) == 2 and FULL[0] <= ret[0] <= ret[1] <= FULL[1]):
            raise ValueError('%s: bad ret' % name)


def load_contracts(path):
    with open(path) as f:
        spec = json.load(f)
    types = load_types(spec)
    out = {}
    for name, s in spec['functions'].items():
        if isinstance(s, dict) and 'type' in s:  # a function of a function type: that type's contract
            t = types.get(s['type'])
            if set(s) != {'type'} or t is None or t.fn is None:
                raise ValueError('%s: bad type' % name)
            out[name] = Contract(name, t.fn, types)
            out[name].fntype = t.name
        else:
            out[name] = Contract(name, s, types)
    return out


class Function:
    """A function's code: its symbol's bytes at addr, and the parts of it the compiler moved
    elsewhere (gcc's "f.cold"), each (address, bytes). Control may pass between the parts."""

    def __init__(self, name, addr, code, image=None):
        self.name, self.addr, self.code = name, addr, code
        self.parts = [(addr, code)]
        self.image = image or Image()  # the data of the file it was loaded from

    @property
    def spans(self):
        return [(a, a + len(c)) for a, c in self.parts]

    def holds(self, pc):
        return any(a <= pc < a + len(c) for a, c in self.parts)

    def decode(self, pc):
        """The instruction at pc, which must be in one of the parts (and lie wholly inside it)."""
        for a, c in self.parts:
            if a <= pc < a + len(c):
                return decode(c, pc - a, pc)
        raise ValueError('%x is not in %s' % (pc, self.name))


class Section:
    """A data section as linked: what lies at [addr, addr + size). data is None for .bss."""

    def __init__(self, name, addr, size, writable, data):
        self.name, self.addr, self.size, self.writable, self.data = name, addr, size, writable, data


class Image:
    def __init__(self, sections=(), objects=None):
        self.sections = list(sections)  # allocated, non-executable, non-TLS sections
        self.objects = objects or {}    # data symbol -> (address, size); names defined twice are left out


def load_elf(path):
    """Functions (STT_FUNC symbols with a size) of a linked ELF64 x86-64 file, by name.

    Each carries the file's Image: its data sections, with contents, and data symbols. A symbol
    "f.cold" (or "f.cold.N") is not a function of its own but a part of f, where it exists.
    (A relocatable file has no addresses yet: its image is empty.)
    """
    with open(path, 'rb') as f:
        d = f.read()
    if d[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', d, 18)[0] != 62:
        raise ValueError('not a little-endian x86-64 ELF64 file')
    etype = struct.unpack_from('<H', d, 16)[0]
    shoff, = struct.unpack_from('<Q', d, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', d, 0x3A)
    secs = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
    shstr = secs[struct.unpack_from('<H', d, 0x3E)[0]][4]
    image = Image()
    if etype != 1:
        for sec in secs:
            kind, flags, addr, off, size = sec[1], sec[2], sec[3], sec[4], sec[5]
            # SHF_ALLOC, not SHF_EXECINSTR or SHF_TLS; PROGBITS or NOBITS
            if flags & 2 and not flags & 0x404 and kind in (1, 8) and size:
                nm = d[shstr + sec[0]:d.index(b'\0', shstr + sec[0])].decode()
                data = d[off:off + size] if kind == 1 else None
                if data is not None and len(data) != size:
                    raise ValueError('section outside the file')
                image.sections.append(Section(nm, addr, size, bool(flags & 1), data))
        spans = sorted((x.addr, x.addr + x.size) for x in image.sections)
        if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
            raise ValueError('overlapping data sections')
    funcs, seen = {}, set()
    for sec in secs:
        if sec[1] != 2:  # SHT_SYMTAB
            continue
        stroff = secs[sec[6]][4]
        for o in range(sec[4], sec[4] + sec[5], 24):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', d, o)
            if info & 15 == 1 and size and 0 < shndx < shnum and etype != 1:  # STT_OBJECT
                nm = d[stroff + name:d.index(b'\0', stroff + name)].decode()
                image.objects.pop(nm, None) if nm in seen else image.objects.__setitem__(nm, (value, size))
                seen.add(nm)
                continue
            if info & 15 != 2 or size == 0 or not 0 < shndx < shnum:
                continue
            s = secs[shndx]
            if s[1] != 1 or not s[2] & 4:  # must live in an executable PROGBITS section
                continue
            start = s[4] + (value if etype == 1 else value - s[3])
            if not s[4] <= start <= start + size <= s[4] + s[5]:
                raise ValueError('symbol outside its section')
            nm = d[stroff + name:d.index(b'\0', stroff + name)].decode()
            funcs[nm] = Function(nm, value, d[start:start + size], image)
    # gcc puts rarely run code of f into a symbol "f.cold" (or "f.cold.N"): a part of f, not a function.
    for nm in [n for n in funcs if COLD.fullmatch(n)]:
        home = funcs.get(COLD.fullmatch(nm).group(1))
        if home is not None:
            home.parts.append((funcs[nm].addr, funcs[nm].code))
            del funcs[nm]
    return funcs
