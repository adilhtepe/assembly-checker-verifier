"""Compare the Rust port (rust/) with the Python modules on the sample programs.

Usage: python3 tests/rust_diff.py dis                the decoders: every instruction of every function
       python3 tests/rust_diff.py fuzz               the decoders: 300,000 random byte strings
       python3 tests/rust_diff.py json               the JSON readers: 60,000 random documents
       python3 tests/rust_diff.py verify [NAME...]   the verifiers: every certificate the analyzer makes
       python3 tests/rust_diff.py tamper [NAME...]   the verifiers: randomly damaged certificates
       python3 tests/rust_diff.py spec [NAME...]     the verifiers: randomly damaged specifications
NAME: part of a program's file name (good-gcc-O2, extra_s); none: all of them. The verdicts must
agree, and the reasons word for word. The Rust binary is built first if cargo is there.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
from common import build, configs, FP_BASE  # noqa: E402
from mcv.contract import load_elf  # noqa: E402
from mcv.x86 import decode, fmt, Unsupported  # noqa: E402

RUST = os.environ.get('MCV_RUST') or os.path.join(os.path.dirname(HERE), 'rust', 'target', 'release', 'mcv-verify')
C = ['good', 'nest', 'narrow', 'globals', 'rel', 'heap', 'fnptr', 'switch', 'fields', 'cold', 'clamp']
S = ['bad', 'hist', 'half', 'data', 'ptrs', 'calls', 'vec', 'jt', 'extra', 'fields', 'cold', 'clamp', 'reload', 'bits', 'str', 'avx', 'bmi', 'x87', 'mask', 'gather', 'align']


def rust_binary():
    """The path of the Rust verifier, built now if it can be; None if there is no cargo."""
    import shutil
    if os.environ.get('MCV_NO_RUST'):
        return None
    if os.environ.get('MCV_RUST'):  # (a binary built elsewhere)
        return RUST
    cargo = shutil.which('cargo') or os.path.expanduser('~/.cargo/bin/cargo')
    if os.path.exists(cargo):
        subprocess.run([cargo, 'build', '--release', '--quiet'], cwd=os.path.join(os.path.dirname(HERE), 'rust'), check=True)
    return RUST if os.path.exists(RUST) else None


def elves():
    for s in S:
        yield build('bad', ['bad.s', 'bad.c'], ['gcc', '-O2']) if s == 'bad' else build(s + '_s', [s + '.s'], ['gcc'])
    for tag, cmd in configs().items():
        for c in C:
            yield build('%s-%s' % (c, tag), [c + '.c'], cmd)
        for c in ('fp', 'fields', 'ld'):
            yield build('%s-fp-%s' % (c, tag), [c + '.c'], cmd, FP_BASE)
        yield build('relate-' + tag, ['relate.c'], cmd)
        yield build('search-v2-' + tag, ['search.c'], cmd + ['-march=x86-64-v2'], FP_BASE)
        yield build('search-v3-' + tag, ['search.c'], cmd + ['-march=x86-64-v3'], FP_BASE)


def py_dis(path):
    out = []
    for name, f in sorted(load_elf(path).items()):
        out.append('%s %x %d' % (name, f.addr, len(f.parts)))
        for base, code in f.parts:
            off = 0
            while off < len(code):
                try:
                    i = decode(code, off, base + off)
                except Unsupported as e:
                    out.append('%x: <%s>' % (base + off, e))
                    break
                out.append('%x: %s | %d %d' % (i.addr, fmt(i), i.w, -1 if i.cc is None else i.cc))
                off += i.size
    return out


def fuzz(count=300000, seed=5):
    """Random byte strings, most of them not instructions: both must say the same, errors included."""
    import random
    rnd = random.Random(seed)
    pre = [0x66, 0xF3, 0xF2, 0x2E, 0x3E, 0x0F, 0x48, 0x41, 0x44, 0x4C, 0x49, 0x40]
    lines = []
    for _ in range(count):
        b = bytes(rnd.choice(pre) for _ in range(rnd.choice((0, 0, 1, 1, 2, 3)))) + \
            bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1, 14)))
        if rnd.random() < 0.1:  # the 0F 38 and 0F 3A maps, without VEX
            b = bytes(rnd.choice([[0x66], [0x66], [0xF2], [0xF3], [], [0x66, 0x48], [0x66, 0x41], [0x48]])) + \
                bytes([0x0F, rnd.choice([0x38, 0x3A])]) + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 9)))
        if rnd.random() < 0.3:  # a VEX prefix: two bytes, or three with one of the maps that exist
            vex = [0xC5] if rnd.random() < 0.5 else [0xC4, rnd.getrandbits(3) << 5 | rnd.choice([1, 1, 2, 3, rnd.getrandbits(5)])]
            b = bytes(rnd.choice(pre) for _ in range(rnd.choice((0, 0, 0, 0, 1)))) + bytes(vex) + \
                bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 9)))
        if rnd.random() < 0.08:  # BMI and FMA after VEX; movbe and crc32
            tail = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 7)))
            if rnd.random() < 0.7:
                op = rnd.choice([0xF2, 0xF3, 0xF5, 0xF6, 0xF7, 0xF0, rnd.randrange(0x96, 0xC0), rnd.randrange(0x2C, 0x30), 0x8C, 0x8E, rnd.randrange(0x90, 0x94)])
                b = bytes([0xC4, rnd.getrandbits(3) << 5 | rnd.choice([2, 2, 3]), rnd.getrandbits(8), op]) + tail
            else:
                b = bytes(rnd.choice([[], [0xF2], [0x48], [0xF2, 0x48], [0x66], [0xF3], [0x66, 0xF2], [0x41], [0xF2, 0x44]])) + \
                    bytes([0x0F, 0x38, rnd.choice([0xF0, 0xF1])]) + tail
        if rnd.random() < 0.06:  # x87, and what may not come before it
            b = bytes(rnd.choice([[], [], [], [0x41], [0x48], [0x66], [0xF3], [0xF2], [0xF0], [0x2E], [0x9B]])) + \
                bytes([rnd.randrange(0xD8, 0xE0)]) + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 7)))
        lines.append(b)
    mine = []
    for b in lines:
        try:
            i = decode(b, 0, 0x1000)
            mine.append('%s | %d %d %d' % (fmt(i), i.size, i.w, -1 if i.cc is None else i.cc))
        except Unsupported as e:
            mine.append('<%s>' % e)
    theirs = subprocess.run([RUST, 'dec'], input='\n'.join(b.hex() for b in lines) + '\n', capture_output=True,
                            text=True).stdout.splitlines()
    bad = [(b.hex(), x, y) for b, x, y in zip(lines, mine, theirs) if x != y]
    for h, x, y in bad[:10]:
        print('%s\n  python: %s\n  rust:   %s' % (h, x, y))
    ok = sum(not x.startswith('<') for x in mine)
    print('%d byte strings (%d decode), %d differ' % (len(lines), ok, len(bad) + abs(len(mine) - len(theirs))))
    return 1 if bad or len(mine) != len(theirs) else 0


def py_repr(x):
    """What the Rust reader prints for a document: Python's repr, with no escapes in strings, and
    <float> for a number that is not an integer of at most 127 bits."""
    if isinstance(x, bool) or x is None:
        return repr(x)
    if isinstance(x, int):
        return repr(x) if -(1 << 127) <= x < (1 << 127) else '<float>'
    if isinstance(x, float):
        return '<float>'
    if isinstance(x, str):
        return "'%s'" % x
    if isinstance(x, list):
        return '[%s]' % ', '.join(py_repr(v) for v in x)
    return '{%s}' % ', '.join("'%s': %s" % (k, py_repr(v)) for k, v in x.items())


def json_fuzz(count=60000, seed=11):
    """Random documents, whole and damaged, through Python's json and the Rust reader: the same
    value, or an error from both."""
    import json
    import random
    rnd = random.Random(seed)
    atoms = ['0', '-1', '17', '1.5', '1e3', '-0', '01', '1.', '.5', '--1', '+1', 'true', 'false', 'null', 'nul', 'NaN', 'Infinity',
             '-Infinity', '"a"', '""', '"\\n"', '"\\u0041"', '"\\x"', '"a\tb"', '"é"', '"rsi"', '"mod8(rsi)"',
             str(1 << 126), str(1 << 127), str(-(1 << 127)), str(-(1 << 127) - 1), str(1 << 200), '1E400', '-1e-400', "'a'", '{', ']', ',']
    keys = ['"a"', '"b"', '"a"', '"regs"', '""', '"0"', '1', 'a']

    def doc(depth):
        r = rnd.random()
        if depth > 4 or r < 0.45:
            return rnd.choice(atoms)
        sep = rnd.choice([',', ', ', ' , ', ',\n', ',\t', ',', ',', ',,', ''])
        if r < 0.7:
            return '[' + sep.join(doc(depth + 1) for _ in range(rnd.randint(0, 4))) + rnd.choice([']'] * 9 + ['', ',]']) + rnd.choice(['', '', ' '])
        n = rnd.choice([0, 1, 2, 3, 20])
        return '{' + sep.join('%s%s%s' % (rnd.choice(keys) if n < 20 else '"k%d"' % rnd.randint(0, 12), rnd.choice([':', ': ', ' :', ':', ':', '', '=']),
                                          doc(depth + 1)) for _ in range(n)) + rnd.choice(['}'] * 9 + ['', ',}'])
    docs = []
    for _ in range(count):
        t = rnd.choice(['', '', ' ', '\n']) + doc(0) + rnd.choice(['', '', ' ', '\n', 'x', ' 1'])
        if rnd.random() < 0.15 and t:  # damage: drop, double or replace one character
            k = rnd.randrange(len(t))
            t = t[:k] + rnd.choice(['', t[k] * 2, rnd.choice('{}[],:"\\ 0-e.')]) + t[k + 1:]
        docs.append(t)
    mine = []
    for t in docs:
        try:
            mine.append(py_repr(json.loads(t)).replace('\n', '\\n').replace('\r', '\\r'))
        except (ValueError, RecursionError):
            mine.append('<error>')
    theirs = subprocess.run([RUST, 'json'], input='\n'.join(t.encode().hex() for t in docs) + '\n', capture_output=True,
                            text=True).stdout.splitlines()
    bad = [(t, x, y) for t, x, y in zip(docs, mine, theirs) if x != y]
    for t, x, y in bad[:10]:
        print('%r\n  python: %s\n  rust:   %s' % (t, x, y))
    ok = sum(x != '<error>' for x in mine)
    print('%d documents (%d are JSON), %d differ' % (len(docs), ok, len(bad) + abs(len(mine) - len(theirs))))
    return 1 if bad or len(mine) != len(theirs) else 0


def programs():
    """(elf, spec) for every sample program."""
    for s in S:
        spec = s + ('_s.json' if s in ('fields', 'cold', 'clamp', 'reload') else '.json')
        if s == 'bad':  # (two sources)
            yield build('bad', ['bad.s', 'bad.c'], ['gcc', '-O2']), spec
        else:
            yield build(s + '_s', [s + '.s'], ['gcc']), spec
    for tag, cmd in configs().items():
        for c in C:
            yield build('%s-%s' % (c, tag), [c + '.c'], cmd), c + '.json'
        for c in ('fp', 'fields', 'ld'):
            yield build('%s-fp-%s' % (c, tag), [c + '.c'], cmd, FP_BASE), c + '.json'
        yield build('relate-' + tag, ['relate.c'], cmd), 'relate.json'
        yield build('search-v2-' + tag, ['search.c'], cmd + ['-march=x86-64-v2'], FP_BASE), 'search.json'
        yield build('search-v3-' + tag, ['search.c'], cmd + ['-march=x86-64-v3'], FP_BASE), 'search.json'


def norm(why):
    """A verdict as compared: a malformed certificate is one, whatever the detail."""
    return 'malformed certificate' if why and why.startswith('malformed certificate') else why


def rust_verify(elf, spec, cert):
    import json
    import tempfile
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
        json.dump(cert, f)
    try:
        out = subprocess.run([RUST, 'verify', elf, spec, f.name], capture_output=True, text=True)
    finally:
        os.unlink(f.name)
    res = {}
    for line in out.stdout.splitlines():
        if '\t' not in line:  # (the summary)
            continue
        name, verdict, rest = line.split('\t', 2)
        res[name] = None if verdict == 'OK' else rest
    if out.returncode not in (0, 1):
        res['<error>'] = out.stderr.strip()
    return res


def verify(only=None):
    """Every certificate the analyzer makes, checked by both verifiers: the same verdict and reason."""
    from mcv.__main__ import certify_all, verify_all
    from mcv.contract import load_contracts
    from common import PROGRAMS
    bad = total = ok = 0
    for elf, spec in programs():
        if only and not any(o in os.path.basename(elf) for o in only):
            continue
        path = os.path.join(PROGRAMS, spec)
        contracts, funcs = load_contracts(path), load_elf(elf)
        callees = {funcs[n].addr: c for n, c in contracts.items()}
        cert = certify_all(contracts, funcs, callees)
        mine = verify_all(contracts, funcs, callees, cert, out=None)
        theirs = rust_verify(elf, path, cert)
        for name in sorted(set(mine) | set(theirs)):
            total += 1
            ok += mine.get(name) is None
            if norm(mine.get(name, '?')) != norm(theirs.get(name, '?')):
                bad += 1
                print('%s %s\n  python: %s\n  rust:   %s' % (os.path.basename(elf), name, mine.get(name, '?'), theirs.get(name, '?')))
        sys.stdout.flush()
    print('%d functions (%d verified), %d differ' % (total, ok, bad))
    return 1 if bad else 0


def tamper(only=None, per_function=int(os.environ.get('MCV_TAMPER', '12')), seed=7):
    """Randomly damaged certificates (the suite's own mutate): both verifiers must give the same
    verdict on each, and the same reason."""
    import random
    from mcv.__main__ import certify_all
    from mcv.contract import load_contracts
    from mcv.verifier import verify_function, Reject
    from common import PROGRAMS
    from test_mcv import mutate
    rnd = random.Random(seed)
    bad = total = rejected = 0
    for elf, spec in programs():
        if only and not any(o in os.path.basename(elf) for o in only):
            continue
        path = os.path.join(PROGRAMS, spec)
        contracts, funcs = load_contracts(path), load_elf(elf)
        callees = {funcs[n].addr: c for n, c in contracts.items()}
        cert = certify_all(contracts, funcs, callees)
        for name in contracts:
            for _ in range(per_function):
                import json
                try:  # (as a file holds it: what cannot be written is not a certificate)
                    one = json.loads(json.dumps(mutate(cert['functions'][name], rnd)))
                except ValueError:
                    continue
                forged = dict(cert, functions=dict(cert['functions'], **{name: one}))
                try:
                    verify_function(funcs[name], contracts[name], callees, forged['functions'][name])
                    mine = None
                except Reject as e:
                    mine = str(e)
                theirs = rust_verify(elf, path, forged).get(name, '?')
                total += 1
                rejected += mine is not None
                if norm(mine) != norm(theirs):
                    bad += 1
                    if bad <= 20:
                        import json
                        print('%s %s\n  python: %s\n  rust:   %s\n  %s' % (os.path.basename(elf), name, mine, theirs,
                                                                           json.dumps(forged['functions'][name])[:600]))
        sys.stdout.flush()
    print('%d damaged certificates (%d rejected by Python), %d differ' % (total, rejected, bad))
    return 1 if bad else 0


def spec_tamper(only=None, per_program=int(os.environ.get('MCV_SPECS', '60')), seed=3):
    """Randomly damaged specifications, with the certificate of the real one: both verifiers must
    refuse to load the same ones, and give the same verdicts under the others."""
    import json
    import random
    import tempfile
    from mcv.__main__ import certify_all, verify_all
    from mcv.contract import load_contracts
    from common import PROGRAMS
    from test_mcv import mutate
    rnd = random.Random(seed)
    bad = total = loaded = 0
    for elf, spec in programs():
        if only and not any(o in os.path.basename(elf) for o in only):
            continue
        path = os.path.join(PROGRAMS, spec)
        contracts, funcs = load_contracts(path), load_elf(elf)
        cert = certify_all(contracts, funcs, {funcs[n].addr: c for n, c in contracts.items()})
        original = json.load(open(path))
        for _ in range(per_program):
            try:
                text = json.dumps(mutate(original, rnd))
            except ValueError:
                continue
            with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
                f.write(text)
            try:
                try:
                    c2 = load_contracts(f.name)
                    mine = verify_all(c2, funcs, {funcs[n].addr: c for n, c in c2.items()}, cert, out=None)
                except Exception as e:  # (a specification that cannot be used at all)
                    mine = {'<error>': '%s: %s' % (type(e).__name__, e)}
                theirs = rust_verify(elf, f.name, cert)
            finally:
                os.unlink(f.name)
            total += 1
            loaded += '<error>' not in mine
            same = ('<error>' in mine) == ('<error>' in theirs) and \
                ('<error>' in mine or {n: norm(w) for n, w in mine.items()} == {n: norm(w) for n, w in theirs.items()})
            if not same:
                bad += 1
                if bad <= 12:
                    diff = {n: (mine.get(n, '?'), theirs.get(n, '?')) for n in set(mine) | set(theirs)
                            if norm(mine.get(n, '?')) != norm(theirs.get(n, '?'))}
                    print('%s\n  %s\n  %s' % (os.path.basename(elf), list(diff.items())[:3], text[:700]))
        sys.stdout.flush()
    print('%d damaged specifications (%d usable), %d differ' % (total, loaded, bad))
    return 1 if bad else 0


def main():
    if rust_binary() is None:
        sys.exit('no Rust verifier: install cargo, or build rust/ first')
    if sys.argv[1:] == ['fuzz']:
        return fuzz()
    if sys.argv[1:] == ['json']:
        return json_fuzz()
    if sys.argv[1:2] == ['spec']:
        return spec_tamper(sys.argv[2:])
    if sys.argv[1:2] == ['tamper']:
        return tamper(sys.argv[2:])
    if sys.argv[1:2] == ['verify']:
        return verify(sys.argv[2:])
    bad = n = 0
    for path in elves():
        mine = py_dis(path)
        theirs = subprocess.run([RUST, 'dis-all', path], capture_output=True, text=True).stdout.splitlines()
        n += len(mine)
        if mine != theirs:
            bad += 1
            for a, b in zip(mine, theirs):
                if a != b:
                    print('%s\n  python: %s\n  rust:   %s' % (os.path.basename(path), a, b))
                    break
            else:
                print('%s: %d lines against %d' % (os.path.basename(path), len(mine), len(theirs)))
    print('%d lines compared, %d files differ' % (n, bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
