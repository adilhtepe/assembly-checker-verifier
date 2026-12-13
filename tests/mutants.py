"""Mutation check of the test suite (slow; not run by unittest discovery).

Injects one deliberate bug at a time into a copy of the trusted modules and
reports whether the suite notices.  Usage: python3 tests/mutants.py [SCRATCH_DIR]
"""
import subprocess, shutil, os, sys
import tempfile
src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
dst = sys.argv[1] if len(sys.argv) > 1 else os.path.join(tempfile.mkdtemp(prefix="mcv-mut-"), "copy")
M = [
 ('semantics.py', "d = -1 if rel == 'lt' else 0", "d = 0"),
 ('semantics.py', "return with_hi(i, e + (-step))", "return with_hi(i, e + (-step - 1))"),
 ('semantics.py', "        if within(v.iv, 0, m - 1, env):\n            return v\n    return Val(None, rng(0, m - 1))", "        return v\n    return Val(None, rng(0, m - 1))"),
 ('x86.py', "(rex & 4) << 1", "0"),
 ('x86.py', "disp = imm(1)\n        elif mod == 2", "disp = imm(1) & 0xFF\n        elif mod == 2"),
 ('semantics.py', "amax(i.hi, env) + size > 0", "amax(i.hi, env) + size > 8"),
 ('verifier.py', "        why = entails(st, inv)\n        if why:", "        why = entails(st, inv)\n        if False:"),
 ('semantics.py', "    if f is not None and (f[1] == r or f[3] == r):", "    if False:"),
 ('semantics.py', "    for r in CALLER_SAVED:\n        st.regs[r] = TOP", "    for r in ():\n        st.regs[r] = TOP"),
 ('semantics.py', "    if v.reg is None and within(v.iv, -h, h - 1, env):\n        return v\n    return Val(None, rng(-h, h - 1))", "    return v"),
 ('semantics.py', "            if w != 8:\n                return st\n            A = iv(Aff(0), None)", "            A = iv(Aff(0), None)"),
 ('semantics.py', "    elif signed:\n        if not (within(A, -h, h - 1, env) and within(B, -h, h - 1, env)):\n            return st", "    elif signed:\n        pass"),
 ('semantics.py', "        for off in [o for o in st.stack if o < sp]:\n            del st.stack[off]", "        pass"),
 ('semantics.py', "                r = vscale(a, 1 << k)", "                r = vscale(a, k)"),
 ('domain.py', "    st = gcd(a.st, b.st)\n    return iv(lo, hi, st,", "    st = max(a.st, b.st)\n    return iv(lo, hi, st,"),
 ('domain.py', "    return c % m\n", "    return 0\n"),
 ('domain.py', "    lo += (r - lo) % m", "    lo += (r - lo + 1) % m"),
 ('semantics.py', "(2, (1 - d) % 2) if m == 2 else None)", "(2, d % 2) if m == 2 else None)"),
 ('semantics.py', "return (s, (2, -q % 2), (2, (1 - q) % 2))", "return (s, (2, (1 - q) % 2), (2, -q % 2))"),
 ('semantics.py', "            if m % lo or r % lo != hi:", "            if False:"),
 ('semantics.py', "    if step > 1 and not divisible(e - i.an, step, env):", "    if False:"),
 ('semantics.py', "k == mk and d % mk == 0", "d % mk == 0"),
 ('semantics.py', "return vconst((c >> 8) & 0xFF) if c is not None else Val(None, rng(0, 255))", "return vconst(c & 0xFF) if c is not None else Val(None, rng(0, 255))"),
 ('semantics.py', "            r = vconst((co % (1 << 64)) & ~0xFF00 | cn << 8)", "            r = vconst((co % (1 << 64)) | cn << 8)"),
 ('semantics.py', "        elif old.reg is None and within(old.iv, 0, 0xFFFF, st.env):\n            r = Val(None, rng(0, 0xFFFF))", "        elif old.reg is None:\n            r = Val(None, rng(0, 0xFFFF))"),
 ('semantics.py', "        else:\n            r = TOP\n        set_reg(st, cx, op[1], r)", "        else:\n            r = old\n        set_reg(st, cx, op[1], r)"),
 ('x86.py', "            return ('h', i - 4, 1)", "            return ('h', (i - 3) % 4, 1)"),
 ('semantics.py', "            if w == 8 or unsigned_ok(v, w, env):\n                return Val(None, exact(e - rem))", "            if True:\n                return Val(None, exact(e - rem))"),
 ('semantics.py', "rem = Aff.of(0, {dsym(s, m, e.c): 1})", "rem = Aff.of(0, {dsym(s, m, 0): 1})"),
 ('semantics.py', "len(e.t) != 1 or e.t[0][1] != 1 or derived(e.t[0][0])", "len(e.t) != 1 or derived(e.t[0][0])"),
 ('domain.py', "mx - (mx - r) % m <= 0", "mx - (mx - r + 1) % m <= 0"),
 ('domain.py', "                c -= k * d[2]", "                c += k * d[2]"),
 ('domain.py', "if d and d[0] == s and (k * d[1]) % m == 0:", "if d and d[0] == s:"),
 ('domain.py', "    return (0, d[1] - 1) if d else FULL", "    return (0, d[1] - 2) if d else FULL"),
 ('domain.py', "        if k % m == 0 or derived(s):\n            continue", "        if k % m == 0:\n            continue"),
 ('domain.py', "    if not (lo_ge(a.lo, b.lo, env) and hi_le(a.hi, b.hi, env)):\n        return False", "    if not hi_le(a.hi, b.hi, env):\n        return False"),
 ('semantics.py', "        if not val_entails(s.regs[r], i.regs[r], s.env):", "        if r != 4 and not val_entails(s.regs[r], i.regs[r], s.env):"),
 ('semantics.py', "            return slot[1]\n    return TOP", "            return slot[1]\n    return ZERO"),
]
from concurrent.futures import ThreadPoolExecutor


def run(job):
    n, (f, a, b) = job
    d = '%s-%d' % (dst, n)
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(src, d, ignore=shutil.ignore_patterns('__pycache__', 'graphify-out', '.git'))
    p = os.path.join(d, 'mcv', f)
    s = open(p).read()
    assert s.count(a) == 1, (n, f, a, s.count(a))
    open(p, 'w').write(s.replace(a, b))
    r = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'], cwd=d, capture_output=True, text=True)
    shutil.rmtree(d, ignore_errors=True)
    return n, f, sorted({l.split()[1] for l in r.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:'))})


with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as ex:
    results = list(ex.map(run, enumerate(M)))
for n, f, fails in results:
    print('M%-2d %-13s %-9s %s' % (n, f, 'CAUGHT' if fails else 'MISSED', ' '.join(fails)[:110]))
print(sum(bool(r[2]) for r in results), 'of', len(M), 'caught')
