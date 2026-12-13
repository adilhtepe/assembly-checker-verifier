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
 ('domain.py', "return iv(lo, hi, gcd(a.st, b.st))", "return iv(lo, hi, max(a.st, b.st))"),
 ('domain.py', "    if not (lo_ge(a.lo, b.lo, env) and hi_le(a.hi, b.hi, env)):\n        return False", "    if not hi_le(a.hi, b.hi, env):\n        return False"),
 ('semantics.py', "        if not val_entails(s.regs[r], i.regs[r], s.env):", "        if r != 4 and not val_entails(s.regs[r], i.regs[r], s.env):"),
 ('semantics.py', "            return slot[1]\n    return TOP", "            return slot[1]\n    return ZERO"),
]
caught = 0
for n, (f, a, b) in enumerate(M):
    shutil.rmtree(dst, ignore_errors=True); shutil.copytree(src, dst, ignore=shutil.ignore_patterns('__pycache__','graphify-out'))
    p = os.path.join(dst, 'mcv', f); s = open(p).read()
    assert s.count(a) == 1, (n, f, a, s.count(a))
    open(p, 'w').write(s.replace(a, b))
    r = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'], cwd=dst, capture_output=True, text=True)
    fails = sorted({l.split()[1] for l in r.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:'))})
    caught += bool(fails)
    print('M%-2d %-13s %-9s %s' % (n, f, 'CAUGHT' if fails else 'MISSED', ' '.join(fails)[:110]))
print(caught, 'of', len(M), 'caught')
