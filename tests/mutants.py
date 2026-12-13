"""Mutation check of the test suite (slow; not run by unittest discovery).

Injects one deliberate bug at a time into a copy of the trusted modules and
reports whether the suite notices.  Usage: python3 tests/mutants.py [SCRATCH_DIR]   (can take over ten minutes)
"""
import subprocess, shutil, os, sys
import tempfile
src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
dst = sys.argv[1] if len(sys.argv) > 1 else os.path.join(tempfile.mkdtemp(prefix="mcv-mut-"), "copy")
M = [
 ('semantics.py', "d = -1 if rel == 'lt' else 0", 'd = 0'),
 ('semantics.py', 'return with_hi(i, e + (-step))', 'return with_hi(i, e + (-step - 1))'),
 ('semantics.py', '        if within(v.iv, 0, m - 1, env):\n            return v\n    return Val(None, rng(0, m - 1))', '        return v\n    return Val(None, rng(0, m - 1))'),
 ('x86.py', '(rex & 4) << 1', '0'),
 ('x86.py', 'disp = imm(1)\n        elif mod == 2', 'disp = imm(1) & 0xFF\n        elif mod == 2'),
 ('semantics.py', 'amax(i.hi, env) + size > 0', 'amax(i.hi, env) + size > 8'),
 ('verifier.py', '        why = entails(st, inv)\n        if why:', '        why = entails(st, inv)\n        if False:'),
 ('semantics.py', '    if f is not None and (f[1] == r or f[3] == r):', '    if False:'),
 ('semantics.py', '    for r in CALLER_SAVED:\n        st.regs[r] = TOP', '    for r in ():\n        st.regs[r] = TOP'),
 ('semantics.py', '    if v.reg is None and within(v.iv, -h, h - 1, env):\n        return v\n    return Val(None, rng(-h, h - 1))', '    return v'),
 ('semantics.py', '            if w != 8:\n                return st\n            A = iv(Aff(0), None)', '            A = iv(Aff(0), None)'),
 ('semantics.py', '    elif signed:\n        if not (within(A, -h, h - 1, env) and within(B, -h, h - 1, env)):\n            return st', '    elif signed:\n        pass'),
 ('semantics.py', '        for off in [o for o in st.stack if o < sp]:\n            del st.stack[off]', '        pass'),
 ('semantics.py', '                r = vscale(a, 1 << k)', '                r = vscale(a, k)'),
 ('domain.py', '    st = gcd(a.st, b.st)\n    return iv(lo, hi, st,', '    st = max(a.st, b.st)\n    return iv(lo, hi, st,'),
 ('domain.py', '    return c % m\n', '    return 0\n'),
 ('domain.py', '    lo += (r - lo) % m', '    lo += (r - lo + 1) % m'),
 ('semantics.py', '(2, (1 - d) % 2) if m == 2 else None)', '(2, d % 2) if m == 2 else None)'),
 ('semantics.py', "return ('mod', s, (2, -q % 2), (2, (1 - q) % 2))", "return ('mod', s, (2, (1 - q) % 2), (2, -q % 2))"),
 ('semantics.py', '            if m % lo or r % lo != hi:', '            if False:'),
 ('semantics.py', '    if step > 1 and not divisible(e - i.an, step, env):', '    if False:'),
 ('semantics.py', 'k == mk and d % mk == 0', 'd % mk == 0'),
 ('semantics.py', 'return vconst((c >> 8) & 0xFF) if c is not None else Val(None, rng(0, 255))', 'return vconst(c & 0xFF) if c is not None else Val(None, rng(0, 255))'),
 ('semantics.py', '            r = vconst((co % (1 << 64)) & ~0xFF00 | cn << 8)', '            r = vconst((co % (1 << 64)) | cn << 8)'),
 ('semantics.py', '        elif old.reg is None and within(old.iv, 0, 0xFFFF, st.env):\n            r = Val(None, rng(0, 0xFFFF))', '        elif old.reg is None:\n            r = Val(None, rng(0, 0xFFFF))'),
 ('semantics.py', '        else:\n            r = TOP\n        set_reg(st, cx, op[1], r)', '        else:\n            r = old\n        set_reg(st, cx, op[1], r)'),
 ('x86.py', "            return ('h', i - 4, 1)", "            return ('h', (i - 3) % 4, 1)"),
 ('semantics.py', '            if w == 8 or unsigned_ok(v, w, env):\n                return Val(None, exact(e - rem))', '            if True:\n                return Val(None, exact(e - rem))'),
 ('domain.py', 'ub - (ub - r) % m <= 0', 'ub - (ub - r + 1) % m <= 0'),
 ('domain.py', '    return (0, d[1] - 1) if d else FULL', '    return (0, d[1] - 2) if d else FULL'),
 ('domain.py', '    if not (lo_ge(a.lo, b.lo, env) and hi_le(a.hi, b.hi, env)):\n        return False', '    if not hi_le(a.hi, b.hi, env):\n        return False'),
 ('semantics.py', '        if not val_entails(s.regs[r], i.regs[r], s.env):', '        if r != 4 and not val_entails(s.regs[r], i.regs[r], s.env):'),
 ('semantics.py', '            return slot[1]\n    return TOP', '            return slot[1]\n    return ZERO'),
 ('semantics.py', '            name = dsym(e, m)  # e mod m: the low bits of the machine word', '            name = dsym(e + 1, m)  # e mod m: the low bits of the machine word'),
 ('domain.py', '            c += k * r[0]', '            c += r[0]'),
 ('domain.py', '            work.extend((s2, k * k2) for s2, k2 in d[0].t)', '            work.extend((s2, k2) for s2, k2 in d[0].t)'),
 ('domain.py', '        elif (k * d[1]) % m:  # cannot be rewritten; it may still cancel against other terms\n            terms[s] = terms.get(s, 0) + k', '        elif False:\n            terms[s] = terms.get(s, 0) + k'),
 ('domain.py', '                for x in (e + expr + (-value), e - expr + value):', '                for x in (e + expr + value, e - expr + (-value)):'),
 ('domain.py', '            if mod % m == 0:\n                for x in', '            if True:\n                for x in'),
 ('domain.py', '        e = d - f\n', '        e = d + f\n'),
 ('domain.py', '            ub = min(ub, amax(e - g, env))', '            ub = min(ub, amax(e + g, env))'),
 ('domain.py', '            ub = min(ub, amax(e - g, env))', '            ub = min(ub, amax(e - g, env) - 1)'),
 ('domain.py', '        ub = min(ub // g, _slack(d, env))', '        ub = min(ub // g - 1, _slack(d, env))'),
 ('domain.py', '        ub = min(ub // g, _slack(d, env))', '        ub = min(ub // g, _slack(d, env) - 1)'),
 ('domain.py', '            f = f + (m - r)', '            f = f + m'),
 ('domain.py', '    if len(e.t) != 1:\n        return add_fact(env, e)', '    if len(e.t) != 1:\n        return add_fact(env, -e)'),
 ('domain.py', "        base = Aff.of(0, {'rsp' if b.reg == 'stack' else b.reg: -1})", "        base = Aff.of(0, {'rsp' if b.reg == 'stack' else b.reg: 1})"),
 ('domain.py', '    return (0, d[1] - 1) if d else FULL', '    return (0, d[1] - 2) if d else FULL'),
 ('domain.py', '        return bool(inner.t) and dsym(inner, mod) == name  # only the canonical spelling', '        return True'),
 ('semantics.py', '    ok = [x for x in range(lo, hi + 1) if ((x & mask) == 0) == zero', '    ok = [x for x in range(lo, hi + 1) if ((x & mask) == 0) != zero'),
 ('semantics.py', '    if env is not None and ok[0] > 0 and leq(Aff(0), e, env):', '    if env is not None and ok[0] > 0:'),
 ('semantics.py', '        env = add_fact(env, Aff(ok[0]) - e)  # e >= 0, so e >= e mod m >= ok[0]', '        env = add_fact(env, Aff(ok[-1]) - e)'),
 ('semantics.py', '          and all(r is None or x % mm == r for mm, r in known)]', '          and all(r is None or x % mm != r for mm, r in known)]'),
 ('semantics.py', '                    env = add_fact(env, Aff(1) - e)', '                    env = add_fact(env, Aff(2) - e)'),
 ('semantics.py', '                    env = add_fact(env, e + 1)', '                    env = add_fact(env, e + 2)'),
 ('semantics.py', '        ok = [c for c, other, env in ((p, q, eb), (q, p, ea)) if c is None or le(other, c, env)]', '        ok = [c for c, other, env in ((p, q, ea), (q, p, eb)) if c is None or le(other, c, env)]'),
 ('semantics.py', '        return Aff(max(amax(p, ea), amax(q, eb)) if upper else min(amin(p, ea), amin(q, eb)))', '        return Aff(min(amax(p, ea), amax(q, eb)) if upper else max(amin(p, ea), amin(q, eb)))'),
 ('semantics.py', '            if not all(leq(f, Aff(0), s.env) for f in val):', '            if False:'),
 ('semantics.py', '    if not leq(Aff(0), i.lo, env) or not leq(i.hi + size, rsize, env):', '    if not leq(i.hi + size, rsize, env):'),
 ('semantics.py', '    m = 1 << mk.bit_length()\n', '    m = 1 << (mk.bit_length() - 1)\n'),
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
