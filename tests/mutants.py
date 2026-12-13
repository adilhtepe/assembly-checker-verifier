"""Mutation check of the test suite (slow; not run by unittest discovery).

Injects one deliberate bug at a time into a copy of the trusted modules and
reports whether the suite notices (each run stops at its first failing test).  Usage: python3 tests/mutants.py [SCRATCH_DIR [N,N,...]]   (can take over ten minutes)
"""
import subprocess, shutil, os, sys
import tempfile
src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
dst = sys.argv[1] if len(sys.argv) > 1 else os.path.join(tempfile.mkdtemp(prefix="mcv-mut-"), "copy")
M = [
 ('semantics.py', "d = -1 if rel == 'lt' else 0", 'd = 0'),
 ('semantics.py', 'return with_hi(i, e + (-step))', 'return with_hi(i, e + (-step - 1))'),
 ('semantics.py', '        if within(v.iv, 0, m - 1, env):\n            return v\n        # The result', '        if True:\n            return v\n        # The result'),
 ('x86.py', '(rex & 4) << 1', '0'),
 ('x86.py', 'disp = imm(1)\n        elif mod == 2', 'disp = imm(1) & 0xFF\n        elif mod == 2'),
 ('semantics.py', 'amax(i.hi, env) + size > 0', 'amax(i.hi, env) + size > 8'),
 ('verifier.py', '        why = entails(st, *inv)\n        if why:', '        why = entails(st, *inv)\n        if False:'),
 ('semantics.py', '    if f is not None and (f[1] == r or f[3] == r):', '    if False:'),
 ('semantics.py', '    for r in CALLER_SAVED:\n        st.regs[r] = TOP', '    for r in ():\n        st.regs[r] = TOP'),
 ('semantics.py', '    if v.reg is None and within(v.iv, -h, h - 1, env):\n        return v\n    if v.reg is None:\n        z = fit(v, size, env)', '    return v\n    if v.reg is None:\n        z = fit(v, size, env)'),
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
 ('semantics.py', '            return vconst(vals[0]) if lo == hi else Val(None, rng(min(vals), max(vals)))\n    return TOP', '            return vconst(vals[0]) if lo == hi else Val(None, rng(min(vals), max(vals)))\n    return ZERO'),
 ('semantics.py', '            name = dsym(e, m)  # e mod m: the low bits of the machine word', '            name = dsym(e + 1, m)  # e mod m: the low bits of the machine word'),
 ('domain.py', '            c += k * r[0]', '            c += r[0]'),
 ('domain.py', '            c += k * d[0].c\n            work.extend((s2, k * k2) for s2, k2 in d[0].t)\n    for s, k in terms.items():', '            c += k * d[0].c\n            work.extend((s2, k2) for s2, k2 in d[0].t)\n    for s, k in terms.items():'),
 ('domain.py', '        elif (k * d[1]) % m:  # cannot be rewritten; it may still cancel against other terms\n            terms[s] = terms.get(s, 0) + k', '        elif False:\n            terms[s] = terms.get(s, 0) + k'),
 ('domain.py', '                for x in (e + expr + (-value), e - expr + value):', '                for x in (e + expr + value, e - expr + (-value)):'),
 ('domain.py', '            if mod % m == 0:\n                for x in', '            if True:\n                for x in'),
 ('domain.py', '        e = d - f\n', '        e = d + f\n'),
 ('domain.py', '            ub = min(ub, amax(e - g, env))', '            ub = min(ub, amax(e + g, env))'),
 ('domain.py', '            ub = min(ub, amax(e - g, env))', '            ub = min(ub, amax(e - g, env) - 1)'),
 ('domain.py', '        ub = min(ub // g, _slack(d, env, facts))', '        ub = min(ub // g - 1, _slack(d, env, facts))'),
 ('domain.py', '        ub = min(ub // g, _slack(d, env, facts))', '        ub = min(ub // g, _slack(d, env, facts) - 1)'),
 ('domain.py', '            e = d.scale(abs(y) // g) - f.scale(abs(x) // g)', '            e = d.scale(abs(y) // g) - f.scale(abs(x) // g) + (-1)'),
 ('domain.py', '            e = d.scale(abs(y) // g) - f.scale(abs(x) // g)', '            e = d.scale(abs(y) // g) + f.scale(abs(x) // g)'),
 ('domain.py', '        f = Aff(-(-f.c // g), tuple((s, k // g) for s, k in f.t))', '        f = Aff(f.c // g, tuple((s, k // g) for s, k in f.t))'),
 ('domain.py', '        if amin(inner, env) >= 0:\n            facts +=', '        if True:\n            facts +='),
 ('domain.py', '            if amax(inner, env) < m:', '            if True:'),
 ('domain.py', "            facts += (Aff(0, ((x, 1),)) - inner,)", "            facts += (inner - Aff(0, ((x, 1),)),)"),
 ('domain.py', '                out = out + sub[x].scale(k)\n', '                out = out + sub[x]\n'),
 ('domain.py', '            d = derived(x)\n            if d:\n                e = d[0].subst(sub)', '            d = derived(x)\n            if False:\n                e = d[0].subst(sub)'),
 ('domain.py', 'if e.t else Aff(e.c * k))', 'if e.t else Aff(e.c))'),
 ('domain.py', '                    e = Aff.of(e.c % d[1], {y: q % d[1] for y, q in e.t})', '                    e = Aff.of(e.c, {y: q % d[1] for y, q in e.t})'),
 ('domain.py', '    one = {s: Aff(r[0]) for s, r in', '    one = {s: Aff(r[0] + 1) for s, r in'),
 ('semantics.py', '                    if not val[0] <= e.c <= val[1]:', '                    if False:'),
 ('semantics.py', '                    env[e.t[0][0]] = (max(old[0], val[0]), min(old[1], val[1]))', '                    pass'),
 ('semantics.py', "        st.flags = (w, None, sub[1], None, sub[2], 'cmp', None)", "        st.flags = (w, None, sub[2], None, sub[1], 'cmp', None)"),
 ('semantics.py', "                st = refine(st, cx, item[1] ^ (rel == 'eq'))", "                st = refine(st, cx, item[1] ^ (rel != 'eq'))"),
 ('semantics.py', "            if rel == 'eq' or item[3]:", "            if True:"),
 ('semantics.py', '    st.regs[r] = v\n    st.bools.pop(r, None)', '    st.regs[r] = v'),
 ('semantics.py', '    st.regs[r] = v\n    st.bools.pop(r, None)\n', '    st.regs[r] = v\n'),
 ('domain.py', 'and v.iv.hi is None and v.iv.st <= 1', 'and v.iv.hi is None'),
 ('semantics.py', '            return Val(None, iv(Aff(0), Aff(m - 1), g, an))', '            return Val(None, iv(Aff(0), Aff(m - 1), m, an))'),
 ('semantics.py', '                if within(exact(e), 0, m - 1, env):\n                    return Val(None, exact(e))', '                if True:\n                    return Val(None, exact(e))'),
 ('semantics.py', 'and v.iv.st % (mk + 1) == 0 and mk & (mk + 1) == 0:', 'and mk & (mk + 1) == 0:'),
 ('semantics.py', '        name = dsym(v.iv.an, mk + 1)\n', '        name = dsym(v.iv.an, 2 * mk + 2)\n'),
 ('domain.py', '        return leq(e, Aff(0), env) and leq(Aff(0), e, env)\n    return r == 0', '        return leq(e, Aff(0), env)\n    return r == 0'),
 ('semantics.py', '                if pos and neg:\n                    return None', '                if pos or neg:\n                    return None'),
 ('semantics.py', '            if not (leq(Aff(lo), e, s.env) and leq(e, Aff(hi), s.env)):', '            if False:'),
 ('semantics.py', '            if not (leq(Aff(lo), e, s.env) and leq(e, Aff(hi), s.env)):', '            if not leq(Aff(lo), e, s.env):'),
 ('semantics.py', '        if not k or a.reg != b.reg or b.iv.st != 0:', '        if not k or a.reg != b.reg or b.iv.lo is None:'),
 ('semantics.py', '            if not e.divisible(abs(k)):\n                return None', '            if False:\n                return None'),
 ('semantics.py', '        sub[sym] = Aff(e.c // k, tuple((x, q // k) for x, q in e.t))', '        sub[sym] = Aff(e.c // abs(k), tuple((x, q // abs(k)) for x, q in e.t))'),
 ('semantics.py', "                env[x] = tuple(f.subst(sub) for f in val)", "                env[x] = ()"),
 ('semantics.py', "        if x != '<=' and not x.endswith('%') and val[0] == val[1]:\n            known[x] = Aff(val[0])", "        if x != '<=' and not x.endswith('%'):\n            known[x] = Aff(val[0])"),
 ('semantics.py', '                  {off: (size, val_subst(v, sub)) for off, (size, v) in i.stack.items()}, env)', '                  {}, env)'),
 ('verifier.py', "    if not isinstance(defs, dict) or any(v not in LOOP_SYMS or r not in REGS for v, r in defs.items()):", "    if not isinstance(defs, dict) or any(r not in REGS for v, r in defs.items()):"),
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
 # 32-bit arguments and the low bits of known expressions
 ('domain.py', '        if d is not None and d[1] % m == 0:\n            c += k * d[0].c', '        if d is not None:\n            c += k * d[0].c'),
 ('domain.py', "    red = (lambda k: (k + m // 2) % m - m // 2) if centred else (lambda k: k % m)", "    red = (lambda k: (k + m // 2) % m - m // 2 + 1) if centred else (lambda k: k % m)"),
 ('semantics.py', '        for k in (0, -1, 1):\n            e = t + Aff.of(k * m, {sym: 1})', '        for k in (0, -1, 1):\n            e = t + Aff.of(k * m + 1, {sym: 1})'),
 ('semantics.py', '            if within(exact(e), 0, m - 1, env):\n                return Val(None, exact(e))\n    return None', '            if within(exact(e), 0, m, env):\n                return Val(None, exact(e))\n    return None'),
 ('semantics.py', '        if within(z.iv, 0, h - 1, env):  # the sign bit is clear', '        if within(z.iv, 0, m - 1, env):  # the sign bit is clear'),
 ('semantics.py', '                return Val(None, exact(known.iv.lo + (-h)))', '                return Val(None, exact(known.iv.lo))'),
 ('semantics.py', "                return vconst(low - h) if isinstance(low, int) else Val(None, exact(Aff.of(-h, {low: 1})))", "                return vconst(low) if isinstance(low, int) else Val(None, exact(Aff.of(0, {low: 1})))"),
 ('semantics.py', '    if w == 8 or v.reg is not None or signed_ok(v, w, env):\n        return v, True', '    if w == 8 or v.reg is not None or signed_ok(v, w, env) or unsigned_ok(v, w, env) or True:\n        return v, True'),
 ('semantics.py', '        return z, unsigned_ok(v, w, env)\n    return x, False', '        return z, True\n    return x, True'),
 ('semantics.py', "        ra, rb = regof(ops[0]) if wa else None, regof(ops[1]) if wb else None", "        ra, rb = regof(ops[0]), regof(ops[1])"),
 ('semantics.py', "    return v if kind is None else fit(v, 4, st.env) if kind == 'uint32' else sext(v, 4, st.env)", "    return v"),
 ('semantics.py', "        wide |= (full - 1) & ~((1 << amax(v.iv.hi, env).bit_length()) - 1)", "        wide |= (full - 1) & ~((1 << (amax(v.iv.hi, env).bit_length() - 1)) - 1)"),
 ('semantics.py', '            if c is not None and x.reg is None and x.iv.lo is not None and 0 < c % (1 << (8 * w)) < 1 << 32:\n                c %= 1 << (8 * w)\n                k = 1 << c.bit_length()', '            if c is not None and x.reg is None and x.iv.lo is not None and 0 < c % (1 << (8 * w)) < 1 << 32:\n                c %= 1 << (8 * w)\n                k = 1 << (c.bit_length() - 1)'),
 ('contract.py', "                off = 0 if lo >= 0 else 1 << 31", "                off = 0"),
 ('semantics.py', "    for name in contract.ints:  # (a 32-bit argument", "    for name in ():  # (a 32-bit argument"),
 # global data and tail calls
 ('semantics.py', '                return Val(r, exact(Aff(addr - sec.addr)))', '                return Val(r, exact(Aff(addr - sec.addr + 1)))'),
 ('semantics.py', '    return g is None or any((w or not write) and leq(Aff(s), lo, env) and leq(end, Aff(e), env) for s, e, w in g)', '    return g is None or any((w or not write) and leq(Aff(s), lo, env) and leq(end, Aff(e + 8), env) for s, e, w in g)'),
 ('semantics.py', '    return g is None or any((w or not write) and leq(Aff(s), lo, env) and leq(end, Aff(e), env) for s, e, w in g)', '    return g is None or any(leq(Aff(s), lo, env) and leq(end, Aff(e), env) for s, e, w in g)'),
 ('semantics.py', "            vals = [int.from_bytes(sec.data[o:o + size], 'little') for o in range(lo, hi + 1)]", "            vals = [int.from_bytes(sec.data[o + 1:o + 1 + size], 'little') for o in range(lo, hi + 1)]"),
 ('semantics.py', '    if sec is not None and not sec.writable and sec.data is not None:', '    if sec is not None and sec.data is not None:'),
 ('semantics.py', "                self.grants['@' + sec.name].append((o[0] - sec.addr, o[0] + o[1] - sec.addr, w))", "                self.grants['@' + sec.name].append((0, sec.size, w))"),
 ('semantics.py', "            elif w:\n                raise Violation('the contract lets %s be written, but it is read-only' % g)", '            elif w:\n                pass'),
 ('semantics.py', "    if callee.frame > cx.frame:\n        cx.fail('tail call would exceed the stack budget')", "    if False:\n        cx.fail('tail call would exceed the stack budget')"),
 ('semantics.py', '        check_args(st, cx, callee, None)', '        check_args(st, cx, callee, -cx.frame)'),
 ('semantics.py', '        if ret is not None and not (tail.ret is not None and ret[0] <= tail.ret[0] and tail.ret[1] <= ret[1]):', '        if False:'),
 ('semantics.py', '            if out[0][1] is not None:\n                tail_call(ins, out[0][1], cx)', '            if False:\n                tail_call(ins, out[0][1], cx)'),
 ('semantics.py', '    check_ret(st, cx, callee)\n', '    pass\n'),
 ('contract.py', '            if flags & 2 and not flags & 0x404 and kind in (1, 8) and size:', '            if flags & 2 and kind in (1, 8) and size:'),
 ('contract.py', '                image.sections.append(Section(nm, addr, size, bool(flags & 1), data))', '                image.sections.append(Section(nm, addr, size, True, data))'),
 # pointers kept in memory
 ('semantics.py', '        whole = size == 8 and (divisible(i.lo, 8, env) if i.st == 0 else i.st % 8 == 0 and divisible(i.an, 8, env))', '        whole = size == 8'),
 ('semantics.py', '    if len(hit) == 1 and size == 8 and i.st == 0 and i.lo == Aff(hit[0]):', '    if len(hit) == 1 and size == 8:'),
 ('semantics.py', "    return v.reg == '*' + t or (null and v.reg in (None, '?' + t))", "    return v.reg == '*' + t or v.reg in (None, '?' + t)"),
 ('semantics.py', "            if rel == 'eq':\n                if x.reg[0] == '*':", "            if rel == 'ne':\n                if x.reg[0] == '*':"),
 ('semantics.py', "    if a.reg[0] == '?':\n        cx.fail('memory access through a pointer that may be null')", "    if False:\n        cx.fail('memory access through a pointer that may be null')"),
 ('semantics.py', '        if not points_to(st.regs[REGS.index(name)], t, null):', '        if False:'),
 ('semantics.py', '        elif ok and mine is not None and writable:\n            ok = False', '        elif ok and mine is not None and writable:\n            pass'),
 ('semantics.py', '        if ok and theirs is not None:', '        if False:'),
 ('semantics.py', '    if typed(va.reg) or typed(vb.reg):\n        return null_test(st, rel, w, ra, va, rb, vb)', '    if False:\n        return null_test(st, rel, w, ra, va, rb, vb)'),
 ('semantics.py', '        elif s is not None and not points_to(v, *s):', '        elif False:'),
 ('semantics.py', "        if s == 'part':\n            cx.fail('store over part of a pointer field')", "        if False:\n            cx.fail('store over part of a pointer field')"),
 ('semantics.py', '        if f[1] == r or f[3] == r:\n            st.bools[b] =', '        if False:\n            st.bools[b] ='),
 ('domain.py', "    if b.reg is not None and b.reg[0] == '?' and a.reg in (None, '*' + b.reg[1:]):", "    if b.reg is not None and b.reg[0] == '?' and (a.reg is None or typed(a.reg)):"),
 ('domain.py', '    if len(names) == 1 and all(r is None or typed(r) for r in (r1, r2)):', '    if names and all(r is None or typed(r) for r in (r1, r2)):'),
 ('domain.py', '    if typed(b.reg):\n        return TOP', '    if False:\n        return TOP'),
 ('contract.py', '        if any(b - a < 8 for a, b in zip(offs, offs[1:])):', '        if any(b - a < 0 for a, b in zip(offs, offs[1:])):'),
 # calls through function pointers
 ('semantics.py', "        return Val('*' + cx.fnptrs[disp], exact(Aff(0)))", "        return Val('*' + sorted(set(cx.fnptrs.values()))[0], exact(Aff(0)))"),
 ('semantics.py', "            if v.reg[0] == '?':\n                cx.fail('%s through a function pointer that may be null' % ins.mnem)", "            if False:\n                cx.fail('%s through a function pointer that may be null' % ins.mnem)"),
 ('semantics.py', '        if (lo, hi) == FULL and name not in callee.narrow:', '        if True:'),
 ('semantics.py', '                for q in [q for q, h in st.copies.items() if h == g and q != r] if g is not None else ():', '                for q in [q for q in range(16) if st.regs[q] == x and q != r]:'),
 ('semantics.py', '    st.bools.pop(r, None)\n    st.copies.pop(r, None)\n', '    st.bools.pop(r, None)\n'),
 ('semantics.py', '    if c is not None and c % (1 << 64) in cx.callees:\n        return cx.callees[c % (1 << 64)]', '    if c is not None and c % (1 << 64) in cx.callees:\n        return cx.contract'),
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
    r = subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-f', '-s', 'tests'], cwd=d, capture_output=True, text=True)
    shutil.rmtree(d, ignore_errors=True)
    return n, f, sorted({l.split()[1] for l in r.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:'))})


jobs = [j for j in enumerate(M) if len(sys.argv) < 3 or str(j[0]) in sys.argv[2].split(',')]  # optional: only these
with ThreadPoolExecutor(max_workers=max(1, min(16, (os.cpu_count() or 2) // 2))) as ex:
    results = list(ex.map(run, jobs))
for n, f, fails in results:
    print('M%-2d %-13s %-9s %s' % (n, f, 'CAUGHT' if fails else 'MISSED', ' '.join(fails)[:110]))
print(sum(bool(r[2]) for r in results), 'of', len(jobs), 'caught')
