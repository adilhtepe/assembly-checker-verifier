"""The certificate checker.

TRUSTED, and deliberately small: no fixpoints and no heuristics; the only
search is the bounded one in domain.leq that combines inequality facts.
A certificate gives an invariant (abstract state) at chosen code offsets.
The checker starts from each invariant, executes the abstract semantics
forward until it meets the next invariant or a terminator, and checks that
every state flowing into an invariant implies it. Each instruction is
executed at most twice (the first cmov after an invariant splits the walk
in two), so the cost is linear in the size of the code.

Soundness argument: by induction on execution steps, every reachable
machine state at a certified offset satisfies its invariant, and every
instruction executed in between passed the policy checks in semantics.step.
A wrong or malicious certificate can only cause rejection.
"""
from .domain import val_from_json, parse_aff, FULL, TOP, ZERO, Symbols, MAX_FACTS, LOOP_SYMS, loop_syms
from .semantics import State, Ctx, Violation, initial_state, entails, step, STACK
from .x86 import REGS, CC, decode, Unsupported, fmt



def symbols(contract):
    """The entry symbols a certificate may name: the registers, and the length fields of the objects
    the contract names by register."""
    return Symbols(tuple(REGS) + tuple(contract.fieldsyms), LOOP_SYMS)


class Reject(Exception):
    pass


def state_from_json(j, cx):
    regions, SYMS = cx.names, symbols(cx.contract)
    if set(j['regs']) - set(REGS):
        raise ValueError('unknown register in certificate')
    # A register left out is as it was at entry (null: unknown). Whatever that claims, it is
    # checked like the rest.
    init = initial_state(cx.contract).regs
    regs = [TOP if j['regs'].get(n, 0) is None else val_from_json(j['regs'][n], SYMS, regions) if n in j['regs']
            else init[i] for i, n in enumerate(REGS)]
    stack, used = {}, []
    for key, (size, v) in j.get('stack', {}).items():
        off = int(key)
        if size not in (1, 2, 4, 8) or off < -cx.frame or off + size > 0:
            raise ValueError('bad stack slot')
        stack[off] = (size, val_from_json(v, SYMS, regions))
        used.append((off, off + size))
    used.sort()
    if any(a[1] > b[0] for a, b in zip(used, used[1:])):
        raise ValueError('overlapping stack slots')
    env = {}
    for sym, val in j.get('env', {}).items():
        if sym == '<=':  # inequality facts
            if not isinstance(val, list) or len(val) > MAX_FACTS:
                raise ValueError('bad env entry')
            env[sym] = tuple(parse_aff(f, SYMS) for f in val)
            continue
        lo, hi = val
        if type(lo) is not int or type(hi) is not int:
            raise ValueError('bad env entry')
        if sym.endswith('%'):  # congruence (modulus, remainder)
            if sym[:-1] not in SYMS.bases or not (2 <= lo <= 1 << 32 and 0 <= hi < lo):  # (of an entry symbol)
                raise ValueError('bad env entry')
            env[sym] = (lo, hi)
        elif sym not in SYMS or lo > hi:
            raise ValueError('bad env entry')
        else:
            env[sym] = (max(lo, FULL[0]), min(hi, FULL[1]))
    bools = {}  # register -> [condition, register tested against 0, width]: its low byte is that test's outcome
    for name, b in j.get('bools', {}).items():
        if name not in REGS or not isinstance(b, list) or len(b) != 3 or b[0] not in CC or b[1] not in REGS \
                or b[1] in (name, 'rsp') or b[2] not in (1, 2, 4, 8):
            raise ValueError('bad condition byte')
        t = REGS.index(b[1])
        bools[REGS.index(name)] = (CC.index(b[0]), (b[2], t, regs[t], None, ZERO, 'cmp', None))
    defs = j.get('def', {})  # loop symbol -> the register that defines it
    if not isinstance(defs, dict) or any(v not in LOOP_SYMS or r not in REGS for v, r in defs.items()):
        raise ValueError('bad definition')
    used = {x for v in regs + [v for _, v in stack.values()] for e in (v.iv.lo, v.iv.hi, v.iv.an) if e is not None
            for x, _ in e.t}
    used |= set(env) | {x for f in env.get('<=', ()) for x, _ in f.t}
    if not {y for x in used if x != '<=' and not x.endswith('%') for y in loop_syms(x)} <= set(defs):
        raise ValueError('loop symbol without a definition')
    return State(regs, stack, env, bools=bools), {v: REGS.index(r) for v, r in defs.items()}


def verify_function(fn, contract, callees, cert):
    """Returns the number of instructions checked. Raises Reject."""
    try:
        return _verify(fn, contract, callees, cert)
    except Reject:
        raise
    except Violation as e:
        raise Reject(str(e))
    except Unsupported as e:
        raise Reject('undecodable or unsupported code: %s' % e)
    except Exception as e:  # malformed certificate: never trust, never crash
        raise Reject('malformed certificate (%s: %s)' % (type(e).__name__, e))


def _verify(fn, contract, callees, cert):
    cx = Ctx(contract, callees, strict=True, image=fn.image, bounds=fn.spans)
    lo = fn.addr
    points = {}
    for key, js in cert['points'].items():
        a = lo + int(key)  # (an offset from the function's address: negative in a part placed before it)
        if not fn.holds(a):
            raise Reject('certificate point outside the function')
        points[a] = state_from_json(js, cx)
    init = initial_state(contract)
    if lo in points:
        why = entails(init, *points[lo])
        if why:
            raise Reject('entry state does not imply the entry invariant (%s)' % why)
    else:
        points[lo] = (init, {})

    def flow(st, target, src):
        inv = points.get(target)
        if inv is None:
            raise Reject('%x: jump to %x, which has no invariant' % (src, target))
        why = entails(st, *inv)
        if why:
            raise Reject('%x: state does not imply the invariant at %x (%s)' % (src, target, why))

    # Each certified offset starts a walk. Its first cmov may split it in two: the second half falls
    # through the instructions the first went over after the split (and on, if the first stopped
    # early), so no instruction is run more than twice.
    seen = set()
    for start in sorted(points):
        walks, mine = [(start, points[start][0].copy())], set()
        cx.split = True
        while walks:
            pc, st = walks.pop()
            while True:
                if not fn.holds(pc):
                    raise Reject('control flow leaves the function at %x' % pc)
                if pc not in mine:
                    if pc in seen:
                        raise Reject('overlapping instructions at %x' % pc)
                    seen.add(pc)
                    mine.add(pc)
                ins = fn.decode(pc)
                try:
                    succ = step(ins, st, cx)
                except Violation as e:
                    raise Reject('%x: %s: %s' % (pc, fmt(ins), e))
                go = [s for target, s in succ if target is None]
                for target, s in succ:
                    if target is not None:
                        flow(s, target, pc)
                if len(go) == 2:
                    walks.append((pc + ins.size, go[1]))  # (it may go where this one goes from here)
                st = go[0] if go else None
                if st is None:
                    break
                pc += ins.size
                if pc in points:
                    flow(st, pc, ins.addr)
                    break
    return len(seen)
