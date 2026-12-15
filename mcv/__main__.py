"""Command line.

  python -m mcv certify PROG.elf SPEC.json -o CERT.json   (untrusted: infer invariants)
  python -m mcv verify  PROG.elf SPEC.json CERT.json      (trusted: check them)
  python -m mcv dis     PROG.elf FUNCTION                 (show decoded instructions)
"""
import argparse
import json
import os
import sys
import time
from . import __version__
from .contract import load_contracts, load_elf
from .verifier import verify_function, Reject
from .x86 import decode, fmt, Unsupported


def _load(args):
    contracts, funcs = load_contracts(args.spec), load_elf(args.elf)
    missing = [n for n in contracts if n not in funcs]
    if missing:
        sys.exit('no such function in %s: %s' % (args.elf, ', '.join(missing)))
    callees = {funcs[n].addr: c for n, c in contracts.items()}
    return contracts, funcs, callees


def verify_all(contracts, funcs, callees, cert, out=sys.stdout):
    """Check every function in the spec. Returns {name: None | rejection reason}."""
    results = {}
    for name, c in contracts.items():
        t = time.perf_counter()
        try:
            n = verify_function(funcs[name], c, callees, cert['functions'].get(name, {'points': {}}))
            results[name] = None
            msg = 'OK      %d instructions' % n
        except Reject as e:
            results[name] = str(e)
            msg = 'REJECT  %s' % e
        if out:
            print('%-20s %s  (%.2f ms)' % (name, msg, (time.perf_counter() - t) * 1e3), file=out)
    return results


_WORK = None  # (contracts, funcs, callees) of the program being certified: what a worker process inherits


def _certify_one(name):
    from .analyzer import analyze
    contracts, funcs, callees = _WORK
    return analyze(funcs[name], contracts[name], callees)[0]


def _attempt(job):
    """One of the analyzer's three attempts at a function (plain; with the harder-guessing joins; with
    cases as well): (certificate, was it accepted), or None if the attempt gave up."""
    from .analyzer import analyze, _Budget
    name, bold, cases = job
    contracts, funcs, callees = _WORK
    try:
        cert, notes = analyze(funcs[name], contracts[name], callees, bold=bold, cases=cases)
    except _Budget:
        return None
    return cert, bool(notes.get('accepted'))


def certify_all(contracts, funcs, callees, jobs=1):
    """A certificate for every function. Each is analyzed on its own, so with jobs > 1 they are shared
    out among that many processes (where the system can fork); the result is the same either way."""
    global _WORK
    names = list(contracts)
    _WORK = (contracts, funcs, callees)
    try:
        pool = None
        if jobs > 1 and len(names) > 1:
            import multiprocessing
            if 'fork' in multiprocessing.get_all_start_methods():
                pool = multiprocessing.get_context('fork').Pool(min(jobs, len(names)))
        if pool is None:
            certs = [_certify_one(n) for n in names]
        else:
            # What analyze does for one function, in the same order of preference, but with the second
            # and third attempts of those the first does not settle running side by side.
            with pool:
                plain = pool.map(_attempt, [(n, False, False) for n in names], chunksize=1)
                again = [n for n, (_, ok) in zip(names, plain) if not ok]
                more = pool.map(_attempt, [(n, True, c) for n in again for c in (False, True)], chunksize=1)
            certs = dict(zip(names, (cert for cert, _ in plain)))
            for k, n in enumerate(again):
                for tried in more[2 * k:2 * k + 2]:  # (the bolder one first; then the one with cases)
                    if tried is not None and tried[1]:
                        certs[n] = tried[0]
                        break
            certs = [certs[n] for n in names]
    finally:
        _WORK = None
    return {'version': 2, 'functions': dict(zip(names, certs))}


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mcv', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--version', action='version', version='mcv ' + __version__)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('certify')
    p.add_argument('elf'), p.add_argument('spec'), p.add_argument('-o', '--out', required=True)
    p.add_argument('-j', '--jobs', type=int, default=os.cpu_count() or 1,
                   help='processes to analyze functions in (default: one per processor)')
    p = sub.add_parser('verify')
    p.add_argument('elf'), p.add_argument('spec'), p.add_argument('cert')
    p = sub.add_parser('dis')
    p.add_argument('elf'), p.add_argument('function')
    args = ap.parse_args(argv)

    if args.cmd == 'dis':
        fn = load_elf(args.elf)[args.function]
        for n, (base, code) in enumerate(fn.parts):
            if n:
                print('%s.cold:' % fn.name)
            off = 0
            while off < len(code):
                try:
                    i = decode(code, off, base + off)
                except Unsupported as e:
                    print('%6x: <%s>' % (base + off, e))
                    return 1
                print('%6x: %s' % (i.addr, fmt(i)))
                off += i.size
        return 0

    contracts, funcs, callees = _load(args)
    if args.cmd == 'certify':
        cert = certify_all(contracts, funcs, callees, max(args.jobs, 1))
        with open(args.out, 'w') as f:
            json.dump(cert, f, separators=(',', ':'))
        print('wrote %s; checking it with the trusted verifier:' % args.out)
    else:
        with open(args.cert) as f:
            cert = json.load(f)
    results = verify_all(contracts, funcs, callees, cert)
    bad = sum(r is not None for r in results.values())
    print('%d of %d functions verified' % (len(results) - bad, len(results)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
