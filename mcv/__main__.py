"""Command line.

  python -m mcv certify PROG.elf SPEC.json -o CERT.json   (untrusted: infer invariants)
  python -m mcv verify  PROG.elf SPEC.json CERT.json      (trusted: check them)
  python -m mcv dis     PROG.elf FUNCTION                 (show decoded instructions)
"""
import argparse
import json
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


def certify_all(contracts, funcs, callees):
    from .analyzer import analyze
    return {'version': 2, 'functions': {n: analyze(funcs[n], c, callees)[0] for n, c in contracts.items()}}


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mcv', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--version', action='version', version='mcv ' + __version__)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('certify')
    p.add_argument('elf'), p.add_argument('spec'), p.add_argument('-o', '--out', required=True)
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
        cert = certify_all(contracts, funcs, callees)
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
