"""Command line.

  python -m mcv certify PROG.elf SPEC.json -o CERT.json   (untrusted: infer invariants)
  python -m mcv verify  PROG.elf SPEC.json CERT.json      (trusted: check them)
  python -m mcv dis     PROG.elf FUNCTION                 (show decoded instructions)
"""
import argparse
import json
import os
import sys
import threading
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
    """One of the analyzer's attempts at a function (plain; with the harder-guessing joins; with cases as
    well; with the turns of a loop as cases; or relating several counters, in so much work, given the targets of
    the function's tables):
    (certificate, was it accepted, the targets found), or None if the attempt gave up."""
    from .analyzer import analyze, by_turns, related, _Budget
    name, bold, cases = job
    contracts, funcs, callees = _WORK
    try:
        if bold in ('related', 'turns'):
            found = (related if bold == 'related' else by_turns)(funcs[name], contracts[name], callees, *cases)
            return found and (found[0], True, None)
        cert, notes = analyze(funcs[name], contracts[name], callees, bold=bold, cases=cases)
    except _Budget:
        return None
    return cert, bool(notes.get('accepted')), None if 'error' in notes else notes.get('targets', frozenset())


class _Attempts:
    """What analyze does for a function, in the same order of preference, with its attempts in the processes of
    a pool: all but the first side by side where processes are idle. (An attempt's outcome depends on nothing but
    the function, so when it runs does not matter.)"""

    def __init__(self, pool, size):
        self.pool, self.idle, self.lock = pool, size, threading.Lock()

    def start(self, *job):
        with self.lock:
            self.idle -= 1
        return self.pool.apply_async(_attempt, (job,), callback=self.ended, error_callback=self.ended)

    def ended(self, _):
        with self.lock:
            self.idle += 1

    def certify(self, name):
        from .analyzer import SHORT, LONG
        cert, accepted, targets = self.start(name, False, False).get()
        if accepted or targets is None:
            return cert
        rest = [(name, 'related', (targets, SHORT)), (name, True, False), (name, True, True), (name, 'turns', (targets,)),
                (name, 'related', (targets, LONG))]
        if self.idle >= len(rest):
            rest = [self.start(*job) for job in rest]
        for job in rest:
            tried = (self.start(*job) if isinstance(job, tuple) else job).get()
            if tried and tried[1]:
                return tried[0]
        return cert


def certify_all(contracts, funcs, callees, jobs=1):
    """A certificate for every function. Each is analyzed on its own, so with jobs > 1 they are shared
    out among that many processes (where the system can fork); the result is the same either way."""
    global _WORK
    names = list(contracts)
    _WORK = (contracts, funcs, callees)
    try:
        if jobs > 1 and len(names) > 1:
            import multiprocessing
            if 'fork' in multiprocessing.get_all_start_methods():
                from multiprocessing.pool import ThreadPool
                size = min(jobs, 4 * len(names))
                # (a thread for each function only waits for its attempts; what is still running once every
                # function has its certificate is not needed, and is stopped)
                with multiprocessing.get_context('fork').Pool(size) as pool, ThreadPool(len(names)) as threads:
                    certs = threads.map(_Attempts(pool, size).certify, names, chunksize=1)
                return {'version': 2, 'functions': dict(zip(names, certs))}
        certs = [_certify_one(n) for n in names]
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
