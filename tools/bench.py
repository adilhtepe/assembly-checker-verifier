"""A large program to time the verifiers on: COPIES copies of some of the sample programs, linked
into one file, each certified.

Usage: python3 tools/bench.py OUTDIR [COPIES]      writes OUTDIR/bench.elf, bench.json, bench.cert.json
then:  mcv verify OUTDIR/bench.elf OUTDIR/bench.json OUTDIR/bench.cert.json
       rust/target/release/mcv-verify verify OUTDIR/bench.elf OUTDIR/bench.json OUTDIR/bench.cert.json
"""
import json
import os
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
PROGRAMS = os.path.join(ROOT, 'tests', 'programs')
SOURCES = ['good', 'nest', 'rel', 'heap', 'narrow', 'clamp']
CC = ['gcc', '-O2', '-fno-ipa-ra', '-fno-tree-loop-distribute-patterns', '-mgeneral-regs-only', '-fno-builtin',
      '-fno-stack-protector']


def rename(spec, prefix):
    """The specification of one copy: every function and type name prefixed."""
    def fix(x):
        if isinstance(x, dict):
            return {k: (prefix + v if k in ('to', 'obj', 'type') and isinstance(v, str) else fix(v)) for k, v in x.items()}
        return x
    return ({prefix + n: fix(f) for n, f in spec['functions'].items()},
            {prefix + n: fix(t) for n, t in spec.get('types', {}).items()})


def certify(args):
    elf, spec, names = args
    from mcv.analyzer import analyze
    from mcv.contract import load_contracts, load_elf
    contracts, funcs = load_contracts(spec), load_elf(elf)
    callees = {funcs[n].addr: c for n, c in contracts.items()}
    return {n: analyze(funcs[n], contracts[n], callees)[0] for n in names}


def main():
    out, copies = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 40
    os.makedirs(out, exist_ok=True)
    objs, functions, types = [], {}, {}
    for s in SOURCES:
        o = os.path.join(out, s + '.o')
        subprocess.run(CC + ['-c', '-o', o, os.path.join(PROGRAMS, s + '.c')], check=True, stderr=subprocess.DEVNULL)
        spec = json.load(open(os.path.join(PROGRAMS, s + '.json')))
        for k in range(copies):
            prefix = 'c%d%s_' % (k, s)
            copy = os.path.join(out, '%s%d.o' % (s, k))
            subprocess.run(['objcopy', '--prefix-symbols=' + prefix, o, copy], check=True)
            objs.append(copy)
            f, t = rename(spec, prefix)
            functions.update(f)
            types.update(t)
    elf, spec = os.path.join(out, 'bench.elf'), os.path.join(out, 'bench.json')
    subprocess.run(['gcc', '-nostdlib', '-static', '-Wl,-e,0', '-Wl,--build-id=none', '-o', elf] + objs, check=True,
                   stderr=subprocess.DEVNULL)
    for o in objs:
        os.unlink(o)
    json.dump({'types': types, 'functions': functions}, open(spec, 'w'))
    names = list(functions)
    jobs = os.cpu_count() or 1
    chunks = [names[i::jobs] for i in range(jobs)]
    cert = {'functions': {}}
    with ProcessPoolExecutor(jobs) as ex:
        for part in ex.map(certify, [(elf, spec, c) for c in chunks if c]):
            cert['functions'].update(part)
    cert['functions'] = {n: cert['functions'][n] for n in names}
    json.dump(cert, open(os.path.join(out, 'bench.cert.json'), 'w'), separators=(',', ':'))
    print('%d functions in %s' % (len(names), elf))


if __name__ == '__main__':
    main()
