"""Shared test helpers: building the sample programs."""
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAMS = os.path.join(HERE, 'programs')

# Integer-only code, no library calls, a linked ELF so that calls are resolved.
BASE = ['-mgeneral-regs-only', '-fno-builtin', '-fno-stack-protector',
        '-nostdlib', '-static', '-Wl,-e,0', '-Wl,--build-id=none']

# -fno-ipa-ra: at call sites the verifier assumes the plain ABI (callee may clobber
# every caller-saved register); GCC otherwise exploits knowledge of the callee.
CONFIGS = {
    'gcc-O1': ['gcc', '-O1', '-fno-ipa-ra'],
    'gcc-O2': ['gcc', '-O2', '-fno-ipa-ra', '-fno-tree-loop-distribute-patterns'],
    'gcc-Os': ['gcc', '-Os', '-fno-ipa-ra'],
    'gcc-O3': ['gcc', '-O3', '-fno-ipa-ra'],
    'clang-O1': ['clang', '-O1'],
    'clang-O2': ['clang', '-O2', '-fno-unroll-loops'],
    'clang-Os': ['clang', '-Os'],
    'clang-O2-unroll': ['clang', '-O2'],   # default unrolling by eight with a remainder loop
    'clang-O3': ['clang', '-O3'],
}

# Safe functions the analyzer cannot yet certify (the verifier rejects them: a
# false alarm, never a soundness problem), as (configuration, function).
KNOWN_GAPS = {
    # narrow.c: the tail index is the alignment peel (set to a constant on each of eight paths, one per
    # misalignment, and on a separate path for small n) plus 8 * ((n - peel) >> 3)
    ('gcc-O3', 'ufill'),
    # fp.c: clang -O3 handles the remainder first, then an unrolled loop, behind run-time checks that the
    # arrays do not overlap: the relations needed run through several joins and loops
    ('clang-O2-unroll', 'iadd'), ('clang-O2-unroll', 'bcopy16'), ('clang-O3', 'iadd'), ('clang-O3', 'bcopy16'),
    # clamp.c: unrolled by eight, the count min(n, m) is split into min & -8 and min & 7 at a join
    ('clang-O2-unroll', 'mdot'), ('clang-O2-unroll', 'head32'), ('clang-O2-unroll', 'copy_min'),
    ('clang-O3', 'mdot'), ('clang-O3', 'head32'), ('clang-O3', 'copy_min'),
}

_dir = tempfile.TemporaryDirectory(prefix='mcv-test-')


# The same without -mgeneral-regs-only: code with floating point and vectors (SSE2, the x86-64 baseline).
FP_BASE = [f for f in BASE if f != '-mgeneral-regs-only']


def build(tag, sources, cmd, base=BASE):
    out = os.path.join(_dir.name, tag)
    if not os.path.exists(out):
        subprocess.run(cmd + base + ['-o', out] + [os.path.join(PROGRAMS, s) for s in sources],
                       check=True, stderr=subprocess.DEVNULL)
    return out


def have(tool):
    from shutil import which
    return which(tool) is not None


def configs():
    return {k: v for k, v in CONFIGS.items() if have(v[0])}
