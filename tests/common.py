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
KNOWN_GAPS = {  # (compiler setting, function)
    # relate.c: a vectorized copy after a merge; loops entered at two places; a loop unrolled inside another
    ('gcc-O3', 'dedupe'), ('clang-O2-unroll', 'merge'), ('clang-O3', 'merge'),
    ('clang-O1', 'partition'), ('clang-O2', 'partition'), ('clang-O2-unroll', 'partition'), ('clang-O3', 'partition'),
    ('clang-O2-unroll', 'selsort'), ('clang-O3', 'selsort'), ('clang-O2-unroll', 'rot'), ('clang-O3', 'rot'),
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
