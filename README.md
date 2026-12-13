# mcv — certificate-based safety verification of x86-64 machine code

`mcv` checks that compiled x86-64 functions are memory-safe and well-behaved,
working on the machine code itself, so the compiler and assembler do not have
to be trusted.

It follows the proof-carrying-code split:

| Part | Role | Trusted? |
|---|---|---|
| `mcv/analyzer.py` | Infers loop invariants and writes a **certificate**. Slow, heuristic. | No |
| `mcv/verifier.py` + `semantics.py`, `domain.py`, `x86.py`, `contract.py` | Checks code + certificate against a contract in one linear pass. | Yes (about 1,500 lines) |

A wrong, stale or malicious certificate can only make the verifier say
"REJECT". That is what makes checking both reliable (small trusted core, no
heuristics in it) and cheap (no fixpoints or search: each instruction is
executed abstractly at most once).

## Quick start

No dependencies beyond Python 3. The input is a linked ELF with a symbol table.

```bash
gcc -O1 -fno-ipa-ra -mgeneral-regs-only -fno-builtin -fno-stack-protector -nostdlib -static -Wl,-e,0 -o good.elf tests/programs/good.c
```

```bash
python3 -m mcv certify good.elf tests/programs/good.json -o good.cert.json
```

```bash
python3 -m mcv verify good.elf tests/programs/good.json good.cert.json
```

`certify` runs the untrusted analyzer and then the verifier; `verify` runs only
the trusted checker and exits non-zero if any function is rejected.
`python3 -m mcv dis good.elf sum` shows what the trusted decoder sees.

Run the tests with:

```bash
python3 -m unittest discover -s tests
```

## What is proved

For each function in the contract file, on every execution that starts in a
state satisfying the contract:

1. **Memory safety.** Every load and store lands inside a region the contract
   grants (respecting read-only), or inside the function's own stack frame.
2. **Stack discipline.** `rsp` is always a known offset from its entry value
   and stays inside the declared frame; nothing below the red zone is used; the
   return address is never read or written.
3. **Control-flow integrity.** Only direct jumps inside the function, direct
   calls to functions whose contract is satisfied at the call site, and `ret`
   with `rsp` and the callee-saved registers (`rbx rbp r12–r15`) restored.
4. **Only allowed instructions execute.** Anything outside the decoded integer
   subset (SSE/AVX, `syscall`, segment overrides, indirect branches, `lock`,
   string ops, …) is rejected.
5. Optionally, the return value lies in a declared range.

Termination and functional correctness are not proved.

## Contracts

A contract is what the caller promises; it is the specification you trust.

```json
{"functions": {
  "sum":  {"args": {"rdi": {"ptr": "4*rsi"}, "rsi": {"int": [0, 1000000000]}}},
  "fill": {"args": {"rdi": {"ptr": "rsi", "write": true}, "rsi": {"int": [0, 1000000000]}}},
  "pair": {"args": {"rdi": {"ptr": 16}}, "frame": 64, "ret": [0, 255]}
}}
```

- `ptr`: the register points to a region of that many bytes; the size may be an
  affine expression over other argument registers' entry values.
- `int`: the full 64-bit register, read as signed, lies in the range.
- `frame`: stack bytes below the entry `rsp` the function may use, callees
  included (default 256). Because a call needs the callee's frame to fit inside
  the caller's, recursion cannot be certified.

## How it works

Values are tracked as strided intervals whose bounds are affine in the entry
values of registers, e.g. "pointer into region `rdi`, offset in `[0, 4*rsi-4]`,
multiple of 4". Strides may be anchored to a symbol ("offset has the same
parity as `rsi`"), and paths carry congruence facts about entry values learned
from bit tests such as `and esi, 1`; together these cover loops the compiler
unrolled by two. For wider unrolling and for alignment code the domain names
remainders: `mod8(rsi)` stands for `rsi mod 8`, and the expression inside may
be any affine one, so `and rsi, -8` yields exactly `rsi - mod8(rsi)`, known to
be a multiple of 8, and comparisons round bounds onto that residue class. Paths
also carry a few inequality facts between symbols ("`rdx - rsi <= 0`") learned
from comparisons and bit tests; the comparison may add up two of them, so
`i < j` and `j <= n` together prove `i < n`.
A certificate maps code offsets (every jump target) to such an
abstract state. The verifier starts at each certified offset, runs the abstract
semantics forward, checks the policy at each instruction, and when control
reaches another certified offset checks that the current state implies the
invariant stored there. By induction every reachable state is covered.

## Assumptions (the trusted base beyond the code)

- The contract is true at entry, granted regions do not wrap around the address
  space, and they do not overlap the callee's stack frame.
- Calls follow the System V ABI: a callee may clobber every caller-saved
  register. GCC's `-fipa-ra` breaks this assumption in the code it emits, so
  build with `-fno-ipa-ra`.
- Signal handlers respect the 128-byte red zone.
- The trusted modules are correct. They are tested (below) but not formally
  proved or independently reviewed.

## Evidence

`python3 -m unittest discover -s tests` runs 28 tests in about two minutes:

- **Decoder vs GNU objdump.** Over 3,000 generated encodings plus all compiled
  test code must decode to the same instruction, operands and length as
  objdump; 20,000 random byte strings must decode or be refused without
  crashing.
- **Semantics vs the real CPU** (`tests/test_fuzz.py`). 400 random
  register-only functions are run natively, in a small x86 interpreter
  (`tests/emu.py`), and abstractly in lockstep. The interpreter must agree with
  the CPU, every concrete register must lie inside its abstract value at every
  instruction, and no branch the abstraction calls impossible may be taken.
- **Safe code is accepted.** 11 C functions × 9 compiler configurations
  (gcc at `-O1`, `-O2`, `-Os`, `-O3`; clang at `-O1`, `-O2`, `-Os`, `-O3`,
  with and without loop unrolling): all 99 certify and verify. Each verified function is also run in the
  interpreter on random inputs with only the contract's memory mapped, in
  lockstep with the abstract semantics, and its result compared with the C
  source.
- **Safe and unsafe twins.** `tests/programs/extra.s` holds hand-written safe
  functions next to near-identical unsafe ones (wrong bit tested, rounding to 4
  instead of 8, one element too far, …): each safe one verifies and runs clean
  in the interpreter, each unsafe one is rejected and faults when run.
- **Unsafe code is rejected.** 31 more functions (off-by-one loops, signed or 32-bit
  bounds checks, stale flags, return-address overwrite, hidden instructions
  reached by jumping into an immediate, bad calls, unrolled loops with a missing
  or inverted parity check or a wrong remainder count, …) are rejected with the
  analyzer's certificate, with 150 randomly damaged certificates each, and with
  thousands of "wishful" certificates that assert exactly the false invariant
  or inequality fact the code would need. Certificate text is parsed by a
  small recursive parser that is fuzzed with 20,000 random strings.

The suite itself is checked by injecting 60 deliberate bugs into the trusted
modules, one at a time (`python3 tests/mutants.py`): all 60 make at least one
test fail. Earlier versions of the suite missed some, which is why the fuzzer,
the wishful-certificate tests, the twins and the domain unit tests exist.

## Limits

- **Instruction subset.** 64-bit integer code only: no floating point or
  vectors, no `rip`-relative data (globals, string literals, jump tables), no
  indirect calls. Compile with `-mgeneral-regs-only`.
- **No pointers in memory.** A pointer loaded from a contract region is an
  unknown number, so linked structures and `char **` cannot be verified. Spills
  to the function's own stack are tracked.
- **32-bit arguments.** Contracts describe whole 64-bit registers; `int`
  parameters (upper half undefined by the ABI) cannot be given a range yet.
- **Analyzer incompleteness.** Unrolled loops with a power-of-two step and a
  remainder loop, and fills that first align the pointer, are handled.
  Relations between two loop variables are not inferred, and loops outside the
  shapes in the test set may still be rejected although safe.
- **Proof search is shallow by design.** The trusted comparison adds up at
  most two inequality facts (or one fact twice) and keeps at most six per
  path; proofs needing three facts, or a fact scaled by more than two, are out
  of reach.
- **Cost.** In Python the verifier checks about 10,000 instructions per second
  on the test set and is roughly 2× faster than inference. Certificates are
  verbose JSON, about 11× the size of the code they cover.

## Layout

```
mcv/domain.py      abstract values, entailment, branch constraints      trusted
mcv/x86.py         instruction decoder (fail-closed)                    trusted
mcv/semantics.py   abstract transfer function and the safety policy     trusted
mcv/verifier.py    linear certificate checker                           trusted
mcv/contract.py    contract parsing, ELF loading                        trusted
mcv/analyzer.py    invariant inference, emits certificates              untrusted
mcv/__main__.py    command line
tests/             sample programs, emulator oracle, test suite
```
