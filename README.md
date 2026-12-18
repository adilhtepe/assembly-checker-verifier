# mcv — certificate-based safety verification of x86-64 machine code

[![tests](https://github.com/adilhtepe/assembly-checker-verifier/actions/workflows/tests.yml/badge.svg)](https://github.com/adilhtepe/assembly-checker-verifier/actions/workflows/tests.yml)

`mcv` checks that compiled x86-64 functions are memory-safe and well-behaved,
working on the machine code itself, so the compiler and assembler do not have
to be trusted.

Repository: https://github.com/adilhtepe/assembly-checker-verifier

It follows the proof-carrying-code split:

| Part | Role | Trusted? |
|---|---|---|
| `mcv/analyzer.py` | Infers loop invariants and writes a **certificate**. Slow, heuristic. | No |
| `mcv/verifier.py` + `semantics.py`, `domain.py`, `x86.py`, `sse.py`, `contract.py` | Checks code + certificate against a contract in one linear pass. | Yes (about 3,500 lines of code) |

A wrong, stale or malicious certificate can only make the verifier say
"REJECT". That is what makes checking both reliable (small trusted core, no
heuristics in it) and cheap (no fixpoints: each instruction is executed
abstractly at most five times for each invariant given where its block starts,
usually one; the only search is a bounded one inside the comparison of two
bounds).

## Quick start

No dependencies beyond Python 3 (3.9 or later). The input is a linked ELF with a symbol table.
`pip install .` adds an `mcv` command; without installing, run `python3 -m mcv` from the
repository, as below. A release can be installed without cloning, from its tag (or from the
wheel attached to its [GitHub release](https://github.com/adilhtepe/assembly-checker-verifier/releases)):

```bash
pip install "git+https://github.com/adilhtepe/assembly-checker-verifier@v0.1.0"
```

```bash
git clone https://github.com/adilhtepe/assembly-checker-verifier.git && cd assembly-checker-verifier
```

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
`certify` analyzes each function on its own, in one process per processor
unless `-j N` says otherwise (the attempts the analyzer makes at a function it
does not settle at once then run side by side too); the certificate does not
depend on that. Nearly all of the time goes there: for the 504 functions of
the six test programs built for `-march=x86-64-v3`, the analyzer took
155 to 180 seconds on one processor and 50 on 48, one program after another (on
a machine with other work, which is most of the difference between 155 and 180).
Two loops take about a quarter of it: clang's vectorized `spread_sums` and
gcc's `isort`.
`python3 -m mcv dis good.elf sum` shows what the trusted decoder sees.

The same checks, much faster, are in the Rust port of the verifier (see
[The Rust verifier](#the-rust-verifier)); it needs only `cargo`:

```bash
cargo build --release --manifest-path rust/Cargo.toml
```

```bash
rust/target/release/mcv-verify verify good.elf tests/programs/good.json good.cert.json
```

Run the tests with:

```bash
python3 -m unittest discover -s tests
```

## What is proved

For each function in the contract file, on every execution that starts in a
state satisfying the contract:

1. **Memory safety.** Every load and store lands inside a region the contract
   grants (respecting read-only), inside a global data object it names, inside
   a read-only data section, or inside the function's own stack frame.
2. **Stack discipline.** `rsp` is always a known offset from its entry value
   and stays inside the declared frame; nothing below the red zone is used; the
   return address is never read or written.
3. **Control-flow integrity.** Only direct jumps inside the function, calls
   to functions whose contract is satisfied at the call site (directly, or
   through a pointer to a function of a declared function type), and `ret`
   with `rsp` and the callee-saved registers (`rbx rbp r12–r15`) restored. A
   direct jump to another function's entry is a tail call: it is checked as a
   call followed by `ret`, and may not pass on a pointer into the frame it
   leaves.
4. **Only allowed instructions execute.** Anything outside the decoded subset
   (integer instructions with BMI1/BMI2, x87, SSE up to SSE4.2, AVX/AVX2 and FMA; not MMX, AVX-512,
   `syscall`, segment overrides, …) is rejected.
5. Optionally, the return value lies in a declared range.

Termination and functional correctness are not proved.

## Contracts

A contract is what the caller promises; it is the specification you trust.

```json
{"functions": {
  "sum":  {"args": {"rdi": {"ptr": "4*rsi"}, "rsi": {"int": [0, 1000000000]}}},
  "fill": {"args": {"rdi": {"ptr": "rsi", "write": true}, "rsi": {"int": [0, 1000000000]}}},
  "isum": {"args": {"rdi": {"ptr": "4*rsi"}, "rsi": {"int32": [-2147483648, 2147483647]}}},
  "bump": {"globals": {"counter": {"write": true}}},
  "pair": {"args": {"rdi": {"ptr": 16}}, "frame": 64, "ret": [0, 255]}
}}
```

- `ptr`: the register points to a region of that many bytes; the size may be an
  affine expression over other argument registers' entry values.
- `int`: the full 64-bit register, read as signed, lies in the range.
- `int32`, `uint32`: a C `int` or `unsigned`. The ABI defines only the low 32
  bits of the register, so only they are promised, read as signed or unsigned;
  the upper half may hold anything. A region size that mentions the register
  means that 32-bit value.
- `obj` (with `"null": true` if it may be null): the register points to an
  object of a record type declared under a top-level `"types"`, which says the
  record's size, whether it may be written, and which of its 8-byte fields hold
  pointers to what: `{"node": {"size": 16, "write": true, "ptrs": {"8": {"to":
  "node", "null": true}}}}`. A `ptr` region may also be an array of such
  pointers: `{"ptr": "8*rsi", "elem": {"to": "row"}}`.
- A record may say where the size of a buffer it points to is kept:
  `{"vec": {"size": 16, "bufs": {"0": {"len": 8, "scale": 8, "write": true}}}}`
  says the field at offset 0 points to `8 * len` bytes (writable), `len` being
  the unsigned 8-byte field at offset 8 (`"width": 4` for a 32-bit one, `"max"`
  to bound it). Both fields are read-only to every verified function. For a
  non-null `obj` argument of such a type the buffer may be used (see below);
  two buffers may share one length.
- A type may be a function type, `{"cmp": {"fn": {...a contract...}}}`, and a
  function may implement one (`"type": "cmp"` as its whole contract). Pointers
  to such functions are then values of type `cmp`: passed as `obj` arguments,
  kept in pointer fields, and called.
- `globals`: the data objects (ELF symbols) the function may use through
  their addresses, each readable, or writable with `"write": true`. Read-only
  sections (constant tables, string literals) may be read anywhere without
  being named, and what is read there is known: a table of small numbers bounds
  the index it is used as.
- `frame`: stack bytes below the entry `rsp` the function may use, callees
  included (default 256). Because a call needs the callee's frame to fit inside
  the caller's, recursion cannot be certified.
- `aligned`: with `true`, the caller promises the stack alignment of the ABI
  (at entry `rsp` is 8 more than a multiple of 16). Only a function that
  rounds its stack pointer down further (`and rsp, -32`, as gcc does to spill
  vectors) needs it, and whoever calls one; each such call is checked for it.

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
from comparisons and bit tests. To compare two bounds the verifier may combine
any of them, each scaled by a positive factor: it repeatedly picks a fact that
cancels a symbol, for at most 200 steps, so `i < j`, `j < k` and `k <= n`
together prove `i + 2 < n`.

Loops in which two registers move together need one more thing. An invariant
may use a *loop symbol* (`v0` … `v3`) and name the register that defines it:
"`rcx = rsi - v0`, `rdi` = region `rdi` + `8*v0`, with `v0` defined by `rcx`"
says that the pointer has advanced by eight bytes for every step the counter
has gone down. Where a state flows into such an invariant the verifier solves
for the symbol, substitutes it throughout the invariant, and checks the result
as before. The state need not know the defining register exactly: a length just
read from memory is some number, which gets a name there with no more said of
it than the state says of the register. So `o += len` can be followed, and
`len <= cap - o` used. The analyzer proposes these
relations only where its plain invariants are not accepted: it finds the
registers that change by a constant every time round a loop, expresses them
through one loop symbol, guesses inequalities from the loop's own comparisons,
and keeps the guesses that hold on entry and are preserved. The same symbols
serve at a point where paths join: entered with `i = 0, rest = n` or with
`i = n - n mod 4, rest = n mod 4`, `i = v3` and `rest = n - v3` describe both
(the vector remainders gcc `-O3` writes).

Loops inside loops work the same way, one symbol per level. An inner
invariant may mention the enclosing loop's symbol, and one symbol's definition
may rest on another's ("`rdx = v0 - v1 + 1`": the inner count starts at the
outer index); the verifier solves them in order. A remainder may be taken of a
loop symbol (`mod4(v0+1)`, the leftover turns of an unrolled inner loop whose
length is the outer index); substituting the symbol renames the remainder. To
find relations for an outer loop the analyzer walks its body once, replacing
each inner loop by a summary: what a turn of it changes is forgotten, unless it
moves in step with a count that the inner loop's exit fixes. Enclosing loops
are handled first, and loops that do not enclose one another share a symbol,
so four symbols allow four levels of nesting, not four loops.

A value may also be known only up to a multiple of a power of two ("`r8` is
`rsi + 3*v0 + 3` modulo 4"). That is what survives when a counter is kept in a
byte or in 32 bits and wraps round: cutting a value to its low bytes keeps what
is known modulo a divisor of the cut, and masking the low bits then gives a
definite remainder. The analyzer proposes such a congruence for a register
whose change per turn is constant only modulo 16, 8, 4 or 2.

A 32-bit argument is the remainder of its register's entry value:
`mod4294967296(rsi)` for an `unsigned`, and `mod4294967296(rsi+2147483648) -
2147483648` for an `int` that may be negative, with the contract's range on
that symbol. Cutting any known expression to 32 bits gives its remainder by
name, stated through a remainder the path already has a range for when the two
differ by an expression that keeps it inside `[0, 2**32)`: after `test esi,
esi; jle`, both `mov eax, esi` and `movsxd rax, esi` yield the argument
itself, and `lea eax, [rsi-1]` yields one less. A 32-bit comparison compares
the low halves, read as signed or unsigned, whichever is known more tightly.

Global data is reached through fixed addresses, usually `rip`-relative. Each
data section of the ELF file is a region whose base is its linked address
(`@.rodata`, `@.data`, `@.bss`), so `lea rax, [rip+buf]` is a pointer into
`@.bss` at `buf`'s offset, and one just past an array stays in the same region.
An access to a writable section must lie within one object the contract names,
with its permission; read-only sections may be read anywhere, and a load at
offsets the path knows yields the bytes the file holds there.

Pointers kept in memory are typed. A pointer read from a pointer field (or
received as an `obj` argument) points into `*T`, a region of `T`'s size that
stands for *some* object of type `T`; a field that may be null gives `?T`,
which must be compared with zero before it is used. Two `*T` pointers may be
into different objects, so they are never subtracted, and an ordering between
them teaches nothing; whether one is null does. A load of a whole pointer field
yields its type; a store into one must store a pointer of that type, or zero
where the field may be null, and a store over part of one is refused. A
pointer into typed memory may be lent to a callee only if the callee cannot
write integers over its pointer fields: as an `obj` of the same type, as an
array of the same pointers, or as a read-only region.

A non-null `obj` argument whose type has buffer fields is one object, not
some object: it is a region named by its register, `rdi`, like a `ptr`
argument, and lent to a callee as an `obj` of its type. The entry value of each
of its buffer and length fields is a symbol, `rdif0` and `rdif8` (the field at
offset 0 or 8 of what `rdi` pointed to), with the range the type gives a
length. A load of exactly the field `rdif0` yields a pointer to a region of the
same name, `scale * rdif8` bytes long, starting at the field's entry value; a
load of exactly the length field yields `rdif8`. Since no verified function may
store to those fields, in any object of the type, both stay what they were at
entry. A store that touches either is refused, and a load of part of one, or of
one in an object reached any other way, yields an unknown integer.

A record such an object points to through a non-null pointer field of a
read-only type is one object too, since no store can change that field: a
load of the field yields the region `rdif0`, where it pointed at entry, whose
own buffer and length are `rdif0f0` and `rdif0f8`. Records are named this way
three deep at most (the argument's and two below it).

A call or jump through a register or memory goes to whatever the value is:
the address of a function with a contract (taken with `lea`, or read from
read-only data), or a pointer of a function type, which must not be null. It is
then checked as a direct call or a tail call to that contract. A function
type's region has size 0, so a function pointer is never read through. Within a
block, a register moved into another is remembered as a copy until either
changes, so testing one for null tells about the other.

SSE instructions are decoded from a table (`mcv/sse.py`) of mandatory prefix
and opcode to mnemonic, operand form and memory size. Their XMM registers are
not tracked: what the semantics checks is each memory operand, at its size (4,
8 or 16 bytes), and a general register an SSE instruction writes becomes
unknown, or the range of a sign mask. The one exception is 16 bytes moved as
they are: from a load to the next store, through moves between registers and
shuffles that keep 8-byte words whole (`pshufd`, `shufps`, `shufpd`,
`palignr`, `vpermilps`, `vpermilpd` with the immediates that do), the two
words are known, so two pointer fields may be copied or swapped in one vector,
as compilers do. Any other instruction in between ends that. A floating-point comparison leaves flags
that are not modelled, so a branch on them teaches nothing.

AVX and AVX2 are the same table read through a VEX prefix (`C5` or `C4`): the
entry of the opcode, with one more source register for most, and `L` choosing
XMM or YMM, which doubles the memory operand of a packed instruction to 32
bytes but not that of a shift count, a scalar or a broadcast. A second table
holds what the `0F 38` and `0F 3A` maps add (byte shuffles, blends, widening
moves, broadcasts, permutations, 128-bit inserts and extracts, variable
shifts, `vptest`, `vzeroupper`). Whatever the processor would refuse is
refused: another prefix before the VEX one, `vvvv` where it names no register,
`L` or `W` set where they select nothing, a memory-only form between
registers. The entries of that table that also exist without VEX (SSE3,
SSSE3, SSE4.1: `pshufb`, `pmovzxbd`, `ptest`, `roundsd`, …) are decoded in
that form too, with two operands and 16 bytes at most, and so are the three
blends that select by `xmm0` (`pblendvb`, `blendvps`, `blendvpd`), which have
no VEX form of their own. The FMA instructions are entries of the same table
(the scalar ones read 4 or 8 bytes). BMI1 and BMI2 (`andn`, `blsr`, `bzhi`,
`pext`, `mulx`, `shlx`, `rorx`, …) work on general registers: where bits are
taken out of an operand that is not negative, or put where its bits are, the
result is at most that operand, and otherwise it is unknown; those that leave
the flags (`pdep`, `pext`, `mulx`, the three shifts, `rorx`) leave what is
known from an earlier comparison. `movbe` is a move of unknown bytes and
`crc32` gives 32 unknown bits. A masked move (`vmaskmovps`, `vmaskmovpd`,
`vpmaskmovd`, `vpmaskmovq`) is checked as an access to all of its 16 or 32
bytes, unless the mask is known lane by lane. It is where it is made the way
clang `-Os` ends a loop for AVX2: the index in all four 64-bit lanes
(`vmovq`, `vpbroadcastq`), 0 to 3 added (`vpor` with constants from read-only
data, where the index is a multiple of 4), both sides' sign bits flipped
(`vpxor`, or `vpor` on a number that is not negative), compared (`vpcmpgtq`)
and inverted (`vpxor` with all ones); a bound may come from a count of bytes
shifted right (`vpsrlq`); and for
32-bit elements packed (`vextracti128`, `vpackssdw`). A lane is then "all ones
if index + k <= bound, as unsigned numbers", each element is checked under
what its lane says, and one whose lane cannot be set is not checked at all. A
lane holds a 64-bit word, and an expression says what it is only modulo 2^64
(`8*n` wraps round for a large `n`): an order, a shift or a flipped sign bit is
taken to say something of the expression only where its range fits the word. A
lane that speaks of a general register is forgotten when the register changes,
and all lanes at a call. What the vector registers set up before a loop hold
(the bound, the steps, the sign bit) is part of the loop's invariant: a
certificate point may state `"lanes": {"ymm2": [["rsi-1", true], ...]}`, four
lanes each null or an expression and whether its sign bit is flipped, and the
verifier checks them on every way in like the rest. The expression may speak
of the loop symbols the point defines (the bound of an inner loop that depends
on the outer one's counter). An index that a loop keeps in a vector register,
with or without AVX, is followed in the same way: the words are traced through
moves, broadcasts, `punpcklqdq`, `pshufd` and 64-bit additions, and back into
a general register (`movq`, `pextrq`). That is how gcc `-O3` vectorizes a loop
that ends early (a search, a comparison). The string
comparisons of SSE4.2 (`pcmpestri`, `pcmpestrm`, `pcmpistri`, `pcmpistrm`) read
all 16 bytes of a memory operand, leave an index of at most 16 in `ecx` and
flags that are not modelled. A gather (`vpgatherdd`, `vgatherqpd`, …) reads a
table at the indices in a vector register. What is known of those is the most
an element of 1, 2, 4 or 8 bytes can be, after what makes elements small:
widening with zeros (`vpmovzx…`), a mask (`vpand`, with a constant from
read-only data), a shift by an immediate, moves of such a register or of its
upper half, and what puts such elements together in another order or pairs
(`vpshufd`, `vpunpck…`, `vpsrldq`, `vinserti128`, …), ors or adds them. Every element is checked as a read at the base plus an
index from 0 to that, whatever the gather's own mask says; an index that may
be negative is not known at all. So `t[b[i]]` for bytes `b[i]`, `t[a[i] & 255]`
and `t[a[i] >> 24]` verify, vectorized as clang does for `-march=skylake` and
gcc for `-march=haswell`, where `t` has the 256 entries. These bounds are not
part of invariants: they last within a block, while the constant of a mask set
up before the loop is a lane like the others. AVX-512 is not decoded. Vector loops count
in quotients: within a block, a register shifted right by `k` from a known
non-negative `e` and scaled back by `2**j >= 2**k` is `2**(j-k) * (e - e mod
2**k)`, exactly, and a right shift of a non-negative `e` whose remainder modulo
`2**k` is known is `(e - r) / 2**k`. Where the remainder is not known the
shift has a name of its own, `div8(rsi+3)` for `(rsi + 3) / 8` rounded down,
which invariants may use like a remainder's; the two are tied by
`8*div8(e) + mod8(e) = e`. So a loop that counts whole vectors (`n >> 2` of
them) relates its count to `n`. An address has low bits and quotients too, by
the symbol of where its region starts: `(rdi >> 2) & 3` is
`mod4(div4(rdi))`, the turns gcc peels off before an aligned loop, and a
later test of one of those bits of the same address tells more of that
remainder. A pointer into a region whose offset
contains minus the region's base symbol (`rdi + (8*rsi - 1 - rdi)`, from `not
rdi` added to a pointer) is the number it adds up to.

A jump through a table in read-only data (a `switch`) is split into one
successor per entry: when the entry's offset is one expression in one symbol
(the index, after its bounds check), per value of that symbol, which the
successor is then told; otherwise per offset in the bounds. Each target is read
from the file, relative to the table's own address or absolute, and must lie
inside the function. Within a block, a register loaded from such a table
remembers which entry it holds. A certificate may also state, at a jump target,
that the low byte of a register is the outcome of a register's test against
zero, which the code there goes on to use.

Within a block, a memory operand (base, index, scale, displacement and size)
read again gives what it gave before, as long as no store, call or change to
its registers came between; a comparison of it narrows that value as it would
a register's. Compilers test a byte in memory and then load it again as a
jump table's index.

A `cmov` is a branch that comes back at once. The first one after a
certified point splits the walk: the outcome where it moved and the one
where it did not each go on, refined by the condition, to the next certified
point, where each must imply the invariant. So `n = min(n, 32)` reaches a
loop as `n` with `n < 32` on one side and 32 on the other, which the loop's
invariant can state as a symbol at most both. A later `cmov` in the same walk
gives the hull of its two values. A `setcc` splits the walk likewise
(the first of a walk and the next one on either way: `a && b` makes two),
into one where the byte is 1 and one where it is 0, and on each side the
condition stays known while the flags do: a `setle` after a `setg` writes the
other number, whatever was compared. So a loop that adds one of those bytes to
`i` and the other to `j` moves exactly one of them (clang's merge). No
instruction is run more than five times.

An unsigned comparison of two numbers whose signs are not known says nothing
of them as integers when it is made: `from >= to` may hold of the words while
`to` is a negative integer. The walk keeps it (the four most recent) and
assumes it again after every later comparison, since its symbols stand for
the same integers all along the walk: once `n >= from` puts `from` in
`[0, n]`, it says that `to` is in `[0, from]`. gcc checks `from <= n` and
`to <= n` of a `memmove` this way, comparing `n` with `max(from, to)` made by
a `cmov`.

A certified point may carry several invariants, up to 32: cases. A state
that reaches the point must imply one of them, and the verifier walks on from
each. This is what keeps apart the ways into a join whose relations no single
invariant can state: after `n = min(n, 32)` an unrolled loop has one case
where its bound is `n` and one where it is 32. The analyzer makes cases at
joins outside loops and after a `cmov`, late among its attempts, and at joins
inside a loop where several counters are related (below).

A certificate maps code offsets (every jump target) to such an
abstract state. The verifier starts at each certified offset, runs the abstract
semantics forward, checks the policy at each instruction, and when control
reaches another certified offset checks that the current state implies the
invariant stored there. By induction every reachable state is covered.

**Several counters.** A binary search, a merge, or a loop that keeps some of
what it reads is safe because of how its counters compare: `lo <= hi <= n`,
`kept <= read`, `out = i + j`. Where one symbol for each loop does not do,
`mcv/relations.py` gives every register that moves on its own a symbol, supposes
every inequality of the form `x - y + c <= 0` that holds on the way in, between
them and with the values that stay, and drops those a turn does not preserve
until the rest is preserved together (Houdini). Ways that join inside the loop
are kept apart as cases. A loop that can be entered at two places (clang's
`partition`) is tried with each of them as its head, and what is a loop in the
graph only, always left when it is come to again, is gone through like any
other code. A loop that is come to in several states may have an invariant for
each: the one that copies what a vectorized loop left starts at `n - n mod 32`
if that ran and at 0 if not. Registers that are not read again do not count as a
difference. Like all of the analyzer it only proposes. The verifier
adds to this that the remainder of a division is below the divisor, that a
quotient by a constant is known when the dividend is, and that a branch whose
condition contradicts the facts of the path is not taken.

**Loops that come to an end by themselves.** Writing a number in decimal needs
20 bytes because it can be divided by ten 19 times before nothing is left of
it, which no linear relation between the counter and the number says. Where the
analyzer sees the first loop end within 24 turns whatever the arguments are,
each turn becomes a case: after 5 divisions the number is at most this. The
verifier adds the range of the high half of a product (`mul`, `mulx`: compilers
divide by a constant with them) and of any word divided by a constant.

## Assumptions (the trusted base beyond the code)

- The contract is true at entry, granted regions do not wrap around the address
  space, and they do not overlap the callee's stack frame.
- Calls follow the System V ABI: a callee may clobber every caller-saved
  register. GCC's `-fipa-ra` breaks this assumption in the code it emits, so
  build with `-fno-ipa-ra`.
- A function is checked against the contracts of the functions it calls and
  against the calling convention, so its verdict holds only if those functions
  verify too. `mcv verify` reports failure unless every function does.
- Signal handlers respect the 128-byte red zone.
- A function whose contract says `aligned` is entered with `rsp` 8 more than a
  multiple of 16. (For calls between verified functions this is checked.)
- The direction flag is clear at entry, as the calling convention says (no
  accepted instruction sets it): `rep stos` and `rep movs` go upwards.
- Every pointer field reachable from the arguments holds what its type says,
  no object of a type is at address 0, and no other granted region or data
  object overlaps an object reached through a typed pointer. Every object of
  a type with buffer fields has, at each, a buffer of `scale * len` bytes,
  with `len` within its bound, and no buffer overlaps a typed object, a
  granted region, a data object or the stack (buffers may overlap each other).
  (The verified functions keep the first and the buffers' promise true; the
  others are for the caller.)
- The program runs at the addresses it was linked for (or, for code that only
  uses `rip`-relative addresses, at any uniform shift of them), and its
  read-only sections are mapped read-only with the contents of the file.
- The trusted modules are correct. They are tested (below) and the arithmetic
  of the comparison is proved (Formal proofs), but the code itself is not
  formally proved or independently reviewed.

## Evidence

`python3 -m unittest discover -s tests` runs 158 tests in about half an hour
(five of them compare the Python verifier with the Rust one, and are skipped
where `cargo` is not installed):

- **Decoder vs GNU objdump.** Over 3,000 generated encodings plus all compiled
  test code must decode to the same instruction, operands and length as
  objdump, every SSE form among them, both as written by GNU as and as raw
  bytes for each table entry, so that objdump and not the table names them,
  and some 40,000 VEX encodings (every entry at each `L`, with the two-byte and
  the three-byte prefix, high registers and each kind of memory operand), and
  the entries that exist without VEX in that form; 20,000 random byte strings must decode or be refused without
  crashing.
- **Semantics vs the real CPU** (`tests/test_fuzz.py`). 400 random
  register-only functions, some with 32-bit arguments whose upper half is
  random, and with SSE integer and floating-point arithmetic, conversions,
  shuffles, sign masks and branches on `ucomisd`, are run natively, in a small
  x86 interpreter (`tests/emu.py`, `tests/emu_sse.py`), and abstractly in
  lockstep. The interpreter must agree with
  the CPU, every concrete register must lie inside its abstract value at every
  instruction, and no branch the abstraction calls impossible may be taken.
  For AVX the interpreter (`tests/emu_avx.py`) is compared with a processor
  on random functions built from every form of the tables, with VEX and without: with this
  machine's for AVX, and with qemu's (`qemu-x86_64 -cpu max`) for AVX2, with
  no NaN among the inputs there, since qemu does not choose between two NaN
  operands as processors do.
- **Safe code is accepted.** 11 C functions × 9 compiler configurations
  (gcc at `-O1`, `-O2`, `-Os`, `-O3`; clang at `-O1`, `-O2`, `-Os`, `-O3`,
  with and without loop unrolling): all 99 certify and verify. Each verified function is also run in the
  interpreter on random inputs with only the contract's memory mapped, in
  lockstep with the abstract semantics, and its result compared with the C
  source.
- **Two-variable loops.** 6 more C functions (`tests/programs/rel.c`: a counter
  with a moving pointer, an index that is twice another, two indices meeting
  in the middle, a write index that never passes the read index, …) × the same
  9 configurations: all 54 verify, most of them only with loop symbols, and
  are run and compared with the C source in the same way.
- **Nested loops.** 8 more C functions (`tests/programs/nest.c`: a pointer
  and count around an unrelated inner loop, an inner loop that moves the outer
  pointer a fixed distance, an inner bound that is the outer index, insertion
  sort, all pairs, …) × the same 9 configurations: all 72 verify and are run
  and compared with the C source in the same way.
- **32-bit arguments.** 9 more C functions with `int` and `unsigned`
  arguments (`tests/programs/narrow.c`: sums, fills, bounds-checked reads,
  a reversal with two indices, a call passing `n-1`) × the same 9
  configurations: all 81 verify, and are run with random upper halves and
  compared with the C source. With the full `int` range, gcc `-Os`'s reversal is rejected, and
  rightly: it computes `n - 1` before testing `n`, which for `INT_MIN` wraps,
  and the code then faults in the interpreter.
  `tests/programs/half.s` adds hand-written safe and unsafe pairs: an index
  compared in 32 bits but used with its upper half, an unsigned compared as
  signed, `n - 1` for `n = 0`, a sum checked in 32 bits but used in 64.
- **Global data.** 7 more C functions (`tests/programs/globals.c`: a constant
  table, a counter, a global array cleared and summed, a string literal copied,
  a pointer to a global passed on, by a tail call at `-O2`) × the same 9
  configurations: all 63 verify and are run, with only the granted objects
  mapped. `tests/programs/data.s` adds pairs: an index bounded by a constant
  permutation table against one holding an 8, a counter granted for writing
  against one granted for reading, an object the contract does not name, one
  element past a granted array, a write to `.rodata`, a read of code, and tail
  calls with the stack not popped, a pointer into the frame being left, a
  buffer too short for the callee, or a weaker promise about the result.
- **Certified invariants are true.** While a verified function runs in the
  interpreter, every invariant of its certificate that execution passes is
  checked against the actual machine state, loop symbols included. The same is
  done with randomly damaged certificates of safe code: whatever the verifier
  still accepts must hold in every run.
- **Safe and unsafe twins.** `tests/programs/extra.s` holds hand-written safe
  functions next to near-identical unsafe ones (wrong bit tested, rounding to 4
  instead of 8, one element too far, a pointer stepping twice as fast as its
  counter, an inner loop running to the outer loop's end, two tests combined
  in a byte with `and` instead of `or`, an index computed in 32 bits, …): each safe one verifies and runs clean
  in the interpreter, each unsafe one is rejected and faults when run.
- **Bugs others have had.** `tests/programs/hist.s` holds 18 unsafe functions
  modelled on bugs of MiSFIt, PittSFIeld, Native Client, Lucet and VeriWasm
  (after the suite in the VeriWasm paper, which spells out only some of its
  eleven), plus instruction prefixes that change what the CPU runs. All but
  one are rejected, whatever certificate accompanies them, and those that can
  be run fault. The exception verifies on its own but calls a function that
  does not, so the program as a whole is refused.
- **Pointers in memory.** 8 more C functions (`tests/programs/heap.c`: lists
  summed, counted, cleared and spliced, the n-th element, an array of row
  pointers, a record of two non-null pointers) × the same 9 configurations: all
  72 verify, and are run on random heaps (lists of random length, null or not,
  pointer arrays) and compared with the C source. clang's `nth` keeps "not
  null" in a byte across a jump target, which its certificate states; stating
  it wrongly is refused.
  `tests/programs/ptrs.s` adds pairs: a maybe-null pointer used unchecked, an
  integer, a byte, a pointer of the wrong type or a null stored into a pointer
  field and then followed, a pointer read from between two slots, a node lent
  to a callee that writes over it, plain bytes passed as an array of pointers,
  an integer passed as a record, 8 bytes read across two fields and taken for
  a pointer, and two nodes ordered by address.
- **Function pointers.** 10 more C functions (`tests/programs/fnptr.c`:
  callbacks passed in and applied to an array, kept in a record, chosen by a
  test, possibly null, installed into a record) × the same 9 configurations:
  all 90 verify and are run. `tests/programs/calls.s` adds pairs: a call
  through an integer, through a pointer that may be null, through a reader
  given an integer (directly, or found in a read-only slot), a function of the
  wrong type installed into a field, and a null test of one pointer taken for
  another, or for a register no longer a copy of it.
- **Floating point and vectors.** 8 more C functions (`tests/programs/fp.c`,
  built without `-mgeneral-regs-only`: sums, scaling, counting by comparison,
  integer vector addition, truncation, a float maximum, a byte transform, a dot
  product) × the same 9 configurations: all 72 verify, and are
  run in the interpreter, with random XMM contents, and compared with the C
  source. `tests/programs/vec.s` adds pairs: 16 bytes read from 8, written at
  offset 8 of 16, a branch on a floating-point comparison taken for a bound,
  an unmasked conversion result or a 4-bit sign mask as an index, 16 bytes
  stored over the return address, and a right shift scaled back by too little,
  or after the register changed.
- **Lengths in fields.** 12 more C functions (`tests/programs/fields.c`: a
  `struct vec { long *data; u64 len; }` summed by index and by pointer,
  cleared, indexed with a check, its last element, two of them of equal length
  multiplied, one passed on to callees; a 32-bit length; two buffers sharing
  one length; vectors reached through a read-only record of two pointers, and
  through a record that points to one) × the same 9 configurations: all 108
  verify, and are run on records whose buffers hold random lengths, compared
  with the C source.
  `tests/programs/fields.s` adds pairs: one element too far, the length grown
  (whole, or one byte of it) or the pointer moved to a smaller buffer before
  the sum, the top byte of the length set, one record's buffer with another's
  length, a record passed as one of another type with buffer fields, a write into a
  read-only buffer, the record lent to a callee that may write any of its
  bytes, a 32-bit length read as 64 bits, the length of a record reached
  through a pointer field grown, a record that may be null used unchecked, one
  pointed record's buffer with another's length, a maybe-null field followed,
  and a writable record re-pointed between two reads, directly or through an
  alias. Built with SSE, the same file verifies 107 of 108, vectorized sums
  included, and is run: the one left is gcc `-O2`'s byte count (see Limits).
- **Bounds chosen by `cmov`.** 3 more C functions (`tests/programs/clamp.c`:
  a product and a copy to the smaller of two lengths, a sum of at most 32
  elements) × the same 9 configurations: all 27 verify (before, none did) and
  are run; clang's unrolled ones need cases. `tests/programs/clamp.s` adds pairs: a bound of 33
  that is wrong only where the `cmov` does not move (also refused with the
  safe twin's certificate), and a maximum taken for a minimum.
- **Cold parts.** gcc at `-O2` and above moves rarely run code of `f` into a
  separate symbol `f.cold` (or `f.cold.N`). It is loaded as a part of `f`:
  control may pass between the parts, a certificate point may be in either
  (at a negative offset when the cold part comes first), and anything outside
  them is outside `f`. 3 more C functions (`tests/programs/cold.c`: a loop that
  goes on in the cold part, an error return, a store) and their 2 cold callees
  × the same 9 configurations: all 45 verify (before, the 6 gcc `-O2` and
  `-O3` ones that are split were rejected) and are run. `tests/programs/cold.s`
  adds pairs: a cold part that reads one element too far, one that jumps back
  past the bounds check, a jump into another function's cold part, and one
  into a cold symbol whose function does not exist.
- **Jump tables.** 3 more C functions (`tests/programs/switch.c`: a dense
  switch, a switch on an `int` that clang `-Os` turns into bit tests, a switch
  inside a loop that tests the byte in memory and reads it again as the index)
  × the same 9 configurations: all 27 verify and are run.
  `tests/programs/reload.s` adds pairs for the second read: after a store,
  after the address register changed, after a call to a function that stores
  there, at a greater width, and with a store or a change of the address
  between the test and its branch.
  `tests/programs/bmi.s` adds 43 functions for BMI1, BMI2, `movbe`, `crc32` and FMA:
  an index bounded by a mask next to one that is not, a branch on the flags a
  BMI instruction left or replaced, and memory operands of each size. The
  emulator's versions of these instructions are compared with qemu's.
  `tests/programs/x87.s` adds 156 functions for x87: every instruction with a memory operand reading or
  writing exactly its bytes, one byte too far, and for a store into memory that is read-only; a slot
  on the stack overwritten by 10, 28 or 108 bytes; the status word in `ax`; a branch on flags that x87
  arithmetic left and `fcomi` replaced. 10 more C functions on `long double` (`tests/programs/ld.c`)
  × the same 9 configurations: 88 of 90 verify (clang `-O3` unrolls the search for a maximum in a way
  the analyzer does not follow) and are run. The test emulator has no 80-bit arithmetic of its own:
  it runs each x87 instruction on the processor, between `frstor` and `fnsave` of the emulated state,
  on a private copy of the bytes the decoder says the instruction touches, and checks that the
  outcome does not depend on the bytes after them, that those are not written, and that only a store
  changes its operand. The sizes are also measured directly, with and without `REX.W`. 300 random functions that move values between the general registers, the red
  zone and the register stack are run that way, natively, and abstractly in lockstep.
  `tests/programs/avx.s` adds 58 functions for AVX, AVX2, SSE4.1 and SSE4.2: 32 bytes read or
  written where 16 would fit, the three-operand forms, scalars, broadcasts,
  widening moves and shift counts (whose memory operand does not grow with the
  register), a conversion that reads 32 bytes into an XMM register, the 32
  sign bits of a YMM register taken for 16, flags after `vptest`, a general
  register read back from a vector one, a loop over 32-byte blocks checked for
  16, a YMM register spilled over the return address, masked loads and stores
  whose 16 or 32 bytes are or are not all there, and string comparisons: their 16
  bytes, the index used with 17 slots and with 16, a branch on their flags. The
  emulator's string comparisons are compared with the processor's for every
  control byte. `tests/programs/jt.s` adds
  pairs: tables of offsets and of addresses, against an index not checked, one
  checked against one too many, a target in another function, a table in
  writable memory, a `bt` taken for the comparison before it, and a zero AND of
  two condition bytes taken to mean both failed.
- **Unsafe code is rejected.** 31 more functions (off-by-one loops, signed or 32-bit
  bounds checks, stale flags, return-address overwrite, hidden instructions
  reached by jumping into an immediate, bad calls, unrolled loops with a missing
  or inverted parity check or a wrong remainder count, …) are rejected with the
  analyzer's certificate, with 150 randomly damaged certificates each, and with
  thousands of "wishful" certificates that assert exactly the false invariant
  or inequality fact the code would need. Loop-symbol certificates of the safe
  twins are replayed against their unsafe twins, as they are and with every
  number in them shifted, and malformed definitions are refused. Certificate text is parsed by a
  small recursive parser that is fuzzed with 20,000 random strings.

The suite itself is checked by injecting deliberate bugs into the trusted
modules, one at a time (`python3 tests/mutants.py`, slow): each must make at
least one test fail (the comparison with the Rust verifier is left out of
these runs: the Python tests alone must catch each). All 554 on the list do; a weekly GitHub Actions run
(`.github/workflows/mutants.yml`, 16 machines) keeps checking that they still do.
Earlier versions of the suite missed some, which is why the fuzzer, the
wishful-certificate tests, the twins and the domain unit tests exist.

## Formal proofs

`proofs/Domain.lean` proves, in Lean 4 with its core library only, the
arithmetic that each step of the trusted comparison relies on: 26 theorems,
checked by `lean proofs/Domain.lean` (the version is in
`proofs/lean-toolchain`) and by a GitHub Actions job.

- `amax` and `amin` bound an affine expression wherever every symbol lies in
  its range (over a model of `Aff` as a constant and a list of terms), so
  `amax(a - b) <= 0` gives `a <= b`.
- A fact `f <= 0` gives `d <= d - f`; one combination step is sound (`m*d -
  k*f <= 0` with `m > 0`, `k >= 0` gives `d <= 0`).
- The roundings: dividing by a gcd, rounding a bound down onto a residue
  class, and the two forms in which a fact is recorded.
- Remainders: `e mod m <= e` and `= e` in range, `e mod m <= e' mod M`,
  `e mod m + (-e - 1) mod m = m - 1`, `(a + b) mod m <= a mod m + b` for
  `b >= 0`, and the two rewritings `_residue` uses.
- Of the semantics: the exact right shift, the quotient scaled back, what
  `fit` keeps of a congruence, the hull of two values.

This is a start, and it has a gap that matters: the theorems are about the
mathematics, not about the Python code. Nothing is extracted from `domain.py`
or linked to it mechanically; each theorem names the function whose step it
states, and the two have to be compared by reading. The search that chooses
which facts to combine, the parser, the decoder, the transfer function and the
verifier's loop are not covered; the tests and mutants above are what checks
them.

## The Rust verifier

`rust/` holds a second implementation of everything that is trusted: the
decoder, the ELF and contract readers, the abstract domain, the semantics with
the safety policy, and the certificate checker. It is a port of the Python
modules function by function, with the same order of checks and the same
messages, in Rust without `unsafe` and without dependencies (the JSON reader is
its own, under 300 lines). The analyzer is not ported: it is untrusted, and its
only output is the certificate.

```bash
rust/target/release/mcv-verify verify [-j THREADS] program.elf spec.json program.cert.json
```

prints one line for each function (`name`, `OK` and the number of
instructions checked, or `REJECT` and the reason) and exits non-zero if any is
rejected, as `mcv verify` does.

- **Two implementations check each other.** `python3 tests/rust_diff.py`
  compares them: every instruction of every sample binary and 300,000 random
  byte strings through both decoders; 60,000 random documents, whole and
  damaged, through both JSON readers; every function of every sample program
  at every compiler setting through both verifiers (1,237 functions), which
  must give the same verdict and the same reason word for word; and thousands
  of randomly damaged certificates and specifications likewise. CI runs all of
  it on every push (`.github/workflows/rust.yml`), and the test suite runs a
  part of it where `cargo` is installed. The comparison earned its keep twice
  while the port was written. It found a hole in the Python verifier, now
  closed and tested: at an invariant that defines a loop symbol, the condition
  bytes it states were dropped before being compared, so a certificate could
  have claimed one that the code never established. And it found the port
  reading a function's contract that was not an object as an empty one, where
  Python refused the file.
- **Fail-closed arithmetic.** Numbers are 128-bit with overflow checks in
  release builds. Where Python would go on with a larger integer, Rust stops
  and the function is rejected; a number in a certificate that does not fit is
  refused when read. A difference can only make Rust reject more.
- **Speed.** On the program that `tools/bench.py` builds with 300 copies
  (13,500 functions, 215,100 instructions, a 4 MB certificate), on a 48-core
  machine shared with other work, `mcv verify` took 51 seconds when the machine
  was quiet (up to 105 when it was not), `mcv-verify` 1.5 seconds on one
  thread and 0.4 seconds with its default threads: about 35 times faster on
  one thread and over 100 times with sixteen. That is about 150,000
  instructions a second for each thread. On a small input the difference is
  mostly Python's start-up. Most of what is left is the comparison of
  expressions under the path's facts and the copying of states at branches,
  and, with threads, reading the certificate, which is not divided.
- **Threads.** Functions are checked independently, so `verify` uses several
  threads (up to sixteen, fewer for a small certificate; `-j` to choose). The
  certificate and the specification are read once; each thread loads the
  program itself and builds only the contracts it needs. Reading the files is
  not divided, which bounds what more threads can gain. The output does not
  depend on their number.

`python3 tools/bench.py DIR [COPIES]` builds the large program used for the
timings above: copies of six of the sample programs linked into one file, each
function certified.

## Limits

- **Instruction subset.** Integer code with BMI1/BMI2, `movbe` and `crc32`,
  SSE up to SSE4.2, AVX/AVX2 and FMA, which is what `-march=x86-64-v3` asks
  for, and x87, which the compilers use for `long double`; no MMX, no AVX-512 (so not `-march=native` on a processor that has it).
  x87 is accepted as SSE is: the register stack, its control and status words are not tracked, so a value
  that passes through it is unknown afterwards. What is checked is the memory each instruction reads or
  writes (2, 4, 8 or 10 bytes; 28 for the environment and 108 for the whole state, so the 16-bit forms
  behind an operand-size prefix are refused), the 16 bits `fnstsw ax` writes, and the flags after
  `fcomi`. An exception unmasked through `fldcw`, `fldenv` or `frstor` makes later instructions
  fault: a crash, like `ud2`, and not ruled out. The string instructions are accepted one element
  at a time and with their repeat prefixes, going upwards only (`std` is
  refused). The elements of a repeat are checked as one access, so a fill or
  copy over a pointer field is rejected (a single `movsq` does carry a
  pointer), and after `repe`/`repne` with `cmps` or `scas` only ranges are
  known for `rcx` and the pointers: a search with no bound on its count
  (`strlen` written as `repne scasb` with `rcx` = -1) is rejected. `lock` is accepted where the processor accepts it. `cmpxchg` leaves
  its operand and `rax` unknown, so a pointer field cannot be swapped with it.
  Exchanges, byte swaps, bit scans and counts
  (`bsf`, `bsr`, `tzcnt`, `lzcnt`, `popcnt`), single-bit operations and double
  shifts are accepted, but what they compute is not followed: the result is
  some value of its width, or for a scan or count a number in its range (a
  scan of a word that may be zero gives nothing at all, since `bsf` leaves the
  register and `tzcnt` is `bsf` to an older processor). XMM contents are not tracked (but for two words moved or swapped
  as they are, see above), so a value that
  passes through a vector register (a vectorized index computation, say) is
  unknown afterwards. An aligned SSE access to an address that is not aligned
  faults before touching memory; that is a crash, like `ud2`, and is not ruled
  out.
- **The analyzer does not find every invariant.** The 504 functions of six test
  programs, built at the nine compiler settings, all verify with SSE2, with
  `-march=x86-64-v2` and with `-march=x86-64-v3`, with gcc 15 and clang 21, but
  those are the programs it was made with. To see how it does on others, 32
  everyday functions were written without trying them first (searches, sorts, a
  merge, filters, parsers, checksums, a small matrix product) and built at the
  nine settings, with SSE2 and for AVX2. Of those 576 builds 372 verified, and
  561 once loops with several counters, loops that end by themselves, loops
  entered at two places and the tails of vectorized loops were supported, which
  those failures led to. So a second set was written the same way: 40 more
  functions (base64, run lengths, UTF-8, hashes, string and bit operations, big
  numbers, pixels, more sorts, a sieve). Of its 720 builds **568 verified (79%)
  before anything was changed for them**: that is what to expect of code the
  analyzer has not met. 688 (96%) do now. Seven functions with a mistake in
  them, built likewise, are all rejected. Not followed yet, among others: stores chosen by a vector comparison without masked moves, some
  loops unrolled inside another, an index that wraps round in a byte.
  `tests/programs/relate.c` and `everyday.c` have many of these functions, with
  the settings that fail listed in `tests/common.py`.
- **A count kept as the low 32 bits of an address** (gcc `-O2`'s scalar tail
  after a vectorized loop over a 32-bit count: `sub edx, edi` before it,
  `lea eax, [rdx+rdi]` in it) is followed: an address known exactly, cut to
  32 bits, is a number where the start of its region cancels against the
  low half of a count less an address, and the result is in range.
- **Only `and rsp, -16` and `-32`** of the stack alignments are followed, not
  `-64`, and only where the contract says `aligned`.
- **Only the first `cmov` and the first two `setcc`** after a certified point are split; a later one in
  the same block gives the hull of its two values.
- **Cases are bounded.** The analyzer keeps at most 16 at a point (31
  when they are the turns of a loop), and gives up
  after a fixed amount of work, so a function with many independent joins may still be rejected.
- **A buffer's size is known only for a named record**: a non-null argument,
  or one reached from it through non-null pointer fields of read-only types,
  three deep at most. A record reached through a writable or maybe-null field,
  or through an array of pointers, is some object of its type, and its buffer
  cannot be used. Neither field can be written, so code that builds or resizes
  such a record cannot be verified. Buffers hold bytes, not pointers.
  A byte left by `setcc` may be stated across a jump target only when it
  records a test of a register against zero (a null test, say).
- **Analyzer incompleteness.** Unrolled loops with a power-of-two step and a
  remainder loop, fills that first align the pointer, loops whose registers
  step by constants or are bounded by one that does, and such loops nested up
  to four deep are handled. Relations are linear, or congruences modulo a
  power of two; an inner loop can be summarised only if it is properly nested
  with a single way in. Loops outside the shapes in the test set may still be
  rejected although safe.
- **Proof search is bounded.** The trusted comparison uses each inequality
  fact at most once per proof, always to cancel a symbol, gives up after 200
  steps (400 where a quotient is involved), and paths keep at most eight facts. It is not a complete decision
  procedure for linear arithmetic.
- **Cost.** (For the Rust verifier see [above](#the-rust-verifier).) In Python the verifier checks about 16,500 instructions per second
  on the first test set, 8,900 on the two-variable loops, 6,900 on the nested
  loops and 6,800 on the 32-bit ones, where facts are combined more often.
  Inference takes roughly 4×, 12×, 38× and 7× as long: it runs the verifier on
  its own result, tries again with type bounds and with loop symbols if that
  fails, then with symbols at join points and joins that guess harder, and for
  an outer loop walks the inner ones many times. Certificates
  are compact JSON, roughly 4×, 6×, 10× and 8× the size of the code they cover:
  a register still as it was at entry goes unsaid, and an exact value is a pair.

## Layout

```
mcv/domain.py      abstract values, entailment, branch constraints      trusted
mcv/x86.py         instruction decoder (fail-closed)                    trusted
mcv/sse.py         the SSE and AVX instructions the decoder accepts     trusted
mcv/semantics.py   abstract transfer function and the safety policy     trusted
mcv/verifier.py    linear certificate checker                           trusted
mcv/contract.py    contract parsing, ELF loading                        trusted
mcv/analyzer.py    invariant inference, emits certificates              untrusted
mcv/relations.py   loops with several counters, for the analyzer        untrusted
mcv/__main__.py    command line
rust/              the trusted modules again, in Rust (mcv-verify)      trusted
tests/             sample programs, emulator oracle, test suite
tests/rust_diff.py compares the Rust and Python verifiers
tools/             the SSE table generator for rust/, the benchmark builder
proofs/            Lean 4 proofs of the comparison's arithmetic
```

## License

MIT. See [LICENSE](LICENSE).
