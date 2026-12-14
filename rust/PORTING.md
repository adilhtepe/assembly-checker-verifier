# Porting notes (Python mcv -> Rust)

The Rust crate is a port of the trusted modules only (x86, sse, domain, contract/ELF, semantics,
verifier). The analyzer stays in Python: it is untrusted and its output is a certificate.

Conventions, so that the two stay comparable function by function:

- One Rust function per Python function, same name, same order of checks, same messages.
- Integers: `i128` with overflow checks on in release builds. Python would continue with a bigger
  number; Rust panics, which is caught and reported as a rejection of that function. A number in
  a certificate that does not fit 128 bits is refused when read. (Differences can only make Rust
  reject more.)
- Strict mode only: a policy violation is an error at once. The lenient paths that the Python
  analyzer uses to keep going are not ported.
- Symbols and region names are interned (`Sym`, one pointer); ordering is by name, as Python's.
  What a derived symbol's name says (`mod8(rsi)`: expression and modulus) is parsed once and kept
  with the symbol.
- An expression's terms are kept sorted by name; up to two are stored in place (`Terms`), so that
  copying a state seldom allocates.
- `env` is an insertion-ordered list of (key, value), as a Python dict is: iteration order matters
  in a few places (`_known_residues`, `via_known`, `entails`).
- Python sets that were iterated in the trusted code have been made ordered in Python first.
- Digits and whitespace in certificate text are ASCII only in Rust (Python's `\d` and `strip`
  accept Unicode): Rust rejects such certificates.
- What every function makes of the specification's types (regions `*T`, pointer slots, read-only
  fields) is built once and shared (`TypeTables`); Python builds it for each function.
- Functions are independent, so `verify` checks them on several threads. The certificate and the
  specification are parsed once and shared (plain data); interned symbols are per thread, so each
  thread loads the program itself and builds the contracts it needs when it first needs them
  (`Contracts`, `Callees`). Every contract is built by the thread that checks its function, so a
  bad one is found whatever the number of threads.
  The output is in the order of the specification, whatever the number of threads.

Checked by `tests/rust_diff.py`, which CI runs in full (`.github/workflows/rust.yml`):

- `dis`: every instruction of every sample binary decodes to the same text, width and condition.
- `fuzz`: 300,000 random byte strings decode the same, errors included.
- `verify`: every function of every sample program at every compiler setting gets the same
  verdict, and the same reason word for word (a malformed certificate counts as one reason).
- `tamper`: so do randomly damaged certificates.

The port found one hole in the Python verifier, since closed: an invariant that defines a loop
symbol had its condition bytes (`bools`) dropped before they were compared, so a certificate
could claim one that the code never established.
