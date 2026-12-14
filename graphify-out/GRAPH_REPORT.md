# Graph Report - assembly-checker-verifier  (2026-12-14)

## Corpus Check
- 81 files · ~134,506 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 21 file(s) not represented in the graph (top: .s 17, (none) 3, .lean 1)
- WARNING: 21 of 102 files seen (21%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1434 nodes · 4202 edges · 65 communities (47 shown, 18 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 370 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ba792c68`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- PairTest
- test
- certify_all
- domain.rs
- semantics.rs
- u64
- Aff
- good.c
- x86.rs
- bad.c
- Findings
- contract.rs
- narrow.c
- cold.c
- mcv
- fp.c
- verifier.py
- domain.py
- leq
- build
- _analyze
- verifier.rs
- clamp.c
- proofs.yml
- ReloadTest
- decode
- fit
- emu.py
- refine
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- analyzer.py
- fields.c
- Json
- rust_diff.py
- mutants
- test_fuzz.py
- steps
- steps
- switch.c
- Sym
- FieldTest
- semantics.py
- Contract
- Val
- elf.rs
- contract.py
- rename
- .check_elf
- Function
- common.py
- RustTest
- main.rs
- test_mcv.py

## God Nodes (most connected - your core abstractions)
1. `Aff` - 83 edges
2. `step()` - 55 edges
3. `build()` - 53 edges
4. `step()` - 52 edges
5. `load()` - 52 edges
6. `certify_all()` - 52 edges
7. `Val` - 52 edges
8. `Sym` - 49 edges
9. `Aff` - 47 edges
10. `configs()` - 44 edges

## Surprising Connections (you probably didn't know these)
- `Porting notes (Python mcv -> Rust)` --references--> `entails()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `via_known()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `strip()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Evidence` --references--> `f()`  [INFERRED]
  README.md → tests/emu_avx.py

## Import Cycles
- None detected.

## Communities (65 total, 18 thin omitted)

### Community 0 - "PairTest"
Cohesion: 0.08
Nodes (7): AvxTest, BadTest, BmiTest, CallTest, PairTest, TableTest, VecTest

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "certify_all"
Cohesion: 0.10
Nodes (7): certify_all(), verify_function(), ClampTest, ColdTest, load(), mutate(), TamperTest

### Community 3 - "domain.rs"
Cohesion: 0.11
Nodes (55): add_fact(), add_term(), Aff, amax(), amin(), combine(), constrain_eq0(), constrain_le0() (+47 more)

### Community 4 - "semantics.rs"
Cohesion: 0.10
Nodes (61): rng(), top(), vscale(), access(), arg_value(), bool_fact(), CALLEE_SAVED, CALLER_SAVED (+53 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "Aff"
Cohesion: 0.09
Nodes (11): settle(), _project(), bound(), end(), fix(), _solve(), Aff, divisible() (+3 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.06
Nodes (55): AVX, COMPARES, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE (+47 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "contract.rs"
Cohesion: 0.11
Nodes (24): ARG_REGS, Callees, Callees<'a>, Contract, Contracts, Contracts<'a>, digits(), keys_within() (+16 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "verifier.py"
Cohesion: 0.07
Nodes (19): loop_syms(), parse_aff(), residue(), Symbols, val_from_json(), Ctx, entails(), initial_state() (+11 more)

### Community 19 - "domain.py"
Cohesion: 0.10
Nodes (18): _Any, base_sym(), hi_le(), is_top(), iv(), iv_add(), iv_entails(), iv_neg() (+10 more)

### Community 20 - "leq"
Cohesion: 0.07
Nodes (28): with_facts(), add_fact(), amax(), _combine(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0() (+20 more)

### Community 21 - "build"
Cohesion: 0.10
Nodes (4): verify_all(), build(), bad_elf(), GoodTest

### Community 22 - "_analyze"
Cohesion: 0.15
Nodes (24): _accepted(), _analyze(), after(), around(), fixpoint(), flows(), insn(), join_pins() (+16 more)

### Community 23 - "verifier.rs"
Cohesion: 0.14
Nodes (10): Inv, MAX_CASES, offset(), parse_aff(), region(), state_from_json(), symbols(), val_from_json() (+2 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 27 - "decode"
Cohesion: 0.27
Nodes (12): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+4 more)

### Community 28 - "fit"
Cohesion: 0.29
Nodes (14): exact(), Low, low_bits(), Int, Name, TooLong, vconst(), within() (+6 more)

### Community 29 - "emu.py"
Cohesion: 0.05
Nodes (43): _add(), _arith(), execute(), f(), full(), halves(), J(), one() (+35 more)

### Community 30 - "refine"
Cohesion: 0.38
Nodes (11): Interval, iv(), iv_neg(), iv_scale(), topi(), with_hi(), with_lo(), exclude() (+3 more)

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.15
Nodes (12): name(), reaches(), Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License, Limits (+4 more)

### Community 34 - "heap.c"
Cohesion: 0.18
Nodes (4): Evidence, L(), first_bytes(), nth()

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "analyzer.py"
Cohesion: 0.10
Nodes (19): certificate(), merge(), _bases(), _bools(), _bound(), _defs(), join(), _join_env() (+11 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 39 - "rust_diff.py"
Cohesion: 0.12
Nodes (20): load_contracts(), load_elf(), strip(), Porting notes (Python mcv -> Rust), elves(), fuzz(), json_fuzz(), doc() (+12 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "test_fuzz.py"
Cohesion: 0.09
Nodes (14): reg_name(), Mem, AvxFuzzTest, gen_avx(), gen_avx_function(), gen_bmi(), gen_function(), branch() (+6 more)

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 45 - "Sym"
Cohesion: 0.08
Nodes (15): &'a Terms, Builder, Interner, is_loop_sym(), loop_syms(), merge(), Sym, SymData (+7 more)

### Community 47 - "semantics.py"
Cohesion: 0.07
Nodes (48): amin(), const_of(), exact(), flat(), low_bits(), rng(), vadd(), vconst() (+40 more)

### Community 48 - "Contract"
Cohesion: 0.09
Nodes (6): analyze(), Contract, load_types(), DataTest, HalfTest, PtrTest

### Community 49 - "Val"
Cohesion: 0.14
Nodes (30): base_sym(), const_of(), iv_add(), meet_reg(), Reg, sym(), typed(), vadd() (+22 more)

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 52 - "contract.py"
Cohesion: 0.10
Nodes (7): pointee(), Section, Type, _load(), main(), fmt(), fmt_op()

### Community 55 - ".check_elf"
Cohesion: 0.15
Nodes (5): avx_lines(), bmi_lines(), canon_mine(), objdump(), sse_lines()

### Community 62 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 66 - "test_mcv.py"
Cohesion: 0.09
Nodes (10): have(), Fault, run_concrete(), BitsTest, _canon_mem(), canon_objdump(), HistoryTest, make_run() (+2 more)

## Knowledge Gaps
- **24 isolated node(s):** `None`, `Reg`, `Sub`, `Bool`, `Stack` (+19 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 462 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **18 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Evidence` connect `heap.c` to `mcv — certificate-based safety verification of x86-64 machine code`, `emu.py`?**
  _High betweenness centrality (0.053) - this node is a cross-community bridge._
- **Are the 26 inferred relationships involving `Int` (e.g. with `access()` and `bit_length()`) actually correct?**
  _`Int` has 26 INFERRED edges - model-reasoned connections that need verification._
- **What connects `None`, `Reg`, `Sub` to the rest of the system?**
  _24 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `PairTest` be split into smaller, more focused modules?**
  _Cohesion score 0.08465608465608465 - nodes in this community are weakly interconnected._
- **Why does `nth()` connect `heap.c` to `u64`?**
  _High betweenness centrality (0.052) - this node is a cross-community bridge._
- **Are the 17 inferred relationships involving `step()` (e.g. with `amax()` and `amin()`) actually correct?**
  _`step()` has 17 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._