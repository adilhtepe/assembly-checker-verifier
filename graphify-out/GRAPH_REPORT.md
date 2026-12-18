# Graph Report - assembly-checker-verifier  (2026-12-18)

## Corpus Check
- 97 files · ~195,018 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 25 file(s) not represented in the graph (top: .s 21, (none) 3, .lean 1)
- WARNING: 25 of 122 files seen (20%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1941 nodes · 5958 edges · 90 communities (66 shown, 24 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 505 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `dc278422`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- certify_all
- test
- run_concrete
- domain.rs
- lane_result
- u64
- nest.c
- good.c
- x86.rs
- bad.c
- __main__.py
- Findings
- _scrub
- contract.rs
- narrow.c
- cold.c
- mcv
- x86.py
- amax
- Json
- verifier.py
- build
- sse.py
- verifier.rs
- clamp.c
- proofs.yml
- _Relations
- decode
- Function
- everyday.c
- rust_diff.py
- configs
- fnptr.c
- emu.py
- u64
- globals.c
- analyzer.py
- fields.c
- _analyze
- bench.py
- mutants
- _Attempts
- steps
- steps
- switch.c
- step
- Aff
- semantics.py
- Val
- merge
- elf.rs
- search.c
- emu_x87.py
- PtrTest
- refine
- .test_condition_bytes_on_every_path
- State
- RustTest
- domain.py
- test_fuzz.py
- Terms
- HalfTest
- test_mcv.py
- main.rs
- analyze
- GatherTest
- refine
- Aff
- _project
- whole
- execute
- lane_result
- mcv — certificate-based safety verification of x86-64 machine code
- Contracts<'a>
- heap.c
- parse_aff
- execute
- tails.c
- X87Test

## God Nodes (most connected - your core abstractions)
1. `Aff` - 153 edges
2. `step()` - 70 edges
3. `certify_all()` - 67 edges
4. `step()` - 65 edges
5. `build()` - 64 edges
6. `load()` - 64 edges
7. `Val` - 60 edges
8. `exact()` - 59 edges
9. `configs()` - 56 edges
10. `State` - 55 edges

## Surprising Connections (you probably didn't know these)
- `How it works` --references--> `to()`  [INFERRED]
  README.md → mcv/analyzer.py
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `Porting notes (Python mcv -> Rust)` --references--> `_known_residues()`  [INFERRED]
  rust/PORTING.md → mcv/domain.py
- `Porting notes (Python mcv -> Rust)` --references--> `entails()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (90 total, 24 thin omitted)

### Community 0 - "certify_all"
Cohesion: 0.09
Nodes (7): certify_all(), verify_function(), bad_elf(), ClampTest, MaskTest, mutate(), TamperTest

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "run_concrete"
Cohesion: 0.11
Nodes (6): run_concrete(), HistoryTest, make_run(), new_obj(), parsed(), reaches()

### Community 3 - "domain.rs"
Cohesion: 0.08
Nodes (74): add_fact(), add_term(), Aff, amax(), amin(), Builder, cancel(), combine() (+66 more)

### Community 4 - "lane_result"
Cohesion: 0.19
Nodes (23): Assumed, Never, New, Same, Lane, lane0(), lane_add(), lane_assume() (+15 more)

### Community 5 - "u64"
Cohesion: 0.12
Nodes (23): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all(), count_above() (+15 more)

### Community 6 - "nest.c"
Cohesion: 0.22
Nodes (9): Quick start, block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down() (+1 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.06
Nodes (63): AVX, COMPARES, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE (+55 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 10 - "__main__.py"
Cohesion: 0.11
Nodes (8): load_contracts(), load_elf(), load_types(), pointee(), Section, Type, _load(), main()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "_scrub"
Cohesion: 0.18
Nodes (7): certificate(), _defs(), _HELPERS, _loopy(), _scrub(), state_to_json(), val_to_json()

### Community 13 - "contract.rs"
Cohesion: 0.15
Nodes (21): ARG_REGS, Callees<'a>, Contract, Contracts, digits(), keys_within(), load_types(), lookup() (+13 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "x86.py"
Cohesion: 0.28
Nodes (3): fmt(), fmt_op(), Insn

### Community 18 - "amax"
Cohesion: 0.06
Nodes (34): _bound(), le(), smaller(), _join_env(), fix(), _tight(), add_fact(), amax() (+26 more)

### Community 19 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 20 - "verifier.py"
Cohesion: 0.27
Nodes (7): offset(), Reject, state_from_json(), symbols(), _verify(), flow(), _walk()

### Community 21 - "build"
Cohesion: 0.07
Nodes (4): verify_all(), build(), GoodTest, load()

### Community 22 - "sse.py"
Cohesion: 0.12
Nodes (3): _add(), _arith(), run()

### Community 23 - "verifier.rs"
Cohesion: 0.10
Nodes (14): Callees, YMM, FORKS, Inv, MAX_CASES, offset(), parse_aff(), region() (+6 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "_Relations"
Cohesion: 0.05
Nodes (13): loop_syms(), alive_before(), _exact(), GiveUp, NoName, relate(), refute(), _Relations (+5 more)

### Community 27 - "decode"
Cohesion: 0.43
Nodes (11): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+3 more)

### Community 29 - "everyday.c"
Cohesion: 0.18
Nodes (15): bad_counting(), bad_move(), bad_nextbit(), bad_ringput(), bad_sieve(), bad_unrle(), counting(), move() (+7 more)

### Community 30 - "rust_diff.py"
Cohesion: 0.13
Nodes (15): Porting notes (Python mcv -> Rust), elves(), fuzz(), json_fuzz(), doc(), main(), norm(), programs() (+7 more)

### Community 31 - "configs"
Cohesion: 0.12
Nodes (4): configs(), everyday(), related(), SoundnessTest

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "emu.py"
Cohesion: 0.12
Nodes (16): _bind(), allowed(), contains(), _covers(), _eval(), execute(), get(), put() (+8 more)

### Community 34 - "u64"
Cohesion: 0.12
Nodes (28): bad_digits(), bad_keep_pos(), bad_lower(), bad_merge(), bad_partition(), bad_setbit(), bad_sift(), bad_xorkey() (+20 more)

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "analyzer.py"
Cohesion: 0.14
Nodes (15): _allowed(), refute(), _at(), _bases(), _Budget, _le(), _least(), _models() (+7 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "_analyze"
Cohesion: 0.31
Nodes (14): _accepted(), _aligns(), _analyze(), after(), flows(), insn(), join_pins(), natural() (+6 more)

### Community 39 - "bench.py"
Cohesion: 0.36
Nodes (4): certify(), main(), rename(), fix()

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 45 - "step"
Cohesion: 0.11
Nodes (72): exact(), rng(), top(), vadd(), vconst(), access(), align_stack(), arg_value() (+64 more)

### Community 46 - "Aff"
Cohesion: 0.07
Nodes (12): Contract, Aff, exact(), Ctx, initial_state(), span(), DomainTest, ask() (+4 more)

### Community 47 - "semantics.py"
Cohesion: 0.05
Nodes (61): const_of(), low_bits(), rng(), vadd(), vconst(), vscale(), within(), access() (+53 more)

### Community 48 - "Val"
Cohesion: 0.16
Nodes (37): const_of(), dsym(), flat(), fmod(), Low, low_bits(), Int, Name (+29 more)

### Community 49 - "merge"
Cohesion: 0.11
Nodes (15): fixpoint(), lanes_at(), merge(), slots_at(), entering(), _bools(), _fewer(), join() (+7 more)

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 52 - "search.c"
Cohesion: 0.14
Nodes (15): bad_upperb(), upperb(), adler(), bad_digits32(), digits32(), histo(), bad_find4(), bad_last8() (+7 more)

### Community 53 - "emu_x87.py"
Cohesion: 0.28
Nodes (3): execute(), _run(), _stub()

### Community 55 - "refine"
Cohesion: 0.14
Nodes (27): base_sym(), Interval, iv(), iv_add(), iv_neg(), iv_scale(), Reg, sym() (+19 more)

### Community 56 - ".test_condition_bytes_on_every_path"
Cohesion: 0.16
Nodes (6): Cpu, Mem, holds(), sym(), value(), within()

### Community 57 - "State"
Cohesion: 0.13
Nodes (14): around(), settle(), summarize(), summary(), _key(), _lockstep(), _propose(), covers() (+6 more)

### Community 59 - "domain.py"
Cohesion: 0.07
Nodes (33): _join_val(), with_facts(), base_sym(), constrain_eq0(), constrain_le0(), divisible(), dsym(), empty() (+25 more)

### Community 60 - "test_fuzz.py"
Cohesion: 0.11
Nodes (15): reg_name(), AvxFuzzTest, gen_avx(), gen_avx_function(), gen_bmi(), gen_function(), branch(), gen_sse() (+7 more)

### Community 61 - "Terms"
Cohesion: 0.23
Nodes (6): &'a Terms, Terms, Heap, T0, T1, T2

### Community 64 - "test_mcv.py"
Cohesion: 0.04
Nodes (25): have(), AlignTest, avx_lines(), AvxTest, BadTest, BitsTest, bmi_lines(), BmiTest (+17 more)

### Community 65 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 66 - "analyze"
Cohesion: 0.13
Nodes (7): analyze(), by_turns(), _forget(), related(), _certify_one(), counted(), Violation

### Community 69 - "Aff"
Cohesion: 0.12
Nodes (15): Ctx<'a>, in_region(), Layout, Elem, Fields, ptr_slot(), Slot, None (+7 more)

### Community 70 - "_project"
Cohesion: 0.18
Nodes (6): _known(), _project(), bound(), end(), fix(), _solve()

### Community 74 - "execute"
Cohesion: 0.14
Nodes (15): execute(), f(), full(), halves(), J(), setv(), fma(), _Ins (+7 more)

### Community 78 - "lane_result"
Cohesion: 0.14
Nodes (12): bounds(), lane_add(), lane_const(), lane_or(), lane_result(), compare(), shifted(), lane_xor() (+4 more)

### Community 80 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.17
Nodes (11): name(), reaches(), Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License, Limits (+3 more)

### Community 82 - "heap.c"
Cohesion: 0.18
Nodes (4): Evidence, L(), first_bytes(), nth()

### Community 83 - "parse_aff"
Cohesion: 0.08
Nodes (10): _Any, divided(), parse_aff(), _parts(), Symbols, and_parity(), bit_flags(), bit_test() (+2 more)

### Community 84 - "execute"
Cohesion: 0.24
Nodes (10): one(), bits_of(), convert(), execute(), test(), f_of(), fop(), int_to_f32() (+2 more)

### Community 88 - "tails.c"
Cohesion: 0.36
Nodes (6): bad_evens(), bad_window(), evens(), gray(), minmax(), window()

## Knowledge Gaps
- **29 isolated node(s):** `Int`, `TooLong`, `T0`, `&'a Terms`, `Range` (+24 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 619 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **24 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `certify_all`, `__main__.py`, `_scrub`, `amax`, `_Relations`, `emu.py`, `analyzer.py`, `_analyze`, `semantics.py`, `merge`, `PtrTest`, `.test_condition_bytes_on_every_path`, `State`, `domain.py`, `test_mcv.py`, `GatherTest`, `_project`, `lane_result`, `parse_aff`?**
  _High betweenness centrality (0.086) - this node is a cross-community bridge._
- **Are the 13 inferred relationships involving `Aff` (e.g. with `Contract` and `_Relations`) actually correct?**
  _`Aff` has 13 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Int`, `TooLong`, `T0` to the rest of the system?**
  _29 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `certify_all` be split into smaller, more focused modules?**
  _Cohesion score 0.0859465737514518 - nodes in this community are weakly interconnected._
- **Why does `Evidence` connect `heap.c` to `mcv — certificate-based safety verification of x86-64 machine code`, `execute`?**
  _High betweenness centrality (0.062) - this node is a cross-community bridge._
- **Are the 40 inferred relationships involving `Int` (e.g. with `access()` and `align_stack()`) actually correct?**
  _`Int` has 40 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._