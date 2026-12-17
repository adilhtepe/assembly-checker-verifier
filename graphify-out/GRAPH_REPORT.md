# Graph Report - assembly-checker-verifier  (2026-12-17)

## Corpus Check
- 95 files · ~186,277 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 25 file(s) not represented in the graph (top: .s 21, (none) 3, .lean 1)
- WARNING: 25 of 120 files seen (21%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1875 nodes · 5692 edges · 72 communities (53 shown, 19 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 468 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `651d03c8`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- load
- test
- run_concrete
- domain.rs
- semantics.rs
- u64
- nest.c
- good.c
- x86.rs
- bad.c
- _Attempts
- Findings
- lane_result
- contract.rs
- narrow.c
- cold.c
- mcv
- __main__.py
- HistoryTest
- Json
- test_mcv.py
- certify_all
- Aff
- verifier.rs
- clamp.c
- proofs.yml
- _Relations
- decode
- Contract
- rust_diff.py
- configs
- fnptr.c
- emu.py
- u64
- globals.c
- amax
- fields.c
- analyzer.py
- mutants
- steps
- steps
- switch.c
- step
- parse_aff
- semantics.py
- Val
- elf.rs
- search.c
- emu_x87.py
- refine
- RustTest
- semantics.py
- test_fuzz.py
- Terms
- main.rs
- Aff
- Contracts<'a>
- execute
- tails.c
- sse.py
- GatherTest

## God Nodes (most connected - your core abstractions)
1. `Aff` - 134 edges
2. `step()` - 69 edges
3. `certify_all()` - 66 edges
4. `step()` - 65 edges
5. `load()` - 63 edges
6. `build()` - 63 edges
7. `Val` - 59 edges
8. `exact()` - 54 edges
9. `configs()` - 53 edges
10. `State` - 53 edges

## Surprising Connections (you probably didn't know these)
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `The Rust verifier` --references--> `name()`  [INFERRED]
  README.md → mcv/contract.py
- `Porting notes (Python mcv -> Rust)` --references--> `_known_residues()`  [INFERRED]
  rust/PORTING.md → mcv/domain.py
- `Porting notes (Python mcv -> Rust)` --references--> `via_known()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `entails()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (72 total, 19 thin omitted)

### Community 0 - "load"
Cohesion: 0.08
Nodes (8): certify_all(), verify_function(), bad_elf(), ClampTest, MaskTest, mutate(), PtrTest, TamperTest

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "run_concrete"
Cohesion: 0.09
Nodes (9): analyze(), _forget(), _certify_one(), run_concrete(), HalfTest, make_run(), new_obj(), parsed() (+1 more)

### Community 3 - "domain.rs"
Cohesion: 0.09
Nodes (64): add_fact(), add_term(), Aff, Builder, combine(), constrain_eq0(), constrain_le0(), constrain_mod() (+56 more)

### Community 4 - "semantics.rs"
Cohesion: 0.07
Nodes (55): ANY, assumed(), bool_fact(), CALLEE_SAVED, CALLER_SAVED, Flags, forgotten(), KEEPS_LANES (+47 more)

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
Nodes (56): AVX, COMPARES, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE (+48 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "lane_result"
Cohesion: 0.18
Nodes (11): lane_add(), lane_const(), lane_of(), lane_or(), lane_result(), compare(), shifted(), lane_xor() (+3 more)

### Community 13 - "contract.rs"
Cohesion: 0.13
Nodes (23): ARG_REGS, Callees<'a>, Contract, Contracts, digits(), keys_within(), load_types(), lookup() (+15 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "__main__.py"
Cohesion: 0.10
Nodes (11): Violation, offset(), Reject, state_from_json(), symbols(), _verify(), flow(), _walk() (+3 more)

### Community 19 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 20 - "test_mcv.py"
Cohesion: 0.04
Nodes (25): have(), AlignTest, avx_lines(), AvxTest, BadTest, BitsTest, bmi_lines(), BmiTest (+17 more)

### Community 21 - "certify_all"
Cohesion: 0.07
Nodes (4): verify_all(), build(), GoodTest, load()

### Community 22 - "Aff"
Cohesion: 0.05
Nodes (13): _lockstep(), _propose(), covers(), harvest(), holds(), known(), with_facts(), Aff (+5 more)

### Community 23 - "verifier.rs"
Cohesion: 0.13
Nodes (13): YMM, Inv, MAX_CASES, offset(), parse_aff(), region(), state_from_json(), symbols() (+5 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "_Relations"
Cohesion: 0.08
Nodes (10): related(), alive_before(), GiveUp, relate(), refute(), _Relations, with_rest(), at() (+2 more)

### Community 27 - "decode"
Cohesion: 0.34
Nodes (11): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+3 more)

### Community 28 - "Contract"
Cohesion: 0.06
Nodes (13): Contract, name(), reaches(), Function, Image, load_types(), pointee(), Section (+5 more)

### Community 30 - "rust_diff.py"
Cohesion: 0.07
Nodes (24): load_contracts(), load_elf(), _load(), main(), Porting notes (Python mcv -> Rust), run(), elves(), fuzz() (+16 more)

### Community 31 - "configs"
Cohesion: 0.15
Nodes (3): configs(), related(), SoundnessTest

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "emu.py"
Cohesion: 0.08
Nodes (20): Ctx, _bind(), allowed(), contains(), _covers(), Cpu, _eval(), execute() (+12 more)

### Community 34 - "u64"
Cohesion: 0.12
Nodes (28): bad_digits(), bad_keep_pos(), bad_lower(), bad_merge(), bad_partition(), bad_setbit(), bad_sift(), bad_xorkey() (+20 more)

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "amax"
Cohesion: 0.05
Nodes (40): _allowed(), refute(), _at(), _bases(), _bound(), le(), smaller(), _join_env() (+32 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "analyzer.py"
Cohesion: 0.05
Nodes (58): _accepted(), _aligns(), _analyze(), after(), around(), certificate(), fixpoint(), lanes_at() (+50 more)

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
Cohesion: 0.16
Nodes (51): rng(), top(), vadd(), vconst(), vscale(), access(), align_stack(), arg_value() (+43 more)

### Community 46 - "parse_aff"
Cohesion: 0.07
Nodes (15): divisible(), hi_le(), is_top(), iv_entails(), leq(), lo_ge(), parse_aff(), Symbols (+7 more)

### Community 47 - "semantics.py"
Cohesion: 0.05
Nodes (50): base_sym(), const_of(), exact(), flat(), low_bits(), rng(), vadd(), vconst() (+42 more)

### Community 48 - "Val"
Cohesion: 0.13
Nodes (44): amax(), amin(), const_of(), EnvData, exact(), is_top(), Val, val_entails() (+36 more)

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 52 - "search.c"
Cohesion: 0.15
Nodes (13): adler(), bad_digits32(), digits32(), histo(), bad_find4(), bad_last8(), eq4(), find1() (+5 more)

### Community 53 - "emu_x87.py"
Cohesion: 0.28
Nodes (3): execute(), _run(), _stub()

### Community 55 - "refine"
Cohesion: 0.16
Nodes (25): base_sym(), empty(), Interval, iv(), iv_add(), iv_neg(), iv_scale(), Reg (+17 more)

### Community 59 - "semantics.py"
Cohesion: 0.06
Nodes (38): _Any, constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), empty(), iv(), iv_add() (+30 more)

### Community 60 - "test_fuzz.py"
Cohesion: 0.10
Nodes (15): reg_name(), AvxFuzzTest, gen_avx(), gen_avx_function(), gen_bmi(), gen_function(), branch(), gen_sse() (+7 more)

### Community 61 - "Terms"
Cohesion: 0.19
Nodes (7): &'a Terms, Terms, Heap, T0, T1, T2, H

### Community 65 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 69 - "Aff"
Cohesion: 0.22
Nodes (7): Callees, Ctx<'a>, Layout, Elem, Fields, type_tables(), TypeTables

### Community 84 - "execute"
Cohesion: 0.06
Nodes (37): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, License, Limits, mcv — certificate-based safety verification of x86-64 machine code (+29 more)

### Community 88 - "tails.c"
Cohesion: 0.36
Nodes (6): bad_evens(), bad_window(), evens(), gray(), minmax(), window()

### Community 91 - "GatherTest"
Cohesion: 0.12
Nodes (6): bounds(), settle(), small_result(), GatherTest, X87Test, run()

## Knowledge Gaps
- **29 isolated node(s):** `Callees<'a>`, `mcv`, `Bool`, `Float`, `Int` (+24 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 602 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **19 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `emu.py`, `amax`, `analyzer.py`, `GatherTest`, `lane_result`, `parse_aff`, `semantics.py`, `test_mcv.py`, `_Relations`, `semantics.py`, `Contract`?**
  _High betweenness centrality (0.075) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `Aff` (e.g. with `Contract` and `Formal proofs`) actually correct?**
  _`Aff` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Callees<'a>`, `mcv`, `Bool` to the rest of the system?**
  _29 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `load` be split into smaller, more focused modules?**
  _Cohesion score 0.07678075855689177 - nodes in this community are weakly interconnected._
- **Why does `nth()` connect `execute` to `u64`?**
  _High betweenness centrality (0.051) - this node is a cross-community bridge._
- **Are the 40 inferred relationships involving `Int` (e.g. with `access()` and `align_stack()`) actually correct?**
  _`Int` has 40 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._