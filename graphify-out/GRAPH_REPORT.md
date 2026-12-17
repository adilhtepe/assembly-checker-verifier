# Graph Report - assembly-checker-verifier  (2026-12-17)

## Corpus Check
- 93 files · ~183,620 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 25 file(s) not represented in the graph (top: .s 21, (none) 3, .lean 1)
- WARNING: 25 of 118 files seen (21%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1844 nodes · 5631 edges · 94 communities (72 shown, 22 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 474 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `0ff1b265`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- load
- test
- HistoryTest
- domain.rs
- semantics.rs
- u64
- nest.c
- good.c
- x86.rs
- bad.c
- __main__.py
- Findings
- exact
- contract.rs
- narrow.c
- cold.c
- mcv
- fp.c
- X87Test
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
- _known
- rust_diff.py
- configs
- fnptr.c
- emu.py
- u64
- globals.c
- domain.py
- fields.c
- _analyze
- _project
- mutants
- steps
- steps
- switch.c
- step
- initial_state
- semantics.py
- Val
- leq
- elf.rs
- search.c
- emu_x87.py
- refine
- rel.c
- amax
- RustTest
- semantics.py
- test_fuzz.py
- Terms
- analyzer.py
- quotient
- main.rs
- verify_all
- Aff
- execute
- skipUnless
- iv
- decode
- execute
- _bound
- Contracts<'a>
- mcv — certificate-based safety verification of x86-64 machine code
- _defs
- heap.c
- Op
- MaskTest
- GatherTest
- .test_condition_bytes_on_every_path
- ea
- sse.py
- Key
- fmt_op
- Base

## God Nodes (most connected - your core abstractions)
1. `Aff` - 139 edges
2. `step()` - 69 edges
3. `certify_all()` - 65 edges
4. `step()` - 65 edges
5. `load()` - 62 edges
6. `build()` - 62 edges
7. `Val` - 59 edges
8. `exact()` - 54 edges
9. `State` - 53 edges
10. `configs()` - 52 edges

## Surprising Connections (you probably didn't know these)
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `_residue()`  [INFERRED]
  README.md → mcv/domain.py
- `Porting notes (Python mcv -> Rust)` --references--> `_known_residues()`  [INFERRED]
  rust/PORTING.md → mcv/domain.py
- `Evidence` --references--> `f()`  [INFERRED]
  README.md → tests/emu_avx.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (94 total, 22 thin omitted)

### Community 0 - "load"
Cohesion: 0.09
Nodes (5): verify_function(), ClampTest, load(), PtrTest, TamperTest

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 3 - "domain.rs"
Cohesion: 0.11
Nodes (46): add_fact(), add_term(), Aff, amax(), Builder, combine(), constrain_eq0(), constrain_le0() (+38 more)

### Community 4 - "semantics.rs"
Cohesion: 0.06
Nodes (56): ANY, assumed(), CALLEE_SAVED, CALLER_SAVED, data_ptr(), Flags, forgotten(), KEEPS_LANES (+48 more)

### Community 5 - "u64"
Cohesion: 0.18
Nodes (10): count_above(), horner(), ldmax(), ldscale(), ldsum(), mean(), narrow(), round_all() (+2 more)

### Community 6 - "nest.c"
Cohesion: 0.22
Nodes (9): Quick start, block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down() (+1 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.08
Nodes (30): AVX, COMPARES, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE (+22 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 10 - "__main__.py"
Cohesion: 0.10
Nodes (8): analyze(), by_turns(), _forget(), related(), _attempt(), _Attempts, _certify_one(), counted()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "exact"
Cohesion: 0.11
Nodes (16): const_of(), exact(), low_bits(), within(), alu(), and_symbolic(), arg_value(), bit_test() (+8 more)

### Community 13 - "contract.rs"
Cohesion: 0.13
Nodes (24): ARG_REGS, Callees<'a>, Contract, Contracts, digits(), keys_within(), load_types(), lookup() (+16 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 19 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 20 - "test_mcv.py"
Cohesion: 0.07
Nodes (13): avx_lines(), bmi_lines(), _canon_mem(), canon_mine(), canon_objdump(), DecoderTest, make_run(), new_obj() (+5 more)

### Community 21 - "certify_all"
Cohesion: 0.09
Nodes (4): certify_all(), build(), bad_elf(), GoodTest

### Community 22 - "Aff"
Cohesion: 0.09
Nodes (7): bound(), Aff, divided(), divisible(), dsym(), data_ptr(), quotients()

### Community 23 - "verifier.rs"
Cohesion: 0.12
Nodes (14): Callees, YMM, Inv, MAX_CASES, offset(), parse_aff(), region(), state_from_json() (+6 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "_Relations"
Cohesion: 0.06
Nodes (14): is_top(), loop_syms(), val_entails(), _exact(), GiveUp, NoName, relate(), refute() (+6 more)

### Community 27 - "decode"
Cohesion: 0.34
Nodes (11): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+3 more)

### Community 28 - "Contract"
Cohesion: 0.07
Nodes (7): Contract, Function, Image, load_types(), pointee(), Section, Type

### Community 30 - "rust_diff.py"
Cohesion: 0.07
Nodes (26): load_contracts(), load_elf(), _load(), main(), Porting notes (Python mcv -> Rust), have(), run(), elves() (+18 more)

### Community 31 - "configs"
Cohesion: 0.15
Nodes (3): configs(), related(), SoundnessTest

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "emu.py"
Cohesion: 0.07
Nodes (22): Ctx, Insn, _bind(), allowed(), contains(), _covers(), Cpu, _eval() (+14 more)

### Community 34 - "u64"
Cohesion: 0.13
Nodes (27): bad_digits(), bad_keep_pos(), bad_lower(), bad_merge(), bad_setbit(), bad_sift(), bad_xorkey(), bubble() (+19 more)

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "domain.py"
Cohesion: 0.06
Nodes (23): add_fact(), _Any, _combine(), constrain_mod(), constrain_ne0(), derived(), flat(), _known_residues() (+15 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "_analyze"
Cohesion: 0.18
Nodes (22): _accepted(), _aligns(), _analyze(), after(), around(), flows(), insn(), join_pins() (+14 more)

### Community 39 - "_project"
Cohesion: 0.16
Nodes (12): fixpoint(), lanes_at(), merge(), slots_at(), entering(), _join_lane(), _lanes(), _project() (+4 more)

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
Cohesion: 0.17
Nodes (49): amin(), rng(), top(), vadd(), vconst(), access(), align_stack(), bounds() (+41 more)

### Community 46 - "initial_state"
Cohesion: 0.21
Nodes (9): initial_state(), Violation, offset(), Reject, state_from_json(), symbols(), _verify(), flow() (+1 more)

### Community 47 - "semantics.py"
Cohesion: 0.10
Nodes (27): rng(), vadd(), vconst(), vscale(), align_stack(), do_call(), ea(), forget_mem() (+19 more)

### Community 48 - "Val"
Cohesion: 0.16
Nodes (37): const_of(), EnvData, Low, low_bits(), Int, Name, TooLong, Val (+29 more)

### Community 49 - "leq"
Cohesion: 0.09
Nodes (25): _lockstep(), _propose(), covers(), harvest(), holds(), known(), with_facts(), constrain_eq0() (+17 more)

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 52 - "search.c"
Cohesion: 0.16
Nodes (13): adler(), bad_digits32(), digits32(), histo(), bad_find4(), bad_last8(), eq4(), find1() (+5 more)

### Community 53 - "emu_x87.py"
Cohesion: 0.28
Nodes (3): execute(), _run(), _stub()

### Community 55 - "refine"
Cohesion: 0.11
Nodes (37): base_sym(), empty(), exact(), hi_le(), Interner, Interval, is_top(), iv() (+29 more)

### Community 56 - "rel.c"
Cohesion: 0.29
Nodes (6): copy_back(), interleave(), pack(), reverse(), spread(), zero_down()

### Community 57 - "amax"
Cohesion: 0.14
Nodes (15): _scrub(), fix(), amax(), amin(), access(), check_args(), granted(), hull() (+7 more)

### Community 59 - "semantics.py"
Cohesion: 0.06
Nodes (25): and_parity(), assumed(), bit_flags(), bounds(), flags_forget(), forget_lanes(), forgotten(), kept_flags() (+17 more)

### Community 60 - "test_fuzz.py"
Cohesion: 0.10
Nodes (17): fmt(), fmt_op(), reg_name(), AvxFuzzTest, gen_avx(), gen_avx_function(), gen_bmi(), gen_function() (+9 more)

### Community 61 - "Terms"
Cohesion: 0.23
Nodes (6): &'a Terms, Terms, Heap, T0, T1, T2

### Community 62 - "analyzer.py"
Cohesion: 0.15
Nodes (11): _bools(), _fewer(), join(), _join_env(), _le(), _least(), _pinned(), _same() (+3 more)

### Community 64 - "quotient"
Cohesion: 0.21
Nodes (10): _allowed(), refute(), _at(), _models(), _moved(), _pushed(), _refuted(), _repaired() (+2 more)

### Community 65 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 66 - "verify_all"
Cohesion: 0.06
Nodes (11): verify_all(), AvxTest, BitsTest, CallTest, ColdTest, DataTest, FieldTest, PairTest (+3 more)

### Community 69 - "Aff"
Cohesion: 0.15
Nodes (12): sym(), Ctx<'a>, Layout, Elem, Fields, ptr_slot(), Slot, None (+4 more)

### Community 70 - "execute"
Cohesion: 0.24
Nodes (10): one(), bits_of(), convert(), execute(), test(), f_of(), fop(), int_to_f32() (+2 more)

### Community 72 - "skipUnless"
Cohesion: 0.09
Nodes (6): AlignTest, BadTest, BmiTest, HalfTest, JobsTest, TableTest

### Community 74 - "iv"
Cohesion: 0.13
Nodes (13): _join_val(), base_sym(), iv(), iv_add(), iv_neg(), iv_scale(), meet_reg(), typed() (+5 more)

### Community 76 - "decode"
Cohesion: 0.25
Nodes (13): Dec, Dec<'a>, decode(), legacy_entry(), I, Res, sse_entry(), static_name() (+5 more)

### Community 78 - "execute"
Cohesion: 0.20
Nodes (10): execute(), f(), halves(), J(), fma(), _Ins, legacy(), join() (+2 more)

### Community 80 - "_bound"
Cohesion: 0.47
Nodes (4): _bases(), _bound(), le(), smaller()

### Community 82 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.17
Nodes (11): name(), reaches(), Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License, Limits (+3 more)

### Community 83 - "_defs"
Cohesion: 0.22
Nodes (5): certificate(), _defs(), _loopy(), state_to_json(), val_to_json()

### Community 84 - "heap.c"
Cohesion: 0.18
Nodes (4): Evidence, L(), first_bytes(), nth()

### Community 85 - "Op"
Cohesion: 0.27
Nodes (9): kind(), Op, H, M, R, X, Y, vreg() (+1 more)

### Community 88 - ".test_condition_bytes_on_every_path"
Cohesion: 0.53
Nodes (3): holds(), sym(), value()

### Community 89 - "ea"
Cohesion: 0.40
Nodes (5): full(), setv(), ea(), xget(), xset()

### Community 91 - "Key"
Cohesion: 0.50
Nodes (4): Key, Cong, Facts, Range

### Community 92 - "fmt_op"
Cohesion: 0.67
Nodes (4): address(), fmt_op(), reg_name(), sz()

### Community 93 - "Base"
Cohesion: 0.50
Nodes (4): Base, None, Reg, Rip

## Knowledge Gaps
- **29 isolated node(s):** `Callees<'a>`, `mcv`, `Bool`, `Float`, `Int` (+24 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 591 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **22 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `load`, `exact`, `test_mcv.py`, `_Relations`, `Contract`, `_known`, `emu.py`, `domain.py`, `_analyze`, `_project`, `initial_state`, `semantics.py`, `leq`, `amax`, `semantics.py`, `analyzer.py`, `quotient`, `verify_all`, `iv`, `_bound`, `MaskTest`, `GatherTest`, `.test_condition_bytes_on_every_path`?**
  _High betweenness centrality (0.075) - this node is a cross-community bridge._
- **Are the 9 inferred relationships involving `Aff` (e.g. with `Contract` and `_Relations`) actually correct?**
  _`Aff` has 9 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Callees<'a>`, `mcv`, `Bool` to the rest of the system?**
  _29 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `load` be split into smaller, more focused modules?**
  _Cohesion score 0.08819345661450925 - nodes in this community are weakly interconnected._
- **Why does `Evidence` connect `heap.c` to `mcv — certificate-based safety verification of x86-64 machine code`, `execute`?**
  _High betweenness centrality (0.066) - this node is a cross-community bridge._
- **Are the 40 inferred relationships involving `Int` (e.g. with `access()` and `align_stack()`) actually correct?**
  _`Int` has 40 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._