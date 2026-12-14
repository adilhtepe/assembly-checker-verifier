# Graph Report - assembly-checker-verifier  (2026-12-14)

## Corpus Check
- 85 files · ~143,038 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 22 file(s) not represented in the graph (top: .s 18, (none) 3, .lean 1)
- WARNING: 22 of 107 files seen (21%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1481 nodes · 4312 edges · 74 communities (56 shown, 18 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 372 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `94c419c9`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- contract.py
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
- .test_congruences_survive_truncation
- leq
- build
- analyzer.py
- verifier.rs
- clamp.c
- proofs.yml
- execute
- decode
- EnvData
- analyze
- refine
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- amax
- fields.c
- Json
- rust_diff.py
- mutants
- test_fuzz.py
- steps
- steps
- switch.c
- Sym
- _analyze
- semantics.py
- __main__.py
- execute
- elf.rs
- sse.py
- run_concrete
- iv
- DecoderTest
- PairTest
- emu_x87.py
- RustTest
- .of
- emu.py
- Terms
- main.rs
- Par
- json_fuzz
- Contract
- rel.c
- Mem
- Contracts<'a>

## God Nodes (most connected - your core abstractions)
1. `Aff` - 83 edges
2. `step()` - 57 edges
3. `build()` - 55 edges
4. `load()` - 54 edges
5. `certify_all()` - 54 edges
6. `step()` - 53 edges
7. `Val` - 52 edges
8. `Sym` - 49 edges
9. `Aff` - 47 edges
10. `configs()` - 46 edges

## Surprising Connections (you probably didn't know these)
- `Porting notes (Python mcv -> Rust)` --references--> `entails()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `via_known()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `strip()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Formal proofs` --references--> `_residue()`  [INFERRED]
  README.md → mcv/domain.py

## Import Cycles
- None detected.

## Communities (74 total, 18 thin omitted)

### Community 0 - "contract.py"
Cohesion: 0.14
Nodes (3): Function, Image, Section

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "certify_all"
Cohesion: 0.10
Nodes (6): certify_all(), verify_function(), bad_elf(), ClampTest, mutate(), TamperTest

### Community 3 - "domain.rs"
Cohesion: 0.11
Nodes (46): add_fact(), add_term(), Aff, Builder, combine(), constrain_eq0(), constrain_mod(), constrain_ne0() (+38 more)

### Community 4 - "semantics.rs"
Cohesion: 0.12
Nodes (65): const_of(), exact(), rng(), top(), vadd(), Val, vconst(), vscale() (+57 more)

### Community 5 - "u64"
Cohesion: 0.17
Nodes (18): count_above(), horner(), ldmax(), ldscale(), ldsum(), mean(), narrow(), round_all() (+10 more)

### Community 6 - "Aff"
Cohesion: 0.12
Nodes (14): _scrub(), fix(), Aff, amax(), amin(), access(), hull(), bound() (+6 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.06
Nodes (58): AVX, COMPARES, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE (+50 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "contract.rs"
Cohesion: 0.13
Nodes (22): ARG_REGS, Callees<'a>, Contract, Contracts, digits(), keys_within(), load_types(), lookup() (+14 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "verifier.py"
Cohesion: 0.08
Nodes (17): loop_syms(), parse_aff(), Symbols, val_from_json(), bit_test(), Ctx, entails(), initial_state() (+9 more)

### Community 20 - "leq"
Cohesion: 0.07
Nodes (32): add_fact(), _Any, _combine(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), derived() (+24 more)

### Community 21 - "build"
Cohesion: 0.08
Nodes (4): verify_all(), build(), GoodTest, load()

### Community 22 - "analyzer.py"
Cohesion: 0.10
Nodes (18): certificate(), merge(), _bases(), _bools(), _bound(), _defs(), join(), _join_env() (+10 more)

### Community 23 - "verifier.rs"
Cohesion: 0.13
Nodes (12): Inv, MAX_CASES, offset(), parse_aff(), region(), state_from_json(), symbols(), val_from_json() (+4 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "execute"
Cohesion: 0.09
Nodes (28): Evidence, execute(), f(), full(), halves(), J(), L(), one() (+20 more)

### Community 27 - "decode"
Cohesion: 0.34
Nodes (10): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+2 more)

### Community 28 - "EnvData"
Cohesion: 0.47
Nodes (10): EnvData, within(), and_symbolic(), fit(), narrow(), num(), sext(), signed_ok() (+2 more)

### Community 29 - "analyze"
Cohesion: 0.16
Nodes (6): analyze(), run(), certify(), main(), rename(), fix()

### Community 30 - "refine"
Cohesion: 0.32
Nodes (13): empty(), Interval, iv(), iv_add(), iv_neg(), iv_scale(), topi(), with_hi() (+5 more)

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.12
Nodes (14): name(), reaches(), pointee(), Type, Assumptions (the trusted base beyond the code), Contracts, How it works, Layout (+6 more)

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "amax"
Cohesion: 0.22
Nodes (15): amax(), amin(), constrain_le0(), is_top(), srange(), val_entails(), entails(), hull() (+7 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 39 - "rust_diff.py"
Cohesion: 0.15
Nodes (15): load_contracts(), load_elf(), strip(), Porting notes (Python mcv -> Rust), elves(), fuzz(), main(), norm() (+7 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "test_fuzz.py"
Cohesion: 0.14
Nodes (12): reg_name(), gen_avx(), gen_avx_function(), gen_bmi(), gen_function(), branch(), gen_sse(), gen_x87_function() (+4 more)

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 45 - "Sym"
Cohesion: 0.07
Nodes (25): Callees, base_sym(), Interner, is_loop_sym(), Key, Cong, Facts, Range (+17 more)

### Community 46 - "_analyze"
Cohesion: 0.13
Nodes (26): _accepted(), _analyze(), after(), around(), fixpoint(), flows(), insn(), join_pins() (+18 more)

### Community 47 - "semantics.py"
Cohesion: 0.07
Nodes (46): base_sym(), const_of(), exact(), iv_add(), low_bits(), rng(), typed(), vadd() (+38 more)

### Community 48 - "__main__.py"
Cohesion: 0.17
Nodes (3): _load(), main(), fmt()

### Community 49 - "execute"
Cohesion: 0.24
Nodes (8): Insn, execute(), get(), put(), zs(), _mask(), _sign(), _sx()

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 53 - "run_concrete"
Cohesion: 0.11
Nodes (7): Fault, run_concrete(), HistoryTest, make_run(), new_obj(), parsed(), reaches()

### Community 54 - "iv"
Cohesion: 0.22
Nodes (11): settle(), _project(), bound(), end(), fix(), _solve(), iv(), iv_neg() (+3 more)

### Community 55 - "DecoderTest"
Cohesion: 0.11
Nodes (11): fmt_op(), have(), avx_lines(), bmi_lines(), _canon_mem(), canon_mine(), canon_objdump(), DecoderTest (+3 more)

### Community 56 - "PairTest"
Cohesion: 0.06
Nodes (12): AvxTest, BadTest, BitsTest, BmiTest, ColdTest, FieldTest, PairTest, ReloadTest (+4 more)

### Community 57 - "emu_x87.py"
Cohesion: 0.28
Nodes (3): execute(), _run(), _stub()

### Community 60 - "emu.py"
Cohesion: 0.13
Nodes (9): _bind(), allowed(), contains(), _covers(), Cpu, _eval(), run_checked(), SoundnessBug (+1 more)

### Community 61 - "Terms"
Cohesion: 0.19
Nodes (7): &'a Terms, Terms, Heap, T0, T1, T2, H

### Community 62 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 64 - "Par"
Cohesion: 0.33
Nodes (9): and_parity(), bit_flags(), bit_length(), bit_test(), Par, Bits, Bool, Mod (+1 more)

### Community 65 - "json_fuzz"
Cohesion: 0.40
Nodes (3): json_fuzz(), doc(), py_repr()

### Community 66 - "Contract"
Cohesion: 0.10
Nodes (6): Contract, load_types(), CallTest, DataTest, HalfTest, PtrTest

### Community 74 - "rel.c"
Cohesion: 0.29
Nodes (6): copy_back(), interleave(), pack(), reverse(), spread(), zero_down()

### Community 77 - "Mem"
Cohesion: 0.18
Nodes (4): Mem, AvxFuzzTest, run_avx_fuzz(), SemanticsFuzzTest

## Knowledge Gaps
- **24 isolated node(s):** `None`, `Reg`, `Sub`, `Bool`, `Stack` (+19 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 475 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **18 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Evidence` connect `execute` to `mcv — certificate-based safety verification of x86-64 machine code`?**
  _High betweenness centrality (0.063) - this node is a cross-community bridge._
- **Are the 26 inferred relationships involving `Int` (e.g. with `access()` and `bit_length()`) actually correct?**
  _`Int` has 26 INFERRED edges - model-reasoned connections that need verification._
- **What connects `None`, `Reg`, `Sub` to the rest of the system?**
  _24 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `contract.py` be split into smaller, more focused modules?**
  _Cohesion score 0.14285714285714285 - nodes in this community are weakly interconnected._
- **Why does `nth()` connect `execute` to `heap.c`, `u64`?**
  _High betweenness centrality (0.062) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `step()` (e.g. with `amax()` and `amin()`) actually correct?**
  _`step()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._