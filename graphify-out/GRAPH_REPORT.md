# Graph Report - assembly-checker-verifier  (2026-12-14)

## Corpus Check
- 85 files · ~141,721 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 22 file(s) not represented in the graph (top: .s 18, (none) 3, .lean 1)
- WARNING: 22 of 107 files seen (21%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1479 nodes · 4298 edges · 74 communities (55 shown, 19 thin omitted)
- Extraction: 92% EXTRACTED · 8% INFERRED · 0% AMBIGUOUS · INFERRED: 365 edges (avg confidence: 0.77)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `da83addc`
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
- domain.py
- leq
- build
- analyzer.py
- verifier.rs
- clamp.c
- proofs.yml
- execute
- decode
- Val
- execute
- refine
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- Op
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
- make_run
- FieldTest
- DecoderTest
- PairTest
- emu_x87.py
- RustTest
- _scrub
- emu.py
- Terms
- main.rs
- HistoryTest
- X87Test
- HalfTest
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
- `Evidence` --references--> `f()`  [INFERRED]
  README.md → tests/emu_avx.py
- `Formal proofs` --references--> `amax()`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `amin()`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py
- `The Rust verifier` --references--> `name()`  [INFERRED]
  README.md → mcv/contract.py

## Import Cycles
- None detected.

## Communities (74 total, 19 thin omitted)

### Community 0 - "contract.py"
Cohesion: 0.10
Nodes (8): Contract, Function, Image, load_contracts(), load_types(), pointee(), Section, Type

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "certify_all"
Cohesion: 0.10
Nodes (5): certify_all(), verify_function(), ClampTest, PtrTest, TamperTest

### Community 3 - "domain.rs"
Cohesion: 0.10
Nodes (56): add_fact(), add_term(), Aff, amax(), combine(), constrain_eq0(), constrain_le0(), constrain_mod() (+48 more)

### Community 4 - "semantics.rs"
Cohesion: 0.13
Nodes (53): Callees, amin(), rng(), top(), vscale(), access(), arg_value(), bool_fact() (+45 more)

### Community 5 - "u64"
Cohesion: 0.17
Nodes (18): count_above(), horner(), ldmax(), ldscale(), ldsum(), mean(), narrow(), round_all() (+10 more)

### Community 6 - "Aff"
Cohesion: 0.07
Nodes (12): known(), Aff, dsym(), _residue(), and_symbolic(), bit_test(), data_ptr(), hull() (+4 more)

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
Nodes (17): loop_syms(), parse_aff(), Symbols, val_from_json(), Ctx, entails(), initial_state(), State (+9 more)

### Community 19 - "domain.py"
Cohesion: 0.10
Nodes (21): state_to_json(), base_sym(), divisible(), exact(), hi_le(), is_top(), iv(), iv_add() (+13 more)

### Community 20 - "leq"
Cohesion: 0.08
Nodes (29): _propose(), covers(), harvest(), holds(), with_facts(), add_fact(), amax(), _combine() (+21 more)

### Community 21 - "build"
Cohesion: 0.10
Nodes (5): verify_all(), build(), bad_elf(), GoodTest, load()

### Community 22 - "analyzer.py"
Cohesion: 0.11
Nodes (19): merge(), _bases(), _bools(), _bound(), join(), _join_env(), _join_val(), _known() (+11 more)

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
Cohesion: 0.24
Nodes (10): one(), bits_of(), convert(), execute(), test(), f_of(), fop(), int_to_f32() (+2 more)

### Community 27 - "decode"
Cohesion: 0.23
Nodes (13): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+5 more)

### Community 28 - "Val"
Cohesion: 0.18
Nodes (29): const_of(), exact(), gcd(), vadd(), Val, vconst(), within(), zero() (+21 more)

### Community 29 - "execute"
Cohesion: 0.20
Nodes (10): execute(), f(), halves(), J(), fma(), _Ins, legacy(), join() (+2 more)

### Community 30 - "refine"
Cohesion: 0.29
Nodes (12): Interval, iv(), iv_add(), iv_neg(), iv_scale(), topi(), with_hi(), with_lo() (+4 more)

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

### Community 36 - "Op"
Cohesion: 0.21
Nodes (13): base_sym(), Reg, typed(), vsub(), Loc, Mem, None, Reg (+5 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 39 - "rust_diff.py"
Cohesion: 0.09
Nodes (18): strip(), Porting notes (Python mcv -> Rust), have(), run(), elves(), fuzz(), json_fuzz(), doc() (+10 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "test_fuzz.py"
Cohesion: 0.11
Nodes (17): fmt(), fmt_op(), reg_name(), AvxFuzzTest, gen_avx(), gen_avx_function(), gen_bmi(), gen_function() (+9 more)

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 45 - "Sym"
Cohesion: 0.08
Nodes (21): Interner, Low, low_bits(), Int, Name, TooLong, Sym, sym() (+13 more)

### Community 46 - "_analyze"
Cohesion: 0.22
Nodes (20): _accepted(), _analyze(), after(), around(), certificate(), fixpoint(), flows(), insn() (+12 more)

### Community 47 - "semantics.py"
Cohesion: 0.07
Nodes (45): amin(), const_of(), flat(), low_bits(), rng(), vconst(), vscale(), within() (+37 more)

### Community 48 - "__main__.py"
Cohesion: 0.13
Nodes (8): analyze(), load_elf(), _load(), main(), certify(), main(), rename(), fix()

### Community 49 - "execute"
Cohesion: 0.17
Nodes (13): Insn, full(), setv(), execute(), ea(), get(), put(), zs() (+5 more)

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 53 - "make_run"
Cohesion: 0.19
Nodes (4): run_concrete(), make_run(), new_obj(), parsed()

### Community 54 - "FieldTest"
Cohesion: 0.14
Nodes (3): FieldTest, ReloadTest, StringTest

### Community 55 - "DecoderTest"
Cohesion: 0.10
Nodes (9): avx_lines(), bmi_lines(), _canon_mem(), canon_mine(), canon_objdump(), DecoderTest, objdump(), sse_lines() (+1 more)

### Community 56 - "PairTest"
Cohesion: 0.07
Nodes (9): AvxTest, BadTest, BmiTest, CallTest, ColdTest, DataTest, PairTest, TableTest (+1 more)

### Community 57 - "emu_x87.py"
Cohesion: 0.28
Nodes (3): execute(), _run(), _stub()

### Community 59 - "_scrub"
Cohesion: 0.33
Nodes (4): _defs(), _loopy(), _scrub(), fix()

### Community 60 - "emu.py"
Cohesion: 0.14
Nodes (10): _bind(), allowed(), contains(), _covers(), Cpu, _eval(), Fault, run_checked() (+2 more)

### Community 61 - "Terms"
Cohesion: 0.16
Nodes (9): &'a Terms, Builder, merge(), Terms, Heap, T0, T1, T2 (+1 more)

### Community 62 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 74 - "rel.c"
Cohesion: 0.29
Nodes (6): copy_back(), interleave(), pack(), reverse(), spread(), zero_down()

## Knowledge Gaps
- **24 isolated node(s):** `None`, `Rip`, `R`, `M`, `Callees<'a>` (+19 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 474 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **19 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Evidence` connect `heap.c` to `mcv — certificate-based safety verification of x86-64 machine code`, `execute`?**
  _High betweenness centrality (0.064) - this node is a cross-community bridge._
- **Are the 26 inferred relationships involving `Int` (e.g. with `access()` and `bit_length()`) actually correct?**
  _`Int` has 26 INFERRED edges - model-reasoned connections that need verification._
- **What connects `None`, `Rip`, `R` to the rest of the system?**
  _24 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `contract.py` be split into smaller, more focused modules?**
  _Cohesion score 0.09523809523809523 - nodes in this community are weakly interconnected._
- **Why does `nth()` connect `heap.c` to `u64`?**
  _High betweenness centrality (0.063) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `step()` (e.g. with `amax()` and `amin()`) actually correct?**
  _`step()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._