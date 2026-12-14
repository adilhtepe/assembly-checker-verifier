# Graph Report - assembly-checker-verifier  (2026-12-14)

## Corpus Check
- 78 files · ~114,886 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 19 file(s) not represented in the graph (top: .s 15, (none) 3, .lean 1)

## Summary
- 1356 nodes · 4002 edges · 64 communities (50 shown, 14 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 352 edges (avg confidence: 0.76)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `2a6e0bf1`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- skipUnless
- test
- emu.py
- domain.rs
- semantics.rs
- u64
- test_mcv.py
- good.c
- x86.rs
- bad.c
- Findings
- EnvData
- contract.rs
- narrow.c
- cold.c
- mcv
- fp.c
- Aff
- leq
- domain.py
- build
- Function
- subprocess
- clamp.c
- proofs.yml
- verifier.py
- decode
- _propose
- amax
- Terms
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- _analyze
- fields.c
- Val
- rust_diff.py
- mutants
- test_fuzz.py
- steps
- steps
- analyze
- verifier.rs
- contract.py
- semantics.py
- make_run
- Json
- elf.rs
- sym
- HistoryTest
- Par
- parse
- refine
- RustTest
- sse.py
- certify_all

## God Nodes (most connected - your core abstractions)
1. `Aff` - 84 edges
2. `step()` - 55 edges
3. `step()` - 52 edges
4. `Val` - 52 edges
5. `build()` - 51 edges
6. `load()` - 50 edges
7. `certify_all()` - 50 edges
8. `Sym` - 49 edges
9. `Aff` - 47 edges
10. `configs()` - 43 edges

## Surprising Connections (you probably didn't know these)
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `_residue()`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py
- `The Rust verifier` --references--> `name()`  [INFERRED]
  README.md → mcv/contract.py
- `Porting notes (Python mcv -> Rust)` --references--> `_known_residues()`  [INFERRED]
  rust/PORTING.md → mcv/domain.py

## Import Cycles
- None detected.

## Communities (64 total, 14 thin omitted)

### Community 0 - "skipUnless"
Cohesion: 0.12
Nodes (4): BadTest, DataTest, TableTest, VecTest

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "emu.py"
Cohesion: 0.06
Nodes (32): _bind(), contains(), _covers(), Cpu, _eval(), execute(), ea(), get() (+24 more)

### Community 3 - "domain.rs"
Cohesion: 0.09
Nodes (50): add_fact(), add_term(), Aff, Builder, combine(), constrain_eq0(), constrain_mod(), constrain_ne0() (+42 more)

### Community 4 - "semantics.rs"
Cohesion: 0.09
Nodes (50): access(), arg_value(), bool_fact(), CALLEE_SAVED, CALLER_SAVED, check_args(), check_ret(), Ctx (+42 more)

### Community 5 - "u64"
Cohesion: 0.16
Nodes (16): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+8 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.07
Nodes (10): have(), BitsTest, CallTest, _canon_mem(), canon_objdump(), ColdTest, FieldTest, PairTest (+2 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.07
Nodes (36): COMPARES, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE, ALU, Base (+28 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "EnvData"
Cohesion: 0.23
Nodes (20): amax(), amin(), constrain_le0(), empty(), EnvData, hi_le(), is_top(), iv_entails() (+12 more)

### Community 13 - "contract.rs"
Cohesion: 0.16
Nodes (21): ARG_REGS, Contract, digits(), keys_within(), load_contracts(), load_types(), lookup(), MAX_DEPTH (+13 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "Aff"
Cohesion: 0.09
Nodes (6): Aff, divisible(), dsym(), parse_aff(), and_symbolic(), span()

### Community 19 - "leq"
Cohesion: 0.07
Nodes (24): bound(), with_facts(), add_fact(), _combine(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0() (+16 more)

### Community 20 - "domain.py"
Cohesion: 0.09
Nodes (22): state_to_json(), _Any, base_sym(), exact(), hi_le(), is_top(), iv(), iv_add() (+14 more)

### Community 21 - "build"
Cohesion: 0.10
Nodes (4): verify_all(), build(), bad_elf(), GoodTest

### Community 23 - "subprocess"
Cohesion: 0.13
Nodes (8): load_elf(), _load(), main(), run(), certify(), main(), rename(), fix()

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "verifier.py"
Cohesion: 0.11
Nodes (12): loop_syms(), Symbols, Ctx, entails(), Violation, offset(), Reject, state_from_json() (+4 more)

### Community 27 - "decode"
Cohesion: 0.12
Nodes (12): decode(), imm(), modrm(), R(), sse(), u8(), fmt_op(), Unsupported (+4 more)

### Community 28 - "_propose"
Cohesion: 0.21
Nodes (8): _defs(), _loopy(), _propose(), covers(), harvest(), holds(), known(), _instantiate()

### Community 29 - "amax"
Cohesion: 0.14
Nodes (15): _scrub(), fix(), amax(), amin(), empty(), _slack(), access(), granted() (+7 more)

### Community 30 - "Terms"
Cohesion: 0.19
Nodes (7): &'a Terms, Terms, Heap, T0, T1, T2, H

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.15
Nodes (12): name(), reaches(), Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License, Limits (+4 more)

### Community 34 - "heap.c"
Cohesion: 0.20
Nodes (3): Evidence, first_bytes(), nth()

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "_analyze"
Cohesion: 0.08
Nodes (40): _accepted(), _analyze(), after(), around(), certificate(), fixpoint(), merge(), flows() (+32 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "Val"
Cohesion: 0.28
Nodes (29): const_of(), exact(), rng(), top(), vadd(), Val, vconst(), vscale() (+21 more)

### Community 39 - "rust_diff.py"
Cohesion: 0.13
Nodes (17): strip(), fmt(), Porting notes (Python mcv -> Rust), elves(), fuzz(), json_fuzz(), doc(), main() (+9 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "test_fuzz.py"
Cohesion: 0.19
Nodes (7): reg_name(), gen_function(), branch(), gen_sse(), pick(), R(), SemanticsFuzzTest

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 45 - "verifier.rs"
Cohesion: 0.15
Nodes (12): Inv, MAX_CASES, offset(), parse_aff(), region(), state_from_json(), symbols(), val_from_json() (+4 more)

### Community 46 - "contract.py"
Cohesion: 0.15
Nodes (6): Contract, load_contracts(), load_types(), pointee(), Section, Type

### Community 47 - "semantics.py"
Cohesion: 0.07
Nodes (40): const_of(), flat(), low_bits(), rng(), vconst(), vscale(), within(), alu() (+32 more)

### Community 48 - "make_run"
Cohesion: 0.16
Nodes (5): run_concrete(), make_run(), new_obj(), parsed(), reaches()

### Community 49 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 51 - "elf.rs"
Cohesion: 0.17
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 52 - "sym"
Cohesion: 0.18
Nodes (16): base_sym(), meet_reg(), Reg, sym(), typed(), Loc, Mem, None (+8 more)

### Community 55 - "Par"
Cohesion: 0.33
Nodes (9): and_parity(), bit_flags(), bit_length(), bit_test(), Par, Bits, Bool, Mod (+1 more)

### Community 56 - "parse"
Cohesion: 0.39
Nodes (7): bench(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 57 - "refine"
Cohesion: 0.38
Nodes (9): Interval, iv(), iv_add(), iv_neg(), iv_scale(), topi(), with_hi(), with_lo() (+1 more)

### Community 60 - "certify_all"
Cohesion: 0.11
Nodes (7): certify_all(), verify_function(), ClampTest, load(), mutate(), PtrTest, TamperTest

## Knowledge Gaps
- **23 isolated node(s):** `mcv`, `Facts`, `Range`, `Int`, `TooLong` (+18 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 438 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **14 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `mcv — certificate-based safety verification of x86-64 machine code` connect `mcv — certificate-based safety verification of x86-64 machine code` to `heap.c`, `amax`?**
  _High betweenness centrality (0.086) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `Aff` (e.g. with `Contract` and `Formal proofs`) actually correct?**
  _`Aff` has 2 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv`, `Facts`, `Range` to the rest of the system?**
  _23 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `skipUnless` be split into smaller, more focused modules?**
  _Cohesion score 0.125 - nodes in this community are weakly interconnected._
- **Why does `Formal proofs` connect `amax` to `mcv — certificate-based safety verification of x86-64 machine code`, `Aff`, `leq`, `semantics.py`?**
  _High betweenness centrality (0.085) - this node is a cross-community bridge._
- **Are the 26 inferred relationships involving `Int` (e.g. with `access()` and `bit_length()`) actually correct?**
  _`Int` has 26 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._