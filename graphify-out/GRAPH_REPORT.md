# Graph Report - assembly-checker-verifier  (2026-12-14)

## Corpus Check
- 78 files · ~116,914 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 19 file(s) not represented in the graph (top: .s 15, (none) 3, .lean 1)

## Summary
- 1368 nodes · 4026 edges · 50 communities (35 shown, 15 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 363 edges (avg confidence: 0.75)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ca33ae9c`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- test_mcv.py
- test
- emu.py
- domain.rs
- semantics.rs
- u64
- good.c
- x86.rs
- bad.c
- Findings
- contract.rs
- narrow.c
- cold.c
- mcv
- fp.c
- Aff
- domain.py
- analyzer.py
- build
- Function
- clamp.c
- proofs.yml
- exact
- decode
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- _analyze
- fields.c
- rust_diff.py
- mutants
- test_fuzz.py
- steps
- steps
- analyze
- .__init__
- semantics.py
- elf.rs
- RustTest

## God Nodes (most connected - your core abstractions)
1. `Aff` - 83 edges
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
- `Porting notes (Python mcv -> Rust)` --references--> `entails()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `via_known()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Porting notes (Python mcv -> Rust)` --references--> `strip()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `_residue()`  [INFERRED]
  README.md → mcv/domain.py

## Import Cycles
- None detected.

## Communities (50 total, 15 thin omitted)

### Community 0 - "test_mcv.py"
Cohesion: 0.05
Nodes (25): Contract, load_contracts(), load_types(), Type, Fault, run_concrete(), BadTest, BitsTest (+17 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "emu.py"
Cohesion: 0.05
Nodes (35): _add(), _arith(), _bind(), contains(), _covers(), Cpu, _eval(), execute() (+27 more)

### Community 3 - "domain.rs"
Cohesion: 0.06
Nodes (86): &'a Terms, add_fact(), add_term(), Aff, amax(), Builder, combine(), constrain_eq0() (+78 more)

### Community 4 - "semantics.rs"
Cohesion: 0.05
Nodes (119): Callees, amin(), base_sym(), const_of(), exact(), meet_reg(), Reg, rng() (+111 more)

### Community 5 - "u64"
Cohesion: 0.16
Nodes (16): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+8 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.07
Nodes (34): COMPARES, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE, ALU, Base (+26 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "contract.rs"
Cohesion: 0.06
Nodes (42): ARG_REGS, Callees<'a>, Contract, Contracts, Contracts<'a>, digits(), keys_within(), load_types() (+34 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "Aff"
Cohesion: 0.09
Nodes (7): Aff, dsym(), flat(), low_bits(), data_ptr(), scaled(), span()

### Community 19 - "domain.py"
Cohesion: 0.07
Nodes (33): with_facts(), base_sym(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), divisible(), hi_le() (+25 more)

### Community 20 - "analyzer.py"
Cohesion: 0.07
Nodes (30): merge(), settle(), _bases(), _bools(), _bound(), join(), _join_env(), _join_val() (+22 more)

### Community 21 - "build"
Cohesion: 0.05
Nodes (9): certify_all(), verify_all(), verify_function(), build(), bad_elf(), ClampTest, GoodTest, load() (+1 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "exact"
Cohesion: 0.08
Nodes (17): exact(), loop_syms(), parse_aff(), Symbols, val_from_json(), Ctx, entails(), initial_state() (+9 more)

### Community 27 - "decode"
Cohesion: 0.13
Nodes (12): decode(), imm(), modrm(), R(), sse(), u8(), Unsupported, canon_mine() (+4 more)

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.20
Nodes (9): Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License, Limits, mcv — certificate-based safety verification of x86-64 machine code, Quick start (+1 more)

### Community 34 - "heap.c"
Cohesion: 0.20
Nodes (3): Evidence, first_bytes(), nth()

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 36 - "_analyze"
Cohesion: 0.09
Nodes (31): _accepted(), _analyze(), after(), around(), certificate(), fixpoint(), flows(), insn() (+23 more)

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 39 - "rust_diff.py"
Cohesion: 0.06
Nodes (27): load_elf(), Section, _load(), main(), strip(), fmt(), Porting notes (Python mcv -> Rust), run() (+19 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "test_fuzz.py"
Cohesion: 0.14
Nodes (8): fmt_op(), Insn, reg_name(), have(), gen_function(), branch(), gen_sse(), R()

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 46 - ".__init__"
Cohesion: 0.33
Nodes (4): name(), reaches(), pointee(), The Rust verifier

### Community 47 - "semantics.py"
Cohesion: 0.07
Nodes (48): amax(), amin(), const_of(), empty(), rng(), vconst(), within(), access() (+40 more)

### Community 51 - "elf.rs"
Cohesion: 0.21
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

## Knowledge Gaps
- **24 isolated node(s):** `None`, `Reg`, `Sub`, `Bool`, `Stack` (+19 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 444 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **15 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Formal proofs` connect `semantics.py` to `mcv — certificate-based safety verification of x86-64 machine code`, `Aff`, `analyzer.py`?**
  _High betweenness centrality (0.066) - this node is a cross-community bridge._
- **Are the 26 inferred relationships involving `Int` (e.g. with `access()` and `bit_length()`) actually correct?**
  _`Int` has 26 INFERRED edges - model-reasoned connections that need verification._
- **What connects `None`, `Reg`, `Sub` to the rest of the system?**
  _24 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test_mcv.py` be split into smaller, more focused modules?**
  _Cohesion score 0.05480769230769231 - nodes in this community are weakly interconnected._
- **Why does `mcv — certificate-based safety verification of x86-64 machine code` connect `mcv — certificate-based safety verification of x86-64 machine code` to `heap.c`, `.__init__`, `semantics.py`?**
  _High betweenness centrality (0.063) - this node is a cross-community bridge._
- **Are the 17 inferred relationships involving `step()` (e.g. with `amax()` and `amin()`) actually correct?**
  _`step()` has 17 INFERRED edges - model-reasoned connections that need verification._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._