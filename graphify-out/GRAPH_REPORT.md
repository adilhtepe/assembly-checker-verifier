# Graph Report - assembly-checker-verifier  (2026-12-14)

## Corpus Check
- 61 files · ~73,982 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 17 file(s) not represented in the graph (top: .s 13, (none) 3, .lean 1)

## Summary
- 852 nodes · 2194 edges · 52 communities (41 shown, 11 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 32 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `ae988eca`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test
- emu.py
- semantics.py
- _analyze
- u64
- build
- good.c
- Function
- bad.c
- divisible
- Findings
- derived
- test_fuzz.py
- narrow.c
- cold.c
- mcv
- fp.c
- Aff
- domain.py
- analyzer.py
- load
- contract.py
- load
- clamp.c
- proofs.yml
- make_run
- decode
- test_mcv.py
- switch.c
- verifier.py
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- fields.c
- amax
- mutants
- __main__.py
- Mem
- steps
- fit
- leq
- common.py
- semantics.py
- loop_syms
- _solve
- state_to_json

## God Nodes (most connected - your core abstractions)
1. `Aff` - 81 edges
2. `step()` - 50 edges
3. `load()` - 46 edges
4. `build()` - 44 edges
5. `certify_all()` - 42 edges
6. `leq()` - 39 edges
7. `configs()` - 38 edges
8. `exact()` - 34 edges
9. `amax()` - 34 edges
10. `verify_all()` - 33 edges

## Surprising Connections (you probably didn't know these)
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `_residue()`  [INFERRED]
  README.md → mcv/domain.py
- `Formal proofs` --references--> `fit()`  [INFERRED]
  README.md → mcv/semantics.py
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `Formal proofs` --references--> `amax()`  [INFERRED]
  README.md → mcv/domain.py

## Import Cycles
- None detected.

## Communities (52 total, 11 thin omitted)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "emu.py"
Cohesion: 0.06
Nodes (32): _add(), _arith(), _bind(), contains(), _covers(), _eval(), execute(), ea() (+24 more)

### Community 3 - "semantics.py"
Cohesion: 0.14
Nodes (15): constrain_mod(), constrain_ne0(), empty(), _set_range(), tighter_hi(), tighter_lo(), with_hi(), with_lo() (+7 more)

### Community 4 - "_analyze"
Cohesion: 0.23
Nodes (18): _accepted(), _analyze(), around(), certificate(), fixpoint(), flows(), insn(), join_pins() (+10 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "build"
Cohesion: 0.11
Nodes (5): verify_function(), bad_elf(), HistoryTest, mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 10 - "divisible"
Cohesion: 0.15
Nodes (9): const_of(), divisible(), hi_le(), is_top(), iv_entails(), lo_ge(), val_entails(), alu() (+1 more)

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "derived"
Cohesion: 0.12
Nodes (14): _project(), bound(), add_fact(), _Any, _combine(), constrain_eq0(), constrain_le0(), derived() (+6 more)

### Community 13 - "test_fuzz.py"
Cohesion: 0.26
Nodes (6): fmt_op(), reg_name(), gen_function(), branch(), gen_sse(), R()

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "Aff"
Cohesion: 0.09
Nodes (5): Aff, dsym(), bit_test(), scaled(), DomainTest

### Community 19 - "domain.py"
Cohesion: 0.14
Nodes (15): base_sym(), exact(), iv(), iv_add(), iv_neg(), iv_scale(), parse_aff(), typed() (+7 more)

### Community 20 - "analyzer.py"
Cohesion: 0.17
Nodes (12): merge(), _bools(), _bound(), join(), _join_env(), _join_val(), _known(), _pinned() (+4 more)

### Community 21 - "load"
Cohesion: 0.09
Nodes (3): certify_all(), verify_all(), GoodTest

### Community 22 - "contract.py"
Cohesion: 0.15
Nodes (9): Contract, name(), reaches(), load_contracts(), load_types(), pointee(), Type, CallTest (+1 more)

### Community 23 - "load"
Cohesion: 0.16
Nodes (3): build(), load(), ReloadTest

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "make_run"
Cohesion: 0.19
Nodes (4): run_concrete(), make_run(), new_obj(), parsed()

### Community 27 - "decode"
Cohesion: 0.12
Nodes (13): decode(), imm(), modrm(), R(), sse(), u8(), Insn, Unsupported (+5 more)

### Community 28 - "test_mcv.py"
Cohesion: 0.12
Nodes (10): BadTest, _canon_mem(), canon_objdump(), ClampTest, ColdTest, DataTest, FieldTest, PairTest (+2 more)

### Community 30 - "verifier.py"
Cohesion: 0.12
Nodes (9): Symbols, Ctx, entails(), Violation, Reject, state_from_json(), symbols(), _verify() (+1 more)

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.22
Nodes (8): Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License, mcv — certificate-based safety verification of x86-64 machine code, Quick start, What is proved

### Community 34 - "heap.c"
Cohesion: 0.20
Nodes (3): Evidence, first_bytes(), nth()

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 37 - "fields.c"
Cohesion: 0.18
Nodes (6): Limits, psum(), vget(), vlast(), vsum(), vtwice()

### Community 39 - "amax"
Cohesion: 0.15
Nodes (15): fix(), amax(), amin(), _slack(), access(), granted(), hull(), bound() (+7 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "__main__.py"
Cohesion: 0.18
Nodes (5): load_elf(), Section, _load(), main(), fmt()

### Community 42 - "Mem"
Cohesion: 0.21
Nodes (4): Cpu, Mem, pick(), SemanticsFuzzTest

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 44 - "fit"
Cohesion: 0.18
Nodes (9): flat(), low_bits(), rng(), arg_value(), fit(), sext(), sse_step(), via_known() (+1 more)

### Community 45 - "leq"
Cohesion: 0.17
Nodes (8): _propose(), covers(), harvest(), holds(), known(), with_facts(), leq(), _instantiate()

### Community 47 - "semantics.py"
Cohesion: 0.11
Nodes (19): within(), check_args(), check_ret(), do_call(), forget_mem(), indirect_callee(), mkey(), narrow() (+11 more)

### Community 48 - "loop_syms"
Cohesion: 0.32
Nodes (4): _defs(), _loopy(), _scrub(), loop_syms()

### Community 49 - "_solve"
Cohesion: 0.40
Nodes (3): end(), fix(), _solve()

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 323 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **11 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `mcv — certificate-based safety verification of x86-64 machine code` connect `mcv — certificate-based safety verification of x86-64 machine code` to `heap.c`, `fields.c`, `amax`?**
  _High betweenness centrality (0.145) - this node is a cross-community bridge._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `Formal proofs` connect `amax` to `mcv — certificate-based safety verification of x86-64 machine code`, `Aff`, `derived`, `fit`?**
  _High betweenness centrality (0.144) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06497175141242938 - nodes in this community are weakly interconnected._
- **Why does `Aff` connect `Aff` to `emu.py`, `semantics.py`, `_analyze`, `amax`, `divisible`, `derived`, `leq`, `fit`, `semantics.py`, `loop_syms`, `_solve`, `domain.py`, `analyzer.py`, `contract.py`, `test_mcv.py`, `verifier.py`?**
  _High betweenness centrality (0.136) - this node is a cross-community bridge._
- **Should `semantics.py` be split into smaller, more focused modules?**
  _Cohesion score 0.14492753623188406 - nodes in this community are weakly interconnected._