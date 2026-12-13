# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 48 files · ~65,236 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: .s 9, (none) 2)

## Summary
- 707 nodes · 1949 edges · 39 communities (30 shown, 9 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 28 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `220c55ef`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test
- execute
- emu.py
- amax
- u64
- certify_all
- good.c
- leq
- bad.c
- Findings
- exact
- step
- narrow.c
- semantics.py
- mcv
- fp.c
- Aff
- analyzer.py
- State
- load
- decode
- common.py
- parse_aff
- _analyze
- make_run
- iv
- skipUnless
- switch.c
- domain.py
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- _propose

## God Nodes (most connected - your core abstractions)
1. `Aff` - 84 edges
2. `step()` - 47 edges
3. `leq()` - 39 edges
4. `load()` - 36 edges
5. `build()` - 33 edges
6. `exact()` - 32 edges
7. `certify_all()` - 32 edges
8. `amax()` - 31 edges
9. `_analyze()` - 30 edges
10. `configs()` - 29 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `symbolic()` --indirect_call--> `st()`  [INFERRED]
  mcv/analyzer.py → tests/test_mcv.py
- `load()` --calls--> `load_contracts()`  [EXTRACTED]
  tests/test_mcv.py → mcv/contract.py
- `load()` --calls--> `load_elf()`  [EXTRACTED]
  tests/test_mcv.py → mcv/contract.py
- `parsed()` --calls--> `Ctx`  [EXTRACTED]
  tests/test_mcv.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (39 total, 9 thin omitted)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "execute"
Cohesion: 0.17
Nodes (14): bits_of(), convert(), execute(), test(), xget(), xset(), f_of(), fop() (+6 more)

### Community 3 - "emu.py"
Cohesion: 0.06
Nodes (28): _add(), _arith(), reg_name(), _bind(), contains(), _covers(), Cpu, _eval() (+20 more)

### Community 4 - "amax"
Cohesion: 0.20
Nodes (12): _join_env(), amax(), amin(), access(), hull(), bound(), load(), points_to() (+4 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "certify_all"
Cohesion: 0.16
Nodes (4): verify_function(), bad_elf(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "leq"
Cohesion: 0.16
Nodes (7): divisible(), flat(), hi_le(), iv_entails(), leq(), lo_ge(), granted()

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "exact"
Cohesion: 0.09
Nodes (14): exact(), iv_neg(), iv_scale(), low_bits(), Symbols, val_entails(), vconst(), vscale() (+6 more)

### Community 13 - "step"
Cohesion: 0.16
Nodes (18): rng(), within(), alu(), arg_value(), check_args(), check_ret(), do_call(), fit() (+10 more)

### Community 15 - "semantics.py"
Cohesion: 0.11
Nodes (19): const_of(), empty(), tighter_hi(), tighter_lo(), typed(), with_hi(), with_lo(), and_parity() (+11 more)

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 19 - "analyzer.py"
Cohesion: 0.13
Nodes (14): merge(), _bools(), _bound(), join(), _join_val(), _known(), _pinned(), _same() (+6 more)

### Community 20 - "State"
Cohesion: 0.18
Nodes (10): settle(), _project(), bound(), end(), fix(), with_facts(), _solve(), val_subst() (+2 more)

### Community 21 - "load"
Cohesion: 0.14
Nodes (5): certify_all(), verify_all(), build(), GoodTest, load()

### Community 22 - "decode"
Cohesion: 0.06
Nodes (26): Contract, Function, Image, load_contracts(), load_elf(), load_types(), pointee(), Section (+18 more)

### Community 23 - "common.py"
Cohesion: 0.16
Nodes (5): have(), run(), _canon_mem(), canon_objdump(), parsed()

### Community 24 - "parse_aff"
Cohesion: 0.15
Nodes (10): loop_syms(), parse_aff(), val_from_json(), Ctx, entails(), Violation, Reject, state_from_json() (+2 more)

### Community 25 - "_analyze"
Cohesion: 0.37
Nodes (13): _accepted(), _analyze(), around(), certificate(), fixpoint(), flows(), insn(), join_pins() (+5 more)

### Community 26 - "make_run"
Cohesion: 0.15
Nodes (4): HistoryTest, make_run(), new_obj(), reaches()

### Community 27 - "iv"
Cohesion: 0.24
Nodes (5): _defs(), _loopy(), _scrub(), fix(), iv()

### Community 28 - "skipUnless"
Cohesion: 0.11
Nodes (7): BadTest, CallTest, DataTest, PairTest, PtrTest, TableTest, VecTest

### Community 30 - "domain.py"
Cohesion: 0.11
Nodes (18): add_fact(), _Any, _combine(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), derived() (+10 more)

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

### Community 37 - "_propose"
Cohesion: 0.31
Nodes (6): _propose(), covers(), harvest(), holds(), known(), _instantiate()

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 261 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **9 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `emu.py`, `amax`, `_propose`, `leq`, `exact`, `step`, `semantics.py`, `analyzer.py`, `State`, `decode`, `common.py`, `parse_aff`, `_analyze`, `iv`, `domain.py`?**
  _High betweenness centrality (0.087) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 5 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `certify_all` to `analyze`, `analyzer.py`, `load`, `decode`, `common.py`, `parse_aff`, `_analyze`, `make_run`, `skipUnless`?**
  _High betweenness centrality (0.025) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.05654761904761905 - nodes in this community are weakly interconnected._
- **Why does `load()` connect `load` to `analyze`, `certify_all`, `decode`, `common.py`, `make_run`, `iv`, `skipUnless`, `configs`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._