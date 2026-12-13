# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 48 files · ~65,166 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 11 file(s) not represented in the graph (top: .s 9, (none) 2)

## Summary
- 707 nodes · 1968 edges · 38 communities (27 shown, 11 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 47 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `3f745f50`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Reject
- test
- test_fuzz.py
- emu.py
- Aff
- u64
- certify_all
- good.c
- iv_entails
- bad.c
- Findings
- DomainTest
- semantics.py
- narrow.c
- vsub
- mcv
- fp.c
- __main__.py
- analyzer.py
- test_mcv.py
- load
- decode
- common.py
- contract.py
- PtrTest
- HistoryTest
- and_parity
- skipUnless
- switch.c
- domain.py
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c

## God Nodes (most connected - your core abstractions)
1. `Aff` - 87 edges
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
- `DataTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `PtrTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `State`  [INFERRED]
  tests/test_mcv.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (38 total, 11 thin omitted)

### Community 0 - "Reject"
Cohesion: 0.18
Nodes (4): _accepted(), analyze(), Reject, DataTest

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.14
Nodes (8): reg_name(), Mem, gen_function(), branch(), gen_sse(), pick(), R(), SemanticsFuzzTest

### Community 3 - "emu.py"
Cohesion: 0.06
Nodes (32): _add(), _arith(), _bind(), contains(), _covers(), Cpu, _eval(), execute() (+24 more)

### Community 4 - "Aff"
Cohesion: 0.09
Nodes (15): bound(), Aff, amax(), amin(), _combine(), divisible(), leq(), access() (+7 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "certify_all"
Cohesion: 0.17
Nodes (5): certify_all(), verify_function(), bad_elf(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "iv_entails"
Cohesion: 0.29
Nodes (4): hi_le(), iv_entails(), lo_ge(), val_entails()

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "DomainTest"
Cohesion: 0.11
Nodes (5): dsym(), low_bits(), Symbols, bit_test(), DomainTest

### Community 13 - "semantics.py"
Cohesion: 0.12
Nodes (32): const_of(), exact(), rng(), vadd(), vconst(), within(), alu(), and_symbolic() (+24 more)

### Community 15 - "vsub"
Cohesion: 0.13
Nodes (9): iv_add(), iv_neg(), iv_scale(), meet_reg(), typed(), vscale(), vsub(), null_test() (+1 more)

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "__main__.py"
Cohesion: 0.21
Nodes (6): Function, Image, load_elf(), _load(), main(), fmt()

### Community 19 - "analyzer.py"
Cohesion: 0.05
Nodes (55): _analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn(), join_pins() (+47 more)

### Community 20 - "test_mcv.py"
Cohesion: 0.20
Nodes (6): fmt_op(), _canon_mem(), canon_mine(), canon_objdump(), objdump(), sse_lines()

### Community 21 - "load"
Cohesion: 0.13
Nodes (4): verify_all(), build(), GoodTest, load()

### Community 22 - "decode"
Cohesion: 0.20
Nodes (10): decode(), imm(), modrm(), R(), sse(), u8(), Insn, Unsupported (+2 more)

### Community 24 - "contract.py"
Cohesion: 0.18
Nodes (6): Contract, load_contracts(), load_types(), pointee(), Section, Type

### Community 28 - "skipUnless"
Cohesion: 0.10
Nodes (10): Fault, run_concrete(), BadTest, CallTest, HalfTest, make_run(), new_obj(), PairTest (+2 more)

### Community 30 - "domain.py"
Cohesion: 0.09
Nodes (25): _join_env(), add_fact(), _Any, constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), derived() (+17 more)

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

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 261 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **11 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `Reject`, `emu.py`, `iv_entails`, `DomainTest`, `semantics.py`, `vsub`, `analyzer.py`, `test_mcv.py`, `contract.py`, `PtrTest`, `domain.py`?**
  _High betweenness centrality (0.094) - this node is a cross-community bridge._
- **Are the 8 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 8 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `certify_all` to `Reject`, `__main__.py`, `analyzer.py`, `test_mcv.py`, `load`, `decode`, `PtrTest`, `HistoryTest`, `skipUnless`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `test_fuzz.py` be split into smaller, more focused modules?**
  _Cohesion score 0.14285714285714285 - nodes in this community are weakly interconnected._
- **Why does `load()` connect `load` to `Reject`, `certify_all`, `__main__.py`, `analyzer.py`, `test_mcv.py`, `contract.py`, `PtrTest`, `HistoryTest`, `skipUnless`, `configs`?**
  _High betweenness centrality (0.022) - this node is a cross-community bridge._