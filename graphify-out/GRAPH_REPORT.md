# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 34 files · ~48,169 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 7 file(s) not represented in the graph (top: .s 5, (none) 2)

## Summary
- 563 nodes · 1571 edges · 27 communities (21 shown, 6 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 39 edges (avg confidence: 0.94)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `013deb26`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyzer.py
- test
- test_fuzz.py
- emu.py
- add_fact
- u64
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- Findings
- semantics.py
- narrow.c
- verifier.py
- mcv
- Aff
- __main__.py
- DomainTest
- analyze
- _propose
- decode
- common.py
- test_mcv.py
- x86.py

## God Nodes (most connected - your core abstractions)
1. `Aff` - 75 edges
2. `step()` - 41 edges
3. `leq()` - 36 edges
4. `analyze()` - 28 edges
5. `iv()` - 27 edges
6. `load()` - 27 edges
7. `amax()` - 25 edges
8. `exact()` - 24 edges
9. `verify_function()` - 24 edges
10. `build()` - 24 edges

## Surprising Connections (you probably didn't know these)
- `symbolic()` --indirect_call--> `st()`  [INFERRED]
  mcv/analyzer.py → tests/test_mcv.py
- `SemanticsFuzzTest` --uses--> `Contract`  [INFERRED]
  tests/test_fuzz.py → mcv/contract.py
- `DomainTest` --uses--> `Contract`  [INFERRED]
  tests/test_mcv.py → mcv/contract.py
- `DataTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py

## Import Cycles
- None detected.

## Communities (27 total, 6 thin omitted)

### Community 0 - "analyzer.py"
Cohesion: 0.14
Nodes (14): merge(), join(), _join_env(), _pinned(), _project(), end(), fix(), with_facts() (+6 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.13
Nodes (7): reg_name(), Cpu, Mem, gen_function(), pick(), R(), SemanticsFuzzTest

### Community 3 - "emu.py"
Cohesion: 0.12
Nodes (16): _bind(), contains(), _covers(), _eval(), execute(), ea(), get(), put() (+8 more)

### Community 4 - "add_fact"
Cohesion: 0.16
Nodes (6): add_fact(), _known_residues(), residue(), _residue(), srange(), refine_bits()

### Community 5 - "u64"
Cohesion: 0.13
Nodes (18): fill8(), init(), lookup(), sum_buf(), block4(), fill_rows(), isort(), pairs() (+10 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.06
Nodes (20): Contract, certify_all(), verify_all(), verify_function(), build(), configs(), run_concrete(), bad_elf() (+12 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.18
Nodes (10): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, License, Limits, mcv — certificate-based safety verification of x86-64 machine code (+2 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "semantics.py"
Cohesion: 0.06
Nodes (69): fix(), amax(), amin(), _combine(), const_of(), constrain_eq0(), constrain_le0(), constrain_mod() (+61 more)

### Community 15 - "verifier.py"
Cohesion: 0.21
Nodes (9): loop_syms(), val_from_json(), Ctx, entails(), Violation, Reject, state_from_json(), _verify() (+1 more)

### Community 17 - "Aff"
Cohesion: 0.09
Nodes (8): _bound(), _join_val(), _known(), Aff, _Any, derived(), dsym(), parse_aff()

### Community 18 - "__main__.py"
Cohesion: 0.16
Nodes (7): Function, Image, load_contracts(), load_elf(), Section, _load(), main()

### Community 19 - "DomainTest"
Cohesion: 0.16
Nodes (4): Symbols, bit_test(), DomainTest, st()

### Community 20 - "analyze"
Cohesion: 0.29
Nodes (14): _accepted(), analyze(), around(), certificate(), fixpoint(), flows(), insn(), natural() (+6 more)

### Community 21 - "_propose"
Cohesion: 0.18
Nodes (9): _defs(), _loopy(), _propose(), covers(), harvest(), holds(), known(), _scrub() (+1 more)

### Community 22 - "decode"
Cohesion: 0.23
Nodes (7): decode(), imm(), modrm(), R(), u8(), Unsupported, DecoderTest

### Community 24 - "test_mcv.py"
Cohesion: 0.24
Nodes (5): _canon_mem(), canon_mine(), canon_objdump(), objdump(), reaches()

### Community 25 - "x86.py"
Cohesion: 0.47
Nodes (3): fmt(), fmt_op(), Insn

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 209 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyzer.py`, `emu.py`, `add_fact`, `test_mcv.py`, `semantics.py`, `verifier.py`, `__main__.py`, `DomainTest`, `analyze`, `_propose`, `test_mcv.py`?**
  _High betweenness centrality (0.103) - this node is a cross-community bridge._
- **Are the 8 inferred relationships involving `Aff` (e.g. with `Contract` and `and_symbolic()`) actually correct?**
  _`Aff` has 8 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.1383399209486166 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyze` to `analyzer.py`, `add_fact`, `test_mcv.py`, `semantics.py`, `verifier.py`, `Aff`, `__main__.py`, `decode`, `test_mcv.py`?**
  _High betweenness centrality (0.029) - this node is a cross-community bridge._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `test_mcv.py` to `analyzer.py`, `verifier.py`, `__main__.py`, `analyze`, `test_mcv.py`?**
  _High betweenness centrality (0.026) - this node is a cross-community bridge._