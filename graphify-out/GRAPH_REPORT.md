# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 31 files · ~45,311 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 6 file(s) not represented in the graph (top: .s 4, (none) 2)

## Summary
- 527 nodes · 1477 edges · 18 communities (13 shown, 5 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 27 edges (avg confidence: 0.94)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `17f11dcb`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyzer.py
- test
- test_fuzz.py
- emu.py
- domain.py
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

## God Nodes (most connected - your core abstractions)
1. `Aff` - 69 edges
2. `step()` - 40 edges
3. `leq()` - 35 edges
4. `analyze()` - 27 edges
5. `iv()` - 26 edges
6. `amax()` - 24 edges
7. `load()` - 24 edges
8. `_propose()` - 23 edges
9. `refine()` - 23 edges
10. `verify_function()` - 23 edges

## Surprising Connections (you probably didn't know these)
- `SemanticsFuzzTest` --uses--> `Contract`  [INFERRED]
  tests/test_fuzz.py → mcv/contract.py
- `DomainTest` --uses--> `Contract`  [INFERRED]
  tests/test_mcv.py → mcv/contract.py
- `DomainTest` --uses--> `Symbols`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `State`  [INFERRED]
  tests/test_mcv.py → mcv/semantics.py
- `DomainTest` --uses--> `Ctx`  [INFERRED]
  tests/test_mcv.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (18 total, 5 thin omitted)

### Community 0 - "analyzer.py"
Cohesion: 0.07
Nodes (39): _accepted(), analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+31 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.05
Nodes (28): Function, load_contracts(), load_elf(), _load(), main(), decode(), imm(), modrm() (+20 more)

### Community 3 - "emu.py"
Cohesion: 0.14
Nodes (15): _bind(), contains(), _covers(), _eval(), execute(), ea(), get(), put() (+7 more)

### Community 4 - "domain.py"
Cohesion: 0.07
Nodes (31): with_facts(), add_fact(), _Any, _combine(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0() (+23 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.06
Nodes (19): Contract, certify_all(), verify_all(), verify_function(), build(), configs(), Fault, run_concrete() (+11 more)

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
Nodes (48): _bound(), _scrub(), fix(), Aff, amax(), amin(), const_of(), dsym() (+40 more)

### Community 15 - "verifier.py"
Cohesion: 0.12
Nodes (12): loop_syms(), parse_aff(), Symbols, val_from_json(), Ctx, entails(), Violation, Reject (+4 more)

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 193 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **5 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `semantics.py` to `analyzer.py`, `test_fuzz.py`, `emu.py`, `domain.py`, `test_mcv.py`, `verifier.py`?**
  _High betweenness centrality (0.095) - this node is a cross-community bridge._
- **Are the 6 inferred relationships involving `Aff` (e.g. with `Contract` and `and_symbolic()`) actually correct?**
  _`Aff` has 6 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07330827067669173 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyzer.py` to `test_fuzz.py`, `domain.py`, `test_mcv.py`, `semantics.py`, `verifier.py`?**
  _High betweenness centrality (0.031) - this node is a cross-community bridge._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `test_mcv.py` to `analyzer.py`, `test_fuzz.py`, `verifier.py`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._