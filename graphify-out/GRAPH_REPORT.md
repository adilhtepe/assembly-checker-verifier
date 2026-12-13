# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 23 files · ~33,462 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 3 file(s) not represented in the graph (top: .s 2, (none) 1)

## Summary
- 442 nodes · 1298 edges · 13 communities (10 shown, 3 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 21 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `549870de`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyzer.py
- test_fuzz.py
- emu.py
- u64
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- semantics.py
- Aff

## God Nodes (most connected - your core abstractions)
1. `Aff` - 64 edges
2. `step()` - 39 edges
3. `leq()` - 35 edges
4. `analyze()` - 28 edges
5. `iv()` - 26 edges
6. `refine()` - 23 edges
7. `_propose()` - 22 edges
8. `amax()` - 22 edges
9. `decode()` - 22 edges
10. `parse_aff()` - 21 edges

## Surprising Connections (you probably didn't know these)
- `DomainTest` --uses--> `State`  [INFERRED]
  tests/test_mcv.py → mcv/semantics.py
- `DomainTest` --uses--> `Ctx`  [INFERRED]
  tests/test_mcv.py → mcv/semantics.py
- `GoodTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `TamperTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `analyze()` --indirect_call--> `st()`  [INFERRED]
  mcv/analyzer.py → tests/test_mcv.py

## Import Cycles
- None detected.

## Communities (13 total, 3 thin omitted)

### Community 0 - "analyzer.py"
Cohesion: 0.07
Nodes (42): _accepted(), analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+34 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.06
Nodes (28): Contract, Function, load_contracts(), load_elf(), _load(), main(), decode(), imm() (+20 more)

### Community 3 - "emu.py"
Cohesion: 0.08
Nodes (21): Ctx, Violation, _bind(), contains(), _covers(), _eval(), execute(), ea() (+13 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.09
Nodes (14): certify_all(), verify_all(), verify_function(), build(), configs(), bad_elf(), BadTest, GoodTest (+6 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.20
Nodes (9): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, Limits, mcv — certificate-based safety verification of x86-64 machine code, Quick start (+1 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 13 - "semantics.py"
Cohesion: 0.07
Nodes (58): amax(), amin(), _Any, _combine(), const_of(), constrain_eq0(), constrain_le0(), constrain_mod() (+50 more)

### Community 15 - "Aff"
Cohesion: 0.06
Nodes (20): _bound(), _join_val(), _known(), _scrub(), fix(), Aff, divisible(), dsym() (+12 more)

## Knowledge Gaps
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyzer.py`, `test_fuzz.py`, `emu.py`, `semantics.py`?**
  _High betweenness centrality (0.111) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06557377049180328 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyzer.py` to `test_fuzz.py`, `emu.py`, `test_mcv.py`, `semantics.py`, `Aff`?**
  _High betweenness centrality (0.041) - this node is a cross-community bridge._
- **Should `test_fuzz.py` be split into smaller, more focused modules?**
  _Cohesion score 0.05639097744360902 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `test_fuzz.py` to `analyzer.py`, `emu.py`?**
  _High betweenness centrality (0.035) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07676767676767676 - nodes in this community are weakly interconnected._