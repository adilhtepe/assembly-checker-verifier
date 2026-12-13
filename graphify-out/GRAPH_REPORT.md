# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 21 files · ~28,663 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 3 file(s) not represented in the graph (top: .s 2, (none) 1)

## Summary
- 415 nodes · 1187 edges · 14 communities (11 shown, 3 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 21 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `38c276cb`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test_fuzz.py
- emu.py
- domain.py
- rel.c
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- Aff
- Aff

## God Nodes (most connected - your core abstractions)
1. `Aff` - 58 edges
2. `step()` - 39 edges
3. `leq()` - 35 edges
4. `analyze()` - 22 edges
5. `amax()` - 22 edges
6. `iv()` - 22 edges
7. `decode()` - 22 edges
8. `refine()` - 21 edges
9. `parse_aff()` - 20 edges
10. `run_checked()` - 20 edges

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

## Communities (14 total, 3 thin omitted)

### Community 0 - "analyze"
Cohesion: 0.11
Nodes (20): _accepted(), analyze(), around(), certificate(), fixpoint(), flows(), insn(), succs() (+12 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.06
Nodes (24): Contract, Function, load_contracts(), load_elf(), _load(), main(), decode(), imm() (+16 more)

### Community 3 - "emu.py"
Cohesion: 0.11
Nodes (18): srange(), _bind(), contains(), _covers(), _eval(), execute(), ea(), get() (+10 more)

### Community 4 - "domain.py"
Cohesion: 0.07
Nodes (31): merge(), join(), _join_env(), _join_val(), _known(), _loopy(), _pinned(), _same() (+23 more)

### Community 5 - "rel.c"
Cohesion: 0.43
Nodes (6): copy_back(), interleave(), pack(), reverse(), spread(), zero_down()

### Community 6 - "test_mcv.py"
Cohesion: 0.07
Nodes (19): certify_all(), verify_all(), verify_function(), build(), configs(), have(), run(), bad_elf() (+11 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.20
Nodes (9): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, Limits, mcv — certificate-based safety verification of x86-64 machine code, Quick start (+1 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 13 - "Aff"
Cohesion: 0.11
Nodes (36): _bound(), _scrub(), fix(), amax(), amin(), const_of(), dsym(), empty() (+28 more)

### Community 15 - "Aff"
Cohesion: 0.06
Nodes (26): _propose(), covers(), holds(), known(), with_facts(), add_fact(), Aff, constrain_eq0() (+18 more)

## Knowledge Gaps
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyze`, `emu.py`, `domain.py`, `test_mcv.py`, `Aff`?**
  _High betweenness centrality (0.115) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `analyze` be split into smaller, more focused modules?**
  _Cohesion score 0.1051693404634581 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `test_fuzz.py` to `analyze`, `emu.py`, `domain.py`, `test_mcv.py`?**
  _High betweenness centrality (0.038) - this node is a cross-community bridge._
- **Should `test_fuzz.py` be split into smaller, more focused modules?**
  _Cohesion score 0.060814383923849816 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyze` to `test_fuzz.py`, `domain.py`, `test_mcv.py`, `Aff`, `Aff`?**
  _High betweenness centrality (0.037) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.11174242424242424 - nodes in this community are weakly interconnected._