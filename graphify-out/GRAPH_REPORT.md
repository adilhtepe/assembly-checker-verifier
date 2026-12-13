# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 19 files · ~22,708 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 3 file(s) not represented in the graph (top: .s 2, (none) 1)

## Summary
- 360 nodes · 1000 edges · 13 communities (10 shown, 3 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 14 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `dd784483`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- verifier.py
- test_fuzz.py
- emu.py
- analyzer.py
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- Aff
- semantics.py

## God Nodes (most connected - your core abstractions)
1. `Aff` - 44 edges
2. `step()` - 37 edges
3. `leq()` - 25 edges
4. `decode()` - 22 edges
5. `refine()` - 21 edges
6. `parse_aff()` - 19 edges
7. `run_checked()` - 19 edges
8. `amax()` - 18 edges
9. `derived()` - 16 edges
10. `iv()` - 16 edges

## Surprising Connections (you probably didn't know these)
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Symbols`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `load()` --calls--> `load_contracts()`  [EXTRACTED]
  tests/test_mcv.py → mcv/contract.py
- `load()` --calls--> `load_elf()`  [EXTRACTED]
  tests/test_mcv.py → mcv/contract.py
- `run_checked()` --calls--> `step()`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (13 total, 3 thin omitted)

### Community 0 - "verifier.py"
Cohesion: 0.20
Nodes (8): parse_aff(), val_from_json(), entails(), Violation, Reject, state_from_json(), _verify(), flow()

### Community 2 - "test_fuzz.py"
Cohesion: 0.06
Nodes (28): Contract, Function, load_contracts(), load_elf(), _load(), main(), decode(), imm() (+20 more)

### Community 3 - "emu.py"
Cohesion: 0.09
Nodes (18): Ctx, initial_state(), contains(), _eval(), execute(), ea(), get(), put() (+10 more)

### Community 4 - "analyzer.py"
Cohesion: 0.16
Nodes (14): analyze(), insn(), merge(), succs(), join(), _join_env(), _join_val(), _pinned() (+6 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.10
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

### Community 13 - "Aff"
Cohesion: 0.08
Nodes (35): _bound(), Aff, amax(), amin(), const_of(), dsym(), empty(), rng() (+27 more)

### Community 15 - "semantics.py"
Cohesion: 0.06
Nodes (35): add_fact(), _Any, constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), derived(), divisible() (+27 more)

## Knowledge Gaps
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `verifier.py`, `test_fuzz.py`, `emu.py`, `analyzer.py`, `semantics.py`?**
  _High betweenness centrality (0.086) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `Aff` (e.g. with `_join_val()` and `and_symbolic()`) actually correct?**
  _`Aff` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Should `test_fuzz.py` be split into smaller, more focused modules?**
  _Cohesion score 0.060641627543035995 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `test_fuzz.py` to `verifier.py`, `emu.py`, `analyzer.py`?**
  _High betweenness centrality (0.045) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.0945945945945946 - nodes in this community are weakly interconnected._
- **Why does `run_checked()` connect `emu.py` to `test_fuzz.py`, `Aff`, `test_mcv.py`?**
  _High betweenness centrality (0.041) - this node is a cross-community bridge._
- **Should `test_mcv.py` be split into smaller, more focused modules?**
  _Cohesion score 0.09595959595959595 - nodes in this community are weakly interconnected._