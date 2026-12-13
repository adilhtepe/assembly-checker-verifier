# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 18 files · ~17,192 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 1, .s 1)

## Summary
- 304 nodes · 796 edges · 13 communities (10 shown, 3 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 12 edges (avg confidence: 0.95)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `c8f95f63`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- semantics.py
- test_mcv.py
- decode
- emu.py
- analyzer.py
- verifier.py
- test_fuzz.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c

## God Nodes (most connected - your core abstractions)
1. `step()` - 37 edges
2. `Aff` - 31 edges
3. `decode()` - 22 edges
4. `refine()` - 18 edges
5. `iv()` - 16 edges
6. `run_checked()` - 16 edges
7. `analyze()` - 15 edges
8. `within()` - 14 edges
9. `verify_function()` - 14 edges
10. `amax()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `GoodTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `TamperTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `run_checked()` --calls--> `Ctx`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `initial_state()`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (13 total, 3 thin omitted)

### Community 0 - "semantics.py"
Cohesion: 0.09
Nodes (47): amax(), amin(), const_of(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), empty() (+39 more)

### Community 1 - "test_mcv.py"
Cohesion: 0.09
Nodes (19): certify_all(), verify_all(), verify_function(), build(), configs(), have(), bad_elf(), BadTest (+11 more)

### Community 2 - "decode"
Cohesion: 0.13
Nodes (15): Contract, Function, load_contracts(), load_elf(), _load(), main(), decode(), imm() (+7 more)

### Community 3 - "emu.py"
Cohesion: 0.12
Nodes (15): contains(), _eval(), execute(), ea(), get(), put(), zs(), Fault (+7 more)

### Community 4 - "analyzer.py"
Cohesion: 0.07
Nodes (22): analyze(), insn(), merge(), _bound(), join(), _join_env(), _join_val(), _same() (+14 more)

### Community 5 - "verifier.py"
Cohesion: 0.22
Nodes (8): val_from_json(), Ctx, entails(), Violation, Reject, state_from_json(), _verify(), flow()

### Community 6 - "test_fuzz.py"
Cohesion: 0.11
Nodes (7): reg_name(), Cpu, run(), gen_function(), pick(), R(), SemanticsFuzzTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.20
Nodes (9): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, Limits, mcv — certificate-based safety verification of x86-64 machine code, Quick start (+1 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

## Knowledge Gaps
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `analyzer.py` to `semantics.py`, `test_mcv.py`?**
  _High betweenness centrality (0.089) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `Aff` (e.g. with `_join_val()` and `check_ret()`) actually correct?**
  _`Aff` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `semantics.py` be split into smaller, more focused modules?**
  _Cohesion score 0.09453551912568306 - nodes in this community are weakly interconnected._
- **Why does `step()` connect `semantics.py` to `emu.py`, `analyzer.py`, `verifier.py`?**
  _High betweenness centrality (0.052) - this node is a cross-community bridge._
- **Should `test_mcv.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08635703918722787 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `decode` to `test_mcv.py`, `emu.py`, `analyzer.py`, `verifier.py`?**
  _High betweenness centrality (0.051) - this node is a cross-community bridge._
- **Should `decode` be split into smaller, more focused modules?**
  _Cohesion score 0.13118279569892474 - nodes in this community are weakly interconnected._