# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 18 files · ~15,611 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 1 file(s) not represented in the graph (top: .s 1)

## Summary
- 287 nodes · 740 edges · 13 communities (10 shown, 3 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 10 edges (avg confidence: 0.95)
- Token cost: 0 input · 0 output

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
1. `step()` - 36 edges
2. `Aff` - 26 edges
3. `decode()` - 22 edges
4. `refine()` - 17 edges
5. `run_checked()` - 16 edges
6. `analyze()` - 16 edges
7. `iv()` - 14 edges
8. `within()` - 14 edges
9. `verify_function()` - 14 edges
10. `execute()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `run_checked()` --calls--> `Ctx`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `initial_state()`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `step()`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `decode()`  [EXTRACTED]
  tests/emu.py → mcv/x86.py
- `run_concrete()` --calls--> `decode()`  [EXTRACTED]
  tests/emu.py → mcv/x86.py

## Import Cycles
- None detected.

## Communities (13 total, 3 thin omitted)

### Community 0 - "semantics.py"
Cohesion: 0.10
Nodes (49): amax(), amin(), const_of(), constrain_eq0(), constrain_le0(), constrain_ne0(), empty(), exact() (+41 more)

### Community 1 - "test_mcv.py"
Cohesion: 0.07
Nodes (27): Contract, Function, load_contracts(), load_elf(), certify_all(), _load(), main(), verify_all() (+19 more)

### Community 2 - "decode"
Cohesion: 0.23
Nodes (8): insn(), decode(), imm(), modrm(), R(), u8(), Insn, Unsupported

### Community 3 - "emu.py"
Cohesion: 0.16
Nodes (14): contains(), _eval(), execute(), ea(), get(), put(), zs(), Fault (+6 more)

### Community 4 - "analyzer.py"
Cohesion: 0.09
Nodes (14): analyze(), merge(), _bound(), join(), _join_env(), _join_val(), _same(), state_to_json() (+6 more)

### Community 5 - "verifier.py"
Cohesion: 0.22
Nodes (8): val_from_json(), Ctx, entails(), Violation, Reject, state_from_json(), _verify(), flow()

### Community 6 - "test_fuzz.py"
Cohesion: 0.10
Nodes (7): reg_name(), Cpu, Mem, gen_function(), pick(), R(), SemanticsFuzzTest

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

- **Why does `Aff` connect `analyzer.py` to `semantics.py`?**
  _High betweenness centrality (0.075) - this node is a cross-community bridge._
- **Should `semantics.py` be split into smaller, more focused modules?**
  _Cohesion score 0.09696969696969697 - nodes in this community are weakly interconnected._
- **Why does `step()` connect `semantics.py` to `emu.py`, `analyzer.py`, `verifier.py`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **Should `test_mcv.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06997929606625258 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `decode` to `test_mcv.py`, `emu.py`, `analyzer.py`, `verifier.py`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08907563025210084 - nodes in this community are weakly interconnected._
- **Should `test_fuzz.py` be split into smaller, more focused modules?**
  _Cohesion score 0.0967741935483871 - nodes in this community are weakly interconnected._