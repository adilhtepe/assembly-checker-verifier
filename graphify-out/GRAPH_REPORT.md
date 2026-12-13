# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 37 files · ~51,737 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 8 file(s) not represented in the graph (top: .s 6, (none) 2)

## Summary
- 601 nodes · 1670 edges · 28 communities (19 shown, 9 thin omitted)
- Extraction: 97% EXTRACTED · 3% INFERRED · 0% AMBIGUOUS · INFERRED: 42 edges (avg confidence: 0.94)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `3fe8ffec`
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
- iv
- bad.c
- Findings
- semantics.py
- narrow.c
- leq
- mcv
- Aff
- __main__.py
- parse_aff
- .check_elf
- .test_congruences_survive_truncation
- verifier.py
- common.py
- test_mcv.py
- Mem
- Section

## God Nodes (most connected - your core abstractions)
1. `Aff` - 81 edges
2. `step()` - 41 edges
3. `leq()` - 36 edges
4. `load()` - 29 edges
5. `analyze()` - 28 edges
6. `iv()` - 27 edges
7. `amax()` - 26 edges
8. `exact()` - 26 edges
9. `build()` - 26 edges
10. `refine()` - 25 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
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

## Communities (28 total, 9 thin omitted)

### Community 0 - "analyzer.py"
Cohesion: 0.06
Nodes (46): _accepted(), analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+38 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.17
Nodes (6): reg_name(), Cpu, gen_function(), pick(), R(), SemanticsFuzzTest

### Community 3 - "emu.py"
Cohesion: 0.11
Nodes (17): Ctx, Violation, _bind(), contains(), _covers(), _eval(), execute(), ea() (+9 more)

### Community 4 - "domain.py"
Cohesion: 0.11
Nodes (16): add_fact(), _Any, _combine(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), derived() (+8 more)

### Community 5 - "u64"
Cohesion: 0.06
Nodes (30): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, License, Limits, mcv — certificate-based safety verification of x86-64 machine code (+22 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.05
Nodes (23): Contract, certify_all(), verify_all(), verify_function(), build(), configs(), Fault, run_concrete() (+15 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "iv"
Cohesion: 0.15
Nodes (13): exact(), flat(), iv(), iv_add(), iv_neg(), iv_scale(), low_bits(), vconst() (+5 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "semantics.py"
Cohesion: 0.09
Nodes (38): _scrub(), fix(), amax(), amin(), const_of(), empty(), rng(), vadd() (+30 more)

### Community 15 - "leq"
Cohesion: 0.14
Nodes (12): hi_le(), iv_entails(), leq(), lo_ge(), tighter_hi(), tighter_lo(), typed(), with_hi() (+4 more)

### Community 17 - "Aff"
Cohesion: 0.13
Nodes (4): with_facts(), Aff, dsym(), and_symbolic()

### Community 18 - "__main__.py"
Cohesion: 0.22
Nodes (5): Function, Image, load_elf(), _load(), main()

### Community 19 - "parse_aff"
Cohesion: 0.15
Nodes (5): parse_aff(), Symbols, val_from_json(), state_from_json(), DomainTest

### Community 20 - ".check_elf"
Cohesion: 0.24
Nodes (3): canon_mine(), DecoderTest, objdump()

### Community 22 - "verifier.py"
Cohesion: 0.23
Nodes (9): decode(), imm(), modrm(), R(), u8(), fmt(), fmt_op(), Insn (+1 more)

### Community 24 - "test_mcv.py"
Cohesion: 0.17
Nodes (7): load_contracts(), load_types(), pointee(), Type, _canon_mem(), canon_objdump(), reaches()

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 225 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **9 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyzer.py`, `emu.py`, `domain.py`, `test_mcv.py`, `iv`, `semantics.py`, `leq`, `parse_aff`, `.test_congruences_survive_truncation`, `test_mcv.py`?**
  _High betweenness centrality (0.109) - this node is a cross-community bridge._
- **Are the 9 inferred relationships involving `Aff` (e.g. with `Contract` and `and_symbolic()`) actually correct?**
  _`Aff` has 9 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.059676044330775786 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyzer.py` to `emu.py`, `domain.py`, `test_mcv.py`, `semantics.py`, `Aff`, `__main__.py`, `verifier.py`, `test_mcv.py`?**
  _High betweenness centrality (0.027) - this node is a cross-community bridge._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `test_mcv.py` to `analyzer.py`, `emu.py`, `__main__.py`, `verifier.py`, `test_mcv.py`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._