# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 26 files · ~41,676 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 4 file(s) not represented in the graph (top: .s 3, (none) 1)

## Summary
- 469 nodes · 1327 edges · 15 communities (12 shown, 3 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 13 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `4ea7ca14`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyzer.py
- test_fuzz.py
- emu.py
- derived
- u64
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- Findings
- semantics.py
- verifier.py

## God Nodes (most connected - your core abstractions)
1. `Aff` - 63 edges
2. `step()` - 39 edges
3. `leq()` - 35 edges
4. `analyze()` - 28 edges
5. `iv()` - 26 edges
6. `refine()` - 23 edges
7. `_propose()` - 22 edges
8. `amax()` - 22 edges
9. `decode()` - 22 edges
10. `add_fact()` - 21 edges

## Surprising Connections (you probably didn't know these)
- `load()` --calls--> `load_contracts()`  [EXTRACTED]
  tests/test_mcv.py → mcv/contract.py
- `load()` --calls--> `load_elf()`  [EXTRACTED]
  tests/test_mcv.py → mcv/contract.py
- `analyze()` --indirect_call--> `st()`  [INFERRED]
  mcv/analyzer.py → tests/test_mcv.py
- `_bind()` --calls--> `Aff`  [EXTRACTED]
  tests/emu.py → mcv/domain.py
- `run_checked()` --calls--> `Ctx`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (15 total, 3 thin omitted)

### Community 0 - "analyzer.py"
Cohesion: 0.07
Nodes (39): _accepted(), analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+31 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.07
Nodes (23): Contract, Function, load_contracts(), load_elf(), _load(), main(), decode(), imm() (+15 more)

### Community 3 - "emu.py"
Cohesion: 0.10
Nodes (17): _bind(), contains(), _covers(), _eval(), execute(), ea(), get(), put() (+9 more)

### Community 4 - "derived"
Cohesion: 0.09
Nodes (16): _Any, _combine(), constrain_mod(), constrain_ne0(), derived(), _known_residues(), _le0(), residue() (+8 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.06
Nodes (21): certify_all(), verify_all(), verify_function(), build(), configs(), have(), run_concrete(), run() (+13 more)

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.20
Nodes (9): Assumptions (the trusted base beyond the code), Contracts, Evidence, How it works, Layout, Limits, mcv — certificate-based safety verification of x86-64 machine code, Quick start (+1 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "semantics.py"
Cohesion: 0.06
Nodes (54): fix(), Aff, amax(), amin(), const_of(), constrain_eq0(), divisible(), dsym() (+46 more)

### Community 15 - "verifier.py"
Cohesion: 0.12
Nodes (14): _defs(), _loopy(), _scrub(), loop_syms(), parse_aff(), val_from_json(), Ctx, entails() (+6 more)

## Knowledge Gaps
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `semantics.py` to `analyzer.py`, `emu.py`, `derived`, `test_mcv.py`, `verifier.py`?**
  _High betweenness centrality (0.099) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07142857142857142 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyzer.py` to `test_fuzz.py`, `semantics.py`, `test_mcv.py`, `verifier.py`?**
  _High betweenness centrality (0.038) - this node is a cross-community bridge._
- **Should `test_fuzz.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06818181818181818 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `test_fuzz.py` to `analyzer.py`, `emu.py`, `test_mcv.py`, `verifier.py`?**
  _High betweenness centrality (0.032) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.10252100840336134 - nodes in this community are weakly interconnected._