# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 45 files · ~60,812 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 10 file(s) not represented in the graph (top: .s 8, (none) 2)

## Summary
- 680 nodes · 1842 edges · 39 communities (32 shown, 7 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 31 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `d47bb2ab`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test
- test_fuzz.py
- emu.py
- _le0
- u64
- certify_all
- good.c
- analyzer.py
- bad.c
- Findings
- leq
- Aff
- narrow.c
- entails
- mcv
- fp.c
- __main__.py
- parse_aff
- .check_elf
- load
- decode
- common.py
- contract.py
- Mem
- HistoryTest
- loop_syms
- skipUnless
- make_run
- domain.py
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- x86.py

## God Nodes (most connected - your core abstractions)
1. `Aff` - 83 edges
2. `step()` - 44 edges
3. `leq()` - 36 edges
4. `load()` - 33 edges
5. `exact()` - 30 edges
6. `build()` - 30 edges
7. `certify_all()` - 29 edges
8. `analyze()` - 27 edges
9. `iv()` - 27 edges
10. `amax()` - 26 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `DataTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `PtrTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DataTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py

## Import Cycles
- None detected.

## Communities (39 total, 7 thin omitted)

### Community 0 - "analyze"
Cohesion: 0.15
Nodes (22): _accepted(), analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+14 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.26
Nodes (5): reg_name(), gen_function(), branch(), gen_sse(), R()

### Community 3 - "emu.py"
Cohesion: 0.08
Nodes (30): _bind(), contains(), _covers(), _eval(), execute(), ea(), get(), put() (+22 more)

### Community 4 - "_le0"
Cohesion: 0.25
Nodes (4): _combine(), _known_residues(), _le0(), _slack()

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "certify_all"
Cohesion: 0.15
Nodes (5): Reject, verify_function(), bad_elf(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "analyzer.py"
Cohesion: 0.15
Nodes (12): join(), _join_env(), _join_val(), _known(), _pinned(), _split(), _Any, derived() (+4 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "leq"
Cohesion: 0.18
Nodes (9): _propose(), covers(), harvest(), holds(), known(), leq(), tighter_hi(), tighter_lo() (+1 more)

### Community 13 - "Aff"
Cohesion: 0.05
Nodes (64): _bound(), fix(), Aff, amax(), amin(), const_of(), dsym(), empty() (+56 more)

### Community 15 - "entails"
Cohesion: 0.20
Nodes (5): state_to_json(), is_top(), val_entails(), val_to_json(), entails()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "__main__.py"
Cohesion: 0.21
Nodes (6): Function, Image, load_elf(), _load(), main(), fmt()

### Community 19 - "parse_aff"
Cohesion: 0.10
Nodes (9): parse_aff(), Symbols, val_from_json(), Ctx, Violation, state_from_json(), _verify(), flow() (+1 more)

### Community 20 - ".check_elf"
Cohesion: 0.22
Nodes (4): fmt_op(), canon_mine(), objdump(), sse_lines()

### Community 21 - "load"
Cohesion: 0.13
Nodes (5): certify_all(), verify_all(), build(), GoodTest, load()

### Community 22 - "decode"
Cohesion: 0.30
Nodes (8): decode(), imm(), modrm(), R(), sse(), u8(), Unsupported, DecoderTest

### Community 23 - "common.py"
Cohesion: 0.19
Nodes (4): have(), run(), _canon_mem(), canon_objdump()

### Community 24 - "contract.py"
Cohesion: 0.18
Nodes (6): Contract, load_contracts(), load_types(), pointee(), Section, Type

### Community 25 - "Mem"
Cohesion: 0.21
Nodes (4): Cpu, Mem, pick(), SemanticsFuzzTest

### Community 27 - "loop_syms"
Cohesion: 0.32
Nodes (4): _defs(), _loopy(), _scrub(), loop_syms()

### Community 28 - "skipUnless"
Cohesion: 0.13
Nodes (7): BadTest, CallTest, DataTest, HalfTest, PairTest, PtrTest, VecTest

### Community 29 - "make_run"
Cohesion: 0.16
Nodes (5): run_concrete(), make_run(), new_obj(), parsed(), reaches()

### Community 30 - "domain.py"
Cohesion: 0.15
Nodes (11): with_facts(), add_fact(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), residue(), _residue() (+3 more)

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

### Community 36 - "x86.py"
Cohesion: 0.25
Nodes (3): _add(), _arith(), Insn

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 252 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **7 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyze`, `emu.py`, `_le0`, `analyzer.py`, `leq`, `entails`, `parse_aff`, `common.py`, `contract.py`, `loop_syms`, `skipUnless`, `domain.py`?**
  _High betweenness centrality (0.095) - this node is a cross-community bridge._
- **Are the 8 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 8 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyze` to `analyzer.py`, `Aff`, `__main__.py`, `parse_aff`, `load`, `decode`, `common.py`, `skipUnless`, `make_run`, `domain.py`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07619738751814223 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `decode` to `analyze`, `emu.py`, `x86.py`, `analyzer.py`, `__main__.py`, `parse_aff`, `.check_elf`, `common.py`, `make_run`?**
  _High betweenness centrality (0.022) - this node is a cross-community bridge._