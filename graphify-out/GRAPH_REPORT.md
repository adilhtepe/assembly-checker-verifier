# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 45 files · ~60,332 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 10 file(s) not represented in the graph (top: .s 8, (none) 2)

## Summary
- 676 nodes · 1835 edges · 38 communities (31 shown, 7 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 39 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `6552281b`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test
- test_fuzz.py
- emu.py
- derived
- u64
- certify_all
- good.c
- analyzer.py
- bad.c
- Findings
- Aff
- narrow.c
- domain.py
- mcv
- fp.c
- __main__.py
- verifier.py
- .check_elf
- load
- decode
- common.py
- contract.py
- Mem
- HistoryTest
- amax
- skipUnless
- make_run
- semantics.py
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
5. `build()` - 30 edges
6. `analyze()` - 29 edges
7. `certify_all()` - 29 edges
8. `exact()` - 28 edges
9. `iv()` - 27 edges
10. `amax()` - 26 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `symbolic()` --indirect_call--> `st()`  [INFERRED]
  mcv/analyzer.py → tests/test_mcv.py
- `DataTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `PtrTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `State`  [INFERRED]
  tests/test_mcv.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (38 total, 7 thin omitted)

### Community 0 - "analyze"
Cohesion: 0.11
Nodes (26): _accepted(), analyze(), around(), fixpoint(), merge(), flows(), insn(), natural() (+18 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.26
Nodes (5): reg_name(), gen_function(), branch(), gen_sse(), R()

### Community 3 - "emu.py"
Cohesion: 0.08
Nodes (29): _bind(), contains(), _covers(), _eval(), execute(), ea(), get(), put() (+21 more)

### Community 4 - "derived"
Cohesion: 0.13
Nodes (10): _Any, _combine(), derived(), _known_residues(), _le0(), residue(), _residue(), _slack() (+2 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "certify_all"
Cohesion: 0.17
Nodes (5): certify_all(), verify_function(), bad_elf(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "analyzer.py"
Cohesion: 0.13
Nodes (15): certificate(), _defs(), join(), _join_env(), _join_val(), _known(), _loopy(), _pinned() (+7 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "Aff"
Cohesion: 0.05
Nodes (40): Aff, const_of(), dsym(), exact(), flat(), iv_add(), iv_neg(), iv_scale() (+32 more)

### Community 15 - "domain.py"
Cohesion: 0.16
Nodes (11): divisible(), hi_le(), iv(), iv_entails(), lo_ge(), val_entails(), val_subst(), with_hi() (+3 more)

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "__main__.py"
Cohesion: 0.22
Nodes (5): Function, Image, load_elf(), _load(), main()

### Community 19 - "verifier.py"
Cohesion: 0.13
Nodes (9): parse_aff(), val_from_json(), Ctx, Violation, Reject, state_from_json(), _verify(), flow() (+1 more)

### Community 20 - ".check_elf"
Cohesion: 0.25
Nodes (3): canon_mine(), objdump(), sse_lines()

### Community 21 - "load"
Cohesion: 0.15
Nodes (4): verify_all(), build(), GoodTest, load()

### Community 22 - "decode"
Cohesion: 0.26
Nodes (9): decode(), imm(), modrm(), R(), sse(), u8(), Unsupported, DecoderTest (+1 more)

### Community 23 - "common.py"
Cohesion: 0.19
Nodes (4): have(), run(), _canon_mem(), canon_objdump()

### Community 24 - "contract.py"
Cohesion: 0.20
Nodes (6): Contract, load_contracts(), load_types(), pointee(), Section, Type

### Community 25 - "Mem"
Cohesion: 0.21
Nodes (4): Cpu, Mem, pick(), SemanticsFuzzTest

### Community 27 - "amax"
Cohesion: 0.15
Nodes (14): _bound(), fix(), amax(), amin(), access(), check_args(), granted(), hull() (+6 more)

### Community 28 - "skipUnless"
Cohesion: 0.14
Nodes (6): BadTest, CallTest, DataTest, PairTest, PtrTest, VecTest

### Community 29 - "make_run"
Cohesion: 0.13
Nodes (6): Fault, run_concrete(), HalfTest, make_run(), new_obj(), parsed()

### Community 30 - "semantics.py"
Cohesion: 0.15
Nodes (16): add_fact(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), empty(), leq(), _set_range() (+8 more)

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
Cohesion: 0.24
Nodes (5): _add(), _arith(), fmt(), fmt_op(), Insn

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 250 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **7 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyze`, `emu.py`, `derived`, `analyzer.py`, `domain.py`, `verifier.py`, `common.py`, `contract.py`, `amax`, `skipUnless`, `semantics.py`?**
  _High betweenness centrality (0.095) - this node is a cross-community bridge._
- **Are the 8 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 8 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `analyze` be split into smaller, more focused modules?**
  _Cohesion score 0.11428571428571428 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyze` to `certify_all`, `analyzer.py`, `Aff`, `domain.py`, `__main__.py`, `verifier.py`, `load`, `decode`, `common.py`, `make_run`, `semantics.py`?**
  _High betweenness centrality (0.026) - this node is a cross-community bridge._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `certify_all` to `analyze`, `analyzer.py`, `__main__.py`, `verifier.py`, `load`, `common.py`, `HistoryTest`, `skipUnless`, `make_run`?**
  _High betweenness centrality (0.022) - this node is a cross-community bridge._