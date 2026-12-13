# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 42 files · ~56,371 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 9 file(s) not represented in the graph (top: .s 7, (none) 2)

## Summary
- 646 nodes · 1745 edges · 37 communities (30 shown, 7 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 29 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `1bef95b4`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyzer.py
- test
- test_fuzz.py
- emu.py
- domain.py
- u64
- build
- good.c
- .of
- bad.c
- Findings
- semantics.py
- narrow.c
- domain.py
- mcv
- Aff
- __main__.py
- verifier.py
- .check_elf
- load
- verifier.py
- common.py
- contract.py
- Mem
- amax
- skipUnless
- make_run
- leq
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- sse.py

## God Nodes (most connected - your core abstractions)
1. `Aff` - 74 edges
2. `step()` - 42 edges
3. `leq()` - 36 edges
4. `load()` - 31 edges
5. `analyze()` - 28 edges
6. `build()` - 28 edges
7. `certify_all()` - 27 edges
8. `exact()` - 27 edges
9. `iv()` - 27 edges
10. `amax()` - 26 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `SemanticsFuzzTest` --uses--> `Contract`  [INFERRED]
  tests/test_fuzz.py → mcv/contract.py
- `DataTest` --uses--> `Contract`  [INFERRED]
  tests/test_mcv.py → mcv/contract.py
- `DomainTest` --uses--> `Contract`  [INFERRED]
  tests/test_mcv.py → mcv/contract.py
- `GoodTest` --uses--> `Contract`  [INFERRED]
  tests/test_mcv.py → mcv/contract.py

## Import Cycles
- None detected.

## Communities (37 total, 7 thin omitted)

### Community 0 - "analyzer.py"
Cohesion: 0.07
Nodes (41): _accepted(), analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+33 more)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "test_fuzz.py"
Cohesion: 0.27
Nodes (3): reg_name(), gen_function(), R()

### Community 3 - "emu.py"
Cohesion: 0.08
Nodes (26): _bind(), contains(), _covers(), _eval(), execute(), ea(), get(), put() (+18 more)

### Community 4 - "domain.py"
Cohesion: 0.13
Nodes (10): add_fact(), _Any, _combine(), derived(), _known_residues(), _le0(), residue(), _residue() (+2 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "build"
Cohesion: 0.12
Nodes (5): verify_function(), build(), bad_elf(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - ".of"
Cohesion: 0.14
Nodes (5): dsym(), flat(), low_bits(), Symbols, and_symbolic()

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 13 - "semantics.py"
Cohesion: 0.13
Nodes (25): const_of(), rng(), within(), alu(), and_parity(), arg_value(), bit_flags(), bit_test() (+17 more)

### Community 15 - "domain.py"
Cohesion: 0.15
Nodes (15): divisible(), hi_le(), iv(), iv_add(), iv_entails(), iv_neg(), iv_scale(), lo_ge() (+7 more)

### Community 17 - "Aff"
Cohesion: 0.13
Nodes (6): Aff, exact(), vconst(), vsub(), data_ptr(), ea()

### Community 18 - "__main__.py"
Cohesion: 0.21
Nodes (6): Function, Image, load_elf(), _load(), main(), fmt()

### Community 19 - "verifier.py"
Cohesion: 0.09
Nodes (12): loop_syms(), parse_aff(), val_from_json(), Ctx, entails(), Violation, Reject, state_from_json() (+4 more)

### Community 20 - ".check_elf"
Cohesion: 0.22
Nodes (4): fmt_op(), canon_mine(), DecoderTest, objdump()

### Community 21 - "load"
Cohesion: 0.16
Nodes (4): certify_all(), verify_all(), GoodTest, load()

### Community 22 - "verifier.py"
Cohesion: 0.27
Nodes (7): decode(), imm(), modrm(), R(), u8(), Insn, Unsupported

### Community 23 - "common.py"
Cohesion: 0.19
Nodes (4): have(), run(), _canon_mem(), canon_objdump()

### Community 24 - "contract.py"
Cohesion: 0.18
Nodes (6): Contract, load_contracts(), load_types(), pointee(), Section, Type

### Community 25 - "Mem"
Cohesion: 0.21
Nodes (4): Cpu, Mem, pick(), SemanticsFuzzTest

### Community 27 - "amax"
Cohesion: 0.14
Nodes (17): _scrub(), fix(), amax(), amin(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0() (+9 more)

### Community 28 - "skipUnless"
Cohesion: 0.13
Nodes (6): BadTest, CallTest, DataTest, HalfTest, PairTest, PtrTest

### Community 29 - "make_run"
Cohesion: 0.16
Nodes (6): Fault, run_concrete(), HistoryTest, make_run(), new_obj(), reaches()

### Community 30 - "leq"
Cohesion: 0.19
Nodes (9): empty(), leq(), tighter_hi(), tighter_lo(), typed(), granted(), _in_region(), null_test() (+1 more)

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

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 242 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **7 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `analyzer.py`, `emu.py`, `domain.py`, `.of`, `semantics.py`, `domain.py`, `verifier.py`, `common.py`, `contract.py`, `amax`, `leq`?**
  _High betweenness centrality (0.085) - this node is a cross-community bridge._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06836158192090395 - nodes in this community are weakly interconnected._
- **Why does `analyze()` connect `analyzer.py` to `domain.py`, `build`, `semantics.py`, `domain.py`, `Aff`, `__main__.py`, `verifier.py`, `load`, `verifier.py`, `common.py`, `skipUnless`?**
  _High betweenness centrality (0.026) - this node is a cross-community bridge._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `build` to `analyzer.py`, `__main__.py`, `verifier.py`, `load`, `common.py`, `skipUnless`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08233117483811286 - nodes in this community are weakly interconnected._