# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 51 files · ~68,318 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 12 file(s) not represented in the graph (top: .s 10, (none) 2)

## Summary
- 733 nodes · 2008 edges · 50 communities (33 shown, 17 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 32 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `1e329fed`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test
- execute
- emu.py
- amax
- u64
- certify_all
- good.c
- DomainTest
- bad.c
- Findings
- step
- .test_bit_tests
- narrow.c
- relative_target
- mcv
- fp.c
- Aff
- analyzer.py
- test_mcv.py
- load
- contract.py
- common.py
- parse_aff
- Mem
- make_run
- decode
- skipUnless
- switch.c
- domain.py
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- fields.c
- execute
- .test_congruences_survive_truncation
- __main__.py
- gen_function
- leq
- sse.py
- run_concrete
- PtrTest
- check_ret
- low_bits
- FieldTest

## God Nodes (most connected - your core abstractions)
1. `Aff` - 89 edges
2. `step()` - 47 edges
3. `leq()` - 39 edges
4. `load()` - 39 edges
5. `build()` - 36 edges
6. `certify_all()` - 35 edges
7. `exact()` - 33 edges
8. `amax()` - 32 edges
9. `configs()` - 31 edges
10. `_analyze()` - 30 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `DataTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `PtrTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `_bind()` --calls--> `srange()`  [EXTRACTED]
  tests/emu.py → mcv/domain.py

## Import Cycles
- None detected.

## Communities (50 total, 17 thin omitted)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "execute"
Cohesion: 0.20
Nodes (12): bits_of(), convert(), execute(), test(), f_of(), fop(), int_to_f32(), join() (+4 more)

### Community 3 - "emu.py"
Cohesion: 0.16
Nodes (8): _bind(), contains(), _covers(), Cpu, _eval(), run_checked(), SoundnessBug, Syms

### Community 4 - "amax"
Cohesion: 0.17
Nodes (14): fix(), amax(), amin(), access(), check_args(), granted(), hull(), bound() (+6 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "certify_all"
Cohesion: 0.14
Nodes (5): verify_function(), build(), bad_elf(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "step"
Cohesion: 0.12
Nodes (25): const_of(), exact(), iv_add(), rng(), vadd(), vconst(), vsub(), within() (+17 more)

### Community 13 - ".test_bit_tests"
Cohesion: 0.29
Nodes (3): and_parity(), bit_flags(), bit_test()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "Aff"
Cohesion: 0.11
Nodes (5): bound(), Aff, divisible(), dsym(), data_ptr()

### Community 19 - "analyzer.py"
Cohesion: 0.06
Nodes (51): _accepted(), _analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+43 more)

### Community 20 - "test_mcv.py"
Cohesion: 0.20
Nodes (6): fmt_op(), _canon_mem(), canon_mine(), canon_objdump(), objdump(), sse_lines()

### Community 21 - "load"
Cohesion: 0.13
Nodes (4): certify_all(), verify_all(), GoodTest, load()

### Community 22 - "contract.py"
Cohesion: 0.13
Nodes (8): Contract, Function, Image, load_contracts(), load_types(), pointee(), Section, Type

### Community 24 - "parse_aff"
Cohesion: 0.14
Nodes (11): parse_aff(), val_from_json(), Ctx, entails(), Violation, Reject, state_from_json(), symbols() (+3 more)

### Community 25 - "Mem"
Cohesion: 0.27
Nodes (3): Mem, pick(), SemanticsFuzzTest

### Community 26 - "make_run"
Cohesion: 0.20
Nodes (3): HistoryTest, make_run(), new_obj()

### Community 27 - "decode"
Cohesion: 0.24
Nodes (9): decode(), imm(), modrm(), R(), sse(), u8(), Unsupported, DecoderTest (+1 more)

### Community 28 - "skipUnless"
Cohesion: 0.11
Nodes (7): BadTest, CallTest, DataTest, HalfTest, PairTest, TableTest, VecTest

### Community 30 - "domain.py"
Cohesion: 0.11
Nodes (22): constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), empty(), iv_neg(), iv_scale(), meet_reg() (+14 more)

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

### Community 37 - "fields.c"
Cohesion: 0.24
Nodes (4): vget(), vlast(), vsum(), vtwice()

### Community 39 - "execute"
Cohesion: 0.24
Nodes (10): execute(), ea(), get(), put(), zs(), _mask(), _sign(), xget() (+2 more)

### Community 41 - "__main__.py"
Cohesion: 0.22
Nodes (5): load_elf(), _load(), main(), fmt(), Insn

### Community 42 - "gen_function"
Cohesion: 0.53
Nodes (5): reg_name(), gen_function(), branch(), gen_sse(), R()

### Community 43 - "leq"
Cohesion: 0.15
Nodes (9): with_facts(), _combine(), hi_le(), iv_entails(), _le0(), leq(), lo_ge(), _slack() (+1 more)

### Community 47 - "check_ret"
Cohesion: 0.40
Nodes (4): check_ret(), do_call(), sp_off(), tail_call()

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 273 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **17 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `emu.py`, `amax`, `DomainTest`, `.test_congruences_survive_truncation`, `leq`, `step`, `.test_bit_tests`, `PtrTest`, `check_ret`, `analyzer.py`, `test_mcv.py`, `contract.py`, `parse_aff`, `skipUnless`, `domain.py`?**
  _High betweenness centrality (0.096) - this node is a cross-community bridge._
- **Are the 9 inferred relationships involving `Aff` (e.g. with `Contract` and `and_symbolic()`) actually correct?**
  _`Aff` has 9 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `certify_all` to `analyze`, `__main__.py`, `PtrTest`, `analyzer.py`, `test_mcv.py`, `load`, `parse_aff`, `skipUnless`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Should `certify_all` be split into smaller, more focused modules?**
  _Cohesion score 0.14333333333333334 - nodes in this community are weakly interconnected._
- **Why does `load()` connect `load` to `analyze`, `certify_all`, `__main__.py`, `PtrTest`, `FieldTest`, `analyzer.py`, `test_mcv.py`, `contract.py`, `make_run`, `skipUnless`, `configs`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._