# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 58 files · ~72,000 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 15 file(s) not represented in the graph (top: .s 13, (none) 2)

## Summary
- 785 nodes · 2133 edges · 51 communities (38 shown, 13 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 42 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `65e41a08`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- analyze
- test
- emu.py
- exact
- amax
- u64
- build
- good.c
- Function
- bad.c
- Findings
- semantics.py
- const_of
- narrow.c
- cold.c
- mcv
- fp.c
- Aff
- analyzer.py
- x86.py
- load
- contract.py
- test_mcv.py
- clamp.c
- Mem
- make_run
- .check_elf
- PairTest
- switch.c
- DomainTest
- configs
- fnptr.c
- mcv — certificate-based safety verification of x86-64 machine code
- heap.c
- globals.c
- fields.c
- parse_aff
- __main__.py
- test_fuzz.py
- domain.py
- derived
- decode
- check_args
- step
- exact
- ClampTest

## God Nodes (most connected - your core abstractions)
1. `Aff` - 88 edges
2. `step()` - 50 edges
3. `load()` - 46 edges
4. `build()` - 43 edges
5. `certify_all()` - 42 edges
6. `leq()` - 39 edges
7. `configs()` - 37 edges
8. `verify_all()` - 34 edges
9. `exact()` - 34 edges
10. `amax()` - 33 edges

## Surprising Connections (you probably didn't know these)
- `Evidence` --references--> `nth()`  [INFERRED]
  README.md → tests/programs/heap.c
- `HalfTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `DataTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `PtrTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py

## Import Cycles
- None detected.

## Communities (51 total, 13 thin omitted)

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "emu.py"
Cohesion: 0.06
Nodes (33): _add(), _arith(), _bind(), contains(), _covers(), Cpu, _eval(), execute() (+25 more)

### Community 3 - "exact"
Cohesion: 0.17
Nodes (11): base_sym(), exact(), iv(), iv_add(), iv_neg(), iv_scale(), typed(), vsub() (+3 more)

### Community 4 - "amax"
Cohesion: 0.26
Nodes (11): _scrub(), fix(), amax(), amin(), access(), hull(), bound(), load() (+3 more)

### Community 5 - "u64"
Cohesion: 0.21
Nodes (14): block4(), fill_rows(), isort(), pairs(), rev_rows(), spread_sums(), sums_down(), tri() (+6 more)

### Community 6 - "build"
Cohesion: 0.11
Nodes (7): Reject, verify_function(), bad_elf(), ColdTest, load(), mutate(), TamperTest

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "semantics.py"
Cohesion: 0.18
Nodes (12): constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), empty(), _set_range(), srange(), _in_region() (+4 more)

### Community 13 - "const_of"
Cohesion: 0.21
Nodes (7): const_of(), alu(), and_parity(), and_symbolic(), bit_flags(), bit_test(), unsigned_ok()

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "Aff"
Cohesion: 0.11
Nodes (8): bound(), Aff, dsym(), vadd(), vscale(), data_ptr(), ea(), scaled()

### Community 19 - "analyzer.py"
Cohesion: 0.07
Nodes (46): _accepted(), _analyze(), around(), certificate(), fixpoint(), merge(), flows(), insn() (+38 more)

### Community 20 - "x86.py"
Cohesion: 0.38
Nodes (4): fmt(), fmt_op(), Insn, canon_mine()

### Community 21 - "load"
Cohesion: 0.12
Nodes (4): certify_all(), verify_all(), build(), GoodTest

### Community 22 - "contract.py"
Cohesion: 0.23
Nodes (5): Contract, load_contracts(), load_types(), pointee(), Type

### Community 23 - "test_mcv.py"
Cohesion: 0.12
Nodes (4): have(), run(), FieldTest, ReloadTest

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "Mem"
Cohesion: 0.27
Nodes (3): Mem, pick(), SemanticsFuzzTest

### Community 26 - "make_run"
Cohesion: 0.17
Nodes (5): run_concrete(), HistoryTest, make_run(), new_obj(), parsed()

### Community 27 - ".check_elf"
Cohesion: 0.18
Nodes (5): _canon_mem(), canon_objdump(), DecoderTest, objdump(), sse_lines()

### Community 28 - "PairTest"
Cohesion: 0.08
Nodes (7): BadTest, CallTest, DataTest, PairTest, PtrTest, TableTest, VecTest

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

### Community 40 - "parse_aff"
Cohesion: 0.17
Nodes (10): loop_syms(), parse_aff(), val_from_json(), Ctx, entails(), Violation, state_from_json(), symbols() (+2 more)

### Community 41 - "__main__.py"
Cohesion: 0.23
Nodes (4): load_elf(), Section, _load(), main()

### Community 42 - "test_fuzz.py"
Cohesion: 0.26
Nodes (5): reg_name(), gen_function(), branch(), gen_sse(), R()

### Community 43 - "domain.py"
Cohesion: 0.17
Nodes (9): divisible(), hi_le(), is_top(), iv_entails(), leq(), lo_ge(), tighter_hi(), tighter_lo() (+1 more)

### Community 44 - "derived"
Cohesion: 0.14
Nodes (9): _Any, _combine(), derived(), _known_residues(), _le0(), residue(), _residue(), _slack() (+1 more)

### Community 45 - "decode"
Cohesion: 0.33
Nodes (8): decode(), imm(), modrm(), R(), sse(), u8(), Unsupported, reaches()

### Community 46 - "check_args"
Cohesion: 0.22
Nodes (5): check_args(), granted(), narrow(), points_to(), signed_ok()

### Community 47 - "step"
Cohesion: 0.12
Nodes (14): check_ret(), do_call(), forget_mem(), indirect_callee(), mkey(), note_entry(), read(), regof() (+6 more)

### Community 48 - "exact"
Cohesion: 0.17
Nodes (11): flat(), low_bits(), rng(), vconst(), within(), arg_value(), fit(), sext() (+3 more)

## Knowledge Gaps
- **1 isolated node(s):** `mcv`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 290 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **13 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `emu.py`, `exact`, `amax`, `parse_aff`, `domain.py`, `derived`, `semantics.py`, `const_of`, `check_args`, `exact`, `step`, `analyzer.py`, `contract.py`, `test_mcv.py`, `PairTest`, `DomainTest`?**
  _High betweenness centrality (0.085) - this node is a cross-community bridge._
- **Are the 8 inferred relationships involving `Aff` (e.g. with `and_symbolic()` and `check_ret()`) actually correct?**
  _`Aff` has 8 INFERRED edges - model-reasoned connections that need verification._
- **What connects `mcv` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `load()` connect `build` to `analyze`, `__main__.py`, `exact`, `ClampTest`, `load`, `contract.py`, `test_mcv.py`, `make_run`, `PairTest`, `configs`?**
  _High betweenness centrality (0.027) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06144393241167435 - nodes in this community are weakly interconnected._
- **Why does `verify_function()` connect `build` to `analyze`, `parse_aff`, `__main__.py`, `ClampTest`, `analyzer.py`, `load`, `test_mcv.py`, `PairTest`?**
  _High betweenness centrality (0.025) - this node is a cross-community bridge._