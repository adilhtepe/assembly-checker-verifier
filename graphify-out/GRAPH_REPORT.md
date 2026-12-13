# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 18 files · ~18,599 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 1, .s 1)

## Summary
- 324 nodes · 861 edges · 20 communities (16 shown, 4 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 14 edges (avg confidence: 0.95)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `efb3178e`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- semantics.py
- verify_function
- decode
- emu.py
- analyzer.py
- domain.py
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- Aff
- test_fuzz.py
- refine
- amax
- leq
- and_symbolic
- .check_elf

## God Nodes (most connected - your core abstractions)
1. `step()` - 37 edges
2. `Aff` - 34 edges
3. `decode()` - 22 edges
4. `refine()` - 18 edges
5. `run_checked()` - 17 edges
6. `analyze()` - 16 edges
7. `amax()` - 16 edges
8. `leq()` - 16 edges
9. `iv()` - 16 edges
10. `within()` - 14 edges

## Surprising Connections (you probably didn't know these)
- `GoodTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `TamperTest` --uses--> `Reject`  [INFERRED]
  tests/test_mcv.py → mcv/verifier.py
- `DomainTest` --uses--> `Symbols`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `DomainTest` --uses--> `Aff`  [INFERRED]
  tests/test_mcv.py → mcv/domain.py
- `run_checked()` --calls--> `Ctx`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (20 total, 4 thin omitted)

### Community 0 - "semantics.py"
Cohesion: 0.18
Nodes (19): const_of(), rng(), vadd(), vconst(), vscale(), access(), and_parity(), check_ret() (+11 more)

### Community 1 - "verify_function"
Cohesion: 0.21
Nodes (9): certify_all(), verify_function(), build(), configs(), bad_elf(), BadTest, GoodTest, load() (+1 more)

### Community 2 - "decode"
Cohesion: 0.16
Nodes (8): Contract, Function, load_contracts(), load_elf(), parse_aff(), _load(), main(), verify_all()

### Community 3 - "emu.py"
Cohesion: 0.07
Nodes (21): contains(), Cpu, _eval(), execute(), ea(), get(), put(), zs() (+13 more)

### Community 4 - "analyzer.py"
Cohesion: 0.08
Nodes (29): analyze(), insn(), merge(), succs(), join(), _join_env(), _join_val(), _same() (+21 more)

### Community 5 - "domain.py"
Cohesion: 0.18
Nodes (13): divisible(), hi_le(), iv(), iv_add(), iv_entails(), iv_neg(), iv_scale(), lo_ge() (+5 more)

### Community 6 - "test_mcv.py"
Cohesion: 0.16
Nodes (6): have(), run(), _canon_mem(), canon_objdump(), mutate(), objdump()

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
Cohesion: 0.11
Nodes (3): Aff, Symbols, DomainTest

### Community 14 - "test_fuzz.py"
Cohesion: 0.18
Nodes (6): fmt(), fmt_op(), Insn, reg_name(), gen_function(), R()

### Community 15 - "refine"
Cohesion: 0.24
Nodes (8): constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), empty(), _set_range(), srange(), refine()

### Community 16 - "amax"
Cohesion: 0.43
Nodes (7): _bound(), amax(), amin(), within(), do_call(), _in_region(), signed_ok()

### Community 17 - "leq"
Cohesion: 0.29
Nodes (5): derived(), leq(), residue(), tighter_hi(), tighter_lo()

### Community 18 - "and_symbolic"
Cohesion: 0.32
Nodes (5): dsym(), exact(), alu(), and_symbolic(), unsigned_ok()

## Knowledge Gaps
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `semantics.py`, `decode`, `analyzer.py`, `domain.py`, `test_mcv.py`, `refine`, `amax`, `leq`, `and_symbolic`?**
  _High betweenness centrality (0.082) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `Aff` (e.g. with `_join_val()` and `and_symbolic()`) actually correct?**
  _`Aff` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06693877551020408 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `analyzer.py` to `decode`, `emu.py`, `test_mcv.py`, `test_fuzz.py`, `.check_elf`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.07890070921985816 - nodes in this community are weakly interconnected._
- **Why does `step()` connect `semantics.py` to `emu.py`, `analyzer.py`, `domain.py`, `Aff`, `refine`, `amax`, `and_symbolic`?**
  _High betweenness centrality (0.048) - this node is a cross-community bridge._
- **Should `Aff` be split into smaller, more focused modules?**
  _Cohesion score 0.10952380952380952 - nodes in this community are weakly interconnected._