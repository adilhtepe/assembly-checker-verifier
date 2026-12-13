# Graph Report - assembly-checker-verifier  (2026-12-13)

## Corpus Check
- 18 files · ~19,174 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 1, .s 1)

## Summary
- 324 nodes · 860 edges · 21 communities (15 shown, 6 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 9 edges (avg confidence: 0.95)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `17165f5e`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- semantics.py
- verify_function
- decode
- emu.py
- analyzer.py
- refine
- test_mcv.py
- good.c
- mcv — certificate-based safety verification of x86-64 machine code
- bad.c
- Aff
- test_fuzz.py
- domain.py
- step
- leq
- and_symbolic
- .check_elf
- Symbols

## God Nodes (most connected - your core abstractions)
1. `step()` - 37 edges
2. `Aff` - 31 edges
3. `decode()` - 22 edges
4. `refine()` - 18 edges
5. `run_checked()` - 17 edges
6. `amax()` - 16 edges
7. `leq()` - 16 edges
8. `analyze()` - 16 edges
9. `iv()` - 16 edges
10. `verify_function()` - 14 edges

## Surprising Connections (you probably didn't know these)
- `DecoderTest` --uses--> `Unsupported`  [INFERRED]
  tests/test_mcv.py → mcv/x86.py
- `run_checked()` --calls--> `Ctx`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `initial_state()`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `step()`  [EXTRACTED]
  tests/emu.py → mcv/semantics.py
- `run_checked()` --calls--> `decode()`  [EXTRACTED]
  tests/emu.py → mcv/x86.py

## Import Cycles
- None detected.

## Communities (21 total, 6 thin omitted)

### Community 0 - "semantics.py"
Cohesion: 0.28
Nodes (10): const_of(), rng(), vconst(), and_parity(), ea(), fit(), read(), regof() (+2 more)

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
Nodes (27): analyze(), insn(), merge(), succs(), join(), _join_env(), _join_val(), _same() (+19 more)

### Community 5 - "refine"
Cohesion: 0.36
Nodes (6): empty(), iv(), with_hi(), with_lo(), _exclude(), refine()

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

### Community 14 - "test_fuzz.py"
Cohesion: 0.18
Nodes (6): fmt(), fmt_op(), Insn, reg_name(), gen_function(), R()

### Community 15 - "domain.py"
Cohesion: 0.16
Nodes (14): constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), is_top(), iv_add(), iv_neg(), iv_scale() (+6 more)

### Community 16 - "step"
Cohesion: 0.24
Nodes (14): _bound(), amax(), amin(), within(), access(), check_ret(), do_call(), _in_region() (+6 more)

### Community 17 - "leq"
Cohesion: 0.16
Nodes (10): derived(), divisible(), hi_le(), iv_entails(), leq(), lo_ge(), residue(), tighter_hi() (+2 more)

### Community 18 - "and_symbolic"
Cohesion: 0.32
Nodes (5): dsym(), exact(), alu(), and_symbolic(), unsigned_ok()

## Knowledge Gaps
- **6 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Aff` connect `Aff` to `semantics.py`, `decode`, `analyzer.py`, `refine`, `test_mcv.py`, `domain.py`, `step`, `leq`, `and_symbolic`?**
  _High betweenness centrality (0.078) - this node is a cross-community bridge._
- **Should `emu.py` be split into smaller, more focused modules?**
  _Cohesion score 0.06693877551020408 - nodes in this community are weakly interconnected._
- **Why does `decode()` connect `analyzer.py` to `decode`, `emu.py`, `test_mcv.py`, `test_fuzz.py`, `.check_elf`?**
  _High betweenness centrality (0.050) - this node is a cross-community bridge._
- **Should `analyzer.py` be split into smaller, more focused modules?**
  _Cohesion score 0.08383838383838384 - nodes in this community are weakly interconnected._
- **Why does `step()` connect `step` to `semantics.py`, `emu.py`, `analyzer.py`, `refine`, `Aff`, `domain.py`, `leq`, `and_symbolic`?**
  _High betweenness centrality (0.047) - this node is a cross-community bridge._
- **Should `Aff` be split into smaller, more focused modules?**
  _Cohesion score 0.1323529411764706 - nodes in this community are weakly interconnected._