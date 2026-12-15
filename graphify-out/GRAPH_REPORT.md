# Graph Report - assembly-checker-verifier  (2026-12-16)

## Corpus Check
- 86 files · ~154,995 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 23 file(s) not represented in the graph (top: .s 19, (none) 3, .lean 1)
- WARNING: 23 of 109 files seen (21%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 1556 nodes · 4592 edges · 76 communities (57 shown, 19 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 391 edges (avg confidence: 0.77)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `04565c57`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- run_concrete
- test
- certify_all
- domain.rs
- lane_result
- u64
- rel.c
- good.c
- x86.rs
- bad.c
- domain.py
- Findings
- _leq
- contract.rs
- narrow.c
- cold.c
- mcv
- fp.c
- analyzer.py
- Json
- test_mcv.py
- certify_all
- execute
- verifier.rs
- clamp.c
- proofs.yml
- execute
- decode
- Op
- decode
- rust_diff.py
- configs
- fnptr.c
- .modrm
- Aff
- globals.c
- fields.c
- __main__.py
- mutants
- Base
- steps
- steps
- switch.c
- step
- step
- step
- sym
- Mem
- elf.rs
- emu_x87.py
- refine
- sse.py
- RustTest
- Aff
- test_fuzz.py
- Terms
- emu.py
- mcv — certificate-based safety verification of x86-64 machine code
- main.rs
- test_mcv.py
- heap.c
- Symbols
- BitsTest
- Val
- Contracts<'a>
- Kind

## God Nodes (most connected - your core abstractions)
1. `Aff` - 92 edges
2. `certify_all()` - 60 edges
3. `build()` - 57 edges
4. `step()` - 57 edges
5. `load()` - 56 edges
6. `step()` - 53 edges
7. `Val` - 52 edges
8. `Sym` - 49 edges
9. `configs()` - 47 edges
10. `Aff` - 47 edges

## Surprising Connections (you probably didn't know these)
- `Porting notes (Python mcv -> Rust)` --references--> `strip()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py
- `Formal proofs` --references--> `Aff`  [INFERRED]
  README.md → mcv/domain.py
- `Porting notes (Python mcv -> Rust)` --references--> `_known_residues()`  [INFERRED]
  rust/PORTING.md → mcv/domain.py
- `Formal proofs` --references--> `_residue()`  [INFERRED]
  README.md → mcv/domain.py
- `Porting notes (Python mcv -> Rust)` --references--> `entails()`  [INFERRED]
  rust/PORTING.md → mcv/semantics.py

## Import Cycles
- None detected.

## Communities (76 total, 19 thin omitted)

### Community 0 - "run_concrete"
Cohesion: 0.16
Nodes (5): run_concrete(), make_run(), new_obj(), parsed(), reaches()

### Community 1 - "test"
Cohesion: 0.09
Nodes (21): jobs, test, python, name, on, pull_request, push, workflow_dispatch (+13 more)

### Community 2 - "certify_all"
Cohesion: 0.08
Nodes (6): verify_function(), bad_elf(), ClampTest, HistoryTest, MaskTest, TamperTest

### Community 3 - "domain.rs"
Cohesion: 0.10
Nodes (59): add_fact(), add_term(), Aff, amax(), amin(), Builder, combine(), constrain_eq0() (+51 more)

### Community 4 - "lane_result"
Cohesion: 0.23
Nodes (17): Assumed, Never, New, Same, Lane, lane0(), lane_assume(), C (+9 more)

### Community 5 - "u64"
Cohesion: 0.17
Nodes (18): count_above(), horner(), ldmax(), ldscale(), ldsum(), mean(), narrow(), round_all() (+10 more)

### Community 6 - "rel.c"
Cohesion: 0.29
Nodes (6): copy_back(), interleave(), pack(), reverse(), spread(), zero_down()

### Community 7 - "good.c"
Cohesion: 0.26
Nodes (11): copy(), count(), fill(), first(), get(), local(), max(), pair() (+3 more)

### Community 8 - "x86.rs"
Cohesion: 0.08
Nodes (31): AVX, COMPARES, LEGACY_MNEMONICS, MEM_ONLY, MNEMONICS, PREDICATES, SHIFTS, TABLE (+23 more)

### Community 9 - "bad.c"
Cohesion: 0.43
Nodes (4): fill_too_far(), get_unchecked(), smash(), sum_off_by_one()

### Community 10 - "domain.py"
Cohesion: 0.06
Nodes (34): with_facts(), base_sym(), constrain_eq0(), constrain_le0(), constrain_mod(), constrain_ne0(), divisible(), hi_le() (+26 more)

### Community 11 - "Findings"
Cohesion: 0.11
Nodes (18): 10. Confidence: medium (votes: 3-0), 1. Confidence: high (votes: 3-0 on all merged claims), 2. Confidence: high (votes: 3-0 on all merged claims), 3. Confidence: high (votes: 3-0 on all merged claims), 4. Confidence: medium (votes: 3-0), 5. Confidence: medium (votes: 3-0), 6. Confidence: medium (votes: 3-0), 7. Confidence: medium (votes: 3-0) (+10 more)

### Community 12 - "_leq"
Cohesion: 0.25
Nodes (5): _combine(), _known_residues(), _le0(), _leq(), _slack()

### Community 13 - "contract.rs"
Cohesion: 0.13
Nodes (22): ARG_REGS, Callees<'a>, Contract, Contracts, digits(), keys_within(), load_types(), lookup() (+14 more)

### Community 15 - "cold.c"
Cohesion: 0.52
Nodes (5): cfill(), checked_get(), csum(), fail(), slow()

### Community 17 - "fp.c"
Cohesion: 0.22
Nodes (7): bcopy16(), count_pos(), dscale(), dsum(), fmax_of(), iadd(), trunc_all()

### Community 18 - "analyzer.py"
Cohesion: 0.05
Nodes (62): _accepted(), _analyze(), after(), around(), certificate(), fixpoint(), merge(), flows() (+54 more)

### Community 19 - "Json"
Cohesion: 0.17
Nodes (11): Json, Arr, Bool, Float, Int, Null, Obj, Str (+3 more)

### Community 20 - "test_mcv.py"
Cohesion: 0.14
Nodes (6): avx_lines(), bmi_lines(), DecoderTest, objdump(), sse_lines(), x87_lines()

### Community 21 - "certify_all"
Cohesion: 0.06
Nodes (5): certify_all(), verify_all(), build(), GoodTest, load()

### Community 22 - "execute"
Cohesion: 0.24
Nodes (10): one(), bits_of(), convert(), execute(), test(), f_of(), fop(), int_to_f32() (+2 more)

### Community 23 - "verifier.rs"
Cohesion: 0.13
Nodes (13): YMM, Inv, MAX_CASES, offset(), parse_aff(), region(), state_from_json(), symbols() (+5 more)

### Community 24 - "clamp.c"
Cohesion: 0.60
Nodes (3): copy_min(), head32(), mdot()

### Community 25 - "proofs.yml"
Cohesion: 0.11
Nodes (17): jobs, lean, runs-on, steps, timeout-minutes, name, on, pull_request (+9 more)

### Community 26 - "execute"
Cohesion: 0.14
Nodes (15): execute(), f(), full(), halves(), J(), setv(), fma(), _Ins (+7 more)

### Community 27 - "decode"
Cohesion: 0.25
Nodes (11): decode(), bmi(), imm(), modrm(), R(), sse(), u8(), vec() (+3 more)

### Community 28 - "Op"
Cohesion: 0.36
Nodes (10): kind(), Op, I, M, R, X, Y, vec() (+2 more)

### Community 29 - "decode"
Cohesion: 0.20
Nodes (9): decode(), fmt(), Insn, legacy_entry(), T, sse_entry(), static_name(), x87_mem() (+1 more)

### Community 30 - "rust_diff.py"
Cohesion: 0.09
Nodes (17): Porting notes (Python mcv -> Rust), have(), run(), elves(), fuzz(), json_fuzz(), doc(), main() (+9 more)

### Community 32 - "fnptr.c"
Cohesion: 0.17
Nodes (3): call_opt(), map(), read_pair()

### Community 33 - ".modrm"
Cohesion: 0.54
Nodes (4): Dec, Dec<'a>, Res, vex()

### Community 34 - "Aff"
Cohesion: 0.11
Nodes (16): Ctx<'a>, instantiate(), Layout, Elem, Fields, ptr_slot(), ro_field(), Slot (+8 more)

### Community 35 - "globals.c"
Cohesion: 0.29
Nodes (4): fill8(), init(), lookup(), sum_buf()

### Community 37 - "fields.c"
Cohesion: 0.19
Nodes (5): psum(), vget(), vlast(), vsum(), vtwice()

### Community 38 - "__main__.py"
Cohesion: 0.07
Nodes (15): analyze(), Function, Image, load_elf(), Section, _attempt(), _certify_one(), _load() (+7 more)

### Community 40 - "mutants"
Cohesion: 0.09
Nodes (21): jobs, mutants, shard, runs-on, steps, strategy, timeout-minutes, name (+13 more)

### Community 41 - "Base"
Cohesion: 0.50
Nodes (4): Base, None, Reg, Rip

### Community 42 - "steps"
Cohesion: 0.09
Nodes (21): runs-on, steps, timeout-minutes, MCV_SPECS, MCV_TAMPER, jobs, compare, name (+13 more)

### Community 43 - "steps"
Cohesion: 0.11
Nodes (18): GH_TOKEN, jobs, release, name, on, push, permissions, contents (+10 more)

### Community 45 - "step"
Cohesion: 0.11
Nodes (67): Callees, exact(), rng(), top(), vadd(), vconst(), vsub(), zero() (+59 more)

### Community 46 - "step"
Cohesion: 0.08
Nodes (26): dsym(), exact(), flat(), low_bits(), vscale(), within(), and_symbolic(), arg_value() (+18 more)

### Community 47 - "step"
Cohesion: 0.07
Nodes (39): fix(), amax(), amin(), const_of(), empty(), rng(), vadd(), vconst() (+31 more)

### Community 48 - "sym"
Cohesion: 0.26
Nodes (12): base_sym(), meet_reg(), Reg, sym(), typed(), Loc, Mem, None (+4 more)

### Community 49 - "Mem"
Cohesion: 0.19
Nodes (3): Mem, AvxFuzzTest, run_avx_fuzz()

### Community 51 - "elf.rs"
Cohesion: 0.23
Nodes (10): cold_home(), cstr(), Function, Image, load_elf(), Section, Sh, u16le() (+2 more)

### Community 53 - "emu_x87.py"
Cohesion: 0.28
Nodes (3): execute(), _run(), _stub()

### Community 55 - "refine"
Cohesion: 0.35
Nodes (12): Interval, iv(), iv_add(), iv_neg(), iv_scale(), topi(), with_hi(), with_lo() (+4 more)

### Community 59 - "Aff"
Cohesion: 0.08
Nodes (17): _propose(), covers(), harvest(), holds(), known(), Aff, residue(), _residue() (+9 more)

### Community 60 - "test_fuzz.py"
Cohesion: 0.13
Nodes (13): reg_name(), gen_avx(), gen_avx_function(), gen_bmi(), gen_function(), branch(), gen_sse(), gen_x87_function() (+5 more)

### Community 61 - "Terms"
Cohesion: 0.19
Nodes (7): &'a Terms, Terms, Heap, T0, T1, T2, H

### Community 62 - "emu.py"
Cohesion: 0.11
Nodes (17): _bind(), allowed(), contains(), _covers(), Cpu, _eval(), execute(), get() (+9 more)

### Community 64 - "mcv — certificate-based safety verification of x86-64 machine code"
Cohesion: 0.12
Nodes (13): name(), reaches(), pointee(), Assumptions (the trusted base beyond the code), Contracts, How it works, Layout, License (+5 more)

### Community 65 - "main.rs"
Cohesion: 0.33
Nodes (8): bench(), callees(), check_part(), dec_lines(), dis_all(), json_lines(), main(), verify()

### Community 66 - "test_mcv.py"
Cohesion: 0.05
Nodes (24): Contract, load_contracts(), load_types(), Type, fmt_op(), AvxTest, BadTest, BmiTest (+16 more)

### Community 76 - "heap.c"
Cohesion: 0.18
Nodes (4): Evidence, L(), first_bytes(), nth()

### Community 80 - "Val"
Cohesion: 0.17
Nodes (27): const_of(), Low, low_bits(), Int, Name, TooLong, Val, vscale() (+19 more)

### Community 82 - "Kind"
Cohesion: 0.67
Nodes (3): Kind, Region, Stack

## Knowledge Gaps
- **29 isolated node(s):** `Callees<'a>`, `mcv`, `Bool`, `Float`, `Int` (+24 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 503 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **19 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Evidence` connect `heap.c` to `mcv — certificate-based safety verification of x86-64 machine code`, `execute`?**
  _High betweenness centrality (0.057) - this node is a cross-community bridge._
- **Are the 31 inferred relationships involving `Int` (e.g. with `access()` and `bit_length()`) actually correct?**
  _`Int` has 31 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Callees<'a>`, `mcv`, `Bool` to the rest of the system?**
  _29 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `test` be split into smaller, more focused modules?**
  _Cohesion score 0.09090909090909091 - nodes in this community are weakly interconnected._
- **Why does `nth()` connect `heap.c` to `u64`?**
  _High betweenness centrality (0.056) - this node is a cross-community bridge._
- **Are the 18 inferred relationships involving `step()` (e.g. with `amax()` and `amin()`) actually correct?**
  _`step()` has 18 INFERRED edges - model-reasoned connections that need verification._
- **Should `certify_all` be split into smaller, more focused modules?**
  _Cohesion score 0.08199643493761141 - nodes in this community are weakly interconnected._