# Machine code verification: research report

Produced on 2026-12-13 by the deep-research workflow (web search, source fetch, three-vote adversarial check of each claim). The raw result, with every source and vote, is in `machine-code-verification.json` next to this file.

## Question

Machine code verification: what is the state of the art in reliably and cheaply verifying safety properties (memory safety, control-flow integrity, stack discipline) of x86-64 and other machine code without trusting the compiler? Cover (1) proof-carrying code and certificate-checking designs where an untrusted analyzer emits invariants and a small trusted checker validates them in one pass (Necula's PCC, foundational PCC, typed assembly language, eBPF verifier and its proof-carrying proposals, WebAssembly validation, Native Client / RockSalt / VeriWasm style sandboxing checkers); (2) abstract-interpretation domains used on binaries for loop invariants, including relational and congruence/modular domains and how tools handle compiler-unrolled and nested loops; (3) the size and assurance of the trusted computing base in each approach, including formally verified checkers and machine-checked ISA semantics (Sail, K x86-64, CompCert, seL4 binary verification / translation validation); (4) known soundness bugs and failure modes in deployed verifiers and how they were found (fuzzing, differential testing against real CPUs, mutation testing); (5) measured costs: verification throughput, certificate size relative to code, and false-alarm rates on optimized compiler output. Prefer primary sources (papers, project documentation) and note where claims conflict or are dated.

## Summary

The verified evidence supports one consistent design: an untrusted analyzer or code producer supplies invariants, and a small trusted checker re-derives the safety argument, so a wrong invariant can cause rejection but never unsound acceptance. The surviving claims cover only part of the question (classic and foundational PCC, VeriWasm, three binary-level abstract domains, BINSEC/Codex); the eBPF verifier, WebAssembly validation, NaCl/RockSalt, Sail, K x86-64, CompCert and seL4 translation validation are not covered. The guarantee is only as good as the trusted base, and that base varies widely: about 4,000 lines for Necula and Lee's Alpha prototype, 23,000 lines of C for the Cedilla VCGen (which had soundness errors that escaped testing), and roughly 1,200-1,600 lines of machine specification for Appel's foundational PCC Sparc subset. The most recent x86-64 data point, VeriWasm (2021), checks SFI safety on Lucet output with zero false positives on 119 modules at a median 1.7 s per module, but its disassembler and lifter remain trusted and its Coq proof covers a model, not the Rust code. For loop invariants on binaries, tools combine interval-plus-congruence domains with affine relations or polyhedra and widening; BINSEC/Codex verified small kernels across -O1 to -O3 with under 1% manual annotation and 2 false alarms on an industrial ARM kernel. No surviving claim gives certificate-size ratios or addresses compiler-unrolled loops directly.

## Method and coverage

- Search angles: 6; sources fetched: 26
- Claims extracted: 125; verified: 25 (confirmed 25, refuted 0); the rest were not checked for budget reasons
- Findings after merging: 10

## Findings

### 1. Confidence: high (votes: 3-0 on all merged claims)

Untrusted invariants with a trusted re-check are sound by construction: in PCC the producer's loop invariants are hints only, the consumer regenerates the verification condition itself, and a wrong invariant can make the VC unprovable or too strict but cannot admit a policy-violating program. Configurable PCC (Necula and Schneck 2003) pushes this further: the producer supplies most of the verifier, only an instruction decoder and a small core VCGen are trusted, and the core checks each run of the untrusted extension (result checking, translation-validation style) instead of proving it correct. Loop invariants, indirect jumps and calling conventions are all delegated to the untrusted side; the core simply fails on seeing the same program counter twice and implements the induction principle.

**Evidence.** Merges claims 8, 9, 13 (all 3-0). Hamlen 1998 (advised by Lee and Necula): 'Providing a wrong invariant can make the verification condition unprovable or overly strict, but it will never allow the safety policy to be violated.' Necula and Schneck LICS 2003: 'a VCGen that is mostly untrusted, using methods to verify each execution of the untrusted VCGen rather than the code itself'; 'the core VCGen will fail upon seeing the same value of the program counter twice ... This can be done entirely within an untrusted extension because the essence of induction is implemented by the core VCGen.' Qualifications: the guarantee is conditional on the consumer's VCGen, policy and proof checker being sound; CPCC's soundness proof is on paper (Appendix A), not mechanized; the authors call the expressiveness evidence preliminary; the proof checker and safety logic stay trusted.

Sources:
- <https://personal.utdallas.edu/~hamlen/x86pcc.pdf>
- <https://people.eecs.berkeley.edu/%7Enecula/Papers/vcgen_lics03.pdf>

### 2. Confidence: high (votes: 3-0 on all merged claims)

In conventional Necula-style PCC the trusted base is the weak point, and it grew with scale and with x86. The original Alpha prototype's VCGen plus proof checker was about 4,000 lines of C and LF, running in linear time in practice. The later Cedilla Systems (Special J) VCGen was 23,000 lines of C, and a VCGen bug means the wrong formula is proved and checked. Touchstone's trusted verifier code contained errors that escaped thorough testing (reported by C. League, 2001). An x86 port is expected to enlarge the VCGen further because each instruction needs its own derivation rule. Appel, and Hamid and Shao, state that conventional PCC, TAL and the JVM are each sound only if their VCGen, axioms, typing rules, checker, assembler or JIT/GC are bug-free.

**Evidence.** Merges claims 4, 5, 7, 10, 12, 14 (all 3-0). Appel LICS 2001: 'The VCgen is a fairly large program (23,000 lines of C in the Cedilla Systems implementation) ... A bug in the VCgen will lead to the wrong formula being proved and checked.' Necula and Schneck 2003: 'there were errors [13] in that code that escaped the thorough testing of the infrastructure' ([13] = League, Touchstone soundness bug report, personal communication). Hamlen 1998: 'together comprise only about 4000 lines of C and LF code and both tend to run in linear time'; 'the size of any x86 VCGen program is likely to be significantly larger than VCGen programs for RISC architectures.' The 4,000 and 23,000 figures describe different systems of different eras, so they qualify each other and do not conflict. The 23,000 figure belongs to Cedilla/Special J only, not Touchstone. The 4,000-line count is second-hand (undergraduate thesis), excludes the LF signature and runtime, and the VCGen's worst case is stated as trans-exponential. The x86 size statement is a hedged prediction with no measurement. The TCB criticisms come from the foundational-PCC camp; no details of the Touchstone bug are public.

Sources:
- <https://www.cs.princeton.edu/%7Eappel/papers/fpcc.pdf>
- <https://people.eecs.berkeley.edu/%7Enecula/Papers/vcgen_lics03.pdf>
- <https://flint.cs.yale.edu/flint/publications/rtpcc.pdf>
- <https://personal.utdallas.edu/~hamlen/x86pcc.pdf>

### 3. Confidence: high (votes: 3-0 on all merged claims)

Foundational PCC shrinks the trusted base to a machine specification, a safety definition, a general logic and its proof checker, with no trusted VCGen or language-specific typing rules. In Appel's Sparc prototype the machine description is a 151-line SLED decode spec expanded to 1,035 lines of higher-order logic in Twelf (estimated 500-600 with a better translator) plus about 600 lines of instruction semantics, for a subset without register windows or floating point. Hamid and Shao's variant trusts the machine encoding, operational semantics, safety definition, the calculus of inductive constructions and the Coq checker.

**Evidence.** Merges claims 5, 6, 11 (all 3-0). Appel 2001: 'foundational proof-carrying code is PCC with trusted components an order of magnitude smaller than previous PCC systems'; 'our translator expands this to 1035 lines of higher-order logic ... The semantic part is about 600 lines of logic, including the definition of modular arithmetic.' Hamid and Shao: 'We must trust that our encoding of the machine and its operational semantics, and the definition of safety, are correct. Along with the logic itself and the proof-checker implementation thereof, these make up most of our software trusted computing base.' Qualifications: these line counts cover the machine description only, not the logic axioms or the checker; the Coq kernel plus OCaml runtime is itself a large trusted artifact; both are 2001-2004 research prototypes on Sparc subsets or idealized machines, not x86-64; no cost or proof-size measurements survived verification for either.

Sources:
- <https://www.cs.princeton.edu/%7Eappel/papers/fpcc.pdf>
- <https://flint.cs.yale.edu/flint/publications/rtpcc.pdf>

### 4. Confidence: medium (votes: 3-0)

VeriWasm (NDSS 2021) is the most concrete x86-64 data point for compiler-untrusting SFI checking. It statically verifies linear-memory isolation, stack isolation and frame integrity, and control-flow safety on machine code emitted by the Lucet Wasm compiler. On 119 real modules (13 SPEC2006, Shootout, 2 Firefox libraries, 103 Fastly production modules) it reported zero false positives. Cost: mean 8.6 s and median 1.7 s per module on a single core, SPEC modules 6.7-19.4 s, Fastly modules 1-183.7 s, with about the top 1% of functions consuming 87% of the time; the authors judge this adequate for nightly builds and too slow for JIT use.

**Evidence.** Merges claims 0 and 2 (3-0). Paper: 'VeriWasm reports no false positives and validates most of these applications in less than twenty seconds'; 'Verification of real modules takes on average 8.6 seconds and a median time of 1.7 seconds'. Rated medium because it is one self-reported primary paper. Qualifications: zero false positives was reached after tuning (fuzzing with 2M Csmith and 20M Binaryen programs first exposed safe programs being rejected); the authors warn future optimizations such as range-based check hoisting could reintroduce false alarms; worst outliers are the Shootout module at 78 s (71 s in one function with a 4096-case switch) and one Fastly module at about 3 minutes; the corpus is dominated by Fastly modules; measurements are on Lucet 0.7, which has since been retired in favour of Wasmtime/Cranelift.

Sources:
- <https://par.nsf.gov/servlets/purl/10228509>

### 5. Confidence: medium (votes: 3-0)

VeriWasm's trusted base and proof scope are narrower than 'formally verified checker' suggests. The verifier is about 3,000 lines of Rust with an 1,800-line Coq soundness development (500 lines of proof), but the proof covers a Coq model of the analysis passes over an IL (w64) for the Lucet-emitted x86-64 subset. The Yaxpeax disassembler, CFG construction, the x86-64-to-IL lifting and the Wasm runtime remain trusted and unverified.

**Evidence.** Claim 1 (3-0). Paper: 'We only verify the analysis passes; we do not verify the disassembly, control-flow graph creation, or the translation from x86-64 to w64' and 'We implement VeriWasm in ≈3000 lines of Rust. The formal verification consists of ≈1800 lines of Coq, ≈500 lines of which are dedicated to proofs.' Single primary source; figures are as of 2021.

Sources:
- <https://par.nsf.gov/servlets/purl/10228509>

### 6. Confidence: medium (votes: 3-0)

Soundness failures in checkers cluster around oversimplified machine behaviour, and proof effort plus regression suites of historical bugs are what exposed them in the evidence gathered. Formalizing VeriWasm in Coq revealed unsound omissions in the early implementation, including not clearing abstract facts for callee-saved registers after calls and not requiring probestack before stack growth over 4 KB. VeriWasm detected all 11 bugs in a suite recreated from NaCl, MiSFIt, PittSFIeld and old Lucet bugs, one of which was a bug in the PittSFIeld verifier itself that accepted unsafe binaries. Separately, Touchstone's trusted verifier had errors that escaped thorough testing.

**Evidence.** Claims 3 and 7 (3-0). VeriWasm: 'Several times, we had oversimplified the behavior of x86-64, and as a result forgot to add checks for unsafe behavior ... Missing any of these edge cases leads to an unsound verifier.' Two further omissions are listed in the paper (rdi set to linear-memory base before calls; limiting caller-frame lookups to 8 KB). Qualifications: the 11-bug suite was built by the authors themselves, so it is a small self-selected regression set; the Coq proof found flaws in the model and analysis logic, not in the Rust code end to end. No surviving claim covers fuzzing-found bugs in deployed verifiers (for example eBPF), differential testing against real CPUs, or mutation testing.

Sources:
- <https://par.nsf.gov/servlets/purl/10228509>
- <https://people.eecs.berkeley.edu/%7Enecula/Papers/vcgen_lics03.pdf>

### 7. Confidence: medium (votes: 3-0)

Binary-level numeric domains for loop invariants combine intervals with congruences and add relational information on top. Value-set analysis (Balakrishnan and Reps 2004) uses reduced interval congruences, a 4-tuple (a,b,c,d) denoting a*[b,c]+d (later renamed strided intervals). It widens at one node per CFG cycle, uses 'widening-up-to' adapted to this domain, and recovers bounds on registers that do not control the loop from a separate affine-relation analysis over the registers (back-edge r2 <= 20 plus r1 = 4*r2 gives r1 <= 80). Bounds are not obtained for loops not controlled by an index condition. VSA was explicitly designed to be possibly unsound with warnings: on unresolvable indirect jumps it proceeds without adding edges, which can under-approximate.

**Evidence.** Merges claims 15, 16, 17 (3-0). Paper: 'A reduced interval congruence is the reduced cardinal product of an interval domain and a congruence domain'; 'if the loop back-edge has the label r2 ≤ 20, and affine-relation analysis has determined that r1 = 4 ∗ r2 always holds at this point, then the constraint r1 ≤ 80 can be used for limited widening'; 'we may not care if the system is sound, as long as it can provide warnings about the situations that arise during the analysis that threaten the soundness of the results.' Single primary source from 2004, 32-bit x86; later refinements (Balakrishnan's 2007 thesis, TOPLAS 2010) were not checked. The lack of a soundness claim makes VSA as published unsuitable as a trusted checker but usable as an untrusted invariant generator.

Sources:
- <https://link.springer.com/content/pdf/10.1007/978-3-540-24723-4_2.pdf>

### 8. Confidence: medium (votes: 3-0)

Fully relational (polyhedral) analysis on binaries is feasible but costly and narrowly evaluated. ABCPoly (2017) pairs a polyhedron with register and memory mappings, discovers tracked memory locations during analysis, widens at loop headers with the Bagnara et al. operator, and tracks iterations with per-loop virtual counter registers. Nested-loop total bounds are supported only for triangular loops via a linear relation between inner and outer counters. On 10 small Malardalen benchmarks (16-414 LoC, ARM, gcc 4.9.1 -O1) analysis took 150 ms to 25,190 ms, slower than the LLVM-IR-level Pagai analyzer on 9 of 10, and the authors expect binary-level analysis to stay more expensive.

**Evidence.** Merges claims 18, 19, 20 (3-0). Paper: 'The analysis of total bounds presented here only considers triangular loops'; 'ABCPoly will probably remain more costly because it works at a lower level of abstraction.' Qualifications: this is a WCET loop-bound prototype on a toy ARM instruction set, not a safety verifier, not x86-64 and not -O2/-O3 output, so it says nothing about compiler-unrolled loops. The authors' statement that no prior work applied polyhedra to binaries is a self-assessment in a preprint; a verifier noted from memory that earlier relational binary analyzers (the Bindead line, around 2011) may qualify it. The paper is internally inconsistent on whether a bound was found for edn.

Sources:
- <https://arxiv.org/pdf/1711.07257.pdf>

### 9. Confidence: medium (votes: 3-0)

Machine arithmetic forces signedness-agnostic, wrap-aware domains, and these break standard fixpoint assumptions. Wrapped intervals (Gange et al., TOPLAS 2015) treat fixed-width values as bit patterns, which the authors argue is necessary for machine code and LLVM IR where width is known but signedness is not. The domain is not a lattice: its pseudo-join and pseudo-meet are neither associative nor monotone, a least fixed point may not exist, and widening only every n>1 iterations can fail to terminate. The authors' implementation runs 5 Kleene steps and then widens at every step.

**Evidence.** Merges claims 21, 22 (3-0). Paper: 'Virtue becomes necessity when we wish to analyse low-level code, such as machine code or LLVM code'; 'the common practise of widening every n > 1 iteration is unsafe for nonlattice domains such as w-intervals ... Our implementation performs normal Kleene iteration for the first five steps; if that does not find a fixed point, we begin widening at every step.' These are mathematical properties, so not time-sensitive; the paper says non-termination is expected to be rare, and signedness is still consulted for comparisons and division. Practical implication for a certificate-checking design: if the checker only validates a supplied post-fixpoint, the non-termination problem stays on the untrusted side.

Sources:
- <https://jorgenavas.github.io/papers/ACM-TOPLAS-wrapped.pdf>

### 10. Confidence: medium (votes: 3-0)

Abstract interpretation directly on executables can be robust to compiler and optimization level at low annotation cost, at least for small kernels. BINSEC/Codex verified all 96 variants of the EducRTOS kernel (GCC 9.2.0 and Clang 7.1.0 at -O1, -O2, -O3, -Os, plus scheduler and feature options) in 1.6-73 s each with 12-14 lines of manual annotation and no configuration change across optimization levels. On the unmodified industrial ASTERIOS kernel (ARMv7, about 10,000 instructions) it needed 57-58 manual annotation lines plus 1,057 generated ones (0.58% manual lines per instruction), raised 3 alarms on the beta (1 real vulnerability, 2 false alarms), reached 0 alarms on the fixed version, and ran in under 11 minutes plus 35 s for base-case checking.

**Evidence.** Merges claims 23, 24 (3-0). Paper (Nicole, Lemerre, Bardin, Rival, RTAS 2021): 'We could parametrically verify all 96 EducRTOS variants ... The verification of each variant takes between 1.6 s and 73 s'; 'only 57 lines of manual annotations, in addition to 1057 lines that were automatically generated'. Qualifications: EducRTOS is 2,346-2,866 instructions on 32-bit x86 with segmentation, not x86-64; the 98 type-definition lines and the 1,057 generated lines come from debug information, so the method depends on source-level type info; properties are absence of runtime errors and privilege escalation, not CFI or stack discipline as such; alarm counts vary by annotation set (beta with specific annotations gives 2, v1 with generic gives 1 false alarm); self-reported by the tool authors, ASTERIOS is proprietary and not reproducible. This is the only surviving evidence on false-alarm rates across -O1 to -O3.

Sources:
- <https://arxiv.org/pdf/2011.15065>

## Caveats

Coverage gaps (the largest limitation): no verified claim covers the eBPF verifier or its proof-carrying proposals, WebAssembly validation, Native Client, RockSalt, typed assembly language beyond a one-line TCB remark, Sail, K x86-64, CompCert, or seL4 binary verification / translation validation. Nothing survived on fuzzing or differential testing of deployed verifiers against real CPUs, mutation testing, or certificate size relative to code. Those parts of the question are unanswered here, not answered negatively.

Compiler-unrolled and nested loops: no claim addresses unrolled loops at -O3 directly. The nearest evidence is BINSEC/Codex needing no configuration change across -O1 to -O3 on a tiny kernel, and ABCPoly's triangular-only nested-loop total bounds at -O1 on ARM.

Datedness: the PCC and foundational PCC figures are from 1998-2004 prototypes on Alpha, Sparc subsets or idealized machines. VSA is from 2004 (32-bit x86, later refined). VeriWasm's numbers are for Lucet 0.7 in 2020-21, and Lucet has since been retired. None should be read as describing currently deployed systems.

Source quality: every finding rests on primary sources with unanimous 3-0 votes, but most rest on a single paper reporting its authors' own tool, hence medium confidence. The 4,000-line PCC figure comes second-hand from an undergraduate thesis (advised by PCC's originators). The TCB criticisms of conventional PCC come from the competing foundational-PCC camp. The Touchstone soundness bug is known only through an unpublished personal communication. For several claims verifiers checked only the primary text and ran no search for contradicting sources; some quotes from Appel's paper were extracted via a summarising fetch because the PDF was damaged.

Apparent conflicts: the 4,000-line and 23,000-line PCC trusted-base figures describe different systems (the 1996-98 Alpha prototype versus Cedilla/Special J) and do not contradict. TCB line counts are not comparable across systems because each counts different components (some exclude the logic, checker, runtime or disassembler). An unverified search snippet suggested slower pre-publication VeriWasm timings; the published paper is taken as authoritative. ABCPoly's novelty claim is self-assessed and may be qualified by earlier relational binary analyzers.

Platform mismatch: only VeriWasm is on x86-64. BINSEC/Codex is 32-bit x86 and ARMv7; ABCPoly is ARM; FPCC is Sparc; original PCC is Alpha.

## Open questions

- How large are certificates (invariant annotations or proofs) relative to code size in practice, for PCC, foundational PCC and modern invariant-checking designs on x86-64? No surviving claim measures this.
- What do the eBPF verifier's bug history, WebAssembly validation, and NaCl/RockSalt show about soundness bugs in deployed checkers and how they were found (fuzzing, differential testing against real CPUs)? None of these were covered by verified claims.
- How well do interval-plus-congruence and relational domains cope with GCC/Clang -O3 output on x86-64 specifically (unrolled, vectorized and nested loops, aligned-fill remainders), and what false-alarm rate results beyond the small kernels BINSEC/Codex tested?
- How much does a machine-checked ISA semantics (Sail, K x86-64) or a verified decoder (RockSalt style) reduce the residual trusted base that VeriWasm leaves in its disassembler and lifter, and at what throughput cost?

## Sources fetched

| Source | Quality | Angle | Claims |
|---|---|---|---|
| <https://cs.nyu.edu/~jt4767/papers/rocksalt/rocksalt.pdf> | unreliable | Certificate-checking designs (PCC lineage and sandbox checkers) | 0 |
| <https://par.nsf.gov/servlets/purl/10228509> | primary | Certificate-checking designs (PCC lineage and sandbox checkers) | 5 |
| <https://www.cs.princeton.edu/%7Eappel/papers/fpcc.pdf> | primary | Certificate-checking designs (PCC lineage and sandbox checkers) | 5 |
| <https://people.eecs.berkeley.edu/%7Enecula/Papers/vcgen_lics03.pdf> | primary | Certificate-checking designs (PCC lineage and sandbox checkers) | 5 |
| <https://flint.cs.yale.edu/flint/publications/rtpcc.pdf> | primary | Certificate-checking designs (PCC lineage and sandbox checkers) | 5 |
| <https://personal.utdallas.edu/~hamlen/x86pcc.pdf> | primary | Certificate-checking designs (PCC lineage and sandbox checkers) | 5 |
| <https://link.springer.com/content/pdf/10.1007/978-3-540-24723-4_2.pdf> | primary | Binary abstract interpretation and loop invariants | 5 |
| <https://arxiv.org/pdf/1711.07257.pdf> | primary | Binary abstract interpretation and loop invariants | 5 |
| <https://jorgenavas.github.io/papers/ACM-TOPLAS-wrapped.pdf> | primary | Binary abstract interpretation and loop invariants | 5 |
| <https://arxiv.org/pdf/2011.15065> | primary | Binary abstract interpretation and loop invariants | 5 |
| <https://arxiv.org/pdf/2201.10280> | primary | TCB size and machine-checked ISA semantics | 5 |
| <https://www.cl.cam.ac.uk/~mom22/pldi13.pdf> | primary | TCB size and machine-checked ISA semantics | 5 |
| <https://www.cl.cam.ac.uk/~pes20/sail/sail-popl2019.pdf> | primary | TCB size and machine-checked ISA semantics | 5 |
| <https://fsl.cs.illinois.edu/publications/dasgupta-park-kasampalis-adve-rosu-2019-pldi.pdf> | primary | TCB size and machine-checked ISA semantics | 5 |
| <https://arxiv.org/pdf/2605.04933> | primary | TCB size and machine-checked ISA semantics | 5 |
| <https://link.springer.com/chapter/10.1007/978-3-031-37709-9_12> | primary | Soundness bugs in deployed verifiers and how they were found | 5 |
| <https://usenix.org/system/files/osdi24-sun-hao.pdf> | primary | Soundness bugs in deployed verifiers and how they were found | 5 |
| <https://sanjit-bhat.github.io/assets/pdf/ebpf-verifier-range-analysis22.pdf> | primary | Soundness bugs in deployed verifiers and how they were found | 5 |
| <https://nvd.nist.gov/vuln/detail/CVE-2021-32629> | primary | Soundness bugs in deployed verifiers and how they were found | 5 |
| <https://people.eecs.berkeley.edu/%7Enecula/Papers/marktoberdorf.pdf> | primary | Measured costs: throughput, certificate size, false alarms | 5 |
| <https://arxiv.org/pdf/2611.11117> | primary | Measured costs: throughput, certificate size, false alarms | 5 |
| <https://arxiv.org/pdf/2105.00033> | primary | Measured costs: throughput, certificate size, false alarms | 5 |
| <https://arxiv.org/pdf/2611.40606> | primary | ISA model validation against real hardware | 5 |
| <https://www.cs.utexas.edu/~hunt/FMCAD/FMCAD14/proceedings/18_goel.pdf> | primary | ISA model validation against real hardware | 5 |
| <https://arxiv.org/pdf/2105.14273> | primary | ISA model validation against real hardware | 5 |
| <https://arxiv.org/pdf/2608.13042> | primary | ISA model validation against real hardware | 5 |
