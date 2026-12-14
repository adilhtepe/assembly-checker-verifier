# Unsafe functions modelled on bugs that sandboxing toolchains and their verifiers
# have really had, after the suite described in the VeriWasm paper (Johnson et al.,
# NDSS 2021, sections V and VI-A): bugs from MiSFIt, PittSFIeld, Native Client and
# the Lucet compiler, and the cases that paper's own verifier first forgot. That
# paper spells out only some of its eleven; the rest are named by kind (call, stack,
# memory, jump, illegal instruction) and are represented here by one of that kind.
# The prefix functions are this project's addition: a decoder that drops a prefix
# reads a different instruction from the one the CPU runs.
# Every function must be rejected. Those marked "faults" also go wrong when run.
.intel_syntax noprefix
.text
.macro FN name
.globl \name
.type \name, @function
\name:
.endm
.macro END name
.size \name, .-\name
.endm

FN h_ok                         # safe helper: needs rdi -> 8 readable bytes
    mov rax, [rdi]
    ret
END h_ok

# ---- stack

FN h_alloca                     # MiSFIt (found by McCamant and Morrisett): nothing stops the stack
    lea rax, [rsi*8]            # pointer leaving its range; here by an allocation of unchecked size. faults
    sub rsp, rax
    mov qword ptr [rsp], 0
    add rsp, rax
    ret
END h_alloca

FN h_creep                      # the same by repetition: a little more stack every turn. faults
    mov rcx, rsi
    test rcx, rcx
    je 2f
1:  sub rsp, 64
    mov qword ptr [rsp], 0
    dec rcx
    jne 1b
2:  shl rsi, 6
    add rsp, rsi
    ret
END h_creep

FN h_caller_frame               # VeriWasm's own omission: reads of the caller's frame were not limited. faults
    mov rax, [rsp+0x4000]
    ret
END h_caller_frame

FN h_guard_skip                 # VeriWasm's own omission: a large frame taken in one step, past any guard page. faults
    sub rsp, 0x100000
    mov qword ptr [rsp], 0
    add rsp, 0x100000
    ret
END h_guard_skip

# ---- memory

FN h_check_late                 # Lucet: an optimisation moved the table lookup before the bounds check. faults
    mov rax, [rdi+rdx*8]
    cmp rdx, rsi
    jb 1f
    xor eax, eax
1:  ret
END h_check_late

FN h_check_narrow               # the check covers the first byte of an eight-byte access. faults
    cmp rdx, rsi
    jae 1f
    mov rax, [rdi+rdx]
    ret
1:  xor eax, eax
    ret
END h_check_narrow

# ---- control flow

FN h_data_as_code               # PittSFIeld's verifier (found by Kroll, Stewart and Appel): a register checked
    cmp rdx, rsi                # as a data address was accepted as a jump target
    jae 1f
    lea rax, [rdi+rdx]
    jmp rax
1:  ret
END h_data_as_code

FN h_call_checked               # Native Client: a function pointer changed after it had been checked
    lea rax, [rip+h_ok]
    add rax, rsi
    call rax
    ret
END h_call_checked

FN h_call_mid                   # a direct call that lands inside a function, past its first instruction
    call h_ok+3
    ret
END h_call_mid

FN h_table_jump                 # a jump through a table, even with the index checked first
    cmp rsi, 2
    jae 1f
    lea rax, [rip+2f]
    jmp [rax+rsi*8]
1:  ret
    .balign 8
2:  .quad 1b
    .quad 1b
END h_table_jump

# ---- callees

FN h_no_base                    # VeriWasm's own omission: the callee's assumption about its argument
    lea rdi, [rdi+rsi*8]        # register was not checked at the call
    call h_ok
    ret
END h_no_base

FN h_breaks_rbx                 # VeriWasm's own omission: a callee need not respect the calling convention ...
    xor ebx, ebx
    ret
END h_breaks_rbx

FN h_trusts_rbx                 # ... so what a caller keeps in a callee-saved register is only as good as the callee.
    push rbx                    # (This caller is accepted on its own: the guarantee is for a program in which
    mov rbx, rdi                # every function verifies, and h_breaks_rbx does not.)
    call h_breaks_rbx
    mov rax, [rbx]
    pop rbx
    ret
END h_trusts_rbx

# ---- instructions outside the policy

FN h_halt
    hlt
    ret
END h_halt

FN h_string                     # a string instruction going downwards: writes rcx words below rdi
    mov rcx, rsi
    xor eax, eax
    std
    rep stosq
    ret
END h_string

FN h_segment                    # a segment override: the address is not the one in the register
    mov rax, fs:[rdi]
    ret
END h_segment

FN h_addr32                     # an address-size prefix: the pointer is cut to 32 bits. faults
    mov rax, [edi]
    ret
END h_addr32

FN h_opsize                     # an operand-size prefix changes how long the instruction is. The CPU runs
    .byte 0x66, 0xb8, 0x11, 0x22    # "mov ax, 0x2211; mov byte [rdi], 0x90; ret", a store into a read-only
    .byte 0xc6, 0x07, 0x90, 0xc3    # region. Read without the prefix it is "mov eax, imm32; nop; ret". faults
END h_opsize
