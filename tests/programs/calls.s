# Hand-written pairs for calls through function pointers (types and contracts in calls.json):
# each ok_ function is safe and must verify; the bad_ one next to it must not.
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

FN ok_inc                       # an unop: x + 1
    lea rax, [rdi+1]
    ret
END ok_inc

FN ok_peek                      # a reader: p[1], for 16 bytes at p
    mov rax, [rdi+8]
    ret
END ok_peek

FN ok_call_unop                 # f(x) for an unop f
    mov rax, rdi
    mov rdi, rsi
    jmp rax
END ok_call_unop

FN bad_call_int                 # f(x) for an integer f
    mov rax, rdi
    mov rdi, rsi
    jmp rax
END bad_call_int

FN ok_call_opt                  # f ? f(x) : x for an unop f that may be null
    mov rax, rsi
    test rdi, rdi
    je 1f
    mov rdx, rdi
    mov rdi, rsi
    jmp rdx
1:  ret
END ok_call_opt

FN bad_call_null                # f(x) for an unop f that may be null
    mov rax, rdi
    mov rdi, rsi
    jmp rax
END bad_call_null

FN ok_call_reader               # r(p) for a reader r and 16 bytes at p
    jmp rsi
END ok_call_reader

FN bad_call_reader              # r(x) for a reader r and an integer x
    mov rdi, rdx
    jmp rsi
END bad_call_reader

FN ok_install                   # h->fn = ok_inc
    lea rax, [rip+ok_inc]
    mov [rdi], rax
    ret
END ok_install

FN bad_install                  # h->fn = a reader, and h->fn(5) called
    mov [rdi], rsi
    mov edi, 5
    jmp rsi
END bad_install

FN bad_install_peek             # h->fn = ok_peek, taken for an unop, and called on 5
    lea rax, [rip+ok_peek]
    mov [rdi], rax
    mov edi, 5
    jmp qword ptr [rip+bad_install_peek_slot]
END bad_install_peek
.section .rodata
.balign 8
bad_install_peek_slot: .quad ok_peek
.text

FN bad_two_opt                  # f tested, g called: both unops that may be null
    test rdi, rdi
    je 1f
    mov rax, rsi
    mov rdi, rdx
    jmp rax
1:  ret
END bad_two_opt

FN bad_stale_copy               # rax was a copy of f, but is g by the time f is tested
    mov rax, rdi
    lea rax, [rsi]
    test rdi, rdi
    je 1f
    mov rdi, rdx
    jmp rax
1:  ret
END bad_stale_copy

FN ok_const_call                # the reader in a read-only slot, called on 16 bytes
    jmp qword ptr [rip+peek_slot]
END ok_const_call

FN bad_const_call               # ... and on an integer
    mov edi, 5
    jmp qword ptr [rip+peek_slot]
END bad_const_call
.section .rodata
.balign 8
peek_slot: .quad ok_peek
.text
