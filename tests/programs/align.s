# The stack pointer rounded down to a multiple of 32: by 0 or by 16 bytes after push rbp, where the caller keeps
# to the ABI ("aligned" in the contract). Both must be right.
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
.macro ENTER by
    push rbp
    mov rbp, rsp
    and rsp, \by
.endm

FN ok_spill                     # 32 bytes kept below the rounded stack pointer
    ENTER -32
    sub rsp, 32
    mov [rsp], rdi
    mov [rsp+24], rdi
    mov rax, [rsp]
    leave
    ret
END ok_spill

FN bad_no_promise               # the same code under a contract that does not promise the alignment
    ENTER -32
    sub rsp, 32
    mov [rsp], rdi
    mov [rsp+24], rdi
    mov rax, [rsp]
    leave
    ret
END bad_no_promise

FN bad_frame                    # ... and under one with a frame that is enough for one of the two distances only
    ENTER -32
    sub rsp, 32
    mov [rsp], rdi
    mov [rsp+24], rdi
    mov rax, [rsp]
    leave
    ret
END bad_frame

FN ok_sixteen                   # a multiple of 16 already: not moved at all
    ENTER -16
    mov rax, [rsp]
    cmp rax, rax
    leave
    ret
END ok_sixteen

FN bad_return_address           # 8 above the rounded stack pointer: the return address, where it did not move
    ENTER -32
    mov qword ptr [rsp+8], 0
    leave
    ret
END bad_return_address

FN bad_old_slot                 # what was put 16 below rbp is at rsp - 16 or at rsp: the pointer read there may be another word
    push rbp
    mov rbp, rsp
    mov qword ptr [rbp-16], rdi
    mov qword ptr [rbp-32], 1
    and rsp, -32
    mov rax, [rsp-16]
    mov rax, [rax]
    leave
    ret
END bad_old_slot

FN bad_too_far                  # a multiple of 64: four distances, more than is followed
    ENTER -64
    leave
    ret
END bad_too_far

FN ok_twice                     # the second time nothing moves
    ENTER -32
    sub rsp, 32
    and rsp, -32
    mov [rsp], rdi
    leave
    ret
END ok_twice

FN ok_call                      # a call from a stack that is a multiple of 16 again
    sub rsp, 8
    call ok_spill
    add rsp, 8
    ret
END ok_call

FN bad_call_off                 # ... and from one that is not
    call ok_spill
    ret
END bad_call_off

FN bad_call_unpromised          # its own caller promised nothing, so it cannot
    sub rsp, 8
    call ok_spill
    add rsp, 8
    ret
END bad_call_unpromised

FN ok_tail                      # a jump leaves the stack as the caller had it
    jmp ok_spill
END ok_tail

FN bad_tail_unpromised
    jmp ok_spill
END bad_tail_unpromised

FN ok_branches                  # the two positions meet again in a loop and at its end
    ENTER -32
    sub rsp, 32
    mov qword ptr [rsp+8], 0
    test rsi, rsi
    je 2f
    xor eax, eax
1:  mov rcx, [rdi+rax*8]
    add [rsp+8], rcx
    inc rax
    cmp rax, rsi
    jne 1b
2:  mov rax, [rsp+8]
    leave
    ret
END ok_branches

FN bad_branches                 # one element too many
    ENTER -32
    sub rsp, 32
    mov qword ptr [rsp+8], 0
    xor eax, eax
1:  mov rcx, [rdi+rax*8]
    add [rsp+8], rcx
    inc rax
    cmp rax, rsi
    jbe 1b
    mov rax, [rsp+8]
    leave
    ret
END bad_branches

.section .note.GNU-stack,"",@progbits
