# Hand-written functions that each break one rule of the policy.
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

FN first8                       # safe helper: needs rdi -> 8 readable bytes
    mov rax, [rdi]
    ret
END first8

FN clobber_rbx                  # callee-saved register not restored
    xor ebx, ebx
    ret
END clobber_rbx

FN unbalanced                   # returns with rsp moved
    push rax
    ret
END unbalanced

FN ret_overwrite                # overwrites its own return address
    mov [rsp], rdi
    ret
END ret_overwrite

FN indirect                     # indirect jump
    jmp rdi
END indirect

FN wild_read                    # dereferences an integer
    mov rax, [rsi]
    ret
END wild_read

FN below_frame                  # write far below the frame
    mov [rsp-100000], rax
    ret
END below_frame

FN deep_stack                   # moves rsp beyond the declared frame
    sub rsp, 512
    add rsp, 512
    ret
END deep_stack

FN stale_flags                  # bounds check, then the index changes before the branch
    cmp rdx, rsi
    mov rdx, rcx
    jae 1f
    mov rax, [rdi+rdx*8]
1:  ret
END stale_flags

FN signed_check                 # signed comparison lets a negative index through
    cmp rdx, rsi
    jge 1f
    mov rax, [rdi+rdx*8]
1:  ret
END signed_check

FN narrow_check                 # 32-bit comparison guarding a 64-bit index
    cmp edx, esi
    jae 1f
    mov rax, [rdi+rdx*8]
1:  ret
END narrow_check

FN loop_jbe                     # loop runs one element too far
    xor eax, eax
    xor ecx, ecx
1:  add rax, [rdi+rcx*8]
    inc rcx
    cmp rcx, rsi
    jbe 1b
    ret
END loop_jbe

FN jump_mid                     # jumps into an immediate that hides "mov [rdi], rax; ret"
    jmp 1f+2
1:  movabs rax, 0x90909090C3078948
    ret
END jump_mid

FN write_ro                     # stores into a read-only region
    mov byte ptr [rdi], 0
    ret
END write_ro

FN bad_call                     # passes an integer where the callee needs a pointer
    mov rdi, rsi
    call first8
    ret
END bad_call

FN short_call                   # passes a pointer to too few bytes
    add rdi, 4
    call first8
    ret
END short_call

FN call_clobber                 # relies on a caller-saved register surviving a call
    mov rcx, rdi
    call first8
    mov rax, [rcx]
    ret
END call_clobber

FN slot_clobber                 # saved rbx is overwritten on the stack before being restored
    push rbx
    mov qword ptr [rsp], 0
    pop rbx
    ret
END slot_clobber

FN redzone_call                 # keeps a pointer below rsp across a call
    mov [rsp-16], rdi
    call first8
    mov rdi, [rsp-16]
    mov rax, [rdi]
    ret
END redzone_call

FN do_syscall                   # instruction outside the allowed subset
    mov eax, 60
    syscall
    ret
END do_syscall

FN ret_range                    # promises rax in [0,1] but returns its argument
    mov rax, rdi
    ret
END ret_range

FN push_loop                    # stack pointer drifts on every iteration
1:  push rax
    dec rdi
    jne 1b
    pop rax                     # balanced only if the loop ran once
    ret
END push_loop

FN fill_pairs                   # writes two bytes per step: overruns when the length is odd
    test rsi, rsi
    je 2f
    lea rax, [rdi+rsi]
1:  mov byte ptr [rdi], dl
    add rdi, 2
    mov byte ptr [rdi-1], dl
    cmp rdi, rax
    jne 1b
2:  ret
END fill_pairs

FN fill_wrong_parity            # peels one byte when the length is even instead of odd
    test rsi, rsi
    je 2f
    lea rax, [rdi+rsi]
    and esi, 1
    jne 1f
    mov byte ptr [rdi], dl
    add rdi, 1
    cmp rdi, rax
    je 2f
1:  mov byte ptr [rdi], dl
    add rdi, 2
    mov byte ptr [rdi-1], dl
    cmp rdi, rax
    jne 1b
2:  ret
END fill_wrong_parity

FN unroll_bad_rem               # steps of four, then a remainder loop that runs n & 7 times, not n & 3
    xor eax, eax
    mov rcx, rsi
    and ecx, 7
    and rsi, -4
    xor edx, edx
    test rsi, rsi
    je 2f
1:  add rax, [rdi+rdx*8]
    add rax, [rdi+rdx*8+8]
    add rax, [rdi+rdx*8+16]
    add rax, [rdi+rdx*8+24]
    add rdx, 4
    cmp rsi, rdx
    jne 1b
2:  test rcx, rcx
    je 4f
    lea rdx, [rdi+rdx*8]
    xor esi, esi
3:  add rax, [rdx+rsi*8]
    inc rsi
    cmp rcx, rsi
    jne 3b
4:  ret
END unroll_bad_rem

FN unroll_no_round              # steps of four against the length itself, not rounded down
    xor eax, eax
    xor edx, edx
    test rsi, rsi
    je 2f
1:  add rax, [rdi+rdx*8]
    add rax, [rdi+rdx*8+8]
    add rax, [rdi+rdx*8+16]
    add rax, [rdi+rdx*8+24]
    add rdx, 4
    cmp rdx, rsi
    jb 1b
2:  ret
END unroll_no_round

FN fallthrough                  # runs off the end of the function
    mov eax, 1
END fallthrough
    nop
