# Hand-written pairs for global data and tail calls (contracts in data.json): each ok_
# function is safe and must verify; the bad_ one next to it must not.
.intel_syntax noprefix
.macro FN name
.globl \name
.type \name, @function
\name:
.endm
.macro END name
.size \name, .-\name
.endm
.macro OBJ name, size
.globl \name
.type \name, @object
.size \name, \size
\name:
.endm

.section .rodata
.balign 8
OBJ perm, 8                     # a permutation of 0..7
    .byte 3, 0, 7, 1, 6, 2, 5, 4
OBJ skew, 8                     # ... and a table with one entry too large for an 8-element array
    .byte 3, 0, 7, 1, 8, 2, 5, 4

.data
.balign 8
OBJ count, 8
    .quad 0
OBJ hist, 64
    .zero 64
OBJ secret, 8
    .quad 42

.text
FN ok_perm                      # a[perm[i & 7]]: the table's entries are what bounds the index
    and edi, 7
    lea rax, [rip+perm]
    movzx eax, byte ptr [rax+rdi]
    mov rax, [rsi+rax*8]
    ret
END ok_perm

FN bad_skew                     # the same through a table holding an 8
    and edi, 7
    lea rax, [rip+skew]
    movzx eax, byte ptr [rax+rdi]
    mov rax, [rsi+rax*8]
    ret
END bad_skew

FN ok_count                     # count++, granted for writing
    add qword ptr [rip+count], 1
    ret
END ok_count

FN bad_count                    # the same with count granted only for reading
    add qword ptr [rip+count], 1
    ret
END bad_count

FN bad_ungranted                # secret is not named in the contract
    mov rax, [rip+secret]
    ret
END bad_ungranted

FN ok_hist                      # hist[i & 7]++
    and edi, 7
    lea rax, [rip+hist]
    add qword ptr [rax+rdi*8], 1
    ret
END ok_hist

FN bad_hist                     # hist[i & 8]++: one past the end lands on secret
    and edi, 8
    lea rax, [rip+hist]
    add qword ptr [rax+rdi*8], 1
    ret
END bad_hist

FN bad_rodata_write             # writing to a constant table
    mov byte ptr [rip+perm], 0
    ret
END bad_rodata_write

FN bad_code_read                # reading the code itself is not reading data
    mov rax, [rip+ok_perm]
    ret
END bad_code_read

FN ok_fill                      # a callee for the tail calls: writes 64 bytes at rdi
    xor eax, eax
1:  mov qword ptr [rdi+rax*8], rax
    add rax, 1
    cmp rax, 8
    jne 1b
    ret
END ok_fill

FN ok_tail                      # passes its own buffer on and lets ok_fill return for it
    jmp ok_fill
END ok_tail

FN bad_tail_frame               # a tail call with rbx still pushed: ok_fill would return into rbx
    push rbx
    jmp ok_fill
END bad_tail_frame

FN bad_tail_stack               # passes a pointer into its own frame, which ok_fill's call reuses
    lea rdi, [rsp-64]
    jmp ok_fill
END bad_tail_stack

FN ok_tail_cond                 # a conditional tail call
    test rsi, rsi
    jne ok_fill
    ret
END ok_tail_cond

FN bad_tail_short               # the buffer passed on is too short for ok_fill
    jmp ok_fill
END bad_tail_short

FN ok_count_read                # count++ then return count: writable data is not read as its initial value
    add qword ptr [rip+count], 1
    mov rax, [rip+count]
    ret
END ok_count_read

FN ok_small                     # returns 0, and promises so
    xor eax, eax
    ret
END ok_small

FN ok_tail_ret                  # promises a result in [0, 7]: ok_small's promise is narrower
    jmp ok_small
END ok_tail_ret

FN bad_tail_ret                 # promises a result in [0, 7], but ok_fill promises nothing
    jmp ok_fill
END bad_tail_ret

FN bad_tail_cond                # a conditional tail call with a buffer too short for ok_fill
    test rsi, rsi
    jne ok_fill
    ret
END bad_tail_cond

FN ok_pusher                    # uses 8 bytes of stack
    push rbx
    pop rbx
    ret
END ok_pusher

FN bad_tail_budget              # has no stack of its own to give ok_pusher
    jmp ok_pusher
END bad_tail_budget
