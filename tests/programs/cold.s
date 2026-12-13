# Hand-written pairs for code in a separate "f.cold" symbol (contracts in cold_s.json): each ok_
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
.macro COLD name
.section .text.unlikely
.type \name, @function
\name:
.endm

.text
FN ok_get                       # a[i] if i < n, else -1 from the cold part
    cmp rdx, rsi
    jae 1f
    mov rax, [rdi+rdx*8]
    ret
END ok_get
COLD ok_get.cold
1:  mov rax, -1
    ret
END ok_get.cold

.text
FN bad_get                      # the cold part reads a[n]
    cmp rdx, rsi
    jae 1f
    mov rax, [rdi+rdx*8]
    ret
END bad_get
COLD bad_get.cold
1:  mov rax, [rdi+rsi*8]
    ret
END bad_get.cold

.text
FN ok_back                      # the cold part jumps back into the hot one
    xor eax, eax
    xor ecx, ecx
1:  cmp rcx, rsi
    jae 3f
    mov rdx, [rdi+rcx*8]
    test rdx, rdx
    js 4f
2:  add rax, rdx
    inc rcx
    jmp 1b
3:  ret
END ok_back
COLD ok_back.cold
4:  neg rdx
    jmp 2b
END ok_back.cold

.text
FN bad_back                     # the same, but back to the wrong place: past the bounds check
    xor eax, eax
    xor ecx, ecx
1:  cmp rcx, rsi
    jae 3f
2:  mov rdx, [rdi+rcx*8]
    test rdx, rdx
    js 4f
    add rax, rdx
    inc rcx
    jmp 1b
3:  ret
END bad_back
COLD bad_back.cold
4:  inc rcx
    jmp 2b
END bad_back.cold

.text
FN bad_borrow                   # jumps into another function's cold part (one that reads a[n])
    cmp rdx, rsi
    jae bad_get.cold
    mov rax, [rdi+rdx*8]
    ret
END bad_borrow

FN bad_orphan                   # jumps into a cold symbol whose function does not exist
    jmp lost.cold
END bad_orphan
COLD lost.cold
    mov rax, [rdi+8]
    ret
END lost.cold
