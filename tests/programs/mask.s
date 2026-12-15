# Hand-written pairs for masked moves whose mask is made of loop indices, as clang -Os ends its loops
# for AVX2 (contracts in mask.json): each ok_ function is safe and must verify; the bad_ one next to
# it must not.
.intel_syntax noprefix
.section .rodata
.balign 8
sign:   .quad 0x8000000000000000
steps:  .byte 0, 1, 2, 3
.text
.macro FN name
.globl \name
.type \name, @function
\name:
.endm
.macro END name
.size \name, .-\name
.endm
.macro BOUND reg                # ymm2: the bound in all four lanes, sign bit flipped; ymm0: 0..3; ymm1: the sign bit; ymm3: ones
    vmovq xmm0, \reg
    vpbroadcastq ymm2, xmm0
    vpmovsxbq ymm0, dword ptr [rip+steps]
    vpbroadcastq ymm1, qword ptr [rip+sign]
    vpxor ymm2, ymm2, ymm1
    vpcmpeqd ymm3, ymm3, ymm3
.endm
.macro MASK idx                 # ymm5: lane k set if idx + k <= the bound, as unsigned numbers
    vmovq xmm5, \idx
    vpbroadcastq ymm5, xmm5
    vpor ymm5, ymm5, ymm0
    vpxor ymm5, ymm5, ymm1
    vpcmpgtq ymm5, ymm5, ymm2
    vpxor ymm5, ymm5, ymm3
.endm

FN ok_first                     # the first n of four elements, n = 1..3: lane k is read if k <= n - 1
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END ok_first

FN bad_first_bound              # lane k is read if k <= n: one element too many
    BOUND rsi
    xor eax, eax
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_first_bound

FN bad_first_opposite           # the comparison as it is: lane k is read if k > n - 1
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    vmovq xmm5, rax
    vpbroadcastq ymm5, xmm5
    vpor ymm5, ymm5, ymm0
    vpxor ymm5, ymm5, ymm1
    vpcmpgtq ymm5, ymm5, ymm2
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_first_opposite

FN bad_first_signs              # the sign bit flipped on one side only: every lane is read
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    vmovq xmm5, rax
    vpbroadcastq ymm5, xmm5
    vpor ymm5, ymm5, ymm0
    vpxor ymm2, ymm2, ymm1
    vpxor ymm5, ymm5, ymm1
    vpcmpgtq ymm5, ymm5, ymm2
    vpxor ymm5, ymm5, ymm3
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_first_signs

FN bad_first_moved              # the mask is of index 0, the elements read are from index 4
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    MASK rax
    add rax, 4
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_first_moved

FN ok_loop                      # all n elements, four at a time, the last block masked
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    lea rdx, [rsi-1]
    BOUND rdx
    xor eax, eax
1:  MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    add rax, 4
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END ok_loop

FN bad_loop_moved               # the index moves on between the mask and the read
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    lea rdx, [rsi-1]
    BOUND rdx
    xor eax, eax
1:  MASK rax
    add rax, 4
    vpmaskmovq ymm4, ymm5, [rdi+rax*8-32]
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END bad_loop_moved

FN bad_loop_step                # in steps of two, index | k is not index + k: at index 2, lane 3 is element 5 under the mask of 3
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    lea rdx, [rsi-1]
    BOUND rdx
    xor eax, eax
1:  MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    add rax, 2
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END bad_loop_step

FN bad_loop_call                # a call in the loop: the callee may have changed the vector registers
    push rbx
    push r12
    push r13
    mov rbx, rdi
    lea r12, [rsi+3]
    and r12, -4
    lea rdx, [rsi-1]
    BOUND rdx
    xor r13d, r13d
1:  MASK r13
    vpmaskmovq ymm4, ymm5, [rbx+r13*8]
    call ok_nothing
    add r13, 4
    cmp r12, r13
    jne 1b
    vzeroupper
    pop r13
    pop r12
    pop rbx
    ret
END bad_loop_call

FN ok_nothing
    ret
END ok_nothing

FN ok_fill                      # the same loop storing: p[i] = v
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    lea r8, [rsi-1]
    BOUND r8
    vmovq xmm4, rdx
    vpbroadcastq ymm4, xmm4
    xor eax, eax
1:  MASK rax
    vpmaskmovq [rdi+rax*8], ymm5, ymm4
    add rax, 4
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END ok_fill

FN bad_fill_ro                  # into memory the contract gives for reading only
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    lea r8, [rsi-1]
    BOUND r8
    vmovq xmm4, rdx
    vpbroadcastq ymm4, xmm4
    xor eax, eax
1:  MASK rax
    vpmaskmovq [rdi+rax*8], ymm5, ymm4
    add rax, 4
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END bad_fill_ro

FN bad_fill_ptr                 # over an array of pointers: what is stored is not known to be one
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    lea r8, [rsi-1]
    BOUND r8
    vmovq xmm4, rdx
    vpbroadcastq ymm4, xmm4
    xor eax, eax
1:  MASK rax
    vpmaskmovq [rdi+rax*8], ymm5, ymm4
    add rax, 4
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END bad_fill_ptr

FN ok_narrow                    # 32-bit elements: the four lanes packed into four 32-bit words
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    MASK rax
    vextracti128 xmm7, ymm5, 1
    vpackssdw xmm5, xmm5, xmm7
    vpmaskmovd xmm4, xmm5, [rdi+rax*4]
    vmovd eax, xmm4
    vzeroupper
    ret
END ok_narrow

FN bad_narrow_twice             # the low two lanes packed twice: elements 2 and 3 go by the masks of 0 and 1
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    MASK rax
    vpackssdw xmm5, xmm5, xmm5
    vpmaskmovd xmm4, xmm5, [rdi+rax*4]
    vmovd eax, xmm4
    vzeroupper
    ret
END bad_narrow_twice

FN bad_narrow_wide              # the lanes as they are, used as eight 32-bit masks over 4-byte elements: twice too far
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    MASK rax
    vpmaskmovd ymm4, ymm5, [rdi+rax*4]
    vmovd eax, xmm4
    vzeroupper
    ret
END bad_narrow_wide

FN bad_first_odd                # from index 2, index | k is not index + k: lane 2 is element 4 under the mask of 2
    lea rcx, [rsi-1]
    BOUND rcx
    mov eax, 2
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_first_odd

FN bad_first_zero               # n may be 0: n - 1 is then the largest unsigned number, and every lane is read
    lea rcx, [rsi-1]
    BOUND rcx
    xor eax, eax
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_first_zero

FN bad_loop_bound               # the loop with the bound n: element n is read where n is not a multiple of 4
    test rsi, rsi
    je 2f
    lea rcx, [rsi+3]
    and rcx, -4
    BOUND rsi
    xor eax, eax
1:  MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    add rax, 4
    cmp rcx, rax
    jne 1b
2:  vzeroupper
    ret
END bad_loop_bound

FN ok_shift                     # the bound from a count of bytes: (8 * n - 1) >> 3, its sign bit set by an or
    lea rcx, [rsi*8-1]
    vmovq xmm0, rcx
    vpbroadcastq ymm2, xmm0
    vpsrlq ymm2, ymm2, 3
    vpmovsxbq ymm0, dword ptr [rip+steps]
    vpbroadcastq ymm1, qword ptr [rip+sign]
    vpor ymm2, ymm2, ymm1
    vpcmpeqd ymm3, ymm3, ymm3
    xor eax, eax
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END ok_shift

FN bad_shift_less               # shifted by 2: twice the bound
    lea rcx, [rsi*8-1]
    vmovq xmm0, rcx
    vpbroadcastq ymm2, xmm0
    vpsrlq ymm2, ymm2, 2
    vpmovsxbq ymm0, dword ptr [rip+steps]
    vpbroadcastq ymm1, qword ptr [rip+sign]
    vpor ymm2, ymm2, ymm1
    vpcmpeqd ymm3, ymm3, ymm3
    xor eax, eax
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_shift_less

FN bad_shift_zero               # n may be 0: -1 shifted right is a large number, and every lane is read
    lea rcx, [rsi*8-1]
    vmovq xmm0, rcx
    vpbroadcastq ymm2, xmm0
    vpsrlq ymm2, ymm2, 3
    vpmovsxbq ymm0, dword ptr [rip+steps]
    vpbroadcastq ymm1, qword ptr [rip+sign]
    vpor ymm2, ymm2, ymm1
    vpcmpeqd ymm3, ymm3, ymm3
    xor eax, eax
    MASK rax
    vpmaskmovq ymm4, ymm5, [rdi+rax*8]
    vmovq rax, xmm4
    vzeroupper
    ret
END bad_shift_zero

FN ok_tails                     # every tail a[i..n), masked: the inner bound n - 1 - i is set up in the outer loop
    xor r9d, r9d
    vpmovsxbq ymm0, dword ptr [rip+steps]
    vpbroadcastq ymm1, qword ptr [rip+sign]
    vpcmpeqd ymm3, ymm3, ymm3
1:  mov rcx, rsi
    sub rcx, r9
    dec rcx
    vmovq xmm2, rcx
    vpbroadcastq ymm2, xmm2
    vpxor ymm2, ymm2, ymm1
    lea rdx, [rdi+r9*8]
    lea r8, [rcx+4]
    and r8, -4
    xor eax, eax
2:  MASK rax
    vpmaskmovq ymm4, ymm5, [rdx+rax*8]
    add rax, 4
    cmp r8, rax
    jne 2b
    inc r9
    cmp r9, rsi
    jne 1b
    vzeroupper
    ret
END ok_tails

FN bad_tails                    # with the bound n - i: one element past the end of each tail
    xor r9d, r9d
    vpmovsxbq ymm0, dword ptr [rip+steps]
    vpbroadcastq ymm1, qword ptr [rip+sign]
    vpcmpeqd ymm3, ymm3, ymm3
1:  mov rcx, rsi
    sub rcx, r9
    vmovq xmm2, rcx
    vpbroadcastq ymm2, xmm2
    vpxor ymm2, ymm2, ymm1
    lea rdx, [rdi+r9*8]
    lea r8, [rcx+4]
    and r8, -4
    xor eax, eax
2:  MASK rax
    vpmaskmovq ymm4, ymm5, [rdx+rax*8]
    add rax, 4
    cmp r8, rax
    jne 2b
    inc r9
    cmp r9, rsi
    jne 1b
    vzeroupper
    ret
END bad_tails
.section .note.GNU-stack,"",@progbits
