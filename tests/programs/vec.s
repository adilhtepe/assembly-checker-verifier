# Hand-written pairs for SSE (contracts in vec.json): each ok_ function is safe and must
# verify; the bad_ one next to it must not.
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

FN ok_load16                    # 16 bytes read from a region of 16
    movups xmm0, [rdi]
    movq rax, xmm0
    ret
END ok_load16

FN bad_load16                   # 16 bytes read from a region of 8
    movups xmm0, [rdi]
    movq rax, xmm0
    ret
END bad_load16

FN ok_store8                    # the second double of 16 bytes
    movsd [rdi+8], xmm0
    ret
END ok_store8

FN bad_store16                  # 16 bytes written at offset 8 of 16
    movups [rdi+8], xmm0
    ret
END bad_store16

FN ok_fp_branch                 # i < 8 checked after the comparison of two doubles
    ucomisd xmm0, xmm1
    jp 1f
    cmp rsi, 8
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END ok_fp_branch

FN bad_fp_branch                # the branch tests the doubles, not i
    cmp rsi, 8
    ucomisd xmm0, xmm1
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_fp_branch

FN ok_cvt                       # (long)x & 7 as an index
    cvttsd2si rax, xmm0
    and eax, 7
    mov rax, [rdi+rax*8]
    ret
END ok_cvt

FN bad_cvt                      # (long)x as an index (rax was 0 before: that says nothing now)
    xor eax, eax
    cvttsd2si rax, xmm0
    mov rax, [rdi+rax*8]
    ret
END bad_cvt

FN ok_mask                      # the sign mask of two doubles: 0..3
    movmskpd eax, xmm0
    mov rax, [rdi+rax*8]
    ret
END ok_mask

FN bad_mask                     # the sign mask of four floats: 0..15
    movmskps eax, xmm0
    mov rax, [rdi+rax*8]
    ret
END bad_mask

FN bad_ret16                    # 16 bytes stored at rsp-8: over the return address
    movups [rsp-8], xmm0
    ret
END bad_ret16

FN ok_quot                      # (i >> 3) * 8 = i - i % 8 as an offset, for i < 64
    shr rsi, 3
    lea rax, [rsi*8]
    mov rax, [rdi+rax]
    ret
END ok_quot

FN bad_quot                     # (i >> 3) * 2 is not i - i % 8: 16 for i = 64
    shr rsi, 3
    mov rax, [rdi+rsi*2]
    ret
END bad_quot

FN bad_quot_stale               # rsi is replaced between the shift and the scale
    shr rsi, 3
    mov rsi, rdx
    lea rax, [rsi*8]
    mov rax, [rdi+rax]
    ret
END bad_quot_stale
