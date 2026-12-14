# Hand-written pairs for AVX and AVX2 (contracts in avx.json): each ok_ function is safe and
# must verify; the bad_ one next to it must not.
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

FN ok_load32                    # 32 bytes read from a region of 32
    vmovdqu ymm0, [rdi]
    vmovq rax, xmm0
    vzeroupper
    ret
END ok_load32

FN bad_load32                   # 32 bytes read from a region of 24: the xmm form would fit
    vmovdqu ymm0, [rdi]
    vmovq rax, xmm0
    vzeroupper
    ret
END bad_load32

FN ok_load16                    # the same opcode with L = 0 reads 16
    vmovdqu xmm0, [rdi+8]
    vmovq rax, xmm0
    ret
END ok_load16

FN ok_store32                   # 32 bytes written to the second half of 64
    vmovups [rdi+32], ymm0
    vzeroupper
    ret
END ok_store32

FN bad_store32                  # 32 bytes written at offset 40 of 64
    vmovups [rdi+40], ymm0
    vzeroupper
    ret
END bad_store32

FN bad_store_ro                 # a store to a region that may only be read
    vmovaps [rdi], ymm0
    vzeroupper
    ret
END bad_store_ro

FN ok_three                     # three operands: the last one is the memory, 32 bytes of it
    vaddps ymm0, ymm1, [rdi+32]
    vpaddd xmm2, xmm3, [rdi+48]
    vzeroupper
    ret
END ok_three

FN bad_three                    # 32 bytes at offset 48 of 64
    vaddps ymm0, ymm1, [rdi+48]
    vzeroupper
    ret
END bad_three

FN ok_scalar                    # a scalar reads 4 or 8 bytes, whatever the registers
    vaddss xmm0, xmm1, [rdi+12]
    vmulsd xmm0, xmm0, [rdi+8]
    vcvtsi2sd xmm1, xmm1, qword ptr [rdi+8]
    ret
END ok_scalar

FN bad_scalar                   # 8 bytes at offset 12 of 16
    vaddsd xmm0, xmm1, [rdi+12]
    ret
END bad_scalar

FN ok_broadcast                 # one element read, however wide the register filled
    vpbroadcastd ymm0, [rdi+12]
    vbroadcastss ymm1, [rdi+12]
    vpbroadcastb ymm2, [rdi+15]
    vbroadcasti128 ymm3, [rdi]
    vzeroupper
    ret
END ok_broadcast

FN bad_broadcast                # 8 bytes at offset 12 of 16
    vpbroadcastq ymm0, [rdi+12]
    vzeroupper
    ret
END bad_broadcast

FN ok_extract                   # the upper half stored: 16 bytes
    vextracti128 [rdi+16], ymm0, 1
    vpextrb [rdi+15], xmm0, 1
    vpextrd [rdi+12], xmm0, 1
    vzeroupper
    ret
END ok_extract

FN bad_extract                  # 16 bytes at offset 24 of 32
    vextracti128 [rdi+24], ymm0, 1
    vzeroupper
    ret
END bad_extract

FN bad_extract_d                # four bytes at offset 13 of 16
    vpextrd [rdi+13], xmm0, 1
    ret
END bad_extract_d

FN ok_widen                     # eight bytes become eight dwords; a ymm source of words is 16 bytes
    vpmovzxbd ymm0, [rdi+8]
    vpmovsxbw ymm1, [rdi]
    vpmovzxbq xmm2, [rdi+14]
    vzeroupper
    ret
END ok_widen

FN bad_widen                    # 16 bytes at offset 8 of 16
    vpmovzxbw ymm0, [rdi+8]
    vzeroupper
    ret
END bad_widen

FN ok_count                     # a shift count is 16 bytes of memory, for ymm too
    vpsrld ymm0, ymm1, [rdi+16]
    vcvtdq2pd ymm2, [rdi+16]
    vzeroupper
    ret
END ok_count

FN bad_narrow                   # four doubles converted: 32 bytes read, at offset 16 of 32
    vcvtpd2ps xmm0, ymmword ptr [rdi+16]
    vzeroupper
    ret
END bad_narrow

FN ok_mask16                    # 16 sign bits: the top three index 8 entries
    vpmovmskb eax, xmm0
    shr eax, 13
    mov rax, [rdi+rax*8]
    ret
END ok_mask16

FN bad_mask32                   # a ymm register has 32 sign bits
    vpmovmskb eax, ymm0
    shr eax, 13
    mov rax, [rdi+rax*8]
    vzeroupper
    ret
END bad_mask32

FN ok_mask32                    # ... the top three of those
    vpmovmskb eax, ymm0
    shr eax, 29
    mov rax, [rdi+rax*8]
    vzeroupper
    ret
END ok_mask32

FN ok_mask8                     # eight floats: 256 values
    vmovmskps eax, ymm0
    movzx eax, byte ptr [rdi+rax]
    vzeroupper
    ret
END ok_mask8

FN bad_mask8                    # the table has 16 entries, enough for an xmm register
    vmovmskps eax, ymm0
    movzx eax, byte ptr [rdi+rax]
    vzeroupper
    ret
END bad_mask8

FN ok_test                      # i < 8 checked after the vector test
    vptest ymm0, ymm1
    cmp rsi, 8
    jae 1f
    mov rax, [rdi+rsi*8]
1:  vzeroupper
    ret
END ok_test

FN bad_test                     # the branch tests the vectors, not i
    cmp rsi, 8
    vptest ymm0, ymm0           # (sets the carry flag, whatever ymm0 holds)
    jae 1f
    mov rax, [rdi+rsi*8]
1:  vzeroupper
    ret
END bad_test

FN ok_to_vector                 # eax copied into a vector register stays what it was
    mov eax, 3
    vmovd xmm0, eax
    vpinsrd xmm0, xmm0, eax, 1
    mov rax, [rdi+rax*8]
    ret
END ok_to_vector

FN bad_from_vector              # eax taken from a vector register is anything
    mov eax, 3
    vmovd eax, xmm0
    mov rax, [rdi+rax*8]
    ret
END bad_from_vector

FN bad_extract_reg              # the same through vpextrd
    mov eax, 3
    vpextrd eax, xmm0, 2
    mov rax, [rdi+rax*8]
    ret
END bad_extract_reg

FN ok_sum32                     # n bytes summed 32 at a time
    xor eax, eax
    vpxor xmm0, xmm0, xmm0
1:  lea rdx, [rax+32]
    cmp rdx, rsi
    ja 2f
    vpaddb ymm0, ymm0, [rdi+rax]
    mov rax, rdx
    jmp 1b
2:  vzeroupper
    ret
END ok_sum32

FN bad_sum32                    # the check is for 16 bytes
    xor eax, eax
    vpxor xmm0, xmm0, xmm0
1:  lea rdx, [rax+16]
    cmp rdx, rsi
    ja 2f
    vpaddb ymm0, ymm0, [rdi+rax]
    mov rax, rdx
    jmp 1b
2:  vzeroupper
    ret
END bad_sum32

FN ok_spill                     # a ymm register kept in the frame
    sub rsp, 40
    vmovdqu [rsp], ymm0
    vpaddd ymm0, ymm0, [rsp]
    add rsp, 40
    vzeroupper
    ret
END ok_spill

FN bad_spill                    # 32 bytes at offset 16 of a frame of 40: over the return address
    sub rsp, 40
    vmovdqu [rsp+16], ymm0
    add rsp, 40
    vzeroupper
    ret
END bad_spill

# The same instructions without VEX (SSSE3, SSE4.1): two operands, 16 bytes at most.

FN ok_old_shuffle               # 16 bytes read; a widening move reads four
    pshufb xmm0, [rdi]
    pmovzxbd xmm1, [rdi+12]
    roundsd xmm2, [rdi+8], 1
    pinsrd xmm0, dword ptr [rdi+12], 1
    ret
END ok_old_shuffle

FN bad_old_shuffle              # 16 bytes at offset 8 of 16
    pshufb xmm0, [rdi+8]
    ret
END bad_old_shuffle

FN bad_old_widen                # eight bytes at offset 12 of 16
    pmovzxbw xmm1, [rdi+12]
    ret
END bad_old_widen

FN ok_old_extract               # four bytes stored at the end of 16
    pextrd [rdi+12], xmm0, 3
    ret
END ok_old_extract

FN bad_old_extract              # eight bytes there
    pextrq [rdi+12], xmm0, 1
    ret
END bad_old_extract

FN bad_old_test                 # the branch tests the vector, not i
    cmp rsi, 8
    ptest xmm0, xmm0
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_old_test

FN bad_old_reg                  # eax taken from a vector register is anything
    mov eax, 3
    pextrd eax, xmm0, 2
    mov rax, [rdi+rax*8]
    ret
END bad_old_reg
# Masked moves: only the elements the mask selects are touched, but the mask is not tracked, so all
# 16 or 32 bytes have to be there.
FN ok_maskload                  # 32 bytes, all selected
    vpcmpeqd ymm1, ymm1, ymm1
    vmaskmovps ymm0, ymm1, [rdi]
    ret
END ok_maskload

FN bad_maskload                 # 24 of them are there
    vpcmpeqd ymm1, ymm1, ymm1
    vmaskmovps ymm0, ymm1, [rdi]
    ret
END bad_maskload

FN ok_maskload16
    vpcmpeqd xmm1, xmm1, xmm1
    vpmaskmovq xmm0, xmm1, [rdi]
    ret
END ok_maskload16

FN bad_maskload16               # 16 bytes from 8
    vpcmpeqd xmm1, xmm1, xmm1
    vpmaskmovq xmm0, xmm1, [rdi+8]
    ret
END bad_maskload16

FN ok_maskstore
    vpcmpeqd ymm1, ymm1, ymm1
    vmaskmovpd [rdi], ymm1, ymm0
    ret
END ok_maskstore

FN bad_maskstore                # the last element is past the end
    vpcmpeqd ymm1, ymm1, ymm1
    vmaskmovpd [rdi+8], ymm1, ymm0
    ret
END bad_maskstore

FN bad_maskstore_ro             # the memory may not be written
    vpcmpeqd xmm1, xmm1, xmm1
    vpmaskmovd [rdi], xmm1, xmm0
    ret
END bad_maskstore_ro

FN bad_maskstore_slot           # the store covers the slot the index is read back from
    mov qword ptr [rsp-8], 3
    vpcmpeqd ymm1, ymm1, ymm1
    vpmaskmovq [rsp-32], ymm1, ymm1
    mov rax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END bad_maskstore_slot
# SSE4.2 string comparisons: 16 bytes of memory whatever the strings hold, an index of at most 16
# in ecx, and flags of their own.
FN ok_stri                      # no match: 16
    pxor xmm0, xmm0
    pcmpistri xmm0, [rdi], 0
    mov rax, [rsi+rcx*8]
    ret
END ok_stri

FN bad_stri                     # sixteen slots: 0 to 15
    pxor xmm0, xmm0
    pcmpistri xmm0, [rdi], 0
    mov rax, [rsi+rcx*8]
    ret
END bad_stri

FN bad_stri_mem                 # all 16 bytes are read, though the string may end before
    pcmpistri xmm0, [rdi+8], 0
    ret
END bad_stri_mem

FN ok_strm
    pcmpestrm xmm0, [rdi], 0x40
    ret
END ok_strm

FN bad_strm
    pcmpistrm xmm0, [rdi+1], 0x40
    ret
END bad_strm

FN bad_estri                    # ecx is no longer 0
    pxor xmm0, xmm0
    xor eax, eax
    xor edx, edx
    xor ecx, ecx
    pcmpestri xmm0, xmm0, 0
    mov rax, [rsi+rcx*8]
    ret
END bad_estri

FN ok_vstri
    vpxor xmm0, xmm0, xmm0
    vpcmpistri xmm0, [rdi], 0
    mov rax, [rsi+rcx*8]
    ret
END ok_vstri

FN bad_vstri
    vpxor xmm0, xmm0, xmm0
    vpcmpistri xmm0, [rdi], 0
    mov rax, [rsi+rcx*8+8]
    ret
END bad_vstri

FN bad_stri_flags               # the branch tests the strings, not the index
    pcmpeqd xmm0, xmm0
    cmp rdx, 8
    pcmpistri xmm0, xmm0, 8
    jae 1f
    mov rax, [rsi+rdx*8]
1:  ret
END bad_stri_flags

FN bad_strm_flags
    pcmpeqd xmm0, xmm0
    cmp rdx, 8
    vpcmpestrm xmm0, xmm0, 8
    jae 1f
    mov rax, [rsi+rdx*8]
1:  ret
END bad_strm_flags
.section .note.GNU-stack,"",@progbits
