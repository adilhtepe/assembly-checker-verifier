# Hand-written pairs for BMI1, BMI2, movbe, crc32 and FMA (contracts in bmi.json): each ok_ function
# is safe and must verify; a bad_ one must not.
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

FN ok_andn                     # what is not in rsi, of 7: at most 7
    mov eax, 7
    andn rax, rsi, rax
    mov rax, [rdi+rax*8]
    ret
END ok_andn

FN bad_andn                    # what is not in 7, of rsi
    mov eax, 7
    andn rax, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_andn

FN ok_bzhi                     # the low bits of 7
    mov eax, 7
    bzhi rax, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END ok_bzhi

FN bad_bzhi                    # the low 64 bits of rsi: all of it
    mov eax, 64
    bzhi rax, rsi, rax
    mov rax, [rdi+rax*8]
    ret
END bad_bzhi

FN ok_bextr                    # a field of 7
    mov eax, 7
    bextr rax, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END ok_bextr

FN bad_bextr                   # a field of rsi, 64 bits from bit 0
    mov eax, 0x4000
    bextr rax, rsi, rax
    mov rax, [rdi+rax*8]
    ret
END bad_bextr

FN ok_pdep                     # bits of rsi put where 7 has bits
    mov eax, 7
    pdep rax, rsi, rax
    mov rax, [rdi+rax*8]
    ret
END ok_pdep

FN bad_pdep                    # bits of 7 put where rsi has bits
    mov eax, 7
    pdep rax, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_pdep

FN ok_pext                     # the bits of rsi that 7 selects
    mov eax, 7
    pext rax, rsi, rax
    mov rax, [rdi+rax*8]
    ret
END ok_pext

FN ok_shrx                     # 7 shifted right
    mov eax, 7
    shrx rax, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END ok_shrx

FN bad_shlx                    # 1 shifted left
    mov eax, 1
    shlx rax, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_shlx

FN bad_sarx                    # rsi shifted right by nothing
    xor eax, eax
    sarx rax, rsi, rax
    mov rax, [rdi+rax*8]
    ret
END bad_sarx

FN bad_sarx_sign              # an arithmetic shift of 2**31 gives more than 2**31
    mov eax, 0x80000000
    sarx eax, eax, esi
    shr rax, 28
    mov rax, [rdi+rax*8]
    ret
END bad_sarx_sign

FN bad_rorx                    # rsi rotated: its low bits come to the top
    and esi, 7
    rorx rax, rsi, 1
    movzx eax, byte ptr [rdi+rax]
    ret
END bad_rorx

FN ok_blsr                     # the lowest bit of rsi & 7 cleared
    and esi, 7
    blsr rax, rsi
    mov rax, [rdi+rax*8]
    ret
END ok_blsr

FN ok_blsi                     # the lowest bit of rsi & 7 alone
    and esi, 7
    blsi rax, rsi
    mov rax, [rdi+rax*8]
    ret
END ok_blsi

FN bad_blsmsk                  # the mask up to the lowest bit: all ones, of zero
    and esi, 7
    blsmsk rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_blsmsk

FN ok_half                     # a 32-bit result clears the upper half
    mov rax, -1
    mov ecx, 7
    andn eax, esi, ecx
    mov rax, [rdi+rax*8]
    ret
END ok_half

FN ok_flags_kept               # i < 8 checked before instructions that leave the flags
    cmp rsi, 8
    shlx rax, rdx, rcx
    rorx rcx, rdx, 3
    pdep r8, rdx, rax
    pext r9, rdx, rax
    mulx r10, r11, rax
    sarx r8, r9, r10
    shrx r8, r9, r10
    movbe eax, [rdi]
    crc32 eax, ecx
    jae 1f
    mov rax, [rdi+rsi*8]
1:
    ret
END ok_flags_kept

FN bad_flags                   # the branch tests what blsr left (carry: its operand was zero), not i
    xor eax, eax
    cmp rsi, 8
    blsr rax, rax
    jae 1f
    mov rax, [rdi+rsi*8]
1:
    ret
END bad_flags

FN bad_flags_andn              # andn clears the carry flag
    mov eax, 7
    cmp rax, rsi
    andn rcx, rdx, rdx
    jb 1f
    mov rax, [rdi+rsi*8]
1:
    ret
END bad_flags_andn

FN bad_flags_reg               # the flags are of the i that mulx then overwrites
    mov edx, 3
    cmp rsi, 8
    mulx rcx, rsi, rsi
    jae 1f
    mov rax, [rdi+rsi*8]
1:
    ret
END bad_flags_reg

FN ok_movbe_load               # 8 bytes at offset 8 of 16
    movbe rax, [rdi+8]
    ret
END ok_movbe_load

FN bad_movbe_load              # 8 bytes at offset 12 of 16
    movbe rax, [rdi+12]
    ret
END bad_movbe_load

FN ok_movbe_store              # 4 bytes at offset 4 of 8
    movbe [rdi+4], esi
    ret
END ok_movbe_store

FN bad_movbe_store             # 8 bytes at offset 4 of 8
    movbe [rdi+4], rsi
    ret
END bad_movbe_store

FN bad_movbe_ro                # a store to memory that may only be read
    movbe [rdi], esi
    ret
END bad_movbe_ro

FN bad_movbe_index             # 1 with its bytes reversed is not 1
    mov dword ptr [rsp-8], 1
    movbe eax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END bad_movbe_index

FN ok_crc                      # the last byte of 8
    xor eax, eax
    crc32 eax, byte ptr [rdi+7]
    ret
END ok_crc

FN bad_crc                     # 8 bytes at offset 1 of 8
    xor eax, eax
    crc32 rax, qword ptr [rdi+1]
    ret
END bad_crc

FN bad_crc_index               # a checksum is any 32 bits
    xor eax, eax
    crc32 rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_crc_index

FN ok_mulx                     # the operand is 8 bytes of 8
    mulx rax, rcx, [rdi]
    ret
END ok_mulx

FN bad_mulx                    # the operand is 8 bytes of 4
    mulx rax, rcx, [rdi]
    ret
END bad_mulx

FN bad_mulx_index              # both halves of the product are anything
    mov eax, 2
    mulx rcx, rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_mulx_index

FN bad_mulx_high               # the high half too
    mov rdx, -1
    mov eax, 2
    mulx rax, rcx, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_mulx_high

FN ok_fma32                    # 32 bytes of 32
    vfmadd231ps ymm0, ymm1, [rdi]
    vzeroupper
    ret
END ok_fma32

FN bad_fma32                   # 32 bytes of 24
    vfmadd231ps ymm0, ymm1, [rdi]
    vzeroupper
    ret
END bad_fma32

FN ok_fma16                    # 16 bytes at offset 8 of 24
    vfmsubadd132pd xmm0, xmm1, [rdi+8]
    ret
END ok_fma16

FN bad_fma16                   # 16 bytes at offset 8 of 16
    vfmsubadd132pd xmm0, xmm1, [rdi+8]
    ret
END bad_fma16

FN ok_fma_sd                   # a scalar reads 8 bytes: the last 8 of 16
    vfmadd132sd xmm0, xmm1, [rdi+8]
    ret
END ok_fma_sd

FN bad_fma_sd                  # 8 bytes at offset 12 of 16
    vfmadd132sd xmm0, xmm1, [rdi+12]
    ret
END bad_fma_sd

FN ok_fma_ss                   # a single reads 4: the last 4 of 16
    vfnmsub213ss xmm0, xmm1, [rdi+12]
    ret
END ok_fma_ss

FN bad_fma_ss                  # 4 bytes at offset 13 of 16
    vfnmsub213ss xmm0, xmm1, [rdi+13]
    ret
END bad_fma_ss
