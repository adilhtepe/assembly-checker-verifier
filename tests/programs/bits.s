# Hand-written pairs for exchanges, byte swaps, bit scans and counts, single bits, double shifts and
# the carry flag (contracts in bits.json): each ok_ function is safe and must verify; the bad_ one
# next to it must not.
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

FN ok_popcnt                    # a count of the set bits is 0..64: 65 entries
    popcnt rax, rsi
    mov rax, [rdi+rax*8]
    ret
END ok_popcnt

FN bad_popcnt                   # 64 entries: wrong for a word of all ones
    popcnt rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_popcnt

FN ok_scan                      # the lowest set bit of a word that is not zero: 0..63
    test rsi, rsi
    jz 1f
    bsf rax, rsi
    mov rax, [rdi+rax*8]
1:  ret
END ok_scan

FN bad_scan                     # of zero, bsf leaves what was in the register
    bsf rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_scan

FN bad_scan_ptr                 # a pointer and an offset: as a word it may be zero, wherever the buffer lies
    lea rsi, [rdi+rdx]
    bsf rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_scan_ptr

FN ok_shr_exact                 # (8n + 5) >> 3 is n exactly
    lea rax, [rsi*8+5]
    shr rax, 3
    mov rax, [rdi+rax*8]
    ret
END ok_shr_exact

FN bad_shr_cong                 # (12n + 5) >> 3 for even n: the remainder is known, but the quotient is 3n/2, not n
    test rsi, 1
    jne 1f
    lea rax, [rsi+rsi*2]
    lea rax, [rax*4+5]
    shr rax, 3
    movzx eax, byte ptr [rdi+rax]
1:  ret
END bad_shr_cong

FN ok_scan32                    # the highest set bit of 32: 0..31
    test esi, esi
    jz 1f
    bsr eax, esi
    mov rax, [rdi+rax*8]
1:  ret
END ok_scan32

FN bad_scan32                   # 31 entries
    test esi, esi
    jz 1f
    bsr eax, esi
    mov rax, [rdi+rax*8]
1:  ret
END bad_scan32

FN ok_tz                        # tzcnt of a word that is not zero (bsf to an older processor)
    test rsi, rsi
    jz 1f
    tzcnt rax, rsi
    mov rax, [rdi+rax*8]
1:  ret
END ok_tz

FN bad_tz                       # of zero: 64 where there is tzcnt, anything where there is not
    tzcnt rax, rsi
    mov rax, [rdi+rax*8]
    ret
END bad_tz

FN ok_lz                        # lzcnt of a word that is not zero: 0..63 (as bsr: also 0..63)
    test rsi, rsi
    jz 1f
    lzcnt rax, rsi
    mov rax, [rdi+rax*8]
1:  ret
END ok_lz

FN ok_swap                      # pointer and count change places
    xchg rdi, rsi
    mov rax, [rsi+rdi*8-8]
    ret
END ok_swap

FN bad_swap                     # one past the end
    xchg rdi, rsi
    mov rax, [rsi+rdi*8]
    ret
END bad_swap

FN ok_swap_mem                  # a word of the buffer for the register
    xchg [rdi], rsi
    mov rax, rsi
    ret
END ok_swap_mem

FN bad_swap_mem                 # the buffer may only be read
    xchg [rdi], rsi
    mov rax, rsi
    ret
END bad_swap_mem

FN bad_swap_ptr                 # what came out of memory is not a pointer
    xchg [rdi], rdi
    mov rax, [rdi]
    ret
END bad_swap_ptr

FN ok_bswap                     # any 32 bits, then six of them
    bswap esi
    and esi, 63
    mov rax, [rdi+rsi*8]
    ret
END ok_bswap

FN ok_bswap64                   # the top six bits of any word
    bswap rsi
    shr rsi, 58
    mov rax, [rdi+rsi*8]
    ret
END ok_bswap64

FN bad_bswap                    # the bytes of a small number make a large one
    bswap esi
    mov rax, [rdi+rsi*8]
    ret
END bad_bswap

FN ok_bit                       # a bit is flipped, then four bits kept
    mov eax, esi
    btc eax, 4
    and eax, 15
    movzx eax, byte ptr [rdi+rax]
    ret
END ok_bit

FN bad_bit                      # bit 4 set: 16 or more
    mov eax, esi
    bts eax, 4
    movzx eax, byte ptr [rdi+rax]
    ret
END bad_bit

FN ok_bit_mem                   # one bit of the second word
    bts qword ptr [rdi+8], 5
    ret
END ok_bit_mem

FN bad_bit_mem                  # there is no second word
    bts qword ptr [rdi+8], 5
    ret
END bad_bit_mem

FN ok_dshift                    # bits of two registers, then two of them
    mov eax, esi
    shrd eax, edx, 30
    and eax, 3
    mov rax, [rdi+rax*8]
    ret
END ok_dshift

FN bad_dshift                   # a small index, shifted with another register's bits: no longer small
    mov eax, esi
    shld eax, edx, 4
    mov rax, [rdi+rax*8]
    ret
END bad_dshift

FN bad_dshift_cl                # by a count that may be zero: is the upper half cleared then? Not relied on
    mov rax, -1
    shld eax, edx, cl
    shr rax, 32
    mov rax, [rdi+rax*8]
    ret
END bad_dshift_cl

FN bad_dshift_flags             # CF is the bit shifted out, not the comparison's
    cmp rsi, 8
    mov rax, rdx
    shld rax, rdx, 1
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_dshift_flags

FN bad_scan_flags               # ZF says whether bsf's operand was zero
    cmp rsi, 8
    bsf rax, rdx
    jne 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_scan_flags

FN bad_bit_flags                # CF is the bit that was there
    cmp rsi, 8
    mov eax, edx
    bts eax, 3
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_bit_flags

FN ok_carry                     # clc after the branch that used the comparison
    cmp rsi, 8
    jae 1f
    clc
    mov rax, [rdi+rsi*8]
1:  ret
END ok_carry

FN bad_carry                    # stc before it: the branch is never taken
    cmp rsi, 8
    stc
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_carry

FN bad_count_flags              # popcnt sets ZF from its own operand, not from the comparison before
    cmp rsi, 8
    popcnt rax, rdx
    jne 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_count_flags
