# Hand-written pairs for 32-bit arguments (contracts in half.json): only the low
# half of such a register is promised, the upper half is whatever the caller left.
# Each ok_ function is safe and must verify; the bad_ one next to it must not.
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

FN ok_zext                      # i < n compared in 32 bits, then zero-extended before use
    cmp esi, edx
    jae 1f
    mov esi, esi
    mov rax, [rdi+rsi*8]
1:  ret
END ok_zext

FN bad_upper                    # the same, but the index is used without clearing the upper half
    cmp esi, edx
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_upper

FN ok_sext                      # 0 <= i < n for a signed i: sign-extend, then index
    test esi, esi
    js 1f
    cmp esi, edx
    jge 1f
    movsxd rsi, esi
    mov rax, [rdi+rsi*8]
1:  ret
END ok_sext

FN bad_sext_unsigned            # an unsigned i < n with n < 2**31 ... read as signed: still fine.
    cmp esi, edx                # But compared signed, an unsigned i >= 2**31 passes as negative
    jge 1f
    movsxd rsi, esi
    mov rax, [rdi+rsi*8]
1:  ret
END bad_sext_unsigned

FN ok_last                      # a[n-1] for n > 0, n computed in 32 bits
    test esi, esi
    jle 1f
    lea eax, [rsi-1]
    mov rax, [rdi+rax*8]
1:  ret
END ok_last

FN bad_last                     # n >= 0 is not enough: n-1 wraps to 2**32-1 for n = 0
    test esi, esi
    jl 1f
    lea eax, [rsi-1]
    mov rax, [rdi+rax*8]
1:  ret
END bad_last

FN ok_wrap                      # i + j for two ints, computed and checked in 32 bits, then used
    lea eax, [rsi+rdx]
    cmp eax, ecx
    jae 1f
    mov rax, [rdi+rax*8]
1:  ret
END ok_wrap

FN bad_wrap                     # checked in 32 bits, but the 64-bit sum, upper halves and all, indexes
    lea eax, [rsi+rdx]
    cmp eax, ecx
    jae 1f
    lea rax, [rsi+rdx]
    mov rax, [rdi+rax*8]
1:  ret
END bad_wrap

FN ok_forward                   # passes its own int on, upper half untouched: the callee reads only the low half
    call ok_last
    ret
END ok_forward

FN bad_forward                  # passes n+1 for an array of n: ok_last then reads a[n]
    add esi, 1
    call ok_last
    ret
END bad_forward
