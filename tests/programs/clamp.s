# Hand-written pairs for bounds chosen by cmov (contracts in clamp_s.json): each ok_ function is
# safe and must verify; the bad_ one next to it must not.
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

FN ok_head                      # sum of the first min(n, 32) of 32 elements
    cmp rsi, 32
    mov ecx, 32
    cmovb rcx, rsi
    xor eax, eax
    xor edx, edx
1:  cmp rdx, rcx
    jae 2f
    add rax, [rdi+rdx*8]
    inc rdx
    jmp 1b
2:  ret
END ok_head

FN bad_head                     # the same, but min(n, 33): wrong only where the cmov does not move
    cmp rsi, 32
    mov ecx, 33
    cmovb rcx, rsi
    xor eax, eax
    xor edx, edx
1:  cmp rdx, rcx
    jae 2f
    add rax, [rdi+rdx*8]
    inc rdx
    jmp 1b
2:  ret
END bad_head

FN bad_head_max                 # max(n, 32), the condition the wrong way round
    cmp rsi, 32
    mov ecx, 32
    cmova rcx, rsi
    xor eax, eax
    xor edx, edx
1:  cmp rdx, rcx
    jae 2f
    add rax, [rdi+rdx*8]
    inc rdx
    jmp 1b
2:  ret
END bad_head_max

FN ok_neg                       # -n compared with -4 as unsigned: both negative, so n >= 4 past the branch
    mov rax, rsi
    neg rax
    cmp rax, -4
    ja 1f
    mov rax, [rdi+24]
    ret
1:  xor eax, eax
    ret
END ok_neg

FN bad_neg_zero                 # the same where n may be 0: then -n is 0, below -4 as unsigned
    mov rax, rsi
    neg rax
    cmp rax, -4
    ja 1f
    mov rax, [rdi+24]
    ret
1:  xor eax, eax
    ret
END bad_neg_zero

FN ok_byte                      # a setcc byte, tested later: the branch knows what its condition said
    cmp rsi, 500
    setge al
    test al, al
    je 1f
    movzx eax, byte ptr [rdi+rsi-500]
    ret
1:  xor eax, eax
    ret
END ok_byte

FN bad_byte_own                 # the byte is written into the register compared: 5 becomes 1
    mov rax, rsi
    cmp rax, 5
    setge al
    test al, al
    je 1f
    movzx eax, byte ptr [rdi+rax-5]
    ret
1:  xor eax, eax
    ret
END bad_byte_own

FN bad_byte_late                # the register compared changes between the test of the byte and the branch
    cmp rsi, 5
    setge al
    test al, al
    mov esi, 0
    je 1f
    movzx eax, byte ptr [rdi+rsi-5]
    ret
1:  xor eax, eax
    ret
END bad_byte_late
