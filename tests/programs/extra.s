# Hand-written pairs for the relational reasoning: each ok_ function is safe and
# must verify; the bad_ function next to it differs in one detail and must not.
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

FN ok_bit8                      # bit 3 of the length set: at least 8 bytes
    test sil, 8
    je 1f
    mov qword ptr [rdi], 0
1:  ret
END ok_bit8

FN bad_bit4                     # bit 2 set only promises 4 bytes
    test sil, 4
    je 1f
    mov qword ptr [rdi], 0
1:  ret
END bad_bit4

FN bad_bit8_clear               # branch sense inverted: writes when bit 3 is clear
    test sil, 8
    jne 1f
    mov qword ptr [rdi], 0
1:  ret
END bad_bit8_clear

FN ok_round                     # rounded-down length is a non-zero multiple of 8: at least 8 bytes
    mov rax, rsi
    and rax, -8
    je 1f
    mov qword ptr [rdi], 0
1:  ret
END ok_round

FN bad_round                    # rounded to a multiple of 4 only
    mov rax, rsi
    and rax, -4
    je 1f
    mov qword ptr [rdi], 0
1:  ret
END bad_round

FN ok_align                     # skip to 8-byte alignment, having checked there is room
    cmp rsi, 16
    jb 1f
    mov rdx, rdi
    neg rdx
    and edx, 7
    mov qword ptr [rdi+rdx], 0
1:  ret
END ok_align

FN bad_align                    # same, but only 8 bytes are known to exist
    cmp rsi, 8
    jb 1f
    mov rdx, rdi
    neg rdx
    and edx, 7
    mov qword ptr [rdi+rdx], 0
1:  ret
END bad_align

FN ok_tail                      # last 8 bytes, addressed from the rounded-down length
    cmp rsi, 16
    jb 1f
    mov rax, rsi
    and rax, -8
    mov qword ptr [rdi+rax-8], 0
1:  ret
END ok_tail

FN bad_tail                     # one qword too far when the length is a multiple of 8
    cmp rsi, 16
    jb 1f
    mov rax, rsi
    and rax, -8
    mov qword ptr [rdi+rax], 0
1:  ret
END bad_tail

FN ok_max                       # index min(i, n-1) via cmov
    lea rax, [rsi-1]
    cmp rdx, rax
    cmovb rax, rdx
    mov al, [rdi+rax]
    ret
END ok_max

FN bad_max                      # index max(i, n-1)
    lea rax, [rsi-1]
    cmp rdx, rax
    cmova rax, rdx
    mov al, [rdi+rax]
    ret
END bad_max

FN ok_differ                    # two cursors known to differ and ordered: room for one element
    cmp rdx, rsi
    ja 1f
    lea rax, [rdi+rsi*8]
    lea rcx, [rdi+rdx*8]
    cmp rcx, rax
    je 1f
    mov rax, [rcx]
1:  ret
END ok_differ

FN bad_differ                   # reads the element after the cursor
    cmp rdx, rsi
    ja 1f
    lea rax, [rdi+rsi*8]
    lea rcx, [rdi+rdx*8]
    cmp rcx, rax
    je 1f
    mov rax, [rcx+8]
1:  ret
END bad_differ

FN bad_null                     # rdi - rdi: address zero
    mov rax, rdi
    neg rax
    mov al, [rdi+rax]
    ret
END bad_null

FN ok_differ1                   # byte cursors: i <= n and i != n leave one byte
    cmp rdx, rsi
    ja 1f
    lea rax, [rdi+rsi]
    lea rcx, [rdi+rdx]
    cmp rcx, rax
    je 1f
    mov al, [rcx]
1:  ret
END ok_differ1

FN bad_differ1                  # ... but not two
    cmp rdx, rsi
    ja 1f
    lea rax, [rdi+rsi]
    lea rcx, [rdi+rdx]
    cmp rcx, rax
    je 1f
    mov al, [rcx+1]
1:  ret
END bad_differ1

FN ok_differ2                   # same with the comparison written the other way round
    cmp rdx, rsi
    ja 1f
    lea rax, [rdi+rsi]
    lea rcx, [rdi+rdx]
    cmp rax, rcx
    je 1f
    mov al, [rcx]
1:  ret
END ok_differ2

FN bad_differ2
    cmp rdx, rsi
    ja 1f
    lea rax, [rdi+rsi]
    lea rcx, [rdi+rdx]
    cmp rax, rcx
    je 1f
    mov al, [rcx+1]
1:  ret
END bad_differ2

FN ok_chain                     # i < j and j <= n together give i < n
    cmp rdx, rcx
    jae 1f
    cmp rcx, rsi
    ja 1f
    mov al, [rdi+rdx]
1:  ret
END ok_chain

FN bad_chain                    # one byte further than the two comparisons allow
    cmp rdx, rcx
    jae 1f
    cmp rcx, rsi
    ja 1f
    mov al, [rdi+rdx+1]
1:  ret
END bad_chain

FN bad_chain2                   # i <= j and j <= n only give i <= n
    cmp rdx, rcx
    ja 1f
    cmp rcx, rsi
    ja 1f
    mov al, [rdi+rdx]
1:  ret
END bad_chain2

FN bad_chain3                   # the second comparison points the wrong way
    cmp rdx, rcx
    jae 1f
    cmp rcx, rsi
    jb 1f
    mov al, [rdi+rdx]
1:  ret
END bad_chain3

FN bad_before                   # reads just below the region
    mov rax, [rdi-8]
    ret
END bad_before
