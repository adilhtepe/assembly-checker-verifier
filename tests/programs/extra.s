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

# Loops in which two registers move together.

FN ok_countdown                 # a down-counter and a pointer that moves with it
    test rsi, rsi
    je 2f
    mov rcx, rsi
1:  mov qword ptr [rdi], 0
    add rdi, 8
    dec rcx
    jne 1b
2:  ret
END ok_countdown

FN bad_countdown                # the pointer moves twice as fast as the counter allows
    test rsi, rsi
    je 2f
    mov rcx, rsi
1:  mov qword ptr [rdi], 0
    add rdi, 16
    dec rcx
    jne 1b
2:  ret
END bad_countdown

FN ok_spread                    # dst[2*i] = src[i]: the second index is twice the first
    xor eax, eax
    xor ecx, ecx
    jmp 2f
1:  mov r8, [rsi+rax*8]
    mov [rdi+rcx*8], r8
    inc rax
    add rcx, 2
2:  cmp rax, rdx
    jb 1b
    ret
END ok_spread

FN bad_spread                   # ... three times the first
    xor eax, eax
    xor ecx, ecx
    jmp 2f
1:  mov r8, [rsi+rax*8]
    mov [rdi+rcx*8], r8
    inc rax
    add rcx, 3
2:  cmp rax, rdx
    jb 1b
    ret
END bad_spread

FN ok_pack                      # copies the non-zero bytes: the write index never passes the read index
    xor eax, eax
    xor ecx, ecx
    jmp 3f
1:  movzx r8d, byte ptr [rsi+rcx]
    test r8b, r8b
    je 2f
    mov [rdi+rax], r8b
    lea rax, [rax+1]
2:  inc rcx
3:  cmp rcx, rdx
    jb 1b
    ret
END ok_pack

FN bad_pack                     # the write index advances by two
    xor eax, eax
    xor ecx, ecx
    jmp 3f
1:  movzx r8d, byte ptr [rsi+rcx]
    test r8b, r8b
    je 2f
    mov [rdi+rax], r8b
    lea rax, [rax+2]
2:  inc rcx
3:  cmp rcx, rdx
    jb 1b
    ret
END bad_pack

FN ok_meet                      # two indices walking towards each other
    xor eax, eax
    lea rcx, [rsi-1]
    jmp 2f
1:  mov r8, [rdi+rax*8]
    mov r9, [rdi+rcx*8]
    mov [rdi+rax*8], r9
    mov [rdi+rcx*8], r8
    inc rax
    dec rcx
2:  cmp rax, rcx
    jl 1b
    ret
END ok_meet

FN bad_meet                     # the upper index starts two elements too high
    xor eax, eax
    lea rcx, [rsi+1]
    jmp 2f
1:  mov r8, [rdi+rax*8]
    mov r9, [rdi+rcx*8]
    mov [rdi+rax*8], r9
    mov [rdi+rcx*8], r8
    inc rax
    dec rcx
2:  cmp rax, rcx
    jl 1b
    ret
END bad_meet

FN ok_tri                       # for i < n: for j <= i: a[j] += a[i], with running pointers
    test rsi, rsi
    je 9f
    lea rdx, [rdi+8]            # &a[i+1]
    lea rsi, [rdx+rsi*8]        # &a[n+1]: the outer pointer stops beyond the array's end
1:  mov rax, rdi
2:  mov rcx, [rdx-8]
    add [rax], rcx
    add rax, 8
    cmp rax, rdx
    jne 2b
    add rdx, 8
    cmp rdx, rsi
    jne 1b
9:  ret
END ok_tri

FN bad_tri                      # the inner loop runs to the outer loop's end
    test rsi, rsi
    je 9f
    lea rdx, [rdi+8]            # &a[i+1]
    lea rsi, [rdx+rsi*8]        # &a[n+1]: the outer pointer stops beyond the array's end
1:  mov rax, rdi
2:  mov rcx, [rdx-8]
    add [rax], rcx
    add rax, 8
    cmp rax, rsi
    jne 2b
    add rdx, 8
    cmp rdx, rsi
    jne 1b
9:  ret
END bad_tri

FN ok_tridown                   # for i < n: i + 1 writes downwards from a[i]
    test rsi, rsi
    je 9f
    xor ecx, ecx
1:  lea rax, [rdi+rcx*8]
    lea rdx, [rcx+1]
2:  mov qword ptr [rax], 0
    sub rax, 8
    dec rdx
    jne 2b
    inc rcx
    cmp rcx, rsi
    jne 1b
9:  ret
END ok_tridown

FN bad_tridown                  # one write too many each time
    test rsi, rsi
    je 9f
    xor ecx, ecx
1:  lea rax, [rdi+rcx*8]
    lea rdx, [rcx+2]
2:  mov qword ptr [rax], 0
    sub rax, 8
    dec rdx
    jne 2b
    inc rcx
    cmp rcx, rsi
    jne 1b
9:  ret
END bad_tridown

FN ok_block                     # each source word four times: the inner loop moves the outer pointer
    test rdx, rdx
    je 9f
    xor eax, eax
1:  xor ecx, ecx
    xor r8d, r8d
2:  mov r9, [rsi+rax*8]
    mov [rdi+r8*8], r9
    inc r8
    sub rcx, 8
    cmp r8, 4
    jne 2b
    inc rax
    sub rdi, rcx
    cmp rax, rdx
    jne 1b
9:  ret
END ok_block

FN bad_block                    # five times
    test rdx, rdx
    je 9f
    xor eax, eax
1:  xor ecx, ecx
    xor r8d, r8d
2:  mov r9, [rsi+rax*8]
    mov [rdi+r8*8], r9
    inc r8
    sub rcx, 8
    cmp r8, 5
    jne 2b
    inc rax
    sub rdi, rcx
    cmp rax, rdx
    jne 1b
9:  ret
END bad_block

FN ok_borrow                    # while (n--) *p++ = 0, the count tested by the borrow of sub
    add rsi, 0
    jmp 2f
1:  mov qword ptr [rdi], 0
    add rdi, 8
2:  sub rsi, 1
    jae 1b
    ret
END ok_borrow

FN bad_borrow                   # one turn more
    add rsi, 1
    jmp 2f
1:  mov qword ptr [rdi], 0
    add rdi, 8
2:  sub rsi, 1
    jae 1b
    ret
END bad_borrow

FN ok_guard                     # if (!n || !m) return; a[n-1] = b[m-1]: two tests combined in a byte
    test rsi, rsi
    sete al
    test rcx, rcx
    sete r8b
    or r8b, al
    jne 9f
    mov rax, [rdx+rcx*8-8]
    mov [rdi+rsi*8-8], rax
9:  ret
END ok_guard

FN bad_guard                    # returns only if both are zero
    test rsi, rsi
    sete al
    test rcx, rcx
    sete r8b
    and r8b, al
    jne 9f
    mov rax, [rdx+rcx*8-8]
    mov [rdi+rsi*8-8], rax
9:  ret
END bad_guard

FN ok_flag                      # if (n) a[n-1] = 0, the test kept in a byte
    test rsi, rsi
    setne al
    test al, al
    je 9f
    mov qword ptr [rdi+rsi*8-8], 0
9:  ret
END ok_flag

FN bad_flag                     # the byte says the opposite
    test rsi, rsi
    sete al
    test al, al
    je 9f
    mov qword ptr [rdi+rsi*8-8], 0
9:  ret
END bad_flag

FN bad_either                   # goes on if either length is non-zero, then uses both
    test rsi, rsi
    setne al
    test rcx, rcx
    setne r8b
    or r8b, al
    je 9f
    mov rax, [rdx+rcx*8-8]
    mov [rdi+rsi*8-8], rax
9:  ret
END bad_either

FN bad_stale                    # the byte tested is no longer the one setcc wrote
    test rsi, rsi
    setne al
    mov al, 1
    test al, al
    je 9f
    mov qword ptr [rdi+rsi*8-8], 0
9:  ret
END bad_stale

FN bad_restore                  # the register that was tested has changed since
    test rsi, rsi
    setne al
    mov esi, 100
    test al, al
    je 9f
    mov qword ptr [rdi+rsi*8-8], 0
9:  ret
END bad_restore

FN ok_notadd                    # a[n-1-i] for i < n, the index computed in 32 bits as ~i + n
    cmp rdx, rsi
    jae 9f
    mov eax, edx
    not eax
    add eax, esi
    mov qword ptr [rdi+rax*8], 0
9:  ret
END ok_notadd

FN bad_notadd                   # -i + n: one too far
    cmp rdx, rsi
    jae 9f
    mov eax, edx
    neg eax
    add eax, esi
    mov qword ptr [rdi+rax*8], 0
9:  ret
END bad_notadd

FN ok_bytemask                  # n mod 4 taken from the low byte of n; if not zero, a[n - n mod 4] exists
    movzx eax, sil
    and eax, 3
    je 9f
    mov rcx, rsi
    sub rcx, rax
    mov qword ptr [rdi+rcx*8], 0
9:  ret
END ok_bytemask

FN bad_bytemask                 # the byte comes from another register
    movzx eax, dl
    and eax, 3
    je 9f
    mov rcx, rsi
    sub rcx, rax
    mov qword ptr [rdi+rcx*8], 0
9:  ret
END bad_bytemask

FN ok_setbyte                   # the byte setcc wrote is 0 or 1, whatever the rest of rax holds
    test rsi, rsi
    sets al
    movzx eax, al
    mov rax, [rdi+rax*8]
    ret
END ok_setbyte

FN bad_setbyte_other            # another register's byte
    test rsi, rsi
    sets al
    movzx eax, dl
    mov rax, [rdi+rax*8]
    ret
END bad_setbyte_other

FN bad_setbyte_changed          # 2 or 3 by now
    test rsi, rsi
    sets al
    add al, 2
    movzx eax, al
    mov rax, [rdi+rax*8]
    ret
END bad_setbyte_changed

FN bad_setbyte_word             # the byte above it comes along
    mov eax, 0x100
    test rsi, rsi
    sets al
    movzx eax, ax
    mov rax, [rdi+rax*8]
    ret
END bad_setbyte_word

FN bad_setbyte_high             # the byte above it, alone
    mov eax, 0x700
    test rsi, rsi
    sets al
    movzx eax, ah
    mov rax, [rdi+rax*8]
    ret
END bad_setbyte_high
