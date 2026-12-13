# Hand-written pairs for jumps through tables (contracts in jt.json): each ok_ function is safe
# and must verify; the bad_ one next to it must not.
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

FN ok_rel                       # a table of offsets from its own address, the index checked first
    cmp rdi, 3
    ja 9f
    lea rdx, [rip+rel_tbl]
    movsxd rax, dword ptr [rdx+rdi*4]
    add rax, rdx
    jmp rax
1:  mov rax, [rsi]
    ret
2:  mov rax, [rsi+8]
    ret
3:  mov rax, [rsi+16]
    ret
4:  mov rax, [rsi+24]
    ret
9:  xor eax, eax
    ret
END ok_rel
.section .rodata
.balign 4
rel_tbl: .long 1b-rel_tbl, 2b-rel_tbl, 3b-rel_tbl, 4b-rel_tbl
         .long 0x7ffffff0          # what follows the table: no target of ok_rel's
.text

FN bad_rel_unchecked            # the same, but the index is not checked
    lea rdx, [rip+rel_tbl]
    movsxd rax, dword ptr [rdx+rdi*4]
    add rax, rdx
    jmp rax
END bad_rel_unchecked

FN bad_rel_off_by_one           # checked against 4: the fifth entry is read, and goes far away
    cmp rdi, 4
    ja 9f
    lea rdx, [rip+rel_tbl]
    movsxd rax, dword ptr [rdx+rdi*4]
    add rax, rdx
    jmp rax
9:  xor eax, eax
    ret
END bad_rel_off_by_one

FN ok_abs                       # a table of addresses
    cmp rdi, 2
    ja 9f
    jmp qword ptr [abs_tbl+rdi*8]
1:  mov rax, [rsi]
    ret
2:  mov rax, [rsi+8]
    ret
3:  mov rax, [rsi+16]
    ret
9:  xor eax, eax
    ret
END ok_abs
.section .rodata
.balign 8
abs_tbl: .quad 1b, 2b, 3b
.text

FN bad_abs_elsewhere            # a table of addresses, one of them in another function
    cmp rdi, 1
    ja 9f
    jmp qword ptr [far_tbl+rdi*8]
1:  mov rax, [rsi]
    ret
9:  xor eax, eax
    ret
END bad_abs_elsewhere
.section .rodata
.balign 8
far_tbl: .quad 1b, ok_rel
.text

FN bad_writable_table           # a table in writable memory: anyone may have changed it
    cmp rdi, 1
    ja 9f
    jmp qword ptr [rw_tbl+rdi*8]
1:  mov rax, [rsi]
    ret
2:  mov rax, [rsi+8]
    ret
9:  xor eax, eax
    ret
END bad_writable_table
.data
.balign 8
.type rw_tbl, @object
.size rw_tbl, 16
rw_tbl: .quad 1b, 2b
.text

FN bad_rel_writable             # a table of offsets in writable memory
    cmp rdi, 1
    ja 9f
    lea rdx, [rip+rw_rel]
    movsxd rax, dword ptr [rdx+rdi*4]
    add rax, rdx
    jmp rax
1:  mov rax, [rsi]
    ret
2:  mov rax, [rsi+8]
    ret
9:  xor eax, eax
    ret
END bad_rel_writable
.data
.balign 4
.type rw_rel, @object
.size rw_rel, 8
rw_rel: .long 1b-rw_rel, 2b-rw_rel
.text

FN bad_bt_flags                 # i < 8 was compared, but bt replaced the flags
    cmp rsi, 8
    bt rdi, rdx
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_bt_flags

FN bad_and_zero                 # (i < 8) & (j < 8) is zero: one of them failed, not both
    cmp rsi, 8
    setb al
    cmp rdx, 8
    setb cl
    test al, cl
    jne 1f
    mov rax, [rdi+rsi*8-64]
1:  ret
END bad_and_zero
