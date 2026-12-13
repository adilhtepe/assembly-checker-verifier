# Hand-written pairs for buffers whose length another field holds (contracts in fields_s.json):
# each ok_ function is safe and must verify; the bad_ one next to it must not.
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

FN ok_sum                       # sum of v->data[0 .. v->len)
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END ok_sum

FN bad_sum_le                   # the same, one element too far
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    ja 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END bad_sum_le

FN bad_grow                     # makes the length one more, then sums
    inc qword ptr [rdi+8]
    jmp ok_sum
END bad_grow

FN bad_grow_byte                # the same through one byte of the length
    mov byte ptr [rdi+8], 0xff
    jmp ok_sum
END bad_grow_byte

FN bad_repoint                  # points the record at a smaller buffer, then sums
    mov [rdi], rsi
    jmp ok_sum
END bad_repoint

FN ok_ptr_end                   # for (p = data, e = p + len; p < e; p++)
    mov rdx, [rdi]
    mov rcx, [rdi+8]
    lea rcx, [rdx+rcx*8]
    xor eax, eax
1:  cmp rdx, rcx
    jae 2f
    add rax, [rdx]
    add rdx, 8
    jmp 1b
2:  ret
END ok_ptr_end

FN bad_cross                    # rdi's buffer, rsi's length
    mov rcx, [rsi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END bad_cross

FN ok_clear                     # a writable buffer
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
1:  cmp rax, rcx
    jae 2f
    mov qword ptr [rdx+rax*8], 0
    inc rax
    jmp 1b
2:  ret
END ok_clear

FN bad_clear_ro                 # the same, but this type's buffer is read-only
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
1:  cmp rax, rcx
    jae 2f
    mov qword ptr [rdx+rax*8], 0
    inc rax
    jmp 1b
2:  ret
END bad_clear_ro

FN ok_fill16                    # fills 16 writable bytes
    mov qword ptr [rdi], -1
    mov qword ptr [rdi+8], -1
    ret
END ok_fill16

FN ok_pass                      # hands the record on, as a record
    sub rsp, 8
    call ok_sum
    add rsp, 8
    ret
END ok_pass

FN bad_pass_bytes               # hands it to a function that may write any of its bytes, then sums
    push rdi
    call ok_fill16
    pop rdi
    jmp ok_sum
END bad_pass_bytes

FN ok_bytes                     # sum of b->p[0 .. b->n), a 32-bit length
    mov ecx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    movzx r8d, byte ptr [rdx+rsi]
    add rax, r8
    inc rsi
    jmp 1b
2:  ret
END ok_bytes

FN bad_bytes_wide               # the same, the length read as 64 bits (with the field after it)
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    movzx r8d, byte ptr [rdx+rsi]
    add rax, r8
    inc rsi
    jmp 1b
2:  ret
END bad_bytes_wide

FN bad_grow_other               # grows the length of a record reached through a pointer field
    mov rdi, [rdi]
    inc qword ptr [rdi+8]
    jmp ok_sum
END bad_grow_other

FN bad_maybe_null               # sums a record that may be null without looking
    jmp ok_sum
END bad_maybe_null

FN ok_wide                      # sums the second halves of 16-byte elements
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    shl rsi, 4
    add rax, [rdx+rsi+8]
    shr rsi, 4
    inc rsi
    jmp 1b
2:  ret
END ok_wide

FN bad_wrong_type               # hands a record of 8-byte elements to it
    jmp ok_wide
END bad_wrong_type

FN bad_grow_top                 # sets the top byte of the length, then sums
    mov byte ptr [rdi+15], 1
    jmp ok_sum
END bad_grow_top

FN ok_child                     # the sum of the vector a read-only record's first field points to
    mov rdi, [rdi]
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END ok_child

FN bad_child_cross              # the first vector's buffer, the second's length
    mov rcx, [rdi+8]
    mov rcx, [rcx+8]
    mov rdx, [rdi]
    mov rdx, [rdx]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END bad_child_cross

FN bad_child_null               # the field may be null: used without a look
    mov rdi, [rdi]
    mov rcx, [rdi+8]
    mov rdx, [rdi]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END bad_child_null

FN bad_child_alias              # a writable record (named: it has a buffer), re-pointed through another
                                # pointer to one like it
    mov rax, [rdi]
    mov rcx, [rax+8]
    mov rax, [rdx]
    mov [rax], rsi
    mov rax, [rdi]
    mov rdx, [rax]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END bad_child_alias

FN bad_child_repointed          # a writable record: its field is pointed elsewhere between the reads
    mov rax, [rdi]
    mov rcx, [rax+8]
    mov [rdi], rsi
    mov rax, [rdi]
    mov rdx, [rax]
    xor eax, eax
    xor esi, esi
1:  cmp rsi, rcx
    jae 2f
    add rax, [rdx+rsi*8]
    inc rsi
    jmp 1b
2:  ret
END bad_child_repointed
