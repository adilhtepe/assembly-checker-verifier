# Hand-written pairs for pointers stored in memory (types and contracts in ptrs.json):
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

FN ok_checked                   # p ? p->val : 0
    xor eax, eax
    test rdi, rdi
    je 1f
    mov rax, [rdi]
1:  ret
END ok_checked

FN bad_unchecked                # p->val for a p that may be null
    mov rax, [rdi]
    ret
END bad_unchecked

FN ok_link                      # p->next = q for a node q
    mov [rdi+8], rsi
    ret
END ok_link

FN bad_link_int                 # p->next = an integer, then followed
    mov [rdi+8], rsi
    mov rdi, [rdi+8]
    mov rax, [rdi]
    ret
END bad_link_int

FN bad_link_part                # one byte of p->next overwritten, then followed
    mov byte ptr [rdi+8], 1
    mov rdi, [rdi+8]
    test rdi, rdi
    je 1f
    mov rax, [rdi+8]
1:  ret
END bad_link_part

FN bad_link_type                # p->next = a row, which is only 8 bytes, then p->next->next read
    mov [rdi+8], rsi
    mov rdi, [rdi+8]
    mov rax, [rdi+8]
    ret
END bad_link_type

FN ok_rows                      # rows[i & 3][7]
    and esi, 3
    mov rax, [rdi+rsi*8]
    movzx eax, byte ptr [rax+7]
    ret
END ok_rows

FN bad_rows_skew                # the pointer read from the middle of two slots
    and esi, 2
    mov rax, [rdi+rsi*8+4]
    movzx eax, byte ptr [rax+7]
    ret
END bad_rows_skew

FN ok_pair_first                # q->a->val: a pair's fields are never null
    mov rax, [rdi]
    mov rax, [rax]
    ret
END ok_pair_first

FN bad_pair_null                # q->a = 0, though a may not be null; then q->a->val
    mov qword ptr [rdi], 0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_pair_null

FN ok_read16                    # reads 16 bytes
    mov rax, [rdi]
    add rax, [rdi+8]
    ret
END ok_read16

FN ok_zero16                    # writes 16 bytes
    mov qword ptr [rdi], 0
    mov qword ptr [rdi+8], 0
    ret
END ok_zero16

FN ok_sum_node                  # lends a node to a callee that only reads it
    jmp ok_read16
END ok_sum_node

FN bad_wipe_node                # lends a node to a callee that writes integers over its next field
    jmp ok_zero16
END bad_wipe_node

FN ok_first_row                 # rows[0][0], for an array of one row pointer
    mov rax, [rdi]
    movzx eax, byte ptr [rax]
    ret
END ok_first_row

FN ok_pass_rows                 # passes its own array of rows on
    jmp ok_first_row
END ok_pass_rows

FN bad_pass_bytes               # passes plain bytes to a callee that will read pointers out of them
    jmp ok_first_row
END bad_pass_bytes

FN bad_order                    # two nodes compared by address: either may come first, so the
    cmp rdi, rsi                # branch is reachable, and what it does must be checked
    jb 1f
    xor eax, eax
    ret
1:  mov rax, [rdx]
    ret
END bad_order

FN bad_node_skew                # 8 bytes read across val and next, taken for a pointer
    mov rax, [rdi+4]
    test rax, rax
    je 1f
    mov rax, [rax]
1:  ret
END bad_node_skew

FN ok_call_obj                  # passes its pair on to a callee that wants one
    jmp ok_pair_first
END ok_call_obj

FN bad_call_obj                 # passes an integer where the callee wants a pair
    mov rdi, rsi
    jmp ok_pair_first
END bad_call_obj

# Two pointer fields moved as one vector of 16 bytes: the verifier follows the two words through
# moves and shuffles that keep words whole, and through nothing else.
FN ok_vec_swap                  # q->a and q->b change places (pshufd takes the high word, then the low)
    movdqu xmm0, [rdi]
    pshufd xmm0, xmm0, 0x4e
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END ok_vec_swap

FN bad_vec_rev                  # the four halves in reverse order: neither word is a pointer any more
    movdqu xmm0, [rdi]
    pshufd xmm0, xmm0, 0x1b
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_rev

FN bad_vec_half                 # the high word is q->a, the low one is made of the low halves of both
    movdqu xmm0, [rdi]
    pshufd xmm0, xmm0, 0x48
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_half

FN ok_vec_swap_pd               # the same swap as gcc writes it
    movupd xmm1, [rdi]
    shufpd xmm1, xmm1, 1
    movups [rdi], xmm1
    mov rax, [rdi+8]
    mov rax, [rax]
    ret
END ok_vec_swap_pd

FN ok_vec_copy                  # *q = *r, through a second register
    movdqu xmm0, [rsi]
    movdqa xmm2, xmm0
    movups [rdi], xmm2
    mov rax, [rdi]
    mov rax, [rax]
    ret
END ok_vec_copy

FN ok_vec_twice                 # q->a = q->b = r->b
    pshufd xmm0, [rsi], 0xee
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END ok_vec_twice

FN bad_vec_changed              # the register is changed between the load and the store
    movdqu xmm0, [rdi]
    paddq xmm0, xmm0
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_changed

FN bad_vec_node                 # a node's words (a number and a pointer that may be null) into a pair
    movdqu xmm0, [rsi]
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_node

FN bad_vec_null                 # both of a pair's fields from a node's next, which may be null
    pshufd xmm0, [rsi], 0xee
    movdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_null

FN bad_vec_call                 # a call in between: the callee may have changed xmm0
    push rbx
    mov rbx, rdi
    movdqu xmm0, [rbx]
    call ok_pair_first
    movdqu [rbx], xmm0
    pop rbx
    ret
END bad_vec_call

FN ok_vec_align                 # the swap as gcc writes it for AVX: the pair twice, shifted by one word
    vmovdqu xmm0, [rdi]
    vpalignr xmm0, xmm0, xmm0, 8
    vmovdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END ok_vec_align

FN bad_vec_align                # shifted by half a word
    vmovdqu xmm0, [rdi]
    vpalignr xmm0, xmm0, xmm0, 4
    vmovdqu [rdi], xmm0
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_align

FN ok_vec_permil                # the swap as clang writes it for AVX, straight from memory
    vpermilps xmm0, [rdi], 0x4e
    vmovups [rdi], xmm0
    mov rax, [rdi+8]
    mov rax, [rax]
    ret
END ok_vec_permil

FN ok_vec_shufps                # and with shufps on a register and itself
    movups xmm3, [rdi]
    shufps xmm3, xmm3, 0x4e
    movups [rdi], xmm3
    mov rax, [rdi]
    mov rax, [rax]
    ret
END ok_vec_shufps

FN bad_vec_shufps               # the low word made of the high half twice
    movups xmm3, [rdi]
    shufps xmm3, xmm3, 0x4f
    movups [rdi], xmm3
    mov rax, [rdi]
    mov rax, [rax]
    ret
END bad_vec_shufps

FN ok_vec_mix                   # q->a = q->b, q->b = r->a: a word of each source
    vmovupd xmm0, [rdi]
    vmovupd xmm1, [rsi]
    vshufpd xmm2, xmm0, xmm1, 1
    vmovupd [rdi], xmm2
    mov rax, [rdi+8]
    mov rax, [rax]
    ret
END ok_vec_mix

FN bad_vec_mix                  # q->b = p->next, which may be null
    vmovupd xmm0, [rdi]
    vmovupd xmm1, [rsi]
    vshufpd xmm2, xmm0, xmm1, 2
    vmovupd [rdi], xmm2
    mov rax, [rdi+8]
    mov rax, [rax]
    ret
END bad_vec_mix
