# Hand-written pairs for rep stos and rep movs, the lock prefix, cmpxchg and xadd (contracts in
# str.json): each ok_ function is safe and must verify; the bad_ one next to it must not.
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

FN ok_fill                      # n words of zero
    mov rcx, rsi
    xor eax, eax
    rep stosq
    ret
END ok_fill

FN bad_fill                     # n + 1
    lea rcx, [rsi+1]
    xor eax, eax
    rep stosq
    ret
END bad_fill

FN bad_fill_ro                  # into a buffer that may only be read
    mov rcx, rsi
    xor eax, eax
    rep stosq
    ret
END bad_fill_ro

FN ok_fill_bytes
    mov rcx, rsi
    mov al, 7
    rep stosb
    ret
END ok_fill_bytes

FN bad_fill_wide                # n bytes are not n words
    mov rcx, rsi
    rep stosq
    ret
END bad_fill_wide

FN bad_count                    # whatever rcx holds
    rep stosb
    ret
END bad_count

FN bad_neg                      # a count of -1 is 2**64 - 1
    mov rcx, rsi
    rep stosb
    ret
END bad_neg

FN ok_copy
    mov rcx, rdx
    rep movsq
    ret
END ok_copy

FN bad_copy_src                 # the source is one word shorter
    mov rcx, rdx
    rep movsq
    ret
END bad_copy_src

FN bad_copy_dst                 # the destination is
    mov rcx, rdx
    rep movsq
    ret
END bad_copy_dst

FN ok_after                     # afterwards rdi is the end: the word before it is the last
    mov rcx, rsi
    xor eax, eax
    rep stosq
    mov qword ptr [rdi-8], 1
    ret
END ok_after

FN bad_after                    # the end itself
    mov rcx, rsi
    xor eax, eax
    rep stosq
    mov qword ptr [rdi], 1
    ret
END bad_after

FN bad_after_count              # rcx is zero afterwards, not what it was
    mov rcx, rsi
    xor eax, eax
    rep stosq
    neg rcx
    mov rax, [rdi+rcx*8]
    ret
END bad_after_count

FN ok_frame                     # eight words of the frame
    sub rsp, 64
    mov rdi, rsp
    mov ecx, 8
    xor eax, eax
    rep stosq
    add rsp, 64
    ret
END ok_frame

FN bad_frame                    # nine: the return address
    sub rsp, 64
    mov rdi, rsp
    mov ecx, 9
    xor eax, eax
    rep stosq
    add rsp, 64
    ret
END bad_frame

FN ok_lock
    lock add qword ptr [rdi], 1
    lock inc dword ptr [rdi+rsi*4]
    ret
END ok_lock

FN bad_lock                     # one element past the end
    lock inc dword ptr [rdi+rsi*4+4]
    ret
END bad_lock

FN ok_cas
    mov rax, rsi
    lock cmpxchg [rdi], rdx
    ret
END ok_cas

FN bad_cas_ro
    mov rax, rsi
    lock cmpxchg [rdi], rdx
    ret
END bad_cas_ro

FN bad_cas_idx                  # rax is what was in memory, if that was not zero
    xor eax, eax
    lock cmpxchg [rdi], rdx
    mov rax, [rdi+rax*8]
    ret
END bad_cas_idx

FN bad_cas_reg                  # the register is replaced when it equals rax
    xor eax, eax
    cmpxchg rsi, rdx
    mov rax, [rdi+rsi*8]
    ret
END bad_cas_reg

FN bad_cas_flags                # the flags are those of its own comparison
    cmp rsi, 8
    mov eax, 0
    cmpxchg rdx, rcx
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_cas_flags

FN ok_xadd
    mov eax, 1
    lock xadd [rdi], rax
    ret
END ok_xadd

FN ok_xadd_idx                  # the sum of two small numbers
    xadd rsi, rdx
    mov rax, [rdi+rsi*8]
    ret
END ok_xadd_idx

FN bad_xadd_idx                 # too small a table for the sum
    xadd rsi, rdx
    mov rax, [rdi+rsi*8]
    ret
END bad_xadd_idx

FN ok_xadd_old                  # the other register holds what the first was
    xadd rsi, rdx
    mov rax, [rdi+rdx*8]
    ret
END ok_xadd_old

FN bad_xadd_old                 # not what it was itself
    xadd rsi, rdx
    mov rax, [rdi+rdx*8]
    ret
END bad_xadd_old

FN bad_xadd_flags               # CF is the carry of the sum
    cmp rsi, 8
    mov rax, -1
    xadd rax, rdx
    jae 1f
    mov rax, [rdi+rsi*8]
1:  ret
END bad_xadd_flags

FN ok_copy1                     # two words, one at a time
    movsq
    movsq
    ret
END ok_copy1

FN bad_copy1                    # a third
    movsq
    movsq
    movsq
    ret
END bad_copy1

FN ok_store1                    # a word and half a word
    mov eax, 1
    stosq
    stosd
    ret
END ok_store1

FN bad_store1                   # into eight bytes
    mov eax, 1
    stosq
    stosd
    ret
END bad_store1

FN ok_lods                      # two bytes
    lodsb
    lodsb
    ret
END ok_lods

FN bad_lods                     # of one
    lodsb
    lodsb
    ret
END bad_lods

FN bad_lods_idx                 # what was loaded is any byte
    lodsb
    movzx eax, al
    mov rax, [rdi+rax*8]
    ret
END bad_lods_idx

FN ok_after1                    # rdi has moved on by a word
    movsq
    mov qword ptr [rdi], 0
    ret
END ok_after1

FN bad_after1
    movsq
    mov qword ptr [rdi+8], 0
    ret
END bad_after1

FN ok_find                      # look for a zero among n bytes
    mov rcx, rsi
    xor eax, eax
    repne scasb
    ret
END ok_find

FN bad_find                     # among n + 1
    lea rcx, [rsi+1]
    xor eax, eax
    repne scasb
    ret
END bad_find

FN bad_find_end                 # where it stopped may be the end
    mov rcx, rsi
    xor eax, eax
    repne scasb
    mov al, [rdi]
    ret
END bad_find_end

FN bad_find_count               # how many are left is not known to be none
    mov rcx, rsi
    mov al, [rdi]
    repne scasb
    mov rax, [rdx+rcx*8]
    ret
END bad_find_count

FN ok_same                      # compare n bytes
    mov rcx, rdx
    repe cmpsb
    ret
END ok_same

FN bad_same                     # the second buffer is one byte shorter
    mov rcx, rdx
    repe cmpsb
    ret
END bad_same

FN bad_same_flags               # the flags are those of the last pair of bytes
    cmp rdx, 8
    mov ecx, 1
    repe cmpsb
    jae 1f
    mov rax, [r8+rdx*8]
1:  ret
END bad_same_flags

FN ok_pair                      # two words of each, one pair at a time
    cmpsq
    cmpsq
    ret
END ok_pair

FN bad_pair                     # the second buffer has one
    cmpsq
    cmpsq
    ret
END bad_pair

FN ok_look                      # two bytes
    scasb
    scasb
    ret
END ok_look

FN bad_look                     # of one
    scasb
    scasb
    ret
END bad_look

FN bad_look_flags               # CF: rax below the word in memory
    cmp rsi, 8
    scasq
    jae 1f
    mov rax, [rdx+rsi*8]
1:  ret
END bad_look_flags

FN bad_find_neg                 # a count of -1
    mov rcx, rsi
    xor eax, eax
    repne scasb
    ret
END bad_find_neg

FN ok_find_wide                 # among n words
    mov rcx, rsi
    xor eax, eax
    repne scasq
    ret
END ok_find_wide

FN bad_find_wide                # n words in n bytes
    mov rcx, rsi
    xor eax, eax
    repne scasq
    ret
END bad_find_wide
