# Hand-written pairs for a byte compared in memory and then read again (contracts in reload_s.json):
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

FN ok_reload                    # t[*p] if *p <= 6, the byte read again after the test
    cmp byte ptr [rdi], 6
    ja 1f
    movzx eax, byte ptr [rdi]
    movzx eax, byte ptr [rsi+rax]
    ret
1:  xor eax, eax
    ret
END ok_reload

FN bad_reload_stored            # a store between the test and the read
    cmp byte ptr [rdi], 6
    ja 1f
    mov byte ptr [rdi], 200
    movzx eax, byte ptr [rdi]
    movzx eax, byte ptr [rsi+rax]
    ret
1:  xor eax, eax
    ret
END bad_reload_stored

FN bad_reload_moved             # the address register changes between them
    cmp byte ptr [rdi], 6
    ja 1f
    inc rdi
    movzx eax, byte ptr [rdi]
    movzx eax, byte ptr [rsi+rax]
    ret
1:  xor eax, eax
    ret
END bad_reload_moved

FN ok_poke                      # stores 200 at *p
    mov byte ptr [rdi], 200
    ret
END ok_poke

FN bad_reload_called            # a call between them, to one that stores there
    push rbx
    push rsi
    mov rbx, rdi
    cmp byte ptr [rbx], 6
    ja 1f
    mov rdi, rbx
    call ok_poke
    pop rsi
    movzx eax, byte ptr [rbx]
    movzx eax, byte ptr [rsi+rax]
    pop rbx
    ret
1:  pop rsi
    pop rbx
    xor eax, eax
    ret
END bad_reload_called

FN bad_reload_wider             # the test is of one byte, the read of two
    cmp byte ptr [rdi], 6
    ja 1f
    movzx eax, word ptr [rdi]
    movzx eax, byte ptr [rsi+rax]
    ret
1:  xor eax, eax
    ret
END bad_reload_wider

FN bad_reload_flags             # the store comes between the test and its branch
    cmp byte ptr [rdi], 6
    mov byte ptr [rdi], 200
    ja 1f
    movzx eax, byte ptr [rdi]
    movzx eax, byte ptr [rsi+rax]
    ret
1:  xor eax, eax
    ret
END bad_reload_flags

FN bad_reload_flags_moved       # the address register changes between the test and its branch
    cmp byte ptr [rdi], 6
    lea rdi, [rdi+1]
    ja 1f
    movzx eax, byte ptr [rdi]
    movzx eax, byte ptr [rsi+rax]
    ret
1:  xor eax, eax
    ret
END bad_reload_flags_moved
