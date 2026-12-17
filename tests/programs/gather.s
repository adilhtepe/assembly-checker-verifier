# Gathers: a table read at eight (or four, or two) indices at once. The indices are bounded by what made
# them small: bytes widened, a mask, a shift.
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

FN ok_byte                      # t[b[i]] for eight bytes
    vpmovzxbd ymm1, qword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END ok_byte

FN bad_byte                     # ... in a table of 128
    vpmovzxbd ymm1, qword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_byte

FN ok_const_mask                # t[a[i] & 3], the mask broadcast from read-only data
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END ok_const_mask

FN bad_const_mask               # ... a mask of 7
    vpbroadcastd ymm3, dword ptr [rip+seven]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_const_mask

FN ok_const_mask_x              # the same in 16 bytes
    vpbroadcastd xmm3, dword ptr [rip+three]
    vpand xmm1, xmm3, xmmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END ok_const_mask_x

FN bad_wide_element             # elements of 8 bytes, 4 apart: the last reaches 4 beyond
    vpbroadcastd xmm3, dword ptr [rip+three]
    vpand xmm1, xmm3, xmmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdq ymm0, [rdi+xmm1*4], ymm2
    vzeroupper
    ret
END bad_wide_element

FN bad_scale                    # indices scaled by 8
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*8], ymm2
    vzeroupper
    ret
END bad_scale

FN bad_disp                     # one element on
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4+4], ymm2
    vzeroupper
    ret
END bad_disp

FN bad_pairs_as_one             # two masked halves are one large index of 8 bytes
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherqq ymm0, [rdi+ymm1*8], ymm2
    vzeroupper
    ret
END bad_pairs_as_one

FN ok_shift                     # the top two bits
    vmovdqu ymm1, ymmword ptr [rsi]
    vpsrld ymm1, ymm1, 30
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END ok_shift

FN bad_shift                    # ... three
    vmovdqu ymm1, ymmword ptr [rsi]
    vpsrld ymm1, ymm1, 29
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_shift

FN bad_shift_signed             # ... with their sign
    vmovdqu ymm1, ymmword ptr [rsi]
    vpsrad ymm1, ymm1, 30
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_shift_signed

FN ok_shift_q                   # indices of 8 bytes, elements of 4
    vmovdqu ymm1, ymmword ptr [rsi]
    vpsrlq ymm1, ymm1, 62
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherqd xmm0, [rdi+ymm1*4], xmm2
    vzeroupper
    ret
END ok_shift_q

FN bad_shift_dq                 # shifted as 4 bytes, used as 8
    vmovdqu ymm1, ymmword ptr [rsi]
    vpsrld ymm1, ymm1, 30
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherqd xmm0, [rdi+ymm1*4], xmm2
    vzeroupper
    ret
END bad_shift_dq

FN bad_any                      # an index that may be anything
    vmovdqu ymm1, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_any

FN ok_chain                     # bytes widened step by step, as gcc does
    vmovdqu ymm1, ymmword ptr [rsi]
    vextracti128 xmm1, ymm1, 1
    vpmovzxbw ymm1, xmm1
    vextracti128 xmm1, ymm1, 1
    vpmovzxwd ymm1, xmm1
    vextracti128 xmm3, ymm1, 1
    vpmovzxdq ymm3, xmm3
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherqq ymm0, [rdi+ymm3*8], ymm2
    vzeroupper
    ret
END ok_chain

FN ok_bytes_masked              # bytes masked, then widened
    vpbroadcastd ymm3, dword ptr [rip+threes]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpmovzxbd ymm1, xmm1
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END ok_bytes_masked

FN bad_bytes_masked             # bytes masked, not widened
    vpbroadcastd ymm3, dword ptr [rip+threes]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_bytes_masked

FN bad_after_add                # one added after the mask
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm4, ymm4, ymm4
    vpsubd ymm1, ymm1, ymm4
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_after_add

FN bad_overwritten              # the index register loaded again, its low half only
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    movdqu xmm1, xmmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_overwritten

FN bad_gathered                 # what a gather read used as an index, in a register that held small ones
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vmovdqa ymm4, ymm1
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm4, [rdi+ymm1*4], ymm2
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm4*4], ymm2
    vzeroupper
    ret
END bad_gathered

FN ok_twice                     # the same indices twice: the gather leaves them
    vpbroadcastd ymm3, dword ptr [rip+three]
    vpand ymm1, ymm3, ymmword ptr [rsi]
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm4, [rdi+ymm1*4], ymm2
    vpcmpeqd ymm2, ymm2, ymm2
    vgatherdps ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END ok_twice

FN ok_shifted_bytes             # the upper eight of sixteen bytes
    vmovdqu xmm1, xmmword ptr [rsi]
    vpmovzxbw xmm1, xmm1
    vpsrldq xmm1, xmm1, 8
    vpmovzxwd xmm1, xmm1
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END ok_shifted_bytes

FN bad_shifted_bytes            # a shift by half an element
    vmovdqu xmm1, xmmword ptr [rsi]
    vpmovzxbw xmm1, xmm1
    vpsrldq xmm1, xmm1, 7
    vpmovzxwd xmm1, xmm1
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END bad_shifted_bytes

FN ok_unpacked                  # bytes widened by unpacking with zeros
    vpxor xmm3, xmm3, xmm3
    vmovdqu xmm1, xmmword ptr [rsi]
    vpunpcklbw xmm1, xmm1, xmm3
    vpunpckhwd xmm1, xmm1, xmm3
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END ok_unpacked

FN bad_unpacked                 # unpacked with themselves
    vpxor xmm3, xmm3, xmm3
    vmovdqu xmm1, xmmword ptr [rsi]
    vpunpcklbw xmm1, xmm1, xmm1
    vpunpckhwd xmm1, xmm1, xmm3
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END bad_unpacked

FN ok_shuffled                  # elements in another order
    vpmovzxbd xmm1, dword ptr [rsi]
    vpshufd xmm1, xmm1, 0x1b
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END ok_shuffled

FN bad_shuffled                 # halves of elements in another order
    vpmovzxbd xmm1, dword ptr [rsi]
    vpshuflw xmm1, xmm1, 0x1b
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END bad_shuffled

FN ok_sum                       # t[b[i] + c[i]]
    vpmovzxbd xmm1, dword ptr [rsi]
    vpmovzxbd xmm3, dword ptr [rsi+8]
    vpaddd xmm1, xmm1, xmm3
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END ok_sum

FN bad_sum                      # ... in a table for one byte
    vpmovzxbd xmm1, dword ptr [rsi]
    vpmovzxbd xmm3, dword ptr [rsi+8]
    vpaddd xmm1, xmm1, xmm3
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END bad_sum

FN ok_either                    # t[b[i] | c[i] << 8]
    vpmovzxbd xmm1, dword ptr [rsi]
    vpmovzxbd xmm3, dword ptr [rsi+8]
    vpslld xmm3, xmm3, 8
    vpor xmm1, xmm1, xmm3
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END ok_either

FN bad_either                   # ... shifted by 9
    vpmovzxbd xmm1, dword ptr [rsi]
    vpmovzxbd xmm3, dword ptr [rsi+8]
    vpslld xmm3, xmm3, 9
    vpor xmm1, xmm1, xmm3
    vpcmpeqd xmm2, xmm2, xmm2
    vpgatherdd xmm0, [rdi+xmm1*4], xmm2
    vzeroupper
    ret
END bad_either

FN ok_two_halves                # two registers of four put together
    vpmovzxbd xmm1, dword ptr [rsi]
    vpmovzxbd xmm3, dword ptr [rsi+8]
    vinserti128 ymm1, ymm1, xmm3, 1
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END ok_two_halves

FN bad_two_halves               # ... the second with elements of 16 bits
    vpmovzxbd xmm1, dword ptr [rsi]
    vpmovzxwd xmm3, qword ptr [rsi+8]
    vinserti128 ymm1, ymm1, xmm3, 1
    vpcmpeqd ymm2, ymm2, ymm2
    vpgatherdd ymm0, [rdi+ymm1*4], ymm2
    vzeroupper
    ret
END bad_two_halves

.section .rodata
.balign 4
three: .long 3
seven: .long 7
threes: .long 0x03030303

.section .note.GNU-stack,"",@progbits
