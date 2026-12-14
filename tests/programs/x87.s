# Hand-written pairs for x87 (contracts in x87.json): each ok_ function is safe and must verify; a bad_
# one must not. The register stack is not tracked, so what the pairs pin down is the memory each
# instruction touches (how many bytes, read or written), the one general register one of them writes,
# and which of them leave the flags alone.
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

FN ok_fld4  # reads 4 bytes
    fld1
    fld dword ptr [rdi]
    ret
END ok_fld4

FN bad_fld4
    fld1
    fld dword ptr [rdi+1]
    ret
END bad_fld4

FN ok_fld8  # reads 8 bytes
    fld1
    fld qword ptr [rdi]
    ret
END ok_fld8

FN bad_fld8
    fld1
    fld qword ptr [rdi+1]
    ret
END bad_fld8

FN ok_fld10  # reads 10 bytes
    fld1
    fld tbyte ptr [rdi]
    ret
END ok_fld10

FN bad_fld10
    fld1
    fld tbyte ptr [rdi+1]
    ret
END bad_fld10

FN ok_fild2  # reads 2 bytes
    fld1
    fild word ptr [rdi]
    ret
END ok_fild2

FN bad_fild2
    fld1
    fild word ptr [rdi+1]
    ret
END bad_fild2

FN ok_fild4  # reads 4 bytes
    fld1
    fild dword ptr [rdi]
    ret
END ok_fild4

FN bad_fild4
    fld1
    fild dword ptr [rdi+1]
    ret
END bad_fild4

FN ok_fild8  # reads 8 bytes
    fld1
    fild qword ptr [rdi]
    ret
END ok_fild8

FN bad_fild8
    fld1
    fild qword ptr [rdi+1]
    ret
END bad_fild8

FN ok_fbld10  # reads 10 bytes
    fld1
    fbld tbyte ptr [rdi]
    ret
END ok_fbld10

FN bad_fbld10
    fld1
    fbld tbyte ptr [rdi+1]
    ret
END bad_fbld10

FN ok_fadd4  # reads 4 bytes
    fld1
    fadd dword ptr [rdi]
    ret
END ok_fadd4

FN bad_fadd4
    fld1
    fadd dword ptr [rdi+1]
    ret
END bad_fadd4

FN ok_fadd8  # reads 8 bytes
    fld1
    fadd qword ptr [rdi]
    ret
END ok_fadd8

FN bad_fadd8
    fld1
    fadd qword ptr [rdi+1]
    ret
END bad_fadd8

FN ok_fmul4  # reads 4 bytes
    fld1
    fmul dword ptr [rdi]
    ret
END ok_fmul4

FN bad_fmul4
    fld1
    fmul dword ptr [rdi+1]
    ret
END bad_fmul4

FN ok_fmul8  # reads 8 bytes
    fld1
    fmul qword ptr [rdi]
    ret
END ok_fmul8

FN bad_fmul8
    fld1
    fmul qword ptr [rdi+1]
    ret
END bad_fmul8

FN ok_fcom4  # reads 4 bytes
    fld1
    fcom dword ptr [rdi]
    ret
END ok_fcom4

FN bad_fcom4
    fld1
    fcom dword ptr [rdi+1]
    ret
END bad_fcom4

FN ok_fcom8  # reads 8 bytes
    fld1
    fcom qword ptr [rdi]
    ret
END ok_fcom8

FN bad_fcom8
    fld1
    fcom qword ptr [rdi+1]
    ret
END bad_fcom8

FN ok_fcomp4  # reads 4 bytes
    fld1
    fcomp dword ptr [rdi]
    ret
END ok_fcomp4

FN bad_fcomp4
    fld1
    fcomp dword ptr [rdi+1]
    ret
END bad_fcomp4

FN ok_fcomp8  # reads 8 bytes
    fld1
    fcomp qword ptr [rdi]
    ret
END ok_fcomp8

FN bad_fcomp8
    fld1
    fcomp qword ptr [rdi+1]
    ret
END bad_fcomp8

FN ok_fsub4  # reads 4 bytes
    fld1
    fsub dword ptr [rdi]
    ret
END ok_fsub4

FN bad_fsub4
    fld1
    fsub dword ptr [rdi+1]
    ret
END bad_fsub4

FN ok_fsub8  # reads 8 bytes
    fld1
    fsub qword ptr [rdi]
    ret
END ok_fsub8

FN bad_fsub8
    fld1
    fsub qword ptr [rdi+1]
    ret
END bad_fsub8

FN ok_fsubr4  # reads 4 bytes
    fld1
    fsubr dword ptr [rdi]
    ret
END ok_fsubr4

FN bad_fsubr4
    fld1
    fsubr dword ptr [rdi+1]
    ret
END bad_fsubr4

FN ok_fsubr8  # reads 8 bytes
    fld1
    fsubr qword ptr [rdi]
    ret
END ok_fsubr8

FN bad_fsubr8
    fld1
    fsubr qword ptr [rdi+1]
    ret
END bad_fsubr8

FN ok_fdiv4  # reads 4 bytes
    fld1
    fdiv dword ptr [rdi]
    ret
END ok_fdiv4

FN bad_fdiv4
    fld1
    fdiv dword ptr [rdi+1]
    ret
END bad_fdiv4

FN ok_fdiv8  # reads 8 bytes
    fld1
    fdiv qword ptr [rdi]
    ret
END ok_fdiv8

FN bad_fdiv8
    fld1
    fdiv qword ptr [rdi+1]
    ret
END bad_fdiv8

FN ok_fdivr4  # reads 4 bytes
    fld1
    fdivr dword ptr [rdi]
    ret
END ok_fdivr4

FN bad_fdivr4
    fld1
    fdivr dword ptr [rdi+1]
    ret
END bad_fdivr4

FN ok_fdivr8  # reads 8 bytes
    fld1
    fdivr qword ptr [rdi]
    ret
END ok_fdivr8

FN bad_fdivr8
    fld1
    fdivr qword ptr [rdi+1]
    ret
END bad_fdivr8

FN ok_fiadd2  # reads 2 bytes
    fld1
    fiadd word ptr [rdi]
    ret
END ok_fiadd2

FN bad_fiadd2
    fld1
    fiadd word ptr [rdi+1]
    ret
END bad_fiadd2

FN ok_fiadd4  # reads 4 bytes
    fld1
    fiadd dword ptr [rdi]
    ret
END ok_fiadd4

FN bad_fiadd4
    fld1
    fiadd dword ptr [rdi+1]
    ret
END bad_fiadd4

FN ok_fimul2  # reads 2 bytes
    fld1
    fimul word ptr [rdi]
    ret
END ok_fimul2

FN bad_fimul2
    fld1
    fimul word ptr [rdi+1]
    ret
END bad_fimul2

FN ok_fimul4  # reads 4 bytes
    fld1
    fimul dword ptr [rdi]
    ret
END ok_fimul4

FN bad_fimul4
    fld1
    fimul dword ptr [rdi+1]
    ret
END bad_fimul4

FN ok_ficom2  # reads 2 bytes
    fld1
    ficom word ptr [rdi]
    ret
END ok_ficom2

FN bad_ficom2
    fld1
    ficom word ptr [rdi+1]
    ret
END bad_ficom2

FN ok_ficom4  # reads 4 bytes
    fld1
    ficom dword ptr [rdi]
    ret
END ok_ficom4

FN bad_ficom4
    fld1
    ficom dword ptr [rdi+1]
    ret
END bad_ficom4

FN ok_ficomp2  # reads 2 bytes
    fld1
    ficomp word ptr [rdi]
    ret
END ok_ficomp2

FN bad_ficomp2
    fld1
    ficomp word ptr [rdi+1]
    ret
END bad_ficomp2

FN ok_ficomp4  # reads 4 bytes
    fld1
    ficomp dword ptr [rdi]
    ret
END ok_ficomp4

FN bad_ficomp4
    fld1
    ficomp dword ptr [rdi+1]
    ret
END bad_ficomp4

FN ok_fisub2  # reads 2 bytes
    fld1
    fisub word ptr [rdi]
    ret
END ok_fisub2

FN bad_fisub2
    fld1
    fisub word ptr [rdi+1]
    ret
END bad_fisub2

FN ok_fisub4  # reads 4 bytes
    fld1
    fisub dword ptr [rdi]
    ret
END ok_fisub4

FN bad_fisub4
    fld1
    fisub dword ptr [rdi+1]
    ret
END bad_fisub4

FN ok_fisubr2  # reads 2 bytes
    fld1
    fisubr word ptr [rdi]
    ret
END ok_fisubr2

FN bad_fisubr2
    fld1
    fisubr word ptr [rdi+1]
    ret
END bad_fisubr2

FN ok_fisubr4  # reads 4 bytes
    fld1
    fisubr dword ptr [rdi]
    ret
END ok_fisubr4

FN bad_fisubr4
    fld1
    fisubr dword ptr [rdi+1]
    ret
END bad_fisubr4

FN ok_fidiv2  # reads 2 bytes
    fld1
    fidiv word ptr [rdi]
    ret
END ok_fidiv2

FN bad_fidiv2
    fld1
    fidiv word ptr [rdi+1]
    ret
END bad_fidiv2

FN ok_fidiv4  # reads 4 bytes
    fld1
    fidiv dword ptr [rdi]
    ret
END ok_fidiv4

FN bad_fidiv4
    fld1
    fidiv dword ptr [rdi+1]
    ret
END bad_fidiv4

FN ok_fidivr2  # reads 2 bytes
    fld1
    fidivr word ptr [rdi]
    ret
END ok_fidivr2

FN bad_fidivr2
    fld1
    fidivr word ptr [rdi+1]
    ret
END bad_fidivr2

FN ok_fidivr4  # reads 4 bytes
    fld1
    fidivr dword ptr [rdi]
    ret
END ok_fidivr4

FN bad_fidivr4
    fld1
    fidivr dword ptr [rdi+1]
    ret
END bad_fidivr4

FN ok_fst4  # writes 4 bytes
    fld1
    fst dword ptr [rdi]
    ret
END ok_fst4

FN bad_fst4
    fld1
    fst dword ptr [rdi+1]
    ret
END bad_fst4

FN bad_fst4_ro
    fld1
    fst dword ptr [rdi]
    ret
END bad_fst4_ro

FN ok_fst8  # writes 8 bytes
    fld1
    fst qword ptr [rdi]
    ret
END ok_fst8

FN bad_fst8
    fld1
    fst qword ptr [rdi+1]
    ret
END bad_fst8

FN bad_fst8_ro
    fld1
    fst qword ptr [rdi]
    ret
END bad_fst8_ro

FN ok_fstp4  # writes 4 bytes
    fld1
    fstp dword ptr [rdi]
    ret
END ok_fstp4

FN bad_fstp4
    fld1
    fstp dword ptr [rdi+1]
    ret
END bad_fstp4

FN bad_fstp4_ro
    fld1
    fstp dword ptr [rdi]
    ret
END bad_fstp4_ro

FN ok_fstp8  # writes 8 bytes
    fld1
    fstp qword ptr [rdi]
    ret
END ok_fstp8

FN bad_fstp8
    fld1
    fstp qword ptr [rdi+1]
    ret
END bad_fstp8

FN bad_fstp8_ro
    fld1
    fstp qword ptr [rdi]
    ret
END bad_fstp8_ro

FN ok_fstp10  # writes 10 bytes
    fld1
    fstp tbyte ptr [rdi]
    ret
END ok_fstp10

FN bad_fstp10
    fld1
    fstp tbyte ptr [rdi+1]
    ret
END bad_fstp10

FN bad_fstp10_ro
    fld1
    fstp tbyte ptr [rdi]
    ret
END bad_fstp10_ro

FN ok_fist2  # writes 2 bytes
    fld1
    fist word ptr [rdi]
    ret
END ok_fist2

FN bad_fist2
    fld1
    fist word ptr [rdi+1]
    ret
END bad_fist2

FN bad_fist2_ro
    fld1
    fist word ptr [rdi]
    ret
END bad_fist2_ro

FN ok_fist4  # writes 4 bytes
    fld1
    fist dword ptr [rdi]
    ret
END ok_fist4

FN bad_fist4
    fld1
    fist dword ptr [rdi+1]
    ret
END bad_fist4

FN bad_fist4_ro
    fld1
    fist dword ptr [rdi]
    ret
END bad_fist4_ro

FN ok_fistp2  # writes 2 bytes
    fld1
    fistp word ptr [rdi]
    ret
END ok_fistp2

FN bad_fistp2
    fld1
    fistp word ptr [rdi+1]
    ret
END bad_fistp2

FN bad_fistp2_ro
    fld1
    fistp word ptr [rdi]
    ret
END bad_fistp2_ro

FN ok_fistp4  # writes 4 bytes
    fld1
    fistp dword ptr [rdi]
    ret
END ok_fistp4

FN bad_fistp4
    fld1
    fistp dword ptr [rdi+1]
    ret
END bad_fistp4

FN bad_fistp4_ro
    fld1
    fistp dword ptr [rdi]
    ret
END bad_fistp4_ro

FN ok_fistp8  # writes 8 bytes
    fld1
    fistp qword ptr [rdi]
    ret
END ok_fistp8

FN bad_fistp8
    fld1
    fistp qword ptr [rdi+1]
    ret
END bad_fistp8

FN bad_fistp8_ro
    fld1
    fistp qword ptr [rdi]
    ret
END bad_fistp8_ro

FN ok_fisttp2  # writes 2 bytes
    fld1
    fisttp word ptr [rdi]
    ret
END ok_fisttp2

FN bad_fisttp2
    fld1
    fisttp word ptr [rdi+1]
    ret
END bad_fisttp2

FN bad_fisttp2_ro
    fld1
    fisttp word ptr [rdi]
    ret
END bad_fisttp2_ro

FN ok_fisttp4  # writes 4 bytes
    fld1
    fisttp dword ptr [rdi]
    ret
END ok_fisttp4

FN bad_fisttp4
    fld1
    fisttp dword ptr [rdi+1]
    ret
END bad_fisttp4

FN bad_fisttp4_ro
    fld1
    fisttp dword ptr [rdi]
    ret
END bad_fisttp4_ro

FN ok_fisttp8  # writes 8 bytes
    fld1
    fisttp qword ptr [rdi]
    ret
END ok_fisttp8

FN bad_fisttp8
    fld1
    fisttp qword ptr [rdi+1]
    ret
END bad_fisttp8

FN bad_fisttp8_ro
    fld1
    fisttp qword ptr [rdi]
    ret
END bad_fisttp8_ro

FN ok_fbstp10  # writes 10 bytes
    fld1
    fbstp tbyte ptr [rdi]
    ret
END ok_fbstp10

FN bad_fbstp10
    fld1
    fbstp tbyte ptr [rdi+1]
    ret
END bad_fbstp10

FN bad_fbstp10_ro
    fld1
    fbstp tbyte ptr [rdi]
    ret
END bad_fbstp10_ro

FN ok_fnstcw2  # writes 2 bytes
    fld1
    fnstcw word ptr [rdi]
    ret
END ok_fnstcw2

FN bad_fnstcw2
    fld1
    fnstcw word ptr [rdi+1]
    ret
END bad_fnstcw2

FN bad_fnstcw2_ro
    fld1
    fnstcw word ptr [rdi]
    ret
END bad_fnstcw2_ro

FN ok_fnstsw2  # writes 2 bytes
    fld1
    fnstsw word ptr [rdi]
    ret
END ok_fnstsw2

FN bad_fnstsw2
    fld1
    fnstsw word ptr [rdi+1]
    ret
END bad_fnstsw2

FN bad_fnstsw2_ro
    fld1
    fnstsw word ptr [rdi]
    ret
END bad_fnstsw2_ro

FN ok_fnstenv28  # writes 28 bytes
    fld1
    fnstenv [rdi]
    ret
END ok_fnstenv28

FN bad_fnstenv28
    fld1
    fnstenv [rdi+1]
    ret
END bad_fnstenv28

FN bad_fnstenv28_ro
    fld1
    fnstenv [rdi]
    ret
END bad_fnstenv28_ro

FN ok_fnsave108  # writes 108 bytes
    fld1
    fnsave [rdi]
    ret
END ok_fnsave108

FN bad_fnsave108
    fld1
    fnsave [rdi+1]
    ret
END bad_fnsave108

FN bad_fnsave108_ro
    fld1
    fnsave [rdi]
    ret
END bad_fnsave108_ro

FN ok_fldcw  # reads 2 bytes (what it just wrote: no exception unmasked)
    fnstcw word ptr [rdi]
    fldcw word ptr [rdi]
    ret
END ok_fldcw

FN bad_fldcw
    fnstcw word ptr [rdi]
    fldcw word ptr [rdi+1]
    ret
END bad_fldcw

FN ok_fldenv  # reads 28 bytes
    fnstenv [rdi]
    fldenv [rdi]
    ret
END ok_fldenv

FN bad_fldenv
    fnstenv [rdi]
    fldenv [rdi+1]
    ret
END bad_fldenv

FN ok_frstor  # reads 108 bytes
    fnsave [rdi]
    frstor [rdi]
    ret
END ok_frstor

FN bad_frstor
    fnsave [rdi]
    frstor [rdi+1]
    ret
END bad_frstor

FN ok_sw  # the status word: 16 bits, the top three at most 7
    xor eax, eax
    fld1
    fnstsw ax
    shr eax, 13
    fstp st(0)
    mov rax, [rdi+rax*8]
    ret
END ok_sw

FN bad_sw  # eax is no longer 0
    xor eax, eax
    fld1
    fnstsw ax
    fstp st(0)
    mov rax, [rdi+rax*8]
    ret
END bad_sw

FN bad_sw_shift  # up to 31
    xor eax, eax
    fldz
    ftst
    fnstsw ax
    shr eax, 11
    fstp st(0)
    mov rax, [rdi+rax*8]
    ret
END bad_sw_shift

FN bad_sw_high  # the rest of rax stays
    mov rax, -1
    fld1
    fnstsw ax
    shr rax, 48
    fstp st(0)
    mov rax, [rdi+rax*8]
    ret
END bad_sw_high

FN ok_flags_kept  # arithmetic and the comparisons into the status word leave the flags
    cmp rsi, 8
    fld1
    fldpi
    fmulp st(1), st
    fsqrt
    fcom st(0)
    fucomp st(0)
    fldz
    ftst
    fxam
    fstp st(0)
    jae 1f
    mov rax, [rdi+rsi*8]
    1:
    ret
END ok_flags_kept

FN bad_flags_fcomi  # 0 is below 1: the flags say so now
    cmp rsi, 8
    fld1
    fldz
    fcomi st, st(1)
    jae 1f
    mov rax, [rdi+rsi*8]
    1:
    fninit
    ret
END bad_flags_fcomi

FN bad_flags_fucomi  # 0 is below 1: the flags say so now
    cmp rsi, 8
    fld1
    fldz
    fucomi st, st(1)
    jae 1f
    mov rax, [rdi+rsi*8]
    1:
    fninit
    ret
END bad_flags_fucomi

FN bad_flags_fcomip  # 0 is below 1: the flags say so now
    cmp rsi, 8
    fld1
    fldz
    fcomip st, st(1)
    jae 1f
    mov rax, [rdi+rsi*8]
    1:
    fninit
    ret
END bad_flags_fcomip

FN bad_flags_fucomip  # 0 is below 1: the flags say so now
    cmp rsi, 8
    fld1
    fldz
    fucomip st, st(1)
    jae 1f
    mov rax, [rdi+rsi*8]
    1:
    fninit
    ret
END bad_flags_fucomip

FN ok_fcomi  # whichever way it went
    fld1
    fldz
    fcomi st, st(1)
    fstp st(0)
    fstp st(0)
    jae 1f
    xor esi, esi
    1:
    cmp rsi, 8
    jae 2f
    mov rax, [rdi+rsi*8]
    2:
    ret
END ok_fcomi

FN ok_slot  # ten bytes at rsp-32 leave the slot at rsp-8
    mov qword ptr [rsp-8], 3
    fld1
    fstp tbyte ptr [rsp-32]
    mov rax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END ok_slot

FN bad_slot  # the last two of the ten bytes are in the slot
    mov qword ptr [rsp-8], 3
    fld1
    fstp tbyte ptr [rsp-16]
    mov rax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END bad_slot

FN bad_slot_env  # 28 bytes from rsp-32: the last four are in the slot
    mov qword ptr [rsp-8], 3
    fld1
    fnstenv [rsp-32]
    fstp st(0)
    mov rax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END bad_slot_env

FN bad_slot_cw
    mov qword ptr [rsp-8], 3
    fnstcw word ptr [rsp-8]
    mov rax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END bad_slot_cw

FN bad_slot_save  # the control word is there now
    mov qword ptr [rsp-112], 3
    fld1
    fnsave [rsp-112]
    mov rax, [rsp-112]
    mov rax, [rdi+rax*8]
    ret
END bad_slot_save

FN bad_slot_int
    mov qword ptr [rsp-8], 3
    fld1
    fchs
    fistp qword ptr [rsp-12]
    mov rax, [rsp-8]
    mov rax, [rdi+rax*8]
    ret
END bad_slot_int

FN bad_redzone  # below the red zone
    fld1
    fstp tbyte ptr [rsp-136]
    ret
END bad_redzone

FN ok_stack  # the rest: nothing but the register stack
    fld1
    fldz
    fxch st(1)
    fadd st, st(1)
    fadd st(1), st
    faddp st(1), st
    fld st(0)
    fmul st, st(1)
    fsubr st(1), st
    fdivrp st(1), st
    fchs
    fabs
    fldl2t
    fldl2e
    fldlg2
    fldln2
    fyl2x
    fpatan
    fprem
    fprem1
    fscale
    frndint
    fsin
    fcos
    fsincos
    fptan
    f2xm1
    fyl2xp1
    fxtract
    fdecstp
    fincstp
    ffree st(3)
    fnop
    fwait
    fcompp
    fucompp
    fucom st(2)
    fst st(2)
    fstp st(1)
    cmp rsi, 5
    fcmovb st, st(1)
    fcmovne st, st(2)
    fcmovbe st, st(1)
    fcmovu st, st(1)
    fcmovnb st, st(1)
    fcmove st, st(1)
    fcmovnbe st, st(1)
    fcmovnu st, st(1)
    fnclex
    fninit
    and esi, 7
    mov rax, [rdi+rsi*8]
    ret
END ok_stack
