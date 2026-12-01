// Jump-buffer primitives for lkl_host_operations.jmp_buf_set/jmp_buf_longjmp.
//
// The CRT's setjmp/longjmp cannot be used: on Windows x64 longjmp unwinds with
// RtlUnwindEx, which needs .pdata for every frame in between, and lkl.o is
// built without unwind tables. These save and restore the Microsoft x64
// callee-saved state directly.
//
// Buffer layout (offsets in bytes):
//   0 rbx  8 rbp  16 rdi  24 rsi  32 r12  40 r13  48 r14  56 r15
//   64 rsp (as seen by the caller after return)  72 return rip
//   80..239 xmm6..xmm15  240 mxcsr  244 x87 control word

    .text
    .globl unk_jmp_buf_set
    .def unk_jmp_buf_set; .scl 2; .type 32; .endef
    .p2align 4
// void unk_jmp_buf_set(jmp_buf *rcx, void (*rdx)(void))
unk_jmp_buf_set:
    movq    %rbx, 0(%rcx)
    movq    %rbp, 8(%rcx)
    movq    %rdi, 16(%rcx)
    movq    %rsi, 24(%rcx)
    movq    %r12, 32(%rcx)
    movq    %r13, 40(%rcx)
    movq    %r14, 48(%rcx)
    movq    %r15, 56(%rcx)
    leaq    8(%rsp), %rax
    movq    %rax, 64(%rcx)
    movq    (%rsp), %rax
    movq    %rax, 72(%rcx)
    movdqu  %xmm6,  80(%rcx)
    movdqu  %xmm7,  96(%rcx)
    movdqu  %xmm8,  112(%rcx)
    movdqu  %xmm9,  128(%rcx)
    movdqu  %xmm10, 144(%rcx)
    movdqu  %xmm11, 160(%rcx)
    movdqu  %xmm12, 176(%rcx)
    movdqu  %xmm13, 192(%rcx)
    movdqu  %xmm14, 208(%rcx)
    movdqu  %xmm15, 224(%rcx)
    stmxcsr 240(%rcx)
    fnstcw  244(%rcx)
    // Entry rsp is 8 mod 16; 40 = 32 bytes of shadow space + realignment.
    subq    $40, %rsp
    callq   *%rdx
    addq    $40, %rsp
    retq

    .globl unk_jmp_buf_longjmp
    .def unk_jmp_buf_longjmp; .scl 2; .type 32; .endef
    .p2align 4
// void unk_jmp_buf_longjmp(jmp_buf *rcx, int edx)
unk_jmp_buf_longjmp:
    movq    0(%rcx), %rbx
    movq    8(%rcx), %rbp
    movq    16(%rcx), %rdi
    movq    24(%rcx), %rsi
    movq    32(%rcx), %r12
    movq    40(%rcx), %r13
    movq    48(%rcx), %r14
    movq    56(%rcx), %r15
    movdqu  80(%rcx),  %xmm6
    movdqu  96(%rcx),  %xmm7
    movdqu  112(%rcx), %xmm8
    movdqu  128(%rcx), %xmm9
    movdqu  144(%rcx), %xmm10
    movdqu  160(%rcx), %xmm11
    movdqu  176(%rcx), %xmm12
    movdqu  192(%rcx), %xmm13
    movdqu  208(%rcx), %xmm14
    movdqu  224(%rcx), %xmm15
    ldmxcsr 240(%rcx)
    fldcw   244(%rcx)
    movl    %edx, %eax
    movq    64(%rcx), %rsp
    jmpq    *72(%rcx)
