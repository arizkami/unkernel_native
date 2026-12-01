// Entry and exit paths between Linux ELF code and the host.
//
// A patched `syscall` site jumps to a per-site stub (generated at run time,
// see lx_patch.cpp) that saves the Linux rsp in a TEB slot, switches to the
// thread's host stack and calls lx_syscall_entry. Nothing is ever written
// below the Linux rsp, so the SysV red zone survives.
//
// TEB slots (gs-relative, offsets chosen at run time):
//   lx_slot_saved   Linux rsp while in the host
//   lx_slot_host    top of the host stack for syscall entry
//   lx_slot_resume  rip to resume at on a full restore
//
// Frame layout (struct lx::Frame), low to high:
//   rip, rsp, rflags, r15, r14, r13, r12, r11, r10, r9, r8,
//   rdi, rsi, rbp, rbx, rdx, rcx, rax, ret_to_stub

    .text

    .globl lx_syscall_entry
    .p2align 4
lx_syscall_entry:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushfq
    movq lx_slot_saved(%rip), %rax
    pushq %gs:(%rax)               // Linux rsp
    pushq $0                       // rip, filled in by C++
    cld

    movq %rsp, %rbx                // rbx: Frame* (callee-saved)
    subq lx_xsave_size(%rip), %rsp
    andq $-64, %rsp
    movq %rsp, %r12                // r12: xsave area
    // zero the XSAVE header (bytes 512..575) as xsave requires for XSTATE_BV/XCOMP_BV
    xorl %eax, %eax
    movq %rax, 512(%r12)
    movq %rax, 520(%r12)
    movq %rax, 528(%r12)
    movq %rax, 536(%r12)
    movq %rax, 544(%r12)
    movq %rax, 552(%r12)
    movq %rax, 560(%r12)
    movq %rax, 568(%r12)
    movl $-1, %eax
    movl $-1, %edx
    xsave64 (%r12)

    movq %rbx, %rcx
    movq %r12, %rdx
    subq $32, %rsp
    call lx_dispatch
    addq $32, %rsp
    movl %eax, %r13d               // 0: return to the stub, 1: full restore

    movl $-1, %eax
    movl $-1, %edx
    xrstor64 (%r12)

    movq %rbx, %rsp
    testl %r13d, %r13d
    jnz 1f

    addq $16, %rsp                 // rip, rsp
    popfq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
    ret                            // back into the stub: restores Linux rsp, jumps to the site

1:  // full restore: resume at frame.rip with frame.rsp and every register from the frame
    movq lx_slot_resume(%rip), %rcx
    movq 0(%rbx), %rax
    movq %rax, %gs:(%rcx)
    movq lx_slot_saved(%rip), %rcx
    movq 8(%rbx), %rax
    movq %rax, %gs:(%rcx)
    addq $16, %rsp
    popfq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
    jmpq *lx_exit_thunk(%rip)      // mov %gs:SAVED,%rsp ; jmp *%gs:RESUME

// void lx_enter(const Frame* f): leave the host and start running Linux code
// with every register taken from f. Returns only through lx_longjmp.
    .globl lx_enter
    .p2align 4
lx_enter:
    leaq -256(%rsp), %rax
    andq $-16, %rax
    movq lx_slot_host(%rip), %rdx
    movq %rax, %gs:(%rdx)
    movq lx_slot_resume(%rip), %rdx
    movq 0(%rcx), %rax
    movq %rax, %gs:(%rdx)
    movq lx_slot_saved(%rip), %rdx
    movq 8(%rcx), %rax
    movq %rax, %gs:(%rdx)
    leaq 16(%rcx), %rsp
    popfq
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    popq %rdx
    popq %rcx
    popq %rax
    jmpq *lx_exit_thunk(%rip)

// int lx_setjmp(lx_jmp_buf*) / void lx_longjmp(lx_jmp_buf*, int)
// Callee-saved registers of the MS x64 ABI, rsp and rip; no SEH unwinding.
    .globl lx_setjmp
    .p2align 4
lx_setjmp:
    movq %rbx, 0(%rcx)
    movq %rbp, 8(%rcx)
    movq %rdi, 16(%rcx)
    movq %rsi, 24(%rcx)
    movq %r12, 32(%rcx)
    movq %r13, 40(%rcx)
    movq %r14, 48(%rcx)
    movq %r15, 56(%rcx)
    leaq 8(%rsp), %rax
    movq %rax, 64(%rcx)
    movq (%rsp), %rax
    movq %rax, 72(%rcx)
    movdqu %xmm6, 80(%rcx)
    movdqu %xmm7, 96(%rcx)
    movdqu %xmm8, 112(%rcx)
    movdqu %xmm9, 128(%rcx)
    movdqu %xmm10, 144(%rcx)
    movdqu %xmm11, 160(%rcx)
    movdqu %xmm12, 176(%rcx)
    movdqu %xmm13, 192(%rcx)
    movdqu %xmm14, 208(%rcx)
    movdqu %xmm15, 224(%rcx)
    xorl %eax, %eax
    ret

    .globl lx_longjmp
    .p2align 4
lx_longjmp:
    movq 0(%rcx), %rbx
    movq 8(%rcx), %rbp
    movq 16(%rcx), %rdi
    movq 24(%rcx), %rsi
    movq 32(%rcx), %r12
    movq 40(%rcx), %r13
    movq 48(%rcx), %r14
    movq 56(%rcx), %r15
    movdqu 80(%rcx), %xmm6
    movdqu 96(%rcx), %xmm7
    movdqu 112(%rcx), %xmm8
    movdqu 128(%rcx), %xmm9
    movdqu 144(%rcx), %xmm10
    movdqu 160(%rcx), %xmm11
    movdqu 176(%rcx), %xmm12
    movdqu 192(%rcx), %xmm13
    movdqu 208(%rcx), %xmm14
    movdqu 224(%rcx), %xmm15
    movq 64(%rcx), %rsp
    movl %edx, %eax
    testl %eax, %eax
    jnz 1f
    incl %eax
1:  jmpq *72(%rcx)
