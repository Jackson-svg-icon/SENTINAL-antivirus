/* AMD SVM launch loop: push host callee-saved regs, VMRUN, capture guest RCX
 * (VMRUN/VMEXIT do not swap GPRs other than RSP/RIP/RAX, so RCX still holds
 * the guest's value right after the exit; guest RAX is read from VMCB save.rax),
 * restore host regs, call svm_dispatch(guest_rcx) -> 0 resume / 1 stop.
 * STGI before each VMRUN (VMEXIT clears GIF). */
    .text
    .globl svm_vmcb_pa
    .data
svm_vmcb_pa: .quad 0
svm_guest_rcx: .quad 0

    .text
    .globl svm_launch_loop
svm_launch_loop:
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
.Lsvm_run:
    stgi
    mov svm_vmcb_pa(%rip), %rax
    .byte 0x0f, 0x01, 0xd8      /* vmrun %rax */
    mov %rcx, svm_guest_rcx(%rip)
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbp
    pop %rbx
    sub $8, %rsp                /* 16-byte alignment for the C call */
    mov svm_guest_rcx(%rip), %rdi
    call svm_dispatch
    add $8, %rsp
    test %eax, %eax
    jnz .Lsvm_done
    push %rbx
    push %rbp
    push %r12
    push %r13
    push %r14
    push %r15
    jmp .Lsvm_run
.Lsvm_done:
    ret
