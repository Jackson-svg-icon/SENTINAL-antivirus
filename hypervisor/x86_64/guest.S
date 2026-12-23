/* Guest payload (ring 0, guest mode). Self-contained: only COM1 port I/O, VMCALL,
   and one deliberate read of hypervisor RAM at 0x100000 (EPT-hidden -> VMExit 48).
   Linked at physical 0x800000 (.guest section); executes via guest CR3 identity map.
   Guest stack lives at 0xF80000 (guest-RAM RW region, EPT-mapped). */
    .section .guest, "ax"
    .code64
    .global guest_entry
guest_entry:
    movabs $0xF80000, %rsp
    andq $-16, %rsp
    leaq guest_msg(%rip), %rsi
    call guest_print
    mov $1, %eax              /* VMCALL #1: hello (host resumes us) */
    vmcall
    /* Milestone 2a: attempt WRMSR to IA32_LSTAR (MSR-bitmap trapped). */
    mov $0xC0000082, %ecx
    mov $0x41414141, %eax
    xor %edx, %edx
    wrmsr
    /* Milestone 2b: attempt write to own RX-locked code page (EPT violation). */
    movabs $0x800000, %rax
    movb $0x90, (%rax)
    /* SPTM v2: write to Dom0 guest PD page 0x832000 (EPT R-only -> violation).
       Same value as the existing low byte so a missed trap cannot corrupt. */
    movabs $0x832000, %rax
    movb $0x63, (%rax)
    /* Part 2: write to protected guest AV .text region (DOM0_KERNEL_RX at
       0x8B0000, SPTM GUEST_CODE / EPT R+X) -> real EPT write violation. */
    movabs $0x8B0000, %rax
    movb $0xCC, (%rax)
    /* SPTM v2: read Dom1 AI-private ring GPA 0x870000 (unmapped in Dom0 EPT). */
    movabs $0x870000, %rax
    mov (%rax), %rax
    /* Host advanced RIP past the trapped instructions; read hypervisor RAM. */
    movabs $0x100000, %rax
    mov (%rax), %rax          /* -> EPT violation VMExit (reason 48) */
    /* Should never execute: */
    leaq guest_fail(%rip), %rsi
    call guest_print
    mov $0xDEAD, %eax
    vmcall
1:  hlt
    jmp 1b

/* rsi = NUL-terminated string. Clobbers rax,rdx,rsi. Polls COM1 THR-empty. */
guest_print:
    push %rbx
    mov %rsi, %rbx
.Lprint_loop:
    movzbl (%rbx), %eax
    test %al, %al
    jz .Lprint_done
    cmpb $10, %al
    jne .Lwait
    push %rax
    mov $13, %al
    mov $0x3F8, %dx
    outb %al, %dx
    pop %rax
.Lwait:
    mov $0x3FD, %dx
    inb %dx, %al
    test $0x20, %al
    jz .Lwait
    movzbl (%rbx), %eax
    mov $0x3F8, %dx
    outb %al, %dx
    inc %rbx
    jmp .Lprint_loop
.Lprint_done:
    pop %rbx
    ret

guest_msg:
    .asciz "[GUEST] ring0 payload executing (guest mode)\n"
guest_fail:
    .asciz "[GUEST-FAIL] hypervisor RAM read unexpectedly succeeded\n"

/* SPTM v2 PT-write probe guest (32-bit protected mode, paging off). Used by
 * the SVM path (svm.c) on QEMU TCG; defined here too so the Intel link has
 * the symbol (the Intel VMX path never launches it: TCG cannot run VMX). */
    .code32
    .global guest_ptprobe_entry
guest_ptprobe_entry:
    movl $0xF80000, %esp
    movl $0x832000, %eax
    movb $0x63, (%eax)
    movl $0x51A7, %eax
    .byte 0x0f, 0x01, 0xd9
1:  hlt
    jmp 1b
