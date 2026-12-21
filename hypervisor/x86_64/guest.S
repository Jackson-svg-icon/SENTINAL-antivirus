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
