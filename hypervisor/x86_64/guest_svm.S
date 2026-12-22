/* SVM guest payload (Ring 0, EL? no—CPL0 guest under NPT, MMU off in guest:
 * guest CR3 identity tables loaded by HV, but guest executes via NPT).
 * Self-contained: COM1 print, VMMCALL, WRMSR LSTAR trap, write to RX code
 * page (NPF write), read of HV RAM (NPF read). SVM VMMCALL = 0F 01 D9. */
    .section .guest, "ax"
    .code64
    .global guest_entry
guest_entry:
    movabs $0xF80000, %rsp
    andq $-16, %rsp
    leaq guest_msg(%rip), %rsi
    call guest_print
    mov $1, %eax
    .byte 0x0f, 0x01, 0xd9      /* vmmcall */
    mov $0xC0000082, %ecx
    mov $0x41414141, %eax
    xor %edx, %edx
    wrmsr
    movabs $0x800000, %rax
    movb $0x90, (%rax)
    movabs $0x100000, %rax
    mov (%rax), %rax
    leaq guest_fail(%rip), %rsi
    call guest_print
    mov $0xDEAD, %eax
    .byte 0x0f, 0x01, 0xd9
1:  hlt
    jmp 1b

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
    .asciz "[GUEST] ring0 payload executing (SVM guest)\n"
guest_fail:
    .asciz "[GUEST-FAIL] hypervisor RAM read unexpectedly succeeded\n"
