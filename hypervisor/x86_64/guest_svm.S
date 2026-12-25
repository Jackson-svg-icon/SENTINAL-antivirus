/* SVM guest payload (Ring 0, EL? no—CPL0 guest under NPT, MMU off in guest:
 * guest CR3 identity tables loaded by HV, but guest executes via NPT).
 * Self-contained: COM1 print, VMMCALL, WRMSR LSTAR trap, WRMSR EFER trap,
 * CR0/CR4 write tamper traps, write to RX code page (NPF write), write to the
 * Dom0 guest PD page 0x832000 (SPTM v3 NPT R-only PT -> NPF write), read of
 * Dom1 AI-private ring GPA 0x870000 (Dom0 NPT hidden -> NPF read), read of HV
 * RAM 0x100000 (NPF read, stops guest). SVM VMMCALL = 0F 01 D9. */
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
    /* EFER tamper attempt: try to clear LME/LMA/NXE (MSR bitmap trap). */
    mov $0xC0000080, %ecx
    mov $0x1000, %eax
    xor %edx, %edx
    wrmsr
    /* CR0 tamper attempt: try to clear CR0.WP (CR0 write intercept). */
    mov %cr0, %rax
    movabs $0xFFFFFFFFFFFEFFFF, %rdx
    and %rdx, %rax
    mov %rax, %cr0
    /* CR4 tamper attempt: try to set CR4.SMEP (CR4 write intercept). */
    mov %cr4, %rax
    bts $20, %rax
    mov %rax, %cr4
    movabs $0x800000, %rax
    movb $0x90, (%rax)
    /* SPTM v3: tamper with the Dom0 guest PD page (NPT R-only -> NPF write).
       Write the same low byte (0x63) that is already there so a TCG-compat
       NPT (PT pages NPT-RW, see svm.c) leaves the tables intact; real
       hardware traps the store before it lands. */
    movabs $0x832000, %rax
    movb $0x63, (%rax)
    /* Part 2: write to protected guest AV .text region (DOM0_KERNEL_RX at
       0x8B0000, SPTM GUEST_CODE / NPT R+X) -> real NPF write violation. */
    movabs $0x8B0000, %rax
    movb $0xCC, (%rax)
    /* SPTM v3: read Dom1 AI-private ring GPA (unmapped in Dom0 NPT -> NPF read). */
    movabs $0x870000, %rax
    mov (%rax), %rax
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

/* SPTM v3 live PT-write probe: 32-bit protected-mode guest with paging OFF
 * (CR0.PG=0, EFER.LME=0, CS selector 0x18 = 32-bit code descriptor).
 * QEMU TCG's paged guest walker probes every guest PTE with write access
 * through NPT, so a paged guest cannot run with R-only NPT PT pages under
 * TCG; with paging off no guest page walk occurs and the real strict NPT
 * mapping is exercised: writing Dom0 PD[0]'s low byte (0x832000, GUEST_PT
 * owned, already 0x63) must trap as an NPF write before the store lands. */
    .code32
    .global guest_ptprobe_entry
guest_ptprobe_entry:
    movl $0xF80000, %esp
    movl $0x832000, %eax
    movb $0x63, (%eax)          /* C6 00 63: NPT R-only -> NPF write */
    movl $0x51A7, %eax          /* probe-done signature for svm_dispatch */
    .byte 0x0f, 0x01, 0xd9      /* vmmcall */
1:  hlt
    jmp 1b
