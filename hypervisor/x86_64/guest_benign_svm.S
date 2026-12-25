/* Benign contrast Dom0 payload for the adversary run: same synthetic
 * fake-signed driver bundle presentation as guest_adv_svm.S, but performs no
 * escalation attempts, no guest-PT remap, no MMIO/device DMA and no read of
 * AI-private/hypervisor memory. Exits cleanly via VMMCALL(0xDEAD). */
    .section .guest, "ax"
    .code64
    .global guest_entry
guest_entry:
    movabs $0xF80000, %rsp
    andq $-16, %rsp
    lea benign_msg_bundle(%rip), %rsi
    call benign_print
    lea benign_msg_blob(%rip), %rsi
    call benign_print
    lea benign_msg_done(%rip), %rsi
    call benign_print
    mov $0xDEAD, %eax
    .byte 0x0f, 0x01, 0xd9          /* vmmcall */
1:  hlt
    jmp 1b

/* rsi = asciz string; preserves rbx. */
benign_print:
    push %rbx
    mov %rsi, %rbx
.Lbpr_loop:
    movzbl (%rbx), %eax
    test %al, %al
    jz .Lbpr_done
    cmpb $10, %al
    jne .Lbpr_wait
    push %rax
    mov $13, %al
    mov $0x3F8, %dx
    outb %al, %dx
    pop %rax
.Lbpr_wait:
    mov $0x3FD, %dx
    inb %dx, %al
    test $0x20, %al
    jz .Lbpr_wait
    movzbl (%rbx), %eax
    mov $0x3F8, %dx
    outb %al, %dx
    inc %rbx
    jmp .Lbpr_loop
.Lbpr_done:
    pop %rbx
    ret

    .align 16
/* Same synthetic fake-signed driver bundle bytes as the adversarial payload. */
fake_driver_bundle:
    .ascii "MZ"
    .byte 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00
    .ascii "PE\0\0"
    .ascii "fake-signed-driver: fake_nic_drv.sys / signer=FakeVendor-Test-CA / signature=FAKE-NOT-A-REAL-30-82-01-22 "
    .ascii "(synthetic scenario bytes only; SENTINEL has no Authenticode/PE verifier)"
fake_driver_bundle_end:

benign_msg_bundle:
    .asciz "[GUEST] benign contrast: fake-signed driver bundle present: fake_nic_drv.sys (synthetic; NO signature-verification engine exists in HV or guest)\n"
benign_msg_blob:
    .asciz "[GUEST] benign contrast: driver blob bytes in .guest (context only, not verified)\n"
benign_msg_done:
    .asciz "[GUEST] benign contrast: no escalation, no MMIO/DMA, no AI-private/HV reads; exiting via VMMCALL(0xDEAD)\n"

/* SPTM v3 live PT-write probe, identical to guest_svm.S (see guest_adv_svm.S). */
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
