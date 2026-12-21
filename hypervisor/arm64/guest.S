/* EL1 guest payload (MMU off, physical == IPA, stage-2 translated).
 * Self-contained: PL011 MMIO writes, HVC #0, then a read of hypervisor RAM
 * at 0x40000000 (stage-2 unmapped -> Data Abort trap to EL2). */
    .section .guest, "ax"
    .global guest_entry
guest_entry:
    /* SP_EL1 was set by EL2 (msr SP_EL1) before ERET to EL1h. */
    adr x19, guest_msg
    mov x20, #0x09000000
.Lg_print:
    ldrb w2, [x19], #1
    cbz w2, .Lg_done
    cmp w2, #10
    b.ne .Lg_wait
    mov w3, #13
    strb w3, [x20]
.Lg_wait:
    ldr w3, [x20, #0x18]
    tst w3, #0x20
    b.ne .Lg_wait
    strb w2, [x20]
    b .Lg_print
.Lg_done:
    hvc #0
    /* Resumed: attempt to read hypervisor text (stage-2 unmapped). */
    mov x0, #0x40000000
    ldr x1, [x0]
    /* Should never execute: */
    adr x19, guest_fail
    b .Lg_print
guest_msg:
    .asciz "[GUEST] EL1 payload executing (stage-2 guest)\n"
guest_fail:
    .asciz "[GUEST-FAIL] hypervisor RAM read unexpectedly succeeded\n"
