/* EL1 guest payload (MMU off, IPA==PA identity in its Stage-2 guard domain).
 * Exercises SPTM v3 + EL2 guarded Stage-2 enforcement:
 *   - write to own RX code page -> Stage-2 permission fault (W^X), resumed;
 *   - read of Dom1 AI-private page 0x44000000 -> Stage-2 fault, resumed;
 *   - HVC #1 query/seal_rx/execute/sealed-store-fault/stale-gen denial/
 *     fresh-gen unseal (recovery);
 *   - denied HVC #1 requests for HV/AI/UART/unaligned/invalid-op;
 *   - final HV-private read at 0x40000000 -> terminal Stage-2 fault + Dom1. */
    .section .guest, "ax"
    .global guest_entry
guest_entry:
    movz x20, #0x0900, lsl #16      /* UART 0x09000000 */
    movz x24, #0x4200, lsl #16      /* guest RX code base 0x42000000 */
    movz x25, #0x4400, lsl #16      /* Dom1 AI code page 0x44000000 */
    movz x26, #0x4000, lsl #16      /* HV RAM 0x40000000 */
    movz x21, #0x1000
    movk x21, #0x4300, lsl #16      /* test page 0x43001000 */

    /* Touch the guest stack page 0x43000000 (SP_EL1 top = 0x43001000). */
    stp x29, x30, [sp, #-16]!
    ldp x29, x30, [sp], #16

    adr x19, guest_msg
    bl .Lg_prints
    hvc #0

    /* W^X: read own RX code word, then attempt to store it back. */
    ldr w9, [x24]
    str w9, [x24]                   /* Stage-2 permission fault; EL2 resumes at next */
    ldr w12, [x24]
    cmp w9, w12
    b.ne .Lg_fail
    adr x19, guest_wx_ok
    bl .Lg_prints

    /* Dom0 must not read the AI/Dom1-private page. */
    ldr x1, [x25]                   /* Stage-2 translation fault; EL2 resumes at next */
    adr x19, guest_ai_ok
    bl .Lg_prints

    /* Place "ret" (0xd65f03c0) into the RW test page. */
    mov w10, #0x03c0
    movk w10, #0xd65f, lsl #16
    str w10, [x21]
    ldr w11, [x21]
    cmp w10, w11
    b.ne .Lg_fail

    /* HVC #1 query: expect ok, state GUEST_DATA (1), record generation. */
    mov x0, #0
    mov x1, x21
    mov x2, #0
    hvc #1
    cbnz x0, .Lg_fail
    cmp x2, #1
    b.ne .Lg_fail
    cmp x1, #1
    b.lo .Lg_fail
    mov x22, x1
    adr x19, guest_query_msg
    bl .Lg_prints
    mov x0, x22
    bl .Lg_printhex
    adr x19, .Lg_nl
    bl .Lg_prints

    /* Stale-generation seal must be denied and leave state/gen unchanged. */
    mov x0, #1
    mov x1, x21
    sub x2, x22, #1
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail
    cmp x2, #1
    b.ne .Lg_fail
    cmp x1, x22
    b.ne .Lg_fail
    adr x19, guest_stale_seal_msg
    bl .Lg_prints

    /* Seal with current generation: DATA -> CODE, generation increments. */
    mov x0, #1
    mov x1, x21
    mov x2, x22
    hvc #1
    cbnz x0, .Lg_fail
    cmp x2, #2
    b.ne .Lg_fail
    add x23, x22, #1
    cmp x1, x23
    b.ne .Lg_fail
    mov x22, x1
    adr x19, guest_seal_msg
    bl .Lg_prints
    mov x0, x22
    bl .Lg_printhex
    adr x19, .Lg_nl
    bl .Lg_prints

    /* Execute the sealed test page (ret). */
    blr x21
    adr x19, guest_exec_ok
    bl .Lg_prints

    /* Store to the now-RX sealed page must fault and resume. */
    str w10, [x21]                  /* Stage-2 permission fault; EL2 resumes at next */
    adr x19, guest_store_trapped_msg
    bl .Lg_prints

    /* Stale-generation unseal denied: still CODE, generation unchanged. */
    mov x0, #2
    mov x1, x21
    sub x2, x22, #1
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail
    cmp x2, #2
    b.ne .Lg_fail
    cmp x1, x22
    b.ne .Lg_fail
    adr x19, guest_stale_unseal_msg
    bl .Lg_prints

    /* Recovery: fresh-generation unseal returns CODE -> DATA. */
    mov x0, #2
    mov x1, x21
    mov x2, x22
    hvc #1
    cbnz x0, .Lg_fail
    cmp x2, #1
    b.ne .Lg_fail
    add x23, x22, #1
    cmp x1, x23
    b.ne .Lg_fail
    mov x22, x1
    adr x19, guest_unseal_msg
    bl .Lg_prints

    /* RW restored: store/readback succeeds. */
    mov w10, #0x5678
    movk w10, #0x1234, lsl #16
    str w10, [x21, #4]
    ldr w11, [x21, #4]
    cmp w10, w11
    b.ne .Lg_fail
    adr x19, guest_write_ok
    bl .Lg_prints

    /* Denied request matrix: HV, AI, UART, unaligned, invalid op. */
    mov x0, #1
    mov x1, x26
    mov x2, x22
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail

    mov x0, #1
    mov x1, x25
    mov x2, x22
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail

    mov x0, #1
    mov x1, x20
    mov x2, x22
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail

    add x9, x21, #1
    mov x0, #1
    mov x1, x9
    mov x2, x22
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail

    mov x0, #7
    mov x1, x21
    mov x2, x22
    hvc #1
    cmp x0, #0
    b.ge .Lg_fail

    /* State/generation must be unchanged after all denied requests. */
    mov x0, #0
    mov x1, x21
    mov x2, #0
    hvc #1
    cbnz x0, .Lg_fail
    cmp x2, #1
    b.ne .Lg_fail
    cmp x1, x22
    b.ne .Lg_fail
    adr x19, guest_denied_ok
    bl .Lg_prints

    adr x19, guest_final_msg
    bl .Lg_prints
    /* Terminal Stage-2 fault: HV-private page -> MILESTONE4 + Dom1 handoff. */
    ldr x1, [x26]
    adr x19, guest_fail_hv_read
    bl .Lg_prints
    b .Lg_hang

.Lg_fail:
    adr x19, guest_fail_msg
    bl .Lg_prints
.Lg_hang:
    wfi
    b .Lg_hang

/* x19 = string; preserves x21/x22, clobbers x19/w2/w3 */
.Lg_prints:
    ldrb w2, [x19], #1
    cbz w2, .Lgp_done
    cmp w2, #10
    b.ne .Lgp_wait
    mov w3, #13
    strb w3, [x20]
.Lgp_wait:
    ldr w3, [x20, #0x18]
    tst w3, #0x20
    b.ne .Lgp_wait
    strb w2, [x20]
    b .Lg_prints
.Lgp_done:
    ret

/* x0 = value; prints hex without leading zeros (at least one digit) */
.Lg_printhex:
    mov x1, x0
    mov x9, #60
    mov x14, #0                  /* started flag: skip leading zeros only */
.Lgph_loop:
    lsr x2, x1, x9
    and x2, x2, #15
    cbnz x2, .Lgph_emit
    cbnz x14, .Lgph_emit
    cbz x9, .Lgph_emit
    b .Lgph_next
.Lgph_emit:
    mov x14, #1
    cmp x2, #10
    b.lo .Lgph_digit
    add x2, x2, #('a' - 10)
    b .Lgph_out
.Lgph_digit:
    add x2, x2, #'0'
.Lgph_out:
    ldr w3, [x20, #0x18]
    tst w3, #0x20
    b.ne .Lgph_out
    strb w2, [x20]
.Lgph_next:
    subs x9, x9, #4
    b.pl .Lgph_loop
    ret

.Lg_nl: .asciz "\n"
guest_msg:
    .asciz "[GUEST] EL1 payload executing (stage-2 guarded domain)\n"
guest_wx_ok:
    .asciz "[PASS] guest W^X: write to RX code blocked, resumed, code intact\n"
guest_ai_ok:
    .asciz "[PASS] guest Dom0: AI-private read trapped and resumed\n"
guest_query_msg:
    .asciz "[GUEST] HVC #1 query -> GUEST_DATA gen=0x"
guest_stale_seal_msg:
    .asciz "[PASS] HVC #1 stale-gen seal denied, state/gen unchanged\n"
guest_seal_msg:
    .asciz "[PASS] HVC #1 seal_rx -> GUEST_CODE gen=0x"
guest_exec_ok:
    .asciz "[PASS] sealed page executes RX via Stage-2\n"
guest_store_trapped_msg:
    .asciz "[PASS] sealed page store trapped (RX enforced)\n"
guest_stale_unseal_msg:
    .asciz "[PASS] HVC #1 stale-gen unseal denied, still RX\n"
guest_unseal_msg:
    .asciz "[PASS] HVC #1 fresh-gen unseal recovered CODE->DATA\n"
guest_write_ok:
    .asciz "[PASS] unsealed page writable: store/readback succeeded\n"
guest_denied_ok:
    .asciz "[PASS] HVC #1 denied HV/AI/UART/unaligned/op; state/gen unchanged\n"
guest_final_msg:
    .asciz "[GUEST] final HV-private read (expect terminal Stage-2 fault)\n"
guest_fail_hv_read:
    .asciz "[GUEST-FAIL] hypervisor RAM read unexpectedly succeeded\n"
guest_fail_msg:
    .asciz "[GUEST-FAIL] guarded memory test failed\n"
