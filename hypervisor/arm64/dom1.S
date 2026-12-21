/* Dom1 watchdog payload (EL1, MMU off, own stage-2 domain).
 * Polls the shared trap ring at IPA 0x43000000 (head@+0, tail@+4, slots@+8,
 * record = 40 bytes: type,reason,gpa,rip,aux,seq as u32/u32/u64/u64/u64/u64).
 * Prints each record to PL011, advances tail, and after 2 records HVCs to EL2. */
    .section .guest2, "ax"
    .global dom1_entry
dom1_entry:
    mov x20, #0x09000000          /* UART */
    mov x21, #0x43000000          /* ring */
    mov x22, #0                 /* seen count */
.Ld_loop:
    ldr w23, [x21]                /* head */
    ldr w24, [x21, #4]            /* tail */
    cmp w23, w24
    b.eq .Ld_loop                 /* spin (WFI would wait for IRQ that never comes) */
    /* slot address = ring + 8 + tail*40 */
    mov w25, w24
    mov x26, #40
    mul x26, x25, x26
    add x26, x26, x21
    add x26, x26, #8
    ldr w3, [x26]                 /* type */
    ldr w4, [x26, #4]             /* reason */
    ldr x5, [x26, #8]             /* gpa */
    ldr x6, [x26, #32]            /* seq */
    mov x27, x3                   /* prints clobber x2/x3: save type */
    adr x19, .Ld_msg
    bl .Ld_prints
    mov x0, x27
    bl .Ld_printhex
    adr x19, .Ld_msg2
    bl .Ld_prints
    mov x0, x4
    bl .Ld_printhex
    adr x19, .Ld_msg3
    bl .Ld_prints
    mov x0, x5
    bl .Ld_printhex64
    adr x19, .Ld_msg4
    bl .Ld_prints
    mov x0, x6
    bl .Ld_printhex
    adr x19, .Ld_nl
    bl .Ld_prints
    add w24, w24, #1
    cmp w24, #64
    b.ne .Ld_adv
    mov w24, #0
.Ld_adv:
    str w24, [x21, #4]            /* tail = next */
    add x22, x22, #1
    cmp x22, #2
    b.lt .Ld_loop
    adr x19, .Ld_done
    bl .Ld_prints
    hvc #0
.Ld_hang:
    wfi
    b .Ld_hang

/* x19 = string; clobbers x0-x3 */
.Ld_prints:
    ldrb w2, [x19], #1
    cbz w2, .Ld_pdone
    cmp w2, #10
    b.ne .Ld_wait
    mov w3, #13
    strb w3, [x20]
.Ld_wait:
    ldr w3, [x20, #0x18]
    tst w3, #0x20
    b.ne .Ld_wait
    strb w2, [x20]
    b .Ld_prints
.Ld_pdone:
    ret

/* x0 = value (32-bit), prints hex without leading zeros (at least one digit) */
.Ld_printhex:
    mov x9, #60
.Lph_loop:
    mov x0, x0                  /* keep */
    lsr x1, x0, x9
    and x1, x1, #15
    /* skip leading zeros unless last nibble */
    cbnz x1, .Lph_emit
    cmp x9, #0
    beq .Lph_emit
    b .Lph_next
.Lph_emit:
    cmp x1, #10
    b.lo .Lph_digit
    add x1, x1, #('a' - 10)
    b .Lph_out
.Lph_digit:
    add x1, x1, #'0'
.Lph_out:
    ldr w3, [x20, #0x18]
    tst w3, #0x20
    b.ne .Lph_out
    strb w1, [x20]
.Lph_next:
    sub x9, x9, #4
    cmp x9, #0
    b.ge .Lph_loop
    ret

/* x0 = value (64-bit) full hex with 0x prefix */
.Ld_printhex64:
    mov x9, #60
.Lp64_loop:
    mov x10, x0
    lsr x10, x10, x9
    and x10, x10, #15
    cmp x10, #10
    b.lo .Lp64_digit
    add x10, x10, #('a' - 10)
    b .Lp64_out
.Lp64_digit:
    add x10, x10, #'0'
.Lp64_out:
    ldr w3, [x20, #0x18]
    tst w3, #0x20
    b.ne .Lp64_out
    strb w10, [x20]
    sub x9, x9, #4
    cmp x9, #0
    b.ge .Lp64_loop
    ret

.Ld_msg:  .asciz "[DOM1] trap type="
.Ld_msg2: .asciz " reason="
.Ld_msg3: .asciz " gpa=0x"
.Ld_msg4: .asciz " seq="
.Ld_nl:   .asciz "\n"
.Ld_done: .asciz "[DOM1] watchdog consumed all traps, signalling EL2\n"
