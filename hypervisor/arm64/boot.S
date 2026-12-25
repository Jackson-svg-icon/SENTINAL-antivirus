/* ARM64 entry: QEMU -kernel starts us at the highest implemented EL
 * (EL2 with -machine virt,virtualization=on). Drop from EL3 if needed,
 * verify EL2, set stack, install vectors, jump to kmain (EL2, MMU off). */
    .section .text.boot, "ax"
    .global _start
_start:
    mrs x0, CurrentEL
    ubfx x0, x0, #2, #2
    cmp x0, #3
    b.ne .Lnot_el3
    /* EL3 -> EL2: SCR_EL3.NS=1 RW=1, SPSR_EL3 = EL2h (0b01001) + DAIF mask, ELR_EL3 = drop */
    mov x1, #0x3C9
    msr SPSR_EL3, x1
    ldr x1, =.Ldrop_to_el2
    msr ELR_EL3, x1
    mov x1, #0x401               /* SCR_EL3: NS | RW */
    msr SCR_EL3, x1
    eret
.Ldrop_to_el2:
.Lnot_el3:
    mrs x0, CurrentEL
    ubfx x0, x0, #2, #2
    cmp x0, #2
    b.eq .Ldo_el2
    /* EL1 (or EL0): cannot go up. Report via PL011 MMIO and spin. */
    mov x19, #0x09000000
    adr x1, .Lmsg_need_el2
.Lprint_early:
    ldrb w2, [x1], #1
    cbz w2, .Lspin
    strb w2, [x19]
    b .Lprint_early
.Lspin:
    wfi
    b .Lspin
.Ldo_el2:
    ldr x0, =vectors
    msr VBAR_EL2, x0
    ldr x0, =el2_stack_top
    mov sp, x0
    bl kmain
1:  wfi
    b 1b
.Lmsg_need_el2:
    .asciz "[FAIL] SENTINEL ARM64 must start at EL2 (use virt,virtualization=on)\n"

    /* EL2 vectors (2 KiB aligned). Sync from lower EL AArch64 at +0x400. */
    .align 11
    .global vectors
vectors:
    /* 0x000 Current EL sync */
    b .Lsync_current
    .align 7
    /* 0x080 Current EL IRQ */
    b .Lirq_current
    .align 7
    /* 0x100 Current EL FIQ */
    b .Lsync_current
    .align 7
    /* 0x180 Current EL SError */
    b .Lsync_current
    .align 7
    /* 0x200 Current EL AArch32 sync */
    b .Lsync_current
    .align 7
    /* 0x280 Current EL AArch32 IRQ */
    b .Lsync_current
    .align 7
    /* 0x300 Current EL AArch32 FIQ */
    b .Lsync_current
    .align 7
    /* 0x380 Current EL AArch32 SError */
    b .Lsync_current
    .align 7
    /* 0x400 Lower EL AArch64 sync */
    b .Lsync_lower_body
    .align 7
    /* 0x480 Lower EL AArch64 IRQ */
    b .Lsync_current
    .align 7
    /* 0x500 Lower EL AArch64 FIQ */
    b .Lsync_current
    .align 7
    /* 0x580 Lower EL AArch64 SError */
    b .Lsync_current
    .align 7
    /* 0x600 Lower EL AArch32 sync */
    b .Lsync_current
    .align 7
    /* 0x680 Lower EL AArch32 IRQ */
    b .Lsync_current
    .align 7
    /* 0x700 Lower EL AArch32 FIQ */
    b .Lsync_current
    .align 7
    /* 0x780 Lower EL AArch32 SError */
    b .Lsync_current
    .align 7

.Lsync_lower_body:
    /* Preserve all x0..x30. x0..x7 are also the HVC reply frame
       (saved frame pointer passed in x3); full save keeps x9..x28 safe. */
    sub sp, sp, #256
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]
    mrs x0, ESR_EL2
    mrs x1, FAR_EL2
    mrs x2, ELR_EL2
    mov x3, sp                 /* saved x0..x30 frame; HVC #1 replies in x0..x2 */
    bl el2_sync_from_lower
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #240]
    add sp, sp, #256
    eret

.Lsync_current:
    sub sp, sp, #256
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]
    mrs x0, ESR_EL2
    mrs x1, FAR_EL2
    mrs x2, ELR_EL2
    bl el2_sync_current
    ldp x0, x1, [sp, #0]
    ldp x2, x3, [sp, #16]
    ldp x4, x5, [sp, #32]
    ldp x6, x7, [sp, #48]
    ldp x8, x9, [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #240]
    add sp, sp, #256
    eret
.Lirq_current:
    wfi
    b .Lirq_current
.Lmsg_exc:
    .asciz "[FAIL] unexpected exception at EL2 (see ESR_EL2/FAR_EL2 dump in handler)\n"

    .section .bss
    .align 16
el2_stack: .skip 65536
el2_stack_top:
