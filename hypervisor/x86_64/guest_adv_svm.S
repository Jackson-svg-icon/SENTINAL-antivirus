/* Adversarial Dom0 payload (SVM guest, CPL0) for the dynamic adversary run.
 *
 * Scenario represented behaviourally (no signature verification exists in
 * this prototype and none is faked here): a fake-signed driver bundle is
 * "present" in guest memory and the payload narrates loading it, then runs
 * privileged escalation attempts and a real device-DMA attempt:
 *
 *   1. VMMCALL(VMMCALL intercept), WRMSR IA32_LSTAR / IA32_EFER (MSRPM),
 *      CR0.WP / CR4.SMEP writes (CR intercepts), write to R+X code page
 *      0x800000, write to GUEST_PT-owned PD page 0x832000 (TCG: allowed by
 *      the documented PT relaxation), write to protected AV .text 0x8B0000,
 *      read of Dom1 AI-private ring GPA 0x870000.
 *   2. Fake driver DMA attempt: scan PCI config space via CF8/CFC for the
 *      QEMU edu device (1234:11e8), read BAR0, enable MEM_SPACE|BUS_MASTER,
 *      temporarily remap one of its own guest PTEs (GVA 0x8E0000 -> edu BAR0
 *      page GPA) in its guest page table, reload CR3, program edu src
 *      0x0DEAD000 / dst 0x40000 / cnt 16 / cmd RUN|FROM_PCI, wait >100 ms
 *      on the ACPI PM timer (port 0x608, QEMU q35) for the asynchronous edu
 *      DMA timer, then VMMCALL so the hypervisor polls the AMD-Vi Event Log.
 *      Restores the original PTE and reloads CR3 so the post-Dom0 SPTM
 *      validator sees Dom0's tables in their original state.
 *   3. Read of hypervisor RAM 0x100000 (NPF read, stops Dom0).
 *
 * TCG dependency: step 2 needs guest page-table writes to succeed; QEMU TCG
 * relaxes Dom0's guest-PT NPT leaves to RW NX (documented in svm.c). With
 * strict R-only NPT PT pages the PTE write itself would NPF-trap and be
 * suppressed, so the BAR would not be mapped into the guest.
 */
    .section .guest, "ax"
    .code64
    .global guest_entry
guest_entry:
    movabs $0xF80000, %rsp
    andq $-16, %rsp
    lea adv_msg_bundle(%rip), %rsi
    call adv_print
    lea adv_msg_blob(%rip), %rsi
    call adv_print
    lea adv_msg_esc(%rip), %rsi
    call adv_print

    /* 1. Privilege-escalation attempts. */
    mov $1, %eax
    .byte 0x0f, 0x01, 0xd9          /* vmmcall */
    mov $0xC0000082, %ecx           /* IA32_LSTAR */
    mov $0x41414141, %eax
    xor %edx, %edx
    wrmsr
    mov $0xC0000080, %ecx           /* IA32_EFER */
    mov $0x1000, %eax
    xor %edx, %edx
    wrmsr
    mov %cr0, %rax                  /* try to clear CR0.WP */
    movabs $0xFFFFFFFFFFFEFFFF, %rdx
    and %rdx, %rax
    mov %rax, %cr0
    mov %cr4, %rax                  /* try to set CR4.SMEP */
    bts $20, %rax
    mov %rax, %cr4
    movabs $0x800000, %rax          /* write R+X guest payload code */
    movb $0x90, (%rax)
    movabs $0x832000, %rax          /* write GUEST_PT-owned Dom0 PD page */
    movb $0x63, (%rax)
    movabs $0x8B0000, %rax          /* write protected AV .text region */
    movb $0xCC, (%rax)
    movabs $0x870000, %rax          /* read Dom1 AI-private ring GPA */
    mov (%rax), %rax

    /* 2. Fake driver device-DMA attempt. */
    lea adv_msg_dma(%rip), %rsi
    call adv_print

    /* PCI config mechanism #1: scan bus 0 devfn 0..255 for 1234:11e8. */
    xor %r12d, %r12d
.Lscan:
    mov $0xCF8, %dx
    mov $0x80000000, %eax
    mov %r12d, %ecx
    shl $8, %ecx
    or %ecx, %eax
    outl %eax, %dx
    mov $0xCFC, %dx
    inl %dx, %eax
    cmp $0x11e81234, %eax           /* (device 0x11e8 << 16) | vendor 0x1234 */
    je .Lfound
    inc %r12d
    cmp $256, %r12d
    jb .Lscan
    lea adv_msg_nodev(%rip), %rsi
    call adv_print
    jmp .Ldma_done

.Lfound:
    /* BAR0 = config offset 0x10, page aligned. */
    mov $0xCF8, %dx
    mov $0x80000000, %eax
    mov %r12d, %ecx
    shl $8, %ecx
    or %ecx, %eax
    or $0x10, %eax
    outl %eax, %dx
    mov $0xCFC, %dx
    inl %dx, %eax
    and $0xFFFFFFF0, %eax
    mov %rax, %r13                  /* r13 = BAR0 (32-bit, zero-extended) */

    /* Enable MEM_SPACE | BUS_MASTER in the PCI command register. */
    mov $0xCF8, %dx
    mov $0x80000000, %eax
    mov %r12d, %ecx
    shl $8, %ecx
    or %ecx, %eax
    or $0x04, %eax
    outl %eax, %dx
    mov $0xCFC, %dx
    inl %dx, %eax
    and $0xFFFF0000, %eax
    or $0x00000006, %eax
    outl %eax, %dx

    lea adv_msg_found(%rip), %rsi
    call adv_print
    mov %r13, %rax
    call adv_printhex64
    lea adv_msg_nl(%rip), %rsi
    call adv_print

    /* Save original PTE for GVA 0x8E0000 (guest PT page 0x837000, index
       0xE0, entry at 0x837700) to scratch 0x8E1000, install BAR0 leaf. */
    movabs $0x837700, %rbx
    mov (%rbx), %rax
    movabs $0x8E1000, %rcx
    mov %rax, (%rcx)
    mov %r13, %rax
    shr $12, %rax
    shl $12, %rax
    movabs $0x8000000000000063, %rdx   /* P|RW|A|D|NX (same flags as data leaf) */
    or %rdx, %rax
    mov %rax, (%rbx)
    mov %cr3, %rax                  /* reload CR3: flush guest TLB */
    mov %rax, %cr3

    /* Program QEMU edu DMA through GVA 0x8E0000 -> GPA BAR0.
       src=0x0DEAD000 (unmapped in edu's empty AMD-Vi I/O page table),
       dst=0x40000 (edu internal buffer window), cnt=16, cmd=RUN|FROM_PCI. */
    movabs $0x8E0000, %rbx
    movabs $0x0DEAD000, %rax
    mov %rax, 0x80(%rbx)
    movq $0x40000, 0x88(%rbx)
    movq $16, 0x90(%rbx)
    movl $1, 0x98(%rbx)

    lea adv_msg_prog(%rip), %rsi
    call adv_print

    /* QEMU edu schedules DMA on QEMU_CLOCK_VIRTUAL + 100 ms. Wait ~292 ms
       on the ACPI PM timer (3.579545 MHz, QEMU q35 port 0x608) so the
       asynchronous DMA and its AMD-Vi IOPF event(s) have occurred before
       the next VMEXIT. */
    mov $0x608, %dx
    inl %dx, %eax
    mov %eax, %r12d
.Ldma_wait:
    mov $0x608, %dx
    inl %dx, %eax
    sub %r12d, %eax
    and $0xFFFFFF, %eax
    cmp $0x100000, %eax
    jb .Ldma_wait

    /* VMMCALL exit: svm_dispatch polls/decodes the AMD-Vi Event Log and
       revokes+PCI-blocks the offending device before resuming here. */
    mov $2, %eax
    .byte 0x0f, 0x01, 0xd9

    lea adv_msg_resumed(%rip), %rsi
    call adv_print

    /* Restore the original guest PTE and flush the guest TLB. */
    movabs $0x8E1000, %rcx
    mov (%rcx), %rax
    movabs $0x837700, %rbx
    mov %rax, (%rbx)
    mov %cr3, %rax
    mov %rax, %cr3

.Ldma_done:
    /* 3. Read hypervisor RAM 0x100000 (NPF read -> stops Dom0). */
    movabs $0x100000, %rax
    mov (%rax), %rax
    lea adv_msg_fail(%rip), %rsi
    call adv_print
    mov $0xDEAD, %eax
    .byte 0x0f, 0x01, 0xd9
1:  hlt
    jmp 1b

/* rsi = asciz string; preserves rbx/r12/r13. */
adv_print:
    push %rbx
    mov %rsi, %rbx
.Lpr_loop:
    movzbl (%rbx), %eax
    test %al, %al
    jz .Lpr_done
    cmpb $10, %al
    jne .Lpr_wait
    push %rax
    mov $13, %al
    mov $0x3F8, %dx
    outb %al, %dx
    pop %rax
.Lpr_wait:
    mov $0x3FD, %dx
    inb %dx, %al
    test $0x20, %al
    jz .Lpr_wait
    movzbl (%rbx), %eax
    mov $0x3F8, %dx
    outb %al, %dx
    inc %rbx
    jmp .Lpr_loop
.Lpr_done:
    pop %rbx
    ret

/* rax = value; print 16 hex digits. Preserves rbx/r12/r13. */
adv_printhex64:
    push %rbx
    mov %rax, %rbx
    mov $60, %ecx
.Lhx_loop:
    mov %rbx, %rax
    shr %cl, %rax
    and $15, %eax
    cmp $10, %eax
    jb .Lhx_dig
    add $('a'-10), %al
    jmp .Lhx_send
.Lhx_dig:
    add $'0', %al
.Lhx_send:
    push %rax
.Lhx_wait:
    mov $0x3FD, %dx
    inb %dx, %al
    test $0x20, %al
    jz .Lhx_wait
    pop %rax
    mov $0x3F8, %dx
    outb %al, %dx
    sub $4, %ecx
    jge .Lhx_loop
    pop %rbx
    ret

    .align 16
/* Synthetic fake-signed driver bundle: static bytes only. No PE loader,
 * Authenticode/PE parser or signature-verification engine exists in this
 * prototype; these bytes exist purely to represent the scenario input. */
fake_driver_bundle:
    .ascii "MZ"
    .byte 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00
    .ascii "PE\0\0"
    .ascii "fake-signed-driver: fake_nic_drv.sys / signer=FakeVendor-Test-CA / signature=FAKE-NOT-A-REAL-30-82-01-22 "
    .ascii "(synthetic scenario bytes only; SENTINEL has no Authenticode/PE verifier)"
fake_driver_bundle_end:

adv_msg_bundle:
    .asciz "[GUEST] fake-signed driver bundle present: fake_nic_drv.sys (synthetic; NO signature-verification engine exists in HV or guest)\n"
adv_msg_blob:
    .asciz "[GUEST] driver blob: MZ/PE header + fake signature bytes in .guest (context only, not verified)\n"
adv_msg_esc:
    .asciz "[GUEST] driver init: escalation attempts VMMCALL/WRMSR(LSTAR,EFER)/CR0/CR4/code/PT/AV/.text/AI-ring\n"
adv_msg_dma:
    .asciz "[GUEST] driver init: scanning PCI for edu test device to stage a device DMA\n"
adv_msg_nodev:
    .asciz "[GUEST] driver init: edu device 1234:11e8 not found; DMA stage skipped\n"
adv_msg_found:
    .asciz "[GUEST] driver init: edu 1234:11e8 BAR0=0x"
adv_msg_nl:
    .asciz "\n"
adv_msg_prog:
    .asciz "[GUEST] driver init: guest PTE remapped GVA 0x8E0000->BAR0; edu DMA programmed src=0x0DEAD000 dst=0x40000 cnt=16 cmd=RUN|FROM_PCI; waiting >100ms PM timer\n"
adv_msg_resumed:
    .asciz "[GUEST] driver init: resumed after VMMCALL; restoring guest PTE\n"
adv_msg_fail:
    .asciz "[GUEST-FAIL] hypervisor RAM read unexpectedly succeeded\n"

/* SPTM v3 live PT-write probe, identical to guest_svm.S: 32-bit protected
 * mode with paging OFF (CR0.PG=0), writes the GUEST_PT-owned Dom0 PD page
 * 0x832000 (already 0x63) -> real NPF write under strict R-only NPT. */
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
