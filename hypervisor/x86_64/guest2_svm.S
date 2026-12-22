/* Dom1 watchdog payload (SVM variant): poll ring at GPA 0x870000, print
 * records to COM1. For DEVICE_PROBE records (type 4) apply the deterministic
 * device policy (allow base class 0x06 bridge / 0x03 display / 0x01 mass
 * storage, quarantine everything else) and write a verdict entry at
 * 0x870C00+8+idx*16. The hypervisor launches Dom1 only after Dom0 has ended,
 * so the ring is finite: drain it until head == tail while accumulating
 * Part 3 telemetry features on the stack:
 *       [rsp+0]  npf_read_faults      (type 1, aux bit1 clear)
 *       [rsp+4]  npf_write_faults     (type 1, aux bit1 set)
 *       [rsp+8]  lstar_msr_writes     (type 2, gpa == 0xC0000082, aux == 1)
 *       [rsp+12] dma_faults           (type 5)
 *       [rsp+16] device_class_mismatch(number of quarantined probes)
 *       [rsp+20] burst_rate_us        (telemetry_area at 0x870E04)
 *   - call the compiled-in integer model (watchdog_ai_score /
 *     watchdog_ai_logit_q12, linked into .guest2.text) and print the score
 *   - set verdict_area.done and VMMCALL(0xDEAD)
 * The AI score is advisory only: the deterministic device policy above and
 * the hypervisor's SPTM/VT-d enforcement remain authoritative. */
    .section .guest2, "ax"
    .code64
    .global dom1_entry
dom1_entry:
    movabs $0x8F8000, %rsp
    mov $16, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    sub $64, %rsp                   /* feature frame for the C model */
    movq $0, 0(%rsp)                /* npf_read_faults + npf_write_faults */
    movq $0, 8(%rsp)                /* lstar_msr_writes + dma_faults */
    movq $0, 16(%rsp)               /* device_class_mismatch + burst_rate_us */
    xor %r10, %r10                  /* verdict index */
.Ld_loop:
    movabs $0x870000, %rbx
    mov (%rbx), %eax
    mov 4(%rbx), %ecx
    cmp %ecx, %eax
    je .Ld_loop
    mov %ecx, %eax
    imul $40, %rax
    lea 8(%rbx,%rax,1), %rsi
    mov (%rsi), %r13
    mov 4(%rsi), %r14d
    mov 8(%rsi), %r15
    mov 24(%rsi), %r9               /* aux = exit_info_1 / class code */
    mov 32(%rsi), %r8
    lea .Ld_msg(%rip), %rsi
    call .Ld_prints
    mov %r13d, %eax
    call .Ld_printhex64
    lea .Ld_msg2(%rip), %rsi
    call .Ld_prints
    mov %r14, %rax
    call .Ld_printhex64
    lea .Ld_msg3(%rip), %rsi
    call .Ld_prints
    mov %r15, %rax
    call .Ld_printhex64
    lea .Ld_msg4(%rip), %rsi
    call .Ld_prints
    mov %r8, %rax
    call .Ld_printhex64
    lea .Ld_nl(%rip), %rsi
    call .Ld_prints

    /* ---- feature accumulation (deterministic telemetry counters) ---- */
    cmp $1, %r13d                   /* NPF violation */
    je .Ld_feat_npf
    cmp $2, %r13d                   /* MSR intercept */
    je .Ld_feat_msr
    cmp $5, %r13d                   /* VT-d DMA fault */
    je .Ld_feat_dma
    jmp .Ld_feat_done
.Ld_feat_npf:
    test $2, %r9d                   /* exit_info_1 bit1 = write */
    jnz .Ld_feat_npf_w
    incl 0(%rsp)
    jmp .Ld_feat_done
.Ld_feat_npf_w:
    incl 4(%rsp)
    jmp .Ld_feat_done
.Ld_feat_msr:
    movabs $0xC0000082, %rax        /* IA32_LSTAR */
    cmp %rax, %r15
    jne .Ld_feat_done
    cmp $1, %r9d                    /* is_write */
    jne .Ld_feat_done
    incl 8(%rsp)
    jmp .Ld_feat_done
.Ld_feat_dma:
    incl 12(%rsp)
.Ld_feat_done:

    movabs $0x870000, %rbx
    mov 4(%rbx), %ecx
    inc %ecx
    cmp $64, %ecx
    jne .Ld_adv
    xor %ecx, %ecx
.Ld_adv:
    mov %ecx, 4(%rbx)
    cmp $4, %r13d                   /* RING_TYPE_DEVICE_PROBE? */
    je .Ld_verdict
.Ld_next:
    mov 0(%rbx), %eax               /* ring head */
    mov 4(%rbx), %ecx               /* ring tail */
    cmp %ecx, %eax
    jne .Ld_loop
    jmp .Ld_finish

.Ld_finish:
    /* ---- ring drained: publish verdicts + run the AI score ---- */
    movabs $0x870000, %rbx
    mov 0xE04(%rbx), %eax           /* telemetry_area.burst_rate_us */
    mov %eax, 20(%rsp)
    movl $1, 0xC04(%rbx)            /* verdict_area.done = 1 */
    lea .Ld_done(%rip), %rsi
    call .Ld_prints

    lea .Ld_ai_feat(%rip), %rsi
    call .Ld_prints
    mov 0(%rsp), %eax
    call .Ld_printhex64
    lea .Ld_ai_f2(%rip), %rsi
    call .Ld_prints
    mov 4(%rsp), %eax
    call .Ld_printhex64
    lea .Ld_ai_f3(%rip), %rsi
    call .Ld_prints
    mov 8(%rsp), %eax
    call .Ld_printhex64
    lea .Ld_ai_f4(%rip), %rsi
    call .Ld_prints
    mov 12(%rsp), %eax
    call .Ld_printhex64
    lea .Ld_ai_f5(%rip), %rsi
    call .Ld_prints
    mov 16(%rsp), %eax
    call .Ld_printhex64
    lea .Ld_ai_f6(%rip), %rsi
    call .Ld_prints
    mov 20(%rsp), %eax
    call .Ld_printhex64
    lea .Ld_nl(%rip), %rsi
    call .Ld_prints

    mov %rsp, %rdi                  /* &features on the Dom1 stack */
    call watchdog_ai_logit_q12
    mov %eax, %r14d                 /* logit_q12 (callee-saved r14) */
    mov %rsp, %rdi
    call watchdog_ai_score
    mov %eax, %r13d                 /* score 0..1000 (callee-saved r13) */

    lea .Ld_ai_score(%rip), %rsi
    call .Ld_prints
    mov %r13, %rax
    call .Ld_printdec
    lea .Ld_ai_logit(%rip), %rsi
    call .Ld_prints
    mov %r14, %rax
    call .Ld_printhex64
    lea .Ld_ai_note(%rip), %rsi
    call .Ld_prints

    mov $0xDEAD, %eax
    .byte 0x0f, 0x01, 0xd9          /* vmmcall */
.Ld_hang:
    cli
    hlt
    jmp .Ld_hang

/* Device verdict: r15 = bdf, r9 = class code, r10 = verdict index. */
.Ld_verdict:
    mov %r9, %rax
    shr $24, %rax
    and $0xFF, %eax                 /* base class = class_code[31:24] */
    xor %r11d, %r11d                /* action = VERDICT_QUARANTINE (0) */
    cmp $0x06, %eax                 /* bridge */
    je .Ld_allow
    cmp $0x03, %eax                 /* display */
    je .Ld_allow
    cmp $0x01, %eax                 /* mass storage */
    je .Ld_allow
    incl 16(%rsp)                   /* device_class_mismatch++ (quarantined) */
    jmp .Ld_store
.Ld_allow:
    mov $1, %r11d                   /* VERDICT_ALLOW */
.Ld_store:
    movabs $0x870C00, %rbx          /* verdict area in shared ring page */
    mov %r10d, %eax
    shl $4, %rax
    lea 8(%rbx,%rax,1), %rsi
    mov %r15d, (%rsi)               /* bdf */
    mov %r11d, 4(%rsi)              /* action */
    xor %eax, %eax
    cmp $1, %r11d
    jne .Ld_did
    lea 0x10(%r10), %eax            /* did = 0x10 + idx (allow only) */
.Ld_did:
    mov %eax, 8(%rsi)               /* did */
    mov %r9d, 12(%rsi)              /* class_code */
    inc %r10d
    mov %r10d, (%rbx)               /* verdict_area.count */
    lea .Ld_vmsg(%rip), %rsi
    call .Ld_prints
    mov %r15, %rax
    call .Ld_printhex64
    lea .Ld_vmsg2(%rip), %rsi
    call .Ld_prints
    mov %r9, %rax
    call .Ld_printhex64
    lea .Ld_vallow(%rip), %rsi
    cmp $1, %r11d
    je .Ld_vout
    lea .Ld_vquar(%rip), %rsi
.Ld_vout:
    call .Ld_prints
    jmp .Ld_next

/* rsi = string; clobbers rax,rdx,rsi; preserves rbx and callee-saved regs */
.Ld_prints:
    push %rbx
    mov %rsi, %rbx
.Ld_p_loop:
    movzbl (%rbx), %eax
    test %al, %al
    jz .Ld_p_done
    cmpb $10, %al
    jne .Ld_p_wait
    push %rax
    mov $13, %al
    mov $0x3F8, %dx
    outb %al, %dx
    pop %rax
.Ld_p_wait:
    mov $0x3FD, %dx
    inb %dx, %al
    test $0x20, %al
    jz .Ld_p_wait
    movzbl (%rbx), %eax
    mov $0x3F8, %dx
    outb %al, %dx
    inc %rbx
    jmp .Ld_p_loop
.Ld_p_done:
    pop %rbx
    ret

/* rax = value; prints 16 hex nibbles (full 64-bit). Clobbers rax,rdx,rcx. */
.Ld_printhex64:
    mov $60, %ecx
.Ld_h_loop:
    mov %rax, %rdx
    shr %cl, %rdx
    and $15, %rdx
    cmp $10, %rdx
    jb .Ld_h_digit
    add $('a'-10), %dl
    jmp .Ld_h_out
.Ld_h_digit:
    add $'0', %dl
.Ld_h_out:
    push %rax
    push %rcx
    mov %dl, %al
    mov $0x3F8, %dx
    outb %al, %dx
    pop %rcx
    pop %rax
    sub $4, %ecx
    cmp $0, %ecx
    jge .Ld_h_loop
    ret

/* rax = unsigned value; prints decimal without leading zeros.
   Preserves rbx/rsi/rcx/rdx (callee-saved style for our asm helpers). */
.Ld_printdec:
    push %rbx
    push %rcx
    push %rdx
    push %rsi
    sub $32, %rsp
    lea 31(%rsp), %rsi
    movb $0, (%rsi)
    mov $10, %rcx
.Ld_dec_loop:
    xor %rdx, %rdx
    div %rcx
    add $'0', %dl
    dec %rsi
    mov %dl, (%rsi)
    test %rax, %rax
    jnz .Ld_dec_loop
.Ld_dec_out:
    movzbl (%rsi), %eax
    test %al, %al
    jz .Ld_dec_done
    push %rax
.Ld_dec_wait:
    mov $0x3FD, %dx
    inb %dx, %al
    test $0x20, %al
    jz .Ld_dec_wait
    pop %rax
    mov $0x3F8, %dx
    outb %al, %dx
    inc %rsi
    jmp .Ld_dec_out
.Ld_dec_done:
    add $32, %rsp
    pop %rsi
    pop %rdx
    pop %rcx
    pop %rbx
    ret

.Ld_msg:  .asciz "[DOM1] trap type=0x"
.Ld_msg2: .asciz " reason=0x"
.Ld_msg3: .asciz " gpa=0x"
.Ld_msg4: .asciz " seq=0x"
.Ld_nl:   .asciz "\n"
.Ld_vmsg: .asciz "[DOM1] verdict bdf=0x"
.Ld_vmsg2:.asciz " class=0x"
.Ld_vallow:.asciz " -> allow\n"
.Ld_vquar: .asciz " -> quarantine\n"
.Ld_done: .asciz "[DOM1] watchdog consumed all traps, signalling host\n"
.Ld_ai_feat: .asciz "[DOM1] AI features npf_read=0x"
.Ld_ai_f2:   .asciz " npf_write=0x"
.Ld_ai_f3:   .asciz " lstar_wr=0x"
.Ld_ai_f4:   .asciz " dma_f=0x"
.Ld_ai_f5:   .asciz " class_mm=0x"
.Ld_ai_f6:   .asciz " burst_us=0x"
.Ld_ai_score:.asciz "[DOM1] AI anomaly score="
.Ld_ai_logit:.asciz "/1000 logit_q12=0x"
.Ld_ai_note: .asciz " (advisory; deterministic policy + SPTM/VT-d authoritative)\n"
