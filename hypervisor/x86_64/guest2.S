/* Dom1 watchdog payload (x86, guest Ring 0, own EPTP domain).
 * Polls shared trap ring at GPA 0x870000 (head@+0, tail@+4, slots@+8, 40-byte
 * records: type(u32),reason(u32),gpa(u64),rip(u64),aux(u64),seq(u64)).
 * Prints each record to COM1, advances tail; after >=4 records VMCALLs EL2 host. */
    .section .guest2, "ax"
    .code64
    .global dom1_entry
dom1_entry:
    movabs $0x8F8000, %rsp
    mov $16, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    xor %r12, %r12                  /* seen count */
.Ld_loop:
    movabs $0x870000, %rbx          /* ring base */
    mov (%rbx), %eax                /* head */
    mov 4(%rbx), %ecx               /* tail */
    cmp %ecx, %eax
    je .Ld_loop
    /* slot = ring + 8 + tail*40 */
    mov %ecx, %eax
    imul $40, %rax
    lea 8(%rbx,%rax,1), %rsi
    mov (%rsi), %r13                /* type (u64 read covers type+reason low) */
    mov 4(%rsi), %r14d              /* reason */
    mov 8(%rsi), %r15               /* gpa */
    mov 32(%rsi), %r8               /* seq -> save in r8 (printhex64 preserves?) */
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
    movabs $0x870000, %rbx
    mov 4(%rbx), %ecx
    inc %ecx
    cmp $64, %ecx
    jne .Ld_adv
    xor %ecx, %ecx
.Ld_adv:
    mov %ecx, 4(%rbx)
    inc %r12
    cmp $4, %r12
    jb .Ld_loop
    lea .Ld_done(%rip), %rsi
    call .Ld_prints
    mov $0xDEAD, %eax
    vmcall
.Ld_hang:
    cli
    hlt
    jmp .Ld_hang

/* rsi = string; clobbers rax,rdx,rsi */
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

.Ld_msg:  .asciz "[DOM1] trap type=0x"
.Ld_msg2: .asciz " reason=0x"
.Ld_msg3: .asciz " gpa=0x"
.Ld_msg4: .asciz " seq=0x"
.Ld_nl:   .asciz "\n"
.Ld_done: .asciz "[DOM1] watchdog consumed all traps, signalling host\n"
