/* VMX instruction wrappers + VM-exit entry stub.
 *
 * Encodings (Intel SDM):
 *   VMWRITE r/m64, r64   ; AT&T: vmwrite %value, %field
 *   VMREAD  r/m64, r64   ; AT&T: vmread  %field via memory/reg juggling below
 *   VMCLEAR/VMPTRLD/VMXON r/m64
 * Exit stub contract: guest GPRs are pushed in order rax,rcx,rdx,rbx,rbp,rsi,rdi,
 * r8..r15; vmexit_dispatch(guest_regs*) returns 0=resume (VMRESUME), 1=stop.
 * On stop, execution unwinds via saved_host_rsp to the caller of vmx_launch().
 */
    .text

    .globl vmwrite_asm
/* int vmwrite_asm(field in rdi, value in rsi) -> CF in eax */
vmwrite_asm:
    vmwrite %rsi, %rdi
    setc %al
    movzbq %al, %rax
    ret

    .globl vmread_asm
/* int vmread_asm(field in rdi, out ptr in rsi) -> CF in eax */
vmread_asm:
    vmread %rdi, (%rsi)
    setc %al
    movzbq %al, %rax
    ret

    .globl vmclear_asm
vmclear_asm:
    vmclear (%rdi)
    setc %al
    movzbq %al, %rax
    ret

    .globl vmptrld_asm
vmptrld_asm:
    vmptrld (%rdi)
    setc %al
    movzbq %al, %rax
    ret

    .globl vmxon_asm
vmxon_asm:
    vmxon (%rdi)
    setc %al
    movzbq %al, %rax
    ret

    .data
    .globl vmx_entry_failed
vmx_entry_failed: .byte 0
    .globl ctrr_pf_armed, ctrr_pf_hit
ctrr_pf_armed: .byte 0
ctrr_pf_hit: .byte 0
    .align 8
saved_host_rsp: .quad 0

    .text
    /* CTRR active-.text write probe: store to a read-only host page must raise
     * #PF. host_exc_14 redirects the saved RIP to ctrr_probe_recover. The
     * caller passes the existing byte so a missed fault cannot corrupt code. */
    .globl ctrr_probe_store
ctrr_probe_store:
    movb %sil, (%rdi)
ctrr_probe_recover:
    ret

    /* ---- Host IDT diag stubs (uniform frame: [rsp]=vec,[rsp+8]=err,[rsp+16]=rip) ---- */
    .globl host_exc_6, host_exc_13, host_exc_14, host_exc_default
host_exc_6:
    push $0
    push $6
    jmp host_exc_common
host_exc_13:
    push $13
    jmp host_exc_common
host_exc_14:
    push $14
    cmpb $0, ctrr_pf_armed(%rip)
    je host_exc_14_halt
    movb $1, ctrr_pf_hit(%rip)
    movb $0, ctrr_pf_armed(%rip)
    leaq ctrr_probe_recover(%rip), %rax
    mov %rax, 16(%rsp)          /* skip the faulting store */
    add $16, %rsp               /* drop vector + error code */
    iretq
host_exc_14_halt:
    jmp host_exc_common
host_exc_default:
    push $0
    push $255
    jmp host_exc_common
host_exc_common:
    mov (%rsp), %rax
    mov 16(%rsp), %rbx
    leaq exc_banner(%rip), %rsi
    call exc_prints
    /* print vec as 2 hex digits */
    mov %rax, %rbx
    shr $4, %rbx
    and $15, %rbx
    call exc_putnib
    mov (%rsp), %rbx
    and $15, %rbx
    call exc_putnib
    leaq exc_rip_msg(%rip), %rsi
    call exc_prints
    mov 16(%rsp), %rbx
    mov $60, %ecx
.Lhexloop:
    mov %rbx, %rax
    shr %cl, %rax
    and $15, %rax
    push %rbx
    push %rcx
    mov %rax, %rbx
    call exc_putnib
    pop %rcx
    pop %rbx
    sub $4, %ecx
    jns .Lhexloop
    leaq exc_nl(%rip), %rsi
    call exc_prints
.Lexc_halt:
    cli
    hlt
    jmp .Lexc_halt
exc_putnib: /* rbx = nibble */
    cmp $10, %rbx
    jb .Ldigit
    add $('a'-10), %bl
    jmp .Lout
.Ldigit:
    add $'0', %bl
.Lout:
    mov %bl, %al
    mov $0x3F8, %dx
    outb %al, %dx
    ret
exc_prints: /* rsi = string */
    push %rax
    push %rbx
    push %rdx
    mov %rsi, %rbx
.Lps_loop:
    movzbl (%rbx), %eax
    test %al, %al
    jz .Lps_done
    mov $0x3FD, %dx
.Lps_wait:
    inb %dx, %al
    test $0x20, %al
    jz .Lps_wait
    movzbl (%rbx), %eax
    mov $0x3F8, %dx
    outb %al, %dx
    inc %rbx
    jmp .Lps_loop
.Lps_done:
    pop %rdx
    pop %rbx
    pop %rax
    ret
exc_banner: .asciz "\nHOSTEXC vec="
exc_rip_msg: .asciz " rip="
exc_nl: .asciz "\n"

    .globl vmx_launch
/* int vmx_launch(void): 0 = guest stopped via dispatcher, 1 = entry failure */
vmx_launch:
    mov %rsp, saved_host_rsp(%rip)
    vmlaunch
    jc .Lentry_fail
    jz .Lentry_fail
    jmp .Lentry_fail            /* VMLAUNCH never returns on success path */
.Lentry_fail:
    movb $1, vmx_entry_failed(%rip)
    mov saved_host_rsp(%rip), %rsp
    mov $1, %eax
    ret

    .globl vmexit_entry
vmexit_entry:
    cli
    push %rax
    push %rcx
    push %rdx
    push %rbx
    push %rbp
    push %rsi
    push %rdi
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    sub $8, %rsp                /* 16-byte alignment for the C call */
    mov %rsp, %rdi
    add $8, %rdi                /* point at first pushed reg (r15 slot) */
    call vmexit_dispatch
    add $8, %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rdi
    pop %rsi
    pop %rbp
    pop %rbx
    pop %rdx
    pop %rcx
    pop %rax
    test %eax, %eax
    jnz .Lstop
    vmresume
    jc .Lstop
    jz .Lstop
    jmp .Lstop
.Lstop:
    mov saved_host_rsp(%rip), %rsp
    xor %eax, %eax
    ret
