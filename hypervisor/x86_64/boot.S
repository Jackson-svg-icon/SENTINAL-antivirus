/* Multiboot2 header + 32-bit entry -> identity page tables -> Long Mode -> kmain (64-bit). */
    .section .text.boot, "ax"
    .code32

    /* Multiboot2 header (must be in first 32 KiB, 8-byte aligned). */
    .align 8
mb2_header:
    .long 0xE85250D6          /* magic */
    .long 0                   /* architecture: i386 */
    .long mb2_header_end - mb2_header
    .long -(0xE85250D6 + 0 + (mb2_header_end - mb2_header))
    .word 0                   /* end tag */
    .word 0
    .long 8
mb2_header_end:

    .align 4
    .global entry32
entry32:
    cli
    cld
    movl $boot_stack_top, %esp
    andl $-16, %esp

    /* Enable A20 via fast port 0x92. */
    inb $0x92, %al
    orb $2, %al
    outb %al, $0x92

    /* Zero boot page tables (4 KiB each): pml4, pdpt, pd. */
    movl $boot_pml4, %edi
    movl $0, %eax
    movl $(4096*3/4), %ecx
    rep stosl

    /* PML4[0] -> PDPT; PDPT[0] -> PD covering 0..1 GiB with 2 MiB pages. */
    movl $boot_pdpt, %eax
    orl $0x3, %eax
    movl %eax, boot_pml4
    movl $boot_pd, %eax
    orl $0x3, %eax
    movl %eax, boot_pdpt
    xorl %eax, %eax          /* phys 0 */
    movl $boot_pd, %edi
    movl $512, %ecx
1:  movl %eax, %edx
    orl $0x83, %edx          /* present | rw | ps (low dword) */
    movl %edx, (%edi)
    movl $0, 4(%edi)         /* high dword */
    addl $0x200000, %eax
    addl $8, %edi
    decl %ecx
    jnz 1b

    lgdt boot_gdt_ptr

    /* CR4.PAE = 1 */
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    /* EFER.LME = 1 */
    movl $0xC0000080, %ecx
    rdmsr
    orl $(1 << 8), %eax
    wrmsr

    /* Load our page tables BEFORE enabling paging (CR3 must point at boot_pml4). */
    movl $boot_pml4, %eax
    movl %eax, %cr3

    /* CR0: PG | WP | PE | MP | ET | NE = 0x8001002B (WP set under identity RW tables:
       harmless now, load-bearing once fine host tables mark hypervisor .text RO). */
    movl $0x8001002B, %eax
    movl %eax, %cr0

    ljmp $0x08, $kmain64

    .code64
kmain64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    movabs $boot_stack_top, %rsp
    andq $-16, %rsp
    call kmain
hang:
    cli
    hlt
    jmp hang

    /* GDT: null, 64-bit code, data, 32-bit code. */
    .align 8
boot_gdt:
    .quad 0
    .quad 0x00AF9A000000FFFF   /* code64: L=1 G=1 */
    .quad 0x00CF92000000FFFF   /* data:   D/B=1 G=1 rw */
    .quad 0x00CF9A000000FFFF   /* code32 */
boot_gdt_ptr:
    .word boot_gdt_ptr - boot_gdt - 1
    .long boot_gdt

    .section .bss
    .align 4096
    .global boot_pml4
boot_pml4: .skip 4096
    .global boot_pdpt
boot_pdpt: .skip 4096
    .global boot_pd
boot_pd:   .skip 4096
    .align 16
boot_stack: .skip 65536
boot_stack_top:
