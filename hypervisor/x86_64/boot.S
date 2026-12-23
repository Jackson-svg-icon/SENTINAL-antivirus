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
    /* Multiboot2 hands the boot-information pointer in EBX (magic in EAX).
       Preserve both before any register is reused; kmain parses the
       framebuffer tag for the GOP console. */
    movl %eax, mb2_magic
    movl %ebx, mb2_info_ptr
    cli
    cld
    movl $boot_stack_top, %esp
    andl $-16, %esp

    /* Enable A20 via fast port 0x92. */
    inb $0x92, %al
    orb $2, %al
    outb %al, $0x92

    /* Zero boot page tables: pml4, pdpt, 4x pd (covers 0..4 GiB identity so
       the GOP framebuffer MMIO BAR is reachable during early fb_init). */
    movl $boot_pml4, %edi
    movl $0, %eax
    movl $(4096*6/4), %ecx
    rep stosl

    /* PML4[0] -> PDPT; PDPT[0..3] -> PD0..PD3 covering 0..4 GiB with 2 MiB pages. */
    movl $boot_pdpt, %eax
    orl $0x3, %eax
    movl %eax, boot_pml4
    movl $boot_pd, %esi
    xorl %ecx, %ecx
1:
    movl %esi, %eax
    orl $0x3, %eax
    movl %eax, boot_pdpt(,%ecx,8)
    movl $0, boot_pdpt+4(,%ecx,8)
    addl $4096, %esi
    incl %ecx
    cmpl $4, %ecx
    jb 1b

    xorl %eax, %eax          /* phys 0 */
    movl $boot_pd, %edi
    movl $2048, %ecx
2:  movl %eax, %edx
    orl $0x83, %edx          /* present | rw | ps (low dword) */
    movl %edx, (%edi)
    movl $0, 4(%edi)         /* high dword */
    addl $0x200000, %eax
    addl $8, %edi
    decl %ecx
    jnz 2b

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

    /* GDT lives in .rodata (NOT in the CTRR-hashed .text range): the CPU sets
       the Accessed bit in the loaded data-segment descriptor, which would
       otherwise mutate the hashed core image at runtime. */
    .section .rodata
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
    .align 4
    .global mb2_magic
mb2_magic: .skip 4
    .global mb2_info_ptr
mb2_info_ptr: .skip 4
    .align 4096
    .global boot_pml4
boot_pml4: .skip 4096
    .global boot_pdpt
boot_pdpt: .skip 4096
    .global boot_pd
boot_pd:   .skip 4096*4
    .align 16
boot_stack: .skip 65536
boot_stack_top:
