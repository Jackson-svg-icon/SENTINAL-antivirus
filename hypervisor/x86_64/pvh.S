/* PVH ELF note for QEMU -kernel boot (q35): QEMU's loader
 * (hw/i386/x86-common.c read_pvh_start_addr) looks for a PT_NOTE of type
 * XEN_ELFNOTE_PHYS32_ENTRY (18) and reads desc[0] as the 32-bit-mode
 * entry address. Our entry32 is exactly that (protected mode, paging off). */
    .section .note.pvh, "a", @note
    .align 4
    .long 4
    .long 8
    .long 18
    .asciz "KVM"
    .quad entry32
