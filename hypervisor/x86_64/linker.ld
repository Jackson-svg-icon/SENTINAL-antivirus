OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(entry32)

PHDRS
{
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    note PT_NOTE FLAGS(4);
}

SECTIONS
{
    . = 0x100000;
    __hv_start = .;

    .note.pvh : {
        KEEP(*(.note.pvh))
    } :note

    .text.boot : {
        __hv_text_start = .;
        *(.text.boot)
    } :text
    .text : {
        *(.text)
        *(.text.*)
    } :text
    .rodata : {
        *(.rodata)
        *(.rodata.*)
    } :text
    . = ALIGN(0x1000);
    __hv_rodata_end = .;

    .data : {
        *(.data)
        *(.data.*)
    } :data
    .bss : {
        __bss_start = .;
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = ALIGN(0x1000);
        __hv_end = .;
    } :data

    /* Guest payloads live in guest RAM outside the hypervisor image.
       The hypervisor region [1 MiB, 8 MiB) is deliberately unmapped in EPT. */
    . = 0x800000;
    __guest_start = .;
    .guest_payload : {
        *(.guest)
    } :data
    __guest_end = .;

    /* Dom1 watchdog payload at 0x880000 (separate EPTP domain, Milestone 3).
       guest2.S/guest2_svm.S code + the compiled-in Part 3 AI inference
       (.guest2.text / .guest2.ro: quantized weights + sigmoid LUT). */
    . = 0x880000;
    __dom1_start = .;
    .guest2_payload : {
        *(.guest2)
        *(.guest2.text)
        *(.guest2.ro)
    } :data
    __dom1_end = .;
    ASSERT(__dom1_end <= 0x890000, "Dom1 payload exceeds the 64 KiB RX window mapped in Dom1 NPT")
}
