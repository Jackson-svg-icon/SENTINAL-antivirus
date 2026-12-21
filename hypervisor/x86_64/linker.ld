OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(entry32)

SECTIONS
{
    . = 0x100000;
    __hv_start = .;

    .text.boot : {
        __hv_text_start = .;
        *(.text.boot)
    }
    .text : {
        *(.text)
        *(.text.*)
    }
    .rodata : {
        *(.rodata)
        *(.rodata.*)
    }
    . = ALIGN(0x1000);
    __hv_rodata_end = .;

    .data : {
        *(.data)
        *(.data.*)
    }
    .bss : {
        __bss_start = .;
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = ALIGN(0x1000);
        __hv_end = .;
    }

    /* Guest payload: lives in guest RAM at 8 MiB, OUTSIDE the hypervisor image.
       The hypervisor region [1 MiB, 8 MiB) is deliberately left unmapped in EPT. */
    . = 0x800000;
    __guest_start = .;
    .guest_payload : {
        *(.guest)
    }
    __guest_end = .;

    /* Dom1 watchdog payload at 0x880000 (separate EPTP domain, Milestone 3). */
    . = 0x880000;
    __dom1_start = .;
    .guest2_payload : {
        *(.guest2)
    }
    __dom1_end = .;
}
