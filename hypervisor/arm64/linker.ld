OUTPUT_FORMAT(elf64-littleaarch64)
OUTPUT_ARCH(aarch64)
ENTRY(_start)

SECTIONS
{
    . = 0x40000000;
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
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = ALIGN(0x1000);
        __hv_end = .;
    }

    /* Guest payload at 0x42000000: outside the hypervisor region
       [0x40000000, 0x42000000) which stage-2 leaves UNMAPPED for the guest. */
    . = 0x42000000;
    __guest_start = .;
    .guest_payload : {
        *(.guest)
    }
    __guest_end = .;

    /* Dom1 watchdog payload at 0x44000000 (separate stage-2 domain). */
    . = 0x44000000;
    __dom1_start = .;
    .guest2_payload : {
        *(.guest2)
    }
    __dom1_end = .;
}
