OUTPUT_FORMAT(elf64-littleaarch64)
OUTPUT_ARCH(aarch64)
ENTRY(_start)

SECTIONS
{
    . = 0x40000000;
    __hv_start = .;

    . = ALIGN(0x1000);
    .text.boot : {
        __ctrr_core_start = .;
        __hv_text_start = .;
        *(.text.boot)
    }
    .text : {
        *(.text)
        *(.text.*)
    }
    __ctrr_core_end = .;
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
    __ctrr_dom1_start = .;
    .guest2_payload : {
        *(.guest2)
    }
    /* Keep .guest2_text contiguous with the payload so the CTRR policy range
       stays inside one file-backed PT_LOAD segment (no empty-section gap). */
    .guest2_text : {
        *(.guest2.text)
    }
    __ctrr_dom1_end = .;
    .guest2_ro : {
        *(.guest2.ro)
    }
    __dom1_end = .;
    ASSERT(__ctrr_dom1_end <= 0x44100000, "Dom1 CTRR .text exceeds mapped RX window")
}
