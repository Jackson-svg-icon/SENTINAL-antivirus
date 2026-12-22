#pragma once
#include <stdint.h>

/* Minimal ACPI table discovery shared by the VT-d driver (DMAR) and the
 * trap-burst timing code (FADT PM timer). No AML interpreter, no OS. */

/* Locate a valid RSDP: fw_cfg "etc/acpi/rsdp" if firmware-patched, then EBDA /
 * 0xE0000..0xFFFFF, then a top-down scan of low RAM (OVMF places the patched
 * RSDP near the top of RAM). Result is cached. Returns NULL if none found. */
const uint8_t *acpi_find_rsdp(void);

/* Find a 4-character-signature ACPI table (e.g. "DMAR", "FACP") via the
 * RSDT/XSDT referenced by rsdp. Returns NULL if absent. */
const uint8_t *acpi_find_table(const uint8_t *rsdp, const char sig[4]);

/* ACPI PM timer: 24-bit counter at 3.579545 MHz, I/O port from FADT
 * PM_TMR_BLK (offset 76). Returns 0 if no FADT / no PM timer. */
uint16_t acpi_pm_timer_port(void);
uint32_t acpi_pm_timer_read(uint16_t port);
