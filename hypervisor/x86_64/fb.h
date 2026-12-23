#pragma once
#include <stdint.h>

/* Framebuffer + VGA text console. Initialised from the Multiboot2
 * framebuffer tag (type 8) handed over by GRUB; falls back to the legacy
 * 80x25 VGA text buffer at 0xB8000 when no tag is present. Every character
 * written through serial_putc() is mirrored here and to COM1. */
int fb_init(uint32_t mb2_magic, uint32_t mb2_info);
void fb_putc(char c);
