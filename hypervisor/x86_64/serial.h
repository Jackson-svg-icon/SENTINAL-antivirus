#pragma once
#include <stdint.h>
void serial_init(void);
void serial_putc(char c);
void serial_puts(const char *s);
void serial_print_hex(const char *label, uint64_t v);
void serial_print_dec(const char *label, uint64_t v);
