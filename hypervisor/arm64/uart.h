#pragma once
#include <stdint.h>
void uart_putc(char c);
void uart_puts(const char *s);
void uart_print_hex(const char *label, uint64_t v);
