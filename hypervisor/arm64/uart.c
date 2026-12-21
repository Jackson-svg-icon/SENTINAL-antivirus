#include "uart.h"

/* PL011 UART at 0x09000000 (QEMU virt). DR=+0x00, FR=+0x18 (TXFF bit5). */
#define UART_BASE 0x09000000ULL
static volatile uint32_t *const uart_dr = (volatile uint32_t *)(UART_BASE + 0x00);
static volatile uint32_t *const uart_fr = (volatile uint32_t *)(UART_BASE + 0x18);

void uart_putc(char c)
{
    if (c == '\n') uart_putc('\r');
    while (*uart_fr & (1u << 5)) { /* TXFF */ }
    *uart_dr = (uint32_t)(uint8_t)c;
}
void uart_puts(const char *s) { while (*s) uart_putc(*s++); }
void uart_print_hex(const char *label, uint64_t v)
{
    uart_puts(label); uart_puts("0x");
    char buf[17]; int i = 16; buf[16] = 0;
    if (!v) { uart_puts("0"); return; }
    while (v && i > 0) { int d = v & 0xf; buf[--i] = d < 10 ? ('0' + d) : ('a' + d - 10); v >>= 4; }
    uart_puts(&buf[i]);
}
