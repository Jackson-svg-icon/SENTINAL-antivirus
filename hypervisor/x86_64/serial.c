#include "serial.h"
#include "fb.h"

#define COM1 0x3F8
static inline void outb(uint16_t port, uint8_t v){ __asm__ volatile("outb %0,%1"::"a"(v),"Nd"(port)); }
static inline uint8_t inb(uint16_t port){ uint8_t v; __asm__ volatile("inb %1,%0":"=a"(v):"Nd"(port)); return v; }

void serial_init(void){
    outb(COM1+1, 0x80);          /* DLAB */
    outb(COM1+0, 0x01);          /* divisor 1 = 115200 */
    outb(COM1+1, 0x00);
    outb(COM1+3, 0x03);          /* 8n1, DLAB=0 */
    outb(COM1+2, 0xC7);          /* FIFO enable, clear */
    outb(COM1+4, 0x0B);          /* DTR|RTS|OUT2 */
}
void serial_putc(char c){
    if (c=='\n') serial_putc('\r');
    while(!(inb(COM1+5) & 0x20)) {}
    outb(COM1+0, (uint8_t)c);
    fb_putc(c);
}
void serial_puts(const char *s){ while(*s) serial_putc(*s++); }
void serial_print_hex(const char *label, uint64_t v){
    serial_puts(label); serial_puts("0x");
    char buf[17]; int i=16; buf[16]=0;
    if(!v){ serial_puts("0"); return; }
    while(v && i>0){ int d=v&0xf; buf[--i]=(d<10)?('0'+d):('a'+d-10); v>>=4; }
    serial_puts(&buf[i]);
}
void serial_print_dec(const char *label, uint64_t v){
    serial_puts(label);
    char buf[24]; int i=23; buf[23]=0;
    if(!v){ serial_putc('0'); serial_puts("\n"); return; }
    while(v && i>0){ buf[--i]='0'+(v%10); v/=10; }
    serial_puts(&buf[i]); serial_puts("\n");
}
