/* x86_64: serial COM1 (0x3F8), halt, reset przez port 0xCF9. */
#include "arch.h"

#define COM1 0x3F8

static inline void outb(unsigned short port, unsigned char v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}
static inline unsigned char inb(unsigned short port) {
    unsigned char v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

const char *arch_name(void) { return "x86_64"; }

void serial_init(void) {
    outb(COM1 + 1, 0x00);  /* przerwania off */
    outb(COM1 + 3, 0x80);  /* DLAB */
    outb(COM1 + 0, 0x01);  /* 115200 */
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x03);  /* 8N1 */
    outb(COM1 + 2, 0xC7);  /* FIFO */
    outb(COM1 + 4, 0x0B);
}

void serial_putc(char c) {
    while ((inb(COM1 + 5) & 0x20) == 0) { }
    outb(COM1, (unsigned char)c);
}

int serial_getc(void) {
    while ((inb(COM1 + 5) & 0x01) == 0) { }
    return inb(COM1);
}

int serial_poll(void) {
    if ((inb(COM1 + 5) & 0x01) == 0) return -1;
    return inb(COM1);
}

void arch_halt(void) {
    for (;;) __asm__ volatile("cli; hlt");
}

void arch_reboot(void) {
    outb(0xCF9, 0x0E);  /* reset control register */
    arch_halt();
}
