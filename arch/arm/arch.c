/* ARM 32-bit: UART PL011 na QEMU virt (0x09000000). */
#include "arch.h"

#define UART_DR  (*(volatile unsigned int *)0x09000000)
#define UART_FR  (*(volatile unsigned int *)0x09000018)
#define FR_TXFF  (1u << 5)
#define FR_RXFE  (1u << 4)

const char *arch_name(void) { return "arm (32-bit)"; }
void serial_init(void) { }

void serial_putc(char c) {
    while (UART_FR & FR_TXFF) { }
    UART_DR = (unsigned int)(unsigned char)c;
}

int serial_getc(void) {
    while (UART_FR & FR_RXFE) { }
    return (int)(UART_DR & 0xFF);
}

int serial_poll(void) {
    if (UART_FR & FR_RXFE) return -1;
    return (int)(UART_DR & 0xFF);
}

void arch_halt(void) {
    for (;;) __asm__ volatile("wfi");
}

void arch_reboot(void) {
    /* PSCI SYSTEM_RESET przez HVC; jak nie zadziala, halt. */
    register unsigned int r0 __asm__("r0") = 0x84000009;
    __asm__ volatile("hvc #0" :: "r"(r0) : "memory");
    arch_halt();
}
