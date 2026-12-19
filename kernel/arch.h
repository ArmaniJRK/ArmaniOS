#ifndef ARCH_H
#define ARCH_H

/* Interfejs warstwy architektury. Kazda arch (x86_64/arm/arm64)
   implementuje te funkcje w swoim katalogu arch/<nazwa>/. */

const char *arch_name(void);   /* np. "x86_64", "arm", "arm64" */
void serial_init(void);
void serial_putc(char c);
int serial_getc(void);         /* blokujaco, zwraca znak */
int serial_poll(void);         /* nieblokujaco: -1 brak, inaczej znak */
void arch_halt(void);          /* zatrzymanie CPU, nie wraca */
void arch_reboot(void);        /* reset maszyny, nie wraca */

#endif
