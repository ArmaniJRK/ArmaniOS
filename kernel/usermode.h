#ifndef USERMODE_H
#define USERMODE_H

/* Userspace x86_64 (kernel ROBIN 6.7, hardening 7.1): mapa pamieci fizycznej
   (BIOS E820 / UEFI GetMemoryMap / Multiboot mmap), bitmapowy
   alokator stron 4 KiB ponizej 4 GiB, IDT wyjatkow CPU 0-31,
   GDT z deskryptorami user code/data i TSS, wejscie do ring 3
   (iretq), bramka syscall int 0x80 (read/write/exit, kopiowanie
   SMAP-aware) oraz loader statycznych ELF64 ET_EXEC z osobna
   przestrzenia adresowa procesu (wlasne PML4/PDPT/PD/PT,
   strony user z NX/W^X wg flag segmentow). Wyjatek z ring 3
   konczy proces i wraca do kernela zamiast zatrzymywac system.
   Ograniczenia: jeden proces naraz, bez schedulera, VFS loadera,
   PIE/dynamic linking i pelnego syscall ABI; aplikacje GUI
   nadal sa w kernelu. ARM/ARM64: raport braku (serial). */

void kputs(const char *s);

/* Boot (x86_64): mapa pamieci, alokator stron, IDT/GDT/TSS,
   self-testy translacji stron. Wolane wczesnie w kernel_main,
   po serial_init, przed sterownikami. */
void usermode_init(void);

/* Komendy: usermode status|memory|test|run [plik.elf],
   elf status|test|run [plik.elf] (alias).
   Zwraca 1, jesli linia byla jedna z nich. */
int usermode_handle(const char *line);

/* Statystyki pamieci fizycznej do /proc/meminfo (KiB).
   Na architekturach bez alokatora zwraca 0/0. */
void usermode_mem_stats(unsigned long long *total_kib,
                        unsigned long long *free_kib);
int usermode_memory_regions(void);   /* liczba regionow mapy, 0 = brak */
int usermode_ring3_ready(void);      /* 1 = IDT/GDT/TSS/alokator gotowe */
/* Weryfikacja jednolitych tablic stron kernela W^X/NX (7.1):
   kod RO+X, rodata RO+NX, reszta RW+NX supervisor. 0 na ARM. */
int usermode_wx_verify(void);
/* Statystyki filtra syscalli procesu ring 3 (dozwolone/odrzucone). */
void usermode_syscall_stats(unsigned long long *allowed,
                            unsigned long long *denied);

/* Uruchom statyczny ELF64 w ring 3 z kanalem I/O (ROBIN 6.7):
   proces czyta input przez syscall read=0 (fd 0), a jego write=1
   (fd 1/2) trafia do bufora output zamiast na konsole. Uzywane
   przez runtime przegladarki (user/browser_runtime.c). Zwraca kod
   exit procesu, -(128+wektor) po wyjatku, -1 przy bledzie loadera
   i -2, gdy ring 3 niedostepny (ARM/ARM64). */
int usermode_run_elf_io(const unsigned char *elf, int elf_len,
                        const char *name,
                        const char *input, int input_len,
                        char *output, int output_cap,
                        int *output_len);

#endif
