#ifndef BOOTINFO_H
#define BOOTINFO_H

/* Informacje przekazywane kernelowi przez bootloader HOOD
   (BIOS stage2 albo aplikacja UEFI). Przy boocie QEMU -kernel
   oraz na ARM/ARM64 wskaznik jest NULL / magic sie nie zgadza
   i kernel uczciwie raportuje brak danych z firmware.
   Wersja 2 (ROBIN 6.6): mapa pamieci fizycznej ujednolicona
   z BIOS E820 i UEFI GetMemoryMap (oraz Multiboot mmap przy
   QEMU -kernel, parsowana w kernel/usermode.c). */

#define BOOTINFO_MAGIC 0x484f4f44u /* 'HOOD' */
#define BOOTINFO_VERSION 2

#define BOOT_TYPE_QEMU_KERNEL 0
#define BOOT_TYPE_BIOS        1
#define BOOT_TYPE_UEFI        2

#define BOOTINFO_MAX_DISKS 8
#define BOOTINFO_MAX_MEM_REGIONS 64

/* Typy regionow pamieci (jak E820): 1 = uzyteczna RAM. */
#define BOOT_MEM_USABLE   1
#define BOOT_MEM_RESERVED 2
#define BOOT_MEM_ACPI     3
#define BOOT_MEM_NVS      4
#define BOOT_MEM_BAD      5

struct boot_disk {
    unsigned long long blocks;    /* liczba blokow/sektorow */
    unsigned int block_size;      /* rozmiar bloku w bajtach */
    unsigned int kind;            /* BIOS: numer napedu; UEFI: 0=BlockIo */
};

struct boot_mem_region {
    unsigned long long base;
    unsigned long long length;
    unsigned int type;            /* BOOT_MEM_* */
    unsigned int attrs;           /* E820 ACPI attrs / UEFI attrs (dolne 32 bity) */
};

struct boot_info {
    unsigned int magic;           /* BOOTINFO_MAGIC */
    unsigned int version;         /* 2 */
    unsigned int boot_type;       /* BOOT_TYPE_* */
    unsigned int boot_drive;      /* BIOS: DL; UEFI: 0 */
    unsigned int disk_count;
    unsigned int reserved;
    struct boot_disk disks[BOOTINFO_MAX_DISKS];
    char loader[24];              /* np. "HOOD BIOS", "HOOD UEFI" */
    char cmdline[64];             /* argumenty wpisu (edycja 'e' w menu) */
    /* --- wersja 2: mapa pamieci (offset 240) --- */
    unsigned int mem_region_count;
    unsigned int mem_reserved;
    struct boot_mem_region mem_regions[BOOTINFO_MAX_MEM_REGIONS];
};

/* Ustawiane przez arch/x86_64/boot.S z rejestru (EBX/RDI). */
extern struct boot_info *g_boot_info;

#endif
