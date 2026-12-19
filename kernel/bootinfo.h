#ifndef BOOTINFO_H
#define BOOTINFO_H

/* Informacje przekazywane kernelowi przez bootloader HOOD
   (BIOS stage2 albo aplikacja UEFI). Przy boocie QEMU -kernel
   oraz na ARM/ARM64 wskaznik jest NULL / magic sie nie zgadza
   i kernel uczciwie raportuje brak danych z firmware. */

#define BOOTINFO_MAGIC 0x484f4f44u /* 'HOOD' */

#define BOOT_TYPE_QEMU_KERNEL 0
#define BOOT_TYPE_BIOS        1
#define BOOT_TYPE_UEFI        2

#define BOOTINFO_MAX_DISKS 8

struct boot_disk {
    unsigned long long blocks;    /* liczba blokow/sektorow */
    unsigned int block_size;      /* rozmiar bloku w bajtach */
    unsigned int kind;            /* BIOS: numer napedu; UEFI: 0=BlockIo */
};

struct boot_info {
    unsigned int magic;           /* BOOTINFO_MAGIC */
    unsigned int version;         /* 1 */
    unsigned int boot_type;       /* BOOT_TYPE_* */
    unsigned int boot_drive;      /* BIOS: DL; UEFI: 0 */
    unsigned int disk_count;
    unsigned int reserved;
    struct boot_disk disks[BOOTINFO_MAX_DISKS];
    char loader[24];              /* np. "HOOD BIOS", "HOOD UEFI" */
    char cmdline[64];             /* argumenty wpisu (edycja 'e' w menu) */
};

/* Ustawiane przez arch/x86_64/boot.S z rejestru (EBX/RDI). */
extern struct boot_info *g_boot_info;

#endif
