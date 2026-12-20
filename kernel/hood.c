/* HOOD w shellu: raport z bootinfo od bootloadera HOOD. */
#include "arch.h"
#include "bootinfo.h"
#include "hood.h"
#include "usermode.h"

void kputs(const char *s);

struct boot_info *g_boot_info;

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void put_u64(unsigned long long v) {
    char buf[24];
    int n = 0;
    if (v == 0) { kputs("0"); return; }
    while (v) { buf[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) {
        char c[2] = { buf[--n], 0 };
        kputs(c);
    }
}

static void put_hex(unsigned int v) {
    const char *digits = "0123456789abcdef";
    char buf[11] = "0x00000000";
    for (int i = 9; i >= 2; i--) { buf[i] = digits[v & 0xf]; v >>= 4; }
    kputs(buf);
}

static int have_info(void) {
    return g_boot_info && g_boot_info->magic == BOOTINFO_MAGIC;
}

static void hood_info(void) {
    kputs("HOOD - program startowy ArmaniOS (w stylu GRUB)\n");
    if (!have_info()) {
        kputs("boot: QEMU -kernel / brak HOOD (firmware nie przekazalo danych)\n");
        kputs("dyski: brak danych z firmware (sterownik ATA: lsmod)\n");
        return;
    }
    kputs("loader: ");
    kputs(g_boot_info->loader);
    kputs("\nboot: ");
    if (g_boot_info->boot_type == BOOT_TYPE_BIOS) {
        kputs("BIOS (MBR), dysk startowy ");
        put_hex(g_boot_info->boot_drive);
    } else if (g_boot_info->boot_type == BOOT_TYPE_UEFI) {
        kputs("UEFI (BOOTX64.EFI)");
    } else {
        kputs("nieznany");
    }
    kputs("\nmapa pamieci: regionow ");
    put_u64((unsigned long long)usermode_memory_regions());
    kputs(" (bootinfo v2, szczegoly: usermode memory)");
    kputs("\nargumenty wpisu: ");
    kputs(g_boot_info->cmdline[0] ? g_boot_info->cmdline : "(brak)");
    kputs("\ntryb: live (system dziala z RAM, bez instalacji)\n");
}

static void hood_list(void) {
    if (!have_info()) {
        kputs("HOOD: brak danych z firmware (boot bez HOOD).\n");
        kputs("Dysk ATA wykrywa sterownik ata (lsmod), tylko IDENTIFY.\n");
        return;
    }
    kputs("Dyski widziane przez firmware przy starcie: ");
    put_u64(g_boot_info->disk_count);
    kputs("\n");
    for (unsigned int i = 0; i < g_boot_info->disk_count &&
                            i < BOOTINFO_MAX_DISKS; i++) {
        struct boot_disk *d = &g_boot_info->disks[i];
        kputs("  dysk ");
        put_u64(i);
        if (g_boot_info->boot_type == BOOT_TYPE_BIOS) {
            kputs(" (BIOS ");
            put_hex(d->kind);
            kputs(")");
        } else {
            kputs(" (UEFI BlockIo)");
        }
        kputs(": ");
        put_u64(d->blocks);
        kputs(" blokow x ");
        put_u64(d->block_size);
        kputs(" B = ");
        put_u64((d->blocks * d->block_size) / (1024 * 1024));
        kputs(" MiB\n");
    }
    kputs("Uwaga: to dane z firmware. Sterownik ata wykrywa dysk\n");
    kputs("ATA (IDENTIFY, lsmod); NVMe/SATA i filesystemu brak.\n");
}

static void hood_entries(void) {
    kputs("Wpisy menu HOOD:\n");
    kputs("  1. ArmaniOS Live (domyslny, timeout 5 s)\n");
    kputs("  2. Informacje HOOD (dyski z firmware)\n");
    kputs("  3. Wylacz (halt)\n");
    kputs("W menu: strzalki/cyfry + Enter, 'e' edytuje argumenty wpisu.\n");
}

int hood_handle(const char *line) {
    if (streq(line, "hood") || streq(line, "hood info")) {
        hood_info();
        return 1;
    }
    if (streq(line, "hood list") || streq(line, "hood dyski")) {
        hood_list();
        return 1;
    }
    if (streq(line, "hood entries") || streq(line, "hood wpisy")) {
        hood_entries();
        return 1;
    }
    if (streq(line, "hood help")) {
        kputs("hood            - informacje o boocie (HOOD)\n");
        kputs("hood list       - dyski widziane przez firmware\n");
        kputs("hood entries    - wpisy menu startowego\n");
        return 1;
    }
    return 0;
}
