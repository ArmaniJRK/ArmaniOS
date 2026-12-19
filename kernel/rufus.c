/* Rufus / ArmaniRufus: bootowalny nosnik USB (ROBIN 4.9). */
#include "rufus.h"
#include "drivers.h"
#include "fs.h"
#include "security.h"
#include "users.h"
#include "desktop.h"

typedef unsigned int u32;
typedef unsigned char u8;

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int max) {
    int i = 0; while (s[i] && i < max - 1) { d[i] = s[i]; i++; } d[i] = 0;
}
static void scat(char *d, const char *s, int max) {
    int n = slen(d); scpy(d + n, s, max - n);
}
static void num_str(char *dst, unsigned v) {
    char tmp[16]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    int i = 0; while (n) dst[i++] = tmp[--n]; dst[i] = 0;
}
static void hex_str(char *dst, unsigned v) {
    const char *h = "0123456789abcdef";
    for (int i = 0; i < 8; i++) dst[i] = h[(v >> (28 - i * 4)) & 0xF];
    dst[8] = 0;
}
static const char *token1(const char *s, char *buf, int max) {
    buf[0] = 0;
    while (*s == ' ') s++;
    int n = 0;
    while (s[n] && s[n] != ' ' && n < max - 1) { buf[n] = s[n]; n++; }
    buf[n] = 0;
    s += n;
    while (*s == ' ') s++;
    return s;
}
static int atoi_small(const char *s) {
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}

/* CRC32 (IEEE) bitowy, bez tablicy - do GPT i weryfikacji. */
static u32 crc32_update(u32 crc, const u8 *data, int len) {
    crc = ~crc;
    for (int i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (u32)(-(int)(crc & 1)));
    }
    return ~crc;
}

/* Uklad obrazu live (tools/make_images.py, jak instalator). */
#define LIVE_SECTORS 12288
#define ESP_LBA 4096
#define ESP_SECTORS 8192
#define JRK_IMAGE_MAX 65536

enum { SCHEME_MBR = 0, SCHEME_GPT = 1 };
enum { FW_BIOS = 0, FW_UEFI = 1, FW_DUAL = 2 };
enum { MODE_DD = 0, MODE_ISO = 1 };

static char image_name[48] = "armanios-live.iso";
static int image_builtin = 1;          /* obraz live z dysku zrodlowego */
static unsigned image_sectors = LIVE_SECTORS;
static u8 jrk_image[JRK_IMAGE_MAX];    /* obraz z pliku JRK (RAM) */
static int jrk_image_len;
static int target_drive = 1;           /* /dev/sdb = pendrive USB */
static int scheme = SCHEME_MBR;
static int firmware = FW_DUAL;
static int write_mode = MODE_ISO;
static char fs_name[12] = "FAT32";
static char label[24] = "ARMANIOS";
static int cluster = 4096;
static int quick_format = 1;
static int badblocks = 1;
static int progress_pct;
static int write_done;
static int verify_ok;
static u32 last_crc;

static const char *scheme_name(void) {
    return scheme == SCHEME_GPT ? "GPT" : "MBR";
}
static const char *firmware_name(void) {
    return firmware == FW_BIOS ? "BIOS" :
           firmware == FW_UEFI ? "UEFI" : "BIOS+UEFI";
}
int rufus_progress(void) { return progress_pct; }
int rufus_done(void) { return write_done; }

static void target_line(char *dst, int max) {
    struct disk_info d; drivers_disk_info_n(target_drive, &d);
    char nb[16]; dst[0] = 0;
    scat(dst, "/dev/sdb pendrive USB", max);
    if (!d.present) {
        scat(dst, " - brak mass-storage", max);
        return;
    }
    scat(dst, " ", max);
    num_str(nb, d.sectors >> 11); scat(dst, nb, max);
    scat(dst, " MiB ", max); scat(dst, d.model, max);
}

int rufus_gui_lines(char lines[][72], int max_lines) {
    int n = 0; char nb[16];
    if (n < max_lines) scpy(lines[n++],
        "Rufus (ArmaniRufus) - bootowalny nosnik USB", 72);
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Urzadzenie: ", 72);
        char tl[64]; target_line(tl, 64); scat(lines[n], tl, 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Wybor startu: ", 72);
        scat(lines[n], image_name, 72);
        scat(lines[n], image_builtin ? " [obraz ArmaniOS Live]" :
                                        " [plik JRK]", 72);
        scat(lines[n], " (rufus image <plik>)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Schemat partycji: ", 72);
        scat(lines[n], scheme_name(), 72);
        scat(lines[n], " (rufus scheme mbr|gpt)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "System docelowy: ", 72);
        scat(lines[n], firmware_name(), 72);
        scat(lines[n], " (rufus firmware bios|uefi|bios+uefi)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Tryb zapisu: ", 72);
        scat(lines[n], write_mode == MODE_DD ? "DD (surowy obraz)" :
                                               "ISO (obraz + partycje)",
             72);
        scat(lines[n], " (rufus mode dd|iso)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "System plikow: ", 72);
        scat(lines[n], fs_name, 72);
        scat(lines[n], " (rufus fs fat32|ntfs|exfat); ESP zawsze FAT",
             72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Etykieta woluminu: ", 72);
        scat(lines[n], label, 72);
        scat(lines[n], " (rufus label <nazwa>)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Rozmiar klastra: ", 72);
        num_str(nb, (unsigned)cluster); scat(lines[n], nb, 72);
        scat(lines[n], " B (rufus cluster 512..32768)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Opcje: [", 72);
        scat(lines[n], quick_format ? "x" : " ", 72);
        scat(lines[n], "] szybkie formatowanie  [", 72);
        scat(lines[n], badblocks ? "x" : " ", 72);
        scat(lines[n], "] sprawdz bledne bloki (weryfikacja)", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Postep: [", 72);
        int bars = progress_pct / 5;
        for (int i = 0; i < 20; i++) scat(lines[n], i < bars ? "#" : "-", 72);
        scat(lines[n], "] ", 72);
        num_str(nb, (unsigned)progress_pct); scat(lines[n], nb, 72);
        scat(lines[n], "%", 72);
        if (write_done) scat(lines[n], verify_ok ?
            " GOTOWE, weryfikacja OK" : " GOTOWE", 72);
        n++; }
    if (n < max_lines) scpy(lines[n++],
        "UWAGA: START kasuje CALA zawartosc pendrive'a /dev/sdb!", 72);
    if (n < max_lines) scpy(lines[n++],
        "[ START ]  sudo rufus write ZAPISZ    [ Weryfikuj ] rufus verify",
        72);
    if (n < max_lines) scpy(lines[n++],
        "W QEMU cel to drugi dysk ATA; enumeracja USB hosta: brak",
        72);
    return n;
}

static void print_gui(void) {
    char lines[16][72]; int n = rufus_gui_lines(lines, 16);
    kputs("+-- Rufus (ArmaniRufus)        [ _ ] [ [] ] [ X ] --+\n");
    for (int i = 0; i < n; i++) { kputs("  "); kputs(lines[i]); kputs("\n"); }
    kputs("'desktop' rysuje okno Rufusa na pulpicie/framebufferze\n");
}

static void print_status(void) {
    char tl[80]; target_line(tl, 80);
    kputs("Rufus (ArmaniRufus) - bootowalny nosnik USB:\n");
    kputs("  urzadzenie: "); kputs(tl); kputs("\n");
    kputs("  obraz: "); kputs(image_name);
    kputs(image_builtin ? " (ArmaniOS Live, zrodlo /dev/sda)\n"
                        : " (plik JRK w RAM)\n");
    { char nb[16]; num_str(nb, image_sectors);
      kputs("  rozmiar obrazu: "); kputs(nb);
      kputs(" sektorow ("); num_str(nb, image_sectors >> 11);
      kputs(nb); kputs(" MiB)\n"); }
    kputs("  schemat partycji: "); kputs(scheme_name()); kputs("\n");
    kputs("  system docelowy: "); kputs(firmware_name()); kputs("\n");
    kputs("  tryb zapisu: ");
    kputs(write_mode == MODE_DD ? "DD (surowy)\n" : "ISO (obraz+partycje)\n");
    kputs("  system plikow: "); kputs(fs_name);
    kputs(" (partycja ESP zawsze FAT, wymog UEFI)\n");
    kputs("  etykieta: "); kputs(label); kputs("\n");
    { char nb[16]; num_str(nb, (unsigned)cluster);
      kputs("  klaster: "); kputs(nb); kputs(" B\n"); }
    kputs("  szybkie formatowanie: ");
    kputs(quick_format ? "TAK\n" : "NIE\n");
    kputs("  sprawdzanie blednych blokow: ");
    kputs(badblocks ? "TAK (weryfikacja odczytu zwrotnego)\n" : "NIE\n");
    kputs("  UWAGA: zapis kasuje CALA zawartosc pendrive'a.\n");
    kputs("  Start: sudo rufus write ZAPISZ\n");
}

/* Sektor zrodlowy obrazu: live z dysku 0 albo plik JRK z RAM. */
static int image_read_sector(unsigned lba, u8 buf[512]) {
    if (image_builtin)
        return drivers_disk_read_sector_drive(0, lba, buf);
    for (int i = 0; i < 512; i++) {
        unsigned off = lba * 512 + (unsigned)i;
        buf[i] = off < (unsigned)jrk_image_len ? jrk_image[off] : 0;
    }
    return 1;
}

/* ---- GPT: protective MBR + naglowek + wpisy + kopia zapasowa ---- */
static void put32(u8 *p, u32 v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
static void put64(u8 *p, unsigned long long v) {
    put32(p, (u32)v); put32(p + 4, (u32)(v >> 32));
}
static u8 gpt_entries[128 * 128];
static void gpt_entry(int idx, const u8 type_guid[16], u8 uniq_seed,
                      unsigned first, unsigned last, const char *name) {
    u8 *e = gpt_entries + idx * 128;
    for (int i = 0; i < 128; i++) e[i] = 0;
    for (int i = 0; i < 16; i++) e[i] = type_guid[i];
    /* unikalny GUID: deterministyczny (ArmaniOS + numer wpisu) */
    const char *seed = "ArmaniOS-Rufus!!";
    for (int i = 0; i < 16; i++) e[16 + i] = (u8)(seed[i] + uniq_seed);
    put64(e + 32, first);
    put64(e + 40, last);
    put64(e + 48, 0);                    /* atrybuty */
    for (int i = 0; name[i] && i < 36; i++) {
        e[56 + i * 2] = (u8)name[i];     /* nazwa UTF-16LE */
        e[57 + i * 2] = 0;
    }
}
static int write_gpt(unsigned disk_sectors) {
    static const u8 esp_guid[16] = {     /* EFI System Partition */
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
        0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B };
    static const u8 linux_guid[16] = {   /* Linux filesystem */
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
        0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4 };
    for (int i = 0; i < (int)sizeof(gpt_entries); i++) gpt_entries[i] = 0;
    unsigned esp_last = ESP_LBA + ESP_SECTORS - 1;
    if (esp_last >= disk_sectors - 34) esp_last = disk_sectors - 35;
    gpt_entry(0, esp_guid, 1, ESP_LBA, esp_last, "ARMANIOS ESP");
    if (disk_sectors > LIVE_SECTORS + 34)
        gpt_entry(1, linux_guid, 2, LIVE_SECTORS,
                  disk_sectors - 34, label);
    u32 entries_crc = crc32_update(0, gpt_entries, sizeof(gpt_entries));

    /* protective MBR (bez kodu startowego: GPT = tylko UEFI) */
    static u8 buf[512];
    for (int i = 0; i < 512; i++) buf[i] = 0;
    u8 *pe = buf + 446;
    pe[1] = 0x00; pe[2] = 0x02; pe[3] = 0x00;
    pe[4] = 0xEE;                        /* typ GPT protective */
    pe[5] = 0xFE; pe[6] = 0xFF; pe[7] = 0xFF;
    put32(pe + 8, 1);
    put32(pe + 12, disk_sectors - 1);
    buf[510] = 0x55; buf[511] = 0xAA;
    if (!drivers_disk_write_sector_drive(target_drive, 0, buf)) return 0;

    /* wpisy: LBA 2..33 i kopia na koncu dysku */
    for (unsigned s = 0; s < 32; s++) {
        if (!drivers_disk_write_sector_drive(target_drive, 2 + s,
                                             gpt_entries + s * 512))
            return 0;
        if (!drivers_disk_write_sector_drive(
                target_drive, disk_sectors - 33 + s,
                gpt_entries + s * 512))
            return 0;
    }
    /* naglowki: glowny LBA 1 i zapasowy ostatni sektor */
    for (int copy = 0; copy < 2; copy++) {
        for (int i = 0; i < 512; i++) buf[i] = 0;
        const char *sig = "EFI PART";
        for (int i = 0; i < 8; i++) buf[i] = (u8)sig[i];
        put32(buf + 8, 0x00010000);      /* rewizja 1.0 */
        put32(buf + 12, 92);             /* rozmiar naglowka */
        put64(buf + 24, copy ? disk_sectors - 1 : 1);
        put64(buf + 32, copy ? 1 : disk_sectors - 1);
        put64(buf + 40, 34);             /* pierwszy uzyteczny LBA */
        put64(buf + 48, disk_sectors - 34);
        const char *seed = "ArmaniOS-Rufus!!";
        for (int i = 0; i < 16; i++) buf[56 + i] = (u8)seed[i];
        put64(buf + 72, copy ? disk_sectors - 33 : 2);
        put32(buf + 80, 128);            /* liczba wpisow */
        put32(buf + 84, 128);            /* rozmiar wpisu */
        put32(buf + 88, entries_crc);
        put32(buf + 16, crc32_update(0, buf, 92));
        if (!drivers_disk_write_sector_drive(
                target_drive, copy ? disk_sectors - 1 : 1, buf))
            return 0;
    }
    return 1;
}

/* MBR: flaga boot partycji 1 + sygnatura (uklad live bez zmian). */
static int fix_mbr(void) {
    static u8 buf[512];
    if (!drivers_disk_read_sector_drive(target_drive, 0, buf)) return 0;
    if (buf[510] != 0x55 || buf[511] != 0xAA) {
        /* obraz bez MBR (plik JRK): dopisz tablice z jedna partycja */
        for (int i = 446; i < 510; i++) buf[i] = 0;
        u8 *pe = buf + 446;
        pe[0] = 0x80; pe[1] = 0xFE; pe[2] = 0xFF; pe[3] = 0xFF;
        pe[4] = 0x83; pe[5] = 0xFE; pe[6] = 0xFF; pe[7] = 0xFF;
        put32(pe + 8, 0);
        put32(pe + 12, image_sectors);
        buf[510] = 0x55; buf[511] = 0xAA;
    } else if (firmware != FW_UEFI) {
        buf[446] = 0x80;                 /* partycja 1 bootowalna */
    }
    return drivers_disk_write_sector_drive(target_drive, 0, buf);
}

/* Etykieta woluminu ESP (BPB FAT, offset 43, 11 znakow). */
static void write_label(void) {
    if (!image_builtin) return;
    static u8 buf[512];
    if (!drivers_disk_read_sector_drive(target_drive, ESP_LBA, buf))
        return;
    for (int i = 0; i < 11; i++) {
        char c = label[i] ? label[i] : ' ';
        if (c >= 'a' && c <= 'z') c = (char)(c - 32);
        buf[43 + i] = (u8)c;
    }
    drivers_disk_write_sector_drive(target_drive, ESP_LBA, buf);
}

/* Weryfikacja: CRC32 obrazu zrodlowego vs odczyt zwrotny celu
   (dla GPT sektory 0..33 nadpisane tablica, wiec od ESP). */
static int do_verify(void) {
    static u8 buf[512];
    unsigned from = scheme == SCHEME_GPT ? ESP_LBA : 0;
    u32 src_crc = 0, dst_crc = 0;
    for (unsigned lba = from; lba < image_sectors; lba++) {
        if (!image_read_sector(lba, buf)) return 0;
        /* etykieta ESP celowo inna na nosniku: normalizuj w CRC */
        if (image_builtin && lba == ESP_LBA)
            for (int i = 0; i < 11; i++) buf[43 + i] = ' ';
        src_crc = crc32_update(src_crc, buf, 512);
        if (!drivers_disk_read_sector_drive(target_drive, lba, buf))
            return 0;
        if (image_builtin && lba == ESP_LBA)
            for (int i = 0; i < 11; i++) buf[43 + i] = ' ';
        dst_crc = crc32_update(dst_crc, buf, 512);
    }
    last_crc = dst_crc;
    if (src_crc != dst_crc) return 0;
    /* sygnatury: MBR albo naglowek GPT + ESP FAT */
    if (!drivers_disk_read_sector_drive(target_drive, 0, buf)) return 0;
    if (buf[510] != 0x55 || buf[511] != 0xAA) return 0;
    if (scheme == SCHEME_GPT) {
        if (!drivers_disk_read_sector_drive(target_drive, 1, buf))
            return 0;
        const char *sig = "EFI PART";
        for (int i = 0; i < 8; i++) if (buf[i] != (u8)sig[i]) return 0;
        u32 stored = (u32)buf[16] | ((u32)buf[17] << 8) |
                     ((u32)buf[18] << 16) | ((u32)buf[19] << 24);
        put32(buf + 16, 0);
        if (crc32_update(0, buf, 92) != stored) return 0;
    }
    if (image_builtin) {
        if (!drivers_disk_read_sector_drive(target_drive, ESP_LBA, buf))
            return 0;
        if (buf[510] != 0x55 || buf[511] != 0xAA) return 0;  /* FAT ESP */
    }
    return 1;
}

static int do_write(void) {
    struct disk_info src, dst;
    drivers_disk_info_n(0, &src);
    drivers_disk_info_n(target_drive, &dst);
    if (scheme == SCHEME_GPT && firmware == FW_BIOS) {
        kputs("rufus: schemat GPT wymaga systemu docelowego UEFI "
              "(jak w Rufusie). Zmien: rufus firmware uefi "
              "albo rufus scheme mbr\n");
        return 1;
    }
    if (!image_builtin && scheme == SCHEME_GPT) {
        kputs("rufus: GPT tylko dla obrazu ArmaniOS Live (ESP); "
              "plik JRK zapisz w schemacie MBR\n");
        return 1;
    }
    if (image_builtin && (!src.present || !src.readable)) {
        kputs("rufus: brak dysku zrodlowego live /dev/sda "
              "(obraz ArmaniOS Live niedostepny)\n");
        return 1;
    }
    if (!dst.present) {
        kputs("rufus: brak pendrive'a /dev/sdb "
              "(podlacz urzadzenie mass-storage / drugi dysk w VM)\n");
        return 1;
    }
    unsigned need = image_sectors + (scheme == SCHEME_GPT ? 34 : 0);
    if (dst.sectors < need) {
        char nb[16];
        kputs("rufus: pendrive za maly na obraz (min. ");
        num_str(nb, need >> 11); kputs(nb); kputs(" MiB)\n");
        return 1;
    }
    progress_pct = 0; write_done = 0; verify_ok = 0;
    security_event("rufus: start zapisu bootowalnego nosnika USB");
    kputs("Rufus: zapis "); kputs(image_name);
    kputs(" na /dev/sdb (pendrive USB), schemat ");
    kputs(scheme_name()); kputs(", system docelowy ");
    kputs(firmware_name()); kputs("\n");
    kputs("UWAGA: cala zawartosc pendrive'a zostanie usunieta.\n");
    static u8 buf[512];
    for (unsigned lba = 0; lba < image_sectors; lba++) {
        if (!image_read_sector(lba, buf) ||
            !drivers_disk_write_sector_drive(target_drive, lba, buf)) {
            char nb[16]; num_str(nb, lba);
            kputs("rufus: BLAD zapisu sektora "); kputs(nb); kputs("\n");
            security_event("rufus: blad zapisu sektora");
            return 1;
        }
        if (lba % 1024 == 0) {
            progress_pct = (int)(lba * 100 / image_sectors);
            char nb[16]; num_str(nb, (unsigned)progress_pct);
            kputs("  postep: "); kputs(nb); kputs("%\n");
        }
    }
    if (scheme == SCHEME_GPT) {
        if (!write_gpt(dst.sectors)) {
            kputs("rufus: BLAD zapisu tablicy GPT\n");
            return 1;
        }
        kputs("rufus: tablica GPT zapisana (protective MBR, "
              "EFI PART, wpisy ESP + kopia zapasowa)\n");
    } else {
        if (!fix_mbr()) {
            kputs("rufus: BLAD zapisu MBR\n");
            return 1;
        }
        kputs("rufus: MBR zapisany (partycja bootowalna, sygnatura "
              "55AA)\n");
    }
    write_label();
    progress_pct = 100;
    kputs("  postep: 100%\n");
    if (badblocks) {
        kputs("rufus: weryfikacja odczytu zwrotnego "
              "(sprawdzanie blednych blokow)...\n");
        verify_ok = do_verify();
        if (!verify_ok) {
            kputs("rufus: WERYFIKACJA NIEUDANA - nosnik moze byc "
                  "uszkodzony\n");
            security_event("rufus: weryfikacja nieudana");
            return 1;
        }
        char hb[16]; hex_str(hb, last_crc);
        kputs("rufus: weryfikacja OK, CRC32 obrazu na nosniku: ");
        kputs(hb); kputs("\n");
    }
    write_done = 1;
    kputs("Rufus: GOTOWE - bootowalny nosnik USB utworzony (");
    kputs(scheme_name()); kputs(", "); kputs(firmware_name());
    kputs("). Mozesz bezpiecznie odmontowac: pendrive umount\n");
    security_event("rufus: zapis nosnika zakonczony pomyslnie");
    return 1;
}

static int select_image(const char *name) {
    if (streq(name, "armanios-live.iso") ||
        streq(name, "armanios-live.img") ||
        streq(name, "live") || streq(name, "armanios")) {
        scpy(image_name, name, 48);
        image_builtin = 1;
        image_sectors = LIVE_SECTORS;
        write_done = 0; progress_pct = 0;
        kputs("rufus: obraz = "); kputs(image_name);
        kputs(" (ArmaniOS Live, BIOS HOOD + UEFI ESP)\n");
        return 1;
    }
    /* plik JRK: /mnt/jrk/<nazwa> albo pelna sciezka */
    char path[64];
    if (starts(name, "/mnt/jrk/")) scpy(path, name, 64);
    else { scpy(path, "/mnt/jrk/", 64); scat(path, name, 64); }
    int len = fs_jrk_read_bin(path, jrk_image, JRK_IMAGE_MAX);
    if (len <= 0) {
        kputs("rufus: nie znaleziono obrazu '"); kputs(name);
        kputs("' (wbudowany: armanios-live.iso; plik JRK: "
              "rufus sample tworzy przyklad)\n");
        return 1;
    }
    scpy(image_name, name, 48);
    image_builtin = 0;
    jrk_image_len = len;
    image_sectors = (unsigned)((len + 511) / 512);
    write_done = 0; progress_pct = 0;
    char nb[16]; num_str(nb, (unsigned)len);
    kputs("rufus: obraz = "); kputs(image_name);
    kputs(" (plik JRK, "); kputs(nb); kputs(" B)\n");
    return 1;
}

static int cmd_rufus(const char *args) {
    char sub[24];
    const char *rest = token1(args, sub, sizeof(sub));
    if (!args[0] || streq(sub, "gui")) {
        desktop_open_app(31);
        print_gui();
        return 1;
    }
    if (streq(sub, "status") || streq(sub, "list")) {
        print_status(); return 1;
    }
    if (streq(sub, "image") || streq(sub, "obraz") ||
        streq(sub, "select")) {
        if (!rest[0]) {
            kputs("rufus image <armanios-live.iso|plik JRK>\n");
            return 1;
        }
        char name[48]; token1(rest, name, sizeof(name));
        return select_image(name);
    }
    if (streq(sub, "sample") || streq(sub, "przyklad")) {
        static u8 img[2048];
        for (int i = 0; i < 2048; i++) img[i] = 0;
        const char *txt = "ArmaniOS Rufus - przykladowy obraz testowy";
        for (int i = 0; txt[i]; i++) img[i] = (u8)txt[i];
        img[510] = 0x55; img[511] = 0xAA;
        if (!fs_jrk_write_bin("/mnt/jrk/armanios-test.img", img, 2048)) {
            kputs("rufus sample: JRK niezamontowany (mount /mnt/jrk)\n");
            return 1;
        }
        kputs("rufus: utworzono /mnt/jrk/armanios-test.img\n");
        return select_image("armanios-test.img");
    }
    if (streq(sub, "device") || streq(sub, "urzadzenie") ||
        streq(sub, "target")) {
        if (streq(rest, "/dev/sda") || streq(rest, "sda") ||
            streq(rest, "0")) {
            kputs("rufus: /dev/sda to dysk live/zrodlo - odmowa "
                  "(cel to pendrive /dev/sdb)\n");
            security_event("rufus: odmowa zapisu na dysk live");
            return 1;
        }
        if (streq(rest, "/dev/sdb") || streq(rest, "sdb") ||
            streq(rest, "pendrive") || streq(rest, "usb") ||
            streq(rest, "1")) {
            target_drive = 1;
            char tl[80]; target_line(tl, 80);
            kputs("rufus: urzadzenie = "); kputs(tl); kputs("\n");
            return 1;
        }
        kputs("rufus device /dev/sdb (pendrive USB)\n");
        return 1;
    }
    if (streq(sub, "scheme") || streq(sub, "schemat")) {
        if (streq(rest, "mbr") || streq(rest, "MBR")) scheme = SCHEME_MBR;
        else if (streq(rest, "gpt") || streq(rest, "GPT"))
            scheme = SCHEME_GPT;
        else { kputs("rufus scheme mbr|gpt\n"); return 1; }
        kputs("rufus: schemat partycji = "); kputs(scheme_name());
        kputs("\n");
        if (scheme == SCHEME_GPT && firmware == FW_BIOS)
            kputs("rufus: uwaga - GPT wymaga UEFI: "
                  "rufus firmware uefi\n");
        return 1;
    }
    if (streq(sub, "firmware") || streq(sub, "system") ||
        streq(sub, "target-system")) {
        if (streq(rest, "bios") || streq(rest, "BIOS"))
            firmware = FW_BIOS;
        else if (streq(rest, "uefi") || streq(rest, "UEFI"))
            firmware = FW_UEFI;
        else if (streq(rest, "bios+uefi") || streq(rest, "dual") ||
                 streq(rest, "oba"))
            firmware = FW_DUAL;
        else { kputs("rufus firmware bios|uefi|bios+uefi\n"); return 1; }
        kputs("rufus: system docelowy = "); kputs(firmware_name());
        kputs("\n");
        return 1;
    }
    if (streq(sub, "mode") || streq(sub, "tryb")) {
        if (streq(rest, "dd") || streq(rest, "DD")) write_mode = MODE_DD;
        else if (streq(rest, "iso") || streq(rest, "ISO"))
            write_mode = MODE_ISO;
        else { kputs("rufus mode dd|iso\n"); return 1; }
        kputs("rufus: tryb zapisu = ");
        kputs(write_mode == MODE_DD ? "DD (surowy obraz)\n"
                                    : "ISO (obraz + tablica partycji)\n");
        return 1;
    }
    if (streq(sub, "fs") || streq(sub, "filesystem")) {
        if (streq(rest, "fat32") || streq(rest, "FAT32"))
            scpy(fs_name, "FAT32", 12);
        else if (streq(rest, "ntfs") || streq(rest, "NTFS"))
            scpy(fs_name, "NTFS", 12);
        else if (streq(rest, "exfat") || streq(rest, "exFAT"))
            scpy(fs_name, "exFAT", 12);
        else { kputs("rufus fs fat32|ntfs|exfat\n"); return 1; }
        kputs("rufus: system plikow = "); kputs(fs_name);
        kputs(" (partycja ESP zawsze FAT - wymog UEFI)\n");
        return 1;
    }
    if (streq(sub, "label") || streq(sub, "etykieta")) {
        if (!rest[0]) { kputs("rufus label <nazwa>\n"); return 1; }
        char name[24]; token1(rest, name, sizeof(name));
        scpy(label, name, 24);
        kputs("rufus: etykieta woluminu = "); kputs(label); kputs("\n");
        return 1;
    }
    if (streq(sub, "cluster") || streq(sub, "klaster")) {
        int v = atoi_small(rest);
        if (v != 512 && v != 1024 && v != 2048 && v != 4096 &&
            v != 8192 && v != 16384 && v != 32768) {
            kputs("rufus cluster 512|1024|2048|4096|8192|16384|32768\n");
            return 1;
        }
        cluster = v;
        char nb[16]; num_str(nb, (unsigned)cluster);
        kputs("rufus: rozmiar klastra = "); kputs(nb); kputs(" B\n");
        return 1;
    }
    if (streq(sub, "quick") || streq(sub, "szybkie")) {
        if (streq(rest, "on")) quick_format = 1;
        else if (streq(rest, "off")) quick_format = 0;
        else { kputs("rufus quick on|off\n"); return 1; }
        kputs("rufus: szybkie formatowanie = ");
        kputs(quick_format ? "TAK\n" : "NIE\n");
        return 1;
    }
    if (streq(sub, "badblocks") || streq(sub, "check") ||
        streq(sub, "weryfikacja")) {
        if (streq(rest, "on")) badblocks = 1;
        else if (streq(rest, "off")) badblocks = 0;
        else if (!rest[0] && streq(sub, "check")) {
            /* rufus check = sama weryfikacja nosnika */
            verify_ok = do_verify();
            kputs(verify_ok ? "rufus: weryfikacja nosnika OK\n"
                            : "rufus: weryfikacja nosnika NIEUDANA\n");
            return 1;
        } else { kputs("rufus badblocks on|off\n"); return 1; }
        kputs("rufus: sprawdzanie blednych blokow = ");
        kputs(badblocks ? "TAK\n" : "NIE\n");
        return 1;
    }
    if (streq(sub, "verify")) {
        verify_ok = do_verify();
        if (verify_ok) {
            char hb[16]; hex_str(hb, last_crc);
            kputs("rufus: weryfikacja nosnika OK, CRC32: ");
            kputs(hb); kputs("\n");
        } else kputs("rufus: weryfikacja nosnika NIEUDANA "
                     "(obraz na /dev/sdb inny niz wybrany)\n");
        return 1;
    }
    if (streq(sub, "write") || streq(sub, "start") ||
        streq(sub, "zapisz")) {
        if (!streq(rest, "ZAPISZ")) {
            print_status();
            kputs("rufus: operacja destrukcyjna - potwierdz slowem "
                  "ZAPISZ: sudo rufus write ZAPISZ\n");
            return 1;
        }
        if (users_agent_active()) {
            kputs("rufus: agent AI nie zapisuje nosnika bez "
                  "potwierdzenia czlowieka (odmowa)\n");
            security_event("rufus: odmowa zapisu przez agenta");
            return 1;
        }
        return do_write();
    }
    kputs("rufus: gui|status|image <plik>|device /dev/sdb|"
          "scheme mbr|gpt|firmware bios|uefi|bios+uefi|mode dd|iso|"
          "fs fat32|ntfs|exfat|label <nazwa>|cluster <B>|"
          "quick on|off|badblocks on|off|verify|write ZAPISZ\n");
    return 1;
}

int rufus_handle(const char *line) {
    if (streq(line, "rufus")) return cmd_rufus("");
    if (starts(line, "rufus ")) return cmd_rufus(line + 6);
    if (streq(line, "armanirufus")) return cmd_rufus("");
    if (starts(line, "armanirufus ")) return cmd_rufus(line + 11);
    return 0;
}
