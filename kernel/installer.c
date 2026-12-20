/* Instalator graficzny ArmaniOS (live -> dysk). */
#include "installer.h"
#include "drivers.h"
#include "fs.h"
#include "security.h"
#include "users.h"
#include "arch.h"
#include "getit.h"
#include "locale.h"
#include "persist.h"
#include "appclass.h"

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

/* Uklad obrazu live (tools/make_images.py): MBR+stage2+kernel+ESP
   = 16384 sektory (ESP od LBA 8192, kernel >2 MiB); za nim
   instalator doklada partycje JRK. */
#define LIVE_SECTORS 16384
#define JRK_LBA LIVE_SECTORS
#define JRK_SECTORS 512

/* jezyk i uklad instalacji = wybor systemowy z locale.c
   (pl/en, te same uklady klawiatury dla obu jezykow) */
static int inst_disk = 1;            /* domyslnie drugi dysk (slave) */
static char inst_user[24] = "armani";
static int inst_pass_set;
static char inst_pass[64];  /* tylko RAM do instalacji, potem wipe */
static int inst_done;
static int inst_progress;            /* 0..100 */
static int inst_getit_update = 1;    /* aktualizowac getit po instalacji */
static int inst_pendrive;            /* cel = pendrive USB /dev/sdb */
static int inst_drivers_3rd = 0;     /* sterowniki 3rd party: wybor */
static unsigned inst_driver_mask;    /* bit i = producent i wybrany */

static void disk_line(int drive, char *dst, int max) {
    struct disk_info d; drivers_disk_info_n(drive, &d);
    char nb[16]; dst[0] = 0;
    scat(dst, drive ? (inst_pendrive ? "/dev/sdb (pendrive USB)" : "/dev/sdb") : "/dev/sda", max);
    scat(dst, drive == inst_disk ? " [wybrany] " : " ", max);
    if (!d.present) { scat(dst, "brak dysku", max); return; }
    scat(dst, d.model, max); scat(dst, ", ", max);
    num_str(nb, d.sectors >> 11); scat(dst, nb, max);
    scat(dst, " MiB (", max); scat(dst, d.kind, max); scat(dst, ")", max);
    if (drive == 0) scat(dst, " - dysk live/zrodlo", max);
}

int installer_gui_lines(char lines[][72], int max_lines) {
    int n = 0;
    if (n < max_lines) scpy(lines[n++], "Zainstaluj ArmaniOS (instalator GUI, live)", 72);
    if (n < max_lines) { scpy(lines[n], "1. Jezyk: ", 72);
        scat(lines[n], locale_language_name(), 72);
        scat(lines[n], " (", 72);
        scat(lines[n], locale_language_code(), 72);
        scat(lines[n], ")  (installer lang pl|en)", 72); n++; }
    if (n < max_lines) { scpy(lines[n], "2. Klawiatura: ", 72);
        scat(lines[n], locale_keyboard_name(), 72);
        scat(lines[n], " [", 72);
        scat(lines[n], locale_keyboard_short(), 72);
        scat(lines[n], "] (installer keyboard <uklad>)", 72); n++; }
    if (n < max_lines) scpy(lines[n++], "3. Dysk docelowy:", 72);
    for (int d = 0; d < 2 && n < max_lines; d++) {
        scpy(lines[n], "   ", 72);
        char dl[64]; disk_line(d, dl, 64); scat(lines[n], dl, 72); n++;
    }
    if (n < max_lines) scpy(lines[n++],
        "4. Partycje: ESP 4MiB (UEFI) + HOOD/kernel + JRK 256KiB", 72);
    if (n < max_lines) { scpy(lines[n], "5. Uzytkownik: ", 72);
        scat(lines[n], inst_user, 72);
        scat(lines[n], inst_pass_set ? ", haslo ustawione"
                                     : ", haslo NIE ustawione", 72); n++; }
    if (n < max_lines) { scpy(lines[n],
        "6. Aktualizowanie getit po instalacji: ", 72);
        scat(lines[n], inst_getit_update ? "TAK" : "NIE", 72);
        scat(lines[n], " (installer getit-update on|off)", 72); n++; }
    if (n < max_lines) { scpy(lines[n],
        "7. Sterowniki 3rd party: ", 72);
        scat(lines[n], inst_drivers_3rd ? "TAK" : "NIE", 72);
        scat(lines[n], " (installer drivers 3rdparty on|off)", 72); n++; }
    if (inst_drivers_3rd && n < max_lines) {
        lines[n][0] = 0;
        scat(lines[n], "   producenci: ", 72);
        for (int i = 0; i < getit_thirdparty_count(); i++) {
            scat(lines[n], (inst_driver_mask & (1u << i)) ? "[x]" : "[ ]", 72);
            scat(lines[n], getit_thirdparty_id(i), 72);
            scat(lines[n], " ", 72);
        }
        n++;
    }
    if (n < max_lines) {
        char sum[96]; drivers_hardware_summary(sum, sizeof(sum));
        scpy(lines[n], "8. Sprzet: ", 72); scat(lines[n], sum, 72); n++;
    }
    if (n < max_lines) scpy(lines[n++],
        "9. Pendrive USB: installer pendrive (cel /dev/sdb, kasuje calosc!)", 72);
    if (n < max_lines) scpy(lines[n++],
        "10. Podsumowanie: installer summary (installer hardware = raport)", 72);
    if (n < max_lines) { char nb[16]; num_str(nb, (unsigned)inst_progress);
        scpy(lines[n], "Postep: [", 72);
        int bars = inst_progress / 5;
        for (int i = 0; i < 20; i++) scat(lines[n], i < bars ? "#" : "-", 72);
        scat(lines[n], "] ", 72); scat(lines[n], nb, 72);
        scat(lines[n], "%", 72); n++; }
    if (n < max_lines) scpy(lines[n++], inst_done ?
        "Instalacja zakonczona. Opcje: reboot / dalej live" :
        "Start: sudo installer run INSTALUJ (kasuje dysk docelowy!)", 72);
    return n;
}

static void print_gui(void) {
    char lines[17][72]; int n = installer_gui_lines(lines, 17);
    kputs("+-- Zainstaluj ArmaniOS        [ _ ] [ [] ] [ X ] --+\n");
    for (int i = 0; i < n; i++) { kputs("  "); kputs(lines[i]); kputs("\n"); }
    kputs("'desktop' rysuje okno instalatora na pulpicie/framebufferze\n");
}

static void summary(void) {
    char dl[80]; disk_line(inst_disk, dl, 80);
    kputs("Podsumowanie instalacji ArmaniOS:\n");
    kputs("  jezyk: "); kputs(locale_language_name());
    kputs(" ("); kputs(locale_language_code()); kputs(", ");
    kputs(locale_language_locale()); kputs(")\n");
    kputs("  uklad klawiatury: "); kputs(locale_keyboard_name());
    kputs(" ("); kputs(locale_keyboard_code()); kputs(") [");
    kputs(locale_keyboard_short());
    kputs("] - te same uklady dla pl i en\n");
    kputs("  dysk docelowy: "); kputs(dl); kputs("\n");
    kputs("  partycje: p1 ESP FAT (UEFI), p2 HOOD+kernel (BIOS), "
          "p3 JRK (domyslny FS)\n");
    kputs("  uzytkownik: "); kputs(inst_user);
    kputs(inst_pass_set ? " (haslo ustawione)\n" : " (BRAK hasla!)\n");
    kputs("  aktualizowanie getit: ");
    kputs(inst_getit_update ? "TAK (getit update po instalacji)\n"
                            : "NIE (pominiete wg wyboru)\n");
    kputs("  sterowniki 3rd party: ");
    if (!inst_drivers_3rd) kputs("NIE\n");
    else {
        kputs("TAK\n");
        for (int i = 0; i < getit_thirdparty_count(); i++)
            if (inst_driver_mask & (1u << i)) {
                kputs("    [x] "); kputs(getit_thirdparty_name(i));
                kputs(" - zrodlo getit: ");
                kputs(getit_thirdparty_url(i)); kputs("\n");
            }
        kputs("    (indeksy apt pobiera getit update, zrodla wpisane do "
              "getit sources)\n");
    }
    {
        static char lines[40][72];
        int n = drivers_hardware_lines(lines, 40);
        kputs("  wykryty sprzet i dobrane sterowniki:\n");
        for (int i = 1; i < n; i++) { kputs("    "); kputs(lines[i]); kputs("\n"); }
    }
    if (inst_pendrive) kputs("  cel: PENDRIVE USB /dev/sdb (mass storage)\n");
    kputs("  klasyfikacja aplikacji: kernel=sterowniki/FS/stack/bezpieczenstwo, "
          "userspace=aplikacje/gry/edytory/multimedia/jezyki, "
          "hybryda=GUI+uslugi uprzywilejowane (appclass list)\n");
    kputs("  jezyki userspace: Rust Kotlin Ruby JavaScript Java Node.js HTML\n");
    kputs("  UWAGA: cala zawartosc dysku docelowego/pendrive zostanie usunieta.\n");
    kputs("  Start: sudo installer run INSTALUJ\n");
}

static int do_install(void) {
    struct disk_info src, dst;
    drivers_disk_info_n(0, &src);
    drivers_disk_info_n(inst_disk, &dst);
    if (!src.present || !src.readable) {
        kputs("installer: brak dysku zrodlowego live (ATA master)\n");
        return 1;
    }
    if (inst_disk == 0) {
        kputs("installer: dysk docelowy nie moze byc dyskiem live "
              "(/dev/sda). Wybierz /dev/sdb: installer disk 1\n");
        return 1;
    }
    if (!dst.present) {
        kputs("installer: brak dysku docelowego /dev/sdb "
              "(podlacz drugi dysk w VM)\n");
        return 1;
    }
    if (dst.sectors < LIVE_SECTORS + JRK_SECTORS) {
        kputs("installer: dysk docelowy za maly (min. 6 MiB)\n");
        return 1;
    }
    if (!inst_pass_set) {
        kputs("installer: ustaw najpierw haslo: "
              "installer password <haslo>\n");
        return 1;
    }
    drivers_rescan();   /* wykrywanie sprzetu podczas instalacji */
    if (!fs_jrk_prepare_install(inst_user, locale_language_code())) {
        kputs("installer: blad przygotowania JRK\n");
        return 1;
    }
    /* Wybor opcji zapisany w konfiguracji instalacji na JRK
       (instalacja.txt) + zrodla producentow wpisane do getit. */
    {
        static char cfg[1024];
        cfg[0] = 0;
        scat(cfg, "ArmaniOS zainstalowany z live.\nUzytkownik: ", 1024);
        scat(cfg, inst_user, 1024);
        scat(cfg, "\nJezyk: ", 1024);
        scat(cfg, locale_language_code(), 1024);
        scat(cfg, "\nUklad klawiatury: ", 1024);
        scat(cfg, locale_keyboard_code(), 1024);
        scat(cfg, "\nSystem plikow: JRK (DOS 8.3 + Unix)\n", 1024);
        scat(cfg, "getit_update=", 1024);
        scat(cfg, inst_getit_update ? "tak\n" : "nie\n", 1024);
        scat(cfg, "sterowniki_3rd_party=", 1024);
        scat(cfg, inst_drivers_3rd ? "tak\n" : "nie\n", 1024);
        if (inst_drivers_3rd)
            for (int i = 0; i < getit_thirdparty_count(); i++)
                if (inst_driver_mask & (1u << i)) {
                    scat(cfg, "zrodlo_getit ", 1024);
                    scat(cfg, getit_thirdparty_id(i), 1024);
                    scat(cfg, " ", 1024);
                    scat(cfg, getit_thirdparty_url(i), 1024);
                    scat(cfg, "\n", 1024);
                    getit_add_source(getit_thirdparty_id(i),
                                     getit_thirdparty_url(i));
                }
        fs_jrk_write("/mnt/jrk/instalacja.txt", cfg);
    }
    /* Trwalosc: konto z haslem (hash), ustawienia i agenci
       do system.cfg/agenci.cfg na partycji JRK dysku docelowego. */
    if (!persist_prepare_install(inst_user, inst_pass)) {
        kputs("installer: blad zapisu konfiguracji trwalosci\n");
        return 1;
    }
    for (int i = 0; i < (int)sizeof(inst_pass); i++) inst_pass[i] = 0;
    kputs("installer: konto+haslo (hash), jezyk/klawiatura/strefa/"
          "tapeta i agenci zapisani na JRK (trwale po reboot)\n");
    security_event("installer: start instalacji na dysk docelowy");
    kputs(inst_pendrive ? "Instalowanie ArmaniOS na pendrive USB /dev/sdb...\n" : "Instalowanie ArmaniOS na /dev/sdb...\n");
    static unsigned char buf[512];
    unsigned total = LIVE_SECTORS + JRK_SECTORS;
    for (unsigned lba = 0; lba < LIVE_SECTORS; lba++) {
        if (!drivers_disk_read_sector_drive(0, lba, buf) ||
            !drivers_disk_write_sector_drive(inst_disk, lba, buf)) {
            kputs("installer: BLAD zapisu sektora "); 
            char nb[16]; num_str(nb, lba); kputs(nb); kputs("\n");
            security_event("installer: blad zapisu sektora");
            return 1;
        }
        if (lba % 1024 == 0) {
            inst_progress = (int)(lba * 100 / total);
            char nb[16]; num_str(nb, (unsigned)inst_progress);
            kputs("  postep: "); kputs(nb); kputs("%\n");
        }
    }
    /* Partycja JRK za ESP + wpis p3 w MBR dysku docelowego. */
    for (unsigned i = 0; i < JRK_SECTORS; i++) {
        if (!fs_jrk_export_sector(i, buf) ||
            !drivers_disk_write_sector_drive(inst_disk, JRK_LBA + i, buf)) {
            kputs("installer: BLAD zapisu partycji JRK\n");
            return 1;
        }
    }
    if (!drivers_disk_read_sector_drive(inst_disk, 0, buf)) return 1;
    unsigned char *e = buf + 446 + 2 * 16;   /* wpis partycji 3 */
    for (int i = 0; i < 16; i++) e[i] = 0;
    e[1] = 0xFE; e[2] = 0xFF; e[3] = 0xFF;
    e[4] = 0x4A;                             /* typ JRK (ArmaniOS) */
    e[5] = 0xFE; e[6] = 0xFF; e[7] = 0xFF;
    e[8] = JRK_LBA & 0xFF; e[9] = (JRK_LBA >> 8) & 0xFF;
    e[10] = (JRK_LBA >> 16) & 0xFF; e[11] = (JRK_LBA >> 24) & 0xFF;
    e[12] = JRK_SECTORS & 0xFF; e[13] = (JRK_SECTORS >> 8) & 0xFF;
    e[14] = 0; e[15] = 0;
    if (!drivers_disk_write_sector_drive(inst_disk, 0, buf)) {
        kputs("installer: BLAD zapisu tablicy partycji\n");
        return 1;
    }
    /* Weryfikacja: MBR i JRK na dysku docelowym. */
    if (!drivers_disk_read_sector_drive(inst_disk, 0, buf) ||
        buf[510] != 0x55 || buf[511] != 0xAA) {
        kputs("installer: weryfikacja MBR nieudana\n");
        return 1;
    }
    if (!drivers_disk_read_sector_drive(inst_disk, JRK_LBA, buf) ||
        buf[0] != 'J' || buf[1] != 'R' || buf[2] != 'K') {
        kputs("installer: weryfikacja JRK nieudana\n");
        return 1;
    }
    inst_progress = 100; inst_done = 1;
    kputs("  postep: 100%\n");
    if (inst_getit_update) {
        kputs("getit: aktualizowanie indeksu wg wyboru instalacji\n");
        shell_execute("getit update");
    } else {
        kputs("getit: aktualizacja pominieta wg wyboru instalacji\n");
    }
    if (inst_drivers_3rd) {
        kputs("sterowniki 3rd party: zrodla producentow wpisane do "
              "getit (getit sources); indeksy apt pobiera getit update, "
              "nic nie pobrano\n");
    }
    kputs(inst_pendrive ? "Instalacja zakonczona pomyslnie na pendrive USB /dev/sdb "
                        : "Instalacja zakonczona pomyslnie na /dev/sdb ");
    kputs("(BIOS HOOD + UEFI ESP + JRK).\n");
    kputs("Opcje: 'reboot' i boot z dysku docelowego, albo dalej "
          "pracuj w live.\n");
    security_event("installer: instalacja zakonczona na /dev/sdb");
    return 1;
}

int installer_handle(const char *line) {
    if (streq(line, "installer") || streq(line, "instalator") ||
        streq(line, "install") || streq(line, "zainstaluj")) {
        print_gui(); return 1;
    }
    if (!starts(line, "installer ") && !starts(line, "instalator "))
        return 0;
    const char *a = line + (starts(line, "installer ") ? 10 : 11);
    if (starts(a, "lang ") || starts(a, "jezyk ") ||
        starts(a, "language ")) {
        const char *l = a;
        while (*l && *l != ' ') l++;
        while (*l == ' ') l++;
        if (!locale_language_set(l)) {
            kputs("installer lang: dostepne pl|en "
                  "(polski|english)\n"); return 1;
        }
        kputs("installer: jezyk = ");
        kputs(locale_language_name()); kputs(" (");
        kputs(locale_language_code());
        kputs("); uklad klawiatury [");
        kputs(locale_keyboard_short());
        kputs("] - te same uklady dla pl i en\n");
        return 1;
    }
    if (starts(a, "keyboard ") || starts(a, "klawiatura ") ||
        starts(a, "layout ")) {
        const char *l = a;
        while (*l && *l != ' ') l++;
        while (*l == ' ') l++;
        if (!locale_keyboard_set(l)) {
            kputs("installer keyboard: dostepne "
                  "pl|pl-qwertz|en-us|en-gb\n"); return 1;
        }
        kputs("installer: uklad klawiatury = ");
        kputs(locale_keyboard_name()); kputs(" (");
        kputs(locale_keyboard_code()); kputs(") [");
        kputs(locale_keyboard_short()); kputs("]\n");
        return 1;
    }
    if (streq(a, "pendrive") || streq(a, "usb") ||
        streq(a, "disk usb") || streq(a, "disk pendrive")) {
        inst_pendrive = 1; inst_disk = 1;
        char dl[80]; disk_line(1, dl, 80);
        kputs("installer: cel = pendrive USB: "); kputs(dl); kputs("\n");
        kputs("UWAGA: instalacja KASUJE CALA zawartosc pendrive'a. "
              "Start: sudo installer run INSTALUJ\n");
        return 1;
    }
    if (starts(a, "disk ")) {
        inst_disk = a[5] == '0' ? 0 : 1; inst_pendrive = 0;
        char dl[80]; disk_line(inst_disk, dl, 80);
        kputs("installer: dysk docelowy: "); kputs(dl); kputs("\n");
        return 1;
    }
    if (starts(a, "user ")) { scpy(inst_user, a + 5, 24);
        kputs("installer: uzytkownik = "); kputs(inst_user); kputs("\n");
        return 1; }
    if (starts(a, "password ")) {
        if (slen(a + 9) < 4) {
            kputs("installer: haslo za krotkie (min. 4 znaki)\n");
            return 1;
        }
        scpy(inst_pass, a + 9, sizeof(inst_pass));
        inst_pass_set = 1;   /* jawne tylko w RAM do instalacji */
        kputs("installer: haslo ustawione dla "); kputs(inst_user);
        kputs("\n"); return 1;
    }
    if (starts(a, "getit-update ") || starts(a, "getit ") ||
        starts(a, "aktualizuj-getit ")) {
        const char *v = a;
        while (*v && *v != ' ') v++;
        while (*v == ' ') v++;
        if (streq(v, "on") || streq(v, "tak") || streq(v, "yes"))
            inst_getit_update = 1;
        else if (streq(v, "off") || streq(v, "nie") || streq(v, "no"))
            inst_getit_update = 0;
        else {
            kputs("installer getit-update on|off (aktualizowanie "
                  "getit po instalacji)\n");
            return 1;
        }
        kputs("installer: aktualizowanie getit = ");
        kputs(inst_getit_update ? "TAK\n" : "NIE\n");
        return 1;
    }
    if (streq(a, "drivers") || streq(a, "drivers list")) {
        kputs("Sterowniki 3rd party (wybor podczas instalacji):\n");
        for (int i = 0; i < getit_thirdparty_count(); i++) {
            kputs((inst_driver_mask & (1u << i)) ? "  [x] " : "  [ ] ");
            kputs(getit_thirdparty_id(i));
            kputs(" - "); kputs(getit_thirdparty_name(i));
            kputs("\n      zrodlo: ");
            kputs(getit_thirdparty_url(i)); kputs("\n");
        }
        kputs("Wlacz: installer drivers 3rdparty on; pojedynczo: "
              "installer driver <producent> on|off\n");
        return 1;
    }
    if (starts(a, "drivers 3rdparty ") || starts(a, "drivers ")) {
        const char *v = a + 8;
        if (starts(v, "3rdparty ")) v += 9;
        if (streq(v, "on") || streq(v, "tak")) {
            inst_drivers_3rd = 1;
            if (!inst_driver_mask)
                inst_driver_mask =
                    (1u << getit_thirdparty_count()) - 1;
        } else if (streq(v, "off") || streq(v, "nie")) {
            inst_drivers_3rd = 0;
        } else {
            kputs("installer drivers 3rdparty on|off\n");
            return 1;
        }
        kputs("installer: sterowniki 3rd party = ");
        kputs(inst_drivers_3rd ? "TAK (AMD/Intel/NVIDIA/Broadcom/"
              "Marvell/Realtek/Qualcomm/MediaTek)\n" : "NIE\n");
        return 1;
    }
    if (starts(a, "driver ")) {
        char id[24]; int n = 0;
        const char *p = a + 7;
        while (p[n] && p[n] != ' ' && n < 23) { id[n] = p[n]; n++; }
        id[n] = 0;
        while (p[n] == ' ') n++;
        const char *v = p + n;
        for (int i = 0; i < getit_thirdparty_count(); i++)
            if (streq(id, getit_thirdparty_id(i))) {
                if (streq(v, "on") || streq(v, "tak")) {
                    inst_driver_mask |= (1u << i);
                    inst_drivers_3rd = 1;
                } else if (streq(v, "off") || streq(v, "nie")) {
                    inst_driver_mask &= ~(1u << i);
                } else {
                    kputs("installer driver <producent> on|off\n");
                    return 1;
                }
                kputs("installer: sterownik ");
                kputs(getit_thirdparty_name(i));
                kputs((inst_driver_mask & (1u << i))
                      ? " wybrany [x]\n" : " odznaczony [ ]\n");
                return 1;
            }
        kputs("installer driver: nieznany producent (lista: "
              "installer drivers)\n");
        return 1;
    }
    if (streq(a, "hardware") || streq(a, "sprzet")) {
        static char lines[40][72];
        int n = drivers_hardware_lines(lines, 40);
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        return 1;
    }
    if (streq(a, "summary") || streq(a, "podsumowanie")) {
        summary(); return 1;
    }
    if (streq(a, "run")) {
        kputs("installer: operacja destrukcyjna - potwierdz slowem "
              "INSTALUJ: sudo installer run INSTALUJ\n");
        summary(); return 1;
    }
    if (streq(a, "run INSTALUJ")) {
        if (users_agent_active()) {
            kputs("installer: agent AI nie instaluje bez potwierdzenia "
                  "czlowieka (odmowa)\n");
            security_event("installer: odmowa instalacji przez agenta");
            return 1;
        }
        return do_install();
    }
    kputs("installer: lang pl|en | keyboard pl|pl-qwertz|en-us|en-gb | "
          "disk 0|1 | user <nazwa> | "
          "password <haslo> | getit-update on|off | "
          "drivers 3rdparty on|off | driver <producent> on|off | "
          "hardware | pendrive | summary | run INSTALUJ\n");
    return 1;
}
