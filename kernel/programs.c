/* Disk Director (styl Acronis) + Programy getit/pip (kernel 1.9).
   - lista dyskow po lewej, graficzny pasek partycji, tabela,
     operacje create/delete/format/resize/move/convert jako
     operacje oczekujace (jak w Acronis: najpierw plan, potem
     zastosuj); dysk live chroniony - symulacja, realny tylko
     format JRK na ramdysku,
   - sklep Programy: pakiety getit (zainstalowane/dostepne/
     aktualizacje newest-wins) i pakiety python-pip (moduly dla
     natywnego Pythona, instalacja w RAM + plik .py na JRK). */
#include "programs.h"
#include "drivers.h"
#include "fs.h"
#include "getit.h"
#include "security.h"
#include "desktop.h"

typedef unsigned long long u64;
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
static void num_str(char *dst, u64 v) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    int i = 0;
    while (n) dst[i++] = tmp[--n];
    dst[i] = 0;
}
static unsigned rd32(const unsigned char *p) {
    return (unsigned)p[0] | ((unsigned)p[1] << 8) |
           ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

/* ================= Disk Director (styl Acronis) ================= */
static int dd_selected;            /* 0=sda live, 1=sdb cel, 2=ram0 JRK */
static char dd_pending[6][64];     /* operacje oczekujace (plan) */
static int dd_pending_count;

static const char *dd_disk_name(int i) {
    return i == 0 ? "/dev/sda" : i == 1 ? "/dev/sdb" : "/dev/ram0";
}
static const char *part_type_name(unsigned t) {
    switch (t) {
    case 0x83: return "Linux";
    case 0x82: return "swap";
    case 0x0B: case 0x0C: return "FAT32";
    case 0x0E: return "FAT16";
    case 0x07: return "NTFS";
    case 0xEF: return "ESP";
    case 0xEE: return "GPT";
    case 0x05: case 0x0F: return "extended";
    default: return "inny";
    }
}
int diskdirector_partitions(struct dd_part *out, int max_parts,
                            unsigned *disk_sectors) {
    struct disk_info d;
    drivers_disk_info_n(dd_selected == 1 ? 1 : 0, &d);
    if (disk_sectors) *disk_sectors = d.present ? d.sectors : 0;
    if (dd_selected == 2) {
        if (max_parts > 0) {
            scpy(out[0].label, "JRK", 24);
            scpy(out[0].fs, "JRK", 16);
            out[0].sectors = 512; out[0].boot = 0;
        }
        if (disk_sectors) *disk_sectors = 512;
        return max_parts > 0 ? 1 : 0;
    }
    if (!d.present || !d.readable) return 0;
    static unsigned char sec[512];
    if (!drivers_disk_read_sector_drive(dd_selected == 1 ? 1 : 0, 0, sec))
        return 0;
    int n = 0;
    for (int p = 0; p < 4 && n < max_parts; p++) {
        const unsigned char *e = sec + 446 + p * 16;
        unsigned type = e[4], start = rd32(e + 8), size = rd32(e + 12);
        if (!type || !size) continue;
        char nb[12];
        scpy(out[n].label, "p", 24);
        num_str(nb, (u64)(p + 1)); scat(out[n].label, nb, 24);
        scat(out[n].label, " ", 24);
        scat(out[n].label, part_type_name(type), 24);
        const char *fs = type == 0xEE ? 0 : fs_detect_at(start);
        scpy(out[n].fs, fs ? fs : part_type_name(type), 16);
        out[n].sectors = size;
        out[n].boot = e[0] == 0x80;
        n++;
    }
    return n;
}
static void dd_disk_line(char *dst, int i) {
    struct disk_info d;
    dst[0] = 0;
    scat(dst, i == dd_selected ? "> " : "  ", 72);
    scat(dst, dd_disk_name(i), 72);
    if (i == 2) { scat(dst, " JRK ramdysk 256 KiB", 72); return; }
    drivers_disk_info_n(i, &d);
    if (!d.present) { scat(dst, " (brak dysku)", 72); return; }
    char nb[16];
    scat(dst, " ", 72); scat(dst, d.model, 72);
    scat(dst, " ", 72);
    num_str(nb, d.sectors >> 11); scat(dst, nb, 72);
    scat(dst, " MiB", 72);
    scat(dst, i == 0 ? " [LIVE, chroniony]" : " [cel instalacji]", 72);
}
int diskdirector_lines(char lines[][72], int max_lines) {
    int i = 0; char nb[16];
    if (i < max_lines) scpy(lines[i++],
        "Acronis Disk Director (ArmaniOS)  [Utworz][Usun][Formatuj]"
        "[Rozmiar][Przenies][Konwertuj]", 72);
    if (i < max_lines) scpy(lines[i++], "Dyski:", 72);
    for (int d = 0; d < 3 && i < max_lines; d++)
        dd_disk_line(lines[i++], d);
    struct dd_part parts[8]; unsigned total = 0;
    int np = diskdirector_partitions(parts, 8, &total);
    if (i < max_lines) {
        scpy(lines[i], "Pasek partycji ", 72);
        scat(lines[i], dd_disk_name(dd_selected), 72);
        scat(lines[i], ": ", 72);
        if (!np) scat(lines[i], "(brak partycji / dysk niedostepny)", 72);
        for (int p = 0; p < np; p++) {
            scat(lines[i], "[", 72);
            scat(lines[i], parts[p].label, 72);
            scat(lines[i], " ", 72);
            scat(lines[i], parts[p].fs, 72);
            scat(lines[i], " ", 72);
            num_str(nb, parts[p].sectors >> 11);
            scat(lines[i], nb, 72);
            scat(lines[i], "MiB]", 72);
        }
        i++;
    }
    if (i < max_lines) scpy(lines[i++],
        "Partycja | FS | Rozmiar | Boot | Wlasciwosci", 72);
    for (int p = 0; p < np && i < max_lines; p++) {
        scpy(lines[i], "  ", 72);
        scat(lines[i], parts[p].label, 72);
        scat(lines[i], " | ", 72); scat(lines[i], parts[p].fs, 72);
        scat(lines[i], " | ", 72);
        num_str(nb, parts[p].sectors >> 11); scat(lines[i], nb, 72);
        scat(lines[i], " MiB | ", 72);
        scat(lines[i], parts[p].boot ? "tak" : "-", 72);
        scat(lines[i], " | ", 72);
        scat(lines[i], dd_selected == 0 ? "live, tylko odczyt" :
             dd_selected == 2 ? "JRK rw, szyfrowany" : "cel, zapis instalatora", 72);
        i++;
    }
    if (i < max_lines) {
        scpy(lines[i], "Operacje oczekujace: ", 72);
        num_str(nb, (u64)dd_pending_count); scat(lines[i], nb, 72);
        scat(lines[i], " (disks apply = zastosuj, disks undo = cofnij plan)", 72);
        i++;
    }
    for (int p = 0; p < dd_pending_count && i < max_lines; p++) {
        scpy(lines[i], "  * ", 72);
        scat(lines[i], dd_pending[p], 72);
        i++;
    }
    if (i < max_lines) scpy(lines[i++],
        "Komendy: disks select sda|sdb|ram0, disks op create|delete|"
        "format|resize|move|convert, disks properties", 72);
    return i;
}
static void dd_help(void) {
    kputs("disks / diskdirector - zarzadzanie dyskami GUI w stylu "
          "Acronis Disk Director\n");
    kputs("  disks                     - okno GUI (lista dyskow, pasek "
          "partycji, tabela)\n");
    kputs("  disks select sda|sdb|ram0 - wybierz dysk\n");
    kputs("  disks properties [dysk]   - wlasciwosci dysku/partycji\n");
    kputs("  disks op create|delete|format|resize|move|convert [cel]\n");
    kputs("                            - dodaj operacje do planu (sudo)\n");
    kputs("  disks apply               - zastosuj plan (sudo; dysk live "
          "symulacja, JRK format realny)\n");
    kputs("  disks undo                - cofnij plan operacji\n");
    kputs("  disks -help|--help|help   - ta pomoc; man disks - manual\n");
}
static void dd_man(void) {
    kputs("MANUAL: disks(1) - ArmaniOS\n");
    kputs("NAZWA\n  disks, diskdirector - zarzadzanie dyskami GUI "
          "w stylu Acronis Disk Director\n");
    kputs("SKLADNIA\n  disks [select sda|sdb|ram0 | properties | "
          "op <operacja> [cel] | apply | undo]\n");
    kputs("OPIS\n  Lista dyskow po lewej, graficzny pasek partycji, "
          "tabela partycji i operacje utworz/usun/formatuj/rozmiar/"
          "przenies/konwertuj jako plan oczekujacy. Dysk live jest "
          "chroniony: zastosuj = symulacja bezpieczna. Realny jest "
          "tylko format ramdysku JRK (/dev/ram0). Operacje wymagaja "
          "sudo i trafiaja do audytu.\n");
    kputs("ZOBACZ TEZ\n  gparted, testdisk, blkid, installer, man programy\n");
}
static int dd_handle(const char *args) {
    if (!args || !args[0]) { desktop_open_app(1); 
        char lines[24][72]; int n = diskdirector_lines(lines, 24);
        kputs("+-- Zarzadzanie dyskami (Acronis Disk Director) "
              "    [ _ ] [ [] ] [ X ] --+\n");
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
        return 1;
    }
    if (streq(args, "-help") || streq(args, "--help") ||
        streq(args, "help")) { dd_help(); return 1; }
    if (starts(args, "select ")) {
        const char *d = args + 7;
        if (streq(d, "sda") || streq(d, "/dev/sda")) dd_selected = 0;
        else if (streq(d, "sdb") || streq(d, "/dev/sdb")) dd_selected = 1;
        else if (streq(d, "ram0") || streq(d, "/dev/ram0") ||
                 streq(d, "jrk")) dd_selected = 2;
        else { kputs("disks select: sda|sdb|ram0\n"); return 1; }
        kputs("disks: wybrany dysk ");
        kputs(dd_disk_name(dd_selected)); kputs("\n");
        return 1;
    }
    if (streq(args, "properties") || starts(args, "properties ")) {
        char lines[24][72]; int n = diskdirector_lines(lines, 24);
        kputs("Wlasciwosci (Disk Director):\n");
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        return 1;
    }
    if (starts(args, "op ")) {
        const char *op = args + 3;
        const char *valid[] = { "create", "delete", "format", "resize",
                                "move", "convert", "utworz", "usun",
                                "formatuj", "rozmiar", "przenies",
                                "konwertuj" };
        int ok = 0;
        for (unsigned k = 0; k < sizeof(valid) / sizeof(valid[0]); k++)
            if (streq(op, valid[k]) || starts(op, valid[k])) ok = 1;
        if (!ok) {
            kputs("disks op: create|delete|format|resize|move|convert\n");
            return 1;
        }
        if (dd_pending_count >= 6) {
            kputs("disks: plan pelny (disks apply albo disks undo)\n");
            return 1;
        }
        scpy(dd_pending[dd_pending_count], op, 64);
        scat(dd_pending[dd_pending_count], " na ", 64);
        scat(dd_pending[dd_pending_count], dd_disk_name(dd_selected), 64);
        dd_pending_count++;
        kputs("disks: operacja dodana do planu oczekujacego: ");
        kputs(dd_pending[dd_pending_count - 1]);
        kputs("\nZastosuj: sudo disks apply; cofnij: disks undo\n");
        security_event("disks: operacja dodana do planu (Disk Director)");
        return 1;
    }
    if (streq(args, "undo")) {
        dd_pending_count = 0;
        kputs("disks: plan operacji cofniety, nic nie zmieniono\n");
        return 1;
    }
    if (streq(args, "apply")) {
        if (!dd_pending_count) {
            kputs("disks apply: brak operacji oczekujacych\n");
            return 1;
        }
        int real_jrk_format = 0;
        for (int p = 0; p < dd_pending_count; p++) {
            kputs("disks apply: ");
            kputs(dd_pending[p]);
            if (dd_selected == 2 &&
                (starts(dd_pending[p], "format")))
                real_jrk_format = 1;
            kputs(dd_selected == 0
                  ? " -> SYMULACJA (dysk live chroniony, nic nie zmieniono)\n"
                  : dd_selected == 2 && starts(dd_pending[p], "format")
                  ? " -> REALNY format JRK\n"
                  : " -> SYMULACJA bezpieczna (zapis tylko instalator/JRK)\n");
        }
        dd_pending_count = 0;
        security_event("disks apply: plan zastosowany (symulacja/JRK)");
        if (real_jrk_format) {
            fs_handle("mkfs.jrk");
            fs_handle("mount /dev/ram0 /mnt/jrk");
        }
        return 1;
    }
    kputs("disks: nieznana opcja (disks -help)\n");
    return 1;
}

/* ================= python-pip (moduly Pythona) ================= */
struct pip_pkg {
    const char *name, *import_name, *version, *update_version, *desc;
    int installed, upgraded;
};
static struct pip_pkg pip_repo[] = {
    { "requests", "requests", "2.32", "2.33", "klient HTTP (modul zastepczy, brak sieci)", 0, 0 },
    { "numpy", "numpy", "1.26", "2.0", "tablice i matematyka (podzbior)", 0, 0 },
    { "pandas", "pandas", "2.2", "2.3", "dane tabelaryczne (podzbior)", 0, 0 },
    { "flask", "flask", "3.0", "3.1", "framework WWW (modul zastepczy)", 0, 0 },
    { "pygame", "pygame", "2.5", "2.6", "gry 2D (modul zastepczy)", 0, 0 },
    { "pillow", "PIL", "10.3", "11.0", "obrazy (import PIL)", 0, 0 },
    { "matplotlib", "matplotlib", "3.8", "3.9", "wykresy (modul zastepczy)", 0, 0 },
    { "beautifulsoup4", "bs4", "4.12", "4.13", "parser HTML (import bs4)", 0, 0 },
    { "cryptography", "cryptography", "42.0", "43.0", "kryptografia (modul zastepczy)", 0, 0 },
    { "pyserial", "serial", "3.5", "3.6", "port szeregowy (import serial)", 0, 0 },
};
#define NPIP (int)(sizeof(pip_repo) / sizeof(pip_repo[0]))
int pip_count(void) { return NPIP; }
void pip_info_at(int i, struct pip_info *out) {
    out->name = pip_repo[i].name;
    out->import_name = pip_repo[i].import_name;
    out->version = pip_repo[i].version;
    out->update_version = pip_repo[i].update_version;
    out->desc = pip_repo[i].desc;
    out->installed = pip_repo[i].installed;
    out->upgraded = pip_repo[i].upgraded;
}
static struct pip_pkg *pip_find(const char *name) {
    for (int i = 0; i < NPIP; i++)
        if (streq(pip_repo[i].name, name) ||
            streq(pip_repo[i].import_name, name)) return &pip_repo[i];
    return 0;
}
int pip_is_installed(const char *import_name) {
    struct pip_pkg *p = pip_find(import_name);
    return p && p->installed;
}
const char *pip_module_version(const char *import_name) {
    struct pip_pkg *p = pip_find(import_name);
    if (!p) return "0";
    return p->upgraded ? p->update_version : p->version;
}
const char *pip_module_desc(const char *import_name) {
    struct pip_pkg *p = pip_find(import_name);
    return p ? p->desc : "";
}
static void pip_write_module(struct pip_pkg *p) {
    char path[64], body[256];
    scpy(path, "/mnt/jrk/", 64); scat(path, p->import_name, 64);
    scat(path, ".py", 64);
    scpy(body, "# modul pip ArmaniOS (zastepczy, RAM/JRK)\n"
               "__version__ = '", 256);
    scat(body, p->upgraded ? p->update_version : p->version, 256);
    scat(body, "'\n# ", 256); scat(body, p->desc, 256); scat(body, "\n", 256);
    if (fs_jrk_write(path, body) >= 0) {
        kputs("pip: modul zapisany na JRK: "); kputs(path); kputs("\n");
    } else {
        kputs("pip: JRK niezamontowany - modul tylko w RAM "
              "(sudo mkfs.jrk; sudo mount /dev/ram0 /mnt/jrk)\n");
    }
}
static void pip_help(void) {
    kputs("pip / python-pip - pakiety dla natywnego Pythona ArmaniOS\n");
    kputs("  pip list              - lista pakietow i status\n");
    kputs("  pip install <pakiet>  - zainstaluj modul (RAM/JRK)\n");
    kputs("  pip install --upgrade <pakiet> - aktualizacja newest-wins\n");
    kputs("  pip uninstall <pakiet>- usun modul\n");
    kputs("  pip show <pakiet>     - szczegoly; pip search <tekst>\n");
    kputs("  pip -help|--help|help - ta pomoc; man pip - manual\n");
    kputs("Uwaga: brak sieci - repo wbudowane, moduly zastepcze dla\n");
    kputs("podzbioru Pythona, import dziala po instalacji.\n");
}
static void pip_man(void) {
    kputs("MANUAL: pip(1) - ArmaniOS\n");
    kputs("NAZWA\n  pip, python-pip - instalator pakietow Pythona\n");
    kputs("SKLADNIA\n  pip list|install [--upgrade] <pakiet>|"
          "uninstall <pakiet>|show <pakiet>|search <tekst>\n");
    kputs("OPIS\n  Lista dostepnych pakietow jest tez w GUI Programy. "
          "Instalacja aktywuje modul w RAM i zapisuje plik .py na "
          "JRK, jesli zamontowany. Aktualizacja tylko do nowszej "
          "wersji (newest-wins, bez dublowania). Bez sieci, moduly "
          "zastepcze dla podzbioru Pythona.\n");
    kputs("ZOBACZ TEZ\n  programy, getit, python, man programy\n");
}
static void pip_print_line(struct pip_pkg *p) {
    kputs(p->installed ? (p->upgraded ? "[aktualny]      "
                                       : "[aktualizacja]  ")
                       : "[dostepny]      ");
    kputs(p->name); kputs(" ");
    kputs(p->installed && p->upgraded ? p->update_version : p->version);
    if (p->installed && !p->upgraded) {
        kputs(" -> "); kputs(p->update_version);
    }
    kputs(" - "); kputs(p->desc);
    kputs(" (import "); kputs(p->import_name); kputs(")\n");
}
static int pip_handle(const char *args) {
    if (!args || !args[0] || streq(args, "list")) {
        kputs("Pakiety python-pip (GUI: programy):\n");
        for (int i = 0; i < NPIP; i++) pip_print_line(&pip_repo[i]);
        return 1;
    }
    if (streq(args, "-help") || streq(args, "--help") ||
        streq(args, "help")) { pip_help(); return 1; }
    if (starts(args, "install ")) {
        const char *rest = args + 8;
        int upgrade = 0;
        if (starts(rest, "--upgrade ")) { upgrade = 1; rest += 10; }
        else if (starts(rest, "-U ")) { upgrade = 1; rest += 3; }
        struct pip_pkg *p = pip_find(rest);
        if (!p) { kputs("pip: brak pakietu "); kputs(rest); kputs("\n"); return 1; }
        if (security_lockdown_active()) {
            kputs("pip: tryb lockdown - instalowanie zablokowane\n");
            security_event("pip install: ODMOWA (lockdown)");
            return 1;
        }
        if (p->installed && !upgrade) {
            kputs("pip: "); kputs(p->name);
            kputs(" juz zainstalowany (aktualizacja: pip install "
                  "--upgrade "); kputs(p->name); kputs(")\n");
            return 1;
        }
        if (p->installed && p->upgraded) {
            kputs("pip: "); kputs(p->name); kputs(" ");
            kputs(p->update_version);
            kputs(" juz najnowszy (newest-wins, bez dublowania)\n");
            return 1;
        }
        p->installed = 1;
        if (upgrade) p->upgraded = 1;
        kputs(upgrade ? "pip: zaktualizowano " : "pip: zainstalowano ");
        kputs(p->name); kputs(" ");
        kputs(p->upgraded ? p->update_version : p->version);
        kputs(" (import "); kputs(p->import_name); kputs(")\n");
        pip_write_module(p);
        security_event(upgrade ? "pip: aktualizacja pakietu"
                               : "pip: instalacja pakietu");
        return 1;
    }
    if (starts(args, "uninstall ")) {
        struct pip_pkg *p = pip_find(args + 10);
        if (!p || !p->installed) {
            kputs("pip: pakiet niezainstalowany\n"); return 1;
        }
        p->installed = 0; p->upgraded = 0;
        kputs("pip: usunieto "); kputs(p->name); kputs("\n");
        return 1;
    }
    if (starts(args, "show ")) {
        struct pip_pkg *p = pip_find(args + 5);
        if (!p) { kputs("pip: brak pakietu\n"); return 1; }
        kputs("Name: "); kputs(p->name); kputs("\nVersion: ");
        kputs(p->installed && p->upgraded ? p->update_version : p->version);
        kputs("\nDostepna aktualizacja: "); kputs(p->update_version);
        kputs("\nStatus: ");
        kputs(p->installed ? "zainstalowany (RAM/JRK)" : "dostepny");
        kputs("\nImport: "); kputs(p->import_name);
        kputs("\nSummary: "); kputs(p->desc); kputs("\n");
        return 1;
    }
    if (starts(args, "search ")) {
        int found = 0;
        for (int i = 0; i < NPIP; i++) {
            const char *q = args + 7;
            int hit = 0;
            for (const char *s = pip_repo[i].name; *s && !hit; s++) {
                const char *a = s, *b = q;
                while (*a && *b && *a == *b) { a++; b++; }
                if (!*b) hit = 1;
            }
            if (hit) { pip_print_line(&pip_repo[i]); found++; }
        }
        if (!found) kputs("pip: brak wynikow\n");
        return 1;
    }
    kputs("pip: nieznana operacja (pip -help)\n");
    return 1;
}

/* ================= Programy (sklep GUI getit + pip) ============ */
int programs_gui_lines(char lines[][72], int max_lines) {
    int i = 0;
    if (i < max_lines) scpy(lines[i++],
        "Programy - instalacja/aktualizacja (getit + python-pip)", 72);
    if (i < max_lines) scpy(lines[i++], "GETIT (sudo getit install/upgrade):", 72);
    for (int p = 0; p < getit_pkg_count() && i < max_lines; p++) {
        scpy(lines[i], getit_pkg_installed(p)
             ? (getit_pkg_upgraded(p) ? "[aktualny] " : "[aktualizacja] ")
             : "[dostepny] ", 72);
        scat(lines[i], getit_pkg_name(p), 72);
        scat(lines[i], " ", 72);
        scat(lines[i], getit_pkg_installed_version(p), 72);
        if (getit_pkg_installed(p) && !getit_pkg_upgraded(p)) {
            scat(lines[i], " -> ", 72);
            scat(lines[i], getit_pkg_update_version(p), 72);
        }
        scat(lines[i], " - ", 72);
        scat(lines[i], getit_pkg_desc(p), 72);
        i++;
    }
    if (i < max_lines) scpy(lines[i++], "PYTHON-PIP (pip install/--upgrade):", 72);
    for (int p = 0; p < NPIP && i < max_lines; p++) {
        struct pip_pkg *q = &pip_repo[p];
        scpy(lines[i], q->installed
             ? (q->upgraded ? "[aktualny] " : "[aktualizacja] ")
             : "[dostepny] ", 72);
        scat(lines[i], q->name, 72);
        scat(lines[i], " ", 72);
        scat(lines[i], q->installed && q->upgraded
             ? q->update_version : q->version, 72);
        if (q->installed && !q->upgraded) {
            scat(lines[i], " -> ", 72);
            scat(lines[i], q->update_version, 72);
        }
        scat(lines[i], " - ", 72);
        scat(lines[i], q->desc, 72);
        i++;
    }
    if (i < max_lines) scpy(lines[i++],
        "Instaluj: sudo getit install <pakiet> | pip install <pakiet>; "
        "aktualizuj: sudo getit upgrade <pakiet> | pip install --upgrade", 72);
    return i;
}
static void programy_help(void) {
    kputs("programy / sklep / store - GUI listy programow getit i pip\n");
    kputs("  programy              - okno GUI (getit + python-pip)\n");
    kputs("  programy list         - lista tekstowa\n");
    kputs("  programy updates      - tylko dostepne aktualizacje\n");
    kputs("  programy -help|--help|help - ta pomoc; man programy\n");
    kputs("Instalacja getit wymaga sudo; pip instaluje moduly "
          "Pythona w RAM/JRK.\n");
}
static void programy_man(void) {
    kputs("MANUAL: programy(1) - ArmaniOS\n");
    kputs("NAZWA\n  programy, sklep, store - lista programow do "
          "instalacji i aktualizacji (GUI)\n");
    kputs("SKLADNIA\n  programy [list|updates]\n");
    kputs("OPIS\n  Okno GUI z pakietami getit i python-pip: status "
          "zainstalowany/dostepny/aktualizacja, wersje i opisy. "
          "Instalacja: sudo getit install <pakiet>, pip install "
          "<pakiet>. Aktualizacja newest-wins: sudo getit upgrade, "
          "pip install --upgrade. Bez sieci, repo wbudowane, stan "
          "w RAM znika po reboot.\n");
    kputs("ZOBACZ TEZ\n  getit, pip, python, man pip, man disks\n");
}
static int programy_handle(const char *args) {
    if (!args || !args[0]) {
        desktop_open_app(14);
        char lines[24][72]; int n = programs_gui_lines(lines, 24);
        kputs("+-- Programy (getit + python-pip)    "
              "[ _ ] [ [] ] [ X ] --+\n");
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
        return 1;
    }
    if (streq(args, "-help") || streq(args, "--help") ||
        streq(args, "help")) { programy_help(); return 1; }
    if (streq(args, "list")) {
        char lines[24][72]; int n = programs_gui_lines(lines, 24);
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        return 1;
    }
    if (streq(args, "updates")) {
        int any = 0;
        kputs("Dostepne aktualizacje:\n");
        for (int p = 0; p < getit_pkg_count(); p++)
            if (getit_pkg_installed(p) && !getit_pkg_upgraded(p)) {
                kputs("  getit "); kputs(getit_pkg_name(p));
                kputs(" "); kputs(getit_pkg_installed_version(p));
                kputs(" -> "); kputs(getit_pkg_update_version(p));
                kputs(" (sudo getit upgrade "); kputs(getit_pkg_name(p));
                kputs(")\n"); any = 1;
            }
        for (int p = 0; p < NPIP; p++)
            if (pip_repo[p].installed && !pip_repo[p].upgraded) {
                kputs("  pip "); kputs(pip_repo[p].name);
                kputs(" "); kputs(pip_repo[p].version);
                kputs(" -> "); kputs(pip_repo[p].update_version);
                kputs(" (pip install --upgrade ");
                kputs(pip_repo[p].name); kputs(")\n"); any = 1;
            }
        if (!any) kputs("  (brak - zainstaluj pakiet albo wszystko "
                        "aktualne)\n");
        return 1;
    }
    kputs("programy: nieznana opcja (programy -help)\n");
    return 1;
}

int programs_handle(const char *line) {
    if (streq(line, "disks") || streq(line, "dyski") ||
        streq(line, "diskdirector") || streq(line, "acronis"))
        return dd_handle(0);
    if (starts(line, "disks ")) return dd_handle(line + 6);
    if (starts(line, "dyski ")) return dd_handle(line + 6);
    if (starts(line, "diskdirector ")) return dd_handle(line + 13);
    if (starts(line, "acronis ")) return dd_handle(line + 8);
    if (streq(line, "programy") || streq(line, "sklep") ||
        streq(line, "store")) return programy_handle(0);
    if (starts(line, "programy ")) return programy_handle(line + 9);
    if (starts(line, "sklep ")) return programy_handle(line + 6);
    if (starts(line, "store ")) return programy_handle(line + 6);
    if (streq(line, "getit gui") || streq(line, "apt gui"))
        return programy_handle(0);
    if (streq(line, "pip") || streq(line, "python-pip"))
        return pip_handle(0);
    if (starts(line, "pip ")) return pip_handle(line + 4);
    if (starts(line, "python-pip ")) return pip_handle(line + 11);
    if (streq(line, "man programy") || streq(line, "man sklep") ||
        streq(line, "man store")) { programy_man(); return 1; }
    if (streq(line, "man pip") || streq(line, "man python-pip")) {
        pip_man(); return 1;
    }
    if (streq(line, "man disks") || streq(line, "man diskdirector") ||
        streq(line, "man acronis")) { dd_man(); return 1; }
    return 0;
}
