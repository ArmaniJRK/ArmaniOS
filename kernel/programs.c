/* Disk Director (styl Acronis) + Programy getit/pip.
   - lista dyskow po lewej, graficzny pasek partycji, tabela,
     operacje create/delete/format/resize/move/convert/split/
     merge/label/check jako plan oczekujacy (jak w Acronis:
     najpierw plan, potem zastosuj); dysk live chroniony -
     symulacja, sdb prawdziwe edycje MBR z weryfikacja, ram0
     prawdziwy format JRK (5.9),
   - sklep Programy: pakiety getit (zainstalowane/dostepne/
     aktualizacje newest-wins) i pakiety python-pip (moduly dla
     natywnego Pythona, instalacja w RAM + plik .py na JRK). */
#include "programs.h"
#include "drivers.h"
#include "fs.h"
#include "getit.h"
#include "security.h"
#include "desktop.h"
#include "appclass.h"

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

/* ================= Disk Director (styl Acronis) =================
   Plan operacji oczekujacych (jak Acronis: najpierw plan, potem
   Zastosuj). Dysk live /dev/sda jest ZAWSZE chroniony: apply to
   symulacja bez zapisu (check = prawdziwy odczyt). /dev/sdb
   (dysk docelowy, nie-live): prawdziwe edycje tablicy MBR przez
   drivers_disk_write_sector_drive + weryfikacja odczytem.
   /dev/ram0: prawdziwy format JRK, etykieta i check.
   Etykiety partycji MBR zyja w rejestrze RAM (MBR nie ma pola
   etykiety) i znikaja po reboot - uczciwie w help/man.
   Move zmienia tylko wpis MBR (bez kopiowania danych).
   GPT (wpis ochronny 0xEE): tylko odczyt/check, bez edycji. */
static int dd_selected;            /* 0=sda live, 1=sdb cel, 2=ram0 JRK */
static int dd_sel_part = 1;        /* wybrana partycja p1..p4 */
static char dd_labels[3][4][24];   /* etykiety RAM: [dysk][slot-1] */

enum dd_op_kind {
    DD_CREATE, DD_DELETE, DD_FORMAT, DD_RESIZE, DD_MOVE,
    DD_CONVERT, DD_SPLIT, DD_MERGE, DD_LABEL, DD_CHECK
};
struct dd_op {
    int kind;
    int disk;          /* dysk z chwili dodania do planu */
    int part;          /* slot 1..4, 0 = brak (create/check calego) */
    unsigned value;    /* MiB (create/resize/move/split), 0 = domyslna */
    char arg[24];      /* FS (format/convert/create) albo etykieta */
};
#define DD_MAX_PLAN 12
static struct dd_op dd_plan[DD_MAX_PLAN];
static int dd_plan_count;

static const char *dd_disk_name(int i) {
    return i == 0 ? "/dev/sda" : i == 1 ? "/dev/sdb" : "/dev/ram0";
}
static const char *dd_op_name(int kind) {
    switch (kind) {
    case DD_CREATE: return "create";
    case DD_DELETE: return "delete";
    case DD_FORMAT: return "format";
    case DD_RESIZE: return "resize";
    case DD_MOVE: return "move";
    case DD_CONVERT: return "convert";
    case DD_SPLIT: return "split";
    case DD_MERGE: return "merge";
    case DD_LABEL: return "label";
    default: return "check";
    }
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
    case 0x4A: return "JRK";
    case 0x05: case 0x0F: return "extended";
    default: return "inny";
    }
}
static unsigned fs_type_of(const char *fs) {
    if (streq(fs, "jrk")) return 0x4A;
    if (streq(fs, "fat32")) return 0x0C;
    if (streq(fs, "fat16")) return 0x0E;
    if (streq(fs, "linux") || streq(fs, "ext4") ||
        streq(fs, "ext3") || streq(fs, "ext2")) return 0x83;
    if (streq(fs, "swap")) return 0x82;
    if (streq(fs, "ntfs")) return 0x07;
    if (streq(fs, "esp") || streq(fs, "efi")) return 0xEF;
    return 0;
}
static void wr32(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

/* Wpisy MBR dysku 0/1. Zwraca 1 = sektor odczytany. */
struct dd_entry { unsigned type, start, size; int boot; };
static int dd_read_mbr(int disk, unsigned char sec[512],
                       struct dd_entry e[4]) {
    if (disk == 2) return 0;
    if (!drivers_disk_read_sector_drive(disk, 0, sec)) return 0;
    for (int p = 0; p < 4; p++) {
        const unsigned char *q = sec + 446 + p * 16;
        e[p].boot = q[0] == 0x80;
        e[p].type = q[4];
        e[p].start = rd32(q + 8);
        e[p].size = rd32(q + 12);
        if (!e[p].type || !e[p].size) { e[p].type = 0; e[p].size = 0; }
    }
    return 1;
}
static int dd_is_gpt(const struct dd_entry e[4]) {
    for (int p = 0; p < 4; p++) if (e[p].type == 0xEE) return 1;
    return 0;
}
static unsigned dd_disk_sectors(int disk) {
    if (disk == 2) return 512;
    struct disk_info d;
    drivers_disk_info_n(disk, &d);
    return d.present ? d.sectors : 0;
}
static unsigned dd_free_sectors(int disk) {
    unsigned total = dd_disk_sectors(disk);
    if (!total) return 0;
    if (disk == 2) return 0;
    unsigned char sec[512]; struct dd_entry e[4];
    if (!dd_read_mbr(disk, sec, e)) return 0;
    unsigned used = 2048; /* MBR + wyrownanie 1 MiB */
    for (int p = 0; p < 4; p++) if (e[p].type) used += e[p].size;
    return total > used ? total - used : 0;
}

int diskdirector_selected_disk(void) { return dd_selected; }
int diskdirector_selected_part(void) { return dd_sel_part; }
int diskdirector_pending_count(void) { return dd_plan_count; }
void diskdirector_pending_line(int i, char *dst, int max) {
    dst[0] = 0;
    if (i < 0 || i >= dd_plan_count) return;
    const struct dd_op *o = &dd_plan[i];
    char nb[16];
    scat(dst, dd_op_name(o->kind), max);
    if (o->part) {
        scat(dst, " p", max);
        num_str(nb, (u64)o->part); scat(dst, nb, max);
    }
    if (o->value) {
        scat(dst, " ", max);
        num_str(nb, o->value); scat(dst, nb, max);
        scat(dst, "MiB", max);
    }
    if (o->arg[0]) {
        scat(dst, o->kind == DD_LABEL ? "=" : " ", max);
        scat(dst, o->arg, max);
    }
    scat(dst, " na ", max);
    scat(dst, dd_disk_name(o->disk), max);
}

int diskdirector_partitions(struct dd_part *out, int max_parts,
                            unsigned *disk_sectors) {
    unsigned total = dd_disk_sectors(dd_selected);
    if (disk_sectors) *disk_sectors = total;
    if (dd_selected == 2) {
        if (max_parts > 0) {
            scpy(out[0].label, "p1 JRK", 24);
            scpy(out[0].fs, "JRK", 16);
            scpy(out[0].name,
                 dd_labels[2][0][0] ? dd_labels[2][0] : "ARMANIOS", 24);
            out[0].sectors = 512; out[0].boot = 0;
            out[0].slot = 1; out[0].start = 0; out[0].type = 0x4A;
        }
        return max_parts > 0 ? 1 : 0;
    }
    struct disk_info d;
    drivers_disk_info_n(dd_selected, &d);
    if (!d.present || !d.readable) return 0;
    static unsigned char sec[512];
    struct dd_entry e[4];
    if (!dd_read_mbr(dd_selected, sec, e)) return 0;
    int n = 0;
    for (int p = 0; p < 4 && n < max_parts; p++) {
        if (!e[p].type) continue;
        char nb[12];
        scpy(out[n].label, "p", 24);
        num_str(nb, (u64)(p + 1)); scat(out[n].label, nb, 24);
        scat(out[n].label, " ", 24);
        scat(out[n].label, part_type_name(e[p].type), 24);
        const char *fs = e[p].type == 0xEE ? 0 :
            fs_detect_drive(dd_selected, e[p].start);
        scpy(out[n].fs, fs ? fs : part_type_name(e[p].type), 16);
        scpy(out[n].name, dd_labels[dd_selected][p][0] ?
             dd_labels[dd_selected][p] : "-", 24);
        out[n].sectors = e[p].size;
        out[n].boot = e[p].boot;
        out[n].slot = p + 1;
        out[n].start = e[p].start;
        out[n].type = e[p].type;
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
    scat(dst, i == 0 ? " [LIVE, chroniony]" : " [cel, zapis MBR]", 72);
}
static const char *dd_status_of(int disk) {
    return disk == 0 ? "live, tylko odczyt" :
           disk == 2 ? "JRK rw, szyfrowany" : "cel, zapis MBR";
}
int diskdirector_lines(char lines[][72], int max_lines) {
    int i = 0; char nb[16];
    if (i < max_lines) scpy(lines[i++],
        "Acronis Disk Director (ArmaniOS) [Utworz][Usun][Formatuj]"
        "[Rozmiar]", 72);
    if (i < max_lines) scpy(lines[i++],
        "[Przenies][Podziel][Polacz][Etykieta][Sprawdz]"
        "[Zastosuj][Cofnij]", 72);
    if (i < max_lines) scpy(lines[i++], "Dyski:", 72);
    for (int d = 0; d < 3 && i < max_lines; d++)
        dd_disk_line(lines[i++], d);
    struct dd_part parts[8]; unsigned total = 0;
    int np = diskdirector_partitions(parts, 8, &total);
    if (i < max_lines) {
        scpy(lines[i], "Pasek ", 72);
        scat(lines[i], dd_disk_name(dd_selected), 72);
        scat(lines[i], ": ", 72);
        if (!np) scat(lines[i], "(brak partycji / dysk niedostepny)", 72);
        for (int p = 0; p < np; p++) {
            scat(lines[i], parts[p].slot == dd_sel_part ? ">["
                 : "[", 72);
            scat(lines[i], parts[p].label, 72);
            scat(lines[i], " ", 72);
            scat(lines[i], parts[p].fs, 72);
            scat(lines[i], " ", 72);
            num_str(nb, parts[p].sectors >> 11);
            scat(lines[i], nb, 72);
            scat(lines[i], "MiB]", 72);
        }
        unsigned free_s = dd_free_sectors(dd_selected);
        if (np && free_s) {
            scat(lines[i], "[Wolne ", 72);
            num_str(nb, free_s >> 11); scat(lines[i], nb, 72);
            scat(lines[i], "MiB]", 72);
        }
        i++;
    }
    if (i < max_lines) scpy(lines[i++],
        "Partycja | FS | Rozmiar | Boot | Etykieta | Status", 72);
    for (int p = 0; p < np && i < max_lines; p++) {
        scpy(lines[i], parts[p].slot == dd_sel_part ? "> " : "  ", 72);
        scat(lines[i], parts[p].label, 72);
        scat(lines[i], " | ", 72); scat(lines[i], parts[p].fs, 72);
        scat(lines[i], " | ", 72);
        num_str(nb, parts[p].sectors >> 11); scat(lines[i], nb, 72);
        scat(lines[i], " MiB | ", 72);
        scat(lines[i], parts[p].boot ? "tak" : "-", 72);
        scat(lines[i], " | ", 72); scat(lines[i], parts[p].name, 72);
        scat(lines[i], " | ", 72);
        scat(lines[i], dd_status_of(dd_selected), 72);
        i++;
    }
    if (i < max_lines) {
        scpy(lines[i], "Wybrany: ", 72);
        scat(lines[i], dd_disk_name(dd_selected), 72);
        scat(lines[i], " p", 72);
        num_str(nb, (u64)dd_sel_part); scat(lines[i], nb, 72);
        scat(lines[i], "; wolne ", 72);
        num_str(nb, dd_free_sectors(dd_selected) >> 11);
        scat(lines[i], nb, 72);
        scat(lines[i], " MiB; operacje oczekujace: ", 72);
        num_str(nb, (u64)dd_plan_count); scat(lines[i], nb, 72);
        i++;
    }
    for (int p = 0; p < dd_plan_count && p < 6 && i < max_lines; p++) {
        char pl[64];
        diskdirector_pending_line(p, pl, sizeof(pl));
        scpy(lines[i], "  * ", 72);
        scat(lines[i], pl, 72);
        i++;
    }
    if (dd_plan_count > 6 && i < max_lines)
        scpy(lines[i++], "  * ... (disks plan = cala lista)", 72);
    if (i < max_lines) scpy(lines[i++],
        "Komendy: disks select sda|sdb|ram0, disks part pN, "
        "disks properties", 72);
    if (i < max_lines) scpy(lines[i++],
        "sudo disks op create|delete|format|resize|move|split|"
        "merge|label|check", 72);
    if (i < max_lines) scpy(lines[i++],
        "disks plan, sudo disks apply, disks undo "
        "[ostatnia|wszystko]", 72);
    return i;
}

/* ---------- check (prawdziwy odczyt) ---------- */
static void put_u(unsigned v) { char nb[16]; num_str(nb, v); kputs(nb); }
/* Raport check; zwraca liczbe problemow (0 = OK). */
static int dd_check_report(int disk, int part) {
    kputs("disks check "); kputs(dd_disk_name(disk)); kputs(": ");
    if (disk == 2) {
        kputs("JRK ramdysk 256 KiB, etykieta ");
        kputs(dd_labels[2][0][0] ? dd_labels[2][0] : "ARMANIOS");
        kputs(", OK (wolumin w RAM)\n");
        return 0;
    }
    struct disk_info d;
    drivers_disk_info_n(disk, &d);
    if (!d.present) { kputs("brak dysku\n"); return 1; }
    if (!d.readable) { kputs("dysk nieczytelny (brak ATA PIO)\n"); return 1; }
    unsigned char sec[512]; struct dd_entry e[4];
    if (!dd_read_mbr(disk, sec, e)) {
        kputs("BLAD odczytu sektora 0 (MBR)\n");
        return 1;
    }
    int problems = 0;
    int sig = sec[510] == 0x55 && sec[511] == 0xAA;
    kputs(sig ? "sygnatura MBR 0x55AA OK" : "BRAK sygnatury 0x55AA");
    if (!sig) problems++;
    if (dd_is_gpt(e)) {
        kputs(", GPT (wpis ochronny 0xEE) - tylko odczyt, "
              "edycja MBR zablokowana\n");
        return problems;
    }
    kputs(", rozmiar "); put_u(d.sectors >> 11); kputs(" MiB\n");
    int any = 0;
    for (int p = 0; p < 4; p++) {
        if (!e[p].type) continue;
        any = 1;
        if (part && part != p + 1) continue;
        kputs("  p"); put_u((unsigned)(p + 1)); kputs(" ");
        kputs(part_type_name(e[p].type));
        kputs(" start LBA "); put_u(e[p].start);
        kputs(" rozmiar "); put_u(e[p].size >> 11); kputs(" MiB");
        kputs(e[p].boot ? " boot" : "");
        if (dd_labels[disk][p][0]) {
            kputs(" etykieta(RAM) "); kputs(dd_labels[disk][p]);
        }
        const char *fs = fs_detect_drive(disk, e[p].start);
        kputs(" FS: "); kputs(fs ? fs : "nie wykryto sygnatury");
        if (e[p].start < 1 || e[p].start + e[p].size > d.sectors ||
            e[p].start + e[p].size < e[p].start) {
            kputs(" [BLAD: zakres poza dyskiem]"); problems++;
        }
        for (int q = 0; q < 4; q++) {
            if (q == p || !e[q].type) continue;
            if (e[p].start < e[q].start + e[q].size &&
                e[q].start < e[p].start + e[p].size) {
                kputs(" [BLAD: naklada sie z p");
                put_u((unsigned)(q + 1)); kputs("]");
                problems++;
                break;
            }
        }
        kputs("\n");
    }
    if (!any) kputs("  (brak partycji w MBR)\n");
    if (part && !e[part - 1].type) {
        kputs("  p"); put_u((unsigned)part);
        kputs(": brak takiej partycji\n");
        problems++;
    }
    kputs("disks check: ");
    if (problems) { put_u((unsigned)problems); kputs(" problemow\n"); }
    else kputs("OK, tablica partycji spojna\n");
    return problems;
}

/* ---------- properties ---------- */
static void dd_properties(void) {
    char line[72];
    kputs("Wlasciwosci (Disk Director):\n");
    dd_disk_line(line, dd_selected);
    kputs(line); kputs("\n");
    unsigned total = dd_disk_sectors(dd_selected);
    kputs("  rozmiar dysku: "); put_u(total >> 11);
    kputs(" MiB ("); put_u(total); kputs(" sektorow), wolne: ");
    put_u(dd_free_sectors(dd_selected) >> 11); kputs(" MiB\n");
    kputs("  status: "); kputs(dd_status_of(dd_selected));
    kputs(dd_selected == 0 ?
          " (apply = symulacja, zapis zablokowany)\n" :
          dd_selected == 1 ?
          " (apply = prawdziwe edycje MBR + weryfikacja)\n" :
          " (format JRK prawdziwy)\n");
    struct dd_part parts[8]; unsigned t = 0;
    int np = diskdirector_partitions(parts, 8, &t);
    int found = 0;
    for (int p = 0; p < np; p++) {
        if (parts[p].slot != dd_sel_part) continue;
        found = 1;
        kputs("  wybrana partycja p"); put_u((unsigned)parts[p].slot);
        kputs(" ("); kputs(parts[p].label); kputs(")\n");
        kputs("    start LBA: "); put_u(parts[p].start);
        kputs(" ("); put_u(parts[p].start >> 11); kputs(" MiB)\n");
        kputs("    rozmiar: "); put_u(parts[p].sectors >> 11);
        kputs(" MiB ("); put_u(parts[p].sectors); kputs(" sektorow)\n");
        kputs("    FS: "); kputs(parts[p].fs);
        kputs(", typ MBR: "); kputs(part_type_name(parts[p].type));
        kputs("\n    boot: "); kputs(parts[p].boot ? "tak" : "nie");
        kputs("\n    etykieta: "); kputs(parts[p].name);
        kputs(dd_selected == 2 ? " (JRK)\n" : " (rejestr RAM)\n");
    }
    if (!found) {
        kputs("  wybrana partycja p"); put_u((unsigned)dd_sel_part);
        kputs(": brak (wybierz: disks part pN)\n");
    }
    kputs("  operacje oczekujace: "); put_u((unsigned)dd_plan_count);
    kputs(" (disks plan)\n");
}

/* ---------- parsowanie operacji ---------- */
static int parse_num(const char *s, unsigned *out) {
    if (!s[0]) return 0;
    unsigned v = 0;
    for (int i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (unsigned)(s[i] - '0');
        if (v > 1048576) return 0;
    }
    *out = v;
    return 1;
}
static int parse_part(const char *s) {
    if ((s[0] == 'p' || s[0] == 'P') && s[1] >= '1' && s[1] <= '4' &&
        !s[2])
        return s[1] - '0';
    return 0;
}
static int op_kind_of(const char *s) {
    if (streq(s, "create") || streq(s, "utworz")) return DD_CREATE;
    if (streq(s, "delete") || streq(s, "usun")) return DD_DELETE;
    if (streq(s, "format") || streq(s, "formatuj")) return DD_FORMAT;
    if (streq(s, "resize") || streq(s, "rozmiar")) return DD_RESIZE;
    if (streq(s, "move") || streq(s, "przenies")) return DD_MOVE;
    if (streq(s, "convert") || streq(s, "konwertuj")) return DD_CONVERT;
    if (streq(s, "split") || streq(s, "podziel")) return DD_SPLIT;
    if (streq(s, "merge") || streq(s, "polacz")) return DD_MERGE;
    if (streq(s, "label") || streq(s, "etykieta")) return DD_LABEL;
    if (streq(s, "check") || streq(s, "sprawdz")) return DD_CHECK;
    return -1;
}
static int label_ok(const char *s) {
    int n = slen(s);
    if (n < 1 || n > 16) return 0;
    for (int i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}
/* Czy slot istnieje teraz albo moze powstac z planu (create/split)? */
static int dd_part_may_exist(int disk, int part) {
    if (disk == 2) return part == 1;
    unsigned char sec[512]; struct dd_entry e[4];
    if (!dd_read_mbr(disk, sec, e)) return 0;
    if (e[part - 1].type) return 1;
    for (int i = 0; i < dd_plan_count; i++)
        if (dd_plan[i].disk == disk &&
            (dd_plan[i].kind == DD_CREATE ||
             dd_plan[i].kind == DD_SPLIT))
            return 1;
    return 0;
}
static void dd_op_error(const char *msg) {
    kputs("disks op: "); kputs(msg); kputs("\n");
    security_event("disks op: ODMOWA (walidacja operacji)");
}
/* args po "op ": <operacja> [pN] [wartosc]. Zwraca 1 zawsze. */
static int dd_add_op(const char *args) {
    char tok[5][32]; int nt = 0;
    const char *s = args;
    while (*s && nt < 5) {
        while (*s == ' ') s++;
        if (!*s) break;
        int n = 0;
        while (s[n] && s[n] != ' ' && n < 31) {
            tok[nt][n] = s[n]; n++;
        }
        tok[nt][n] = 0;
        s += n;
        while (*s && *s != ' ') s++;
        nt++;
    }
    if (!nt) {
        dd_op_error("create|delete|format|resize|move|convert|"
                    "split|merge|label|check [pN] [wartosc]");
        return 1;
    }
    int kind = op_kind_of(tok[0]);
    if (kind < 0) {
        dd_op_error("nieznana operacja (create|delete|format|resize|"
                    "move|convert|split|merge|label|check, polskie: "
                    "utworz|usun|formatuj|rozmiar|przenies|konwertuj|"
                    "podziel|polacz|etykieta|sprawdz)");
        return 1;
    }
    if (dd_plan_count >= DD_MAX_PLAN) {
        dd_op_error("plan pelny (sudo disks apply albo disks undo)");
        return 1;
    }
    struct dd_op o;
    o.kind = kind; o.disk = dd_selected; o.part = 0; o.value = 0;
    o.arg[0] = 0;
    int idx = 1;
    if (kind != DD_CREATE && idx < nt && parse_part(tok[idx])) {
        o.part = parse_part(tok[idx]); idx++;
    } else if (kind != DD_CREATE && kind != DD_CHECK) {
        o.part = dd_sel_part;
    }
    const char *rest = idx < nt ? tok[idx] : 0;
    const char *rest2 = idx + 1 < nt ? tok[idx + 1] : 0;
    if (idx + 2 < nt) { dd_op_error("za duzo argumentow"); return 1; }
    switch (kind) {
    case DD_CREATE:
        o.value = 64;
        if (rest && parse_num(rest, &o.value)) rest = rest2;
        else if (rest && !fs_type_of(rest)) {
            dd_op_error("create [MiB] [jrk|fat32|linux|swap|ntfs]");
            return 1;
        }
        if (rest) {
            if (!fs_type_of(rest)) {
                dd_op_error("create: nieznany FS "
                            "(jrk|fat32|fat16|linux|swap|ntfs|esp)");
                return 1;
            }
            scpy(o.arg, rest, 24);
        } else scpy(o.arg, "linux", 24);
        if (o.value < 1) { dd_op_error("create: rozmiar min 1 MiB"); return 1; }
        break;
    case DD_DELETE: case DD_MERGE:
        if (rest) { dd_op_error("operacja bez wartosci: op <op> [pN]"); return 1; }
        break;
    case DD_FORMAT: case DD_CONVERT:
        if (rest) {
            if (!fs_type_of(rest)) {
                dd_op_error("FS: jrk|fat32|fat16|linux|swap|ntfs|esp");
                return 1;
            }
            scpy(o.arg, rest, 24);
        } else if (kind == DD_CONVERT) {
            dd_op_error("convert pN <jrk|fat32|linux|swap|ntfs|esp>");
            return 1;
        } else scpy(o.arg, dd_selected == 2 ? "jrk" : "linux", 24);
        break;
    case DD_RESIZE: case DD_MOVE: case DD_SPLIT:
        if (rest) {
            if (!parse_num(rest, &o.value) || o.value < 1) {
                dd_op_error(kind == DD_RESIZE ?
                    "resize [pN] <nowy rozmiar MiB>" :
                    kind == DD_MOVE ?
                    "move [pN] <nowy start MiB>" :
                    "split [pN] [rozmiar pierwszej czesci MiB]");
                return 1;
            }
        } else if (kind == DD_SPLIT) o.value = 0; /* polowa */
        /* resize/move bez wartosci (przycisk GUI): +16 MiB przy apply */
        break;
    case DD_LABEL:
        if (!rest || !label_ok(rest)) {
            dd_op_error("label [pN] <etykieta 1-16 znakow A-Za-z0-9_->");
            return 1;
        }
        scpy(o.arg, rest, 24);
        break;
    case DD_CHECK:
        if (rest) { dd_op_error("check [pN]"); return 1; }
        break;
    }
    /* walidacja dysku/partycji (check zawsze wolno - raport) */
    if (kind != DD_CHECK) {
        if (dd_selected != 2 && !dd_disk_sectors(dd_selected)) {
            dd_op_error("wybrany dysk niedostepny (disks select sdb)");
            return 1;
        }
        if (o.part && !dd_part_may_exist(dd_selected, o.part)) {
            dd_op_error("brak takiej partycji na wybranym dysku "
                        "(disks properties)");
            return 1;
        }
        if (dd_selected != 2) {
            unsigned char sec[512]; struct dd_entry e[4];
            if (dd_read_mbr(dd_selected, sec, e) && dd_is_gpt(e) &&
                dd_selected == 1) {
                dd_op_error("GPT: tylko odczyt/check, edycja "
                            "zablokowana");
                return 1;
            }
        }
    }
    dd_plan[dd_plan_count++] = o;
    char pl[64];
    diskdirector_pending_line(dd_plan_count - 1, pl, sizeof(pl));
    kputs("disks: operacja dodana do planu oczekujacego: ");
    kputs(pl);
    kputs("\nZastosuj: sudo disks apply; cofnij: disks undo; "
          "plan: disks plan\n");
    security_event("disks: operacja dodana do planu (Disk Director)");
    return 1;
}

/* ---------- apply ---------- */
/* Zapis MBR sdb + weryfikacja odczytem. 1 = OK. */
static int dd_write_mbr_verified(const unsigned char sec[512]) {
    if (!drivers_disk_write_sector_drive(1, 0, sec)) return 0;
    unsigned char back[512];
    if (!drivers_disk_read_sector_drive(1, 0, back)) return 0;
    for (int i = 0; i < 512; i++) if (back[i] != sec[i]) return 0;
    return 1;
}
static void dd_set_entry(unsigned char sec[512], int slot, int boot,
                         unsigned type, unsigned start, unsigned size) {
    unsigned char *e = sec + 446 + (slot - 1) * 16;
    for (int i = 0; i < 16; i++) e[i] = 0;
    if (!type || !size) return;
    e[0] = boot ? 0x80 : 0;
    e[1] = 0xFE; e[2] = 0xFF; e[3] = 0xFF;   /* CHS dummy */
    e[4] = (unsigned char)type;
    e[5] = 0xFE; e[6] = 0xFF; e[7] = 0xFF;
    wr32(e + 8, start);
    wr32(e + 12, size);
}
static int dd_overlaps(const struct dd_entry e[4], int self,
                       unsigned start, unsigned size) {
    for (int p = 0; p < 4; p++) {
        if (p == self - 1 || !e[p].type) continue;
        if (start < e[p].start + e[p].size &&
            e[p].start < start + size)
            return p + 1;
    }
    return 0;
}
static int dd_apply_fail(const struct dd_op *o, const char *why) {
    kputs("disks apply: "); kputs(dd_op_name(o->kind));
    if (o->part) { kputs(" p"); put_u((unsigned)o->part); }
    kputs(" na "); kputs(dd_disk_name(o->disk));
    kputs(" -> BLAD: "); kputs(why); kputs("\n");
    security_event("disks apply: BLAD operacji (Disk Director)");
    return 0;
}
/* Jedna operacja na sdb (prawdziwa edycja MBR). 1 = OK. */
static int dd_apply_sdb(const struct dd_op *o) {
    unsigned char sec[512]; struct dd_entry e[4];
    struct disk_info d;
    drivers_disk_info_n(1, &d);
    if (!d.present || !d.readable)
        return dd_apply_fail(o, "brak dysku /dev/sdb");
    if (!dd_read_mbr(1, sec, e))
        return dd_apply_fail(o, "odczyt MBR nieudany");
    if (dd_is_gpt(e) && o->kind != DD_CHECK)
        return dd_apply_fail(o, "GPT: tylko odczyt, edycja "
                                "zablokowana");
    sec[510] = 0x55; sec[511] = 0xAA;
    switch (o->kind) {
    case DD_CHECK:
        dd_check_report(1, o->part);
        return 1;
    case DD_LABEL:
        if (!e[o->part - 1].type)
            return dd_apply_fail(o, "brak partycji");
        scpy(dd_labels[1][o->part - 1], o->arg, 24);
        kputs("disks apply: label p"); put_u((unsigned)o->part);
        kputs("="); kputs(o->arg);
        kputs(" -> OK (rejestr RAM, MBR nie ma etykiet)\n");
        return 1;
    case DD_CREATE: {
        int slot = 0;
        unsigned end = 2048;
        for (int p = 0; p < 4; p++) {
            if (!e[p].type && !slot) slot = p + 1;
            if (e[p].type && e[p].start + e[p].size > end)
                end = e[p].start + e[p].size;
        }
        if (!slot) return dd_apply_fail(o, "brak wolnego slotu MBR "
                                           "(max 4 partycje)");
        unsigned start = (end + 2047) & ~2047u;
        unsigned size = o->value << 11;
        if (start + size > d.sectors || start + size < start)
            return dd_apply_fail(o, "brak miejsca na dysku");
        if (dd_overlaps(e, slot, start, size))
            return dd_apply_fail(o, "nachodzi na istniejaca partycje");
        dd_set_entry(sec, slot, 0, fs_type_of(o->arg), start, size);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        kputs("disks apply: create p"); put_u((unsigned)slot);
        kputs(" "); put_u(o->value); kputs("MiB "); kputs(o->arg);
        kputs(" start LBA "); put_u(start);
        kputs(" -> OK (MBR zapisany i zweryfikowany)\n");
        return 1;
    }
    case DD_DELETE:
        if (!e[o->part - 1].type)
            return dd_apply_fail(o, "brak partycji");
        dd_set_entry(sec, o->part, 0, 0, 0, 0);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        dd_labels[1][o->part - 1][0] = 0;
        kputs("disks apply: delete p"); put_u((unsigned)o->part);
        kputs(" -> OK (wpis MBR usuniety, dane niekasowane)\n");
        return 1;
    case DD_FORMAT: case DD_CONVERT: {
        struct dd_entry *en = &e[o->part - 1];
        if (!en->type) return dd_apply_fail(o, "brak partycji");
        dd_set_entry(sec, o->part, en->boot, fs_type_of(o->arg),
                     en->start, en->size);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        if (o->kind == DD_FORMAT) {
            static unsigned char zero[512];
            if (!drivers_disk_write_sector_drive(1, en->start, zero))
                return dd_apply_fail(o, "zerowanie pierwszego "
                                        "sektora nieudane");
            unsigned char back[512];
            if (!drivers_disk_read_sector_drive(1, en->start, back))
                return dd_apply_fail(o, "weryfikacja formatu nieudana");
            for (int i = 0; i < 512; i++)
                if (back[i]) return dd_apply_fail(o,
                    "weryfikacja formatu: sektor niezerowy");
        }
        kputs("disks apply: "); kputs(dd_op_name(o->kind));
        kputs(" p"); put_u((unsigned)o->part); kputs(" ");
        kputs(o->arg);
        kputs(o->kind == DD_FORMAT ?
              " -> OK (typ MBR + zerowanie 1. sektora, "
              "bez pelnego mkfs)\n" :
              " -> OK (zmiana typu MBR, dane nietkniete)\n");
        return 1;
    }
    case DD_RESIZE: {
        struct dd_entry *en = &e[o->part - 1];
        if (!en->type) return dd_apply_fail(o, "brak partycji");
        unsigned mib = o->value ? o->value : (en->size >> 11) + 16;
        unsigned size = mib << 11;
        if (en->start + size > d.sectors)
            return dd_apply_fail(o, "nowy rozmiar poza dyskiem");
        if (dd_overlaps(e, o->part, en->start, size))
            return dd_apply_fail(o, "nachodzi na sasiednia partycje");
        dd_set_entry(sec, o->part, en->boot, en->type,
                     en->start, size);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        kputs("disks apply: resize p"); put_u((unsigned)o->part);
        kputs(" "); put_u(mib);
        kputs("MiB -> OK (wpis MBR; FS nie jest powiekszany)\n");
        return 1;
    }
    case DD_MOVE: {
        struct dd_entry *en = &e[o->part - 1];
        if (!en->type) return dd_apply_fail(o, "brak partycji");
        unsigned mib = o->value ? o->value : (en->start >> 11) + 16;
        unsigned start = mib << 11;
        if (start < 2048)
            return dd_apply_fail(o, "start min 1 MiB (ochrona MBR)");
        if (start + en->size > d.sectors)
            return dd_apply_fail(o, "po przesunieciu poza dyskiem");
        if (dd_overlaps(e, o->part, start, en->size))
            return dd_apply_fail(o, "nachodzi na inna partycje");
        dd_set_entry(sec, o->part, en->boot, en->type,
                     start, en->size);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        kputs("disks apply: move p"); put_u((unsigned)o->part);
        kputs(" start "); put_u(mib);
        kputs("MiB -> OK (tylko wpis MBR, BEZ kopiowania danych)\n");
        return 1;
    }
    case DD_SPLIT: {
        struct dd_entry *en = &e[o->part - 1];
        if (!en->type) return dd_apply_fail(o, "brak partycji");
        int slot = 0;
        for (int p = 0; p < 4; p++)
            if (!e[p].type && !slot) slot = p + 1;
        if (!slot) return dd_apply_fail(o, "brak wolnego slotu MBR");
        if (en->size < 4096)
            return dd_apply_fail(o, "partycja za mala do podzialu "
                                    "(min 2 MiB)");
        unsigned first = o->value ? (o->value << 11)
                                  : ((en->size / 2) & ~2047u);
        if (first < 2048 || first + 2048 > en->size)
            return dd_apply_fail(o, "zly rozmiar pierwszej czesci");
        unsigned type = en->type, start = en->start;
        int boot = en->boot;
        dd_set_entry(sec, o->part, boot, type, start, first);
        dd_set_entry(sec, slot, 0, type, start + first,
                     en->size - first);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        kputs("disks apply: split p"); put_u((unsigned)o->part);
        kputs(" -> p"); put_u((unsigned)o->part); kputs(" ");
        put_u(first >> 11); kputs("MiB + p"); put_u((unsigned)slot);
        kputs(" "); put_u((en->size - first) >> 11);
        kputs("MiB -> OK (MBR zweryfikowany)\n");
        return 1;
    }
    case DD_MERGE: {
        struct dd_entry *en = &e[o->part - 1];
        if (!en->type) return dd_apply_fail(o, "brak partycji");
        int next = 0;
        for (int p = 0; p < 4; p++) {
            if (p == o->part - 1 || !e[p].type) continue;
            if (e[p].start == en->start + en->size) next = p + 1;
        }
        if (!next) return dd_apply_fail(o,
            "brak sasiedniej partycji tuz za ta (merge wymaga "
            "stycznosci)");
        unsigned size = en->size + e[next - 1].size;
        dd_set_entry(sec, o->part, en->boot, en->type,
                     en->start, size);
        dd_set_entry(sec, next, 0, 0, 0, 0);
        if (!dd_write_mbr_verified(sec))
            return dd_apply_fail(o, "zapis/weryfikacja MBR nieudane");
        dd_labels[1][next - 1][0] = 0;
        kputs("disks apply: merge p"); put_u((unsigned)o->part);
        kputs("+p"); put_u((unsigned)next); kputs(" = ");
        put_u(size >> 11);
        kputs("MiB -> OK (wpis MBR; FS nie jest powiekszany)\n");
        return 1;
    }
    }
    return dd_apply_fail(o, "nieobslugiwana operacja");
}
static int dd_apply_one(const struct dd_op *o) {
    if (o->disk == 0) {
        if (o->kind == DD_CHECK) {
            dd_check_report(0, o->part);
            return 1;
        }
        kputs("disks apply: "); kputs(dd_op_name(o->kind));
        if (o->part) { kputs(" p"); put_u((unsigned)o->part); }
        kputs(" na /dev/sda -> SYMULACJA (dysk live chroniony, "
              "nic nie zmieniono)\n");
        return 1;
    }
    if (o->disk == 2) {
        if (o->kind == DD_CHECK) { dd_check_report(2, o->part); return 1; }
        if (o->kind == DD_LABEL) {
            scpy(dd_labels[2][0], o->arg, 24);
            kputs("disks apply: label p1="); kputs(o->arg);
            kputs(" -> OK (etykieta JRK w RAM)\n");
            return 1;
        }
        if (o->kind == DD_FORMAT) {
            kputs("disks apply: format p1 jrk na /dev/ram0 -> "
                  "REALNY format JRK\n");
            fs_handle("mkfs.jrk");
            fs_handle("mount /dev/ram0 /mnt/jrk");
            return 1;
        }
        return dd_apply_fail(o, "ram0 to jeden wolumin JRK - "
                                "operacja niedostepna");
    }
    return dd_apply_sdb(o);
}
static int dd_apply(void) {
    if (!dd_plan_count) {
        kputs("disks apply: brak operacji oczekujacych "
              "(sudo disks op ...)\n");
        return 1;
    }
    int ok = 0, fail = 0, keep = 0;
    struct dd_op plan[DD_MAX_PLAN];
    int n = dd_plan_count;
    for (int i = 0; i < n; i++) plan[i] = dd_plan[i];
    dd_plan_count = 0;
    for (int i = 0; i < n; i++) {
        if (dd_apply_one(&plan[i])) ok++;
        else { fail++; dd_plan[keep++] = plan[i]; }
    }
    dd_plan_count = keep;
    kputs("disks apply: zakonczono, OK "); put_u((unsigned)ok);
    kputs(", bledy "); put_u((unsigned)fail);
    if (keep) kputs(" (nieudane zostaja w planie: disks plan)");
    kputs("\n");
    security_event(fail ? "disks apply: plan z bledami (Disk Director)"
                        : "disks apply: plan zastosowany (Disk Director)");
    return 1;
}
static void dd_plan_list(void) {
    if (!dd_plan_count) {
        kputs("disks plan: brak operacji oczekujacych\n");
        return;
    }
    kputs("Operacje oczekujace (plan Disk Director):\n");
    for (int i = 0; i < dd_plan_count; i++) {
        char pl[64];
        diskdirector_pending_line(i, pl, sizeof(pl));
        kputs("  "); put_u((unsigned)(i + 1)); kputs(". ");
        kputs(pl); kputs("\n");
    }
    kputs("Zastosuj: sudo disks apply; cofnij ostatnia: disks undo; "
          "wszystko: disks undo wszystko\n");
}

static void dd_help(void) {
    kputs("disks / dyski / diskdirector / acronis - zarzadzanie "
          "dyskami GUI w stylu Acronis Disk Director\n");
    kputs("  disks                     - okno GUI (lista dyskow, pasek "
          "partycji, tabela, plan)\n");
    kputs("  disks list|status         - lista dyskow i partycji\n");
    kputs("  disks select sda|sdb|ram0 - wybierz dysk\n");
    kputs("  disks part pN             - wybierz partycje (tez "
          "select-part pN)\n");
    kputs("  disks properties          - szczegoly dysku i wybranej "
          "partycji\n");
    kputs("  disks check [pN]          - prawdziwy odczyt: MBR 0x55AA, "
          "zakresy, nakladanie, FS\n");
    kputs("  disks plan                - operacje oczekujace\n");
    kputs("  sudo disks op <operacja> [pN] [wartosc] - dodaj do planu:\n");
    kputs("    create [MiB] [fs]       - nowa partycja (domyslnie "
          "64 MiB linux)\n");
    kputs("    delete [pN]             - usun wpis partycji\n");
    kputs("    format [pN] [fs]        - typ MBR + zerowanie 1. "
          "sektora (fs: jrk|fat32|linux|swap|ntfs)\n");
    kputs("    resize [pN] [MiB]       - nowy rozmiar (bez MiB: +16)\n");
    kputs("    move [pN] [MiB]         - nowy start MiB (bez: +16; "
          "tylko wpis MBR)\n");
    kputs("    convert [pN] <fs>       - zmiana typu MBR\n");
    kputs("    split [pN] [MiB]        - podziel na dwie (domyslnie "
          "polowa)\n");
    kputs("    merge [pN]              - polacz z nastepna styczna\n");
    kputs("    label [pN] <etykieta>   - etykieta (rejestr RAM)\n");
    kputs("    check [pN]              - sprawdz w planie\n");
    kputs("    polskie aliasy: utworz|usun|formatuj|rozmiar|przenies|"
          "konwertuj|podziel|polacz|etykieta|sprawdz\n");
    kputs("  sudo disks apply          - zastosuj plan: sda symulacja "
          "(live chroniony), sdb prawdziwe edycje MBR z weryfikacja, "
          "ram0 format JRK\n");
    kputs("  disks undo [ostatnia|wszystko] - cofnij plan\n");
    kputs("  disks gui dropdown|choose <dysk>|plus|minus|status - "
          "kontrolki GUI (+/- partycja)\n");
    kputs("  disks -help|--help|help   - ta pomoc; man disks - manual\n");
    kputs("Przyklady: sudo disks op create 64; sudo disks op split "
          "p1; sudo disks op label p1 DANE; sudo disks apply\n");
}
static void dd_man(void) {
    kputs("MANUAL: disks(1) - ArmaniOS\n");
    kputs("NAZWA\n  disks, dyski, diskdirector, acronis - zarzadzanie "
          "dyskami GUI w stylu Acronis Disk Director\n");
    kputs("SKLADNIA\n  disks [list|status|select sda|sdb|ram0|part pN|"
          "properties|check [pN]|plan|op <operacja> [pN] [wartosc]|"
          "apply|undo [ostatnia|wszystko]]\n");
    kputs("OPIS\n  Okno GUI: ciemnoniebieski naglowek, toolbar operacji "
          "(Utworz/Usun/Formatuj/Rozmiar/Przenies/Podziel/Polacz/"
          "Etykieta/Sprawdz/Zastosuj/Cofnij), lista dyskow po lewej, "
          "graficzny pasek partycji z segmentem nieprzydzielonym, "
          "tabela Partycja/FS/Rozmiar/Boot/Etykieta/Status, panel "
          "operacji oczekujacych i pasek statusu. Klik myszy: toolbar "
          "dodaje operacje do planu prawdziwymi komendami sudo disks "
          "op ..., klik dysku wybiera dysk, klik segmentu wybiera "
          "partycje; kontrolki GUI 5.7 (dropdown dysku, +/- partycja) "
          "na dole okna.\n");
    kputs("  Operacje ida do planu oczekujacego (max 12), dopiero "
          "sudo disks apply je wykonuje; disks undo cofa ostatnia "
          "albo wszystko. Operacje: create [MiB] [fs], delete, format, "
          "resize, move, convert, split, merge, label, check (polskie "
          "aliasy utworz/usun/formatuj/rozmiar/przenies/konwertuj/"
          "podziel/polacz/etykieta/sprawdz). Bez sudo nie ma op/apply; "
          "plan, apply i odmowy trafiaja do audytu security. Agent "
          "wykona mutacje tylko z uprawnieniem dyski.\n");
    kputs("BEZPIECZENSTWO I OGRANICZENIA\n"
          "  /dev/sda (dysk live) jest zawsze chroniony: apply to "
          "symulacja bez zapisu, check to prawdziwy odczyt. "
          "/dev/sdb (cel, nie-live): prawdziwe edycje tablicy MBR "
          "(create w wolnym slocie po ostatniej partycji, delete, "
          "resize, move, split, merge ze styczna, format = typ + "
          "zerowanie pierwszego sektora, convert = typ) zapisywane "
          "sektorem i weryfikowane odczytem; bledy sa raportowane, "
          "nieudane operacje zostaja w planie. Move zmienia tylko "
          "wpis MBR, BEZ kopiowania danych. Resize/merge nie "
          "powiekszaja systemu plikow. Format nie robi pelnego mkfs "
          "obcego FS. Etykiety zyja w rejestrze RAM (MBR nie ma "
          "etykiet) i znikaja po reboot. /dev/ram0: prawdziwy format "
          "JRK, label i check; pozostale operacje niedostepne (jeden "
          "wolumin). GPT (wpis ochronny 0xEE) tylko odczyt/check, "
          "bez edycji.\n");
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
    if (streq(args, "list") || streq(args, "status")) {
        char lines[24][72]; int n = diskdirector_lines(lines, 24);
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        return 1;
    }
    if (starts(args, "select ")) {
        const char *d = args + 7;
        if (streq(d, "sda") || streq(d, "/dev/sda")) dd_selected = 0;
        else if (streq(d, "sdb") || streq(d, "/dev/sdb")) dd_selected = 1;
        else if (streq(d, "ram0") || streq(d, "/dev/ram0") ||
                 streq(d, "jrk")) dd_selected = 2;
        else if (parse_part(d)) {
            dd_sel_part = parse_part(d);
            kputs("disks: wybrana partycja p");
            put_u((unsigned)dd_sel_part); kputs("\n");
            return 1;
        }
        else { kputs("disks select: sda|sdb|ram0\n"); return 1; }
        kputs("disks: wybrany dysk ");
        kputs(dd_disk_name(dd_selected)); kputs("\n");
        return 1;
    }
    if (starts(args, "part ") || starts(args, "select-part ")) {
        const char *d = starts(args, "part ") ? args + 5 : args + 12;
        int p = parse_part(d);
        if (!p) { kputs("disks part: p1|p2|p3|p4\n"); return 1; }
        dd_sel_part = p;
        kputs("disks: wybrana partycja p"); put_u((unsigned)p);
        kputs(" na "); kputs(dd_disk_name(dd_selected)); kputs("\n");
        return 1;
    }
    if (streq(args, "properties") || starts(args, "properties ")) {
        const char *d = streq(args, "properties") ? "" : args + 11;
        if (streq(d, "sda")) dd_selected = 0;
        else if (streq(d, "sdb")) dd_selected = 1;
        else if (streq(d, "ram0")) dd_selected = 2;
        else if (parse_part(d)) dd_sel_part = parse_part(d);
        dd_properties();
        return 1;
    }
    if (streq(args, "check") || starts(args, "check ")) {
        int p = streq(args, "check") ? 0 : parse_part(args + 6);
        if (!streq(args, "check") && !p) {
            kputs("disks check: [p1|p2|p3|p4]\n");
            return 1;
        }
        dd_check_report(dd_selected, p);
        return 1;
    }
    if (streq(args, "plan")) { dd_plan_list(); return 1; }
    if (starts(args, "op ")) return dd_add_op(args + 3);
    if (streq(args, "op")) return dd_add_op("");
    if (streq(args, "undo") || streq(args, "undo ostatnia") ||
        streq(args, "undo last")) {
        if (!dd_plan_count) {
            kputs("disks undo: plan pusty\n");
            return 1;
        }
        char pl[64];
        diskdirector_pending_line(dd_plan_count - 1, pl, sizeof(pl));
        dd_plan_count--;
        kputs("disks undo: cofnieto ostatnia operacje: ");
        kputs(pl); kputs(" (zostalo ");
        put_u((unsigned)dd_plan_count); kputs(")\n");
        security_event("disks undo: cofnieto operacje z planu");
        return 1;
    }
    if (streq(args, "undo wszystko") || streq(args, "undo all")) {
        dd_plan_count = 0;
        kputs("disks undo: caly plan cofniety, nic nie zmieniono\n");
        security_event("disks undo: cofnieto caly plan");
        return 1;
    }
    if (streq(args, "apply")) return dd_apply();
    kputs("disks: nieznana opcja (disks -help)\n");
    return 1;
}

/* ================= python-pip (moduly Pythona) ================= */
struct pip_pkg {
    const char *name, *import_name, *version, *update_version, *desc;
    int installed, upgraded;
};
static struct pip_pkg pip_repo[] = {
    { "requests", "requests", "2.32", "2.33", "klient HTTP (modul zastepczy; prawdziwy HTTP: curl)", 0, 0 },
    { "numpy", "numpy", "1.26", "2.0", "tablice i matematyka (podzbior)", 0, 0 },
    { "pandas", "pandas", "2.2", "2.3", "dane tabelaryczne (podzbior)", 0, 0 },
    { "flask", "flask", "3.0", "3.1", "framework WWW (modul zastepczy)", 0, 0 },
    { "pygame", "pygame", "2.5", "2.6", "gry 2D (modul zastepczy)", 0, 0 },
    { "pillow", "PIL", "10.3", "11.0", "obrazy (import PIL)", 0, 0 },
    { "matplotlib", "matplotlib", "3.8", "3.9", "wykresy (modul zastepczy)", 0, 0 },
    { "beautifulsoup4", "bs4", "4.12", "4.13", "parser HTML (import bs4)", 0, 0 },
    { "cryptography", "cryptography", "42.0", "43.0", "kryptografia (modul zastepczy)", 0, 0 },
    { "pyserial", "serial", "3.5", "3.6", "port szeregowy (import serial)", 0, 0 },
    { "html5lib", "html5lib", "1.1", "1.2", "parser HTML5 (wspolpraca z Brave/silnikiem HTML)", 0, 0 },
    { "dukpy", "dukpy", "0.3", "0.4", "JavaScript z Pythona (silnik Brave userspace)", 0, 0 },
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
static int pip_handle(const char *args);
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
/* appclass ensure (7.0): modul pip wymagany przez program. */
int pip_package_exists(const char *name) { return pip_find(name) != 0; }
int pip_ensure_package(const char *name) {
    struct pip_pkg *p = pip_find(name);
    if (!p) return 0;
    if (p->installed) return 1;
    char line[64]; scpy(line, "install ", 64); scat(line, p->name, 64);
    pip_handle(line);
    return p->installed;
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
    kputs("Uwaga: repo wbudowane (pobieranie pip nie wpiete), moduly\n");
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
        appclass_install_event("pip", p->name, p->desc, p->import_name);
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
    if (streq(line, "man disks") || streq(line, "man dyski") ||
        streq(line, "man diskdirector") ||
        streq(line, "man acronis")) { dd_man(); return 1; }
    return 0;
}
