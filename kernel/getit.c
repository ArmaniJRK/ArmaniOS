/* getit - natywny menedzer pakietow ArmaniOS, wzorowany na APT.
 *
 * Uczciwy zakres: kernel nie ma jeszcze filesystemu ani sieci, wiec
 * repozytorium pakietow jest wbudowane w obraz kernela, a "pakiety"
 * to wbudowane programy. Instalacja = aktywacja pakietu w RAM,
 * remove = dezaktywacja. Baza zainstalowanych trzymana jest w RAM
 * i znika po reboot. Komendy zainstalowanych pakietow dzialaja
 * w shellu jak zwykle komendy.
 */
#include "arch.h"
#include "getit.h"
#include "security.h"
#include "fs.h"
#include "users.h"

/* ---------- male narzedzia ---------- */

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int starts(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static int contains(const char *s, const char *sub) {
    if (!*sub) return 1;
    for (; *s; s++) {
        const char *a = s, *b = sub;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

static void putnum(long v) {
    char buf[24];
    int i = 0;
    if (v == 0) { kputs("0"); return; }
    if (v < 0) { kputs("-"); v = -v; }
    while (v > 0 && i < (int)sizeof(buf)) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i > 0) {
        char c[2] = { buf[--i], 0 };
        kputs(c);
    }
}

/* Parsuje liczbe calkowita, przesuwa wskaznik. Zwraca 1 przy sukcesie. */
static int parse_long(const char **p, long *out) {
    const char *s = *p;
    int neg = 0, any = 0;
    long v = 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; any = 1; }
    if (!any) return 0;
    *out = neg ? -v : v;
    *p = s;
    return 1;
}

/* ---------- pakiety wbudowane ---------- */

static unsigned long session_commands;
static char note_buf[128];
static unsigned long rng_state = 0x2545F491u;

void getit_tick(void) { session_commands++; }

static void cmd_hello(const char *args) {
    (void)args;
    kputs("Czesc z pakietu hello! ArmaniOS dziala na ");
    kputs(arch_name());
    kputs(".\n");
}

static void cmd_calc(const char *args) {
    long a, b;
    const char *p = args;
    if (!parse_long(&p, &a)) { kputs("uzycie: calc <a> <+|-|*|/> <b>\n"); return; }
    while (*p == ' ') p++;
    char op = *p;
    if (op != '+' && op != '-' && op != '*' && op != '/') {
        kputs("uzycie: calc <a> <+|-|*|/> <b>\n");
        return;
    }
    p++;
    if (!parse_long(&p, &b)) { kputs("uzycie: calc <a> <+|-|*|/> <b>\n"); return; }
    if (op == '/' && b == 0) { kputs("calc: dzielenie przez zero\n"); return; }
    long r = (op == '+') ? a + b : (op == '-') ? a - b
           : (op == '*') ? a * b : a / b;
    putnum(a); kputs(" ");
    char ops[2] = { op, 0 }; kputs(ops); kputs(" ");
    putnum(b); kputs(" = "); putnum(r); kputs("\n");
}

static void cmd_czas(const char *args) {
    (void)args;
    kputs("sesja: ");
    putnum((long)session_commands);
    kputs(" komend od startu (brak timera w kernelu, to licznik komend)\n");
}

static void cmd_notatka(const char *args) {
    if (!*args) {
        if (note_buf[0]) { kputs("notatka: "); kputs(note_buf); kputs("\n"); }
        else kputs("notatka pusta. Zapisz: notatka <tekst>\n");
        return;
    }
    int i = 0;
    while (args[i] && i < (int)sizeof(note_buf) - 1) {
        note_buf[i] = args[i];
        i++;
    }
    note_buf[i] = 0;
    kputs("Zapisano notatke w RAM (zniknie po reboot).\n");
}

static void cmd_los(const char *args) {
    long max = 100;
    const char *p = args;
    if (*args && parse_long(&p, &max) && max < 1) max = 1;
    rng_state = rng_state * 1664525u + 1013904223u + session_commands;
    long r = (long)((rng_state >> 16) % (unsigned long)max) + 1;
    kputs("wylosowano: ");
    putnum(r);
    kputs(" (1..");
    putnum(max);
    kputs(")\n");
}

static void cmd_monitor(const char *args);

typedef void (*cmd_fn)(const char *args);

struct package {
    const char *name;
    const char *version;
    const char *desc;
    const char *command;   /* komenda shella po instalacji */
    const char *depends;   /* nazwa pakietu-zaleznosci albo 0 */
    cmd_fn run;
    int installed;
    unsigned checksum;  /* FNV-1a: nazwa+wersja+opis+komenda */
    const char *update_version; /* nowsza wersja w repo (aktualizacja) */
    int upgraded;               /* zainstalowana jest najnowsza */
};

static void cmd_amd_pkg(const char *args) {
    (void)args;
    kputs("Pakiet AMD (zrodlo amd w getit sources): wpis indeksu, "
          "pobieranie mikrokodu/firmware niedostepne; wykrywanie "
          "sprzetu: amd-info, amd-gpu.\n");
}
static void cmd_kali(const char *args) {
    (void)args;
    kputs("Pakiet z repozytorium Kali Linux (zrodlo kali w getit "
          "sources). Pobieranie pakietow nie jest jeszcze wpiete "
          "w stack TCP/IP (HTTP dziala: curl), "
          "pakiet jest wpisem indeksu, nie pobrana zawartoscia.\n");
}

/* Wbudowane repozytorium pakietow (indeks). */
static struct package repo[] = {
    { "hello",    "1.0", "powitanie z nazwa architektury",
      "hello", 0, cmd_hello, 0, 0x558FA688u, "1.1", 0 },
    { "calc",     "1.2", "kalkulator liczb calkowitych: calc <a> <op> <b>",
      "calc", 0, cmd_calc, 0, 0xCA2A7F99u, "1.3", 0 },
    { "czas",     "0.5", "licznik komend sesji (brak timera w kernelu)",
      "czas", 0, cmd_czas, 0, 0xD3795ABAu, "0.6", 0 },
    { "notatnik", "0.9", "notatka w RAM: notatka <tekst>, notatka pokazuje",
      "notatka", "hello", cmd_notatka, 0, 0x4F5724EDu, "1.0", 0 },
    { "los",      "1.1", "losowanie liczby: los [max]",
      "los", 0, cmd_los, 0, 0x25EEA3F3u, "1.2", 0 },
    { "monitor",  "0.3", "status systemu i zainstalowanych pakietow",
      "monitor", "calc", cmd_monitor, 0, 0xFD50DB58u, "0.4", 0 },
    /* Pakiety z repozytorium Kali Linux (zrodlo kali ponizej):
       wpisy indeksu, pobieranie bez sieci niedostepne (stub). */
    { "kali-themes", "2024.4",
      "motywy Kali Linux (repo kali, bez sieci: stub)",
      "kali-themes", 0, cmd_kali, 0, 0xEF89A93Bu, "2025.1", 0 },
    { "kali-wallpapers", "2024.4",
      "tapety Kali Linux (repo kali, bez sieci: stub)",
      "kali-wallpapers", 0, cmd_kali, 0, 0x6748BA65u, "2025.1", 0 },
    { "amd-microcode", "1.0",
      "mikrokod CPU AMD (zrodlo amd, bez sieci: stub)",
      "amd-microcode", 0, cmd_amd_pkg, 0, 0x6EA042FBu, "1.1", 0 },
    { "amdgpu-firmware", "1.0",
      "firmware GPU AMD/ATI (zrodlo amd, bez sieci: stub)",
      "amdgpu-firmware", 0, cmd_amd_pkg, 0, 0x7AD91937u, "1.1", 0 },
    { "amd-tools", "1.0",
      "narzedzia AMD64: amd-info i amd-gpu (zrodlo amd)",
      "amd-tools", 0, cmd_amd_pkg, 0, 0x0B6CACF8u, "1.1", 0 },
    { "kali-menu", "2024.4",
      "menu aplikacji Kali Linux (repo kali, bez sieci: stub)",
      "kali-menu", 0, cmd_kali, 0, 0xA3E9E57Bu, "2025.1", 0 },
};
#define NPKG (int)(sizeof(repo) / sizeof(repo[0]))

static void cmd_monitor(const char *args) {
    (void)args;
    int n = 0;
    for (int i = 0; i < NPKG; i++) if (repo[i].installed) n++;
    kputs("ArmaniOS na ");
    kputs(arch_name());
    kputs(", pakietow zainstalowanych: ");
    putnum(n);
    kputs("/");
    putnum(NPKG);
    kputs(", komend sesji: ");
    putnum((long)session_commands);
    kputs("\n");
}

static unsigned pkg_checksum(struct package *p) {
    unsigned h = 2166136261u;
    const char *parts[4] = { p->name, p->version, p->desc, p->command };
    for (int i = 0; i < 4; i++)
        for (const char *q = parts[i]; *q; q++) {
            h ^= (unsigned char)*q; h *= 16777619u;
        }
    return h;
}
unsigned getit_package_version(const char *name) {
    for (int i = 0; i < NPKG; i++) {
        if (!streq(repo[i].name, name)) continue;
        unsigned major = 0, minor = 0;
        const char *v = repo[i].version;
        while (*v >= '0' && *v <= '9') major = major * 10 + (unsigned)(*v++ - '0');
        if (*v == '.') v++;
        while (*v >= '0' && *v <= '9') minor = minor * 10 + (unsigned)(*v++ - '0');
        return (major << 16) | minor;
    }
    return 0;
}
void getit_integrity(int *ok, int *total) {
    *ok = 0; *total = NPKG;
    for (int i = 0; i < NPKG; i++)
        if (repo[i].checksum == pkg_checksum(&repo[i])) (*ok)++;
}

static struct package *find_pkg(const char *name) {
    for (int i = 0; i < NPKG; i++)
        if (streq(repo[i].name, name)) return &repo[i];
    return 0;
}


/* ---------- zrodla instalacji (sources) + sterowniki 3rd party --- */
struct source { char name[24]; char url[96]; int used; };
#define MAX_SOURCES 16
static struct source sources[MAX_SOURCES] = {
    { "armanios", "builtin://armanios/repo (wbudowane w kernel)", 1 },
    { "kali", "http://http.kali.org/kali kali-rolling main contrib "
              "non-free non-free-firmware", 1 },
    { "amd", "https://www.amd.com/en/support/download/drivers.html "
             "(CPU/GPU/chipset AMD64)", 1 },
};
int getit_add_source(const char *name, const char *url) {
    for (int i = 0; i < MAX_SOURCES; i++)
        if (sources[i].used) {
            int same = 1;
            const char *a = sources[i].name, *b = name;
            while (*a && *b) { if (*a++ != *b++) same = 0; }
            if (same && *a == *b) return 0;   /* bez dublowania */
        }
    for (int i = 0; i < MAX_SOURCES; i++) {
        if (sources[i].used) continue;
        int n = 0;
        while (name[n] && n < 23) { sources[i].name[n] = name[n]; n++; }
        sources[i].name[n] = 0;
        n = 0;
        while (url[n] && n < 95) { sources[i].url[n] = url[n]; n++; }
        sources[i].url[n] = 0;
        sources[i].used = 1;
        return 1;
    }
    return 0;
}
void getit_print_sources(void) {
    kputs("Zrodla instalacji getit (sources):\n");
    for (int i = 0; i < MAX_SOURCES; i++)
        if (sources[i].used) {
            kputs("  deb "); kputs(sources[i].name);
            kputs(" "); kputs(sources[i].url); kputs("\n");
        }
    kputs("Pobieranie pakietow ze zrodel sieciowych jeszcze nie wpiete - zrodla "
          "(armanios, kali, producenci 3rd party) sa wpisane, "
          "pobieranie pakietow/sterownikow to stub.\n");
}
/* Producenci sterownikow 3rd party i ich oficjalne zrodla. */
static const struct { const char *id, *name, *url; } thirdparty[] = {
    { "amd",      "AMD (GPU/CPU)",
      "https://www.amd.com/en/support/download/drivers.html" },
    { "intel",    "Intel (GPU/Wi-Fi/BT/Ethernet)",
      "https://www.intel.com/content/www/us/en/download-center/home.html" },
    { "nvidia",   "NVIDIA (GPU)",
      "https://www.nvidia.com/en-us/drivers/" },
    { "broadcom", "Broadcom (Wi-Fi/BT/Ethernet)",
      "https://www.broadcom.com/support/download-search" },
    { "marvell",  "Marvell (Ethernet/Wi-Fi)",
      "https://www.marvell.com/support/downloads.html" },
    { "realtek",  "Realtek (Ethernet/Wi-Fi/BT)",
      "https://www.realtek.com/en/downloads" },
    { "qualcomm", "Qualcomm/Atheros (Wi-Fi/BT)",
      "https://www.qualcomm.com/support" },
    { "mediatek", "MediaTek (Wi-Fi/BT)",
      "https://www.mediatek.com/products/connectivity" },
};
int getit_thirdparty_count(void) {
    return (int)(sizeof(thirdparty) / sizeof(thirdparty[0]));
}
const char *getit_thirdparty_id(int i) { return thirdparty[i].id; }
const char *getit_thirdparty_name(int i) { return thirdparty[i].name; }
const char *getit_thirdparty_url(int i) { return thirdparty[i].url; }

static int index_updated;

/* ---------- komendy getit ---------- */

static void getit_help(void) {
    kputs("getit - menedzer pakietow ArmaniOS (wzorowany na APT)\n");
    kputs("  getit update          - odswiez indeks pakietow\n");
    kputs("  getit list            - lista pakietow (i ktore zainstalowane)\n");
    kputs("  getit search <tekst>  - szukaj w nazwach i opisach\n");
    kputs("  getit show <pakiet>   - szczegoly pakietu\n");
    kputs("  getit install <pakiet>- zainstaluj (aktywuj w RAM, wymaga sudo)\n");
    kputs("  getit remove <pakiet> - usun (dezaktywuj)\n");
    kputs("  getit upgrade [pakiet]- aktualizacja newest-wins (sudo)\n");
    kputs("  getit gui             - lista programow GUI (programy)\n");
    kputs("  getit sources         - zrodla instalacji (sources.list)\n");
    kputs("  getit drivers         - sterowniki 3rd party (producenci)\n");
    kputs("  getit install <plik.deb> - instalator .deb (sudo)\n");
    kputs("  apt = alias getit (apt install ./plik.deb)\n");
    kputs("  dpkg -i/-l/-r/--info/--example - pakiety .deb\n");
    kputs("Uwaga: repozytorium jest wbudowane w kernel; pobieranie\n");
    kputs("pakietow przez stack TCP/IP to kolejny etap.\n");
    kputs("w kernel, a zainstalowane pakiety trzymane sa w RAM\n");
    kputs("i znikaja po reboot.\n");
}

static void print_pkg_line(struct package *p) {
    kputs(p->installed ? (p->upgraded ? "[aktualny]      "
                                      : "[aktualizacja]  ")
                       : "[dostepny]      ");
    kputs(p->name);
    kputs(" ");
    kputs(p->installed && p->upgraded ? p->update_version : p->version);
    if (p->installed && !p->upgraded) {
        kputs(" -> "); kputs(p->update_version);
    }
    kputs(" - ");
    kputs(p->desc);
    kputs("\n");
}

static void do_update(void) {
    index_updated = 1;
    kputs("Pobieranie indeksu pakietow... (repo wbudowane w kernel)\n");
    kputs("Czytanie list pakietow... Gotowe. Pakietow w repo: ");
    putnum(NPKG);
    kputs("\n");
}

static void do_install(struct package *p, int depth) {
    if (security_lockdown_active()) {
        kputs("getit: tryb lockdown - instalowanie zablokowane\n");
        security_event("getit install: ODMOWA (lockdown)");
        return;
    }
    if (p->checksum != pkg_checksum(p)) {
        kputs("getit: INTEGRALNOSC pakietu "); kputs(p->name);
        kputs(" naruszona - instalacja odrzucona\n");
        security_event("getit install: integralnosc naruszona, odrzucono");
        return;
    }
    if (p->installed) {
        kputs(p->name);
        kputs(" jest juz zainstalowany.\n");
        return;
    }
    if (p->depends && depth < NPKG) {
        struct package *dep = find_pkg(p->depends);
        if (dep && !dep->installed) {
            kputs("Zaleznosc: instaluje najpierw ");
            kputs(dep->name);
            kputs("\n");
            do_install(dep, depth + 1);
        }
    }
    kputs("Instalowanie ");
    kputs(p->name);
    kputs(" (");
    kputs(p->version);
    kputs(")...\n");
    p->installed = 1; p->upgraded = 0;
    kputs("Gotowe. Nowa komenda w shellu: ");
    kputs(p->command);
    kputs("\n");
}

static void do_remove(struct package *p) {
    if (security_lockdown_active()) {
        kputs("getit: tryb lockdown - usuwanie zablokowane\n");
        security_event("getit remove: ODMOWA (lockdown)");
        return;
    }
    if (!p->installed) {
        kputs(p->name);
        kputs(" nie jest zainstalowany.\n");
        return;
    }
    for (int i = 0; i < NPKG; i++) {
        if (repo[i].installed && repo[i].depends &&
            streq(repo[i].depends, p->name)) {
            kputs("Nie mozna usunac: ");
            kputs(repo[i].name);
            kputs(" zalezy od ");
            kputs(p->name);
            kputs(". Usun najpierw ");
            kputs(repo[i].name);
            kputs(".\n");
            return;
        }
    }
    p->installed = 0; p->upgraded = 0;
    kputs("Usunieto ");
    kputs(p->name);
    kputs(". Komenda ");
    kputs(p->command);
    kputs(" niedostepna.\n");
}


/* ---------- pakiety .deb (instalatory getit/apt, dpkg) ----------
   Format .deb = archiwum ar: debian-binary + control.tar +
   data.tar. Obslugujemy nieskompresowane control.tar/data.tar
   (poprawny wariant formatu); czlony .gz/.xz/.zst rozpoznajemy
   i uczciwie odrzucamy (brak dekompresora w kernelu).
   Instalacja = rejestr pakietu w RAM + komenda z data.tar
   (usr/bin/<komenda>, skrypt armash) dostepna w /usr/bin.
   Pliki .deb na JRK maja domyslnie flage instalacji getit/apt
   (fs.c, widoczna w ls). */
#define MAX_DEB 8
struct deb_pkg {
    char name[32]; char version[24]; char arch[16];
    char desc[96]; char command[32]; char payload[1024];
    int used; int installed;
};
static struct deb_pkg deb_pkgs[MAX_DEB];
static int deb_run_depth;
static int cmd_len(const char *s) { int n = 0; while (s[n]) n++; return n; }

static int ends_with(const char *s, const char *suffix) {
    int n = 0, e = 0;
    while (s[n]) n++;
    while (suffix[e]) e++;
    if (n < e) return 0;
    for (int i = 0; i < e; i++) {
        char a = s[n - e + i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (a != suffix[i]) return 0;
    }
    return 1;
}
static void copy_str(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static struct deb_pkg *find_deb(const char *name) {
    for (int i = 0; i < MAX_DEB; i++)
        if (deb_pkgs[i].used && streq(deb_pkgs[i].name, name))
            return &deb_pkgs[i];
    return 0;
}

/* --- budowanie przykladowego .deb (ar + ustar, bez kompresji) --- */
static int put_octal(unsigned char *dst, int len, unsigned v) {
    for (int i = len - 2; i >= 0; i--) {
        dst[i] = (unsigned char)('0' + (v & 7));
        v >>= 3;
    }
    dst[len - 1] = 0;
    return len;
}
static int tar_member(unsigned char *out, const char *name,
                      const char *data, int dir) {
    int size = 0;
    if (!dir && data) while (data[size]) size++;
    for (int i = 0; i < 512; i++) out[i] = 0;
    for (int i = 0; name[i] && i < 99; i++) out[i] = (unsigned char)name[i];
    put_octal(out + 100, 8, dir ? 040755 : 0100755);
    put_octal(out + 108, 8, 0);
    put_octal(out + 116, 8, 0);
    put_octal(out + 124, 12, (unsigned)size);
    put_octal(out + 136, 12, 0);
    for (int i = 148; i < 156; i++) out[i] = ' ';
    out[156] = dir ? '5' : '0';
    const char *magic = "ustar";
    for (int i = 0; i < 5; i++) out[257 + i] = (unsigned char)magic[i];
    out[263] = '0'; out[264] = '0';
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += out[i];
    put_octal(out + 148, 7, sum);
    out[155] = ' ';
    int total = 512;
    if (size) {
        for (int i = 0; i < size; i++) out[512 + i] = (unsigned char)data[i];
        total += ((size + 511) / 512) * 512;
        for (int i = 512 + size; i < total; i++) out[i] = 0;
    }
    return total;
}
static int ar_member(unsigned char *out, const char *name,
                     const unsigned char *data, int size) {
    for (int i = 0; i < 60; i++) out[i] = ' ';
    int n = 0;
    while (name[n] && n < 15) { out[n] = (unsigned char)name[n]; n++; }
    out[n] = '/';
    out[16] = '0';                       /* mtime */
    out[28] = '0'; out[34] = '0';        /* uid/gid */
    const char *mode = "100644";
    for (int i = 0; i < 6; i++) out[40 + i] = (unsigned char)mode[i];
    char sz[16]; int sn = 0, v = size;
    if (!v) sz[sn++] = '0';
    char rev[16]; int rn = 0;
    while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
    while (rn) sz[sn++] = rev[--rn];
    for (int i = 0; i < sn; i++) out[48 + i] = (unsigned char)sz[i];
    out[58] = '`'; out[59] = '\n';
    for (int i = 0; i < size; i++) out[60 + i] = data[i];
    int total = 60 + size;
    if (total & 1) out[total++] = '\n';
    return total;
}
static unsigned char deb_example_buf[8192];
static int deb_build_example(void) {
    static unsigned char control_tar[2048], data_tar[4096];
    const char *control =
        "Package: przyklad-deb\n"
        "Version: 1.0\n"
        "Architecture: all\n"
        "Maintainer: ArmaniOS\n"
        "Description: przykladowy pakiet .deb dla ArmaniOS\n";
    const char *script =
        "#!/bin/armash\n"
        "echo Czesc z pakietu przyklad-deb (.deb) na ArmaniOS!\n"
        "echo Zainstalowany przez getit/apt, komenda w /usr/bin\n";
    const char *readme =
        "przyklad-deb 1.0 - przykladowy instalator .deb ArmaniOS.\n";
    int clen = tar_member(control_tar, "./control", control, 0);
    /* dwa bloki zerowe na koncu tar */
    for (int i = 0; i < 1024; i++) control_tar[clen + i] = 0;
    clen += 1024;
    int dlen = tar_member(data_tar, "./usr/bin/przyklad-deb", script, 0);
    dlen += tar_member(data_tar + dlen,
                       "./usr/share/doc/przyklad-deb/README", readme, 0);
    for (int i = 0; i < 1024; i++) data_tar[dlen + i] = 0;
    dlen += 1024;
    const char *magic = "!<arch>\n";
    int total = 0;
    for (int i = 0; i < 8; i++) deb_example_buf[total++] = (unsigned char)magic[i];
    total += ar_member(deb_example_buf + total, "debian-binary",
                       (const unsigned char *)"2.0\n", 4);
    total += ar_member(deb_example_buf + total, "control.tar",
                       control_tar, clen);
    total += ar_member(deb_example_buf + total, "data.tar",
                       data_tar, dlen);
    return total;
}

/* --- parsowanie .deb --- */
struct deb_info {
    char name[32]; char version[24]; char arch[16];
    char desc[96]; char command[32]; char payload[1024];
    char files[8][64]; int nfiles;
    int has_binary, has_control, has_data, compressed;
};
static int parse_octal(const unsigned char *p, int len) {
    int v = 0;
    for (int i = 0; i < len && p[i]; i++) {
        if (p[i] == ' ') { if (v) break; else continue; }
        if (p[i] < '0' || p[i] > '7') break;
        v = v * 8 + (p[i] - '0');
    }
    return v;
}
static void parse_control(const unsigned char *data, int len,
                          struct deb_info *info) {
    int i = 0;
    while (i < len) {
        int start = i;
        while (i < len && data[i] != '\n') i++;
        int linelen = i - start;
        i++;
        const char *fields[4] = { "Package:", "Version:",
                                  "Architecture:", "Description:" };
        char *dst[4] = { info->name, info->version, info->arch,
                         info->desc };
        int maxs[4] = { 32, 24, 16, 96 };
        for (int f = 0; f < 4; f++) {
            int fl = 0;
            while (fields[f][fl]) fl++;
            if (linelen <= fl) continue;
            int same = 1;
            for (int k = 0; k < fl; k++)
                if (data[start + k] != (unsigned char)fields[f][k])
                    same = 0;
            if (!same) continue;
            int v = start + fl;
            while (v < start + linelen && data[v] == ' ') v++;
            int o = 0;
            while (v + o < start + linelen && o < maxs[f] - 1) {
                dst[f][o] = (char)data[v + o]; o++;
            }
            dst[f][o] = 0;
        }
    }
}
static void parse_tar(const unsigned char *data, int len, int is_data,
                      struct deb_info *info) {
    int off = 0;
    while (off + 512 <= len) {
        if (!data[off]) break;           /* blok zerowy: koniec */
        char name[100];
        int n = 0;
        while (n < 99 && data[off + n]) { name[n] = (char)data[off + n]; n++; }
        name[n] = 0;
        int size = parse_octal(data + off + 124, 12);
        char type = (char)data[off + 156];
        const unsigned char *body = data + off + 512;
        if (off + 512 + size > len) break;
        if (!is_data && type != '5' && contains(name, "control"))
            parse_control(body, size, info);
        if (is_data && type != '5') {
            if (info->nfiles < 8)
                copy_str(info->files[info->nfiles++], name, 64);
            if (contains(name, "usr/bin/")) {
                const char *base = name;
                for (const char *p = name; *p; p++)
                    if (*p == '/') base = p + 1;
                copy_str(info->command, base, 32);
                int c = size < 1023 ? size : 1023;
                for (int k = 0; k < c; k++)
                    info->payload[k] = (char)body[k];
                info->payload[c] = 0;
            }
        }
        off += 512 + ((size + 511) / 512) * 512;
    }
}
static int deb_parse(const unsigned char *buf, int len,
                     struct deb_info *info) {
    for (int i = 0; i < (int)sizeof(*info); i++)
        ((unsigned char *)info)[i] = 0;
    if (len < 8 || buf[0] != '!' || buf[1] != '<' || buf[2] != 'a' ||
        buf[3] != 'r' || buf[4] != 'c' || buf[5] != 'h' ||
        buf[6] != '>' || buf[7] != '\n') {
        kputs("deb: to nie jest pakiet .deb (brak naglowka ar "
              "'!<arch>')\n");
        return 0;
    }
    int off = 8;
    while (off + 60 <= len) {
        char name[17];
        int n = 0;
        while (n < 16 && buf[off + n] && buf[off + n] != ' ' &&
               buf[off + n] != '/') { name[n] = (char)buf[off + n]; n++; }
        name[n] = 0;
        int size = 0;
        for (int i = 48; i < 58 && buf[off + i] >= '0' &&
             buf[off + i] <= '9'; i++)
            size = size * 10 + (buf[off + i] - '0');
        if (buf[off + 58] != '`' || off + 60 + size > len) {
            kputs("deb: uszkodzony czlon ar '"); kputs(name);
            kputs("'\n");
            return 0;
        }
        const unsigned char *body = buf + off + 60;
        if (streq(name, "debian-binary")) {
            info->has_binary = 1;
            if (size < 3 || body[0] != '2' || body[1] != '.') {
                kputs("deb: nieznana wersja formatu debian-binary\n");
                return 0;
            }
        } else if (starts(name, "control.tar")) {
            info->has_control = 1;
            if (streq(name, "control.tar"))
                parse_tar(body, size, 0, info);
            else info->compressed = 1;
        } else if (starts(name, "data.tar")) {
            info->has_data = 1;
            if (streq(name, "data.tar"))
                parse_tar(body, size, 1, info);
            else info->compressed = 1;
        }
        off += 60 + size + (size & 1);
    }
    if (!info->has_binary || !info->has_control || !info->has_data) {
        kputs("deb: niepelny pakiet (wymagane debian-binary, "
              "control.tar, data.tar)\n");
        return 0;
    }
    if (info->compressed) {
        kputs("deb: pakiet skompresowany (control/data .gz/.xz) - "
              "kernel nie ma dekompresora, obslugiwane sa "
              "nieskompresowane .tar\n");
        return 0;
    }
    if (!info->name[0]) {
        kputs("deb: brak pola Package w control\n");
        return 0;
    }
    if (!info->command[0]) copy_str(info->command, info->name, 32);
    return 1;
}
/* Wczytaj .deb z JRK (./x.deb, x.deb, /mnt/jrk/x.deb);
   przyklad.deb bez pliku = wbudowany przyklad. Zwraca dlugosc. */
static unsigned char deb_file_buf[8192];
static int deb_load(const char *path) {
    char full[96];
    const char *base = path;
    for (const char *p = path; *p; p++)
        if (*p == '/') base = p + 1;
    if (starts(path, "/mnt/jrk/")) copy_str(full, path, 96);
    else {
        copy_str(full, "/mnt/jrk/", 96);
        int n = 0; while (full[n]) n++;
        copy_str(full + n, base, 96 - n);
    }
    int len = fs_jrk_read(full, (char *)deb_file_buf,
                          (int)sizeof(deb_file_buf));
    if (len > 0) {
        int flags = fs_jrk_flags(full);
        kputs("deb: "); kputs(full);
        if (flags >= 0 && (flags & FS_JRK_FLAG_INSTALL))
            kputs(" [flaga: instalacja przez getit/apt]");
        kputs("\n");
        return len;
    }
    if (streq(base, "przyklad.deb")) {
        int elen = deb_build_example();
        for (int i = 0; i < elen; i++) deb_file_buf[i] = deb_example_buf[i];
        kputs("deb: przyklad.deb (wbudowany przyklad; zapisz na JRK: "
              "dpkg --example)\n");
        return elen;
    }
    kputs("deb: brak pliku "); kputs(full);
    kputs(" (JRK zamontowany? przyklad: dpkg --example)\n");
    return 0;
}
static void deb_print_info(struct deb_info *info) {
    kputs("Package: "); kputs(info->name); kputs("\n");
    kputs("Version: "); kputs(info->version[0] ? info->version : "?");
    kputs("\n");
    kputs("Architecture: ");
    kputs(info->arch[0] ? info->arch : "all"); kputs("\n");
    kputs("Description: "); kputs(info->desc); kputs("\n");
    kputs("Pliki (data.tar):\n");
    for (int i = 0; i < info->nfiles; i++) {
        kputs("  "); kputs(info->files[i]); kputs("\n");
    }
}
static int deb_install_file(const char *path) {
    if (security_lockdown_active()) {
        kputs("getit: tryb lockdown - instalowanie .deb zablokowane\n");
        security_event("deb install: ODMOWA (lockdown)");
        return 1;
    }
    int len = deb_load(path);
    if (!len) return 1;
    static struct deb_info info;
    if (!deb_parse(deb_file_buf, len, &info)) return 1;
    struct deb_pkg *p = find_deb(info.name);
    if (!p)
        for (int i = 0; i < MAX_DEB; i++)
            if (!deb_pkgs[i].used) { p = &deb_pkgs[i]; break; }
    if (!p) { kputs("deb: brak miejsca w rejestrze pakietow\n"); return 1; }
    copy_str(p->name, info.name, 32);
    copy_str(p->version, info.version, 24);
    copy_str(p->arch, info.arch, 16);
    copy_str(p->desc, info.desc, 96);
    copy_str(p->command, info.command, 32);
    copy_str(p->payload, info.payload, 1024);
    p->used = 1; p->installed = 1;
    deb_print_info(&info);
    kputs("Zainstalowano pakiet .deb "); kputs(p->name);
    kputs(" "); kputs(p->version);
    kputs(" (RAM/JRK, znika po reboot). Komenda: /usr/bin/");
    kputs(p->command); kputs("\n");
    security_event("deb install: zainstalowano pakiet .deb");
    return 1;
}
static int deb_remove(const char *name) {
    struct deb_pkg *p = find_deb(name);
    if (!p || !p->installed) return 0;
    if (security_lockdown_active()) {
        kputs("getit: tryb lockdown - usuwanie zablokowane\n");
        security_event("deb remove: ODMOWA (lockdown)");
        return 1;
    }
    p->installed = 0;
    kputs("Usunieto pakiet .deb "); kputs(p->name);
    kputs(". Komenda "); kputs(p->command); kputs(" niedostepna.\n");
    security_event("deb remove: usunieto pakiet .deb");
    return 1;
}
static void deb_list_installed(void) {
    int any = 0;
    for (int i = 0; i < MAX_DEB; i++) {
        if (!deb_pkgs[i].used || !deb_pkgs[i].installed) continue;
        any = 1;
        kputs("ii  "); kputs(deb_pkgs[i].name); kputs(" ");
        kputs(deb_pkgs[i].version); kputs(" ");
        kputs(deb_pkgs[i].arch[0] ? deb_pkgs[i].arch : "all");
        kputs("  "); kputs(deb_pkgs[i].desc); kputs(" (.deb)\n");
    }
    if (!any) kputs("(brak zainstalowanych pakietow .deb)\n");
}
static int dpkg_handle(const char *rest) {
    if (!*rest || streq(rest, "help")) {
        kputs("dpkg - pakiety .deb ArmaniOS\n");
        kputs("  dpkg -i <plik.deb>   zainstaluj (sudo)\n");
        kputs("  dpkg -l              lista zainstalowanych .deb\n");
        kputs("  dpkg -r <pakiet>     usun pakiet .deb (sudo)\n");
        kputs("  dpkg --info <plik.deb>     metadane control\n");
        kputs("  dpkg --contents <plik.deb> pliki z data.tar\n");
        kputs("  dpkg --example       zapisz przyklad.deb na JRK\n");
        return 1;
    }
    if (streq(rest, "--example") || streq(rest, "example")) {
        int len = deb_build_example();
        if (fs_jrk_write_bin("/mnt/jrk/przyklad.deb",
                             deb_example_buf, len) < 0) {
            kputs("dpkg: nie zapisano (JRK: sudo mkfs.jrk, "
                  "sudo mount /dev/ram0 /mnt/jrk)\n");
            return 1;
        }
        kputs("dpkg: zapisano /mnt/jrk/przyklad.deb (");
        putnum(len);
        kputs(" B) [flaga: instalacja przez getit/apt]\n");
        kputs("Instalacja: sudo apt install ./przyklad.deb\n");
        return 1;
    }
    if (streq(rest, "-l") || starts(rest, "-l ")) {
        deb_list_installed();
        return 1;
    }
    if (starts(rest, "-i ")) return deb_install_file(rest + 3);
    if (starts(rest, "--install ")) return deb_install_file(rest + 10);
    if (starts(rest, "-r ")) {
        if (!deb_remove(rest + 3)) {
            kputs("dpkg: pakiet .deb nie jest zainstalowany: ");
            kputs(rest + 3); kputs("\n");
        }
        return 1;
    }
    if (starts(rest, "--remove ")) {
        if (!deb_remove(rest + 9))
            kputs("dpkg: pakiet .deb nie jest zainstalowany\n");
        return 1;
    }
    if (starts(rest, "--info ") || starts(rest, "--contents ")) {
        const char *path = rest + (starts(rest, "--info ") ? 7 : 11);
        int len = deb_load(path);
        if (!len) return 1;
        static struct deb_info info;
        if (deb_parse(deb_file_buf, len, &info)) deb_print_info(&info);
        return 1;
    }
    kputs("dpkg: nieznana opcja. Wpisz 'dpkg -help'.\n");
    return 1;
}

int getit_handle(const char *line) {
    /* apt = alias getit; dpkg = pakiety .deb */
    if (streq(line, "dpkg") || starts(line, "dpkg ")) {
        const char *r = line + 4;
        while (*r == ' ') r++;
        return dpkg_handle(r);
    }
    int apt = streq(line, "apt") || starts(line, "apt ");
    if (!apt && !streq(line, "getit") && !starts(line, "getit "))
        return 0;
    const char *rest = line + (apt ? 3 : 5);
    while (*rest == ' ') rest++;

    if (!*rest || streq(rest, "help")) { getit_help(); return 1; }
    if (streq(rest, "sources")) { getit_print_sources(); return 1; }
    if (streq(rest, "drivers") || streq(rest, "drivers 3rdparty")) {
        kputs("Sterowniki 3rd party - producenci i zrodla instalacji:\n");
        for (int i = 0; i < getit_thirdparty_count(); i++) {
            kputs("  "); kputs(getit_thirdparty_id(i));
            kputs(" - "); kputs(getit_thirdparty_name(i));
            kputs("\n      "); kputs(getit_thirdparty_url(i));
            kputs("\n");
        }
        kputs("Wybor podczas instalacji: installer drivers; "
              "pobieranie bez sieci = stub.\n");
        return 1;
    }
    if (streq(rest, "update")) { do_update(); return 1; }
    if (streq(rest, "list")) {
        if (!index_updated)
            kputs("(indeks nie odswiezony - wpisz 'getit update')\n");
        for (int i = 0; i < NPKG; i++) print_pkg_line(&repo[i]);
        kputs("Pakiety .deb zainstalowane:\n");
        deb_list_installed();
        return 1;
    }
    if (starts(rest, "search ")) {
        const char *q = rest + 7;
        int found = 0;
        for (int i = 0; i < NPKG; i++) {
            if (contains(repo[i].name, q) || contains(repo[i].desc, q)) {
                print_pkg_line(&repo[i]);
                found++;
            }
        }
        if (!found) { kputs("Brak wynikow dla: "); kputs(q); kputs("\n"); }
        return 1;
    }
    if (starts(rest, "show ")) {
        struct deb_pkg *dp = find_deb(rest + 5);
        if (dp && dp->installed) {
            kputs("Package: "); kputs(dp->name); kputs("\n");
            kputs("Version: "); kputs(dp->version); kputs("\n");
            kputs("Status: zainstalowany z .deb (RAM)\n");
            kputs("Komenda: "); kputs(dp->command); kputs("\n");
            kputs("Description: "); kputs(dp->desc); kputs("\n");
            return 1;
        }
        struct package *p = find_pkg(rest + 5);
        if (!p) { kputs("E: Nie znaleziono pakietu: "); kputs(rest + 5); kputs("\n"); return 1; }
        kputs("Package: "); kputs(p->name); kputs("\n");
        kputs("Version: "); kputs(p->version); kputs("\n");
        kputs("Status: "); kputs(p->installed ? "zainstalowany (RAM)" : "niezainstalowany"); kputs("\n");
        kputs("Komenda: "); kputs(p->command); kputs("\n");
        if (p->depends) { kputs("Depends: "); kputs(p->depends); kputs("\n"); }
        kputs("Description: "); kputs(p->desc); kputs("\n");
        return 1;
    }
    if (starts(rest, "install ")) {
        if (ends_with(rest + 8, ".deb"))
            return deb_install_file(rest + 8);
        struct package *p = find_pkg(rest + 8);
        if (!p) { kputs("E: Nie znaleziono pakietu: "); kputs(rest + 8); kputs("\n"); return 1; }
        if (!index_updated)
            kputs("(indeks nie odswiezony - najpierw 'getit update')\n");
        do_install(p, 0);
        return 1;
    }
    if (streq(rest, "upgrade") || starts(rest, "upgrade ")) {
        if (security_lockdown_active()) {
            kputs("getit: tryb lockdown - aktualizacje zablokowane\n");
            security_event("getit upgrade: ODMOWA (lockdown)");
            return 1;
        }
        int any = 0;
        for (int i = 0; i < NPKG; i++) {
            struct package *p = &repo[i];
            if (starts(rest, "upgrade ") && !streq(p->name, rest + 8))
                continue;
            if (!p->installed) {
                if (starts(rest, "upgrade ")) {
                    kputs(p->name);
                    kputs(" niezainstalowany (sudo getit install ");
                    kputs(p->name); kputs(")\n");
                }
                continue;
            }
            any = 1;
            if (p->upgraded) {
                kputs(p->name); kputs(" "); kputs(p->update_version);
                kputs(" juz najnowszy (newest-wins, bez dublowania)\n");
            } else {
                kputs("Aktualizowanie "); kputs(p->name);
                kputs(" "); kputs(p->version);
                kputs(" -> "); kputs(p->update_version); kputs("...\n");
                p->upgraded = 1;
                kputs("Gotowe: "); kputs(p->name); kputs(" ");
                kputs(p->update_version); kputs("\n");
                security_event("getit upgrade: zaktualizowano pakiet");
            }
        }
        if (starts(rest, "upgrade ") && !find_pkg(rest + 8))
            kputs("E: Nie znaleziono pakietu\n");
        else if (!any && streq(rest, "upgrade"))
            kputs("Brak zainstalowanych pakietow do aktualizacji\n");
        return 1;
    }
    if (starts(rest, "remove ")) {
        if (deb_remove(rest + 7)) return 1;
        struct package *p = find_pkg(rest + 7);
        if (!p) { kputs("E: Nie znaleziono pakietu: "); kputs(rest + 7); kputs("\n"); return 1; }
        do_remove(p);
        return 1;
    }
    kputs("getit: nieznana operacja. Wpisz 'getit help'.\n");
    return 1;
}

int getit_try_command(const char *line) {
    for (int i = 0; i < MAX_DEB; i++) {
        struct deb_pkg *p = &deb_pkgs[i];
        if (!p->used || !p->installed) continue;
        if (streq(line, p->command) ||
            (starts(line, p->command) &&
             line[cmd_len(p->command)] == ' ')) {
            if (!p->payload[0] || deb_run_depth >= 2) {
                kputs(p->name); kputs(" "); kputs(p->version);
                kputs(" - "); kputs(p->desc); kputs("\n");
                return 1;
            }
            /* payload z data.tar: skrypt armash linia po linii */
            deb_run_depth++;
            char buf[160]; int n = 0;
            for (int k = 0; ; k++) {
                char c = p->payload[k];
                if (c == '\n' || !c) {
                    buf[n] = 0;
                    if (buf[0] && buf[0] != '#') shell_execute(buf);
                    n = 0;
                    if (!c) break;
                } else if (n < 159) buf[n++] = c;
            }
            deb_run_depth--;
            return 1;
        }
    }
    for (int i = 0; i < NPKG; i++) {
        struct package *p = &repo[i];
        if (!p->installed) continue;
        if (streq(line, p->command)) { p->run(""); return 1; }
        if (starts(line, p->command)) {
            const char *rest = line;
            const char *c = p->command;
            while (*c) { rest++; c++; }
            if (*rest == ' ') { p->run(rest + 1); return 1; }
        }
    }
    return 0;
}

/* Rejestr /usr/bin dla users.c: komendy zainstalowanych pakietow. */
int getit_is_installed_command(const char *name) {
    for (int i = 0; i < NPKG; i++)
        if (repo[i].installed && streq(repo[i].command, name)) return 1;
    for (int i = 0; i < MAX_DEB; i++)
        if (deb_pkgs[i].used && deb_pkgs[i].installed &&
            streq(deb_pkgs[i].command, name)) return 1;
    return 0;
}
int getit_each_installed_command(void (*cb)(const char *)) {
    int n = 0;
    for (int i = 0; i < NPKG; i++)
        if (repo[i].installed) { cb(repo[i].command); n++; }
    for (int i = 0; i < MAX_DEB; i++)
        if (deb_pkgs[i].used && deb_pkgs[i].installed) {
            cb(deb_pkgs[i].command); n++;
        }
    return n;
}

/* Katalog dla GUI Programy. */
int getit_pkg_count(void) { return NPKG; }
const char *getit_pkg_name(int i) { return repo[i].name; }
const char *getit_pkg_desc(int i) { return repo[i].desc; }
const char *getit_pkg_installed_version(int i) {
    return repo[i].installed && repo[i].upgraded
           ? repo[i].update_version : repo[i].version;
}
const char *getit_pkg_update_version(int i) {
    return repo[i].update_version;
}
int getit_pkg_installed(int i) { return repo[i].installed; }
int getit_pkg_upgraded(int i) { return repo[i].upgraded; }
