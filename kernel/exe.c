/* Pliki .exe jako instalatory + wsparcie w JRK.
   Rozpoznawanie PE/COFF (MZ, sygnatura PE, maszyna, sekcje,
   subsystem), domyslna akcja instalatora dla .exe w JRK
   (ls pokazuje [EXE: instalator Windows], tryb 0755).
   UCZCIWIE: to NIE jest Wine. Prawdziwy binarny program
   Windows nie zadziala bez warstwy zgodnosci (Win32 API,
   loader PE, DLL) i system mowi to wprost. Instalowane sa
   tylko instalatory z payloadem ArmaniOS (marker
   ARMANIOS-EXE-INSTALLER), np. przykladowy setup.exe z
   komendy przyklad-exe: program trafia do JRK/RAM i dziala
   jako komenda shella. Instalacja wymaga sudo/root oraz
   potwierdzenia slowem INSTALUJ i jest audytowana. */
#include "exe.h"
#include "appclass.h"
#include "fs.h"
#include "users.h"
#include "security.h"

typedef unsigned char u8;
typedef unsigned int u32;
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; } return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; } return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int m) {
    int i = 0; while (s[i] && i < m - 1) { d[i] = s[i]; i++; } d[i] = 0;
}
static void scat(char *d, const char *s, int m) {
    int n = slen(d); scpy(d + n, s, m - n);
}
static char lower(char c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static int ends_exe(const char *s) {
    int n = slen(s);
    return n > 4 && s[n - 4] == '.' && lower(s[n - 3]) == 'e' &&
           lower(s[n - 2]) == 'x' && lower(s[n - 1]) == 'e';
}
static void putnum(unsigned v) {
    char b[16]; int i = 0;
    if (!v) { kputs("0"); return; }
    while (v) { b[i++] = '0' + v % 10; v /= 10; }
    while (i) { char c[2] = { b[--i], 0 }; kputs(c); }
}
static void puthex(u32 v) {
    const char *h = "0123456789abcdef";
    kputs("0x");
    int started = 0;
    for (int i = 28; i >= 0; i -= 4) {
        int d = (v >> i) & 15;
        if (d || started || i == 0) {
            char c[2] = { h[d], 0 }; kputs(c); started = 1;
        }
    }
}
static u32 rd16(const u8 *p) { return p[0] | (u32)p[1] << 8; }
static u32 rd32(const u8 *p) {
    return p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}

/* Zainstalowany program z instalatora .exe (RAM, znika po reboot). */
static char installed_name[32];
static char installed_ver[16];

static u8 exe_buf[8192];

/* Sciezka .exe: pelna /mnt/jrk/... albo sama nazwa z JRK. */
static void resolve_path(const char *arg, char *out, int max) {
    if (starts(arg, "/mnt/jrk/")) { scpy(out, arg, max); return; }
    if (starts(arg, "./")) arg += 2;
    scpy(out, "/mnt/jrk/", max); scat(out, arg, max);
}

struct pe_info {
    int ok; u32 machine, sections, characteristics, entry;
    u32 subsystem, opt_magic; int is_dll;
};
static int parse_pe(const u8 *b, int len, struct pe_info *o) {
    for (unsigned i = 0; i < sizeof(*o); i++) ((u8 *)o)[i] = 0;
    if (len < 64 || b[0] != 'M' || b[1] != 'Z') return 0;
    u32 pe = rd32(b + 0x3c);               /* e_lfanew */
    if (pe + 24 > (u32)len) return 0;
    if (b[pe] != 'P' || b[pe + 1] != 'E' || b[pe + 2] || b[pe + 3])
        return 0;
    const u8 *coff = b + pe + 4;
    o->machine = rd16(coff);
    o->sections = rd16(coff + 2);
    u32 opt_size = rd16(coff + 16);
    o->characteristics = rd16(coff + 18);
    o->is_dll = (o->characteristics & 0x2000) ? 1 : 0;
    const u8 *opt = coff + 20;
    if (opt_size >= 2 && opt + 2 <= b + len) o->opt_magic = rd16(opt);
    if (opt_size >= 20 && opt + 20 <= b + len) o->entry = rd32(opt + 16);
    /* subsystem: offset 68 w optional header PE32 i PE32+ */
    if (opt_size >= 70 && opt + 70 <= b + len)
        o->subsystem = rd16(opt + 68);
    o->ok = 1;
    return 1;
}
static const char *machine_name(u32 m) {
    switch (m) {
    case 0x8664: return "x86-64 (AMD64)";
    case 0x014c: return "i386 (x86 32-bit)";
    case 0xaa64: return "ARM64";
    case 0x01c0: return "ARM";
    case 0x01c4: return "ARMv7 (ARMNT)";
    case 0x0200: return "IA-64";
    default: return "nieznana";
    }
}
static const char *subsystem_name(u32 s) {
    switch (s) {
    case 2: return "Windows GUI";
    case 3: return "Windows console";
    case 9: return "Windows CE GUI";
    case 10: return "EFI application";
    default: return "inny/brak";
    }
}
/* Payload instalatora ArmaniOS wewnatrz .exe (marker + pola). */
static const char *find_payload(const u8 *b, int len) {
    const char *mark = "ARMANIOS-EXE-INSTALLER";
    int ml = slen(mark);
    for (int i = 0; i + ml <= len; i++) {
        int same = 1;
        for (int k = 0; k < ml; k++)
            if (b[i + k] != (u8)mark[k]) same = 0;
        if (same) return (const char *)b + i;
    }
    return 0;
}
static int payload_field(const char *p, const char *key,
                         char *out, int max) {
    int kl = slen(key);
    for (int i = 0; p[i] && i < 512; i++) {
        if ((i == 0 || p[i - 1] == '\n') && starts(p + i, key) &&
            p[i + kl] == '=') {
            const char *v = p + i + kl + 1;
            int n = 0;
            while (v[n] && v[n] != '\n' && n < max - 1) {
                out[n] = v[n]; n++;
            }
            out[n] = 0;
            return n > 0;
        }
    }
    return 0;
}

static int load_exe(const char *arg, char *path, int pmax) {
    resolve_path(arg, path, pmax);
    int len = fs_jrk_read_bin(path, exe_buf, (int)sizeof(exe_buf));
    if (len < 0) {
        kputs("exe: brak pliku "); kputs(path);
        kputs(" na JRK (JRK zamontowany? przyklad: przyklad-exe)\n");
        return -1;
    }
    return len;
}

static int cmd_exeinfo(const char *arg) {
    if (!arg[0]) {
        kputs("uzycie: exeinfo <plik.exe> (np. exeinfo setup.exe)\n");
        return 1;
    }
    char path[64];
    int len = load_exe(arg, path, sizeof(path));
    if (len < 0) return 1;
    struct pe_info pe;
    kputs("exeinfo: "); kputs(path); kputs(" (");
    putnum((unsigned)len); kputs(" B, JRK)\n");
    if (!parse_pe(exe_buf, len, &pe)) {
        kputs("  format: NIE jest PE/COFF (brak MZ/PE) - to nie "
              "jest program Windows\n");
        security_event("exe: exeinfo pliku nie-PE");
        return 1;
    }
    kputs("  format: PE/COFF (Windows), maszyna: ");
    kputs(machine_name(pe.machine)); kputs(" (");
    puthex(pe.machine); kputs(")\n");
    kputs("  typ: "); kputs(pe.is_dll ? "DLL" : "program (EXE)");
    kputs(", sekcji: "); putnum(pe.sections);
    kputs(", subsystem: "); kputs(subsystem_name(pe.subsystem));
    kputs("\n  entry point RVA: "); puthex(pe.entry);
    kputs(", optional header: ");
    kputs(pe.opt_magic == 0x20b ? "PE32+" :
          pe.opt_magic == 0x10b ? "PE32" : "inny");
    kputs("\n");
    if (find_payload(exe_buf, len))
        kputs("  payload: instalator ArmaniOS (mozna instalowac: "
              "sudo installer exe <plik> INSTALUJ)\n");
    else
        kputs("  payload: brak - prawdziwy binarny Windows NIE "
              "zadziala bez warstwy zgodnosci (to nie Wine)\n");
    security_event("exe: exeinfo PE/COFF");
    return 1;
}

static int cmd_install_exe(const char *arg, int confirmed) {
    if (!arg[0]) {
        kputs("uzycie: sudo installer exe <plik.exe> INSTALUJ\n");
        return 1;
    }
    char path[64];
    int len = load_exe(arg, path, sizeof(path));
    if (len < 0) return 1;
    struct pe_info pe;
    if (!parse_pe(exe_buf, len, &pe)) {
        kputs("installer exe: "); kputs(path);
        kputs(" nie jest PE/COFF - odmowa instalacji\n");
        security_event("exe: odmowa instalacji pliku nie-PE");
        return 1;
    }
    const char *payload = find_payload(exe_buf, len);
    if (!payload) {
        kputs("installer exe: prawdziwy program Windows (");
        kputs(machine_name(pe.machine));
        kputs(") nie zadziala w ArmaniOS - brak warstwy "
              "zgodnosci Win32/Wine, nie udaje instalacji\n");
        security_event("exe: odmowa - binarny Windows bez payloadu");
        return 1;
    }
    if (!confirmed) {
        kputs("installer exe: instalacja wymaga potwierdzenia: "
              "sudo installer exe "); kputs(arg);
        kputs(" INSTALUJ\n");
        return 1;
    }
    if (!users_is_root()) {
        kputs("installer exe: wymaga root/sudo\n");
        security_event("exe: odmowa instalacji bez sudo");
        return 1;
    }
    char name[32], ver[16];
    if (!payload_field(payload, "nazwa", name, sizeof(name)))
        scpy(name, "program-win", sizeof(name));
    if (!payload_field(payload, "wersja", ver, sizeof(ver)))
        scpy(ver, "1.0", sizeof(ver));
    /* nazwa komendy: tylko [a-z0-9-] */
    for (int i = 0; name[i]; i++) {
        char c = lower(name[i]);
        name[i] = ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '-') ? c : '-';
    }
    char manifest[256], mpath[64];
    scpy(manifest, "Program zainstalowany z instalatora .exe\n"
                   "nazwa: ", sizeof(manifest));
    scat(manifest, name, sizeof(manifest));
    scat(manifest, "\nwersja: ", sizeof(manifest));
    scat(manifest, ver, sizeof(manifest));
    scat(manifest, "\nzrodlo: ", sizeof(manifest));
    scat(manifest, path, sizeof(manifest));
    scat(manifest, "\nUruchomienie: komenda ", sizeof(manifest));
    scat(manifest, name, sizeof(manifest));
    scat(manifest, " w armash (RAM/JRK, znika po reboot)\n",
         sizeof(manifest));
    scpy(mpath, "/mnt/jrk/", sizeof(mpath));
    scat(mpath, name, sizeof(mpath));
    scat(mpath, ".txt", sizeof(mpath));
    if (fs_jrk_write(mpath, manifest) < 0) {
        kputs("installer exe: blad zapisu na JRK\n");
        return 1;
    }
    scpy(installed_name, name, sizeof(installed_name));
    scpy(installed_ver, ver, sizeof(installed_ver));
    kputs("installer exe: zainstalowano "); kputs(name);
    kputs(" "); kputs(ver); kputs(" z "); kputs(path);
    kputs("\n  manifest: "); kputs(mpath);
    kputs("\n  uruchom: "); kputs(name); kputs("\n");
    appclass_install_event("exe", name, "program z instalatora .exe", payload);
    security_event("exe: zainstalowano program z instalatora .exe");
    return 1;
}

/* Przykladowy instalator .exe: prawdziwa struktura PE/COFF
   (MZ + PE + sekcja .text) z payloadem ArmaniOS. Nie zawiera
   kodu Windows - instaluje program hello-win do JRK/RAM. */
static int cmd_przyklad_exe(void) {
    static u8 img[1024];
    for (unsigned i = 0; i < sizeof(img); i++) img[i] = 0;
    img[0] = 'M'; img[1] = 'Z';
    img[0x3c] = 0x80;                       /* e_lfanew = 0x80 */
    const char *stub = "This program cannot be run in DOS mode.";
    for (int i = 0; stub[i]; i++) img[0x40 + i] = stub[i];
    u8 *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    u8 *coff = pe + 4;
    coff[0] = 0x64; coff[1] = 0x86;         /* maszyna x86-64 */
    coff[2] = 1;                            /* 1 sekcja */
    coff[16] = 240;                         /* rozmiar optional hdr */
    coff[18] = 0x22;                        /* EXECUTABLE | LARGE_ADDR */
    u8 *opt = coff + 20;
    opt[0] = 0x0b; opt[1] = 0x02;           /* magic PE32+ 0x20b */
    opt[16] = 0x00; opt[17] = 0x10;         /* entry RVA 0x1000 */
    opt[24] = 0x00; opt[25] = 0x00; opt[26] = 0x40; opt[27] = 0x01;
    /* image base 0x140000000 (8B od offsetu 24) */
    opt[68] = 3;                            /* subsystem: console */
    u8 *sec = opt + 240;
    const char *sname = ".text";
    for (int i = 0; sname[i]; i++) sec[i] = sname[i];
    sec[8] = 0x00; sec[9] = 0x02;           /* virtual size 0x200 */
    sec[12] = 0x00; sec[13] = 0x10;         /* virtual addr 0x1000 */
    sec[16] = 0x00; sec[17] = 0x02;         /* raw size 0x200 */
    sec[20] = 0x00; sec[21] = 0x02;         /* raw ptr 0x200 */
    const char *payload =
        "ARMANIOS-EXE-INSTALLER\n"
        "nazwa=hello-win\n"
        "wersja=1.0\n"
        "opis=Przykladowy program z instalatora .exe\n";
    for (int i = 0; payload[i]; i++) img[512 + i] = payload[i];
    if (fs_jrk_write_bin("/mnt/jrk/setup.exe", img,
                           (int)sizeof(img)) < 0) {
        kputs("przyklad-exe: brak JRK (sudo mkfs.jrk, potem "
              "sudo mount /dev/ram0 /mnt/jrk)\n");
        return 1;
    }
    kputs("przyklad-exe: utworzono /mnt/jrk/setup.exe (PE/COFF "
          "x86-64, 1024 B) [EXE: instalator Windows]\n"
          "  exeinfo setup.exe | sudo installer exe setup.exe "
          "INSTALUJ\n");
    security_event("exe: utworzono przykladowy setup.exe w JRK");
    return 1;
}

/* Argument + opcjonalne potwierdzenie INSTALUJ na koncu. */
static int split_confirm(const char *arg, char *out, int max) {
    scpy(out, arg, max);
    int n = slen(out);
    const char *tok = " INSTALUJ";
    int tl = slen(tok);
    if (n > tl && streq(out + n - tl, tok)) {
        out[n - tl] = 0;
        return 1;
    }
    return streq(out, "INSTALUJ") ? (out[0] = 0, 1) : 0;
}

int exe_handle(const char *line) {
    if (streq(line, "przyklad-exe")) return cmd_przyklad_exe();
    if (starts(line, "exeinfo ")) return cmd_exeinfo(line + 8);
    if (streq(line, "exeinfo")) return cmd_exeinfo("");
    if (starts(line, "installer exe ") ||
        starts(line, "instalator exe ")) {
        char arg[64];
        const char *rest = starts(line, "installer exe ") ?
                           line + 14 : line + 15;
        int conf = split_confirm(rest, arg, sizeof(arg));
        return cmd_install_exe(arg, conf);
    }
    if (starts(line, "wine ")) {
        char arg[64];
        int conf = split_confirm(line + 5, arg, sizeof(arg));
        if (conf) return cmd_install_exe(arg, 1);
        int r = cmd_exeinfo(arg);
        kputs("wine: brak warstwy zgodnosci Win32 (to nie Wine) - "
              "prawdziwe programy Windows nie dzialaja; "
              "instalatory z payloadem ArmaniOS: "
              "sudo wine <plik.exe> INSTALUJ\n");
        return r;
    }
    if (streq(line, "wine")) {
        kputs("uzycie: wine <plik.exe> [INSTALUJ] (stub, nie Wine)\n");
        return 1;
    }
    /* Uruchomienie pliku .exe = domyslna akcja instalatora. */
    {
        char arg[64];
        int conf = split_confirm(line, arg, sizeof(arg));
        if (ends_exe(arg)) {
            if (conf) return cmd_install_exe(arg, 1);
            int r = cmd_exeinfo(arg);
            kputs("domyslna akcja .exe w JRK: instalator - "
                  "sudo installer exe "); kputs(arg);
            kputs(" INSTALUJ\n");
            return r;
        }
    }
    /* Program zainstalowany z .exe. */
    if (installed_name[0] && streq(line, installed_name)) {
        kputs(installed_name); kputs(" "); kputs(installed_ver);
        kputs(": Czesc z programu zainstalowanego z instalatora "
              ".exe (JRK/RAM)\n");
        return 1;
    }
    return 0;
}
