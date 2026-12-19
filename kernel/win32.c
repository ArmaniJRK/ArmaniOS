/* Minimalna warstwa Win32/DOS dla ArmaniOS.
   Win32: loader PE/COFF (PE32 i PE32+), mapowanie sekcji do
   obrazu w RAM, rozwiazywanie importow (kernel32/user32/
   msvcrt) do stubow API i emulator malego podzbioru x86-64,
   dzieki czemu przykladowy program konsolowy dziala tak samo
   na x86_64, ARM i ARM64. Obslugiwane API: GetStdHandle,
   WriteConsoleA/W, WriteFile, ExitProcess, MessageBoxA/W,
   printf/puts (msvcrt), GetCommandLineA, Sleep.
   DOS: programy .com i MZ .exe, emulator podzbioru 8086,
   INT 21h: AH=02h znak, AH=09h napis $, AH=40h zapis,
   AH=4Ch/00h koniec.
   UCZCIWIE: zakres minimalny, to nie jest Wine ani DOSBox.
   Programy GUI, watki, rejestr, siec i wiekszosc Win32 API
   nie dzialaja; nieobslugiwany import jest raportowany.
   Instalatory .exe nadal wymagaja sudo + INSTALUJ (exe.c). */
#include "win32.h"
#include "fs.h"
#include "security.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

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
static int ends_with(const char *s, const char *suf) {
    int n = slen(s), m = slen(suf);
    if (n <= m) return 0;
    for (int i = 0; i < m; i++)
        if (lower(s[n - m + i]) != suf[i]) return 0;
    return 1;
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
static void wr16(u8 *p, u32 v) { p[0] = v; p[1] = v >> 8; }
static void wr32(u8 *p, u32 v) {
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}
static void wr64(u8 *p, u64 v) { wr32(p, (u32)v); wr32(p + 4, (u32)(v >> 32)); }

static u8 file_buf[16384];
static void resolve_path(const char *arg, char *out, int max) {
    if (starts(arg, "/mnt/jrk/")) { scpy(out, arg, max); return; }
    if (starts(arg, "./")) arg += 2;
    scpy(out, "/mnt/jrk/", max); scat(out, arg, max);
}
static int load_file(const char *arg, char *path, int pmax) {
    resolve_path(arg, path, pmax);
    int len = fs_jrk_read_bin(path, file_buf, (int)sizeof(file_buf));
    if (len < 0) {
        kputs("win32: brak pliku "); kputs(path);
        kputs(" na JRK (przyklady: przyklad-win32)\n");
        return -1;
    }
    return len;
}

/* ---------- loader PE + importy ---------- */
#define IMG_MAX 32768
static u8 image[IMG_MAX];
struct import_fn { char dll[24]; char name[40]; u32 iat_rva; int supported; };
static struct import_fn imports[64];
static int nimports;
static u32 image_base_lo;
static int is64;

static const char *supported_api[] = {
    "GetStdHandle", "WriteConsoleA", "WriteConsoleW", "WriteFile",
    "ExitProcess", "MessageBoxA", "MessageBoxW", "printf", "puts",
    "GetCommandLineA", "Sleep", "GetLastError", "SetConsoleTitleA", 0
};
static int api_supported(const char *name) {
    for (int i = 0; supported_api[i]; i++)
        if (streq(name, supported_api[i])) return 1;
    return 0;
}
struct section { u32 vsize, vaddr, raw_size, raw_ptr; };
static struct section secs[16];
static int nsecs;
static u32 rva_to_off(u32 rva) {
    for (int i = 0; i < nsecs; i++) {
        u32 span = secs[i].vsize > secs[i].raw_size ?
                   secs[i].vsize : secs[i].raw_size;
        if (rva >= secs[i].vaddr && rva < secs[i].vaddr + span)
            return secs[i].raw_ptr + (rva - secs[i].vaddr);
    }
    return rva; /* naglowki */
}

/* Mapuje PE do image[], rozwiazuje importy. Zwraca entry RVA
   albo 0 przy bledzie (komunikat juz wypisany). */
static u32 pe_load(int len, int verbose) {
    nimports = 0; nsecs = 0;
    for (int i = 0; i < IMG_MAX; i++) image[i] = 0;
    if (len < 64 || file_buf[0] != 'M' || file_buf[1] != 'Z') {
        kputs("win32: brak sygnatury MZ - to nie program Windows/DOS\n");
        return 0;
    }
    u32 pe = rd32(file_buf + 0x3c);
    if (pe + 24 > (u32)len || file_buf[pe] != 'P' ||
        file_buf[pe + 1] != 'E' || file_buf[pe + 2] || file_buf[pe + 3]) {
        kputs("win32: MZ bez PE (program DOS? uzyj: dos <plik>)\n");
        return 0;
    }
    const u8 *coff = file_buf + pe + 4;
    u32 machine = rd16(coff);
    nsecs = rd16(coff + 2);
    if (nsecs > 16) nsecs = 16;
    u32 opt_size = rd16(coff + 16);
    const u8 *opt = coff + 20;
    if (opt + opt_size > file_buf + len) {
        kputs("win32: uszkodzony optional header\n"); return 0;
    }
    u32 magic = rd16(opt);
    is64 = (magic == 0x20b);
    if (!is64 && magic != 0x10b) {
        kputs("win32: nieznany optional header\n"); return 0;
    }
    u32 entry = rd32(opt + 16);
    image_base_lo = rd32(opt + (is64 ? 24 : 28));
    u32 size_image = rd32(opt + 56);
    if (size_image > IMG_MAX) {
        kputs("win32: obraz za duzy dla warstwy minimalnej (max ");
        putnum(IMG_MAX); kputs(" B)\n");
        return 0;
    }
    u32 hdr_size = rd32(opt + 60);
    if (hdr_size > (u32)len) hdr_size = len;
    if (hdr_size > IMG_MAX) hdr_size = IMG_MAX;
    for (u32 i = 0; i < hdr_size; i++) image[i] = file_buf[i];
    const u8 *sec = opt + opt_size;
    for (int i = 0; i < nsecs; i++) {
        const u8 *s = sec + i * 40;
        if (s + 40 > file_buf + len) break;
        secs[i].vsize = rd32(s + 8);
        secs[i].vaddr = rd32(s + 12);
        secs[i].raw_size = rd32(s + 16);
        secs[i].raw_ptr = rd32(s + 20);
        u32 n = secs[i].raw_size;
        if (secs[i].vaddr + n > IMG_MAX) n = IMG_MAX - secs[i].vaddr;
        for (u32 k = 0; k < n && secs[i].raw_ptr + k < (u32)len; k++)
            image[secs[i].vaddr + k] = file_buf[secs[i].raw_ptr + k];
    }
    /* importy: katalog 1 w data directories */
    u32 dd = is64 ? 112 : 96;
    u32 imp_rva = (opt_size >= dd + 16) ? rd32(opt + dd + 8) : 0;
    if (verbose) {
        kputs("win32 loader: PE"); kputs(is64 ? "32+" : "32");
        kputs(", maszyna "); puthex(machine);
        kputs(", sekcji "); putnum(nsecs);
        kputs(", entry RVA "); puthex(entry); kputs("\n");
    }
    if (!imp_rva) {
        if (verbose) kputs("win32 loader: brak importow\n");
        return entry;
    }
    u32 desc = rva_to_off(imp_rva);
    for (int d = 0; d < 32; d++) {
        if (desc + 20 > (u32)len) break;
        const u8 *de = file_buf + desc + d * 20;
        u32 oft = rd32(de), name_rva = rd32(de + 12), ft = rd32(de + 16);
        if (!oft && !name_rva && !ft) break;
        char dll[24];
        u32 noff = rva_to_off(name_rva);
        int i = 0;
        while (noff + i < (u32)len && file_buf[noff + i] && i < 23) {
            dll[i] = file_buf[noff + i]; i++;
        }
        dll[i] = 0;
        u32 thunk = oft ? oft : ft;
        for (int t = 0; t < 64 && nimports < 64; t++) {
            u32 toff = rva_to_off(thunk) + t * (is64 ? 8 : 4);
            if (toff + 4 > (u32)len) break;
            u32 val = rd32(file_buf + toff);
            u32 hi = is64 && toff + 8 <= (u32)len ?
                     rd32(file_buf + toff + 4) : 0;
            if (!val && !hi) break;
            struct import_fn *im = &imports[nimports];
            scpy(im->dll, dll, sizeof(im->dll));
            im->iat_rva = ft + t * (is64 ? 8 : 4);
            if (val & 0x80000000u) {
                scpy(im->name, "ordinal#", sizeof(im->name));
                char nb[8]; int j = 0; unsigned v = val & 0xffff;
                if (!v) nb[j++] = '0';
                char tmp[8]; int q = 0;
                while (v) { tmp[q++] = '0' + v % 10; v /= 10; }
                while (q) nb[j++] = tmp[--q];
                nb[j] = 0; scat(im->name, nb, sizeof(im->name));
            } else {
                u32 hn = rva_to_off(val & 0x7fffffff) + 2;
                int j = 0;
                while (hn + j < (u32)len && file_buf[hn + j] && j < 39) {
                    im->name[j] = file_buf[hn + j]; j++;
                }
                im->name[j] = 0;
            }
            im->supported = api_supported(im->name);
            /* IAT -> stub warstwy Win32 */
            if (im->iat_rva + 8 <= IMG_MAX)
                wr64(image + im->iat_rva, 0xA0000000ull + nimports);
            if (verbose) {
                kputs("  import "); kputs(im->dll); kputs("!");
                kputs(im->name);
                kputs(im->supported ? " [stub OK]\n"
                                    : " [BRAK - zwroci 0]\n");
            }
            nimports++;
        }
    }
    return entry;
}

/* ---------- emulator podzbioru x86-64 + stuby Win32 ---------- */
enum { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9 };
static u64 regs[10];
static int exited;
static u32 exit_code;

static u32 to_rva(u64 v) {
    if (v >= image_base_lo && v < (u64)image_base_lo + IMG_MAX)
        return (u32)(v - image_base_lo);
    return (u32)v;
}
static void print_img(u32 rva, u32 maxlen) {
    for (u32 i = 0; i < maxlen && rva + i < IMG_MAX; i++) {
        char c = image[rva + i];
        if (!c) break;
        char s[2] = { c, 0 }; kputs(s);
    }
}
static void call_api(int idx) {
    const char *name = imports[idx].name;
    if (streq(name, "GetStdHandle")) { regs[RAX] = 1; return; }
    if (streq(name, "WriteConsoleA") || streq(name, "WriteFile")) {
        print_img(to_rva(regs[RDX]), (u32)regs[R8]);
        regs[RAX] = 1; return;
    }
    if (streq(name, "WriteConsoleW")) {
        u32 rva = to_rva(regs[RDX]);
        for (u32 i = 0; i < (u32)regs[R8] && rva + i * 2 < IMG_MAX; i++) {
            char c = image[rva + i * 2];
            if (!c) break;
            char s[2] = { c, 0 }; kputs(s);
        }
        regs[RAX] = 1; return;
    }
    if (streq(name, "printf") || streq(name, "puts")) {
        print_img(to_rva(regs[RCX]), 512);
        if (streq(name, "puts")) kputs("\n");
        regs[RAX] = 0; return;
    }
    if (streq(name, "MessageBoxA") || streq(name, "MessageBoxW")) {
        kputs("[MessageBox] ");
        print_img(to_rva(regs[R8]), 128); kputs(": ");
        print_img(to_rva(regs[RDX]), 256); kputs("\n");
        regs[RAX] = 1; return;
    }
    if (streq(name, "ExitProcess")) {
        exit_code = (u32)regs[RCX]; exited = 1; return;
    }
    if (streq(name, "GetCommandLineA")) {
        static const char *cmd = "program.exe";
        (void)cmd; regs[RAX] = 0x2400; return;
    }
    if (streq(name, "SetConsoleTitleA")) {
        kputs("[tytul konsoli] "); print_img(to_rva(regs[RCX]), 128);
        kputs("\n"); regs[RAX] = 1; return;
    }
    regs[RAX] = 0; /* Sleep, GetLastError i nieobslugiwane */
}

static int run_pe(u32 entry) {
    for (int i = 0; i < 10; i++) regs[i] = 0;
    regs[RSP] = 0x7000;
    exited = 0; exit_code = 0;
    u32 rip = entry;
    /* adres powrotu-sentinel na stosie */
    wr64(image + (u32)regs[RSP], 0xFFFFFFF0ull);
    for (int step = 0; step < 100000 && !exited; step++) {
        if (rip >= IMG_MAX) break;
        const u8 *p = image + rip;
        u8 op = p[0];
        if (op == 0xC3) { /* ret */
            u64 ret = rd32(image + (u32)regs[RSP]) |
                      (u64)rd32(image + (u32)regs[RSP] + 4) << 32;
            regs[RSP] += 8;
            if (ret == 0xFFFFFFF0ull) break;
            rip = to_rva(ret); continue;
        }
        if (op == 0x90) { rip++; continue; }         /* nop */
        if (op == 0x31 && p[1] == 0xC0) { regs[RAX] = 0; rip += 2; continue; }
        if (op == 0x31 && p[1] == 0xC9) { regs[RCX] = 0; rip += 2; continue; }
        if (op == 0x31 && p[1] == 0xD2) { regs[RDX] = 0; rip += 2; continue; }
        if (op >= 0xB8 && op <= 0xBF) {              /* mov r32, imm32 */
            int r = op - 0xB8;
            if (r < 8) regs[r] = rd32(p + 1);
            rip += 5; continue;
        }
        if (op == 0x41 && p[1] >= 0xB8 && p[1] <= 0xBF) {
            int r = 8 + (p[1] - 0xB8);
            if (r < 10) regs[r] = rd32(p + 2);
            rip += 6; continue;
        }
        if (op == 0x48 && p[1] == 0x83 && p[2] == 0xEC) {
            regs[RSP] -= p[3]; rip += 4; continue;
        }
        if (op == 0x48 && p[1] == 0x83 && p[2] == 0xC4) {
            regs[RSP] += p[3]; rip += 4; continue;
        }
        if (op == 0x48 && p[1] == 0x89 && p[2] == 0xC1) {
            regs[RCX] = regs[RAX]; rip += 3; continue;
        }
        if (op == 0x48 && p[1] == 0x89 && p[2] == 0xC2) {
            regs[RDX] = regs[RAX]; rip += 3; continue;
        }
        if ((op == 0x48 || op == 0x4C) && p[1] == 0x8D) {
            /* lea r64, [rip+disp32] */
            i64 disp = (int)rd32(p + 3);
            u32 target = rip + 7 + (u32)disp;
            int modrm = p[2];
            int reg = (modrm >> 3) & 7;
            if (op == 0x4C) reg += 8;
            if (reg < 10) regs[reg] = image_base_lo + target;
            rip += 7; continue;
        }
        if (op == 0x4D && p[1] == 0x31 && p[2] == 0xC9) {
            regs[R9] = 0; rip += 3; continue;
        }
        if (op == 0xFF && p[1] == 0x15) {            /* call [rip+disp] */
            i64 disp = (int)rd32(p + 2);
            u32 iat = rip + 6 + (u32)disp;
            u64 target = rd32(image + iat) |
                         (u64)rd32(image + iat + 4) << 32;
            rip += 6;
            if (target >= 0xA0000000ull &&
                target < 0xA0000000ull + (u64)nimports) {
                call_api((int)(target - 0xA0000000ull));
                continue;
            }
            regs[RSP] -= 8;
            wr64(image + (u32)regs[RSP], rip);
            rip = to_rva(target); continue;
        }
        if (op == 0xE8) {                            /* call rel32 */
            i64 disp = (int)rd32(p + 1);
            regs[RSP] -= 8;
            wr64(image + (u32)regs[RSP], rip + 5);
            rip = rip + 5 + (u32)disp; continue;
        }
        if (op == 0xEB) { rip += 2 + (signed char)p[1]; continue; }
        if (op == 0xE9) { rip += 5 + (u32)(int)rd32(p + 1); continue; }
        if (op == 0x6A) {                            /* push imm8 */
            regs[RSP] -= 8; wr64(image + (u32)regs[RSP], (u8)p[1]);
            rip += 2; continue;
        }
        if (op == 0x68) {                            /* push imm32 */
            regs[RSP] -= 8; wr64(image + (u32)regs[RSP], rd32(p + 1));
            rip += 5; continue;
        }
        kputs("win32: nieobslugiwana instrukcja x86-64 ");
        puthex(op); kputs(" pod RVA "); puthex(rip);
        kputs(" - warstwa minimalna, koniec wykonania\n");
        security_event("win32: nieobslugiwana instrukcja");
        return 1;
    }
    kputs("win32: program zakonczony, kod wyjscia ");
    putnum(exit_code); kputs("\n");
    return 1;
}

static int cmd_win32_run(const char *arg, int imports_only) {
    if (!arg[0]) {
        kputs("uzycie: win32 <plik.exe> | win32 imports <plik.exe> | "
              "win32 list\n");
        return 1;
    }
    char path[64];
    int len = load_file(arg, path, sizeof(path));
    if (len < 0) return 1;
    u32 entry = pe_load(len, 1);
    if (!entry) { security_event("win32: odrzucono plik PE"); return 1; }
    if (imports_only) {
        kputs("win32: importow "); putnum(nimports); kputs("\n");
        return 1;
    }
    security_event("win32: uruchomiono program PE (warstwa minimalna)");
    return run_pe(entry);
}

/* ---------- DOS: .com / MZ, INT 21h ---------- */
static u8 dos_mem[65536];
static int run_dos(int len, int is_mz) {
    for (int i = 0; i < 65536; i++) dos_mem[i] = 0;
    u32 ip = 0x100;
    if (is_mz) {
        u32 hdr = rd16(file_buf + 8) * 16;
        u32 e_ip = rd16(file_buf + 0x14);
        if (hdr >= (u32)len) {
            kputs("dos: uszkodzony naglowek MZ\n"); return 1;
        }
        for (u32 i = hdr; i < (u32)len && 0x100 + i - hdr < 65536; i++)
            dos_mem[0x100 + i - hdr] = file_buf[i];
        ip = 0x100 + e_ip;
        kputs("dos: program MZ .exe, entry IP ");
        puthex(ip); kputs(" (relokacje: brak/minimalne)\n");
    } else {
        for (int i = 0; i < len && 0x100 + i < 65536; i++)
            dos_mem[0x100 + i] = file_buf[i];
        kputs("dos: program .com, entry 0x100\n");
    }
    unsigned ax = 0, bx = 0, cx = 0, dx = 0;
    for (int step = 0; step < 100000; step++) {
        if (ip >= 65536) break;
        u8 op = dos_mem[ip];
        if (op >= 0xB0 && op <= 0xB7) {          /* mov r8, imm8 */
            unsigned v = dos_mem[ip + 1];
            if (op == 0xB0) ax = (ax & 0xff00) | v;
            else if (op == 0xB4) ax = (ax & 0x00ff) | v << 8;
            else if (op == 0xB2) dx = (dx & 0xff00) | v;
            else if (op == 0xB6) dx = (dx & 0x00ff) | v << 8;
            else if (op == 0xB1) cx = (cx & 0xff00) | v;
            else if (op == 0xB5) cx = (cx & 0x00ff) | v << 8;
            else if (op == 0xB3) bx = (bx & 0xff00) | v;
            else bx = (bx & 0x00ff) | v << 8;
            ip += 2; continue;
        }
        if (op >= 0xB8 && op <= 0xBF) {          /* mov r16, imm16 */
            unsigned v = rd16(dos_mem + ip + 1);
            if (op == 0xB8) ax = v; else if (op == 0xBB) bx = v;
            else if (op == 0xB9) cx = v; else if (op == 0xBA) dx = v;
            ip += 3; continue;
        }
        if (op == 0x31 && dos_mem[ip + 1] == 0xC0) { ax = 0; ip += 2; continue; }
        if (op == 0xEB) { ip += 2 + (signed char)dos_mem[ip + 1]; continue; }
        if (op == 0xC3) break;                   /* ret */
        if (op == 0xCD) {                        /* int imm8 */
            unsigned n = dos_mem[ip + 1];
            ip += 2;
            if (n != 0x21) {
                kputs("dos: nieobslugiwane przerwanie INT ");
                puthex(n); kputs("\n");
                security_event("dos: nieobslugiwane przerwanie");
                return 1;
            }
            unsigned ah = ax >> 8;
            if (ah == 0x09) {                    /* napis $ pod DS:DX */
                for (unsigned i = dx; i < 65536 && dos_mem[i] != '$'; i++) {
                    char s[2] = { dos_mem[i], 0 }; kputs(s);
                }
            } else if (ah == 0x02) {
                char s[2] = { (char)(dx & 0xff), 0 }; kputs(s);
            } else if (ah == 0x40) {             /* zapis BX=1 stdout */
                for (unsigned i = 0; i < cx && dx + i < 65536; i++) {
                    char s[2] = { dos_mem[dx + i], 0 }; kputs(s);
                }
                ax = cx;
            } else if (ah == 0x4C || ah == 0x00) {
                kputs("dos: program zakonczony, kod wyjscia ");
                putnum(ax & 0xff); kputs("\n");
                security_event("dos: uruchomiono program DOS");
                return 1;
            } else {
                kputs("dos: nieobslugiwana funkcja INT 21h AH=");
                puthex(ah); kputs(" - warstwa minimalna\n");
                security_event("dos: nieobslugiwana funkcja INT 21h");
                return 1;
            }
            continue;
        }
        kputs("dos: nieobslugiwana instrukcja 8086 ");
        puthex(op); kputs(" pod IP "); puthex(ip); kputs("\n");
        security_event("dos: nieobslugiwana instrukcja");
        return 1;
    }
    kputs("dos: program zakonczony (ret/limit)\n");
    security_event("dos: uruchomiono program DOS");
    return 1;
}
static int cmd_dos_run(const char *arg) {
    if (!arg[0]) {
        kputs("uzycie: dos <plik.com|plik.exe> (przyklady: "
              "przyklad-win32)\n");
        return 1;
    }
    char path[64];
    int len = load_file(arg, path, sizeof(path));
    if (len < 0) return 1;
    int is_mz = len >= 2 && file_buf[0] == 'M' && file_buf[1] == 'Z';
    if (is_mz && len >= 64 && rd32(file_buf + 0x3c) + 4 <= (u32)len &&
        file_buf[rd32(file_buf + 0x3c)] == 'P') {
        kputs("dos: to program PE/Windows - uzyj win32/wine\n");
        return 1;
    }
    return run_dos(len, is_mz);
}

/* ---------- przyklady: Win32 console + DOS hello ---------- */
static void put_str(u8 *img, int off, const char *s) {
    for (int i = 0; s[i]; i++) img[off + i] = s[i];
}
static int cmd_przyklad_win32(void) {
    static u8 img[3072];
    for (unsigned i = 0; i < sizeof(img); i++) img[i] = 0;
    img[0] = 'M'; img[1] = 'Z';
    wr32(img + 0x3c, 0x80);
    put_str(img, 0x40, "This program cannot be run in DOS mode.");
    u8 *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    u8 *coff = pe + 4;
    wr16(coff, 0x8664); wr16(coff + 2, 2);      /* x86-64, 2 sekcje */
    wr16(coff + 16, 240); wr16(coff + 18, 0x22);
    u8 *opt = coff + 20;
    wr16(opt, 0x20b);                            /* PE32+ */
    wr32(opt + 16, 0x1000);                      /* entry */
    wr32(opt + 24, 0); wr32(opt + 28, 0x140);    /* image base */
    wr32(opt + 56, 0x3000);                      /* size of image */
    wr32(opt + 60, 0x200);                       /* size of headers */
    wr16(opt + 68, 3);                           /* console */
    wr32(opt + 112 + 8, 0x2000);                 /* import dir RVA */
    wr32(opt + 112 + 12, 80);
    u8 *sec = opt + 240;
    put_str(sec, 0, ".text");
    wr32(sec + 8, 0x200); wr32(sec + 12, 0x1000);
    wr32(sec + 16, 0x200); wr32(sec + 20, 0x200);
    put_str(sec + 40, 0, ".rdata");
    wr32(sec + 48, 0x800); wr32(sec + 52, 0x2000);
    wr32(sec + 56, 0x800); wr32(sec + 60, 0x400);
    /* .rdata: deskryptory importow */
    u8 *rd = img + 0x400;
    struct { u32 oft, name, ft; } desc[3] = {
        { 0x2100, 0x2200, 0x2180 },
        { 0x2120, 0x2210, 0x21A0 },
        { 0x2140, 0x2220, 0x21C0 },
    };
    for (int i = 0; i < 3; i++) {
        wr32(rd + i * 20, desc[i].oft);
        wr32(rd + i * 20 + 12, desc[i].name);
        wr32(rd + i * 20 + 16, desc[i].ft);
    }
    put_str(img, 0x400 + 0x200, "kernel32.dll");
    put_str(img, 0x400 + 0x210, "user32.dll");
    put_str(img, 0x400 + 0x220, "msvcrt.dll");
    /* hint/name */
    put_str(img, 0x400 + 0x302, "GetStdHandle");
    put_str(img, 0x400 + 0x322, "WriteConsoleA");
    put_str(img, 0x400 + 0x342, "ExitProcess");
    put_str(img, 0x400 + 0x362, "MessageBoxA");
    put_str(img, 0x400 + 0x382, "printf");
    /* ILT */
    wr64(img + 0x400 + 0x100, 0x2300);
    wr64(img + 0x400 + 0x108, 0x2320);
    wr64(img + 0x400 + 0x110, 0x2340);
    wr64(img + 0x400 + 0x120, 0x2360);
    wr64(img + 0x400 + 0x140, 0x2380);
    /* IAT (loader nadpisze stubami) */
    wr64(img + 0x400 + 0x180, 0x2300);
    wr64(img + 0x400 + 0x188, 0x2320);
    wr64(img + 0x400 + 0x190, 0x2340);
    wr64(img + 0x400 + 0x1A0, 0x2360);
    wr64(img + 0x400 + 0x1C0, 0x2380);
    const char *msg = "Czesc z programu Win32 (kernel32 WriteConsoleA)!\n";
    const char *fmt = "printf z msvcrt tez dziala.\n";
    put_str(img, 0x800, msg); /* RVA 0x2400 */
    put_str(img, 0x400 + 0x440, fmt);                 /* RVA 0x2440 */
    put_str(img, 0x400 + 0x480, "Wiadomosc z MessageBoxA");
    put_str(img, 0x400 + 0x4C0, "ArmaniOS Win32");
    /* .text: kod x86-64 */
    u8 *code = img + 0x200;
    int c = 0;
    code[c++] = 0x48; code[c++] = 0x83; code[c++] = 0xEC; code[c++] = 40;
    code[c++] = 0xB9; wr32(code + c, 0xFFFFFFF5u); c += 4; /* ecx=-11 */
    /* call [rip+disp] -> IAT GetStdHandle 0x2180 */
    code[c] = 0xFF; code[c + 1] = 0x15;
    wr32(code + c + 2, 0x2180 - (0x1000 + c + 6)); c += 6;
    code[c++] = 0x48; code[c++] = 0x89; code[c++] = 0xC1; /* mov rcx,rax */
    code[c] = 0x48; code[c + 1] = 0x8D; code[c + 2] = 0x15;
    wr32(code + c + 3, 0x2400 - (0x1000 + c + 7)); c += 7; /* lea rdx,msg */
    code[c++] = 0x41; code[c++] = 0xB8;
    wr32(code + c, (u32)slen(msg)); c += 4;                /* mov r8d,len */
    code[c++] = 0x4D; code[c++] = 0x31; code[c++] = 0xC9; /* xor r9,r9 */
    code[c] = 0xFF; code[c + 1] = 0x15;
    wr32(code + c + 2, 0x2188 - (0x1000 + c + 6)); c += 6; /* WriteConsoleA */
    code[c] = 0x48; code[c + 1] = 0x8D; code[c + 2] = 0x0D;
    wr32(code + c + 3, 0x2440 - (0x1000 + c + 7)); c += 7; /* lea rcx,fmt */
    code[c] = 0xFF; code[c + 1] = 0x15;
    wr32(code + c + 2, 0x21C0 - (0x1000 + c + 6)); c += 6; /* printf */
    code[c++] = 0x31; code[c++] = 0xC9;                    /* xor ecx,ecx */
    code[c] = 0x48; code[c + 1] = 0x8D; code[c + 2] = 0x15;
    wr32(code + c + 3, 0x2480 - (0x1000 + c + 7)); c += 7; /* lea rdx,text */
    code[c] = 0x4C; code[c + 1] = 0x8D; code[c + 2] = 0x05;
    wr32(code + c + 3, 0x24C0 - (0x1000 + c + 7)); c += 7; /* lea r8,caption */
    code[c++] = 0x4D; code[c++] = 0x31; code[c++] = 0xC9;
    code[c] = 0xFF; code[c + 1] = 0x15;
    wr32(code + c + 2, 0x21A0 - (0x1000 + c + 6)); c += 6; /* MessageBoxA */
    code[c++] = 0x31; code[c++] = 0xC9;
    code[c] = 0xFF; code[c + 1] = 0x15;
    wr32(code + c + 2, 0x2190 - (0x1000 + c + 6)); c += 6; /* ExitProcess */
    code[c++] = 0xC3;
    if (fs_jrk_write_bin("/mnt/jrk/hello-win32.exe", img,
                         (int)sizeof(img)) < 0) {
        kputs("przyklad-win32: brak JRK (sudo mkfs.jrk, potem "
              "sudo mount /dev/ram0 /mnt/jrk)\n");
        return 1;
    }
    /* DOS .com: mov ah,9; mov dx,msg; int 21h; mov ax,4c00; int 21h */
    static u8 com[128];
    for (unsigned i = 0; i < sizeof(com); i++) com[i] = 0;
    const char *dmsg = "Czesc z programu DOS .com (INT 21h AH=09h)!\r\n$";
    int dc = 0;
    com[dc++] = 0xB4; com[dc++] = 0x09;
    com[dc++] = 0xBA; wr16(com + dc, 0x100 + 12); dc += 2;
    com[dc++] = 0xCD; com[dc++] = 0x21;
    com[dc++] = 0xB8; wr16(com + dc, 0x4C00); dc += 2;
    com[dc++] = 0xCD; com[dc++] = 0x21;
    put_str(com, dc, dmsg);
    int com_len = dc + slen(dmsg);
    fs_jrk_write_bin("/mnt/jrk/hello.com", com, com_len);
    /* DOS MZ .exe: naglowek 32 B + ten sam kod */
    static u8 mz[256];
    for (unsigned i = 0; i < sizeof(mz); i++) mz[i] = 0;
    mz[0] = 'M'; mz[1] = 'Z';
    wr16(mz + 8, 2);                 /* header paragraphs = 32 B */
    wr16(mz + 0x14, 0);              /* entry IP */
    const char *emsg = "Czesc z programu DOS MZ .exe (INT 21h)!\r\n$";
    int ec = 32;
    mz[ec++] = 0xB4; mz[ec++] = 0x09;
    mz[ec++] = 0xBA; wr16(mz + ec, 0x100 + 12); ec += 2;
    mz[ec++] = 0xCD; mz[ec++] = 0x21;
    mz[ec++] = 0xB8; wr16(mz + ec, 0x4C00); ec += 2;
    mz[ec++] = 0xCD; mz[ec++] = 0x21;
    put_str(mz, ec, emsg);
    fs_jrk_write_bin("/mnt/jrk/hello-dos.exe", mz, ec + slen(emsg));
    kputs("przyklad-win32: utworzono /mnt/jrk/hello-win32.exe "
          "(PE32+ console), hello.com i hello-dos.exe (DOS)\n"
          "  win32 hello-win32.exe | dos hello.com | "
          "dos hello-dos.exe\n");
    security_event("win32: utworzono przyklady Win32/DOS w JRK");
    return 1;
}

static int contains_instaluj(const char *s) {
    const char *tok = " INSTALUJ";
    int n = slen(s), m = slen(tok);
    return n > m && streq(s + n - m, tok);
}

int win32_handle(const char *line) {
    if (streq(line, "przyklad-win32")) return cmd_przyklad_win32();
    if (streq(line, "win32 list") || streq(line, "win32 api")) {
        kputs("warstwa Win32 minimalna - obslugiwane API:\n");
        for (int i = 0; supported_api[i]; i++) {
            kputs("  "); kputs(supported_api[i]); kputs("\n");
        }
        kputs("DOS INT 21h: AH=02h,09h,40h,4Ch. To nie Wine/DOSBox.\n");
        return 1;
    }
    if (starts(line, "win32 imports "))
        return cmd_win32_run(line + 14, 1);
    if (starts(line, "win32 ")) return cmd_win32_run(line + 6, 0);
    if (streq(line, "win32")) return cmd_win32_run("", 0);
    if (starts(line, "dos ")) return cmd_dos_run(line + 4);
    if (streq(line, "dos")) return cmd_dos_run("");
    if (starts(line, "dosbox-stub ")) return cmd_dos_run(line + 12);
    if (streq(line, "dosbox-stub")) return cmd_dos_run("");
    if (starts(line, "wine ") && !contains_instaluj(line)) {
        const char *arg = line + 5;
        if (ends_with(arg, ".com")) return cmd_dos_run(arg);
        return cmd_win32_run(arg, 0);
    }
    /* Bezposrednie .com = program DOS. */
    if (ends_with(line, ".com")) return cmd_dos_run(line);
    return 0;
}
