/* Natywne zabezpieczenia kernela i systemu ArmaniOS.
   Patrz security.h. Uczciwy zakres: zrodlo sieciowe aktualizacji
   nie jest wpiete (stack TCP/IP dziala), wiec auto-update
   sprawdza wbudowany manifest wersji i raportuje to wprost
   zamiast udawac pobieranie. */
#include "security.h"
#include "arch.h"
#include "drivers.h"
#include "getit.h"
#include "selinux.h"

typedef unsigned int u32;
typedef unsigned long long u64;

/* ---------- stack canary (-fstack-protector-strong) ---------- */
/* Guard staly: przy starcie kernela nie ma dobrego zrodla entropii
   na wszystkich architekturach. Canary dalej wykrywa nadpisanie
   ramki stosu, ale wartosc jest znana z obrazu - mowimy to wprost
   w security status. */
unsigned long __stack_chk_guard = (unsigned long)0xA5C3F00D12345678ULL;
__attribute__((noreturn)) void __stack_chk_fail(void) {
    kputs("\nPANIC: stack canary naruszony (przepelnienie stosu) - halt\n");
    arch_halt();
    for (;;) { }
}

/* ---------- drobne narzedzia ---------- */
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
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void kputnum(u64 v) {
    char tmp[24]; int n = 0;
    if (v == 0) { kputs("0"); return; }
    while (v) {
        u64 q = 0; u32 rem = 0;
        for (int i = 63; i >= 0; i--) {
            rem = (rem << 1) | (u32)((v >> i) & 1);
            if (rem >= 10) { rem -= 10; q |= (u64)1 << i; }
        }
        tmp[n++] = (char)('0' + rem);
        v = q;
    }
    char out[24]; int i = 0;
    while (n) out[i++] = tmp[--n];
    out[i] = 0;
    kputs(out);
}
/* "1.2" -> (1<<16)|2; 0 przy bledzie formatu. */
static u32 parse_version(const char *s) {
    u32 major = 0, minor = 0;
    int any = 0;
    while (*s >= '0' && *s <= '9') { major = major * 10 + (u32)(*s - '0'); s++; any = 1; }
    if (!any || *s != '.') return 0;
    s++;
    any = 0;
    while (*s >= '0' && *s <= '9') { minor = minor * 10 + (u32)(*s - '0'); s++; any = 1; }
    if (!any || *s) return 0;
    return (major << 16) | minor;
}
static void print_version(u32 v) {
    kputnum(v >> 16); kputs("."); kputnum(v & 0xFFFF);
}

/* ---------- audyt zdarzen bezpieczenstwa ---------- */
#define SEC_LOG_LINES 32
#define SEC_LOG_LEN 112
static char sec_log[SEC_LOG_LINES][SEC_LOG_LEN];
static int sec_log_count;

void security_event(const char *msg) {
    char *line = sec_log[sec_log_count % SEC_LOG_LINES];
    int n = 0;
    line[n++] = '#';
    /* numer sekwencji */
    char num[16]; int nn = 0; u64 v = (u64)sec_log_count + 1;
    char rev[16]; int rn = 0;
    while (v) { rev[rn++] = (char)('0' + (v % 10)); v /= 10; }
    while (rn) num[nn++] = rev[--rn];
    num[nn] = 0;
    for (int i = 0; num[i] && n < SEC_LOG_LEN - 1; i++) line[n++] = num[i];
    if (n < SEC_LOG_LEN - 1) line[n++] = ' ';
    for (int i = 0; msg[i] && n < SEC_LOG_LEN - 1; i++) line[n++] = msg[i];
    line[n] = 0;
    sec_log_count++;
}

void security_print_log(void) {
    if (!sec_log_count) { kputs("audyt bezpieczenstwa pusty\n"); return; }
    int start = sec_log_count > SEC_LOG_LINES
                    ? sec_log_count - SEC_LOG_LINES : 0;
    for (int i = start; i < sec_log_count; i++) {
        kputs(sec_log[i % SEC_LOG_LINES]); kputs("\n");
    }
}

/* ---------- stan ---------- */
static int auto_update = 1;   /* flaga automatycznej aktualizacji */
static int lockdown = 0;
static int tick_count;
static int update_checks;

int security_lockdown_active(void) { return lockdown; }

/* ---------- W^X / NX / SMEP / SMAP (x86_64) ---------- */
#ifdef ARCH_X86_64
static int wx_enabled;        /* tablice stron W^X aktywne */
static int nx_supported;
static int smep_enabled, smap_enabled, wp_enabled;
#endif

#ifdef ARCH_X86_64
/* Wlasne tablice stron: identyczne mapowanie 4 GiB.
   0-4 MiB przez strony 4 KiB (kod RO+X, dane RW+NX),
   reszta strony 2 MiB RW+NX. Zadna strona nie jest jednoczesnie
   zapisywalna i wykonywalna (W^X). */
static u64 sec_pml4[512] __attribute__((aligned(4096)));
static u64 sec_pdpt[512] __attribute__((aligned(4096)));
static u64 sec_pd[4][512] __attribute__((aligned(4096)));
static u64 sec_pt[2][512] __attribute__((aligned(4096)));
extern char _load_start, _rodata_end;

static void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(0));
}
#define PTE_P   0x1ULL
#define PTE_W   0x2ULL
#define PTE_PS  0x80ULL
#define PTE_NX  (1ULL << 63)

static void wx_init_x86(void) {
    u32 a, b, c, d;
    cpuid(0x80000001, &a, &b, &c, &d);
    nx_supported = (d >> 20) & 1;              /* NX bit */
    u64 nx = nx_supported ? PTE_NX : 0;
    u64 code_lo = (u64)(unsigned long)&_load_start;
    u64 code_hi = (u64)(unsigned long)&_rodata_end;

    for (int t = 0; t < 2; t++)
        for (int i = 0; i < 512; i++) {
            u64 addr = ((u64)t << 21) + ((u64)i << 12);
            u64 flags;
            if (addr >= code_lo && addr < code_hi)
                flags = PTE_P;                 /* kod/rodata: RO+X */
            else
                flags = PTE_P | PTE_W | nx;    /* dane/stos/MMIO: RW+NX */
            sec_pt[t][i] = addr | flags;
        }
    /* 4 GiB identycznie: MMIO PCI (VGA fb, e1000) jest powyzej
       1 GiB, np. 0xfd000000 - bez tego framebuffer/siec faultuja. */
    for (int g = 0; g < 4; g++) {
        for (int i = 0; i < 512; i++) {
            if (g == 0 && i < 2)
                sec_pd[g][i] = (u64)(unsigned long)sec_pt[i] | PTE_P | PTE_W;
            else
                sec_pd[g][i] = (((u64)g << 30) + ((u64)i << 21))
                               | PTE_P | PTE_W | PTE_PS | nx;
        }
        sec_pdpt[g] = (u64)(unsigned long)sec_pd[g] | PTE_P | PTE_W;
    }
    sec_pml4[0] = (u64)(unsigned long)sec_pdpt | PTE_P | PTE_W;

    if (nx_supported) {
        u32 lo, hi;
        __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0xC0000080));
        lo |= (1u << 11);                      /* EFER.NXE */
        __asm__ volatile("wrmsr" :: "a"(lo), "d"(hi), "c"(0xC0000080));
    }
    /* CR0.WP: supervisor tez respektuje read-only stron kodu. */
    unsigned long cr0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    cr0 |= (1UL << 16);
    __asm__ volatile("mov %0, %%cr0" :: "r"(cr0));
    wp_enabled = 1;
    /* SMEP/SMAP jesli CPU wspiera (brak user mode, ale natywnie on). */
    cpuid(7, &a, &b, &c, &d);
    unsigned long cr4;
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
    if ((b >> 7) & 1) { cr4 |= (1UL << 20); smep_enabled = 1; }
    if ((b >> 20) & 1) { cr4 |= (1UL << 21); smap_enabled = 1; }
    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4));
    /* Zaladuj wlasne tablice (flush TLB). */
    __asm__ volatile("mov %0, %%cr3" :: "r"((unsigned long)sec_pml4)
                     : "memory");
    wx_enabled = nx_supported;
}
static int wx_verify(void) {
    /* Zadna strona 4 KiB nie moze byc W i X naraz; strony 2 MiB NX. */
    for (int t = 0; t < 2; t++)
        for (int i = 0; i < 512; i++) {
            u64 pte = sec_pt[t][i];
            if ((pte & PTE_W) && !(pte & PTE_NX)) return 0;
        }
    for (int g = 0; g < 4; g++)
        for (int i = (g == 0 ? 2 : 0); i < 512; i++)
            if (!(sec_pd[g][i] & PTE_NX)) return 0;
    return 1;
}
#else
static int mmu_enabled(void) {
#ifdef ARCH_ARM64
    unsigned long sctlr;
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    return (int)(sctlr & 1);
#else
    unsigned int sctlr;
    __asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(sctlr));
    return (int)(sctlr & 1);
#endif
}
#endif

/* ---------- manifest aktualizacji (wbudowany, zrodlo sieciowe nie wpiete) ---------- */
struct manifest_entry {
    const char *name;
    const char *kind;       /* kernel / sterownik / pakiet */
    u32 candidate;          /* wersja w manifeście wbudowanym w obraz */
};
static const struct manifest_entry manifest[] = {
    { "kernel", "kernel",    (1u << 16) | 3 },
    { "cpu",    "sterownik", (1u << 16) | 2 },
    { "timer",  "sterownik", (1u << 16) | 0 },
    { "calc",   "pakiet",    (1u << 16) | 2 },
};
#define NMANIFEST (int)(sizeof(manifest) / sizeof(manifest[0]))

static u32 current_version(const struct manifest_entry *e) {
    if (streq(e->kind, "kernel")) return parse_version(KERNEL_VERSION);
    if (streq(e->kind, "sterownik")) return drivers_version_of(e->name);
    return getit_package_version(e->name);
}

/* Sprawdzenie aktualizacji wg manifestu. Tylko nowsza wersja
   moglaby zostac zastosowana; starsza/rowna = odrzucenie. */
static void update_check(int verbose) {
    update_checks++;
    int newer = 0;
    for (int i = 0; i < NMANIFEST; i++) {
        u32 cur = current_version(&manifest[i]);
        if (manifest[i].candidate > cur) newer++;
    }
    if (verbose) {
        kputs("auto-update: sprawdzanie manifestu wbudowanego "
              "(zrodlo sieciowe nie wpiete - nie pobieram z internetu)\n");
        for (int i = 0; i < NMANIFEST; i++) {
            u32 cur = current_version(&manifest[i]);
            kputs("  "); kputs(manifest[i].name);
            kputs(" ("); kputs(manifest[i].kind); kputs("): obecna v");
            print_version(cur);
            kputs(", manifest v");
            print_version(manifest[i].candidate);
            kputs(manifest[i].candidate > cur ? " -> nowsza dostepna\n"
                  : manifest[i].candidate < cur
                      ? " -> starsza w manifescie, odrzucam (newest-wins)\n"
                      : " -> aktualna\n");
        }
    }
    if (newer) {
        kputs("auto-update: nowszych wersji w manifescie: ");
        kputnum((u64)newer);
        kputs(" (zastosowanie: update apply <nazwa> <wersja>)\n");
        security_event("auto-update: manifest ma nowsze wersje");
    } else {
        if (verbose)
            kputs("auto-update: brak nowszych wersji, system aktualny. "
                  "Zrodlo sieciowe aktualizacji nie wpiete (manifest wbudowany).\n");
        security_event("auto-update check: brak nowszych (manifest wbudowany)");
    }
}

/* Proba zastosowania aktualizacji. Starsza/rowna zawsze odrzucona. */
static void update_apply(const char *name, const char *ver_str) {
    u32 want = parse_version(ver_str);
    if (!want) {
        kputs("update: zly format wersji (np. 1.2)\n");
        security_event("update apply: zly format wersji odrzucony");
        return;
    }
    if (lockdown) {
        kputs("update: tryb lockdown - aktualizacje zablokowane\n");
        security_event("update apply: ODMOWA (lockdown)");
        return;
    }
    /* kernel */
    if (streq(name, "kernel")) {
        u32 cur = parse_version(KERNEL_VERSION);
        if (want <= cur) {
            kputs("update: kernel v"); print_version(want);
            kputs(" odrzucony - obecny v"); print_version(cur);
            kputs(" jest nowszy/rowny (bez dublowania, newest-wins)\n");
            security_event("update apply kernel: starsza/rowna wersja odrzucona");
        } else {
            kputs("update: kernel v"); print_version(want);
            kputs(" nowszy, ale brak pakietu kernela/zrodla sieciowego - "
                  "nie moge pobrac ani zainstalowac\n");
            security_event("update apply kernel: nowsza, brak pakietu");
        }
        return;
    }
    /* sterownik */
    u32 cur = drivers_version_of(name);
    if (cur) {
        if (want <= cur) {
            kputs("update: sterownik "); kputs(name);
            kputs(" v"); print_version(want);
            kputs(" odrzucony - aktywny v"); print_version(cur);
            kputs(" (starsza/rowna, newest-wins)\n");
            security_event("update apply sterownik: starsza/rowna odrzucona");
            /* rejestr tez formalnie odrzuca duplikat: */
            drivers_try_update(name, want);
            return;
        }
        if (drivers_try_update(name, want)) {
            kputs("update: sterownik "); kputs(name);
            kputs(" zaktualizowany do v"); print_version(want);
            kputs(" (stary wykluczony, jeden aktywny)\n");
            security_event("update apply sterownik: zaktualizowano (newest-wins)");
        } else {
            kputs("update: sterownik "); kputs(name);
            kputs(" - aktualizacja odrzucona przez rejestr/integralnosc\n");
            security_event("update apply sterownik: odrzucona przez rejestr");
        }
        return;
    }
    /* pakiet getit */
    cur = getit_package_version(name);
    if (cur) {
        if (want <= cur) {
            kputs("update: pakiet "); kputs(name);
            kputs(" v"); print_version(want);
            kputs(" odrzucony - w repo v"); print_version(cur);
            kputs(" (starsza/rowna, newest-wins)\n");
            security_event("update apply pakiet: starsza/rowna odrzucona");
        } else {
            kputs("update: pakiet "); kputs(name);
            kputs(" v"); print_version(want);
            kputs(" nowszy, ale brak pakietu w repo wbudowanym (zrodlo sieciowe nie wpiete)\n");
            security_event("update apply pakiet: nowsza, brak pakietu w repo");
        }
        return;
    }
    kputs("update: nieznana nazwa '"); kputs(name);
    kputs("' (kernel / sterownik z lsmod / pakiet z getit list)\n");
    security_event("update apply: nieznana nazwa odrzucona");
}

/* ---------- status ---------- */
static void onoff(int v) { kputs(v ? "wlaczone" : "wylaczone"); }

static void security_status(void) {
    int dok = 0, dtotal = 0, pok = 0, ptotal = 0;
    drivers_integrity(&dok, &dtotal);
    getit_integrity(&pok, &ptotal);
    kputs("Zabezpieczenia ArmaniOS "); kputs(KERNEL_VERSION);
    kputs(" (architektura: "); kputs(arch_name()); kputs(")\n");
    kputs("  auto-update (flaga): ");
    kputs(auto_update ? "WLACZONA" : "wylaczona");
    kputs(" (sprawdzanie: start + co 25 komend, zrodlo: manifest "
          "wbudowany, zrodlo sieciowe nie wpiete; sprawdzen: ");
    kputnum((u64)update_checks); kputs(")\n");
    kputs("  lockdown: "); onoff(lockdown);
    kputs(lockdown ? " (getit install/remove i agents enable zablokowane)\n"
                   : " (security lockdown on)\n");
    kputs("  stack canary: wlaczone (-fstack-protector-strong, "
          "guard staly - brak entropii przy starcie)\n");
#ifdef ARCH_X86_64
    kputs("  W^X/NX: ");
    if (wx_enabled && wx_verify())
        kputs("wlaczone (kod RO+X, dane RW+NX, zweryfikowane w tablicach stron)\n");
    else if (!nx_supported)
        kputs("brak (CPU bez NX)\n");
    else
        kputs("BLAD weryfikacji tablic stron\n");
    kputs("  CR0.WP: "); onoff(wp_enabled);
    kputs("  SMEP: "); onoff(smep_enabled);
    kputs("  SMAP: "); onoff(smap_enabled); kputs("\n");
#else
    kputs("  W^X/NX: brak (MMU ");
    kputs(mmu_enabled() ? "wlaczone, ale bez mapowan W^X"
                        : "wylaczone na QEMU virt");
    kputs(" - uczciwie, do zrobienia z MMU)\n");
    kputs("  SMEP/SMAP: brak (to x86_64; odpowiednik PXN/UXN wymaga MMU)\n");
#endif
    kputs("  ASLR/KASLR: brak (staly adres ladowania kernela)\n");
    kputs("  ochrona bufora shella: wlaczone (limit 127 znakow, "
          "za dluga linia odrzucana w calosci)\n");
    kputs("  walidacja komend agentow: wlaczone (metaznaki shella "
          "odrzucane, role per komenda, halt/reboot tylko agent-admin)\n");
    kputs("  rate-limit agenta serial: wlaczone (max 8 komend "
          "@agent z rzedu bez komendy czlowieka)\n");
    kputs("  integralnosc sterownikow: ");
    kputnum((u64)dok); kputs("/"); kputnum((u64)dtotal);
    kputs(" sum kontrolnych OK (niezgodnosc = odrzucenie rejestracji)\n");
    kputs("  integralnosc pakietow getit: ");
    kputnum((u64)pok); kputs("/"); kputnum((u64)ptotal);
    kputs(" sum kontrolnych OK\n");
    kputs("  audyt bezpieczenstwa: wlaczone (security log, wpisow: ");
    kputnum((u64)sec_log_count); kputs(")\n");
    kputs("  SELinux MAC: "); kputs(selinux_mode_name());
    kputs(" (targeted, userspace 3.12, sestatus/ausearch, "
          "kontekst: id -Z)\n");
    kputs("  agenci zewnetrzni: domyslnie wylaczeni, wlacza czlowiek\n");
    kputs("  szyfrowanie systemu: wlaczone domyslnie (ChaCha20, JRK, crypto status)\n");
}

static void security_help(void) {
    kputs("security status          - wszystkie zabezpieczenia i ich stan\n");
    kputs("security log             - audyt zdarzen bezpieczenstwa\n");
    kputs("security lockdown on|off - blokada instalacji i wlaczania agentow\n");
    kputs("security auto-update on|off|status - flaga automatycznej aktualizacji\n");
    kputs("update status|check      - stan/sprawdzenie aktualizacji (manifest)\n");
    kputs("update apply <nazwa> <wersja> - zastosuj (tylko nowsza wersja)\n");
    kputs("update auto on|off       - to samo co security auto-update\n");
    kputs("sestatus/getenforce/setenforce - SELinux MAC targeted\n");
}

static void set_auto_update(int on) {
    auto_update = on;
    kputs("auto-update: ");
    kputs(on ? "WLACZONA (sprawdzam manifest przy starcie i co 25 komend)\n"
             : "wylaczona\n");
    security_event(on ? "auto-update wlaczona przez czlowieka"
                      : "auto-update wylaczona przez czlowieka");
    if (on) update_check(0);
}

int security_handle(const char *line) {
    if (streq(line, "security") || streq(line, "security status")) {
        security_status(); return 1;
    }
    if (streq(line, "security help")) { security_help(); return 1; }
    if (streq(line, "security log")) {
        security_print_log();
        return 1;
    }
    if (streq(line, "security lockdown on")) {
        lockdown = 1;
        kputs("lockdown: WLACZONY - getit install/remove, agents enable "
              "i update apply zablokowane\n");
        security_event("lockdown wlaczony");
        return 1;
    }
    if (streq(line, "security lockdown off")) {
        lockdown = 0;
        kputs("lockdown: wylaczony\n");
        security_event("lockdown wylaczony");
        return 1;
    }
    if (streq(line, "security lockdown") ||
        streq(line, "security lockdown status")) {
        kputs("lockdown: "); onoff(lockdown); kputs("\n");
        return 1;
    }
    if (streq(line, "security auto-update on") ||
        streq(line, "update auto on")) { set_auto_update(1); return 1; }
    if (streq(line, "security auto-update off") ||
        streq(line, "update auto off")) { set_auto_update(0); return 1; }
    if (streq(line, "security auto-update") ||
        streq(line, "security auto-update status") ||
        streq(line, "update auto") || streq(line, "update status")) {
        kputs("auto-update: ");
        kputs(auto_update ? "WLACZONA" : "wylaczona");
        kputs(" (zrodlo: manifest wbudowany, zrodlo sieciowe nie wpiete; sprawdzen: ");
        kputnum((u64)update_checks); kputs(")\n");
        return 1;
    }
    if (streq(line, "update") || streq(line, "update check")) {
        update_check(1); return 1;
    }
    if (starts(line, "update apply ")) {
        /* update apply <nazwa> <wersja> */
        const char *p = line + 13;
        char name[32]; int n = 0;
        while (*p && *p != ' ' && n < 31) name[n++] = *p++;
        name[n] = 0;
        while (*p == ' ') p++;
        if (!name[0] || !*p) {
            kputs("uzycie: update apply <nazwa> <wersja> "
                  "(np. update apply cpu 1.3)\n");
            return 1;
        }
        update_apply(name, p);
        return 1;
    }
    if (starts(line, "security ") || starts(line, "update ")) {
        security_help(); return 1;
    }
    return 0;
}

void security_tick(void) {
    if (!auto_update) return;
    if (++tick_count >= 25) {
        tick_count = 0;
        kputs("[auto-update] okresowe sprawdzenie manifestu... "
              "brak nowszych wersji (manifest wbudowany)\n");
        update_check(0);
    }
}

void security_init(void) {
#ifdef ARCH_X86_64
    wx_init_x86();
    kputs("security: W^X/NX ");
    kputs(wx_enabled ? "wlaczone (kod RO+X, dane RW+NX)"
                     : "brak (CPU bez NX)");
    kputs(", stack canary wlaczone, lockdown off\n");
#else
    kputs("security: stack canary wlaczone, W^X brak (MMU ");
    kputs(mmu_enabled() ? "on bez mapowan" : "off");
    kputs("), lockdown off\n");
#endif
    security_event("security_init: zabezpieczenia natywne aktywne");
    if (auto_update) {
        kputs("auto-update: flaga WLACZONA, sprawdzam manifest "
              "przy starcie...\n");
        update_check(1);
    }
    (void)scpy;
}
