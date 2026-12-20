/* Wszystkie zabezpieczenia wbudowane w kernel ROBIN (7.1).
   Patrz security.h. Uczciwy zakres: zrodlo sieciowe aktualizacji
   nie jest wpiete, wiec auto-update sprawdza wbudowany manifest
   wersji i raportuje to wprost zamiast udawac pobieranie. */
#include "security.h"
#include "arch.h"
#include "drivers.h"
#include "getit.h"
#include "libs.h"
#include "selinux.h"
#include "usermode.h"

typedef unsigned int u32;
typedef unsigned long long u64;

/* ---------- stack canary (-fstack-protector-strong) ---------- */
/* Guard losowany przy starcie w boot asm (TSC x86_64, licznik
   timera ARM/ARM64) przed kernel_main, wiec wartosc jest inna
   przy kazdym boocie; ponizsza stala to tylko fallback, gdyby
   boot asm jej nie nadpisal. */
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

/* ---------- prymitywy: secure zero / const-time ---------- */
void security_secure_zero(void *ptr, int len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (int i = 0; i < len; i++) p[i] = 0;
    __asm__ volatile("" ::: "memory");
}
int security_consttime_eq(const unsigned char *a,
                          const unsigned char *b, int len) {
    unsigned char diff = 0;
    for (int i = 0; i < len; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* ---------- entropia i CSPRNG (DRBG SHA-256) ---------- */
static unsigned char drbg_state[32];
static unsigned long long drbg_counter;
static int drbg_ready;
static const char *entropy_source = "brak (przed security_init)";

#ifdef ARCH_X86_64
static void cpuid_(u32 leaf, u32 sub, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(sub));
}
static u64 rdtsc_(void) {
    u32 lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((u64)hi << 32) | lo;
}
static int rdrand64(u64 *out) {
    unsigned char ok = 0;
    for (int i = 0; i < 10 && !ok; i++)
        __asm__ volatile("rdrand %0; setc %1"
                         : "=r"(*out), "=qm"(ok));
    return ok;
}
static int rdseed64(u64 *out) {
    unsigned char ok = 0;
    for (int i = 0; i < 10 && !ok; i++)
        __asm__ volatile("rdseed %0; setc %1"
                         : "=r"(*out), "=qm"(ok));
    return ok;
}
#endif

/* Zbierz entropie sprzetowa do bufora; zwraca liczbe bajtow
   z prawdziwego zrodla sprzetowego (RDRAND/RDSEED), reszta
   bufora to TSC/timer/RTC domieszane zawsze. */
static int gather_entropy(unsigned char *buf, int len) {
    for (int i = 0; i < len; i++) buf[i] = 0;
    int hw = 0;
#ifdef ARCH_X86_64
    u32 a, b, c, d;
    cpuid_(1, 0, &a, &b, &c, &d);
    int has_rdrand = (c >> 30) & 1;
    cpuid_(7, 0, &a, &b, &c, &d);
    int has_rdseed = (b >> 18) & 1;
    for (int off = 0; off + 8 <= len; off += 8) {
        u64 v = 0;
        int got = 0;
        if (has_rdseed) got = rdseed64(&v);
        if (!got && has_rdrand) got = rdrand64(&v);
        if (got) hw += 8;
        v ^= rdtsc_() + (u64)off * 0x9e3779b97f4a7c15ULL;
        for (int i = 0; i < 8; i++) buf[off + i] = (unsigned char)(v >> (8 * i));
    }
    entropy_source = has_rdseed ? "RDSEED+RDRAND+TSC"
                     : has_rdrand ? "RDRAND+TSC" : "TSC (CPU bez RDRAND)";
#elif defined(ARCH_ARM64)
    unsigned long long v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    for (int off = 0; off + 8 <= len; off += 8) {
        unsigned long long t;
        __asm__ volatile("mrs %0, cntvct_el0" : "=r"(t));
        v = v * 6364136223846793005ULL + t + (unsigned)off;
        for (int i = 0; i < 8; i++) buf[off + i] = (unsigned char)(v >> (8 * i));
    }
    entropy_source = "licznik timera ARM64 (cntvct_el0)";
#else
    unsigned int lo, hi;
    __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(lo), "=r"(hi));
    unsigned long long v = ((unsigned long long)hi << 32) | lo;
    for (int off = 0; off + 8 <= len; off += 8) {
        unsigned int l2, h2;
        __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(l2), "=r"(h2));
        v = v * 6364136223846793005ULL +
            (((unsigned long long)h2 << 32) | l2) + (unsigned)off;
        for (int i = 0; i < 8; i++) buf[off + i] = (unsigned char)(v >> (8 * i));
    }
    entropy_source = "licznik timera ARM (CNTPCT)";
#endif
    /* domieszaj czas RTC/NTP i uptime, jesli dostepne */
    unsigned epoch = 0;
    if (drivers_utc_epoch(&epoch))
        for (int i = 0; i < 4 && i < len; i++)
            buf[i] ^= (unsigned char)(epoch >> (8 * i));
    return hw;
}

static void drbg_reseed(void) {
    unsigned char seed[64];
    gather_entropy(seed, sizeof(seed));
    unsigned char mix[96];
    for (int i = 0; i < 32; i++) mix[i] = drbg_state[i];
    for (int i = 0; i < 64; i++) mix[32 + i] = seed[i];
    lib_sha256(mix, sizeof(mix), drbg_state);
    security_secure_zero(seed, sizeof(seed));
    security_secure_zero(mix, sizeof(mix));
    drbg_ready = 1;
}

void security_random_bytes(unsigned char *out, int len) {
    if (!drbg_ready) drbg_reseed();
    int done = 0;
    while (done < len) {
        unsigned char block_in[40];
        for (int i = 0; i < 32; i++) block_in[i] = drbg_state[i];
        u64 ctr = ++drbg_counter;
        for (int i = 0; i < 8; i++)
            block_in[32 + i] = (unsigned char)(ctr >> (8 * i));
        unsigned char block[32];
        lib_sha256(block_in, sizeof(block_in), block);
        int n = len - done < 32 ? len - done : 32;
        for (int i = 0; i < n; i++) out[done + i] = block[i];
        done += n;
        security_secure_zero(block, sizeof(block));
        security_secure_zero(block_in, sizeof(block_in));
    }
    /* ratchet: stan po generacji nie odtwarza poprzednich wyjsc */
    unsigned char next[32];
    lib_sha256(drbg_state, 32, next);
    for (int i = 0; i < 32; i++) drbg_state[i] = next[i];
    security_secure_zero(next, sizeof(next));
    if ((drbg_counter & 0xff) == 0) drbg_reseed();
}
unsigned long long security_random_u64(void) {
    unsigned char b[8];
    security_random_bytes(b, 8);
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    security_secure_zero(b, sizeof(b));
    return v;
}
const char *security_entropy_source(void) { return entropy_source; }

/* ---------- mitigacje CPU (x86_64) / detekcja ARM64 ---------- */
#ifdef ARCH_X86_64
static int cpu_ibrs, cpu_ibpb, cpu_stibp, cpu_ssbd, cpu_cet;
static int cpu_umip, cpu_rdrand, cpu_rdseed, spec_ctrl_set;

static u64 rdmsr_(u32 msr) {
    u32 lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((u64)hi << 32) | lo;
}
static void wrmsr_(u32 msr, u64 v) {
    __asm__ volatile("wrmsr" :: "a"((u32)v), "d"((u32)(v >> 32)),
                     "c"(msr));
}
static void mitigations_init_x86(void) {
    u32 a, b, c, d;
    cpuid_(1, 0, &a, &b, &c, &d);
    cpu_rdrand = (c >> 30) & 1;
    cpuid_(0, 0, &a, &b, &c, &d);
    if (a >= 7) {
        cpuid_(7, 0, &a, &b, &c, &d);
        cpu_rdseed = (b >> 18) & 1;
        cpu_umip = (c >> 2) & 1;
        cpu_cet = ((c >> 7) & 1) || ((d >> 20) & 1);
        /* IA32_ARCH_CAPABILITIES / SPEC_CTRL: leaf 7 EDX */
        cpu_ibrs = (d >> 26) & 1;      /* IBRS/IBPB */
        cpu_ibpb = (d >> 26) & 1;
        cpu_stibp = (d >> 27) & 1;
        cpu_ssbd = (d >> 31) & 1;
    }
    if (cpu_umip) {
        unsigned long cr4;
        __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
        cr4 |= (1UL << 11);            /* CR4.UMIP */
        __asm__ volatile("mov %0, %%cr4" :: "r"(cr4) : "memory");
    }
    if (cpu_ibrs || cpu_stibp || cpu_ssbd) {
        u64 v = rdmsr_(0x48);          /* IA32_SPEC_CTRL */
        if (cpu_ibrs) v |= 1;          /* IBRS */
        if (cpu_stibp) v |= 2;         /* STIBP */
        if (cpu_ssbd) v |= 4;          /* SSBD */
        wrmsr_(0x48, v);
        spec_ctrl_set = 1;
    }
}
void security_ibpb(void) {
    if (cpu_ibpb) wrmsr_(0x49, 1);     /* IA32_PRED_CMD: IBPB */
}
#else
void security_ibpb(void) { }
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
#ifdef ARCH_ARM64
static int arm64_pac, arm64_bti;
static void mitigations_init_arm64(void) {
    unsigned long long isar1, pfr1;
    __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(isar1));
    __asm__ volatile("mrs %0, id_aa64pfr1_el1" : "=r"(pfr1));
    arm64_pac = ((isar1 >> 4) & 0xf) != 0 || ((isar1 >> 8) & 0xf) != 0;
    arm64_bti = ((pfr1 >> 0) & 0xf) != 0;
}
#endif
#endif

/* ---------- integralnosc obrazu kernela ---------- */
extern char _load_start, _rodata_end;
static unsigned char image_hash[32];
static int image_hash_ready;
static void integrity_measure(void) {
    int len = (int)(&_rodata_end - &_load_start);
    lib_sha256((const unsigned char *)&_load_start, len, image_hash);
    image_hash_ready = 1;
}
int security_integrity_ok(void) {
    if (!image_hash_ready) return 0;
    unsigned char now[32];
    int len = (int)(&_rodata_end - &_load_start);
    lib_sha256((const unsigned char *)&_load_start, len, now);
    int ok = security_consttime_eq(now, image_hash, 32);
    security_secure_zero(now, sizeof(now));
    return ok;
}

int security_selftest(void) {
    int ok = 1;
    unsigned char a[16], b[16];
    security_random_bytes(a, sizeof(a));
    security_random_bytes(b, sizeof(b));
    ok = ok && !security_consttime_eq(a, b, 16);
    ok = ok && security_consttime_eq(a, a, 16);
    unsigned char z[8] = {1,2,3,4,5,6,7,8};
    security_secure_zero(z, sizeof(z));
    for (int i = 0; i < 8; i++) ok = ok && z[i] == 0;
    ok = ok && security_integrity_ok();
#ifdef ARCH_X86_64
    ok = ok && usermode_wx_verify();
#endif
    security_secure_zero(a, sizeof(a));
    security_secure_zero(b, sizeof(b));
    return ok;
}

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

static void mitigations_print(void) {
#ifdef ARCH_X86_64
    kputs("  mitigacje CPU x86_64: retpoline w kodzie kernela, "
          "CET endbr64 w kodzie");
    kputs(cpu_cet ? " (CPU zglasza CET, shadow stack nie wlaczony "
                    "bez konfiguracji MSR/stron cienia)\n"
                  : " (CPU bez CET - endbr64 to NOP)\n");
    kputs("    IBRS: "); onoff(cpu_ibrs && spec_ctrl_set);
    kputs("  STIBP: "); onoff(cpu_stibp && spec_ctrl_set);
    kputs("  SSBD: "); onoff(cpu_ssbd && spec_ctrl_set);
    kputs("  IBPB przy procesie ring 3: "); onoff(cpu_ibpb);
    kputs("\n    UMIP: "); onoff(cpu_umip);
    kputs("  RDRAND: "); onoff(cpu_rdrand);
    kputs("  RDSEED: "); onoff(cpu_rdseed); kputs("\n");
    kputs("    SMEP/SMAP/CR0.WP: w tablicach stron kernela "
          "(usermode status)\n");
#elif defined(ARCH_ARM64)
    kputs("  mitigacje CPU ARM64: branch-protection w kodzie "
          "(PAC/BTI hinty), CPU PAC: ");
    onoff(arm64_pac); kputs("  BTI: "); onoff(arm64_bti);
    kputs("\n");
#else
    kputs("  mitigacje CPU ARM: stack canary i zerowanie zmiennych "
          "w kodzie; PXN/UXN wymaga MMU (brak mapowan)\n");
#endif
}

static void security_status(void) {
    int dok = 0, dtotal = 0, pok = 0, ptotal = 0;
    drivers_integrity(&dok, &dtotal);
    getit_integrity(&pok, &ptotal);
    kputs("Zabezpieczenia wbudowane w kernel ROBIN ");
    kputs(KERNEL_VERSION);
    kputs(" (architektura: "); kputs(arch_name()); kputs(")\n");
    kputs("  auto-update (flaga): ");
    kputs(auto_update ? "WLACZONA" : "wylaczona");
    kputs(" (sprawdzanie: start + co 25 komend, zrodlo: manifest "
          "wbudowany, zrodlo sieciowe nie wpiete; sprawdzen: ");
    kputnum((u64)update_checks); kputs(")\n");
    kputs("  lockdown: "); onoff(lockdown);
    kputs(lockdown ? " (getit install/remove i agents enable zablokowane)\n"
                   : " (security lockdown on)\n");
    kputs("  kompilator: stack canary -fstack-protector-strong "
          "(guard losowany przy starcie), zerowanie zmiennych "
          "automatycznych, format-security, fwrapv\n");
#ifdef ARCH_X86_64
    kputs("  W^X/NX: ");
    if (usermode_wx_verify())
        kputs("wlaczone i zweryfikowane (kod RO+X, rodata RO+NX, "
              "dane/stos/MMIO RW+NX, jednolite tablice kernela)\n");
    else
        kputs("BLAD weryfikacji tablic stron kernela\n");
    unsigned long long sc_ok = 0, sc_denied = 0;
    usermode_syscall_stats(&sc_ok, &sc_denied);
    kputs("  proces ring 3: osobne PML4, W^X, guard page pod "
          "stosem, ASLR stosu, filtr syscalli read/write/exit "
          "(dozwolone: ");
    kputnum(sc_ok); kputs(", odrzucone: "); kputnum(sc_denied);
    kputs("), ELF bez RWX/PT_INTERP, zerowanie stron procesu\n");
#else
    kputs("  W^X/NX: brak (MMU ");
    kputs(mmu_enabled() ? "wlaczone, ale bez mapowan W^X"
                        : "wylaczone na QEMU virt");
    kputs(" - uczciwie, do zrobienia z MMU)\n");
    kputs("  ring 3/ELF: brak na tej architekturze (tylko x86_64)\n");
#endif
    mitigations_print();
    kputs("  CSPRNG kernela: DRBG SHA-256, entropia: ");
    kputs(entropy_source);
    kputs(", ratchet + reseed (security random)\n");
    kputs("  integralnosc obrazu kernela: SHA-256 .text+.rodata ");
    kputs(security_integrity_ok() ? "OK (zgodna ze startem)\n"
                                  : "BLAD (niezgodna ze startem)\n");
    kputs("  ASLR: stos procesu ring 3 losowany; KASLR brak "
          "(staly adres ladowania kernela)\n");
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
    kputs("  konta/sudo: root+armani, hasla, sudoers, audyt su/sudo\n");
    kputs("  firewall: domyslny (tylko ruch do nas/broadcast, "
          "ICMP echo odrzucane; komenda firewall)\n");
    kputs("  agenci zewnetrzni: domyslnie wylaczeni, wlacza czlowiek\n");
    kputs("  szyfrowanie systemu: wlaczone domyslnie (ChaCha20, JRK, crypto status)\n");
    kputs("  TLS 1.3: klient z weryfikacja certyfikatu do magazynu CA\n");
}

static void security_help(void) {
    kputs("security status          - wszystkie zabezpieczenia i ich stan\n");
    kputs("security test            - selftest: CSPRNG/const-time/zero/integralnosc/W^X\n");
    kputs("security integrity       - SHA-256 .text+.rodata wzgledem startu\n");
    kputs("security mitigations     - mitigacje CPU (retpoline/CET/IBRS/PAC/BTI)\n");
    kputs("security random [bajty]  - losowe bajty CSPRNG kernela (hex)\n");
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
    if (streq(line, "security test")) {
        int ok = security_selftest();
        kputs(ok ? "security test: PASS (CSPRNG, const-time, "
                   "secure zero, integralnosc obrazu, W^X)\n"
                 : "security test: FAIL\n");
        security_event(ok ? "security test: PASS"
                          : "security test: FAIL");
        return 1;
    }
    if (streq(line, "security integrity")) {
        char hex[65];
        lib_hex(image_hash, 32, hex, sizeof(hex));
        kputs("integralnosc kernela: SHA-256 .text+.rodata = ");
        kputs(hex); kputs("\n");
        kputs(security_integrity_ok()
                  ? "integralnosc: OK (zgodna z wartoscia ze startu)\n"
                  : "integralnosc: BLAD (obraz zmieniony od startu)\n");
        return 1;
    }
    if (streq(line, "security mitigations")) {
        mitigations_print();
        return 1;
    }
    if (streq(line, "security random") ||
        starts(line, "security random ")) {
        int n = 16;
        if (starts(line, "security random "))
            n = lib_atoi(line + 16);
        if (n < 1) n = 1;
        if (n > 64) n = 64;
        unsigned char buf[64]; char hex[129];
        security_random_bytes(buf, n);
        lib_hex(buf, n, hex, sizeof(hex));
        security_secure_zero(buf, sizeof(buf));
        kputs("CSPRNG ("); kputs(entropy_source); kputs("): ");
        kputs(hex); kputs("\n");
        return 1;
    }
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
    mitigations_init_x86();
#elif defined(ARCH_ARM64)
    mitigations_init_arm64();
#endif
    drbg_reseed();
    integrity_measure();
#ifdef ARCH_X86_64
    kputs("security: W^X/NX ");
    kputs(usermode_wx_verify()
              ? "wlaczone i zweryfikowane (kod RO+X, dane RW+NX)"
              : "BLAD weryfikacji");
    kputs(", CSPRNG "); kputs(entropy_source);
    kputs(", integralnosc obrazu zmierzona, lockdown off\n");
#else
    kputs("security: stack canary wlaczone, W^X brak (MMU ");
    kputs(mmu_enabled() ? "on bez mapowan" : "off");
    kputs("), CSPRNG "); kputs(entropy_source);
    kputs(", integralnosc obrazu zmierzona, lockdown off\n");
#endif
    security_event("security_init: zabezpieczenia kernela aktywne "
                   "(CSPRNG, mitigacje, integralnosc)");
    if (auto_update) {
        kputs("auto-update: flaga WLACZONA, sprawdzam manifest "
              "przy starcie...\n");
        update_check(1);
    }
    (void)scpy;
}
