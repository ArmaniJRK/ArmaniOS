/* ArmaniOS: srodowisko VM/sandbox + agenci AI-administratorzy.
   Wykrywanie hypervisora (x86_64: CPUID; ARM: uczciwie co sie da),
   tryb sandbox (praca w RAM, brak dysku/sieci raportowane) oraz
   podsystem agentow wszystkich rodzajow przez jeden interfejs:
   local (regulowy, wbudowany), serial (zewnetrzny AI przez konsole
   szeregowa, protokol "@agent ..."), network (transport HTTP/HTTPS),
   script (skrypty w RAM). Role i audyt: patrz agents.h. */
#include "agents.h"
#include "arch.h"
#include "security.h"
#include "users.h"
#include "agentlib.h"
#include "agentos.h"
#include "persist.h"
#include "netstack.h"
#include "libs.h"
#include "drivers.h"
#include "crypto.h"
#include "fs.h"
#include "ed25519.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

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
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void scat(char *dst, const char *src, int max) {
    int n = slen(dst);
    scpy(dst + n, src, max - n);
}
static void kputnum(u64 v) {
    char tmp[24]; int n = 0;
    if (v == 0) tmp[n++] = '0';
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

/* ================= srodowisko: VM / sandbox ================= */
static int env_is_vm;              /* 1 = wykryto hypervisor */
static char env_hypervisor[40];    /* nazwa, np. "QEMU/KVM" */
static char env_detail[96];        /* szczegoly wykrycia */
static int env_nested;             /* -1 nieznane, 0 brak, 1 dostepna */

#ifdef ARCH_X86_64
static void cpuid(u32 leaf, u32 *a, u32 *b, u32 *c, u32 *d) {
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(0));
}
static void reg_str(char *dst, u32 v) {
    dst[0] = (char)(v & 0xFF); dst[1] = (char)((v >> 8) & 0xFF);
    dst[2] = (char)((v >> 16) & 0xFF); dst[3] = (char)((v >> 24) & 0xFF);
}
static void detect_env(void) {
    u32 a, b, c, d;
    env_is_vm = 0; env_nested = -1;
    scpy(env_hypervisor, "brak (bare metal?)", sizeof(env_hypervisor));
    env_detail[0] = 0;
    cpuid(1, &a, &b, &c, &d);
    int hv_bit = (c >> 31) & 1;
    int vmx = (c >> 5) & 1;
    cpuid(0x80000001, &a, &b, &c, &d);
    int svm = (c >> 2) & 1;
    env_nested = (vmx || svm) ? 1 : 0;
    if (!hv_bit) {
        scpy(env_detail, "CPUID.1:ECX[31]=0, hypervisor niewykryty",
             sizeof(env_detail));
        return;
    }
    env_is_vm = 1;
    cpuid(0x40000000, &a, &b, &c, &d);
    char vendor[13];
    reg_str(vendor, b); reg_str(vendor + 4, c); reg_str(vendor + 8, d);
    vendor[12] = 0;
    const char *name = "nieznany hypervisor";
    if (streq(vendor, "KVMKVMKVM\0\0\0") || starts(vendor, "KVMKVMKVM"))
        name = "KVM (QEMU/KVM)";
    else if (starts(vendor, "TCGTCGTCGTCG")) name = "QEMU (TCG, emulacja)";
    else if (starts(vendor, "Microsoft Hv")) name = "Microsoft Hyper-V";
    else if (starts(vendor, "VMwareVMware")) name = "VMware";
    else if (starts(vendor, "XenVMMXenVMM")) name = "Xen";
    else if (starts(vendor, "VBoxVBoxVBox")) name = "Oracle VirtualBox";
    else if (starts(vendor, "bhyve bhyve ")) name = "bhyve";
    scpy(env_hypervisor, name, sizeof(env_hypervisor));
    /* szczegoly: surowy vendor z CPUID 0x40000000 */
    char tmp[96]; int n = 0;
    const char *pre = "CPUID hypervisor vendor: \"";
    while (pre[n]) { tmp[n] = pre[n]; n++; }
    for (int i = 0; i < 12 && vendor[i] >= 32 && vendor[i] < 127; i++)
        tmp[n++] = vendor[i];
    tmp[n++] = '"'; tmp[n] = 0;
    scpy(env_detail, tmp, sizeof(env_detail));
    (void)vmx; (void)svm;
}
#else
static void detect_env(void) {
    /* ARM/ARM64: z poziomu EL1 nie ma rejestru hypervisora.
       QEMU virt daje virtio-mmio i PL011 - to poszlaka VM, nie dowod.
       Raportujemy uczciwie zamiast zgadywac. */
    env_is_vm = 1;
    env_nested = -1;
    scpy(env_hypervisor, "prawdopodobnie VM (QEMU virt?)",
         sizeof(env_hypervisor));
    scpy(env_detail,
         "ARM: brak rejestru hypervisora z EL1; virt/PL011/virtio "
         "to poszlaka VM, nie dowod",
         sizeof(env_detail));
}
#endif

static void cmd_vm(void) {
    kputs("Srodowisko: ");
    kputs(env_is_vm ? "maszyna wirtualna / sandbox\n"
                    : "bare metal (hypervisor niewykryty)\n");
    kputs("Hypervisor: "); kputs(env_hypervisor); kputs("\n");
    kputs("Wykrycie: "); kputs(env_detail); kputs("\n");
    kputs("Wirtualizacja zagniezdzona (VMX/SVM): ");
    kputs(env_nested > 0 ? "dostepna wg CPUID\n"
          : env_nested == 0 ? "brak wg CPUID\n" : "nieznana na tej arch\n");
    kputs("Architektura: "); kputs(arch_name()); kputs("\n");
}

static void cmd_sandbox(void) {
    cmd_vm();
    kputs("Tryb sandbox ArmaniOS:\n");
    kputs("  praca w RAM (live), bez instalacji\n");
    kputs("  dysk: ATA/virtio, JRK i wykrywanie FS (live: RAM)\n");
    kputs("  siec: TCP/IP + TLS 1.3 (agent network wlaczany przez czlowieka)\n");
    kputs("  pakiety getit i skrypty agentow: RAM, znikaja po reboot\n");
    kputs("  agenci zewnetrzni: domyslnie wylaczeni, wlacza czlowiek\n");
}

/* ================= agenci: role, rejestr, audyt ================= */
enum role { ROLE_NONE = 0, ROLE_OBSERVER, ROLE_OPERATOR, ROLE_ADMIN };
static const char *role_name(int r) {
    switch (r) {
    case ROLE_ADMIN: return "agent-admin";
    case ROLE_OPERATOR: return "agent-operator";
    case ROLE_OBSERVER: return "agent-obserwator";
    default: return "brak";
    }
}
static int role_parse(const char *s) {
    if (streq(s, "admin")) return ROLE_ADMIN;
    if (streq(s, "operator")) return ROLE_OPERATOR;
    if (streq(s, "obserwator") || streq(s, "observer")) return ROLE_OBSERVER;
    return ROLE_NONE;
}

/* Szczegolowe uprawnienia agenta (przelaczniki w GUI "Agenci AI",
   komenda agents perm). Rola ustawia domyslny zestaw, potem kazde
   uprawnienie mozna wlaczyc/wylaczyc osobno. PERM_AGENTS (zarzadzanie
   agentami) jest na stale zablokowane dla agentow - tylko czlowiek/root. */
enum perm {
    PERM_READ = 1,      /* odczyt statusu */
    PERM_GETIT = 2,     /* getit install/remove/update + pakiety */
    PERM_NET = 4,       /* zarzadzanie siecia (net up/down) */
    PERM_DISKS = 8,     /* dyski: odczyt + Disk Director op/apply/undo/gui +/- */
    PERM_POWER = 16,    /* halt/shutdown/reboot */
    PERM_SECURITY = 32, /* security/lockdown/update */
    PERM_AGENTS = 64,   /* zarzadzanie agentami: NIGDY dla agenta */
    PERM_CODE = 128,    /* edytowanie/poprawianie kodu (kod/code) */
    PERM_LIBS = 256,    /* dodawanie bibliotek (libs add/remove) */
    PERM_GIT = 512,     /* git i git-repo: zapisy (init/add/commit/
                           checkout/config set/remote add, repo
                           init/sync/sample/import) */
    PERM_GCLOUD = 1024, /* gcloud/gsutil/bq: auth/config set/
                           ssh-keys upload i inne zapisy cloud */
    PERM_LANGS = 2048,  /* kazdy jezyk programowania: Python,
                           Cython, Rust, Kotlin, Ruby, JavaScript,
                           Java, Node.js, HTML, crosslib call */
    PERM_PROGRAMS = 4096, /* dostep do wszystkich programow
                           (komendy poza odczytem i uprawnieniami
                           szczegolowymi) */
    PERM_API = 8192,    /* klucze API programow/aplikacji/serwisow:
                           uzycie klucza ustawionego przez czlowieka
                           (agents api, ask); generowanie kont/kluczy
                           u dostawcy zostaje u czlowieka */
    PERM_PGP = 16384,   /* wlasna tozsamosc PGP agenta: podpis i
                           weryfikacja (agents pgp), klucz publiczny */
    PERM_INTERNET = 32768, /* poruszanie sie po internecie: curl/
                           wget/DNS/TLS/Brave http(s), API serwisow */
};
static unsigned role_default_perms(int r) {
    switch (r) {
    case ROLE_ADMIN:
        return PERM_READ | PERM_GETIT | PERM_NET | PERM_DISKS |
               PERM_POWER | PERM_SECURITY | PERM_CODE | PERM_LIBS |
               PERM_GIT | PERM_GCLOUD | PERM_LANGS | PERM_PROGRAMS |
               PERM_API | PERM_PGP | PERM_INTERNET;
    case ROLE_OPERATOR:
        return PERM_READ | PERM_NET | PERM_DISKS |
               PERM_CODE | PERM_LIBS | PERM_GIT | PERM_GCLOUD |
               PERM_LANGS | PERM_PROGRAMS | PERM_API | PERM_PGP |
               PERM_INTERNET;
    case ROLE_OBSERVER:
        /* odczyt + dostep do wszystkich programow; bez zapisow
           git/gcloud, wykonywania kodu jezykow i getit */
        return PERM_READ | PERM_DISKS | PERM_PROGRAMS;
    default: return 0;
    }
}
struct perm_def { const char *name; unsigned bit; const char *label; };
static const struct perm_def perm_defs[] = {
    { "odczyt",   PERM_READ,     "odczyt statusu" },
    { "getit",    PERM_GETIT,    "getit install/remove" },
    { "siec",     PERM_NET,      "zarzadzanie siecia" },
    { "dyski",    PERM_DISKS,    "dyski: odczyt i operacje Disk Director (op/apply)" },
    { "power",    PERM_POWER,    "halt/shutdown/reboot" },
    { "secur",    PERM_SECURITY, "security/lockdown" },
    { "kod",      PERM_CODE,     "edytowanie kodu, tworzenie skryptow agentow (agentos code create/teach)" },
    { "biblioteki", PERM_LIBS,   "dodawanie nowych bibliotek" },
    { "git",      PERM_GIT,      "git i git-repo: init/add/commit/checkout/config/remote, repo init/sync" },
    { "gcloud",   PERM_GCLOUD,   "gcloud/gsutil/bq: auth, config set, klucze SSH do OS Login, zapisy cloud" },
    { "jezyki",   PERM_LANGS,    "kazdy jezyk: armash/Python/Cython/C/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML/crosslib, kompilacja programow agentow" },
    { "programy", PERM_PROGRAMS, "dostep do wszystkich programow ArmaniOS" },
    { "api",      PERM_API,      "klucze API programow/aplikacji/serwisow (uzycie, nie generowanie kont)" },
    { "pgp",      PERM_PGP,      "wlasna tozsamosc PGP: podpis/weryfikacja, klucz publiczny" },
    { "internet", PERM_INTERNET, "poruszanie sie po internecie: curl/wget/DNS/TLS/Brave/API" },
    { "agenci",   PERM_AGENTS,   "zarzadzanie agentami (tylko czlowiek)" },
};
#define NPERMS (int)(sizeof(perm_defs) / sizeof(perm_defs[0]))

#define MAX_AGENTS 16
struct agent {
    char name[24];
    char kind[16];      /* local/serial/network/script */
    const char *desc;
    int enabled;
    int role;
    unsigned perms;
    int used;
    int builtin;
    /* Klucz SSH Ed25519 tego agenta (6.2). Seed prywatny:
       tylko RAM albo zaszyfrowany w agenci.cfg na JRK;
       nigdy nie wypisywany ani logowany. */
    u8 ssh_seed[32];
    u8 ssh_pub[32];
    char ssh_fingerprint[56];   /* SHA256:<base64 bez paddingu> */
    unsigned ssh_generation;
    unsigned ssh_created;       /* epoch RTC/NTP albo uptime */
    int ssh_ready;
    int ssh_saved;              /* kopia zaszyfrowana na JRK */
    unsigned grant_expires;     /* 8.2: epoch konca uprawnien
                                   tymczasowych (domyslnie pol roku
                                   = 182 dni); 0 = brak daty (brak
                                   RTC/NTP przy nadaniu) */
    int user_uid;               /* 8.3: konto agent-<nazwa>, uid 2000+ */
    unsigned api_key_generation;/* wlasny klucz API agenta (ArmaniOS) */
    unsigned api_key_created;
    unsigned api_key_expires;   /* pol roku, jak grant */
    u8 api_key_hash[32];        /* tylko SHA-256 klucza, nigdy klucz */
    int api_key_ready;
};
/* Wbudowani agenci AI: wszystkich osiem na raz (wybor Armaniego).
   local=operator regulowy, biblioteczny, python, serial, dostawca,
   administrator, obserwator, instalacyjny. Do tego network (transport HTTP/HTTPS)
   i script. Kazdy ma role i uprawnienia, dziala przez agent_exec
   (audyt), zarzadzanie agentami tylko czlowiek/root. */
static struct agent agents[MAX_AGENTS] = {
    { "local",   "local",   "wbudowany operator regulowy (w kernelu)",
      1, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "serial",  "serial",  "zewnetrzny AI przez konsole szeregowa",
      0, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "network", "network", "sieciowy: transport HTTP/HTTPS do dostawcy AI",
      0, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "script",  "script",  "skrypty administracyjne w RAM",
      1, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "biblioteczny", "library", "biblioteki armanios/agentlib",
      1, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "python",  "python",  "skryptowy Python (modul armanios)",
      1, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "dostawca", "provider", "dostawca AI (transport: agent network)",
      1, ROLE_OBSERVER, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "administrator", "admin", "administrator (pelne uprawnienia)",
      1, ROLE_ADMIN, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "obserwator", "observer", "tylko odczyt statusu i logow",
      1, ROLE_OBSERVER, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
    { "instalacyjny", "installer", "pomoc instalatora (potwierdza czlowiek)",
      1, ROLE_OPERATOR, 0, 1, 1, {0}, {0}, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, {0}, 0 },
};
#define AG_LOCAL 0
#define AG_SERIAL 1
#define AG_NETWORK 2
#define AG_SCRIPT 3

#define AUDIT_LINES 32
static char audit_buf[AUDIT_LINES][112];
static int audit_count;   /* laczna liczba wpisow */
static void audit(const char *agent, int role, const char *cmd,
                  const char *result) {
    char *line = audit_buf[audit_count % AUDIT_LINES];
    int n = 0;
    line[0] = 0;
    /* format: #<seq> <agent>/<rola> <cmd> -> <wynik> */
    char num[16]; int nn = 0; u64 v = (u64)audit_count + 1;
    if (v == 0) num[nn++] = '0';
    char rev[16]; int rn = 0;
    while (v) { rev[rn++] = (char)('0' + (v % 10)); v /= 10; }
    while (rn) num[nn++] = rev[--rn];
    num[nn] = 0;
    const char *parts[8];
    parts[0] = "#"; parts[1] = num; parts[2] = " ";
    parts[3] = agent; parts[4] = "/"; parts[5] = role_name(role);
    parts[6] = " "; parts[7] = cmd;
    for (int p = 0; p < 8; p++)
        for (int i = 0; parts[p][i] && n < 100; i++) line[n++] = parts[p][i];
    const char *arrow = " -> ";
    for (int i = 0; arrow[i] && n < 104; i++) line[n++] = arrow[i];
    for (int i = 0; result[i] && n < 111; i++) line[n++] = result[i];
    line[n] = 0;
    audit_count++;
}

/* Klucze SSH agentow: implementacja nizej (po agents_help). */
static void agent_ssh_assign(struct agent *ag, unsigned generation);
static int agent_ssh_ensure(struct agent *ag);
static void agent_ssh_wipe(struct agent *ag);
static const char *agent_ssh_storage(struct agent *ag);

/* Klasyfikacja komendy: uprawnienie szczegolowe potrzebne do
   wykonania. 0 = tylko czlowiek (zarzadzanie agentami, su/sudo).
   Rola ustawia domyslny zestaw uprawnien, ale decyduje bit
   uprawnienia - wylaczenie go w GUI blokuje komede nawet
   agent-adminowi, wlaczenie daje ja tez obserwatorowi. */
static int is_help_command(const char *line) {
    if (streq(line, "man") || starts(line, "man ") ||
        starts(line, "help "))
        return 1;
    int n = slen(line);
    const char *suffixes[] = { " -help", " --help", " help" };
    for (int i = 0; i < 3; i++) {
        int m = slen(suffixes[i]);
        if (n > m && streq(line + n - m, suffixes[i])) return 1;
    }
    return 0;
}
static unsigned cmd_perm(const char *line) {
    /* pomoc -help/man: tylko odczyt, takze dla programow admin */
    if (is_help_command(line)) return PERM_READ;
    /* Disk Director (5.9): kazda komenda dyskowa wymaga
       uprawnienia dyski - odczyt (list/status/properties/check/
       plan/select/part) i mutacje (op/apply/undo/gui plus/minus).
       Wyjatek od "sudo tylko czlowiek": sudo disks op/apply
       (przyciski GUI) tez wymaga dyski, nie jest darmowe. */
    {
        const char *d = line;
        if (starts(d, "sudo ")) d += 5;
        if (streq(d, "disks") || starts(d, "disks ") ||
            streq(d, "dyski") || starts(d, "dyski ") ||
            streq(d, "diskdirector") || starts(d, "diskdirector ") ||
            streq(d, "acronis") || starts(d, "acronis "))
            return PERM_DISKS;
    }
    /* Klucze SSH agentow: regen tylko czlowiek/root (jak
       zarzadzanie agentami), test podpisu wymaga security,
       lista/pokaz klucza publicznego to odczyt. */
    if (starts(line, "setenforce") || starts(line, "chcon") ||
        starts(line, "restorecon") || starts(line, "setsebool") ||
        starts(line, "selinux config") ||
        starts(line, "selinux relabel")) return 0;
    if (starts(line, "agents ssh regen")) return 0;
    if (starts(line, "agents ssh test")) return PERM_SECURITY;
    if (starts(line, "agents pgp test") ||
        starts(line, "agents pgp sign")) return PERM_PGP;
    if (starts(line, "agents api use") ||
        starts(line, "agents api key generate") ||
        starts(line, "agents api key status") ||
        starts(line, "agents api key revoke") ||
        starts(line, "agents ask")) return PERM_API;
    if (starts(line, "agents user list") ||
        starts(line, "agents user show") ||
        starts(line, "agents user test") ||
        streq(line, "agents user")) return PERM_READ;
    if (starts(line, "agents enable") || starts(line, "agents disable") ||
        starts(line, "agents revoke") || starts(line, "agents add") ||
        starts(line, "agents remove") || starts(line, "agents delete") ||
        starts(line, "agents usun") ||
        starts(line, "agents perm") || starts(line, "agents exec") ||
        starts(line, "agents gui plus") ||
        starts(line, "agents gui minus") ||
        starts(line, "agents gui perm-") ||
        starts(line, "agents gui toggle") ||
        starts(line, "agents provider ") ||
        starts(line, "agents endpoint") ||
        starts(line, "agents apikey") ||
        starts(line, "agents grant ") ||
        starts(line, "agents pgp regen") ||
        starts(line, "vt apikey") ||
        starts(line, "virustotal-cli apikey") ||
        starts(line, "protonmail login") ||
        starts(line, "proton login") ||
        starts(line, "protonmail logout") ||
        starts(line, "proton logout") ||
        starts(line, "protonmail send") ||
        starts(line, "proton send") ||
        starts(line, "protonmail wyslij") ||
        starts(line, "vt upload") ||
        starts(line, "virustotal-cli upload") ||
        starts(line, "@agent") ||
        streq(line, "su") || starts(line, "su ") ||
        streq(line, "sudo") || starts(line, "sudo ") ||
        streq(line, "passwd") || starts(line, "passwd ") ||
        starts(line, "agent script") ||
        starts(line, "installer run") ||
        starts(line, "instalator run") ||
        starts(line, "remmina connect") ||
        starts(line, "putty ssh") ||
        starts(line, "putty connect") ||
        starts(line, "putty load") ||
        streq(line, "ssh") || starts(line, "ssh ") ||
        streq(line, "snake") ||
        streq(line, "szachy") || streq(line, "chess") ||
        streq(line, "agents learn reset") ||
        starts(line, "agentos mode ") ||
        starts(line, "agentctl mode ") ||
        streq(line, "agentos learn reset") ||
        streq(line, "agentctl learn reset") ||
        starts(line, "timezone set") ||
        starts(line, "clock set") ||
        starts(line, "timedatectl set") ||
        starts(line, "zegar set") ||
        starts(line, "language set") ||
        starts(line, "jezyk set") ||
        starts(line, "keyboard set") ||
        starts(line, "klawiatura set") ||
        starts(line, "ustawienia jezyk ") ||
        starts(line, "settings language "))
        return 0;  /* zarzadzanie agentami, konta, gra: tylko czlowiek */
    if (streq(line, "halt") || streq(line, "shutdown") ||
        streq(line, "reboot"))
        return PERM_POWER;
    if (starts(line, "ausearch") ||
        starts(line, "security") || starts(line, "update") ||
        starts(line, "sshd") || starts(line, "ssh-keygen") ||
        starts(line, "hashcat") || starts(line, "john") ||
        streq(line, "vt") || starts(line, "vt ") ||
        streq(line, "virustotal-cli") ||
        starts(line, "virustotal-cli ") ||
        starts(line, "protonmail") || starts(line, "proton ") ||
        streq(line, "proton") ||
        starts(line, "crypto") ||
        starts(line, "ssh-copy-id"))
        return PERM_SECURITY;
    /* Google Cloud CLI (7.6): odczyty (version/info/status/
       config list|get-value/auth list/projects list/compute
       instances list/storage ls/iam list/services list/
       components list/ssh-keys list|status, gsutil ls, bq ls)
       to odczyt; kazdy inny zapis gcloud/gsutil/bq (auth
       set-access-token/login/revoke, config set/unset,
       compute ssh-keys upload do OS Login) wymaga
       uprawnienia gcloud. */
    if (streq(line, "gcloud") || starts(line, "gcloud ") ||
        streq(line, "gsutil") || starts(line, "gsutil ") ||
        streq(line, "bq") || starts(line, "bq ")) {
        if (starts(line, "gcloud version") ||
            starts(line, "gcloud info") ||
            starts(line, "gcloud status") ||
            starts(line, "gcloud test") ||
            starts(line, "gcloud config list") ||
            starts(line, "gcloud config get-value") ||
            starts(line, "gcloud auth list") ||
            starts(line, "gcloud projects list") ||
            starts(line, "gcloud projects describe") ||
            starts(line, "gcloud compute instances list") ||
            starts(line, "gcloud compute ssh-keys list") ||
            starts(line, "gcloud compute ssh-keys status") ||
            starts(line, "gcloud storage ls") ||
            starts(line, "gcloud iam service-accounts list") ||
            starts(line, "gcloud services list") ||
            starts(line, "gcloud components list") ||
            starts(line, "gsutil ls") ||
            starts(line, "gsutil version") ||
            starts(line, "bq ls") ||
            starts(line, "bq version"))
            return PERM_READ;
        return PERM_GCLOUD;
    }
    /* git i git-repo (7.6): odczyty status/log/branch/show/
       diff/config list/remote -v i repo list/status/manifest/
       forall to odczyt; zapisy wymagaja uprawnienia git. */
    if (streq(line, "git") || starts(line, "git ") ||
        streq(line, "repo") || starts(line, "repo ") ||
        streq(line, "git-repo") || starts(line, "git-repo ")) {
        if (starts(line, "git status") || starts(line, "git log") ||
            streq(line, "git branch") ||
            starts(line, "git show") || starts(line, "git diff") ||
            starts(line, "git config list") ||
            streq(line, "git config") ||
            streq(line, "git remote") ||
            starts(line, "git remote -v") ||
            starts(line, "git version") ||
            starts(line, "git test") ||
            starts(line, "repo list") ||
            starts(line, "repo status") ||
            starts(line, "repo manifest") ||
            starts(line, "repo forall") ||
            starts(line, "repo version") ||
            starts(line, "repo test") ||
            starts(line, "git-repo list") ||
            starts(line, "git-repo status") ||
            starts(line, "git-repo manifest") ||
            starts(line, "git-repo forall") ||
            starts(line, "git-repo version") ||
            starts(line, "git-repo test"))
            return PERM_READ;
        return PERM_GIT;
    }
    /* Kazdy jezyk programowania (7.6): wykonanie kodu Python/
       Cython/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML,
       crosslib call/test i JS w Brave wymaga uprawnienia
       jezyki (wczesniej czesc wpadala w kod, a Python w odczyt). */
    if (starts(line, "python ") || streq(line, "python") ||
        starts(line, "python3 ") || streq(line, "python3") ||
        starts(line, "py ") || streq(line, "py") ||
        starts(line, "cython ") || streq(line, "cython") ||
        starts(line, "c2py ") || streq(line, "c2py") ||
        starts(line, "rustc ") || streq(line, "rustc") ||
        starts(line, "cargo ") || streq(line, "cargo") ||
        starts(line, "kotlin ") || streq(line, "kotlin") ||
        starts(line, "kotlinc ") || streq(line, "kotlinc") ||
        starts(line, "ruby ") || streq(line, "ruby") ||
        starts(line, "javascript ") || streq(line, "javascript") ||
        starts(line, "js ") || streq(line, "js") ||
        starts(line, "node ") || streq(line, "node") ||
        starts(line, "nodejs ") || streq(line, "nodejs") ||
        starts(line, "java ") || streq(line, "java") ||
        starts(line, "javac ") || streq(line, "javac") ||
        starts(line, "html sample") || starts(line, "html test") ||
        starts(line, "html render") || starts(line, "html create") ||
        starts(line, "html open") ||
        starts(line, "languages test") ||
        starts(line, "languages sample") ||
        starts(line, "jezyki test") || starts(line, "jezyki sample") ||
        starts(line, "crosslib call") || starts(line, "crosslib test") ||
        starts(line, "xlib call") || starts(line, "xlib test") ||
        starts(line, "browser test") || starts(line, "browser render") ||
        starts(line, "silnik test") || starts(line, "silnik render") ||
        starts(line, "brave js ") || starts(line, "brave button") ||
        starts(line, "brave engine test") ||
        starts(line, "przegladarka js ") ||
        starts(line, "przegladarka button") ||
        starts(line, "przegladarka engine test"))
        return PERM_LANGS;
    /* Skrypty i programy agentow (8.4): agentos code create/
       teach wymaga uprawnienia kod, compile/run/test jezyki,
       lista jezykow i lekcji to odczyt. Wewnetrzne kroki i tak
       ida przez agent_api_run nazwanego agenta. */
    if (starts(line, "agentos code") || starts(line, "agentctl code") ||
        starts(line, "agentos skrypt") ||
        starts(line, "agentctl skrypt")) {
        if (starts(line, "agentos code create") ||
            starts(line, "agentctl code create") ||
            starts(line, "agentos code utworz") ||
            starts(line, "agentos code teach") ||
            starts(line, "agentctl code teach") ||
            starts(line, "agentos code ucz") ||
            starts(line, "agentos skrypt create"))
            return PERM_CODE;
        if (starts(line, "agentos code compile") ||
            starts(line, "agentctl code compile") ||
            starts(line, "agentos code kompiluj") ||
            starts(line, "agentos code run") ||
            starts(line, "agentctl code run") ||
            starts(line, "agentos code uruchom") ||
            starts(line, "agentos code test") ||
            starts(line, "agentctl code test"))
            return PERM_LANGS;
        return PERM_READ;
    }
    if (starts(line, "libs add") || starts(line, "libs remove") ||
        starts(line, "libs dodaj") || starts(line, "libs usun"))
        return PERM_LIBS;
    if (starts(line, "kod ") || streq(line, "kod") ||
        starts(line, "code ") || streq(line, "code") ||
        starts(line, "usermode run") || starts(line, "usermode test") ||
        starts(line, "usermode fault") || starts(line, "elf run") ||
        starts(line, "elf test") || starts(line, "elf fault") ||
        starts(line, "appclass run") || starts(line, "appclass test") ||
        starts(line, "klasyfikacja run") ||
        starts(line, "klasyfikacja test") ||
        starts(line, "zapisz ") || starts(line, "nano ") ||
        starts(line, "msedit ") || starts(line, "atom "))
        return PERM_CODE;
    if (starts(line, "getit install") || starts(line, "getit remove") ||
        starts(line, "getit upgrade") || streq(line, "getit update") ||
        starts(line, "getit sources add") ||
        starts(line, "getit sources remove") ||
        starts(line, "apt install") || starts(line, "apt remove") ||
        starts(line, "apt upgrade") || streq(line, "apt update") ||
        starts(line, "apt sources add") ||
        starts(line, "apt sources remove") ||
        starts(line, "appclass ensure") ||
        starts(line, "klasyfikacja ensure") ||
        starts(line, "pip install") || starts(line, "pip upgrade") ||
        starts(line, "pip remove") || starts(line, "pip uninstall") ||
        starts(line, "python-pip install") ||
        starts(line, "python-pip upgrade"))
        return PERM_GETIT;
    /* daemon Tor: start/stop/upstream tylko czlowiek sudo
       (agent odrzucany takze w tordaemon.c) */
    if (starts(line, "tor start") || starts(line, "tor stop") ||
        starts(line, "tor restart") || starts(line, "tor upstream") ||
        starts(line, "tordaemon start") || starts(line, "tordaemon stop") ||
        starts(line, "tordaemon restart") ||
        starts(line, "tordaemon upstream"))
        return PERM_SECURITY;
    if (starts(line, "ping ") || starts(line, "ping6 ") ||
        starts(line, "curl ") || starts(line, "wget ") ||
        starts(line, "nslookup ") || starts(line, "host ") ||
        starts(line, "dig ") || starts(line, "tls ") ||
        starts(line, "tornet ") || starts(line, "tor ") ||
        starts(line, "tordaemon ") ||
        streq(line, "ipv6") || starts(line, "ipv6 ") ||
        starts(line, "brave http") || starts(line, "brave https") ||
        streq(line, "brave home") || streq(line, "przegladarka home") ||
        starts(line, "brave search ") || starts(line, "brave download") ||
        starts(line, "brave click") || starts(line, "przegladarka click") ||
        streq(line, "brave reload") || streq(line, "brave back") ||
        streq(line, "brave forward") || starts(line, "brave tab new http") ||
        starts(line, "przegladarka http") ||
        starts(line, "przegladarka https") ||
        starts(line, "przegladarka search ") ||
        starts(line, "przegladarka download") ||
        streq(line, "dhclient") || streq(line, "udhcpc"))
        return PERM_INTERNET;
    if (streq(line, "net up") || streq(line, "net down") ||
        streq(line, "net dhcp") || starts(line, "net dns ") || starts(line, "net transport ") ||
        streq(line, "nmcli up") || streq(line, "nmcli down") ||
        streq(line, "nmcli dhcp") || starts(line, "nmcli transport ") ||
        starts(line, "net link ") || starts(line, "nmcli link "))
        return PERM_NET;
    if (starts(line, "aircrack-ng password") ||
        starts(line, "ettercap password") ||
        starts(line, "wifite password") ||
        starts(line, "aircrack-ng checklist") ||
        starts(line, "ettercap checklist") ||
        starts(line, "wifite checklist"))
        return PERM_SECURITY;
    if (starts(line, "aircrack-ng") || starts(line, "ettercap") ||
        starts(line, "wifite"))
        return PERM_NET;
    if (starts(line, "macchanger -r") ||
        starts(line, "macchanger --random") ||
        starts(line, "macchanger -m") ||
        starts(line, "macchanger --mac") ||
        starts(line, "macchanger -p") ||
        starts(line, "macchanger --permanent") ||
        starts(line, "usb-modeswitch switch") ||
        starts(line, "usbmodeswitch switch") ||
        starts(line, "adb install") || starts(line, "adb push") ||
        starts(line, "adb pull") || starts(line, "adb shell") ||
        starts(line, "adb reboot") ||
        starts(line, "devmgr inf ") || starts(line, "devmgr rescan") ||
        starts(line, "devmgr enable") || starts(line, "devmgr disable"))
        return PERM_SECURITY;
    if (starts(line, "kill ") || starts(line, "taskmgr kill") ||
        starts(line, "busybox kill"))
        return PERM_SECURITY;
    if (starts(line, "busybox cp") || starts(line, "busybox mv") ||
        starts(line, "busybox rm") || starts(line, "busybox mkdir"))
        return PERM_DISKS;
    if (starts(line, "testdisk") || starts(line, "gparted"))
        return PERM_DISKS;
    /* Dostep do wszystkich programow (7.6): czysty odczyt
       statusu/pomocy/list to uprawnienie odczyt; kazda inna
       komenda programu (GUI, multimedia, pliki, gry, AI,
       pakiety zainstalowane) wymaga uprawnienia programy.
       Uprawnienia szczegolowe powyzej (git/gcloud/jezyki/kod/
       biblioteki/getit/siec/dyski/power/security) maja
       pierwszenstwo, zarzadzanie agentami dalej tylko czlowiek. */
    {
        static const char *read_cmds[] = {
            "help", "man", "info", "echo", "ls", "pwd", "tree",
            "cat", "which", "whoami", "id", "date", "uptime",
            "vm", "sandbox", "hood", "desktop", "monitor", "top",
            "lscpu", "lspci", "lsusb", "lsmod", "dmesg", "uname",
            "ifconfig", "iwconfig", "netstat", "ss", "blkid",
            "hostname", "env", "printenv", "history", "alias",
            "agents list", "agents log", "agents builtin",
            "agentos status", "agentos policy", "agentos goals",
            "agentos queue", "agentos plan", "agentos mode",
            "agentos learn", "agentos test", "agentos llm",
            "agentctl status", "agentctl policy", "agentctl goals",
            "agentctl queue", "agentctl plan", "agentctl mode",
            "agentctl learn", "agentctl test", "agentctl llm",
            "agents gui", "agents lib", "agentlib", "agents ssh list",
            "agents ssh show", "agents providers",
            "agents pgp list", "agents pgp show", "agents api list",
            "agents api status", "agents grant list", "agents grant show",
            "getit list", "getit search", "getit show",
            "apt list", "apt search", "apt show",
            "pip list", "pip search", "python-pip list",
            "libs list", "libs show", "libs test",
            "appclass list", "appclass show", "appclass deps",
            "appclass full", "appclass verify",
            "klasyfikacja list", "klasyfikacja show",
            "languages list", "languages status", "jezyki list",
            "crosslib list", "crosslib langs", "crosslib show",
            "crosslib bindings", "xlib list", "xlib show",
            "browser status", "browser dom", "browser links",
            "browser buttons", "browser console", "silnik status",
            "brave dom", "brave links", "brave console",
            "brave engine status", "gui status", "gui theme",
            "selinux status", "sestatus", "getenforce",
            "getsebool", "security status", "security log",
            "security test", "security integrity",
            "security mitigations", "security random",
            "net status", "net list", "nmcli status", "ip addr",
            "ip link", "ip route", "ntp status", "clock",
            "ps", "taskmgr list", "devmgr list", "hardware",
            "sprzet", "lshw", "codecs list", "codecs show",
            "kodeki list", "vlc codecs", "gom codecs",
            "window list", "logo", "menu", "start", "taskbar",
            "pliki list", "files list", "fs status", "mount",
            "usermode status", "usermode memory", "elf status",
            "elf memory", "amd-info", "amd64", "cacerts",
            "ca-store", "tor status", "tordaemon status",
            "sshd status", "crypto status", "update check",
            "update status", "persist status", "trwalosc status",
            "programy list", "sklep list", "store list",
            0
        };
        for (int i = 0; read_cmds[i]; i++) {
            const char *r = read_cmds[i];
            if (streq(line, r) || (starts(line, r) &&
                line[slen(r)] == ' '))
                return PERM_READ;
        }
    }
    return PERM_PROGRAMS;
}
static const char *perm_label(unsigned bit) {
    for (int i = 0; i < NPERMS; i++)
        if (perm_defs[i].bit == bit) return perm_defs[i].label;
    return "?";
}


/* Uprawnienia tymczasowe (8.2): domyslnie pol roku (182 dni) od
   nadania. Po terminie agent zostaje przy odczycie/pomocy, reszta
   odmowa z audytem, az czlowiek odnowi (sudo agents grant).
   Bez RTC/NTP data jest nieznana (0) i nie egzekwujemy zgadywania. */
#define GRANT_HALF_YEAR_DAYS 182u
static unsigned grant_now(void) {
    unsigned epoch = 0;
    if (drivers_utc_epoch(&epoch) && epoch > 1000000000u) return epoch;
    return 0;
}
static int grant_expired(struct agent *ag) {
    unsigned now = grant_now();
    /* grant off ustawia 1: wygaszenie dziala tez bez RTC/NTP */
    if (ag->grant_expires == 1) return 1;
    return ag->grant_expires && now && now > ag->grant_expires;
}
static void grant_set_half_year(struct agent *ag) {
    unsigned now = grant_now();
    ag->grant_expires = now ? now + GRANT_HALF_YEAR_DAYS * 86400u : 0;
}
static void grant_show_one(struct agent *ag) {
    unsigned now = grant_now();
    kputs("  "); kputs(ag->name);
    kputs(ag->enabled ? " [ON] " : " [off] ");
    if (!ag->grant_expires) {
        kputs("uprawnienia tymczasowe: pol roku (182 dni) od "
              "pierwszego RTC/NTP, data jeszcze nieznana\n");
    } else if (grant_expired(ag)) {
        kputs("uprawnienia tymczasowe: WYGASLE (epoch ");
        kputnum(ag->grant_expires);
        kputs("), zostal odczyt; odnow: sudo agents grant ");
        kputs(ag->name); kputs(" pol-roku\n");
    } else {
        kputs("uprawnienia tymczasowe: do epoch ");
        kputnum(ag->grant_expires);
        if (now) {
            kputs(", zostalo dni: ");
            kputnum((ag->grant_expires - now) / 86400u);
        }
        kputs("\n");
    }
}

static struct agent *current_agent;  /* kontekst bibliotek agenta */
static struct agent *find_agent(const char *name);

const char *agent_api_current(void) {
    return current_agent ? current_agent->name : "";
}

/* Bramka komend zagniezdzonych (biblioteki Python/C/armash):
   bez kontekstu agenta przepuszcza; w kontekscie agenta kazda
   komenda musi miescic sie w jego uprawnieniach, a zarzadzanie
   agentami jest zawsze tylko dla czlowieka/root. */
int agent_api_gate(const char *cmd) {
    if (!current_agent) return 1;
    unsigned need = cmd_perm(cmd);
    if (need != PERM_READ && grant_expired(current_agent)) {
        audit(current_agent->name, current_agent->role, cmd,
              "ODMOWA (biblioteka, grant wygasl)");
        kputs("agent "); kputs(current_agent->name);
        kputs(": uprawnienia tymczasowe wygasly (pol roku), "
              "zostal odczyt; odnow: sudo agents grant ");
        kputs(current_agent->name); kputs(" pol-roku\n");
        return 0;
    }
    if ((need == PERM_CODE || need == PERM_LIBS ||
         need == PERM_LANGS || need == PERM_GIT) &&
        security_lockdown_active()) {
        audit(current_agent->name, current_agent->role, cmd,
              "ODMOWA (biblioteka, lockdown)");
        kputs("agent "); kputs(current_agent->name);
        kputs(": tryb lockdown - kod/biblioteki/jezyki/git zablokowane\n");
        return 0;
    }
    if (need == 0 || !(current_agent->perms & need)) {
        audit(current_agent->name, current_agent->role, cmd,
              "ODMOWA (biblioteka, brak uprawnienia)");
        if (need == PERM_DISKS)
            security_event("agent dyski: ODMOWA zagniezdzona "
                           "(brak uprawnienia dyski)");
        kputs("agent "); kputs(current_agent->name);
        kputs(": odmowa biblioteki, brak uprawnienia: ");
        kputs(need ? perm_label(need)
                   : "zarzadzanie agentami (tylko czlowiek/root)");
        kputs(" - nie moze: "); kputs(cmd); kputs("\n");
        return 0;
    }
    return 1;
}

/* Wykonanie komendy w imieniu agenta: kontrola roli + audyt.
   Zwraca 1, jesli wykonano. */
static int agent_exec(struct agent *ag, const char *cmd) {
    unsigned need = cmd_perm(cmd);
    if (!ag->enabled) {
        audit(ag->name, ag->role, cmd, "ODMOWA (agent wylaczony)");
        kputs("agent "); kputs(ag->name);
        kputs(": wylaczony (czlowiek: agents enable ");
        kputs(ag->name); kputs(")\n");
        agentos_learn_observe(ag->name, cmd, -1);
        return 0;
    }
    if (need == 0) {
        audit(ag->name, ag->role, cmd, "ODMOWA (tylko czlowiek)");
        kputs("agent "); kputs(ag->name);
        kputs(": zarzadzanie agentami tylko dla czlowieka/root\n");
        agentos_learn_observe(ag->name, cmd, -1);
        return 0;
    }
    if (need != PERM_READ && grant_expired(ag)) {
        audit(ag->name, ag->role, cmd, "ODMOWA (grant wygasl)");
        kputs("agent "); kputs(ag->name);
        kputs(": uprawnienia tymczasowe wygasly (pol roku), "
              "zostal odczyt; odnow: sudo agents grant ");
        kputs(ag->name); kputs(" pol-roku\n");
        agentos_learn_observe(ag->name, cmd, -1);
        return 0;
    }
    if (!(ag->perms & need)) {
        audit(ag->name, ag->role, cmd, "ODMOWA (brak uprawnienia)");
        if (need == PERM_DISKS)
            security_event("agent dyski: ODMOWA (brak uprawnienia "
                           "dyski, Disk Director)");
        kputs("agent "); kputs(ag->name); kputs(" (");
        kputs(role_name(ag->role));
        kputs("): odmowa, brak uprawnienia: ");
        kputs(perm_label(need));
        kputs(" (czlowiek: agents perm "); kputs(ag->name);
        kputs(" ... on)\n");
        agentos_learn_observe(ag->name, cmd, -1);
        return 0;
    }
    if ((need == PERM_CODE || need == PERM_LIBS ||
         need == PERM_LANGS || need == PERM_GIT) &&
        security_lockdown_active()) {
        audit(ag->name, ag->role, cmd, "ODMOWA (lockdown)");
        security_event("agent kod/biblioteki/jezyki/git: ODMOWA (lockdown)");
        kputs("agent "); kputs(ag->name);
        kputs(": tryb lockdown - kod, biblioteki, jezyki i git "
              "zablokowane\n");
        agentos_learn_observe(ag->name, cmd, -1);
        return 0;
    }
    audit(ag->name, ag->role, cmd, "OK");
    /* Przyznane uprawnienie dziala jak sudo dla tej komendy
       (agent wlaczony i uprawniony przez czlowieka/root);
       bez uprawnienia komenda nie dochodzi tutaj. Kontekst
       biezacego agenta sprawia, ze komendy zagniezdzone
       (Python armanios.*, os.system, armash) tez przechodza
       przez bramke uprawnien (agent_api_gate w kernel.c). */
    /* 8.4: lekcja z bledu innego agenta przed powtorka. */
    agentos_lesson_warn(ag->name, cmd);
    /* 8.5: wskazowka mentora przed pierwsza proba nowicjusza. */
    agentos_experience_hint(ag->name, cmd);
    struct agent *prev = current_agent;
    current_agent = ag;
    users_agent_context(1, ag->enabled);
    int executed = shell_execute(cmd);
    users_agent_context(0, 0);
    current_agent = prev;
    /* Samonauka do wszystkiego (8.1): kazdy wynik komendy
       agenta uczy jego profil we wlasciwej dziedzinie. */
    agentos_learn_observe(ag->name, cmd, executed ? 1 : -1);
    if (!executed) {
        kputs("agent "); kputs(ag->name);
        kputs(": nieznana komenda: "); kputs(cmd); kputs("\n");
        return 0;
    }
    return 1;
}


/* C API bibliotek agenta (agentlib.h): wykonaj jako nazwany
   agent, z uprawnieniami i audytem. */
int agent_api_run(const char *agent_name, const char *cmd) {
    struct agent *ag = find_agent(agent_name);
    if (!ag) {
        audit(agent_name, ROLE_NONE, cmd, "ODMOWA (brak agenta)");
        kputs("agent_api: brak agenta '"); kputs(agent_name);
        kputs("' (agents list)\n");
        return 0;
    }
    return agent_exec(ag, cmd);
}

/* ================= dostawcy agentow AI (do wyboru) =================
   Katalog znanych dostawcow: wybor dostawcy i modelu, klucz API
   tylko w RAM (nigdy w repo/zipie/logu, wpisywany bez echa),
   transport: agent network przez stack TCP/IP + TLS 1.3
   (netstack_http_post/https_post, magazyn CA). Lokalne
   Ollama/LM Studio po HTTP, chmura po HTTPS z kluczem z RAM.
   Zarzadzanie dostawca/kluczem/endpointem: tylko czlowiek/root. */
struct provider {
    const char *id;        /* openai, claude, ... */
    const char *name;      /* OpenAI, Anthropic Claude, ... */
    const char *model;     /* domyslny model */
    const char *endpoint;  /* adres API (informacyjnie) */
    int needs_key;
    int local;             /* 1 = lokalny serwer (Ollama/LM Studio) */
    char chosen_model[48];
    char chosen_endpoint[128]; /* nadpisany przez czlowieka */
    char api_key[96];      /* tylko RAM, nigdy nie wypisywany */
};
static struct provider providers[] = {
    { "openai",   "OpenAI",            "gpt-5",
      "https://api.openai.com/v1", 1, 0, "", "", "" },
    { "claude",   "Anthropic Claude",  "claude-sonnet-4-5",
      "https://api.anthropic.com/v1", 1, 0, "", "", "" },
    { "gemini",   "Google Gemini",     "gemini-2.5-pro",
      "https://generativelanguage.googleapis.com/v1beta", 1, 0, "", "", "" },
    { "meta",     "Meta AI",           "llama-4-maverick",
      "https://api.llama.com/v1", 1, 0, "", "", "" },
    { "grok",     "xAI Grok",          "grok-4",
      "https://api.x.ai/v1", 1, 0, "", "", "" },
    { "mistral",  "Mistral AI",        "mistral-large-latest",
      "https://api.mistral.ai/v1", 1, 0, "", "", "" },
    { "deepseek", "DeepSeek",          "deepseek-chat",
      "https://api.deepseek.com/v1", 1, 0, "", "", "" },
    { "qwen",     "Qwen (Alibaba)",    "qwen-max",
      "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
      1, 0, "", "", "" },
    { "ollama",   "Ollama (lokalny)",  "llama3.1",
      "http://localhost:11434", 0, 1, "", "", "" },
    { "lmstudio", "LM Studio (lokalny)", "local-model",
      "http://localhost:1234/v1", 0, 1, "", "", "" },
    { "custom",   "Wlasny endpoint",   "custom-model",
      "http://localhost:8080/v1", 0, 1, "", "", "" },
};
#define NPROVIDERS (int)(sizeof(providers) / sizeof(providers[0]))
static int selected_provider = -1;   /* -1 = nie wybrano */

static struct provider *find_provider(const char *id) {
    for (int i = 0; i < NPROVIDERS; i++)
        if (streq(providers[i].id, id)) return &providers[i];
    /* aliasy nazw */
    if (streq(id, "anthropic")) return &providers[1];
    if (streq(id, "google")) return &providers[2];
    if (streq(id, "xai")) return &providers[4];
    if (streq(id, "alibaba")) return &providers[7];
    if (streq(id, "lm-studio")) return &providers[9];
    if (streq(id, "wlasny")) return &providers[10];
    return 0;
}
static const char *provider_model(struct provider *pr) {
    return pr->chosen_model[0] ? pr->chosen_model : pr->model;
}
static const char *provider_endpoint(struct provider *pr) {
    return pr->chosen_endpoint[0] ? pr->chosen_endpoint : pr->endpoint;
}
static void providers_list(void) {
    kputs("Dostawcy agentow AI (do wyboru: sudo agents provider "
          "<nazwa> [model]):\n");
    for (int i = 0; i < NPROVIDERS; i++) {
        struct provider *pr = &providers[i];
        kputs(i == selected_provider ? " [x] " : " [ ] ");
        kputs(pr->id);
        for (int n = slen(pr->id); n < 10; n++) kputs(" ");
        kputs(pr->name);
        for (int n = slen(pr->name); n < 22; n++) kputs(" ");
        kputs("model: "); kputs(provider_model(pr));
        kputs(pr->needs_key
              ? (pr->api_key[0] ? ", klucz API: ustawiony (RAM)"
                                : ", klucz API: brak")
              : ", bez klucza (lokalny)");
        kputs("\n");
    }
    kputs("Transport: agent network (HTTP/HTTPS, TLS 1.3 + magazyn CA); "
          "wlacz: sudo agents enable network,\n");
    kputs("pytaj: agents ask <tekst>. Klucz: sudo agents apikey "
          "<dostawca> (bez echa, tylko RAM).\n");
    kputs("Endpoint lokalny: sudo agents endpoint <url> "
          "(np. http://10.0.2.2:11434 dla Ollamy na hoscie QEMU).\n");
}
static void provider_show(void) {
    if (selected_provider < 0) {
        kputs("agents provider: nie wybrano dostawcy "
              "(lista: agents providers)\n");
        return;
    }
    struct provider *pr = &providers[selected_provider];
    kputs("Dostawca agenta: "); kputs(pr->name);
    kputs(" ("); kputs(pr->id); kputs(")\n");
    kputs("  model: "); kputs(provider_model(pr)); kputs("\n");
    kputs("  endpoint: "); kputs(provider_endpoint(pr)); kputs("\n");
    kputs("  klucz API: ");
    kputs(pr->needs_key
          ? (pr->api_key[0] ? "ustawiony (tylko RAM, nie logowany)"
                            : "BRAK (sudo agents apikey ...)")
          : "niewymagany (lokalny)");
    kputs("\n");
    kputs("  transport: agent network ");
    kputs(agents[AG_NETWORK].enabled
          ? "WLACZONY (agents ask <tekst>)\n"
          : "wylaczony (sudo agents enable network)\n");
}
/* Czytaj klucz bez echa (serial + klawiatura PS/2 polling). */
static void read_secret(const char *prompt, char *buf, int max);

/* ================= skrypty w RAM ================= */
#define MAX_SCRIPTS 6
struct script { char name[24]; char body[160]; int used; };
static struct script scripts[MAX_SCRIPTS] = {
    { "raport", "info;vm;lsmod;agents list", 1 },
    { "aktualizacja", "getit update;getit list", 1 },
    { "", "", 0 }, { "", "", 0 }, { "", "", 0 }, { "", "", 0 },
};
static int run_script(struct agent *ag, const char *name) {
    for (int i = 0; i < MAX_SCRIPTS; i++) {
        if (!scripts[i].used || !streq(scripts[i].name, name)) continue;
        kputs("agent script: wykonuje '"); kputs(name); kputs("'\n");
        char body[160]; scpy(body, scripts[i].body, sizeof(body));
        char *p = body;
        while (*p) {
            char *semi = p;
            while (*semi && *semi != ';') semi++;
            int last = (*semi == 0);
            *semi = 0;
            while (*p == ' ') p++;
            if (*p) agent_exec(ag, p);
            if (last) break;
            p = semi + 1;
        }
        return 1;
    }
    kputs("agent script: brak skryptu '"); kputs(name);
    kputs("' (agents scripts)\n");
    return 0;
}

/* ================= komendy shella ================= */
static void perms_str(struct agent *a, char *dst, int max) {
    dst[0] = 0;
    for (int i = 0; i < NPERMS; i++) {
        int on = (a->perms & perm_defs[i].bit) != 0;
        const char *parts[4] = { on ? "[x]" : "[ ]", perm_defs[i].name,
                                 i + 1 < NPERMS ? " " : "", "" };
        for (int k = 0; k < 3; k++) {
            int n = slen(dst);
            scpy(dst + n, parts[k], max - n);
        }
    }
}
/* Filtr aplikacji Agenci GUI i zaznaczony agent (przyciski okna). */
enum agent_filter { AF_ALL, AF_BUILTIN, AF_ADDED, AF_ENABLED, AF_DISABLED };
static int gui_filter = AF_ALL;
static char gui_selected[24] = "local";
/* Panel GUI 5.6: rozwijane menu pol wyboru + przyciski +/-.
   gui_dropdown: ktore menu jest otwarte (AGENTS_DD_*);
   gui_new_kind/gui_new_role: formularz nowego agenta dla [+];
   gui_perm_index: uprawnienie wybrane w polu wyboru, ktore
   przyciski [+] [-] obok pola nadaja/odbieraja zaznaczonemu
   agentowi, a klik opcji w menu przelacza checkbox [x]/[ ]. */
static const char *filter_name(int f);
static int agent_matches(struct agent *a, int f);
static int gui_dropdown = AGENTS_DD_NONE;
static const char *gui_kinds[] = {
    "local", "serial", "network", "script", "library",
    "python", "provider", "admin", "observer", "installer"
};
#define GUI_NKINDS (int)(sizeof(gui_kinds) / sizeof(gui_kinds[0]))
static int gui_new_kind;                 /* indeks gui_kinds */
static int gui_new_role = ROLE_OPERATOR;
static int gui_perm_index = 2;           /* domyslnie: siec */
static const char *gui_role_value(int r) {
    switch (r) {
    case ROLE_ADMIN: return "admin";
    case ROLE_OBSERVER: return "obserwator";
    default: return "operator";
    }
}
static struct agent *gui_selected_agent(void) {
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used && streq(agents[i].name, gui_selected))
            return &agents[i];
    return 0;
}
static int gui_perm_on(void) {
    struct agent *ag = gui_selected_agent();
    if (!ag) return 0;
    return (ag->perms & perm_defs[gui_perm_index].bit) != 0;
}
static const char *gui_dropdown_name(int dd) {
    switch (dd) {
    case AGENTS_DD_FILTER: return "Filtr";
    case AGENTS_DD_KIND: return "Rodzaj nowego agenta";
    case AGENTS_DD_ROLE: return "Rola nowego agenta";
    case AGENTS_DD_PERM: return "Uprawnienia zaznaczonego";
    default: return "brak";
    }
}
void agents_gui_get_state(struct agents_gui_state *st) {
    struct agent *ag = gui_selected_agent();
    scpy(st->selected, gui_selected, sizeof(st->selected));
    scpy(st->selected_kind, ag ? ag->kind : "-",
         sizeof(st->selected_kind));
    scpy(st->selected_role, ag ? role_name(ag->role) : "-",
         sizeof(st->selected_role));
    st->selected_enabled = ag ? ag->enabled : 0;
    st->selected_builtin = ag ? ag->builtin : 0;
    scpy(st->filter, filter_name(gui_filter), sizeof(st->filter));
    scpy(st->new_kind, gui_kinds[gui_new_kind],
         sizeof(st->new_kind));
    scpy(st->new_role, gui_role_value(gui_new_role),
         sizeof(st->new_role));
    scpy(st->perm, perm_defs[gui_perm_index].name,
         sizeof(st->perm));
    scpy(st->perm_label, perm_defs[gui_perm_index].label,
         sizeof(st->perm_label));
    st->perm_on = gui_perm_on();
    st->dropdown = gui_dropdown;
}
int agents_gui_items(struct agents_gui_item *items, int max) {
    int n = 0;
    for (int i = 0; i < MAX_AGENTS && n < max; i++) {
        struct agent *ag = &agents[i];
        if (!agent_matches(ag, gui_filter)) continue;
        scpy(items[n].name, ag->name, sizeof(items[n].name));
        scpy(items[n].kind, ag->kind, sizeof(items[n].kind));
        scpy(items[n].role, role_name(ag->role),
             sizeof(items[n].role));
        items[n].enabled = ag->enabled;
        items[n].builtin = ag->builtin;
        items[n].selected = streq(ag->name, gui_selected);
        n++;
    }
    return n;
}
int agents_gui_dropdown_count(void) {
    switch (gui_dropdown) {
    case AGENTS_DD_FILTER: return AF_DISABLED + 1;
    case AGENTS_DD_KIND: return GUI_NKINDS;
    case AGENTS_DD_ROLE: return 3;
    case AGENTS_DD_PERM: return NPERMS;
    default: return 0;
    }
}
void agents_gui_dropdown_option(int i, char *value, int vmax,
                                char *label, int lmax,
                                int *current) {
    value[0] = 0; label[0] = 0; *current = 0;
    if (i < 0 || i >= agents_gui_dropdown_count()) return;
    if (gui_dropdown == AGENTS_DD_FILTER) {
        scpy(value, filter_name(i), vmax);
        scpy(label, filter_name(i), lmax);
        *current = i == gui_filter;
    } else if (gui_dropdown == AGENTS_DD_KIND) {
        scpy(value, gui_kinds[i], vmax);
        scpy(label, gui_kinds[i], lmax);
        *current = i == gui_new_kind;
    } else if (gui_dropdown == AGENTS_DD_ROLE) {
        static const int roles[3] = { ROLE_ADMIN, ROLE_OPERATOR,
                                      ROLE_OBSERVER };
        scpy(value, gui_role_value(roles[i]), vmax);
        scpy(label, role_name(roles[i]), lmax);
        *current = roles[i] == gui_new_role;
    } else if (gui_dropdown == AGENTS_DD_PERM) {
        struct agent *ag = gui_selected_agent();
        int on = ag && (ag->perms & perm_defs[i].bit);
        scpy(value, perm_defs[i].name, vmax);
        scat(label, on ? "[x] " : "[ ] ", lmax);
        scat(label, perm_defs[i].name, lmax);
        scat(label, " - ", lmax);
        scat(label, perm_defs[i].label, lmax);
        *current = i == gui_perm_index;
    }
}
static const char *filter_name(int f) {
    switch (f) {
    case AF_BUILTIN: return "wbudowani";
    case AF_ADDED: return "dodani";
    case AF_ENABLED: return "wlaczeni";
    case AF_DISABLED: return "wylaczeni";
    default: return "wszyscy";
    }
}
static int filter_parse(const char *w) {
    if (!w || !w[0] || streq(w, "wszyscy") || streq(w, "all")) return AF_ALL;
    if (streq(w, "wbudowani") || streq(w, "builtin")) return AF_BUILTIN;
    if (streq(w, "dodani") || streq(w, "added")) return AF_ADDED;
    if (streq(w, "wlaczeni") || streq(w, "enabled")) return AF_ENABLED;
    if (streq(w, "wylaczeni") || streq(w, "disabled")) return AF_DISABLED;
    return -1;
}
static int agent_matches(struct agent *a, int f) {
    if (!a->used) return 0;
    switch (f) {
    case AF_BUILTIN: return a->builtin;
    case AF_ADDED: return !a->builtin;
    case AF_ENABLED: return a->enabled;
    case AF_DISABLED: return !a->enabled;
    default: return 1;
    }
}
static void agents_list_filter(int f) {
    gui_filter = f;
    kputs("Agenci AI - filtr: "); kputs(filter_name(f));
    kputs(" (wszyscy|wbudowani|dodani|wlaczeni|wylaczeni)\n");
    kputs("   Agent      Rodzaj   Stan       Rola              "
          "Uprawnienia\n");
    int shown = 0;
    for (int i = 0; i < MAX_AGENTS; i++) {
        struct agent *a = &agents[i];
        if (!agent_matches(a, f)) continue;
        shown++;
        char perms[256]; perms_str(a, perms, sizeof(perms));
        kputs(streq(a->name, gui_selected) ? ">  " : "   ");
        kputs(a->name);
        for (int n = slen(a->name); n < 11; n++) kputs(" ");
        kputs(a->kind);
        for (int n = slen(a->kind); n < 9; n++) kputs(" ");
        kputs(a->enabled ? "wlaczony   " : "wylaczony  ");
        kputs(role_name(a->role));
        for (int n = slen(role_name(a->role)); n < 18; n++) kputs(" ");
        kputs(a->builtin ? "[wbudowany] " : "[dodany] ");
        kputs(perms); kputs("\n");
        if (a->ssh_ready) {
            kputs("   ssh-ed25519 "); kputs(a->ssh_fingerprint);
            kputs(" gen="); kputnum(a->ssh_generation);
            kputs(" "); kputs(agent_ssh_storage(a)); kputs("\n");
        }
    }
    if (!shown) kputs("   (brak agentow dla tego filtra)\n");
    kputs("GUI: agents gui [filtr] | zaznacz: agents select <nazwa>\n");
    kputs("Dodaj: sudo agents add <nazwa> <rodzaj> <rola> [uprawnienia]\n");
    kputs("Wlacz/wylacz/usun: sudo agents enable|disable|remove <nazwa>\n");
    kputs("Wbudowanego nie usuniesz - tylko wylaczysz. Uprawnienia: "
          "sudo agents perm <nazwa> <upr> on|off\n");
}
static void agents_list(void) { agents_list_filter(AF_ALL); }
/* Linie okna GUI "Agenci AI" dla desktop.c (tekst + framebuffer).
   Uklad wierszy (kliki myszy w desktop.c): 0 tytul, 1 filtr,
   2 dostawca, 3.. agenci wg filtra, potem przyciski i podpowiedz. */
int agents_gui_lines(char lines[][72], int max_lines) {
    struct agents_gui_state st;
    agents_gui_get_state(&st);
    int i = 0;
    if (i < max_lines) scpy(lines[i++],
        "Agenci AI - panel: dropdowny i przyciski +/-", 72);
    if (i < max_lines) {
        char *l = lines[i]; l[0] = 0;
        scat(l, "Filtr: [", 72); scat(l, st.filter, 72);
        scat(l, " v]  Dostawca: ", 72);
        if (selected_provider < 0) scat(l, "(nie wybrano)", 72);
        else {
            struct provider *pr = &providers[selected_provider];
            scat(l, pr->name, 72); scat(l, " / ", 72);
            scat(l, provider_model(pr), 72);
        }
        i++;
    }
    if (i < max_lines) {
        char *l = lines[i]; l[0] = 0;
        scat(l, "Wybrany: ", 72); scat(l, st.selected, 72);
        scat(l, st.selected_enabled ? " [ON] " : " [off] ", 72);
        scat(l, st.selected_role, 72);
        scat(l, st.selected_builtin ? " [wbudowany]" : " [dodany]",
             72);
        i++;
    }
    if (i < max_lines) {
        struct agent *sel = gui_selected_agent();
        char *l = lines[i]; l[0] = 0;
        scat(l, "SSH: ", 72);
        if (sel && sel->ssh_ready) {
            scat(l, sel->ssh_fingerprint, 72);
            scat(l, " gen=", 72);
            char nb[12]; int nn = 0;
            unsigned gv = sel->ssh_generation;
            char rev[12]; int rn = 0;
            if (!gv) rev[rn++] = '0';
            while (gv) { rev[rn++] = (char)('0' + gv % 10); gv /= 10; }
            while (rn) nb[nn++] = rev[--rn];
            nb[nn] = 0;
            scat(l, nb, 72);
        } else scat(l, "(brak klucza)", 72);
        i++;
    }
    if (i < max_lines) {
        char *l = lines[i]; l[0] = 0;
        scat(l, "Uprawnienie: [", 72); scat(l, st.perm, 72);
        scat(l, st.perm_on ? ": WLACZONE v] [+] [-]"
                            : ": wylaczone v] [+] [-]", 72);
        i++;
    }
    if (i < max_lines) {
        char *l = lines[i]; l[0] = 0;
        scat(l, "Nowy agent: rodzaj [", 72);
        scat(l, st.new_kind, 72); scat(l, " v] rola [", 72);
        scat(l, st.new_role, 72); scat(l, " v]", 72);
        i++;
    }
    if (i < max_lines)
        scpy(lines[i++], "[+ Dodaj agenta] [- Usun agenta] "
                         "[Wlacz/Wylacz]", 72);
    if (gui_dropdown != AGENTS_DD_NONE) {
        /* Otwarte rozwijane menu zastępuje liste agentow
           (nakladka w GUI graficznym, sekcja w tekstowym). */
        if (i < max_lines) {
            char *l = lines[i]; l[0] = 0;
            scat(l, "Rozwijane menu: ", 72);
            scat(l, gui_dropdown_name(gui_dropdown), 72);
            scat(l, gui_dropdown == AGENTS_DD_PERM
                    ? " (klik przelacza [x])" : " (klik wybiera)",
                 72);
            i++;
        }
        int n = agents_gui_dropdown_count();
        for (int o = 0; o < n && i < max_lines - 1; o++) {
            char value[24], label[64]; int current;
            agents_gui_dropdown_option(o, value, sizeof(value),
                                       label, sizeof(label),
                                       &current);
            char *l = lines[i]; l[0] = 0;
            scat(l, current ? "> " : "  ", 72);
            scat(l, label, 72);
            i++;
        }
        if (i < max_lines)
            scpy(lines[i++], "Wybor: agents gui choose <wartosc> | "
                             "zamknij: agents gui dropdown close",
                 72);
        return i;
    }
    if (i < max_lines)
        scpy(lines[i++], "Lista agentow (klik zaznacza):", 72);
    struct agents_gui_item items[MAX_AGENTS];
    int shown = agents_gui_items(items, MAX_AGENTS);
    for (int a = 0; a < shown && i < max_lines - 1; a++) {
        char *l = lines[i]; l[0] = 0;
        scat(l, items[a].selected ? "> " : "  ", 72);
        scat(l, items[a].enabled ? "[ON]  " : "[off] ", 72);
        scat(l, items[a].name, 72);
        scat(l, " (", 72); scat(l, items[a].kind, 72);
        scat(l, ") ", 72); scat(l, items[a].role, 72);
        scat(l, items[a].builtin ? " [wbudowany]" : " [dodany]",
             72);
        i++;
    }
    if (!shown && i < max_lines - 1)
        scpy(lines[i++], "  (brak agentow dla tego filtra)", 72);
    if (i < max_lines)
        scpy(lines[i++], "Menu: agents gui dropdown "
                         "filter|kind|role|perm; +/-: sudo agents "
                         "gui plus|minus", 72);
    return i;
}
int agents_gui_set_filter(const char *name) {
    int f = filter_parse(name);
    if (f < 0) return 0;
    gui_filter = f;
    gui_dropdown = AGENTS_DD_NONE;
    return 1;
}
static int contains(const char *hay, const char *needle) {
    int nl = slen(needle);
    for (int i = 0; hay[i]; i++) {
        int j = 0;
        while (j < nl && hay[i + j] == needle[j]) j++;
        if (j == nl) return 1;
    }
    return 0;
}
static void agents_log(const char *filter) {
    if (!audit_count) { kputs("log audytu pusty\n"); return; }
    int shown = 0;
    int start = audit_count > AUDIT_LINES ? audit_count - AUDIT_LINES : 0;
    for (int i = start; i < audit_count; i++) {
        const char *l = audit_buf[i % AUDIT_LINES];
        if (filter && filter[0] && !contains(l, filter)) continue;
        kputs(l); kputs("\n"); shown++;
    }
    if (!shown) kputs("brak wpisow audytu dla tego agenta\n");
}
static struct agent *find_agent(const char *name) {
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used && streq(agents[i].name, name))
            return &agents[i];
    return 0;
}
/* wytnij pierwsze slowo z s do buf, zwroc reszte (po spacji) */
static const char *next_word(const char *s, char *buf, int max) {
    while (*s == ' ') s++;
    int n = 0;
    while (s[n] && s[n] != ' ' && n < max - 1) { buf[n] = s[n]; n++; }
    buf[n] = 0;
    s += n;
    while (*s == ' ') s++;
    return s;
}

/* Dostep agentow (7.6): git, git-repo, gcloud, kazdy jezyk
   programowania, biblioteki i wszystkie programy - pod
   uprawnieniami per agent i audytem kazdego wykonania.
   agents access [nazwa] pokazuje macierz uprawnien. */
static void agents_access_one(struct agent *a) {
    kputs("  "); kputs(a->name);
    kputs(a->enabled ? " [ON] " : " [off] ");
    kputs(role_name(a->role)); kputs(": ");
    struct { unsigned bit; const char *label; } rows[] = {
        { PERM_GIT, "git/git-repo" },
        { PERM_GCLOUD, "gcloud" },
        { PERM_LANGS, "jezyki" },
        { PERM_LIBS, "biblioteki" },
        { PERM_PROGRAMS, "wszystkie programy" },
        { PERM_CODE, "kod" },
        { PERM_GETIT, "getit" },
        { PERM_API, "api" },
        { PERM_PGP, "pgp" },
        { PERM_INTERNET, "internet" },
    };
    for (int i = 0; i < 10; i++) {
        kputs(a->perms & rows[i].bit ? "[x] " : "[ ] ");
        kputs(rows[i].label);
        if (i < 9) kputs(" ");
    }
    kputs("\n");
}
static int agents_access(const char *name) {
    kputs("Dostep agentow AI (uprawnienia per agent + audyt, "
          "agents log):\n");
    kputs("  git/git-repo: zapisy git init/add/commit/checkout/"
          "config/remote i repo init/sync (odczyt: status/log/"
          "list)\n");
    kputs("  gcloud: gcloud/gsutil/bq auth, config set, klucze "
          "SSH agentow do OS Login (odczyt: info/list)\n");
    kputs("  jezyki: Python, Cython, Rust, Kotlin, Ruby, "
          "JavaScript, Java, Node.js, HTML, crosslib\n");
    kputs("  biblioteki: libs add/remove i biblioteki cross-"
          "jezykowe; programy: wszystkie programy ArmaniOS\n");
    kputs("  api: agent jako konto agent-<nazwa> generuje wlasny "
          "klucz API ArmaniOS (agents api key generate, hash tylko); "
          "klucze dostawcow ustawia czlowiek, kont u dostawcy agent "
          "nie zaklada\n");
    kputs("  uzytkownik: alias agent-<nazwa>, uid 2000+, typ agent "
          "(nie czlowiek), bez hasla/sudo/logowania (agents user list)\n");
    kputs("  pgp: wlasna tozsamosc PGP kazdego agenta (agents pgp "
          "list|show|test), internet: curl/wget/DNS/TLS/Brave/API\n");
    kputs("  uprawnienia tymczasowe: pol roku (182 dni), potem "
          "tylko odczyt do odnowienia przez czlowieka "
          "(agents grant list)\n");
    kputs("  zarzadzanie agentami i uprawnieniami: tylko "
          "czlowiek/root (sudo agents perm <nazwa> <upr> on|off)\n");
    if (name && name[0]) {
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        agents_access_one(ag);
        return 1;
    }
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used) agents_access_one(&agents[i]);
    return 1;
}

static void agents_help(void) {
    kputs("vm / sandbox            - srodowisko (hypervisor, ograniczenia)\n");
    kputs("agents list [filtr]     - wszyscy agenci; filtr: wszyscy|"
          "wbudowani|dodani|wlaczeni|wylaczeni\n");
    kputs("agents gui [filtr]      - panel GUI: dropdowny i +/-\n");
    kputs("agents gui dropdown filter|kind|role|perm|close\n");
    kputs("agents gui choose <wartosc> - wybor z rozwijanego menu\n");
    kputs("agents gui plus|minus   - przycisk +/-: dodaj/usun agenta (sudo)\n");
    kputs("agents gui perm-plus|perm-minus|perm-toggle (sudo)\n");
    kputs("agents gui toggle       - wlacz/wylacz zaznaczonego (sudo)\n");
    kputs("agents gui status       - pola wyboru panelu GUI\n");
    kputs("agents select <nazwa>   - zaznacz agenta w GUI\n");
    kputs("agents remove <nazwa>   - usun dodanego agenta (root/sudo); "
          "wbudowany tylko wylacz\n");
    kputs("agents builtin [nazwa]  - 8 wbudowanych agentow AI; z nazwa: zadanie\n");
    kputs("agents add <nazwa> <local|serial|network|script|library|"
          "python|provider|admin|observer|installer> "
          "<admin|operator|obserwator> [uprawnienia]  (root/sudo)\n");
    kputs("agents perm <nazwa> <odczyt|getit|siec|dyski|power|secur|kod|biblioteki|git|gcloud|jezyki|programy|api|pgp|internet> "
          "on|off  (root/sudo)\n");
    kputs("agents enable <agent> [admin|operator|obserwator]\n");
    kputs("agents disable <agent>  - wylacz agenta\n");
    kputs("agents revoke <agent>   - odwolaj (wylacz + obserwator)\n");
    kputs("agents exec <nazwa> <komenda> - wykonaj jako agent (root/sudo)\n");
    kputs("agents access [nazwa]   - dostep: git/git-repo/gcloud/"
          "jezyki/biblioteki/wszystkie programy\n");
    kputs("agents log [nazwa]      - log audytu (opcjonalnie per agent)\n");
    kputs("agents lib [nazwa]      - biblioteki zarzadzania systemem\n");
    kputs("agents lib example <nazwa> - przykladowy skrypt agenta\n");
    kputs("agents scripts          - skrypty administracyjne w RAM\n");
    kputs("agent run <skrypt>      - wykonaj skrypt (agent script)\n");
    kputs("agent script <nazwa> = cmd1;cmd2 - zapisz skrypt w RAM\n");
    kputs("agent local raport|aktualizacja  - wbudowany agent regulowy\n");
    kputs("@agent <komenda>        - protokol agenta serial\n");
    kputs("@agent:<nazwa> <komenda> - protokol nazwanego agenta serial\n");
    kputs("@agent {\"cmd\":\"lsmod\"}  - protokol agenta serial (JSON)\n");
    kputs("agents providers        - katalog dostawcow AI do wyboru\n");
    kputs("agents provider         - wybrany dostawca/model/klucz\n");
    kputs("agents provider <nazwa> [model] - wybierz (root/sudo)\n");
    kputs("agents apikey <dostawca> [clear] - klucz API bez echa, "
          "tylko RAM (root/sudo)\n");
    kputs("agents ask <pytanie>    - zapytaj dostawce przez agenta network\n");
    kputs("agents network status|probe <host> [port]|ask <tekst> - transport\n");
    kputs("agents endpoint <url>   - endpoint dostawcy (root/sudo)\n");
    kputs("agents learn status|raport|reset - samonauka agentow (szachy, wagi TD)\n");
    kputs("agentos status|policy|goals|queue|plan|tick|run [n] - system zarzadzany przez agentow\n");
    kputs("agentos learn raport|train [n] - samonauka kazdego agenta do wszystkiego, 24 dziedziny (UCB/Q/EMA/Elo)\n");
    kputs("agentos chess [a1 a2 [max]|turniej] - szachy agent-agent\n");
    kputs("agents ssh list         - klucze SSH Ed25519 wszystkich agentow\n");
    kputs("agents ssh show [nazwa] - klucz publiczny i odcisk agenta\n");
    kputs("agents ssh pubkey [nazwa] - sama linia klucza publicznego\n");
    kputs("agents ssh authorized   - klucze publiczne (authorized_keys)\n");
    kputs("agents ssh test [nazwa|all] - test podpisu Ed25519 (security)\n");
    kputs("agents ssh regen <nazwa|all> - nowa para kluczy (sudo, czlowiek)\n");
    kputs("agents pgp list|show [nazwa]|test [nazwa|all] - tozsamosc PGP agenta (Ed25519)\n");
    kputs("agents api list|status|use <serwis> - klucze API serwisow (github/gitlab/gcloud/LLM)\n");
    kputs("agents user list|show [nazwa]|test - konto agent-<nazwa> uid 2000+, typ agent (nie czlowiek), bez hasla/sudo\n");
    kputs("agents api key generate|status|revoke - wlasny klucz API agenta jako uzytkownika (generate tylko sam agent, klucz raz, hash w RAM)\n");
    kputs("agents grant list|show [nazwa] - uprawnienia tymczasowe (pol roku)\n");
    kputs("sudo agents grant <nazwa|all> pol-roku|off - nadaj/odnow/wylacz termin (czlowiek)\n");
}

/* ================= klucze SSH agentow (Ed25519) =================
   Kazdy agent ma wlasna pare kluczy ssh-ed25519. Klucz
   publiczny w formacie OpenSSH i odcisk SHA256 sa jawne;
   seed prywatny nigdy nie jest wypisywany ani logowany -
   zyje w RAM, a po persist_save takze zaszyfrowany w
   agenci.cfg na JRK (szyfrowanie JRK + dodatkowe zawiniecie
   kluczem crypto, wiec cat agenci.cfg seeda nie pokazuje). */
static void ssh_wipe_bytes(u8 *p, int n) {
    for (int i = 0; i < n; i++) p[i] = 0;
}
static int agent_ssh_blob(const u8 pub[32], u8 blob[51]) {
    /* format OpenSSH: string "ssh-ed25519", string klucz */
    blob[0] = 0; blob[1] = 0; blob[2] = 0; blob[3] = 11;
    const char *type = "ssh-ed25519";
    for (int i = 0; i < 11; i++) blob[4 + i] = (u8)type[i];
    blob[15] = 0; blob[16] = 0; blob[17] = 0; blob[18] = 32;
    for (int i = 0; i < 32; i++) blob[19 + i] = pub[i];
    return 51;
}
static void agent_ssh_fingerprint_compute(struct agent *ag) {
    u8 blob[51], digest[32];
    int n = agent_ssh_blob(ag->ssh_pub, blob);
    lib_sha256(blob, n, digest);
    char b64[48];
    lib_base64_encode(digest, 32, b64, sizeof(b64));
    int len = slen(b64);
    while (len > 0 && b64[len - 1] == '=') b64[--len] = 0;
    ag->ssh_fingerprint[0] = 0;
    scat(ag->ssh_fingerprint, "SHA256:", sizeof(ag->ssh_fingerprint));
    scat(ag->ssh_fingerprint, b64, sizeof(ag->ssh_fingerprint));
    ssh_wipe_bytes(digest, sizeof(digest));
}
static void agent_ssh_pubkey_line(struct agent *ag, char *dst, int max) {
    u8 blob[51];
    int n = agent_ssh_blob(ag->ssh_pub, blob);
    char b64[80];
    lib_base64_encode(blob, n, b64, sizeof(b64));
    dst[0] = 0;
    scat(dst, "ssh-ed25519 ", max);
    scat(dst, b64, max);
    scat(dst, " ", max);
    scat(dst, ag->name, max);
    scat(dst, "@armanios", max);
}
static const char *agent_ssh_storage(struct agent *ag) {
    if (!ag->ssh_ready) return "brak klucza";
    if (ag->ssh_saved && fs_jrk_persistent())
        return "JRK dysk (szyfrowany)";
    if (ag->ssh_saved && fs_jrk_mounted())
        return "JRK RAM (szyfrowany)";
    if (ag->ssh_saved)
        return "JRK (szyfrowany, niezamontowany)";
    return "RAM (live)";
}
static u64 ssh_entropy_counter;
#ifdef ARCH_X86_64
static int ssh_rdrand64(u64 *out) {
    u32 a, b, c, d;
    cpuid(1, &a, &b, &c, &d);
    if (!((c >> 30) & 1)) return 0;      /* CPUID.1:ECX RDRAND */
    for (int tries = 0; tries < 10; tries++) {
        u64 v;
        unsigned char ok;
        __asm__ volatile("rdrand %0; setc %1"
                         : "=r"(v), "=qm"(ok));
        if (ok) { *out = v; return 1; }
    }
    return 0;
}
#endif
static void agent_ssh_random_seed(struct agent *ag,
                                  unsigned generation,
                                  u8 seed[32]) {
    /* Pula entropii: RDRAND (x86_64, gdy jest), RTC/NTP,
       uptime/ms, MAC i liczniki sieci, nazwa/rodzaj agenta,
       generacja, licznik i poprzedni seed przy regen.
       Bez sprzetowego RNG seed jest tylko tak nieprzewidywalny,
       jak te zrodla - raportujemy to w README/help. */
    u8 pool[256];
    int n = 0;
    const char *domain = "ArmaniOS agent SSH Ed25519 v1";
    for (int i = 0; domain[i] && n < 240; i++) pool[n++] = (u8)domain[i];
    for (int i = 0; ag->name[i] && n < 240; i++)
        pool[n++] = (u8)ag->name[i];
    for (int i = 0; ag->kind[i] && n < 240; i++)
        pool[n++] = (u8)ag->kind[i];
    u64 vals[8];
    unsigned epoch = 0;
    drivers_utc_epoch(&epoch);
    struct net_info ni;
    drivers_net_info(&ni);
    unsigned long long rx = 0, tx = 0;
    drivers_net_stats(&rx, &tx);
    vals[0] = generation;
    vals[1] = ++ssh_entropy_counter;
    vals[2] = drivers_uptime_seconds();
    vals[3] = drivers_net_ms();
    vals[4] = epoch;
    vals[5] = rx;
    vals[6] = tx;
    vals[7] = (u64)audit_count;
    for (int k = 0; k < 8; k++)
        for (int i = 0; i < 8 && n < 248; i++)
            pool[n++] = (u8)(vals[k] >> (8 * i));
    if (ni.mac_valid)
        for (int i = 0; i < 6 && n < 248; i++) pool[n++] = ni.mac[i];
    const char *cpu = drivers_cpu_name();
    if (cpu)
        for (int i = 0; cpu[i] && n < 248; i++) pool[n++] = (u8)cpu[i];
    if (ag->ssh_ready)
        for (int i = 0; i < 32 && n < 256; i++)
            pool[n++] = ag->ssh_seed[i];
#ifdef ARCH_X86_64
    for (int k = 0; k < 4; k++) {
        u64 v;
        if (!ssh_rdrand64(&v)) break;
        for (int i = 0; i < 8; i++) {
            if (n < 256) pool[n++] = (u8)(v >> (8 * i));
            else pool[(k * 8 + i) % 256] ^= (u8)(v >> (8 * i));
        }
    }
#endif
    /* CSPRNG kernela (7.1) jako dodatkowe zrodlo puli. */
    {
        u8 cs[32];
        security_random_bytes(cs, sizeof(cs));
        for (int i = 0; i < 32; i++)
            pool[i % 256] ^= cs[i];
        if (n < 256) n = 256;
        ssh_wipe_bytes(cs, sizeof(cs));
    }
    lib_sha256(pool, n, seed);
    ssh_wipe_bytes(pool, sizeof(pool));
    /* seed zerowy albo rowny poprzedniemu: domieszaj licznik */
    int all_zero = 1, same_old = ag->ssh_ready;
    for (int i = 0; i < 32; i++) {
        if (seed[i]) all_zero = 0;
        if (seed[i] != ag->ssh_seed[i]) same_old = 0;
    }
    if (all_zero || same_old) {
        u8 again[40];
        for (int i = 0; i < 32; i++) again[i] = seed[i];
        u64 c = ++ssh_entropy_counter;
        for (int i = 0; i < 8; i++) again[32 + i] = (u8)(c >> (8 * i));
        lib_sha256(again, sizeof(again), seed);
        ssh_wipe_bytes(again, sizeof(again));
    }
}
static void agent_ssh_assign(struct agent *ag, unsigned generation) {
    u8 seed[32];
    agent_ssh_random_seed(ag, generation, seed);
    ssh_wipe_bytes(ag->ssh_seed, 32);
    for (int i = 0; i < 32; i++) ag->ssh_seed[i] = seed[i];
    ssh_wipe_bytes(seed, sizeof(seed));
    ed25519_public_key(ag->ssh_seed, ag->ssh_pub);
    agent_ssh_fingerprint_compute(ag);
    ag->ssh_generation = generation ? generation : 1;
    unsigned epoch = 0;
    if (drivers_utc_epoch(&epoch) && epoch > 1000000000u)
        ag->ssh_created = epoch;
    else
        ag->ssh_created = (unsigned)drivers_uptime_seconds();
    ag->ssh_ready = 1;
    ag->ssh_saved = 0;
}
static int agent_ssh_ensure(struct agent *ag) {
    if (!ag || !ag->used || ag->ssh_ready) return 0;
    agent_ssh_assign(ag, ag->ssh_generation ? ag->ssh_generation + 1 : 1);
    audit(ag->name, ag->role, "agents ssh assign", "OK (Ed25519)");
    return 1;
}
static void agent_ssh_wipe(struct agent *ag) {
    ssh_wipe_bytes(ag->ssh_seed, 32);
    ssh_wipe_bytes(ag->ssh_pub, 32);
    ag->ssh_fingerprint[0] = 0;
    ag->ssh_generation = 0;
    ag->ssh_created = 0;
    ag->ssh_ready = 0;
    ag->ssh_saved = 0;
}
int agents_ssh_ensure_all(void) {
    int repaired = 0;
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used) repaired += agent_ssh_ensure(&agents[i]);
    if (repaired)
        security_event("agents ssh: przypisano brakujace klucze Ed25519");
    return repaired;
}
static unsigned agent_ssh_wrap_nonce(struct agent *ag) {
    unsigned h = 2166136261u;
    for (int i = 0; ag->name[i]; i++) {
        h ^= (u8)ag->name[i];
        h *= 16777619u;
    }
    return h ^ (ag->ssh_generation * 2654435761u) ^ 0x53534831u;
}
int agents_ssh_export_get(int i, char *name, int nmax,
                          unsigned *generation, unsigned *created,
                          unsigned char public_key[32],
                          unsigned char wrapped_seed[32]) {
    int seen = 0;
    for (int k = 0; k < MAX_AGENTS; k++) {
        struct agent *ag = &agents[k];
        if (!ag->used) continue;
        if (seen++ != i) continue;
        if (!ag->ssh_ready || crypto_locked()) return 0;
        scpy(name, ag->name, nmax);
        *generation = ag->ssh_generation;
        *created = ag->ssh_created;
        for (int j = 0; j < 32; j++) {
            public_key[j] = ag->ssh_pub[j];
            wrapped_seed[j] = ag->ssh_seed[j];
        }
        if (!crypto_crypt(wrapped_seed, 32,
                          agent_ssh_wrap_nonce(ag))) {
            ssh_wipe_bytes(wrapped_seed, 32);
            return 0;
        }
        return 1;
    }
    return 0;
}
int agents_ssh_import(const char *name, unsigned generation,
                      unsigned created,
                      const unsigned char public_key[32],
                      const unsigned char wrapped_seed[32]) {
    struct agent *ag = find_agent(name);
    if (!ag || crypto_locked()) return 0;
    u8 seed[32], pub[32];
    for (int i = 0; i < 32; i++) seed[i] = wrapped_seed[i];
    unsigned saved_generation = ag->ssh_generation;
    ag->ssh_generation = generation;
    if (!crypto_crypt(seed, 32, agent_ssh_wrap_nonce(ag))) {
        ag->ssh_generation = saved_generation;
        ssh_wipe_bytes(seed, sizeof(seed));
        return 0;
    }
    ed25519_public_key(seed, pub);
    int ok = 1;
    for (int i = 0; i < 32; i++)
        if (pub[i] != public_key[i]) ok = 0;
    if (!ok) {
        ag->ssh_generation = generation;
        agent_ssh_wipe(ag);
        ag->ssh_generation = generation;
        (void)saved_generation;
        ssh_wipe_bytes(seed, sizeof(seed));
        audit(ag->name, ag->role, "agents ssh import",
              "ODMOWA (klucz prywatny nie pasuje do publicznego)");
        security_event("agents ssh: odrzucono klucz z JRK "
                       "(niezgodny seed/publiczny)");
        return 0;
    }
    ssh_wipe_bytes(ag->ssh_seed, 32);
    for (int i = 0; i < 32; i++) {
        ag->ssh_seed[i] = seed[i];
        ag->ssh_pub[i] = pub[i];
    }
    ssh_wipe_bytes(seed, sizeof(seed));
    ag->ssh_generation = generation ? generation : 1;
    ag->ssh_created = created;
    agent_ssh_fingerprint_compute(ag);
    ag->ssh_ready = 1;
    ag->ssh_saved = 1;
    audit(ag->name, ag->role, "agents ssh import", "OK (JRK)");
    return 1;
}
void agents_ssh_mark_saved(void) {
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used && agents[i].ssh_ready)
            agents[i].ssh_saved = 1;
}
int agents_ssh_public_get(int i, char *name, int nmax,
                          char *pubkey, int pmax,
                          char *fingerprint, int fmax,
                          unsigned *generation, int *enabled) {
    if (i < 0 || i >= MAX_AGENTS) return 0;
    agents_ssh_ensure_all();
    struct agent *ag = &agents[i];
    if (!ag->used || !ag->ssh_ready) return 0;
    if (name && nmax > 0) scpy(name, ag->name, nmax);
    if (pubkey && pmax > 0) agent_ssh_pubkey_line(ag, pubkey, pmax);
    if (fingerprint && fmax > 0)
        scpy(fingerprint, ag->ssh_fingerprint, fmax);
    if (generation) *generation = ag->ssh_generation;
    if (enabled) *enabled = ag->enabled;
    return 1;
}
static void agent_ssh_show(struct agent *ag) {
    char line[160];
    agent_ssh_pubkey_line(ag, line, sizeof(line));
    kputs("agent "); kputs(ag->name);
    kputs(ag->enabled ? " [ON] " : " [off] ");
    kputs(role_name(ag->role));
    kputs("\n  typ: ssh-ed25519, generacja: ");
    kputnum(ag->ssh_generation);
    kputs("\n  odcisk: "); kputs(ag->ssh_fingerprint);
    kputs("\n  klucz publiczny: "); kputs(line);
    kputs("\n  klucz prywatny: "); kputs(agent_ssh_storage(ag));
    kputs(" (seed nigdy nie wypisywany)\n");
    kputs("  utworzony: "); kputnum(ag->ssh_created);
    kputs(" (epoch RTC/NTP albo uptime)\n");
}
static int agent_ssh_test_one(struct agent *ag) {
    char msg[128];
    msg[0] = 0;
    scat(msg, "ArmaniOS agent SSH test ", sizeof(msg));
    scat(msg, ag->name, sizeof(msg));
    scat(msg, " ", sizeof(msg));
    scat(msg, ag->ssh_fingerprint, sizeof(msg));
    u8 sig[64];
    ed25519_sign(ag->ssh_seed, (const u8 *)msg, slen(msg), sig);
    int ok = ed25519_verify(ag->ssh_pub, (const u8 *)msg,
                            slen(msg), sig);
    ssh_wipe_bytes(sig, sizeof(sig));
    audit(ag->name, ag->role, "agents ssh test",
          ok ? "OK (podpis Ed25519)" : "BLAD podpisu");
    if (!ok) security_event("agents ssh: test podpisu NIEUDANY");
    return ok;
}
static int agents_ssh_handle(const char *arg) {
    agents_ssh_ensure_all();
    if (!arg[0] || streq(arg, "list")) {
        kputs("Klucze SSH agentow (Ed25519, kazdy agent wlasna para):\n");
        for (int i = 0; i < MAX_AGENTS; i++) {
            struct agent *ag = &agents[i];
            if (!ag->used) continue;
            kputs("  "); kputs(ag->name);
            for (int n = slen(ag->name); n < 16; n++) kputs(" ");
            kputs(ag->enabled ? "[ON]  " : "[off] ");
            kputs("gen="); kputnum(ag->ssh_generation);
            kputs(" "); kputs(agent_ssh_storage(ag)); kputs("\n");
            kputs("    "); kputs(ag->ssh_fingerprint); kputs("\n");
        }
        kputs("Pokaz: agents ssh show <nazwa>; nowa para: "
              "sudo agents ssh regen <nazwa|all>\n");
        return 1;
    }
    if (streq(arg, "authorized") || streq(arg, "authorized_keys")) {
        for (int i = 0; i < MAX_AGENTS; i++) {
            struct agent *ag = &agents[i];
            if (!ag->used) continue;
            char line[160];
            agent_ssh_pubkey_line(ag, line, sizeof(line));
            kputs(line); kputs("\n");
        }
        return 1;
    }
    if (streq(arg, "show") || starts(arg, "show ") ||
        streq(arg, "pubkey") || starts(arg, "pubkey ")) {
        char name[24];
        const char *rest = arg + (starts(arg, "pubkey") ? 6 : 4);
        next_word(rest, name, sizeof(name));
        if (!name[0]) scpy(name, gui_selected, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("agents ssh: brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        agent_ssh_show(ag);
        return 1;
    }
    if (streq(arg, "test") || starts(arg, "test ")) {
        char name[24];
        next_word(arg + 4, name, sizeof(name));
        if (!name[0]) scpy(name, gui_selected, sizeof(name));
        if (streq(name, "all")) {
            if (current_agent) {
                kputs("agents ssh test: agent testuje tylko wlasny "
                      "klucz (");
                kputs(current_agent->name); kputs(")\n");
                int ok = agent_ssh_test_one(current_agent);
                kputs(ok ? "agents ssh test: OK\n"
                         : "agents ssh test: BLAD\n");
                return 1;
            }
            int ok = 0, total = 0;
            for (int i = 0; i < MAX_AGENTS; i++) {
                if (!agents[i].used) continue;
                total++;
                ok += agent_ssh_test_one(&agents[i]);
            }
            kputs("agents ssh test all: "); kputnum((u64)ok);
            kputs("/"); kputnum((u64)total);
            kputs(" podpisow Ed25519 OK\n");
            return 1;
        }
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("agents ssh: brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        if (current_agent && current_agent != ag) {
            audit(current_agent->name, current_agent->role,
                  "agents ssh test", "ODMOWA (cudzy klucz)");
            kputs("agents ssh test: agent testuje tylko wlasny klucz\n");
            return 1;
        }
        int ok = agent_ssh_test_one(ag);
        kputs("agents ssh test "); kputs(ag->name);
        kputs(ok ? ": OK (podpis Ed25519 zweryfikowany)\n"
                 : ": BLAD podpisu\n");
        return 1;
    }
    if (starts(arg, "regen")) {
        char name[24];
        next_word(arg + 5, name, sizeof(name));
        if (!name[0]) {
            kputs("uzycie: sudo agents ssh regen <nazwa|all>\n");
            return 1;
        }
        if (current_agent) {
            audit(current_agent->name, current_agent->role,
                  "agents ssh regen", "ODMOWA (tylko czlowiek)");
            security_event("agents ssh regen: ODMOWA (agent)");
            kputs("agents ssh regen: tylko czlowiek/root (sudo)\n");
            return 1;
        }
        if (security_lockdown_active()) {
            audit("czlowiek", ROLE_ADMIN, "agents ssh regen",
                  "ODMOWA (lockdown)");
            security_event("agents ssh regen: ODMOWA (lockdown)");
            kputs("agents ssh regen: tryb lockdown - regeneracja "
                  "kluczy zablokowana\n");
            return 1;
        }
        if (streq(name, "all")) {
            int total = 0;
            for (int i = 0; i < MAX_AGENTS; i++) {
                struct agent *ag = &agents[i];
                if (!ag->used) continue;
                agent_ssh_assign(ag, ag->ssh_generation + 1);
                audit(ag->name, ag->role, "agents ssh regen",
                      "OK (nowa para Ed25519)");
                total++;
            }
            int saved = persist_save();
            security_event("agents ssh: zregenerowano klucze "
                           "wszystkich agentow");
            kputs("agents ssh regen all: nowa para Ed25519 dla ");
            kputnum((u64)total); kputs(" agentow, prywatne: ");
            kputs(saved ? "JRK szyfrowany\n" : "RAM (live)\n");
            kputs("odciski: agents ssh list\n");
            return 1;
        }
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("agents ssh: brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        agent_ssh_assign(ag, ag->ssh_generation + 1);
        audit(ag->name, ag->role, "agents ssh regen",
              "OK (nowa para Ed25519)");
        int saved = persist_save();
        security_event("agents ssh: zregenerowano klucz agenta");
        kputs("agents ssh regen "); kputs(ag->name);
        kputs(": nowa para Ed25519, generacja ");
        kputnum(ag->ssh_generation);
        kputs("\n  odcisk: "); kputs(ag->ssh_fingerprint);
        kputs("\n  klucz prywatny: ");
        kputs(saved ? agent_ssh_storage(ag) : "RAM (live)");
        kputs(" (seed nigdy nie wypisywany)\n");
        return 1;
    }
    kputs("uzycie: agents ssh list|show [nazwa]|authorized|"
          "test [nazwa|all]|regen <nazwa|all> (regen: sudo)\n");
    return 1;
}


/* ================= PGP agentow (8.2) =================
   Kazdy agent ma wlasna tozsamosc PGP oparta o jego pare
   Ed25519: odcisk to SHA-256 klucza publicznego i nazwy,
   podpis/weryfikacja Ed25519. Uczciwie: kernel nie koduje
   pakietow OpenPGP (RFC 4880) - prawdziwy GnuPG z kluczami
   per agent jest w wydaniu Linux (armani-agents pgp). */
static void agent_pgp_fingerprint(struct agent *ag, char *dst, int max) {
    u8 buf[96]; int n = 0;
    const char *dom = "ArmaniOS agent PGP Ed25519 v1";
    for (int i = 0; dom[i] && n < 60; i++) buf[n++] = (u8)dom[i];
    for (int i = 0; ag->name[i] && n < 84; i++) buf[n++] = (u8)ag->name[i];
    for (int i = 0; i < 32 && n < 96; i++) buf[n++] = ag->ssh_pub[i];
    u8 digest[32]; lib_sha256(buf, n, digest);
    const char *hex = "0123456789ABCDEF";
    int o = 0;
    for (int i = 0; i < 20 && o + 2 < max; i++) {
        dst[o++] = hex[digest[i] >> 4]; dst[o++] = hex[digest[i] & 15];
        if (i % 2 == 1 && i < 19 && o + 1 < max) dst[o++] = ' ';
    }
    dst[o] = 0;
    ssh_wipe_bytes(digest, sizeof(digest));
}
static int agent_pgp_test_one(struct agent *ag) {
    char msg[128]; msg[0] = 0;
    scat(msg, "ArmaniOS agent PGP test ", sizeof(msg));
    scat(msg, ag->name, sizeof(msg));
    u8 sig[64];
    ed25519_sign(ag->ssh_seed, (const u8 *)msg, slen(msg), sig);
    int ok = ed25519_verify(ag->ssh_pub, (const u8 *)msg, slen(msg), sig);
    ssh_wipe_bytes(sig, sizeof(sig));
    audit(ag->name, ag->role, "agents pgp test",
          ok ? "OK (podpis Ed25519)" : "BLAD podpisu");
    return ok;
}
static int agents_pgp_handle(const char *arg) {
    agents_ssh_ensure_all();
    if (!arg[0] || streq(arg, "list")) {
        kputs("Tozsamosci PGP agentow (Ed25519, kazdy agent wlasna):\n");
        for (int i = 0; i < MAX_AGENTS; i++) {
            struct agent *ag = &agents[i];
            if (!ag->used) continue;
            char fp[64]; agent_pgp_fingerprint(ag, fp, sizeof(fp));
            kputs("  "); kputs(ag->name);
            for (int n = slen(ag->name); n < 16; n++) kputs(" ");
            kputs(ag->perms & PERM_PGP ? "[x] pgp " : "[ ] pgp ");
            kputs(fp); kputs("\n");
        }
        kputs("Pokaz: agents pgp show <nazwa>; test: agents pgp "
              "test [nazwa|all]; GnuPG/OpenPGP: wydanie Linux "
              "(armani-agents pgp)\n");
        return 1;
    }
    if (streq(arg, "show") || starts(arg, "show ")) {
        char name[24]; next_word(arg + 4, name, sizeof(name));
        if (!name[0]) scpy(name, gui_selected, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) { kputs("agents pgp: brak agenta '"); kputs(name);
                   kputs("' (agents list)\n"); return 1; }
        char fp[64]; agent_pgp_fingerprint(ag, fp, sizeof(fp));
        char line[160]; agent_ssh_pubkey_line(ag, line, sizeof(line));
        kputs("agent "); kputs(ag->name); kputs(" PGP (Ed25519)\n");
        kputs("  odcisk PGP: "); kputs(fp); kputs("\n");
        kputs("  klucz publiczny: "); kputs(line); kputs("\n");
        kputs("  klucz prywatny: "); kputs(agent_ssh_storage(ag));
        kputs(" (seed nigdy nie wypisywany)\n");
        return 1;
    }
    if (streq(arg, "test") || starts(arg, "test ")) {
        char name[24]; next_word(arg + 4, name, sizeof(name));
        if (!name[0]) scpy(name, gui_selected, sizeof(name));
        if (streq(name, "all") && !current_agent) {
            int ok = 0, total = 0;
            for (int i = 0; i < MAX_AGENTS; i++)
                if (agents[i].used) { total++; ok += agent_pgp_test_one(&agents[i]); }
            kputs("agents pgp test all: "); kputnum((u64)ok);
            kputs("/"); kputnum((u64)total);
            kputs(" podpisow PGP Ed25519 OK\n");
            return 1;
        }
        struct agent *ag = streq(name, "all") ? current_agent
                                              : find_agent(name);
        if (!ag) { kputs("agents pgp: brak agenta '"); kputs(name);
                   kputs("'\n"); return 1; }
        if (current_agent && current_agent != ag) {
            audit(current_agent->name, current_agent->role,
                  "agents pgp test", "ODMOWA (cudzy klucz)");
            kputs("agents pgp test: agent testuje tylko wlasny klucz\n");
            return 1;
        }
        int ok = agent_pgp_test_one(ag);
        kputs("agents pgp test "); kputs(ag->name);
        kputs(ok ? ": OK (podpis PGP zweryfikowany)\n" : ": BLAD\n");
        return 1;
    }
    kputs("uzycie: agents pgp list|show [nazwa]|test [nazwa|all]\n");
    return 1;
}

/* ================= klucze API serwisow (8.2) =================
   Agent z uprawnieniem api uzywa kluczy ustawionych przez
   czlowieka (RAM, nigdy w repo/ISO/logu) w programach,
   aplikacjach i serwisach: GitHub/GitLab (token + SSH/PGP),
   gcloud (token/OS Login), dostawcy LLM (agents apikey).
   Generowanie kont i kluczy u dostawcy wymaga konta i zgody
   czlowieka - agent tego nie robi i nie udaje, ze robi. */
struct api_service { const char *id; const char *desc;
                     const char *how; };
static const struct api_service api_services[] = {
    { "github", "GitHub (repo, release, API)",
      "token czlowieka + klucz SSH/PGP agenta; git remote/push" },
    { "gitlab", "GitLab (repo, pipeline, release)",
      "token czlowieka + klucz SSH/PGP agenta; git remote/push" },
    { "git-repo", "git-repo (manifest XML)",
      "repo init/sync/list, uprawnienie git" },
    { "gcloud", "Google Cloud (gcloud/gsutil/bq)",
      "token czlowieka, klucze SSH agentow do OS Login" },
    { "openai", "OpenAI/Codex API", "sudo agents apikey openai" },
    { "claude", "Anthropic Claude API", "sudo agents apikey claude" },
    { "gemini", "Google Gemini API", "sudo agents apikey gemini" },
    { "grok", "xAI Grok API", "sudo agents apikey grok" },
};
#define NAPI_SERVICES (int)(sizeof(api_services)/sizeof(api_services[0]))
static int agents_api_key_handle(const char *arg);
static int agents_api_handle(const char *arg) {
    if (streq(arg, "key") || starts(arg, "key "))
        return agents_api_key_handle(arg + 3 + (arg[3] == ' ' ? 1 : 0));
    if (!arg[0] || streq(arg, "list") || streq(arg, "status")) {
        kputs("Klucze API agentow (programy/aplikacje/serwisy):\n");
        for (int i = 0; i < NAPI_SERVICES; i++) {
            kputs("  "); kputs(api_services[i].id);
            for (int n = slen(api_services[i].id); n < 10; n++) kputs(" ");
            kputs(api_services[i].desc); kputs(" - ");
            kputs(api_services[i].how); kputs("\n");
        }
        kputs("Wlasny klucz API ArmaniOS agent generuje sam jako "
              "uzytkownik agent-<nazwa> (agents api key generate); "
              "klucze dostawcow ustawia czlowiek, konta u dostawcy "
              "agent nie zaklada.\n");
        kputs("Uzycie: agents api use <serwis>; dostawcy LLM: "
              "agents providers, klucz: sudo agents apikey "
              "<dostawca>\n");
        return 1;
    }
    if (starts(arg, "use ")) {
        char id[24]; next_word(arg + 4, id, sizeof(id));
        for (int i = 0; i < NAPI_SERVICES; i++) {
            if (!streq(api_services[i].id, id)) continue;
            const char *who = current_agent ? current_agent->name
                                            : "czlowiek";
            audit(who, current_agent ? current_agent->role : ROLE_ADMIN,
                  "agents api use", "OK");
            kputs("agents api use "); kputs(id); kputs(": ");
            kputs(api_services[i].desc);
            kputs(" gotowy dla agenta z uprawnieniem api "
                  "(klucz czlowieka, audyt)\n");
            return 1;
        }
        kputs("agents api: nieznany serwis '"); kputs(id);
        kputs("' (agents api list)\n");
        return 1;
    }
    kputs("uzycie: agents api list|status|use <serwis>\n");
    return 1;
}


/* ================= agent jako uzytkownik (8.3) =================
   Alias konta: agent-<nazwa> (np. agent-local), uid 2000+,
   typ agent, bez hasla/sudo/logowania interaktywnego. To nie
   alias czlowieka: id/passwd/su/useradd/userdel i /etc/passwd
   jawnie pokazuja typ agent, prefiks agent- jest zarezerwowany.
   Agent dziala jako ten uzytkownik przez agents exec/agent_api,
   w ramach uprawnien i audytu; czlowiek/root zarzadza agentami. */
static void agent_login(struct agent *ag, char *dst, int max) {
    dst[0] = 0;
    scat(dst, "agent-", max);
    scat(dst, ag->name, max);
}
static int agent_user_ensure(struct agent *ag, int index) {
    if (!ag->user_uid) ag->user_uid = 2000 + index;
    return users_ensure_agent(ag->name, ag->user_uid);
}
static void agents_users_ensure_all(void) {
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used) agent_user_ensure(&agents[i], i);
}
static void agent_user_show(struct agent *ag) {
    char login[32]; agent_login(ag, login, sizeof(login));
    kputs("  "); kputs(login);
    kputs(" uid="); kputnum((u64)ag->user_uid);
    kputs(" typ=agent agent="); kputs(ag->name);
    kputs(ag->enabled ? " [ON]" : " [off]");
    kputs(" kernel=wbudowany haslo=zablokowane sudo=nie "
          "shell=/usr/sbin/nologin");
    kputs(" home=/home/"); kputs(login); kputs("\n");
}
static int agents_user_handle(const char *arg) {
    agents_users_ensure_all();
    if (!arg[0] || streq(arg, "list") || streq(arg, "status")) {
        kputs("Konta uzytkownikow agentow (alias agent-<nazwa>, "
              "typ agent, nie czlowiek): agenci sa wbudowani w "
              "kernel ROBIN i jednoczesnie uzytkownikami - jedna "
              "tozsamosc, dwa widoki (agentos identity):\n");
        for (int i = 0; i < MAX_AGENTS; i++)
            if (agents[i].used) agent_user_show(&agents[i]);
        kputs("Granica: czlowiek=root/armani (typ czlowiek); agent "
              "nie loguje sie interaktywnie, nie ma hasla ani sudo, "
              "dziala przez agents exec <nazwa> <komenda>.\n");
        return 1;
    }
    if (starts(arg, "show")) {
        char name[24]; next_word(arg + 4, name, sizeof(name));
        if (starts(name, "agent-")) {
            char tmp[24]; scpy(tmp, name + 6, sizeof(tmp));
            scpy(name, tmp, sizeof(name));
        }
        if (!name[0] && current_agent)
            scpy(name, current_agent->name, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) { kputs("agents user: brak agenta '"); kputs(name);
                   kputs("' (agents user list)\n"); return 1; }
        agent_user_show(ag);
        kputs("  klucz API ArmaniOS: ");
        if (ag->api_key_ready) {
            kputs("aktywny, generacja ");
            kputnum(ag->api_key_generation);
            kputs(" (hash tylko, klucz nie jest przechowywany)\n");
        } else kputs("brak (agent generuje: agents exec ");
        if (!ag->api_key_ready) {
            kputs(ag->name); kputs(" agents api key generate)\n");
        }
        return 1;
    }
    if (streq(arg, "test")) {
        int ok = 0, total = 0;
        for (int i = 0; i < MAX_AGENTS; i++) {
            if (!agents[i].used) continue;
            total++;
            char login[32]; agent_login(&agents[i], login, sizeof(login));
            if (users_is_agent_account(login) &&
                users_agent_uid(agents[i].name) == agents[i].user_uid &&
                agents[i].user_uid >= 2000)
                ok++;
        }
        kputs("agents user test: "); kputnum((u64)ok); kputs("/");
        kputnum((u64)total);
        kputs(" kont agent-<nazwa> typ=agent uid>=2000 OK; "
              "czlowiek typ=czlowiek, granica zachowana\n");
        audit(current_agent ? current_agent->name : "czlowiek",
              current_agent ? current_agent->role : ROLE_ADMIN,
              "agents user test", ok == total ? "OK" : "BLAD");
        return 1;
    }
    kputs("uzycie: agents user list|show [nazwa]|test\n");
    return 1;
}

/* Wlasny klucz API agenta jako uzytkownika (8.3): agent sam
   generuje klucz do uslug/programow ArmaniOS. Klucz pokazuje sie
   raz, w systemie zostaje tylko SHA-256 + generacja i termin
   pol roku; audyt nigdy nie zawiera klucza. To nie jest klucz
   dostawcy (GitHub/OpenAI/...): konto u dostawcy zaklada czlowiek. */
static int agents_api_key_handle(const char *arg) {
    agents_users_ensure_all();
    char sub[24], name[24];
    const char *rest = next_word(arg, sub, sizeof(sub));
    next_word(rest, name, sizeof(name));
    if (starts(name, "agent-")) {
        char tmp[24]; scpy(tmp, name + 6, sizeof(tmp));
        scpy(name, tmp, sizeof(name));
    }
    if (streq(sub, "generate") || streq(sub, "gen") ||
        streq(sub, "utworz")) {
        if (!current_agent) {
            kputs("agents api key generate: klucz generuje sam agent "
                  "jako uzytkownik agent-<nazwa>; czlowiek uruchamia: "
                  "sudo agents exec <nazwa> agents api key generate\n");
            return 1;
        }
        if (name[0] && !streq(name, current_agent->name)) {
            audit(current_agent->name, current_agent->role,
                  "agents api key generate", "ODMOWA (cudzy klucz)");
            kputs("agents api key generate: agent generuje tylko "
                  "wlasny klucz\n");
            return 1;
        }
        struct agent *ag = current_agent;
        u8 raw[24];
        security_random_bytes(raw, sizeof(raw));
        char key[96]; key[0] = 0;
        scat(key, "aos_agent_", sizeof(key));
        scat(key, ag->name, sizeof(key));
        scat(key, "_", sizeof(key));
        const char *hex = "0123456789abcdef";
        int n = slen(key);
        for (int i = 0; i < 24 && n + 2 < (int)sizeof(key); i++) {
            key[n++] = hex[raw[i] >> 4];
            key[n++] = hex[raw[i] & 15];
        }
        key[n] = 0;
        lib_sha256((const u8 *)key, slen(key), ag->api_key_hash);
        ssh_wipe_bytes(raw, sizeof(raw));
        ag->api_key_generation++;
        unsigned now = grant_now();
        ag->api_key_created = now;
        ag->api_key_expires = now ? now + GRANT_HALF_YEAR_DAYS * 86400u : 0;
        ag->api_key_ready = 1;
        audit(ag->name, ag->role, "agents api key generate",
              "OK (klucz raz, hash tylko)");
        security_event("agents api key: agent wygenerowal wlasny klucz API");
        char login[32]; agent_login(ag, login, sizeof(login));
        kputs("agents api key generate: uzytkownik "); kputs(login);
        kputs(" typ=agent generacja ");
        kputnum(ag->api_key_generation); kputs("\n");
        kputs("  klucz API (pokazany raz, zapisz teraz): ");
        kputs(key); kputs("\n");
        kputs("  wazny pol roku (182 dni); system trzyma tylko "
              "SHA-256 klucza, audyt bez klucza\n");
        for (int i = 0; key[i]; i++) key[i] = 0;
        return 1;
    }
    if (streq(sub, "status") || streq(sub, "list") || !sub[0]) {
        if (!name[0] && current_agent)
            scpy(name, current_agent->name, sizeof(name));
        if (name[0]) {
            struct agent *ag = find_agent(name);
            if (!ag) { kputs("agents api key: brak agenta '");
                       kputs(name); kputs("'\n"); return 1; }
            char login[32]; agent_login(ag, login, sizeof(login));
            kputs("agents api key status: "); kputs(login);
            kputs(" typ=agent klucz=");
            if (ag->api_key_ready) {
                kputs("aktywny generacja ");
                kputnum(ag->api_key_generation);
                kputs(" hash=SHA-256 (klucz nie przechowywany)\n");
            } else kputs("brak\n");
            return 1;
        }
        kputs("Klucze API agentow jako uzytkownikow (hash tylko):\n");
        for (int i = 0; i < MAX_AGENTS; i++) {
            if (!agents[i].used) continue;
            char login[32]; agent_login(&agents[i], login, sizeof(login));
            kputs("  "); kputs(login); kputs(" typ=agent klucz=");
            kputs(agents[i].api_key_ready ? "aktywny\n" : "brak\n");
        }
        return 1;
    }
    if (streq(sub, "revoke") || streq(sub, "usun")) {
        if (!name[0] && current_agent)
            scpy(name, current_agent->name, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) { kputs("agents api key revoke: brak agenta\n");
                   return 1; }
        if (current_agent && current_agent != ag) {
            audit(current_agent->name, current_agent->role,
                  "agents api key revoke", "ODMOWA (cudzy klucz)");
            kputs("agents api key revoke: tylko wlasny klucz albo "
                  "czlowiek/root\n");
            return 1;
        }
        ssh_wipe_bytes(ag->api_key_hash, 32);
        ag->api_key_ready = 0;
        audit(ag->name, ag->role, "agents api key revoke", "OK");
        kputs("agents api key revoke: "); kputs(ag->name);
        kputs(" klucz uniewazniony\n");
        return 1;
    }
    kputs("uzycie: agents api key generate|status [nazwa]|revoke [nazwa]\n");
    return 1;
}

/* ================= grant tymczasowy (8.2) ================= */
static int agents_grant_handle(const char *arg) {
    if (!arg[0] || streq(arg, "list") || streq(arg, "status")) {
        kputs("Uprawnienia tymczasowe agentow (pol roku = 182 dni):\n");
        for (int i = 0; i < MAX_AGENTS; i++)
            if (agents[i].used) grant_show_one(&agents[i]);
        kputs("Odnowienie tylko czlowiek/root: sudo agents grant "
              "<nazwa|all> pol-roku|off\n");
        return 1;
    }
    if (streq(arg, "show") || starts(arg, "show ")) {
        char name[24]; next_word(arg + 4, name, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) { kputs("agents grant: brak agenta '"); kputs(name);
                   kputs("'\n"); return 1; }
        grant_show_one(ag);
        return 1;
    }
    /* nadanie/odnowienie: tylko czlowiek (cmd_perm=0 + sudo) */
    char name[24], what[24];
    const char *rest = next_word(arg, name, sizeof(name));
    next_word(rest, what, sizeof(what));
    if (current_agent) {
        audit(current_agent->name, current_agent->role,
              "agents grant", "ODMOWA (tylko czlowiek)");
        kputs("agents grant: tylko czlowiek/root (sudo)\n");
        return 1;
    }
    if (!streq(what, "pol-roku") && !streq(what, "182") &&
        !streq(what, "off")) {
        kputs("uzycie: sudo agents grant <nazwa|all> pol-roku|off\n");
        return 1;
    }
    int total = 0;
    for (int i = 0; i < MAX_AGENTS; i++) {
        struct agent *ag = &agents[i];
        if (!ag->used) continue;
        if (!streq(name, "all") && !streq(ag->name, name)) continue;
        if (streq(what, "off")) ag->grant_expires = 1; /* wygasle */
        else grant_set_half_year(ag);
        audit(ag->name, ag->role, "agents grant",
              streq(what, "off") ? "OK (wygaszenie)" : "OK (pol roku)");
        total++;
    }
    if (!total) { kputs("agents grant: brak agenta '"); kputs(name);
                  kputs("'\n"); return 1; }
    security_event("agents grant: uprawnienia tymczasowe zmienione");
    kputs("agents grant "); kputs(name); kputs(" "); kputs(what);
    kputs(": agentow "); kputnum((u64)total); kputs("\n");
    persist_save();
    return 1;
}

/* Walidacja komendy agenta: metaznaki shella i znaki sterujace
   odrzucane (agent ma dzialac przez liste komend, nie przez
   wstrzykiwanie ; & | ` $() itp.). */
static int agent_cmd_valid(const char *cmd) {
    if (!cmd[0]) return 0;
    for (int i = 0; cmd[i]; i++) {
        char ch = cmd[i];
        if (ch < 32 || ch > 126) return 0;
        if (ch == ';' || ch == '&' || ch == '|' || ch == '`' ||
            ch == '$' || ch == '<' || ch == '>' || ch == '\\')
            return 0;
    }
    return 1;
}
/* Rate-limit protokolu @agent: max 8 komend z rzedu bez komendy
   czlowieka (ochrona przed floodem przez serial). */
static int agent_burst;
void agents_human_tick(void) { agent_burst = 0; }


/* Klucz API bez echa: serial polling + klawiatura PS/2. */
#include "input.h"
static void read_secret(const char *prompt, char *buf, int max) {
    kputs(prompt);
    int n = 0;
    for (;;) {
        int c = serial_poll();
        if (c < 0) c = input_poll_char();
        if (c < 0) continue;
        if (c == '\r' || c == '\n') {
            serial_putc('\r'); serial_putc('\n');
            break;
        }
        if ((c == 0x7f || c == 0x08) && n > 0) { n--; continue; }
        if (c >= 32 && c < 127 && n < max - 1) buf[n++] = (char)c;
    }
    buf[n] = 0;
}

/* ================= wbudowani agenci AI (8 na raz) ================= */
static const char *builtin_names[] = {
    "local", "biblioteczny", "python", "serial",
    "dostawca", "administrator", "obserwator", "instalacyjny",
};
#define NBUILTIN 8
static void agents_builtin_list(void) {
    kputs("Wbudowani agenci AI ArmaniOS (wszystkich 8 na raz):\n");
    for (int i = 0; i < NBUILTIN; i++) {
        struct agent *a = find_agent(builtin_names[i]);
        if (!a) continue;
        char perms[256]; perms_str(a, perms, sizeof(perms));
        kputs("  "); kputs(a->name);
        for (int n = slen(a->name); n < 15; n++) kputs(" ");
        kputs(a->enabled ? "wlaczony   " : "wylaczony  ");
        kputs(role_name(a->role));
        for (int n = slen(role_name(a->role)); n < 18; n++) kputs(" ");
        kputs(a->desc); kputs("\n");
        kputs("      uprawnienia: "); kputs(perms); kputs("\n");
        if (a->ssh_ready) {
            kputs("      ssh-ed25519 "); kputs(a->ssh_fingerprint);
            kputs("\n");
        }
    }
    kputs("Zadanie przykladowe: agents builtin <nazwa>\n");
    kputs("Zarzadzanie agentami tylko czlowiek/root; kazde zadanie "
          "przez uprawnienia i audyt (agents log).\n");
}
static int agents_builtin_run(const char *name) {
    struct agent *a = find_agent(name);
    int is_builtin = 0;
    for (int i = 0; i < NBUILTIN; i++)
        if (streq(builtin_names[i], name)) is_builtin = 1;
    if (!a || !is_builtin) {
        kputs("agents builtin: brak wbudowanego agenta '");
        kputs(name); kputs("' (lista: agents builtin)\n");
        return 1;
    }
    kputs("agent wbudowany "); kputs(a->name); kputs(" (");
    kputs(role_name(a->role)); kputs("): zadanie przykladowe\n");
    if (streq(name, "local")) {
        agent_exec(a, "info");
    } else if (streq(name, "biblioteczny")) {
        agent_exec(a, "agents lib");
    } else if (streq(name, "python")) {
        agent_exec(a, "python -c \"print(6*7)\"");
    } else if (streq(name, "serial")) {
        /* domyslnie wylaczony: odmowa z audytem, wlacza czlowiek */
        agent_exec(a, "lsmod");
    } else if (streq(name, "dostawca")) {
        if (!a->enabled) { agent_exec(a, "info"); return 1; }
        audit(a->name, a->role, "agents ask", "transport network");
        kputs("agent dostawca: ");
        if (selected_provider < 0)
            kputs("nie wybrano dostawcy (agents providers)\n");
        else {
            struct provider *pr = &providers[selected_provider];
            kputs(pr->name); kputs(" / ");
            kputs(provider_model(pr)); kputs("\n");
        }
        kputs("  NIE wyslano: API dostawcy wymaga HTTPS/TLS "
              "(stack TCP/IP jest, TLS to kolejny etap).\n");
    } else if (streq(name, "administrator")) {
        agent_exec(a, "security status");
        /* analiza probki VirusTotal: ma uprawnienie security */
        agent_exec(a, "vt file probka-test.txt");
    } else if (streq(name, "obserwator")) {
        agent_exec(a, "info");
        agent_exec(a, "getit install calc"); /* odmowa: brak getit */
        /* odmowa: analiza probek vt wymaga uprawnienia security */
        agent_exec(a, "vt file probka-test.txt");
    } else if (streq(name, "instalacyjny")) {
        agent_exec(a, "installer summary");
        kputs("agent instalacyjny: instalacja wymaga potwierdzenia "
              "czlowieka (sudo installer run INSTALUJ)\n");
        agent_exec(a, "installer run INSTALUJ"); /* odmowa: czlowiek */
    }
    return 1;
}

/* ============ transport agenta network (HTTP/HTTPS) ============ */
static void json_escape(char *dst, int max, const char *src) {
    int n = 0;
    for (int i = 0; src[i] && n < max - 3; i++) {
        char ch = src[i];
        if (ch == '"' || ch == '\\') { dst[n++] = '\\'; dst[n++] = ch; }
        else if (ch == '\n') { dst[n++] = '\\'; dst[n++] = 'n'; }
        else if ((unsigned char)ch < 32) { /* pomijamy */ }
        else dst[n++] = ch;
    }
    dst[n] = 0;
}
/* Zapytanie do wybranego dostawcy przez agenta network.
   Wymaga: agent network wlaczony przez czlowieka + uprawnienie
   siec. Klucz API tylko z RAM, w naglowku, nigdy w logu. */
static int agent_network_ask(const char *prompt) {
    struct agent *ag = &agents[AG_NETWORK];
    if (!ag->enabled) {
        kputs("agent network jest WYLACZONY - wlacz: "
              "sudo agents enable network\n");
        return 1;
    }
    if (!(ag->perms & (PERM_NET | PERM_INTERNET))) {
        kputs("agent network: brak uprawnienia 'siec' "
              "(sudo agents perm network siec on)\n");
        return 1;
    }
    if (selected_provider < 0) {
        kputs("agents ask: nie wybrano dostawcy (agents providers, "
              "sudo agents provider <nazwa>)\n");
        return 1;
    }
    struct provider *pr = &providers[selected_provider];
    if (pr->needs_key && !pr->api_key[0]) {
        kputs("agents ask: brak klucza API (sudo agents apikey ");
        kputs(pr->id); kputs(")\n");
        return 1;
    }
    if (!netstack_ensure()) {
        kputs("agent network: brak sieci (DHCP/karta) - "
              "sprawdz 'ip' i 'net up'\n");
        return 1;
    }
    static char url[320], body[1600], esc[900], auth[220];
    static char resp[8192];
    url[0] = 0; body[0] = 0; auth[0] = 0;
    json_escape(esc, sizeof(esc), prompt);
    scat(url, provider_endpoint(pr), sizeof(url));
    int ul = slen(url);
    if (ul && url[ul - 1] == '/') url[ul - 1] = 0;
    if (streq(pr->id, "ollama")) {
        scat(url, "/api/generate", sizeof(url));
        scat(body, "{\"model\":\"", sizeof(body));
        scat(body, provider_model(pr), sizeof(body));
        scat(body, "\",\"prompt\":\"", sizeof(body));
        scat(body, esc, sizeof(body));
        scat(body, "\",\"stream\":false}", sizeof(body));
    } else if (streq(pr->id, "claude")) {
        scat(url, "/messages", sizeof(url));
        scat(body, "{\"model\":\"", sizeof(body));
        scat(body, provider_model(pr), sizeof(body));
        scat(body, "\",\"max_tokens\":1024,\"messages\":"
                   "[{\"role\":\"user\",\"content\":\"",
             sizeof(body));
        scat(body, esc, sizeof(body));
        scat(body, "\"}]}", sizeof(body));
        scat(auth, "x-api-key: ", sizeof(auth));
        scat(auth, pr->api_key, sizeof(auth));
        scat(auth, "\r\nanthropic-version: 2023-06-01", sizeof(auth));
    } else if (streq(pr->id, "gemini")) {
        scat(url, "/models/", sizeof(url));
        scat(url, provider_model(pr), sizeof(url));
        scat(url, ":generateContent", sizeof(url));
        scat(body, "{\"contents\":[{\"parts\":[{\"text\":\"",
             sizeof(body));
        scat(body, esc, sizeof(body));
        scat(body, "\"}]}]}", sizeof(body));
        scat(auth, "x-goog-api-key: ", sizeof(auth));
        scat(auth, pr->api_key, sizeof(auth));
    } else {  /* OpenAI-compatible: openai/grok/mistral/deepseek/
                 qwen/meta/lmstudio/custom */
        scat(url, "/chat/completions", sizeof(url));
        scat(body, "{\"model\":\"", sizeof(body));
        scat(body, provider_model(pr), sizeof(body));
        scat(body, "\",\"messages\":[{\"role\":\"user\","
                   "\"content\":\"", sizeof(body));
        scat(body, esc, sizeof(body));
        scat(body, "\"}]}", sizeof(body));
        if (pr->api_key[0]) {
            scat(auth, "Authorization: Bearer ", sizeof(auth));
            scat(auth, pr->api_key, sizeof(auth));
        }
    }
    kputs("agent network -> "); kputs(pr->name);
    kputs(" / "); kputs(provider_model(pr));
    kputs(" ("); kputs(provider_endpoint(pr)); kputs(")\n");
    int status = 0;
    int n = starts(url, "https://")
        ? netstack_https_post(url, body, auth, resp, sizeof(resp),
                              &status)
        : netstack_http_post(url, body, auth, resp, sizeof(resp),
                             &status);
    for (int i = 0; i < (int)sizeof(auth); i++) auth[i] = 0;
    if (n < 0) {
        kputs("agent network: polaczenie nieudane (DNS/TCP/TLS) - "
              "sprawdz endpoint i siec\n");
        audit("network", ag->role, "agents ask", "BLAD transportu");
        return 1;
    }
    kputs("agent network: HTTP "); kputnum((u64)status);
    kputs(", odpowiedz "); kputnum((u64)n); kputs(" B:\n");
    int show = n > 1500 ? 1500 : n;
    char saved = resp[show]; resp[show] = 0;
    kputs(resp); kputs("\n");
    resp[show] = saved;
    if (n > show) kputs("[...odpowiedz ucieta do podgladu]\n");
    audit("network", ag->role, "agents ask",
          status >= 200 && status < 300 ? "OK" : "HTTP blad");
    return 1;
}
static void agent_network_status(void) {
    struct agent *ag = &agents[AG_NETWORK];
    kputs("agent network: "); kputs(ag->enabled ? "WLACZONY" : "wylaczony");
    kputs(", rola "); kputs(role_name(ag->role));
    kputs(", uprawnienie siec: ");
    kputs(ag->perms & PERM_NET ? "tak\n" : "nie\n");
    kputs("  transport: HTTP POST (lokalne API) / HTTPS POST "
          "TLS 1.3 + magazyn CA (chmura)\n");
    kputs("  siec: ");
    if (netstack_configured()) {
        char ab[32]; netstack_addr_str(ab, sizeof(ab));
        kputs(ab); kputs("\n");
    } else kputs("nieskonfigurowana (net up / dhclient)\n");
    if (selected_provider >= 0) {
        struct provider *pr = &providers[selected_provider];
        kputs("  dostawca: "); kputs(pr->name);
        kputs(" / "); kputs(provider_model(pr));
        kputs(" ("); kputs(provider_endpoint(pr)); kputs(")\n");
    } else kputs("  dostawca: nie wybrano (agents providers)\n");
    kputs("  komendy: agents network probe <host> [port], "
          "agents ask <tekst>\n");
}

int agents_handle(const char *line) {
    if (agentlib_handle(line)) return 1;
    if (streq(line, "vm")) { cmd_vm(); return 1; }
    if (streq(line, "sandbox")) { cmd_sandbox(); return 1; }

    /* protokol agenta serial: "@agent lsmod", "@agent:<nazwa> lsmod"
       albo JSON {"cmd":"lsmod"} */
    if (starts(line, "@agent")) {
        const char *p = line + 6;
        struct agent *proto_ag = &agents[AG_SERIAL];
        if (*p == ':') {
            char aname[24];
            p = next_word(p + 1, aname, sizeof(aname));
            proto_ag = find_agent(aname);
            if (!proto_ag || !streq(proto_ag->kind, "serial")) {
                audit(aname, ROLE_NONE, line, "ODMOWA (brak agenta serial)");
                kputs("@agent-denied brak agenta serial '");
                kputs(aname); kputs("' (agents list)\n");
                return 1;
            }
        }
        while (*p == ' ') p++;
        char cmd[128]; cmd[0] = 0;
        if (*p == '{') {
            /* minimalny parser JSON: szukaj "cmd" : "..." */
            const char *q = p;
            while (*q && !(q[0] == '"' && q[1] == 'c' && q[2] == 'm' &&
                           q[3] == 'd' && q[4] == '"')) q++;
            if (*q) {
                q += 5;
                while (*q && *q != '"') q++;
                if (*q == '"') {
                    q++;
                    int n = 0;
                    while (q[n] && q[n] != '"' && n < 127) {
                        cmd[n] = q[n]; n++;
                    }
                    cmd[n] = 0;
                }
            }
        } else {
            scpy(cmd, p, sizeof(cmd));
        }
        if (!cmd[0]) {
            kputs("@agent-error pusta komenda\n");
            return 1;
        }
        if (!agent_cmd_valid(cmd)) {
            audit(proto_ag->name, proto_ag->role, cmd,
                  "ODMOWA (walidacja: metaznaki)");
            security_event("@agent: komenda odrzucona przez walidacje");
            kputs("@agent-denied walidacja: niedozwolone znaki w komendzie\n");
            return 1;
        }
        if (++agent_burst > 8) {
            audit(proto_ag->name, proto_ag->role, cmd,
                  "ODMOWA (rate-limit)");
            security_event("@agent: rate-limit przekroczony");
            kputs("@agent-denied rate-limit: max 8 komend @agent z rzedu, "
                  "poczekaj na komende czlowieka\n");
            return 1;
        }
        struct agent *ag = proto_ag;
        if (!ag->enabled) {
            audit(ag->name, ag->role, cmd, "ODMOWA (agent wylaczony)");
            kputs("@agent-denied agent "); kputs(ag->name);
            kputs(" wylaczony (czlowiek: agents enable ");
            kputs(ag->name); kputs(")\n");
            return 1;
        }
        unsigned need = cmd_perm(cmd);
        if (need == 0 || !(ag->perms & need)) {
            audit(ag->name, ag->role, cmd, "ODMOWA (brak uprawnienia)");
            kputs("@agent-denied "); kputs(ag->name);
            kputs(" ("); kputs(role_name(ag->role));
            kputs(") brak uprawnienia: ");
            kputs(need ? perm_label(need)
                       : "zarzadzanie agentami (tylko czlowiek/root)");
            kputs(" - nie moze: "); kputs(cmd); kputs("\n");
            return 1;
        }
        kputs("@agent-ok "); kputs(cmd); kputs("\n");
        agent_exec(ag, cmd);
        return 1;
    }

    if (streq(line, "agents") || streq(line, "agents list")) {
        agents_list(); return 1;
    }
    if (starts(line, "agents list ")) {
        int f = filter_parse(line + 12);
        if (f < 0) {
            kputs("uzycie: agents list "
                  "[wszyscy|wbudowani|dodani|wlaczeni|wylaczeni]\n");
            return 1;
        }
        agents_list_filter(f); return 1;
    }
    if (starts(line, "agents select ")) {
        char name[24];
        next_word(line + 14, name, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        scpy(gui_selected, ag->name, sizeof(gui_selected));
        kputs("agents: zaznaczony "); kputs(ag->name);
        kputs(ag->enabled ? " [ON] " : " [off] ");
        kputs(role_name(ag->role)); kputs("\n");
        return 1;
    }
    if (starts(line, "agents remove ") ||
        starts(line, "agents delete ") ||
        starts(line, "agents usun ")) {
        char name[24];
        const char *rest = line + (starts(line, "agents usun ") ? 12 : 14);
        next_word(rest, name, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        if (ag->builtin) {
            audit("czlowiek", ROLE_ADMIN, line,
                  "ODMOWA (wbudowany, tylko wylacz)");
            kputs("agents: '"); kputs(ag->name);
            kputs("' jest wbudowany - nie usuwam, tylko wylacz: "
                  "sudo agents disable "); kputs(ag->name); kputs("\n");
            return 1;
        }
        if (security_lockdown_active()) {
            audit("czlowiek", ROLE_ADMIN, line, "ODMOWA (lockdown)");
            security_event("agents remove: ODMOWA (lockdown)");
            kputs("agents: tryb lockdown - usuwanie agentow "
                  "zablokowane\n");
            return 1;
        }
        audit("czlowiek", ROLE_ADMIN, line, "OK (usuniety)");
        kputs("agent '"); kputs(ag->name);
        kputs("' usuniety (klucz SSH skasowany)\n");
        agent_ssh_wipe(ag);
        ssh_wipe_bytes(ag->api_key_hash, 32);
        ag->api_key_ready = 0;
        ag->used = 0; ag->enabled = 0; ag->perms = 0;
        ag->name[0] = 0; ag->kind[0] = 0;
        persist_save();
        if (streq(gui_selected, name))
            scpy(gui_selected, "local", sizeof(gui_selected));
        return 1;
    }
    if (streq(line, "agents builtin") ||
        streq(line, "agents builtin list")) {
        agents_builtin_list(); return 1;
    }
    if (starts(line, "agents builtin ")) {
        return agents_builtin_run(line + 15);
    }
    if (streq(line, "agents access") ||
        streq(line, "agents dostep")) return agents_access(0);
    if (starts(line, "agents access "))
        return agents_access(line + 14);
    if (starts(line, "agents dostep "))
        return agents_access(line + 14);
    if (streq(line, "agents log")) { agents_log(0); return 1; }
    if (starts(line, "agents log ")) { agents_log(line + 11); return 1; }
    if (streq(line, "agents ssh")) return agents_ssh_handle("");
    if (starts(line, "agents ssh ")) return agents_ssh_handle(line + 11);
    if (streq(line, "agents pgp")) return agents_pgp_handle("");
    if (starts(line, "agents pgp ")) return agents_pgp_handle(line + 11);
    if (streq(line, "agents api")) return agents_api_handle("");
    if (starts(line, "agents api ")) return agents_api_handle(line + 11);
    if (streq(line, "agents user")) return agents_user_handle("");
    if (starts(line, "agents user ")) return agents_user_handle(line + 12);
    if (streq(line, "agents grant")) return agents_grant_handle("");
    if (starts(line, "agents grant ")) return agents_grant_handle(line + 13);
    if (streq(line, "agents gui status")) {
        struct agents_gui_state st; agents_gui_get_state(&st);
        kputs("agents gui: filtr=["); kputs(st.filter);
        kputs(" v] wybrany="); kputs(st.selected);
        kputs(st.selected_enabled ? " [ON] " : " [off] ");
        kputs(st.selected_role); kputs("\n");
        kputs("  uprawnienie=["); kputs(st.perm);
        kputs(st.perm_on ? ": WLACZONE v] [+] [-]\n"
                          : ": wylaczone v] [+] [-]\n");
        kputs("  nowy: rodzaj=["); kputs(st.new_kind);
        kputs(" v] rola=["); kputs(st.new_role);
        kputs(" v]  [+ Dodaj] [- Usun]\n");
        kputs("  otwarte menu: ");
        kputs(gui_dropdown_name(gui_dropdown)); kputs("\n");
        return 1;
    }
    if (starts(line, "agents gui dropdown")) {
        char what[24];
        next_word(line + 19, what, sizeof(what));
        int dd = -1;
        if (!what[0] || streq(what, "close") ||
            streq(what, "none") || streq(what, "zamknij"))
            dd = AGENTS_DD_NONE;
        else if (streq(what, "filter") || streq(what, "filtr"))
            dd = AGENTS_DD_FILTER;
        else if (streq(what, "kind") || streq(what, "rodzaj"))
            dd = AGENTS_DD_KIND;
        else if (streq(what, "role") || streq(what, "rola"))
            dd = AGENTS_DD_ROLE;
        else if (streq(what, "perm") ||
                 streq(what, "uprawnienia") ||
                 streq(what, "uprawnienie"))
            dd = AGENTS_DD_PERM;
        if (dd < 0) {
            kputs("uzycie: agents gui dropdown "
                  "filter|kind|role|perm|close\n");
            return 1;
        }
        /* klik pola otwiera menu, ponowny klik je zamyka */
        gui_dropdown = gui_dropdown == dd ? AGENTS_DD_NONE : dd;
        kputs("agents gui: rozwijane menu ");
        kputs(gui_dropdown_name(gui_dropdown));
        kputs(gui_dropdown == AGENTS_DD_NONE
              ? " zamkniete\n" : " otwarte (agents gui choose "
                "<wartosc>)\n");
        return 1;
    }
    if (starts(line, "agents gui choose ")) {
        char value[32];
        next_word(line + 18, value, sizeof(value));
        if (gui_dropdown == AGENTS_DD_NONE) {
            kputs("agents gui: najpierw otworz menu: agents gui "
                  "dropdown filter|kind|role|perm\n");
            return 1;
        }
        int ok = 0;
        if (gui_dropdown == AGENTS_DD_FILTER) {
            int f = filter_parse(value);
            if (f >= 0) { gui_filter = f; ok = 1; }
        } else if (gui_dropdown == AGENTS_DD_KIND) {
            for (int i = 0; i < GUI_NKINDS; i++)
                if (streq(value, gui_kinds[i])) {
                    gui_new_kind = i; ok = 1;
                }
        } else if (gui_dropdown == AGENTS_DD_ROLE) {
            int r = role_parse(value);
            if (r != ROLE_NONE) { gui_new_role = r; ok = 1; }
        } else if (gui_dropdown == AGENTS_DD_PERM) {
            for (int i = 0; i < NPERMS; i++)
                if (streq(value, perm_defs[i].name) ||
                    (perm_defs[i].bit == PERM_SECURITY &&
                     streq(value, "security"))) {
                    gui_perm_index = i; ok = 1;
                }
        }
        if (!ok) {
            kputs("agents gui: wartosc '"); kputs(value);
            kputs("' spoza menu ");
            kputs(gui_dropdown_name(gui_dropdown)); kputs("\n");
            return 1;
        }
        kputs("agents gui: wybrano z menu ");
        kputs(gui_dropdown_name(gui_dropdown));
        kputs(": "); kputs(value); kputs("\n");
        gui_dropdown = AGENTS_DD_NONE;
        return 1;
    }
    if (streq(line, "agents gui plus") ||
        streq(line, "agents gui add-button")) {
        /* Przycisk [+]: nowy agent agentN wg pol rodzaj/rola,
           z uprawnieniem z pola wyboru jako dodatkowym. */
        char name[24]; name[0] = 0;
        for (int n = 1; n < 100 && !name[0]; n++) {
            char cand[24]; cand[0] = 0;
            scat(cand, "agent", sizeof(cand));
            char nb[8]; int t = n, d = 0;
            char rev[8];
            while (t) { rev[d++] = (char)('0' + t % 10); t /= 10; }
            int o = slen(cand);
            while (d) cand[o++] = rev[--d];
            cand[o] = 0; (void)nb;
            if (!find_agent(cand)) scpy(name, cand, sizeof(name));
        }
        if (!name[0]) {
            kputs("agents gui [+]: brak wolnej nazwy agentN\n");
            return 1;
        }
        char cmd[96]; cmd[0] = 0;
        scat(cmd, "agents add ", sizeof(cmd));
        scat(cmd, name, sizeof(cmd)); scat(cmd, " ", sizeof(cmd));
        scat(cmd, gui_kinds[gui_new_kind], sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        scat(cmd, gui_role_value(gui_new_role), sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        scat(cmd, perm_defs[gui_perm_index].name, sizeof(cmd));
        kputs("agents gui [+]: "); kputs(cmd); kputs("\n");
        gui_dropdown = AGENTS_DD_NONE;
        return agents_handle(cmd);
    }
    if (streq(line, "agents gui minus") ||
        streq(line, "agents gui remove-button")) {
        char cmd[64]; cmd[0] = 0;
        scat(cmd, "agents remove ", sizeof(cmd));
        scat(cmd, gui_selected, sizeof(cmd));
        kputs("agents gui [-]: "); kputs(cmd); kputs("\n");
        gui_dropdown = AGENTS_DD_NONE;
        return agents_handle(cmd);
    }
    if (streq(line, "agents gui toggle")) {
        struct agent *ag = gui_selected_agent();
        if (!ag) { kputs("agents gui: brak zaznaczonego\n"); return 1; }
        char cmd[64]; cmd[0] = 0;
        scat(cmd, ag->enabled ? "agents disable "
                               : "agents enable ", sizeof(cmd));
        scat(cmd, ag->name, sizeof(cmd));
        kputs("agents gui: "); kputs(cmd); kputs("\n");
        return agents_handle(cmd);
    }
    if (streq(line, "agents gui perm-plus") ||
        streq(line, "agents gui perm-minus") ||
        streq(line, "agents gui perm-toggle") ||
        starts(line, "agents gui perm-choose ")) {
        if (starts(line, "agents gui perm-choose ")) {
            char value[32];
            next_word(line + 23, value, sizeof(value));
            int found = 0;
            for (int i = 0; i < NPERMS; i++)
                if (streq(value, perm_defs[i].name) ||
                    (perm_defs[i].bit == PERM_SECURITY &&
                     streq(value, "security"))) {
                    gui_perm_index = i; found = 1;
                }
            if (!found) {
                kputs("agents gui: nieznane uprawnienie '");
                kputs(value); kputs("'\n");
                return 1;
            }
        }
        int on = streq(line, "agents gui perm-plus") ? 1 :
                 streq(line, "agents gui perm-minus") ? 0 :
                 !gui_perm_on();
        char cmd[96]; cmd[0] = 0;
        scat(cmd, "agents perm ", sizeof(cmd));
        scat(cmd, gui_selected, sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        scat(cmd, perm_defs[gui_perm_index].name, sizeof(cmd));
        scat(cmd, on ? " on" : " off", sizeof(cmd));
        kputs("agents gui "); kputs(on ? "[+]: " : "[-]: ");
        kputs(cmd); kputs("\n");
        return agents_handle(cmd);
    }
    if (streq(line, "agents gui") || starts(line, "agents gui ")) {
        if (starts(line, "agents gui ")) {
            int f = filter_parse(line + 11);
            if (f < 0) {
                kputs("uzycie: agents gui "
                      "[wszyscy|wbudowani|dodani|wlaczeni|wylaczeni]\n");
                return 1;
            }
            gui_filter = f;
        }
        /* okno aplikacji na pulpicie rysuje desktop.c (app 3);
           tu tekstowy podglad tego samego okna na serialu */
        char lines[24][72];
        int n = agents_gui_lines(lines, 24);
        kputs("+-- Agenci AI (GUI) --+\n");
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        kputs("'desktop' rysuje okno na pulpicie/framebufferze; "
              "zmiany: root/sudo\n");
        return 1;
    }
    if (streq(line, "agents providers") ||
        streq(line, "agents providers list")) {
        providers_list(); return 1;
    }
    if (streq(line, "agents provider")) { provider_show(); return 1; }
    if (starts(line, "agents provider ")) {
        char id[24];
        const char *rest = next_word(line + 16, id, sizeof(id));
        struct provider *pr = find_provider(id);
        if (!pr) {
            kputs("agents provider: nieznany dostawca '");
            kputs(id); kputs("' (lista: agents providers)\n");
            return 1;
        }
        selected_provider = (int)(pr - providers);
        if (*rest) scpy(pr->chosen_model, rest, 48);
        audit("czlowiek", ROLE_ADMIN, "agents provider", "OK");
        persist_save();
        kputs("agents: dostawca = "); kputs(pr->name);
        kputs(", model = "); kputs(provider_model(pr)); kputs("\n");
        kputs("  endpoint: "); kputs(provider_endpoint(pr));
        kputs(" (transport: agent network, agents ask <tekst>)\n");
        if (pr->needs_key && !pr->api_key[0])
            kputs("  ustaw klucz: sudo agents apikey ");
            /* (kontynuacja ponizej) */
        if (pr->needs_key && !pr->api_key[0]) {
            kputs(pr->id); kputs(" (bez echa, tylko RAM)\n");
        }
        return 1;
    }
    if (starts(line, "agents apikey ")) {
        char id[24];
        const char *rest = next_word(line + 14, id, sizeof(id));
        struct provider *pr = find_provider(id);
        if (!pr) {
            kputs("agents apikey: nieznany dostawca '");
            kputs(id); kputs("' (agents providers)\n");
            return 1;
        }
        if (streq(rest, "clear")) {
            for (int i = 0; i < 96; i++) pr->api_key[i] = 0;
            audit("czlowiek", ROLE_ADMIN, "agents apikey clear", "OK");
            kputs("agents: klucz API "); kputs(pr->name);
            kputs(" usuniety z RAM\n");
            return 1;
        }
        if (!pr->needs_key) {
            kputs("agents: "); kputs(pr->name);
            kputs(" nie wymaga klucza API (lokalny)\n");
            return 1;
        }
        char prompt[72]; prompt[0] = 0;
        scat(prompt, "Klucz API ", 72);
        scat(prompt, pr->name, 72);
        scat(prompt, " (bez echa, tylko RAM): ", 72);
        read_secret(prompt, pr->api_key, 96);
        audit("czlowiek", ROLE_ADMIN, "agents apikey", "OK (RAM)");
        security_event("agents: klucz API ustawiony w RAM (nie logowany)");
        kputs("agents: klucz API "); kputs(pr->name);
        kputs(pr->api_key[0]
              ? " ustawiony (tylko RAM, zniknie po reboot)\n"
              : " pusty - nie ustawiono\n");
        return 1;
    }
    if (starts(line, "agents ask ")) {
        return agent_network_ask(line + 11);
    }
    if (streq(line, "agents network") ||
        streq(line, "agents network status")) {
        agent_network_status(); return 1;
    }
    if (starts(line, "agents network ask ")) {
        return agent_network_ask(line + 19);
    }
    if (starts(line, "agents network probe ")) {
        char host[64], ports[16];
        const char *rest = next_word(line + 21, host, sizeof(host));
        next_word(rest, ports, sizeof(ports));
        int port = 0;
        for (int i = 0; ports[i] >= '0' && ports[i] <= '9'; i++)
            port = port * 10 + (ports[i] - '0');
        if (!port) port = 80;
        struct agent *ag = &agents[AG_NETWORK];
        if (!ag->enabled) {
            kputs("agent network jest WYLACZONY - wlacz: "
                  "sudo agents enable network\n");
            return 1;
        }
        if (!netstack_ensure()) {
            kputs("agent network: brak sieci (DHCP/karta)\n");
            return 1;
        }
        kputs("agent network probe: TCP "); kputs(host);
        kputs(":"); kputnum((u64)port); kputs(" ... ");
        if (netstack_tcp_open(host, port)) {
            netstack_tcp_close();
            kputs("OTWARTY (polaczenie TCP udane)\n");
            audit("network", ag->role, "agents network probe", "OK");
        } else {
            kputs("brak polaczenia (DNS/TCP)\n");
            audit("network", ag->role, "agents network probe",
                  "BLAD");
        }
        return 1;
    }
    if (starts(line, "agents endpoint ")) {
        if (selected_provider < 0) {
            kputs("agents endpoint: najpierw wybierz dostawce "
                  "(sudo agents provider <nazwa>)\n");
            return 1;
        }
        struct provider *pr = &providers[selected_provider];
        const char *url = line + 16;
        while (*url == ' ') url++;
        if (!starts(url, "http://") && !starts(url, "https://")) {
            kputs("agents endpoint: url musi zaczynac sie od "
                  "http:// albo https://\n");
            return 1;
        }
        scpy(pr->chosen_endpoint, url, sizeof(pr->chosen_endpoint));
        audit("czlowiek", ROLE_ADMIN, "agents endpoint", "OK");
        kputs("endpoint dostawcy "); kputs(pr->id);
        kputs(" = "); kputs(pr->chosen_endpoint); kputs("\n");
        persist_save();
        return 1;
    }
    if (streq(line, "agents add") || streq(line, "agents perm") ||
        streq(line, "agents remove") || streq(line, "agents enable") ||
        streq(line, "agents disable")) {
        kputs("przyciski GUI Agenci - komendy (zmiany: sudo):\n");
        kputs("  sudo agents add <nazwa> <rodzaj> <rola> [uprawnienia]\n");
        kputs("  sudo agents enable|disable|remove <nazwa>\n");
        kputs("  sudo agents perm <nazwa> <upr> on|off; "
              "zaznaczony: "); kputs(gui_selected); kputs("\n");
        return 1;
    }
    if (starts(line, "agents add ")) {
        char name[24], kind[16], rolestr[24];
        const char *rest = next_word(line + 11, name, sizeof(name));
        rest = next_word(rest, kind, sizeof(kind));
        rest = next_word(rest, rolestr, sizeof(rolestr));
        int role = role_parse(rolestr);
        int kind_ok = streq(kind, "local") || streq(kind, "serial") ||
                      streq(kind, "network") || streq(kind, "script") ||
                      streq(kind, "library") || streq(kind, "python") ||
                      streq(kind, "provider") || streq(kind, "admin") ||
                      streq(kind, "observer") || streq(kind, "installer");
        int name_ok = name[0] != 0;
        for (int i = 0; name[i]; i++) {
            char c = name[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '-' || c == '_')) name_ok = 0;
        }
        if (!name_ok || !kind_ok || role == ROLE_NONE) {
            kputs("uzycie: agents add <nazwa> "
                  "<local|serial|network|script|library|python|provider|"
                  "admin|observer|installer> "
                  "<admin|operator|obserwator> [uprawnienia]\n");
            kputs("  uprawnienia np. getit,siec,dyski (dodatkowo do roli)\n");
            return 1;
        }
        if (find_agent(name)) {
            kputs("agents: agent '"); kputs(name);
            kputs("' juz istnieje (bez dublowania)\n");
            return 1;
        }
        if (security_lockdown_active()) {
            audit("czlowiek", ROLE_ADMIN, line, "ODMOWA (lockdown)");
            security_event("agents add: ODMOWA (lockdown)");
            kputs("agents: tryb lockdown - dodawanie agentow "
                  "zablokowane\n");
            return 1;
        }
        for (int i = 0; i < MAX_AGENTS; i++) {
            if (agents[i].used) continue;
            scpy(agents[i].name, name, sizeof(agents[i].name));
            scpy(agents[i].kind, kind, sizeof(agents[i].kind));
            agents[i].desc = "dodany przez czlowieka (GUI/komenda)";
            agents[i].enabled = 0;   /* domyslnie wylaczony */
            agents[i].role = role;
            agents[i].perms = role_default_perms(role);
            /* opcjonalne uprawnienia po roli, np. getit,siec */
            for (int d = 0; d < NPERMS; d++)
                if (perm_defs[d].bit != PERM_AGENTS &&
                    contains(rest, perm_defs[d].name))
                    agents[i].perms |= perm_defs[d].bit;
            if (contains(rest, "security"))
                agents[i].perms |= PERM_SECURITY;
            agents[i].used = 1;
            agents[i].builtin = 0;
            agents[i].user_uid = 2000 + i;
            agents[i].api_key_generation = 0;
            agents[i].api_key_created = 0;
            agents[i].api_key_expires = 0;
            ssh_wipe_bytes(agents[i].api_key_hash, 32);
            agents[i].api_key_ready = 0;
            agent_user_ensure(&agents[i], i);
            grant_set_half_year(&agents[i]);
            agent_ssh_wipe(&agents[i]);
            agent_ssh_assign(&agents[i], 1);
            scpy(gui_selected, name, sizeof(gui_selected));
            audit("czlowiek", ROLE_ADMIN, line, "OK (dodany, wylaczony)");
            audit(name, role, "agents ssh assign", "OK (Ed25519)");
            kputs("agent '"); kputs(name); kputs("' dodany (");
            kputs(kind); kputs(", "); kputs(role_name(role));
            kputs("), domyslnie wylaczony - wlacz: agents enable ");
            kputs(name); kputs("\n");
            kputs("  klucz SSH: "); kputs(agents[i].ssh_fingerprint);
            kputs(" (prywatny RAM/JRK szyfrowany)\n");
            kputs("  uzytkownik: agent-"); kputs(name);
            kputs(" uid="); kputnum((u64)agents[i].user_uid);
            kputs(" typ=agent (nie czlowiek), bez hasla/sudo\n");
            persist_save();
            return 1;
        }
        kputs("agents: brak miejsca (max 16 agentow)\n");
        return 1;
    }
    if (starts(line, "agents perm ")) {
        char name[24], permname[24], onoff[8];
        const char *rest = next_word(line + 12, name, sizeof(name));
        rest = next_word(rest, permname, sizeof(permname));
        next_word(rest, onoff, sizeof(onoff));
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("brak agenta '"); kputs(name); kputs("' (agents list)\n");
            return 1;
        }
        const struct perm_def *pd = 0;
        for (int i = 0; i < NPERMS; i++)
            if (streq(perm_defs[i].name, permname) ||
                (perm_defs[i].bit == PERM_SECURITY &&
                 streq(permname, "security")) ||
                (perm_defs[i].bit == PERM_CODE &&
                 streq(permname, "code")) ||
                (perm_defs[i].bit == PERM_LIBS &&
                 (streq(permname, "libs") ||
                  streq(permname, "libraries")))) pd = &perm_defs[i];
        if (!pd || !(streq(onoff, "on") || streq(onoff, "off"))) {
            kputs("uzycie: agents perm <nazwa> "
                  "<odczyt|getit|siec|dyski|power|secur|kod|biblioteki|git|gcloud|jezyki|programy|api|pgp|internet> on|off\n");
            return 1;
        }
        if (pd->bit == PERM_AGENTS) {
            audit("czlowiek", ROLE_ADMIN, line,
                  "ODMOWA (agenci tylko czlowiek)");
            kputs("agents: uprawnienie 'agenci' (zarzadzanie agentami) "
                  "tylko dla czlowieka/root - agentowi nie przyznaje\n");
            return 1;
        }
        if (security_lockdown_active()) {
            audit("czlowiek", ROLE_ADMIN, line, "ODMOWA (lockdown)");
            security_event("agents perm: ODMOWA (lockdown)");
            kputs("agents: tryb lockdown - zmiana uprawnien "
                  "zablokowana\n");
            return 1;
        }
        if (streq(onoff, "on")) ag->perms |= pd->bit;
        else ag->perms &= ~pd->bit;
        audit("czlowiek", ROLE_ADMIN, line, "OK");
        kputs("agent "); kputs(ag->name); kputs(": uprawnienie ");
        kputs(pd->name); kputs(" ("); kputs(pd->label); kputs(") ");
        kputs(streq(onoff, "on") ? "WLACZONE\n" : "wylaczone\n");
        persist_save();
        return 1;
    }
    if (starts(line, "agents exec ")) {
        char name[24];
        const char *cmd = next_word(line + 12, name, sizeof(name));
        struct agent *ag = find_agent(name);
        if (!ag || !cmd[0]) {
            kputs("uzycie: agents exec <nazwa> <komenda>\n");
            return 1;
        }
        agent_exec(ag, cmd);
        return 1;
    }
    if (streq(line, "agents help")) { agents_help(); return 1; }
    if (streq(line, "agents scripts")) {
        for (int i = 0; i < MAX_SCRIPTS; i++)
            if (scripts[i].used) {
                kputs("  "); kputs(scripts[i].name);
                kputs(": "); kputs(scripts[i].body); kputs("\n");
            }
        return 1;
    }
    if (starts(line, "agents enable ") || starts(line, "agents disable ") ||
        starts(line, "agents revoke ")) {
        int enable = starts(line, "agents enable ");
        int revoke = starts(line, "agents revoke ");
        const char *rest = line + (enable ? 14 : revoke ? 14 : 15);
        char name[24], rolestr[24];
        rest = next_word(rest, name, sizeof(name));
        next_word(rest, rolestr, sizeof(rolestr));
        struct agent *ag = find_agent(name);
        if (!ag) {
            kputs("brak agenta '"); kputs(name);
            kputs("' (agents list)\n");
            return 1;
        }
        if (enable && security_lockdown_active()) {
            audit("czlowiek", ROLE_ADMIN, line, "ODMOWA (lockdown)");
            security_event("agents enable: ODMOWA (lockdown)");
            kputs("agents: tryb lockdown - wlaczanie agentow zablokowane\n");
            return 1;
        }
        if (enable) {
            int r = role_parse(rolestr);
            if (r != ROLE_NONE) {
                ag->role = r;
                ag->perms = role_default_perms(r);
            }
            if (ag->role == ROLE_NONE) {
                ag->role = ROLE_OPERATOR;
                ag->perms = role_default_perms(ROLE_OPERATOR);
            }
            ag->enabled = 1;
            audit("czlowiek", ROLE_ADMIN, line, "OK");
            kputs("agent "); kputs(ag->name); kputs(" wlaczony, rola ");
            kputs(role_name(ag->role)); kputs("\n");
        } else if (revoke) {
            ag->enabled = 0;
            ag->role = ROLE_OBSERVER;
            ag->perms = role_default_perms(ROLE_OBSERVER);
            audit("czlowiek", ROLE_ADMIN, line, "OK (odwolany)");
            kputs("agent "); kputs(ag->name);
            kputs(" odwolany: wylaczony, rola agent-obserwator\n");
        } else {
            ag->enabled = 0;
            audit("czlowiek", ROLE_ADMIN, line, "OK");
            kputs("agent "); kputs(ag->name); kputs(" wylaczony\n");
        }
        persist_save();
        return 1;
    }
    if (starts(line, "agent run ")) {
        run_script(&agents[AG_SCRIPT], line + 10);
        return 1;
    }
    if (starts(line, "agent script ")) {
        /* agent script <nazwa> = cmd1;cmd2 */
        const char *rest = line + 13;
        char name[24];
        rest = next_word(rest, name, sizeof(name));
        if (*rest != '=') {
            kputs("uzycie: agent script <nazwa> = cmd1;cmd2\n");
            return 1;
        }
        rest++;
        while (*rest == ' ') rest++;
        for (int i = 0; i < MAX_SCRIPTS; i++) {
            if (scripts[i].used && !streq(scripts[i].name, name)) continue;
            scpy(scripts[i].name, name, sizeof(scripts[i].name));
            scpy(scripts[i].body, rest, sizeof(scripts[i].body));
            scripts[i].used = 1;
            audit("czlowiek", ROLE_ADMIN, line, "OK (skrypt w RAM)");
            kputs("skrypt '"); kputs(name);
            kputs("' zapisany w RAM (zniknie po reboot)\n");
            return 1;
        }
        kputs("brak miejsca na skrypty (max 6)\n");
        return 1;
    }
    if (starts(line, "agent local ")) {
        const char *goal = line + 12;
        struct agent *ag = &agents[AG_LOCAL];
        if (streq(goal, "raport")) {
            kputs("agent local: raport systemu\n");
            agent_exec(ag, "info");
            agent_exec(ag, "vm");
            agent_exec(ag, "lsmod");
        } else if (streq(goal, "aktualizacja")) {
            kputs("agent local: aktualizacja pakietow (getit)\n");
            agent_exec(ag, "getit update");
            agent_exec(ag, "getit list");
        } else {
            kputs("agent local: cele: raport, aktualizacja\n");
        }
        return 1;
    }
    if (streq(line, "agent") || streq(line, "agent help")) {
        agents_help(); return 1;
    }
    return 0;
}

void agents_init(void) {
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used)
            agents[i].perms = role_default_perms(agents[i].role);
    /* biblioteczny i python: operator + getit (pakiety/biblioteki) */
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used && (streq(agents[i].name, "biblioteczny") ||
                               streq(agents[i].name, "python")))
            agents[i].perms |= PERM_GETIT;
    /* Kazdy agent dostaje wlasna pare kluczy SSH Ed25519;
       po instalacji persist nadpisze je kluczami z JRK. */
    int ssh_agents = 0;
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used) {
            agent_ssh_assign(&agents[i], 1);
            ssh_agents++;
        }
    for (int i = 0; i < MAX_AGENTS; i++)
        if (agents[i].used) grant_set_half_year(&agents[i]);
    agents_users_ensure_all();
    detect_env();
    kputs("vm: "); kputs(env_hypervisor);
    kputs(" ("); kputs(env_detail); kputs(")\n");
    kputs("agents: 8 wbudowanych AI (local/biblioteczny/python/serial/"
          "dostawca/administrator/obserwator/instalacyjny), serial "
          "wylaczony domyslnie; lista: agents builtin; GUI: agents gui\n");
    kputs("agents: uprawnienia tymczasowe na pol roku (182 dni), "
          "PGP/API/internet per agent; lista: agents grant list, "
          "agents pgp list, agents api list\n");
    kputs("agents user: konta agent-<nazwa> uid 2000+, typ agent "
          "(nie czlowiek), bez hasla/sudo; wlasny klucz API: "
          "agents exec <nazwa> agents api key generate\n");
    kputs("agents ssh: klucze Ed25519 przypisane agentom (");
    kputnum((u64)ssh_agents);
    kputs("), prywatne RAM/JRK szyfrowany; lista: agents ssh list\n");
    audit("kernel", ROLE_ADMIN, "agents_init", "OK");
    (void)kputnum;
}

/* ================= szachy / samonauka (chess.c) ================= */
int agents_chess_list(char names[][24], int max) {
    int n = 0;
    for (int i = 0; i < MAX_AGENTS && n < max; i++)
        if (agents[i].used) scpy(names[n++], agents[i].name, 24);
    return n;
}
int agents_chess_info(const char *name, int *enabled, int *can_read) {
    struct agent *ag = find_agent(name);
    if (!ag) return 0;
    *enabled = ag->enabled;
    /* gra agent-agent przez uprawnienia: wlaczony + odczyt */
    *can_read = (ag->perms & PERM_READ) != 0;
    return 1;
}
void agents_chess_audit(const char *name, const char *result) {
    struct agent *ag = find_agent(name);
    audit(name, ag ? ag->role : ROLE_ADMIN, "szachy", result);
}

/* ================= trwalosc agentow (persist.c) ================= */
int agents_export_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_AGENTS; i++) if (agents[i].used) n++;
    return n;
}
int agents_export_get(int i, char *name, int nmax, char *kind, int kmax,
                      int *role, int *enabled, unsigned *perms,
                      int *builtin) {
    int seen = 0;
    for (int k = 0; k < MAX_AGENTS; k++) {
        if (!agents[k].used) continue;
        if (seen++ != i) continue;
        scpy(name, agents[k].name, nmax);
        scpy(kind, agents[k].kind, kmax);
        *role = agents[k].role; *enabled = agents[k].enabled;
        *perms = agents[k].perms; *builtin = agents[k].builtin;
        return 1;
    }
    return 0;
}
int agents_import(const char *name, const char *kind, int role,
                  int enabled, unsigned perms, int builtin) {
    struct agent *ag = find_agent(name);
    if (!ag) {
        for (int i = 0; i < MAX_AGENTS; i++)
            if (!agents[i].used) { ag = &agents[i]; break; }
        if (!ag) return 0;
        scpy(ag->name, name, sizeof(ag->name));
        ag->desc = "wczytany z JRK (trwalosc)";
        ag->used = 1;
    }
    scpy(ag->kind, kind, sizeof(ag->kind));
    ag->role = role; ag->enabled = enabled;
    ag->perms = perms & ~PERM_AGENTS;   /* zarzadzanie: tylko czlowiek */
    ag->builtin = builtin || ag->builtin;
    return 1;
}
const char *agents_provider_id_export(void) {
    return selected_provider >= 0 ? providers[selected_provider].id : "";
}
const char *agents_provider_model_export(void) {
    return selected_provider >= 0
        ? provider_model(&providers[selected_provider]) : "";
}
int agents_provider_import(const char *id, const char *model) {
    struct provider *pr = find_provider(id);
    if (!pr) return 0;
    selected_provider = (int)(pr - providers);
    if (model && model[0] && !streq(model, pr->model))
        scpy(pr->chosen_model, model, sizeof(pr->chosen_model));
    return 1;
}
const char *agents_provider_endpoint_export(void) {
    return selected_provider >= 0
        ? provider_endpoint(&providers[selected_provider]) : "";
}
int agents_provider_endpoint_import(const char *url) {
    if (selected_provider < 0 || !url || !url[0]) return 0;
    scpy(providers[selected_provider].chosen_endpoint, url,
         sizeof(providers[selected_provider].chosen_endpoint));
    return 1;
}
