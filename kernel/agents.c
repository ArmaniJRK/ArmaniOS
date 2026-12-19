/* ArmaniOS: srodowisko VM/sandbox + agenci AI-administratorzy.
   Wykrywanie hypervisora (x86_64: CPUID; ARM: uczciwie co sie da),
   tryb sandbox (praca w RAM, brak dysku/sieci raportowane) oraz
   podsystem agentow wszystkich rodzajow przez jeden interfejs:
   local (regulowy, wbudowany), serial (zewnetrzny AI przez konsole
   szeregowa, protokol "@agent ..."), network (stub, brak sieci),
   script (skrypty w RAM). Role i audyt: patrz agents.h. */
#include "agents.h"
#include "arch.h"
#include "security.h"
#include "users.h"
#include "agentlib.h"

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
    kputs("  dysk: tylko identyfikacja (ATA/virtio), brak filesystemu\n");
    kputs("  siec: brak (agent network = stub)\n");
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
    PERM_DISKS = 8,     /* dyski tylko odczyt (testdisk/gparted/disks) */
    PERM_POWER = 16,    /* halt/reboot */
    PERM_SECURITY = 32, /* security/lockdown/update */
    PERM_AGENTS = 64,   /* zarzadzanie agentami: NIGDY dla agenta */
    PERM_CODE = 128,    /* edytowanie/poprawianie kodu (kod/code) */
    PERM_LIBS = 256,    /* dodawanie bibliotek (libs add/remove) */
};
static unsigned role_default_perms(int r) {
    switch (r) {
    case ROLE_ADMIN:
        return PERM_READ | PERM_GETIT | PERM_NET | PERM_DISKS |
               PERM_POWER | PERM_SECURITY | PERM_CODE | PERM_LIBS;
    case ROLE_OPERATOR:
        return PERM_READ | PERM_NET | PERM_DISKS |
               PERM_CODE | PERM_LIBS;
    case ROLE_OBSERVER:
        return PERM_READ | PERM_DISKS;
    default: return 0;
    }
}
struct perm_def { const char *name; unsigned bit; const char *label; };
static const struct perm_def perm_defs[] = {
    { "odczyt",   PERM_READ,     "odczyt statusu" },
    { "getit",    PERM_GETIT,    "getit install/remove" },
    { "siec",     PERM_NET,      "zarzadzanie siecia" },
    { "dyski",    PERM_DISKS,    "dyski tylko odczyt" },
    { "power",    PERM_POWER,    "halt/reboot" },
    { "secur",    PERM_SECURITY, "security/lockdown" },
    { "kod",      PERM_CODE,     "edytowanie i poprawianie kodu" },
    { "biblioteki", PERM_LIBS,   "dodawanie nowych bibliotek" },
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
};
/* Wbudowani agenci AI: wszystkich osiem na raz (wybor Armaniego).
   local=operator regulowy, biblioteczny, python, serial, dostawca,
   administrator, obserwator, instalacyjny. Do tego network (stub)
   i script. Kazdy ma role i uprawnienia, dziala przez agent_exec
   (audyt), zarzadzanie agentami tylko czlowiek/root. */
static struct agent agents[MAX_AGENTS] = {
    { "local",   "local",   "wbudowany operator regulowy (w kernelu)",
      1, ROLE_OPERATOR, 0, 1, 1 },
    { "serial",  "serial",  "zewnetrzny AI przez konsole szeregowa",
      0, ROLE_OPERATOR, 0, 1, 1 },
    { "network", "network", "sieciowy (interfejs zarezerwowany)",
      0, ROLE_NONE, 0, 1, 1 },
    { "script",  "script",  "skrypty administracyjne w RAM",
      1, ROLE_OPERATOR, 0, 1, 1 },
    { "biblioteczny", "library", "biblioteki armanios/agentlib",
      1, ROLE_OPERATOR, 0, 1, 1 },
    { "python",  "python",  "skryptowy Python (modul armanios)",
      1, ROLE_OPERATOR, 0, 1, 1 },
    { "dostawca", "provider", "dostawca AI (stub: brak TCP/IP)",
      1, ROLE_OBSERVER, 0, 1, 1 },
    { "administrator", "admin", "administrator (pelne uprawnienia)",
      1, ROLE_ADMIN, 0, 1, 1 },
    { "obserwator", "observer", "tylko odczyt statusu i logow",
      1, ROLE_OBSERVER, 0, 1, 1 },
    { "instalacyjny", "installer", "pomoc instalatora (potwierdza czlowiek)",
      1, ROLE_OPERATOR, 0, 1, 1 },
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
    if (starts(line, "agents enable") || starts(line, "agents disable") ||
        starts(line, "agents revoke") || starts(line, "agents add") ||
        starts(line, "agents remove") || starts(line, "agents delete") ||
        starts(line, "agents usun") ||
        starts(line, "agents perm") || starts(line, "agents exec") ||
        starts(line, "agents provider ") ||
        starts(line, "agents apikey") ||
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
    if (streq(line, "halt") || streq(line, "reboot"))
        return PERM_POWER;
    if (starts(line, "security") || starts(line, "update") ||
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
    if (starts(line, "libs add") || starts(line, "libs remove") ||
        starts(line, "libs dodaj") || starts(line, "libs usun"))
        return PERM_LIBS;
    if (starts(line, "kod ") || streq(line, "kod") ||
        starts(line, "code ") || streq(line, "code") ||
        starts(line, "zapisz ") || starts(line, "nano ") ||
        starts(line, "msedit ") || starts(line, "atom "))
        return PERM_CODE;
    if (starts(line, "getit install") || starts(line, "getit remove") ||
        starts(line, "getit upgrade") ||
        starts(line, "apt install") || starts(line, "apt remove") ||
        starts(line, "apt upgrade"))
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
        streq(line, "dhclient") || streq(line, "udhcpc"))
        return PERM_NET;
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
    if (starts(line, "testdisk") || starts(line, "gparted") ||
        streq(line, "disks") || streq(line, "dyski"))
        return PERM_DISKS;
    /* komendy zainstalowanych pakietow i getit update/list: odczyt */
    /* odczyt: help/info/echo/vm/sandbox/lscpu/lspci/lsusb/lsmod/
       dmesg/date/uptime/hood/desktop/monitor/ifconfig/iwconfig/
       nmap/net status|list|ntp|gui/getit list|search|show/
       agents list|log|gui/agent run|local */
    return PERM_READ;
}
static const char *perm_label(unsigned bit) {
    for (int i = 0; i < NPERMS; i++)
        if (perm_defs[i].bit == bit) return perm_defs[i].label;
    return "?";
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
    if ((need == PERM_CODE || need == PERM_LIBS) &&
        security_lockdown_active()) {
        audit(current_agent->name, current_agent->role, cmd,
              "ODMOWA (biblioteka, lockdown)");
        kputs("agent "); kputs(current_agent->name);
        kputs(": tryb lockdown - kod/biblioteki zablokowane\n");
        return 0;
    }
    if (need == 0 || !(current_agent->perms & need)) {
        audit(current_agent->name, current_agent->role, cmd,
              "ODMOWA (biblioteka, brak uprawnienia)");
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
        return 0;
    }
    if (need == 0) {
        audit(ag->name, ag->role, cmd, "ODMOWA (tylko czlowiek)");
        kputs("agent "); kputs(ag->name);
        kputs(": zarzadzanie agentami tylko dla czlowieka/root\n");
        return 0;
    }
    if (!(ag->perms & need)) {
        audit(ag->name, ag->role, cmd, "ODMOWA (brak uprawnienia)");
        kputs("agent "); kputs(ag->name); kputs(" (");
        kputs(role_name(ag->role));
        kputs("): odmowa, brak uprawnienia: ");
        kputs(perm_label(need));
        kputs(" (czlowiek: agents perm "); kputs(ag->name);
        kputs(" ... on)\n");
        return 0;
    }
    if ((need == PERM_CODE || need == PERM_LIBS) &&
        security_lockdown_active()) {
        audit(ag->name, ag->role, cmd, "ODMOWA (lockdown)");
        security_event("agent kod/biblioteki: ODMOWA (lockdown)");
        kputs("agent "); kputs(ag->name);
        kputs(": tryb lockdown - edycja kodu i dodawanie "
              "bibliotek zablokowane\n");
        return 0;
    }
    audit(ag->name, ag->role, cmd, "OK");
    /* Przyznane uprawnienie dziala jak sudo dla tej komendy
       (agent wlaczony i uprawniony przez czlowieka/root);
       bez uprawnienia komenda nie dochodzi tutaj. Kontekst
       biezacego agenta sprawia, ze komendy zagniezdzone
       (Python armanios.*, os.system, armash) tez przechodza
       przez bramke uprawnien (agent_api_gate w kernel.c). */
    struct agent *prev = current_agent;
    current_agent = ag;
    users_agent_context(1, ag->enabled);
    int executed = shell_execute(cmd);
    users_agent_context(0, 0);
    current_agent = prev;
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
   transport uczciwie: kernel nie ma TCP/IP, wiec prawdziwe
   wywolanie API jest niedostepne (stub sieciowy); lokalne
   Ollama/LM Studio tez wymagaja HTTP, wiec tez stub. Dziala
   agent serial (@agent) i lokalny regulowy. Zarzadzanie
   dostawca/kluczem: tylko czlowiek/root (jak agenci). */
struct provider {
    const char *id;        /* openai, claude, ... */
    const char *name;      /* OpenAI, Anthropic Claude, ... */
    const char *model;     /* domyslny model */
    const char *endpoint;  /* adres API (informacyjnie) */
    int needs_key;
    int local;             /* 1 = lokalny serwer (Ollama/LM Studio) */
    char chosen_model[48];
    char api_key[96];      /* tylko RAM, nigdy nie wypisywany */
};
static struct provider providers[] = {
    { "openai",   "OpenAI",            "gpt-5",
      "https://api.openai.com/v1", 1, 0, "", "" },
    { "claude",   "Anthropic Claude",  "claude-sonnet-4-5",
      "https://api.anthropic.com/v1", 1, 0, "", "" },
    { "gemini",   "Google Gemini",     "gemini-2.5-pro",
      "https://generativelanguage.googleapis.com/v1beta", 1, 0, "", "" },
    { "meta",     "Meta AI",           "llama-4-maverick",
      "https://api.llama.com/v1", 1, 0, "", "" },
    { "grok",     "xAI Grok",          "grok-4",
      "https://api.x.ai/v1", 1, 0, "", "" },
    { "mistral",  "Mistral AI",        "mistral-large-latest",
      "https://api.mistral.ai/v1", 1, 0, "", "" },
    { "deepseek", "DeepSeek",          "deepseek-chat",
      "https://api.deepseek.com/v1", 1, 0, "", "" },
    { "qwen",     "Qwen (Alibaba)",    "qwen-max",
      "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
      1, 0, "", "" },
    { "ollama",   "Ollama (lokalny)",  "llama3.1",
      "http://localhost:11434", 0, 1, "", "" },
    { "lmstudio", "LM Studio (lokalny)", "local-model",
      "http://localhost:1234/v1", 0, 1, "", "" },
    { "custom",   "Wlasny endpoint",   "custom-model",
      "http://localhost:8080/v1", 0, 1, "", "" },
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
    kputs("Transport: brak TCP/IP w kernelu - prawdziwe wywolanie "
          "API niedostepne (stub);\n");
    kputs("dziala agent serial (@agent) i lokalny. Klucz: sudo "
          "agents apikey <dostawca> (bez echa, tylko RAM).\n");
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
    kputs("  endpoint: "); kputs(pr->endpoint); kputs("\n");
    kputs("  klucz API: ");
    kputs(pr->needs_key
          ? (pr->api_key[0] ? "ustawiony (tylko RAM, nie logowany)"
                            : "BRAK (sudo agents apikey ...)")
          : "niewymagany (lokalny)");
    kputs("\n");
    kputs("  transport: sieciowy stub - brak TCP/IP, wywolanie API "
          "niedostepne\n");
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
        char perms[160]; perms_str(a, perms, sizeof(perms));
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
    int i = 0;
    if (i < max_lines) scpy(lines[i++],
        "Agenci AI - wszyscy agenci: wyswietlanie, dodawanie, usuwanie", 72);
    if (i < max_lines) {
        char *l = lines[i]; l[0] = 0;
        scat(l, "Filtr: ", 72);
        for (int f = 0; f <= AF_DISABLED; f++) {
            scat(l, gui_filter == f ? "[*" : "[", 72);
            scat(l, filter_name(f), 72);
            scat(l, "] ", 72);
        }
        i++;
    }
    if (i < max_lines) {
        lines[i][0] = 0;
        scat(lines[i], "Dostawca: ", 72);
        if (selected_provider < 0) scat(lines[i], "(nie wybrano)", 72);
        else {
            struct provider *pr = &providers[selected_provider];
            scat(lines[i], pr->name, 72);
            scat(lines[i], " / ", 72);
            scat(lines[i], provider_model(pr), 72);
            scat(lines[i], pr->api_key[0] ? " / klucz RAM" : "", 72);
        }
        scat(lines[i], "  Zaznaczony: ", 72);
        scat(lines[i], gui_selected, 72);
        i++;
    }
    int shown = 0;
    for (int a = 0; a < MAX_AGENTS && i < max_lines - 3; a++) {
        struct agent *ag = &agents[a];
        if (!agent_matches(ag, gui_filter)) continue;
        shown++;
        char *l = lines[i]; l[0] = 0;
        scat(l, streq(ag->name, gui_selected) ? "> " : "  ", 72);
        scat(l, ag->enabled ? "[ON]  " : "[off] ", 72);
        scat(l, ag->name, 72);
        scat(l, " (", 72); scat(l, ag->kind, 72); scat(l, ") ", 72);
        scat(l, role_name(ag->role), 72);
        scat(l, ag->builtin ? " [wbudowany]" : " [dodany]", 72);
        i++;
    }
    if (!shown && i < max_lines - 3)
        scpy(lines[i++], "  (brak agentow dla tego filtra)", 72);
    if (i < max_lines)
        scpy(lines[i++], "[ Dodaj ] [ Wlacz ] [ Wylacz ] [ Usun ] "
                         "[ Uprawnienia ]", 72);
    if (i < max_lines)
        scpy(lines[i++], "Dodaj: sudo agents add <nazwa> <rodzaj> <rola> "
                         "[getit,siec,...]", 72);
    if (i < max_lines)
        scpy(lines[i++], "Zmiany sudo; wbudowany tylko wylacz, dodany "
                         "mozna usunac; log: agents log", 72);
    return i;
}
int agents_gui_set_filter(const char *name) {
    int f = filter_parse(name);
    if (f < 0) return 0;
    gui_filter = f;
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

static void agents_help(void) {
    kputs("vm / sandbox            - srodowisko (hypervisor, ograniczenia)\n");
    kputs("agents list [filtr]     - wszyscy agenci; filtr: wszyscy|"
          "wbudowani|dodani|wlaczeni|wylaczeni\n");
    kputs("agents gui [filtr]      - aplikacja GUI z filtrem i przyciskami\n");
    kputs("agents select <nazwa>   - zaznacz agenta w GUI\n");
    kputs("agents remove <nazwa>   - usun dodanego agenta (root/sudo); "
          "wbudowany tylko wylacz\n");
    kputs("agents builtin [nazwa]  - 8 wbudowanych agentow AI; z nazwa: zadanie\n");
    kputs("agents add <nazwa> <local|serial|network|script|library|"
          "python|provider|admin|observer|installer> "
          "<admin|operator|obserwator> [uprawnienia]  (root/sudo)\n");
    kputs("agents perm <nazwa> <odczyt|getit|siec|dyski|power|security> "
          "on|off  (root/sudo)\n");
    kputs("agents enable <agent> [admin|operator|obserwator]\n");
    kputs("agents disable <agent>  - wylacz agenta\n");
    kputs("agents revoke <agent>   - odwolaj (wylacz + obserwator)\n");
    kputs("agents exec <nazwa> <komenda> - wykonaj jako agent (root/sudo)\n");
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
    kputs("agents ask <pytanie>    - zapytaj dostawce (stub: brak TCP/IP)\n");
    kputs("agents learn status|raport|reset - samonauka agentow (szachy, wagi TD)\n");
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
        char perms[160]; perms_str(a, perms, sizeof(perms));
        kputs("  "); kputs(a->name);
        for (int n = slen(a->name); n < 15; n++) kputs(" ");
        kputs(a->enabled ? "wlaczony   " : "wylaczony  ");
        kputs(role_name(a->role));
        for (int n = slen(role_name(a->role)); n < 18; n++) kputs(" ");
        kputs(a->desc); kputs("\n");
        kputs("      uprawnienia: "); kputs(perms); kputs("\n");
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
        audit(a->name, a->role, "agents ask", "stub (brak TCP/IP)");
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
        kputs("agent '"); kputs(ag->name); kputs("' usuniety\n");
        ag->used = 0; ag->enabled = 0; ag->perms = 0;
        ag->name[0] = 0; ag->kind[0] = 0;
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
    if (streq(line, "agents log")) { agents_log(0); return 1; }
    if (starts(line, "agents log ")) { agents_log(line + 11); return 1; }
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
        kputs("agents: dostawca = "); kputs(pr->name);
        kputs(", model = "); kputs(provider_model(pr)); kputs("\n");
        kputs("  endpoint: "); kputs(pr->endpoint);
        kputs(" (transport: stub, brak TCP/IP)\n");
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
        if (selected_provider < 0) {
            kputs("agents ask: nie wybrano dostawcy "
                  "(agents providers, sudo agents provider <nazwa>)\n");
            return 1;
        }
        struct provider *pr = &providers[selected_provider];
        kputs("agents ask -> "); kputs(pr->name);
        kputs(" / "); kputs(provider_model(pr));
        kputs(" ("); kputs(pr->endpoint); kputs(")\n");
        if (pr->needs_key && !pr->api_key[0]) {
            kputs("  brak klucza API (sudo agents apikey ");
            kputs(pr->id); kputs(")\n");
        }
        kputs("  NIE wyslano: API wymaga HTTPS/TLS (stack TCP/IP "
              "jest, TLS to kolejny etap; stub "
              "uczciwy, bez udawanej odpowiedzi).\n");
        kputs("  Dziala: agent serial (@agent <komenda>) i lokalny "
              "(agent local raport).\n");
        audit("czlowiek", ROLE_ADMIN, "agents ask", "stub (brak TCP/IP)");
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
            scpy(gui_selected, name, sizeof(gui_selected));
            audit("czlowiek", ROLE_ADMIN, line, "OK (dodany, wylaczony)");
            kputs("agent '"); kputs(name); kputs("' dodany (");
            kputs(kind); kputs(", "); kputs(role_name(role));
            kputs("), domyslnie wylaczony - wlacz: agents enable ");
            kputs(name); kputs("\n");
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
                  "<odczyt|getit|siec|dyski|power|security> on|off\n");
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
        if (streq(ag->kind, "network")) {
            kputs("agent network: transport sieciowy agenta nie jest "
                  "jeszcze wpiety w stack (stub), nie wykonuje\n");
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
        if (streq(ag->kind, "network") && enable) {
            audit("czlowiek", ROLE_ADMIN, line, "stub: transport agenta");
            kputs("agent network: stack TCP/IP jest, ale transport "
                  "agenta nie jest wpiety - nie wlaczam (stub)\n");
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
    detect_env();
    kputs("vm: "); kputs(env_hypervisor);
    kputs(" ("); kputs(env_detail); kputs(")\n");
    kputs("agents: 8 wbudowanych AI (local/biblioteczny/python/serial/"
          "dostawca/administrator/obserwator/instalacyjny), serial "
          "wylaczony domyslnie; lista: agents builtin; GUI: agents gui\n");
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
