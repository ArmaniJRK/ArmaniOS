/* ArmaniOS: uzytkownicy, su/sudo i sciezka programow /bin.
   Patrz users.h. /bin i /usr/bin to rejestr programow w RAM;
   konta i hashe hasel w live zyja w RAM, po instalacji
   zapisywane na JRK dysku (persist.c) i wracaja po reboot. */
#include "users.h"
#include "arch.h"
#include "getit.h"
#include "security.h"
#include "vfs.h"
#include "input.h"
#include "persist.h"

typedef unsigned long long u64;

/* ---------- drobne narzedzia ---------- */
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) {
        if (*s++ != *p++) return 0;
    }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void putnum(int v) {
    char buf[16]; int i = 0;
    if (v == 0) { kputs("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + v % 10); v /= 10; }
    while (i > 0) { char c[2] = { buf[--i], 0 }; kputs(c); }
}
/* Pierwsze slowo linii do buf, zwraca wskaznik za slowem. */
static const char *first_word(const char *line, char *buf, int max) {
    while (*line == ' ') line++;
    int i = 0;
    while (line[i] && line[i] != ' ' && i < max - 1) {
        buf[i] = line[i]; i++;
    }
    buf[i] = 0;
    const char *p = line;
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    return p;
}

/* ---------- konta ---------- */
/* Konta dynamiczne (5.4): root + armani domyslnie, useradd
   dodaje kolejne; zainstalowany system zapisuje konta i hashe
   hasel na JRK (persist.c), live trzyma je w RAM. Od 8.3 kazdy
   agent ma osobne konto systemowe agent-<nazwa> (uid 2000+,
   typ agent, bez hasla i sudo) - alias celowo odroznia je od
   konta czlowieka, zeby granica agent/czlowiek sie nie zatarla. */
#define NUSERS 24
#define ACCOUNT_HUMAN 0
#define ACCOUNT_AGENT 1
struct account {
    char name[32];       /* login: czlowiek albo agent-<nazwa> */
    int uid;
    char home[48];
    int in_sudoers;
    u64 pass_hash;       /* tylko hash; agent: 0 = haslo zablokowane */
    int used;
    int kind;            /* ACCOUNT_HUMAN / ACCOUNT_AGENT */
    char agent_name[24]; /* tylko konto agenta */
};
static struct account accounts[NUSERS] = {
    { "root",   0,    "/root",        1, 0, 1, ACCOUNT_HUMAN, "" },
    { "armani", 1000, "/home/armani", 1, 0, 1, ACCOUNT_HUMAN, "" },
};
static int current_user = 1;   /* shell startuje jako armani */
static int sudo_elevated;      /* trwa wykonanie komendy przez sudo */
static int agent_admin_ctx;    /* agent-admin wlaczony przez czlowieka */
static int agent_ctx;          /* wykonanie w imieniu agenta AI */

/* Hash hasla: FNV-1a 64 z sola = nazwa konta, 1000 iteracji.
   To zalazek, nie bcrypt - mowimy to wprost w README. */
static u64 pass_hash_of(const char *user, const char *pass) {
    u64 h = 1469598103934665603ULL;
    for (int iter = 0; iter < 1000; iter++) {
        for (int i = 0; user[i]; i++) {
            h ^= (unsigned char)user[i]; h *= 1099511628211ULL;
        }
        h ^= ':'; h *= 1099511628211ULL;
        for (int i = 0; pass[i]; i++) {
            h ^= (unsigned char)pass[i]; h *= 1099511628211ULL;
        }
    }
    return h;
}
static struct account *find_account(const char *name) {
    for (int i = 0; i < NUSERS; i++)
        if (accounts[i].used && streq(accounts[i].name, name))
            return &accounts[i];
    return 0;
}
static void account_home(struct account *acc) {
    if (acc->uid == 0) { scpy(acc->home, "/root", 48); return; }
    scpy(acc->home, "/home/", 48);
    int n = slen(acc->home);
    scpy(acc->home + n, acc->name, 48 - n);
}
/* Eksport/import kont dla persist.c (hash, nigdy haslo). */
int users_count(void) {
    int n = 0;
    for (int i = 0; i < NUSERS; i++) if (accounts[i].used) n++;
    return n;
}
int users_get(int i, char *name, int max, int *uid, int *sudo,
              u64 *hash) {
    int seen = 0;
    for (int k = 0; k < NUSERS; k++) {
        if (!accounts[k].used) continue;
        if (seen++ != i) continue;
        scpy(name, accounts[k].name, max);
        *uid = accounts[k].uid; *sudo = accounts[k].in_sudoers;
        *hash = accounts[k].pass_hash;
        return 1;
    }
    return 0;
}
int users_import(const char *name, int uid, int sudo, u64 hash) {
    if (!name[0] || slen(name) > 31) return 0;
    struct account *acc = find_account(name);
    if (!acc) {
        for (int i = 0; i < NUSERS; i++)
            if (!accounts[i].used) { acc = &accounts[i]; break; }
        if (!acc) return 0;
        scpy(acc->name, name, 32);
        acc->used = 1;
    }
    acc->uid = uid; acc->in_sudoers = sudo; acc->pass_hash = hash;
    /* Alias agent-<nazwa> jest zarezerwowany dla kont agentow:
       import z JRK odtwarza typ, haslo i sudo pozostaja zablokowane. */
    if (starts(name, "agent-") && name[6]) {
        acc->kind = ACCOUNT_AGENT;
        scpy(acc->agent_name, name + 6, 24);
        acc->in_sudoers = 0;
        acc->pass_hash = 0;
    } else {
        acc->kind = ACCOUNT_HUMAN;
        acc->agent_name[0] = 0;
    }
    account_home(acc);
    return 1;
}
int users_ensure_agent(const char *agent_name, int uid) {
    if (!agent_name[0] || slen(agent_name) > 23 || uid < 2000)
        return 0;
    char login[32] = "agent-";
    int n = slen(login);
    scpy(login + n, agent_name, 32 - n);
    struct account *acc = find_account(login);
    if (acc && acc->kind != ACCOUNT_AGENT) return 0;
    if (!users_import(login, uid, 0, 0)) return 0;
    acc = find_account(login);
    return acc && acc->kind == ACCOUNT_AGENT && acc->uid == uid;
}
int users_is_agent_account(const char *name) {
    struct account *acc = find_account(name);
    return acc && acc->kind == ACCOUNT_AGENT;
}
int users_agent_uid(const char *agent_name) {
    char login[32] = "agent-";
    int n = slen(login);
    scpy(login + n, agent_name, 32 - n);
    struct account *acc = find_account(login);
    return acc && acc->kind == ACCOUNT_AGENT ? acc->uid : -1;
}
int users_ensure(const char *name, const char *password, int sudo) {
    struct account *acc = find_account(name);
    int uid = acc ? acc->uid : 1000;
    if (!acc) {
        for (int i = 0; i < NUSERS; i++)
            if (accounts[i].used && accounts[i].kind == ACCOUNT_HUMAN &&
                accounts[i].uid >= uid && accounts[i].uid < 2000)
                uid = accounts[i].uid + 1;
    }
    return users_import(name, uid, sudo,
                        pass_hash_of(name, password));
}
int users_current_uid(void) { return accounts[current_user].uid; }

void users_init(void) {
    /* Hasla domyslne tymczasowe (README: zmien komenda passwd).
       W repo nie ma zadnych prawdziwych sekretow - to hasla
       startowe wersji live, jak "raspberry" w Raspberry Pi OS. */
    accounts[0].pass_hash = pass_hash_of("root", "root");
    accounts[1].pass_hash = pass_hash_of("armani", "armani");
    accounts[0].used = accounts[1].used = 1;
    current_user = 1;
    sudo_elevated = 0;
    agent_admin_ctx = 0;
    agent_ctx = 0;
    kputs("users: konta czlowieka root(0), armani(1000); konta "
          "agentow agent-<nazwa>(2000+, typ agent, bez hasla/sudo); "
          "shell armash jako armani, PATH=/bin:/usr/bin, su/sudo\n");
}

const char *users_current_name(void) { return accounts[current_user].name; }
int users_is_root(void) {
    return accounts[current_user].uid == 0 || sudo_elevated ||
           agent_admin_ctx;
}
void users_prompt(void) {
    /* prompt armash jak bash: armani@armanios:~$ */
    kputs(accounts[current_user].name);
    kputs("@armanios:");
    const char *cwd = vfs_cwd();
    const char *home = accounts[current_user].home;
    if (streq(cwd, home)) kputs("~");
    else if (starts(cwd, home) && cwd[slen(home)] == '/') {
        kputs("~"); kputs(cwd + slen(home));
    } else kputs(cwd);
    kputs(accounts[current_user].uid == 0 ? "# " : "$ ");
}
void users_agent_context(int is_admin, int enabled) {
    agent_ctx = enabled;
    agent_admin_ctx = (is_admin && enabled) ? 1 : 0;
}

/* ---------- rejestr programow /bin i /usr/bin ---------- */
static const char *bin_programs[] = {
    "help", "man", "info", "echo", "ls", "cd", "pwd", "tree", "cat",
    "which", "whoami", "id",
    "su", "sudo", "passwd", "export", "useradd", "userdel",
    "persist", "trwalosc",
    "getit", "apt", "dpkg", "chmod", "hood", "lscpu", "lspci", "lsusb", "lsmod", "dmesg",
    "date", "uptime", "vm", "sandbox", "agents", "agent", "agentlib", "agentos", "agentctl", "platform", "platforms",
    "security", "update", "selinux", "sestatus", "getenforce", "setenforce",
    "chcon", "restorecon", "getsebool", "setsebool", "semanage",
    "ausearch", "matchpathcon", "amd-info", "amd-gpu", "amd64", "desktop", "gui", "wallpaper", "tapeta", "monitor", "top",
    "ifconfig", "iwconfig", "usb", "wifi", "nmap", "net", "nmcli",
    "ip", "ping", "ping6", "ipv6", "nslookup", "host", "dig",
    "curl", "wget", "tls", "cacerts", "ca-store", "tornet", "tor", "tordaemon",
    "dhclient", "udhcpc", "netstat", "ss", "firewall", "iptables",
    "testdisk", "gparted", "disks", "dyski", "ntp", "taskbar", "logo", "menu", "start",
    "clock", "timezone", "timedatectl", "zegar",
    "language", "jezyk", "keyboard", "klawiatura",
    "ustawienia", "settings",
    "pliki", "files", "snake", "szachy", "chess", "terminal",
    "blkid", "fs", "mkfs.jrk", "fsck.jrk", "mount", "umount",
    "zapisz", "touch", "mkdir", "rm", "brave", "przegladarka",
    "ps", "kill", "taskmgr", "devmgr", "urzadzenia", "menedzer-zadan",
    "python", "python3", "py", "window",
    "ssh", "sshd", "ssh-keygen", "ssh-copy-id",
    "aircrack-ng", "ettercap", "wifite", "mc", "archiwum", "tar", "zip", "unzip",
    "hashcat", "john", "crypto",
    "armash", "atom", "nano", "msedit", "bluetoothctl", "iw", "input",
    "grep", "wc", "head", "tail", "alias", "unalias",
    "history", "env", "printenv", "source", "exit",
    "installer", "instalator", "zainstaluj",
    "programy", "sklep", "store", "pip", "python-pip",
    "diskdirector", "acronis", "exeinfo", "wine", "przyklad-exe",
    "win32", "dos", "dosbox-stub", "przyklad-win32",
    "remmina", "putty", "usb-modeswitch", "usbmodeswitch",
    "macchanger", "adb",
    "sound", "alsamixer", "aplay", "speaker-test", "startup-sound",
    "shutdown-sound",
    "hardware", "sprzet", "lshw", "mikser", "dzwiek",
    "libs", "sha256sum", "md5sum", "vt", "virustotal-cli", "cython", "c2py",
    "usermode", "elf", "browser", "silnik",
    "appclass", "klasyfikacja", "languages", "jezyki",
    "crosslib", "xlib", "gcloud", "gsutil", "bq", "repo", "git-repo", "git",
    "rustc", "cargo", "kotlin", "kotlinc", "ruby",
    "javascript", "js", "node", "nodejs", "java", "javac", "html",
    "busybox", "uname", "gemini", "grok", "Muse", "chatgpt", "pendrive",
    "protonmail", "proton",
    "gimp", "vlc", "gom", "gom-audio", "gomaudio", "codecs", "kodeki",
    "rufus", "armanirufus", "kod", "code",
    "halt", "shutdown", "reboot",
};
#define NBIN (int)(sizeof(bin_programs) / sizeof(bin_programs[0]))

static char path_env[64] = "/bin:/usr/bin";

static int in_bin(const char *name) {
    for (int i = 0; i < NBIN; i++)
        if (streq(bin_programs[i], name)) return 1;
    return 0;
}
/* Katalog programu: "/bin", "/usr/bin" (pakiet getit) albo 0. */
static const char *program_dir(const char *name) {
    if (in_bin(name)) return "/bin";
    if (getit_is_installed_command(name)) return "/usr/bin";
    return 0;
}
static int path_contains(const char *dir) {
    int dl = slen(dir);
    const char *p = path_env;
    while (*p) {
        const char *colon = p;
        while (*colon && *colon != ':') colon++;
        if ((int)(colon - p) == dl) {
            int same = 1;
            for (int i = 0; i < dl; i++)
                if (p[i] != dir[i]) same = 0;
            if (same) return 1;
        }
        p = *colon ? colon + 1 : colon;
    }
    return 0;
}

static int contains(const char *s, const char *sub) {
    int sl = slen(sub);
    for (int i = 0; s[i]; i++) {
        int same = 1;
        for (int k = 0; k < sl; k++)
            if (s[i + k] != sub[k]) same = 0;
        if (same) return 1;
    }
    return 0;
}
/* Bezposrednie uruchomienie pliku .exe z potwierdzeniem. */
static int ends_with_exe_install(const char *line) {
    if (starts(line, "sudo ")) return 0;  /* sudo obsluguje bramka */
    int n = slen(line);
    const char *tok = ".exe INSTALUJ";
    int tl = slen(tok);
    if (n <= tl) return 0;
    for (int i = 0; i < tl; i++) {
        char a = line[n - tl + i];
        if (a >= 'A' && a <= 'Z' && i < 4) a += 32;
        if (a != tok[i]) return 0;
    }
    return 1;
}

/* ---------- bramka uprawnien (root/sudo/agent-admin) ---------- */
static int is_admin_command(const char *line) {
    if (streq(line, "halt") || streq(line, "shutdown") ||
        streq(line, "reboot")) return 1;
    if (starts(line, "security lockdown")) return 1;
    if (starts(line, "setenforce") || starts(line, "chcon") ||
        starts(line, "restorecon") || starts(line, "setsebool") ||
        starts(line, "selinux config") ||
        starts(line, "selinux relabel")) return 1;
    if (starts(line, "security auto-update on") ||
        starts(line, "security auto-update off")) return 1;
    if (starts(line, "update apply") ||
        starts(line, "update auto on") ||
        starts(line, "update auto off")) return 1;
    if (starts(line, "agents enable") ||
        starts(line, "agents disable") ||
        starts(line, "agents revoke") ||
        starts(line, "agents add") ||
        starts(line, "agents remove") ||
        starts(line, "agents delete") ||
        starts(line, "agents usun") ||
        starts(line, "agents perm") ||
        starts(line, "agents gui plus") ||
        starts(line, "agents gui minus") ||
        starts(line, "agents gui perm-") ||
        starts(line, "agents gui toggle") ||
        starts(line, "agents provider ") ||
        starts(line, "agents apikey") ||
        starts(line, "agents ssh regen") ||
        (starts(line, "agents grant ") &&
         !starts(line, "agents grant list") &&
         !starts(line, "agents grant show") &&
         !starts(line, "agents grant status")) ||
        starts(line, "agentos mode ") ||
        starts(line, "agentctl mode ") ||
        streq(line, "agentos learn reset") ||
        streq(line, "agentctl learn reset") ||
        starts(line, "agents exec")) return 1;
    if (starts(line, "mkfs.jrk") || starts(line, "mount ") ||
        starts(line, "umount")) return 1;
    if (starts(line, "kill ") || starts(line, "taskmgr kill") ||
        starts(line, "busybox kill") ||
        starts(line, "devmgr disable") || starts(line, "devmgr enable") ||
        starts(line, "devmgr inf ") || starts(line, "devmgr rescan") ||
        starts(line, "net transport http") || starts(line, "net transport https") ||
        starts(line, "net transport tor") ||
        starts(line, "tornet proxy ") ||
        starts(line, "tor proxy ") ||
        starts(line, "tor start") || starts(line, "tor stop") ||
        starts(line, "tor restart") ||
        starts(line, "tor upstream ") ||
        starts(line, "tordaemon start") ||
        starts(line, "tordaemon stop") ||
        starts(line, "tordaemon restart") ||
        starts(line, "tordaemon upstream ")) return 1;
    if (starts(line, "pendrive install") ||
        starts(line, "pendrive instaluj")) return 1;
    if (starts(line, "rufus write") || starts(line, "rufus start") ||
        starts(line, "rufus zapisz") ||
        starts(line, "armanirufus write") ||
        starts(line, "armanirufus start") ||
        starts(line, "armanirufus zapisz")) return 1;
    if (starts(line, "timezone set") ||
        starts(line, "timezone set-timezone") ||
        starts(line, "clock set") ||
        starts(line, "clock set-timezone") ||
        starts(line, "clock timezone ") ||
        starts(line, "timedatectl set-timezone") ||
        starts(line, "timedatectl set ") ||
        starts(line, "zegar set")) return 1;
    if (starts(line, "language set") ||
        starts(line, "jezyk set") ||
        starts(line, "keyboard set") ||
        starts(line, "klawiatura set") ||
        starts(line, "ustawienia jezyk ") ||
        starts(line, "ustawienia keyboard ") ||
        starts(line, "settings language ") ||
        starts(line, "settings keyboard ")) return 1;
    if (starts(line, "useradd ") || starts(line, "userdel ") ||
        starts(line, "persist save") || starts(line, "persist load") ||
        starts(line, "trwalosc save") || starts(line, "trwalosc load"))
        return 1;
    if (starts(line, "installer run") ||
        starts(line, "instalator run")) return 1;
    /* instalacja .exe: sudo + potwierdzenie INSTALUJ */
    if (starts(line, "installer exe ") ||
        starts(line, "instalator exe ")) return 1;
    if (starts(line, "wine ") && contains(line, " INSTALUJ"))
        return 1;
    if (ends_with_exe_install(line)) return 1;
    if (starts(line, "sshd start") || starts(line, "sshd stop"))
        return 1;
    /* macchanger: zmiana/przywrocenie MAC tylko root/sudo */
    if (starts(line, "macchanger -r") ||
        starts(line, "macchanger --random") ||
        starts(line, "macchanger -m") ||
        starts(line, "macchanger --mac") ||
        starts(line, "macchanger -p") ||
        starts(line, "macchanger --permanent"))
        return 1;
    if (starts(line, "usb-modeswitch switch") ||
        starts(line, "usbmodeswitch switch"))
        return 1;
    if (starts(line, "crypto lock") || starts(line, "crypto unlock") ||
        starts(line, "crypto passwd"))
        return 1;
    if (starts(line, "getit install") ||
        starts(line, "getit remove") ||
        starts(line, "getit upgrade") ||
        starts(line, "getit sources add") ||
        starts(line, "getit sources remove")) return 1;
    if (starts(line, "apt install") ||
        starts(line, "apt remove") ||
        starts(line, "apt upgrade") ||
        starts(line, "apt sources add") ||
        starts(line, "apt sources remove")) return 1;
    if (starts(line, "dpkg -i") || starts(line, "dpkg --install") ||
        starts(line, "dpkg -r") || starts(line, "dpkg --remove"))
        return 1;
    /* Disk Director (5.9): op/apply tylko root/sudo, wszystkie
       aliasy (tez dyski); odczyt (list/properties/check/plan)
       bez sudo, undo planu bez sudo. */
    if (starts(line, "disks op") || starts(line, "disks apply") ||
        starts(line, "dyski op") || starts(line, "dyski apply") ||
        starts(line, "diskdirector op") ||
        starts(line, "diskdirector apply") ||
        starts(line, "acronis op") || starts(line, "acronis apply"))
        return 1;
    return 0;
}

int users_authorize(const char *line) {
    /* Rozwiazywanie przez PATH: znany program spoza PATH nie dziala
       (wbudowane help/echo dzialaja zawsze, jak builtin w bash). */
    char word[32];
    first_word(line, word, sizeof(word));
    /* help/echo/export to builtiny shella (jak w bash) - dzialaja
       zawsze, inaczej nie daloby sie przywrocic PATH. */
    if (!streq(word, "help") && !streq(word, "echo") &&
        !streq(word, "export") && !starts(line, "@agent")) {
        const char *dir = program_dir(word);
        if (dir && !path_contains(dir)) {
            kputs(word);
            kputs(": nie znaleziono w PATH (");
            kputs(path_env);
            kputs(") - przywroc: export PATH=/bin:/usr/bin\n");
            return 0;
        }
    }
    if (!is_admin_command(line)) return 1;
    if (users_is_root()) return 1;
    kputs("Odmowa: '");
    kputs(line);
    kputs("' wymaga root. Jestes ");
    kputs(accounts[current_user].name);
    kputs(" - uzyj: sudo ");
    kputs(line);
    kputs("\n");
    security_event("uprawnienia: odmowa komendy admin dla armani "
                   "(wymaga sudo/root)");
    return 0;
}

/* ---------- czytanie hasla z serialu (bez echa) ---------- */
static void read_password(const char *prompt, char *buf, int max) {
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
static int check_password(struct account *acc, const char *what) {
    char pass[64];
    char prompt[64];
    scpy(prompt, "[sudo] haslo dla ", sizeof(prompt));
    int n = slen(prompt);
    scpy(prompt + n, acc->name, (int)sizeof(prompt) - n);
    n = slen(prompt);
    scpy(prompt + n, ": ", (int)sizeof(prompt) - n);
    if (what) scpy(prompt, what, sizeof(prompt));
    read_password(prompt, pass, sizeof(pass));
    int ok = pass_hash_of(acc->name, pass) == acc->pass_hash;
    for (int i = 0; pass[i]; i++) pass[i] = 0;
    return ok;
}

/* ---------- komendy ---------- */
int users_in_bin(const char *name) { return in_bin(name); }
int users_each_bin(void (*cb)(const char *name)) {
    for (int i = 0; i < NBIN; i++) cb(bin_programs[i]);
    return NBIN;
}

static int cmd_which(const char *name) {
    if (!*name) { kputs("uzycie: which <program>\n"); return 1; }
    const char *dir = program_dir(name);
    if (dir) {
        kputs(dir); kputs("/"); kputs(name); kputs("\n");
        if (!path_contains(dir)) {
            kputs("(uwaga: "); kputs(dir);
            kputs(" nie ma w PATH, program nie zadziala)\n");
        }
    } else {
        kputs(name);
        kputs(": nie znaleziono w PATH ("); kputs(path_env); kputs(")\n");
        kputs("pakiet getit? sudo getit install "); kputs(name);
        kputs(" (lista: getit list)\n");
    }
    return 1;
}

static int cmd_su(const char *arg) {
    if (agent_ctx) {
        kputs("su: tylko czlowiek w shellu (agent AI nie przejmuje konta)\n");
        security_event("su: odmowa dla agenta AI");
        return 1;
    }
    const char *target = *arg ? arg : "root";
    if (streq(target, "-")) target = "root";
    struct account *acc = find_account(target);
    if (!acc) {
        kputs("su: brak uzytkownika '"); kputs(target);
        kputs("' (konta: cat /etc/passwd)\n");
        return 1;
    }
    if (acc->kind == ACCOUNT_AGENT) {
        kputs("su: "); kputs(acc->name);
        kputs(" to konto agenta (typ agent), nie czlowieka - "
              "bez logowania interaktywnego; agent dziala przez "
              "agents exec "); kputs(acc->agent_name); kputs("\n");
        security_event("su: odmowa przejscia na konto agenta");
        return 1;
    }
    if (acc == &accounts[current_user]) {
        kputs("su: juz jestes "); kputs(acc->name); kputs("\n");
        return 1;
    }
    /* root przechodzi bez hasla, jak w Unix */
    if (accounts[current_user].uid != 0) {
        char prompt[64];
        scpy(prompt, "Haslo dla ", sizeof(prompt));
        int n = slen(prompt);
        scpy(prompt + n, acc->name, (int)sizeof(prompt) - n);
        n = slen(prompt);
        scpy(prompt + n, ": ", (int)sizeof(prompt) - n);
        if (!check_password(acc, prompt)) {
            kputs("su: bledne haslo (uwierzytelnienie nieudane)\n");
            security_event("su: bledne haslo, odmowa");
            return 1;
        }
    }
    current_user = (int)(acc - accounts);
    kputs("su: jestes teraz ");
    kputs(acc->name);
    kputs(acc->uid == 0 ? " (superuser)\n" : "\n");
    security_event(acc->uid == 0 ? "su: przejscie na root"
                                 : "su: przejscie na armani");
    return 1;
}

static int cmd_sudo(const char *arg) {
    if (agent_ctx) {
        /* Wyjatek Disk Director (5.9): przyciski GUI wykonuja
           "sudo disks op/apply"; agent doszedl tu tylko przez
           bramke uprawnienia dyski (agent_api_gate), wiec
           wykonujemy sama komende dyskowa. Inne sudo agenta
           nadal odrzucane. */
        if (agent_admin_ctx &&
            (starts(arg, "disks op") || starts(arg, "disks apply") ||
             starts(arg, "dyski op") || starts(arg, "dyski apply") ||
             starts(arg, "diskdirector op") ||
             starts(arg, "diskdirector apply") ||
             starts(arg, "acronis op") ||
             starts(arg, "acronis apply"))) {
            security_event("sudo disks: agent z uprawnieniem dyski");
            return shell_execute(arg);
        }
        kputs("sudo: tylko czlowiek w shellu "
              "(agent-admin dziala jak sudo po wlaczeniu przez root)\n");
        security_event("sudo: odmowa dla agenta AI");
        return 1;
    }
    if (!*arg) {
        kputs("uzycie: sudo <komenda> | sudo -l\n");
        return 1;
    }
    if (streq(arg, "-l")) {
        kputs("sudoers (RAM): armani moze sudo, root moze wszystko;\n");
        kputs("konta agent-<nazwa> (typ agent): bez sudo i bez "
              "hasla; agent-admin dziala w ramach uprawnien agenta, "
              "nie jako czlowiek/root.\n");
        kputs("Jestes "); kputs(accounts[current_user].name);
        kputs(accounts[current_user].in_sudoers
                  ? " - masz prawo sudo.\n" : " - brak prawa sudo.\n");
        return 1;
    }
    if (!accounts[current_user].in_sudoers) {
        kputs("sudo: "); kputs(accounts[current_user].name);
        kputs(" nie ma prawa sudo (brak w sudoers)\n");
        security_event("sudo: odmowa, brak w sudoers");
        return 1;
    }
    if (accounts[current_user].uid != 0 && !check_password(
            &accounts[current_user], 0)) {
        kputs("sudo: bledne haslo (uwierzytelnienie nieudane)\n");
        security_event("sudo: bledne haslo, odmowa");
        return 1;
    }
    security_event("sudo: komenda wykonana jako root");
    sudo_elevated = 1;
    int ok = shell_execute(arg);
    sudo_elevated = 0;
    if (!ok) {
        kputs("sudo: nieznana komenda: "); kputs(arg); kputs("\n");
    }
    return 1;
}

static int cmd_passwd(const char *arg) {
    if (agent_ctx) {
        kputs("passwd: tylko czlowiek w shellu\n");
        security_event("passwd: odmowa dla agenta AI");
        return 1;
    }
    struct account *acc = *arg ? find_account(arg)
                               : &accounts[current_user];
    if (!acc) {
        kputs("passwd: brak uzytkownika '"); kputs(arg); kputs("'\n");
        return 1;
    }
    if (acc->kind == ACCOUNT_AGENT) {
        kputs("passwd: konto agenta nie ma hasla (zablokowane); "
              "klucz API: agents exec "); kputs(acc->agent_name);
        kputs(" agents api key generate\n");
        security_event("passwd: odmowa dla konta agenta");
        return 1;
    }
    if (acc != &accounts[current_user] &&
        accounts[current_user].uid != 0) {
        kputs("passwd: haslo innego konta zmienia tylko root\n");
        security_event("passwd: odmowa zmiany cudzego hasla");
        return 1;
    }
    if (accounts[current_user].uid != 0) {
        char prompt[64];
        scpy(prompt, "Obecne haslo dla ", sizeof(prompt));
        int n = slen(prompt);
        scpy(prompt + n, acc->name, (int)sizeof(prompt) - n);
        n = slen(prompt);
        scpy(prompt + n, ": ", (int)sizeof(prompt) - n);
        if (!check_password(acc, prompt)) {
            kputs("passwd: bledne obecne haslo\n");
            security_event("passwd: bledne obecne haslo");
            return 1;
        }
    }
    char p1[64], p2[64];
    read_password("Nowe haslo: ", p1, sizeof(p1));
    read_password("Powtorz nowe haslo: ", p2, sizeof(p2));
    if (!p1[0]) {
        kputs("passwd: puste haslo odrzucone\n");
        return 1;
    }
    if (!streq(p1, p2)) {
        kputs("passwd: hasla sie roznia, nie zmieniono\n");
        security_event("passwd: hasla sie roznia");
        return 1;
    }
    acc->pass_hash = pass_hash_of(acc->name, p1);
    for (int i = 0; p1[i]; i++) p1[i] = 0;
    for (int i = 0; p2[i]; i++) p2[i] = 0;
    kputs("passwd: haslo konta "); kputs(acc->name);
    kputs(persist_installed()
        ? " zmienione i zapisane na JRK (trwale po reboot)\n"
        : " zmienione (live: hash w RAM, po reboot wraca domyslne)\n");
    persist_save();
    security_event("passwd: haslo zmienione");
    return 1;
}

int users_handle(const char *line) {
    if (streq(line, "echo $PATH")) { kputs(path_env); kputs("\n"); return 1; }
    if (streq(line, "echo $USER")) {
        kputs(accounts[current_user].name); kputs("\n"); return 1;
    }
    if (streq(line, "echo $HOME")) {
        kputs(accounts[current_user].home); kputs("\n"); return 1;
    }
    if (starts(line, "export PATH=")) {
        scpy(path_env, line + 12, sizeof(path_env));
        kputs("PATH="); kputs(path_env); kputs("\n");
        return 1;
    }
    if (streq(line, "which")) return cmd_which("");
    if (starts(line, "which ")) return cmd_which(line + 6);
    if (streq(line, "whoami")) {
        kputs(accounts[current_user].name);
        if (sudo_elevated) kputs(" (sudo: root)");
        kputs("\n");
        return 1;
    }
    if (streq(line, "id")) {
        struct account *a = &accounts[current_user];
        kputs("uid="); putnum(a->uid);
        kputs("("); kputs(a->name); kputs(") gid="); putnum(a->uid);
        kputs("("); kputs(a->name); kputs(") home=");
        kputs(a->home);
        kputs(a->in_sudoers ? " sudoers=tak" : " sudoers=nie");
        kputs(a->kind == ACCOUNT_AGENT ? " typ=agent\n"
                                       : " typ=czlowiek\n");
        return 1;
    }
    if (streq(line, "su")) return cmd_su("");
    if (starts(line, "su ")) return cmd_su(line + 3);
    if (streq(line, "sudo")) return cmd_sudo("");
    if (starts(line, "sudo ")) return cmd_sudo(line + 5);
    if (streq(line, "passwd")) return cmd_passwd("");
    if (starts(line, "passwd ")) return cmd_passwd(line + 7);
    if (starts(line, "useradd ")) {
        /* sudo useradd <nazwa> [haslo] [sudo] - haslo bez echa,
           gdy nie podane; konto zapisywane na JRK (zainstalowany) */
        if (agent_ctx) {
            kputs("useradd: tylko czlowiek/root\n");
            security_event("useradd: odmowa dla agenta AI");
            return 1;
        }
        char name[32]; const char *rest =
            first_word(line + 8, name, sizeof(name));
        if (starts(name, "agent-")) {
            kputs("useradd: prefiks agent- jest zarezerwowany dla "
                  "kont agentow (typ agent), nie czlowieka\n");
            security_event("useradd: odmowa aliasu agent- dla czlowieka");
            return 1;
        }
        if (!name[0] || find_account(name)) {
            kputs("useradd: konto istnieje albo brak nazwy\n");
            return 1;
        }
        char pass[64]; int sudo = 0;
        if (*rest) {
            char w[64]; const char *r2 = first_word(rest, w, sizeof(w));
            if (streq(w, "sudo")) { sudo = 1; pass[0] = 0; }
            else {
                scpy(pass, w, sizeof(pass));
                if (streq(r2, "sudo")) sudo = 1;
            }
        } else pass[0] = 0;
        if (!pass[0]) read_password("Haslo nowego konta: ",
                                     pass, sizeof(pass));
        if (!pass[0] || !users_ensure(name, pass, sudo)) {
            kputs("useradd: nie utworzono (puste haslo / limit kont)\n");
            return 1;
        }
        for (int i = 0; pass[i]; i++) pass[i] = 0;
        kputs("useradd: utworzono konto "); kputs(name);
        kputs(sudo ? " (sudoers)\n" : "\n");
        security_event("useradd: nowe konto");
        persist_save();
        return 1;
    }
    if (starts(line, "userdel ")) {
        if (agent_ctx) {
            kputs("userdel: tylko czlowiek/root\n");
            return 1;
        }
        struct account *acc = find_account(line + 8);
        if (acc && acc->kind == ACCOUNT_AGENT) {
            kputs("userdel: konto agenta usuwa sie z agentem; "
                  "wylacz: sudo agents disable ");
            kputs(acc->agent_name); kputs("\n");
            return 1;
        }
        if (!acc || acc->uid == 0 ||
            acc == &accounts[current_user]) {
            kputs("userdel: nie mozna usunac (root/biezace/brak)\n");
            return 1;
        }
        kputs("userdel: usunieto konto "); kputs(acc->name); kputs("\n");
        acc->used = 0; acc->name[0] = 0; acc->pass_hash = 0;
        security_event("userdel: konto usuniete");
        persist_save();
        return 1;
    }
    return 0;
}

/* ---------- API dla SSH (ssh.c) ---------- */
int users_exists(const char *name) { return find_account(name) != 0; }
int users_verify_password(const char *name, const char *pass) {
    struct account *acc = find_account(name);
    if (acc && acc->kind == ACCOUNT_AGENT) return 0; /* brak hasla */
    if (!acc) return 0;
    return pass_hash_of(acc->name, pass) == acc->pass_hash;
}
void users_set_current(const char *name) {
    struct account *acc = find_account(name);
    if (acc) current_user = (int)(acc - accounts);
}
int users_agent_active(void) { return agent_ctx; }
