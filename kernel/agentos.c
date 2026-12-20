/* AgentOS: system zarzadzany przez agentow i samonauka do
   wszystkiego. Patrz agentos.h. Algorytmy sa celowo proste i
   deterministyczne (kernel bez FPU): UCB/epsilon-greedy wybiera
   zadanie, Q-learning aktualizuje wartosc dziedziny po nagrodzie,
   EMA sledzi skutecznosc, a Elo porownuje agentow.
   ROBIN 8.1: samonauka obejmuje 24 dziedziny calego systemu, a
   nie tylko szachy/Snake - kazda komenda agenta (sukces, odmowa
   uprawnien, nieznana komenda) jest klasyfikowana i uczy profil.
   Szachy maja dodatkowo osobne wagi TD w chess.c.
   ROBIN 8.4: agenci tworza skrypty i programy we wszystkich
   jezykach (agentos code: rejestr jezykow, create przez kod write,
   compile/run przez komendy jezykow - zawsze agent_api_run, czyli
   uprawnienia kod/jezyki, SELinux, audyt i samonauka) oraz ucza
   innych agentow na bledach: kazdy blad/odmowa agenta trafia do
   wspolnego rejestru lekcji, obniza Q pozostalych agentow w tej
   dziedzinie i ostrzega przed powtorzeniem tej samej komendy.
   ROBIN 8.5: agenci pozostaja wbudowani w kernel (rejestr
   kernel/agents.c + AgentOS) i jednoczesnie sa uzytkownikami
   agent-<nazwa> - jedna tozsamosc, dwa widoki (agentos identity).
   Agent, ktory juz cos zrobil (sukces w dziedzinie), uczy z
   doswiadczenia tych, ktorzy jeszcze tego nie robili (proby=0):
   wspolny rejestr doswiadczenia, Q nowicjuszy +10 (bez falszowania
   prob/sukcesow), wskazowka mentora przed pierwsza proba
   (agentos learn experience|share).
   ROBIN 7.9: agenci probuja ulepszac system przy jak najmniejszych
   zasobach (agentos optimize, tryb eco: batch zapisow nauki na JRK
   zamiast zapisu co tick, maly bufor wyniku) i graja w Snake
   (agentos snake, auto-gra BFS/zachlanna ze snake.c). */
#include "agentos.h"
#include "agents.h"
#include "agentlib.h"
#include "armash.h"
#include "fs.h"
#include "security.h"
#include "snake.h"
#include "drivers.h"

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
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void scat(char *dst, const char *src, int max) {
    int n = slen(dst);
    scpy(dst + n, src, max - n);
}
static void putnum(int v) {
    char tmp[16], out[16];
    int n = 0, i = 0;
    if (v < 0) { kputs("-"); v = -v; }
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) out[i++] = tmp[--n];
    out[i] = 0;
    kputs(out);
}
static void numcat(char *dst, int v, int max) {
    char tmp[16], out[16];
    int n = 0, i = 0;
    if (v < 0) { scat(dst, "-", max); v = -v; }
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) out[i++] = tmp[--n];
    out[i] = 0;
    scat(dst, out, max);
}
static const char *next_word(const char *s, char *buf, int max) {
    while (*s == ' ') s++;
    int n = 0;
    while (s[n] && s[n] != ' ' && n < max - 1) { buf[n] = s[n]; n++; }
    buf[n] = 0;
    s += n;
    while (*s == ' ') s++;
    return s;
}
static int parse_num(const char *s, int fallback) {
    int v = 0, any = 0;
    while (*s == ' ') s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s++ - '0');
        any = 1;
        if (v > 100000) break;
    }
    return any ? v : fallback;
}
static int clampi(int v, int lo, int hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

/* ================= dziedziny samonauki i kolejka =================
   24 dziedziny calego systemu (8.1). Pierwszych osiem zachowuje
   kolejnosc sprzed 8.1, zeby stary zapis nauki (format 1) dalo
   sie zmigrowac. Kazda dziedzina ma bezpieczna, reprezentatywna
   komende kolejki (status/lista/test), a klasyfikator ponizej
   przypisuje do dziedzin takze dowolne inne komendy agentow. */
#define NTASKS 24
struct task_def {
    const char *id;
    const char *goal;
    const char *cmd;
    const char *perm;
};
static const struct task_def tasks[NTASKS] = {
    { "zdrowie", "stan systemu i srodowiska", "info", "odczyt" },
    { "bezpieczenstwo", "zabezpieczenia i audyt",
      "security status", "security" },
    { "agenci", "dostep i uprawnienia agentow",
      "agents access", "odczyt" },
    { "jezyki", "jezyki programowania userspace",
      "languages list", "odczyt" },
    { "biblioteki", "biblioteki cross-jezykowe",
      "crosslib list", "odczyt" },
    { "cloud", "Google Cloud CLI", "gcloud info", "odczyt" },
    { "git", "repozytorium git", "git status", "odczyt" },
    { "szachy", "szachy agent-agent i wagi TD",
      "szachy nauka", "programy" },
    { "snake", "Snake agentow", "snake test", "programy" },
    { "zasoby", "zasoby i ulepszanie eco", "monitor", "odczyt" },
    { "siec", "siec, DNS, DHCP, NTP i transport",
      "net status", "odczyt" },
    { "pliki", "pliki, archiwa i system plikow JRK",
      "pliki list", "odczyt" },
    { "dyski", "dyski, partycje, boot i instalacja",
      "blkid", "odczyt" },
    { "pakiety", "pakiety getit/apt/pip i programy",
      "getit list", "odczyt" },
    { "gui", "pulpit, okna i aplikacje GUI",
      "gui status", "odczyt" },
    { "multimedia", "audio, wideo, grafika i kodeki",
      "codecs list", "odczyt" },
    { "przegladarka", "Brave i silnik HTML/CSS/JS",
      "brave engine status", "odczyt" },
    { "komunikacja", "poczta, czat i zdalny dostep",
      "protonmail status", "programy" },
    { "kodowanie", "edytory, kod i kompilacja",
      "python -c print(6*7)", "kod" },
    { "dane", "dane, bazy, JSON i kopie zapasowe",
      "appclass list", "odczyt" },
    { "urzadzenia", "sprzet, sterowniki i urzadzenia",
      "hardware", "odczyt" },
    { "wirtualizacja", "VM, userspace ELF, Wine i sandbox",
      "vm", "odczyt" },
    { "llm", "modele LLM agentow (Ollama/API)",
      "agentos llm", "odczyt" },
    { "system", "kernel, konta, czas i administracja",
      "uname -a", "odczyt" },
};
static int task_index(const char *id) {
    for (int i = 0; i < NTASKS; i++)
        if (streq(tasks[i].id, id)) return i;
    if (streq(id, "health")) return 0;
    if (streq(id, "security")) return 1;
    if (streq(id, "agents")) return 2;
    if (streq(id, "languages")) return 3;
    if (streq(id, "libs") || streq(id, "libraries")) return 4;
    if (streq(id, "gcloud")) return 5;
    if (streq(id, "chess")) return 7;
    if (streq(id, "resources") || streq(id, "eco")) return 9;
    if (streq(id, "network") || streq(id, "net")) return 10;
    if (streq(id, "files")) return 11;
    if (streq(id, "disks")) return 12;
    if (streq(id, "packages")) return 13;
    if (streq(id, "browser") || streq(id, "web")) return 15 + 1;
    if (streq(id, "mail") || streq(id, "communication")) return 17;
    if (streq(id, "coding") || streq(id, "code")) return 18;
    if (streq(id, "data")) return 19;
    if (streq(id, "devices") || streq(id, "hardware")) return 20;
    if (streq(id, "virtualization") || streq(id, "vm")) return 21;
    if (streq(id, "models") || streq(id, "ai")) return 22;
    return -1;
}
/* Czy komenda zaczyna sie od prefiksu jako cale slowo/fraza. */
static int cmd_is(const char *cmd, const char *prefix) {
    if (!starts(cmd, prefix)) return 0;
    char c = cmd[slen(prefix)];
    return c == 0 || c == ' ' || c == '-' || c == '/' || c == '.';
}
static int cmd_any(const char *cmd, const char *const *prefixes) {
    for (int i = 0; prefixes[i]; i++)
        if (cmd_is(cmd, prefixes[i])) return 1;
    return 0;
}
/* Klasyfikator samonauki do wszystkiego: dowolna komenda agenta
   trafia do jednej z 24 dziedzin; nieznane do dziedziny system,
   wiec zadne dzialanie agenta nie wypada z nauki. */
static int classify_command(const char *cmd) {
    while (*cmd == ' ') cmd++;
    if (starts(cmd, "sudo ")) cmd += 5;
    static const char *const chess[] = { "szachy", "chess", 0 };
    static const char *const snake[] = { "snake", 0 };
    static const char *const llm[] = {
        "agentos llm", "agentctl llm", "agentos modele",
        "agents ask", "agents provider", "agents providers",
        "agents endpoint", "agents apikey", "llm", "ollama",
        "gemini", "grok", "claude", "chatgpt", "openai", 0 };
    static const char *const cloud[] = {
        "gcloud", "gsutil", "bq", "cloud", 0 };
    static const char *const git[] = { "git", "repo", "git-repo", 0 };
    static const char *const security[] = {
        "security", "selinux", "sestatus", "getenforce",
        "setenforce", "chcon", "restorecon", "getsebool",
        "setsebool", "semanage", "ausearch", "matchpathcon",
        "firewall", "crypto", "sshd", "ssh", "lockdown",
        "passwd", "virustotal", 0 };
    static const char *const agents[] = {
        "agents", "agentos", "agentctl", "agentlib", "agent", 0 };
    static const char *const languages[] = {
        "languages", "jezyki", "rustc", "cargo", "kotlin",
        "ruby", "node", "nodejs", "java", "javascript", "js",
        "html", "cython", "c2py", 0 };
    static const char *const libs[] = {
        "crosslib", "xlib", "libs", "lib", "biblioteki", 0 };
    static const char *const resources[] = {
        "monitor", "top", "taskmgr", "optimize", "ulepsz", "eco",
        "zasoby", "ps", "free", "df", 0 };
    static const char *const network[] = {
        "net", "ip", "ifconfig", "iwconfig", "nmcli", "ping",
        "dns", "dhcp", "ntp", "route", "ss", "netstat", "wifi",
        "ethernet", "tor", "tordaemon", "tornet", "curl", "wget",
        "http", "https", "macchanger", 0 };
    static const char *const files[] = {
        "ls", "cat", "tree", "pwd", "pliki", "files", "fs",
        "mount", "cp", "mv", "rm", "mkdir", "touch", "zip",
        "unzip", "tar", "archiwa", "mc", "midnight", "find",
        "grep", "chmod", "chown", 0 };
    static const char *const disks[] = {
        "dyski", "disk", "disks", "blkid", "gparted", "rufus",
        "installer", "instaluj", "hood", "boot", "partition",
        "partycje", "testdisk", "fdisk", "mkfs", 0 };
    static const char *const packages[] = {
        "getit", "apt", "aptitude", "pip", "python-pip",
        "pakiety", "programy", "sklep", "store", "appclass",
        "klasyfikacja", "update", 0 };
    static const char *const gui[] = {
        "gui", "desktop", "window", "taskbar", "menu", "start",
        "logo", "theme", "pulpit", "okna", 0 };
    static const char *const media[] = {
        "vlc", "gom", "gom-audio", "gomaudio", "codecs", "kodeki",
        "gimp", "media", "audio", "video", "music", "muzyka",
        "photo", "zdjecia", "image", "dzwiek", 0 };
    static const char *const browser[] = {
        "brave", "browser", "silnik", "web", 0 };
    static const char *const comm[] = {
        "protonmail", "proton", "mail", "poczta", "komunikator",
        "message", "wiadomosci", "chat", "remmina", "putty",
        "signal", "telegram", "whatsapp", 0 };
    static const char *const coding[] = {
        "python", "python3", "editor", "atom", "nano", "msedit",
        "micro", "code", "kod", "gcc", "clang", "make",
        "compiler", "kompilator", 0 };
    static const char *const data[] = {
        "sqlite", "database", "baza", "dane", "data", "json",
        "csv", "backup", "kopia", "sha256sum", "md5sum", 0 };
    static const char *const devices[] = {
        "hardware", "sprzet", "devmgr", "lspci", "lsusb",
        "lscpu", "lsmod", "drivers", "sterowniki", "usb",
        "bluetooth", "printer", "drukarka", "urzadzenia",
        "amd-info", "amd64", "platform", "platforms", 0 };
    static const char *const virt[] = {
        "vm", "sandbox", "usermode", "elf", "qemu", "docker",
        "container", "kontener", "wine", 0 };
    static const char *const health[] = {
        "info", "uptime", "date", "clock", "health", "zdrowie",
        "dmesg", 0 };
    if (cmd_any(cmd, chess)) return 7;
    if (cmd_any(cmd, snake)) return 8;
    if (cmd_any(cmd, llm)) return 22;
    if (cmd_any(cmd, cloud)) return 5;
    if (cmd_any(cmd, git)) return 6;
    if (cmd_any(cmd, security)) return 1;
    if (cmd_any(cmd, agents)) return 2;
    if (cmd_any(cmd, languages)) return 3;
    if (cmd_any(cmd, libs)) return 4;
    if (cmd_any(cmd, resources)) return 9;
    if (cmd_any(cmd, network)) return 10;
    if (cmd_any(cmd, files)) return 11;
    if (cmd_any(cmd, disks)) return 12;
    if (cmd_any(cmd, packages)) return 13;
    if (cmd_any(cmd, gui)) return 14;
    if (cmd_any(cmd, media)) return 15;
    if (cmd_any(cmd, browser)) return 16;
    if (cmd_any(cmd, comm)) return 17;
    if (cmd_any(cmd, coding)) return 18;
    if (cmd_any(cmd, data)) return 19;
    if (cmd_any(cmd, devices)) return 20;
    if (cmd_any(cmd, virt)) return 21;
    if (cmd_any(cmd, health)) return 0;
    return 23;                  /* system: wszystko pozostale */
}
/* Komendy sterujace nauka/kolejka nie ucza same siebie: ucza
   zadania wykonywane w ich srodku (bez podwojnego liczenia). */
static int learn_control_command(const char *cmd) {
    while (*cmd == ' ') cmd++;
    if (starts(cmd, "sudo ")) cmd += 5;
    static const char *const control[] = {
        "agentos learn", "agentctl learn", "agentos nauka",
        "agentctl nauka", "agentos tick", "agentctl tick",
        "agentos run", "agentctl run", "agentos optimize",
        "agentctl optimize", "agentos ulepsz", "agentos eco",
        "agentos zasoby", "agentos snake", "agentctl snake",
        "agentos chess", "agentctl chess", "agentos szachy",
        "agentos mode", "agentctl mode", "agentos test",
        "agentos code", "agentctl code", "agentos skrypt",
        "agentctl skrypt",
        "szachy auto", "szachy turniej", "chess auto",
        "chess turniej",
        "agentctl test", 0 };
    return cmd_any(cmd, control);
}

/* ================= profile samonauki agentow ================= */
#define MAX_PROFILES 16
struct learn_profile {
    char name[24];
    int used;
    int episodes, successes, failures;
    int ema1000;                 /* skutecznosc EMA x1000 */
    int elo;
    int q1000[NTASKS];           /* Q-learning x1000 */
    int tries[NTASKS];
    int wins[NTASKS];
    int last_task;
    int last_reward;
    int snake_games, snake_best, snake_total;  /* RAM, 7.9 */
};
static struct learn_profile profiles[MAX_PROFILES];
static int mode_agent_managed = 2;  /* 0 manual, 1 supervised, 2 agent */
static int tick_count;
static int next_agent_cursor;
static int learn_loaded;
static int learn_dirty_ram;
static int eco_mode = 1;        /* 7.9: jak najmniej zasobow */
static int save_deferred;       /* batch zapisow JRK w eco */
static int saves_avoided;       /* ile zapisow oszczedzil batch */
static int optimize_rounds;
static int snake_tournaments;
static int learn_pending;       /* obserwacje czekajace na zapis JRK */

static const char *mode_name(void) {
    return mode_agent_managed == 2 ? "agent-managed" :
           mode_agent_managed == 1 ? "supervised" : "manual";
}
static void profile_defaults(struct learn_profile *p, const char *name) {
    scpy(p->name, name, sizeof(p->name));
    p->used = 1;
    p->episodes = p->successes = p->failures = 0;
    p->ema1000 = 500;
    unsigned h = 0;
    for (int i = 0; name[i]; i++) h = h * 33 + (unsigned char)name[i];
    p->elo = 1180 + (int)(h % 41);       /* lekki rozrzut startowy */
    for (int i = 0; i < NTASKS; i++) {
        p->q1000[i] = 450 + (int)((h >> (i % 8)) % 101);
        p->tries[i] = p->wins[i] = 0;
    }
    p->last_task = -1;
    p->last_reward = 0;
    p->snake_games = p->snake_best = p->snake_total = 0;
}
static struct learn_profile *profile_for(const char *name) {
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used && streq(profiles[i].name, name))
            return &profiles[i];
    for (int i = 0; i < MAX_PROFILES; i++)
        if (!profiles[i].used) {
            profile_defaults(&profiles[i], name);
            return &profiles[i];
        }
    return 0;
}
static void profiles_sync(void) {
    char names[MAX_PROFILES][24];
    int n = agents_chess_list(names, MAX_PROFILES);
    for (int i = 0; i < n; i++) profile_for(names[i]);
}
static int profile_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) n++;
    return n;
}
static int enabled_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        int enabled = 0, can = 0;
        if (profiles[i].used &&
            agents_chess_info(profiles[i].name, &enabled, &can) &&
            enabled && can)
            n++;
    }
    return n;
}

/* Zapis/odczyt nauki na JRK. Format tekstowy, bez sekretow:
   format 2 tasks 24
   mode tick
   agent episodes successes failures ema elo last_task last_reward
         q0 tries0 wins0 ... q23 tries23 wins23
   Format 1 (sprzed 8.1, bez linii format, 8 dziedzin) jest
   migrowany przy odczycie: pierwsze osiem dziedzin zachowuje
   wartosci, nowe startuja z wartosci poczatkowych profilu. */
static int learn_save_now(void) {
    if (!fs_jrk_mounted()) return 0;
    static char buf[16384];
    buf[0] = 0;
    scat(buf, "# ArmaniOS AgentOS: samonauka agentow do wszystkiego\n",
         sizeof(buf));
    scat(buf, "format 2 tasks ", sizeof(buf));
    numcat(buf, NTASKS, sizeof(buf));
    scat(buf, "\n", sizeof(buf));
    scat(buf, "mode ", sizeof(buf));
    numcat(buf, mode_agent_managed, sizeof(buf));
    scat(buf, " ", sizeof(buf));
    numcat(buf, tick_count, sizeof(buf));
    scat(buf, "\n", sizeof(buf));
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        scat(buf, p->name, sizeof(buf));
        int head[7] = { p->episodes, p->successes, p->failures,
                        p->ema1000, p->elo, p->last_task,
                        p->last_reward };
        for (int k = 0; k < 7; k++) {
            scat(buf, " ", sizeof(buf));
            numcat(buf, head[k], sizeof(buf));
        }
        for (int t = 0; t < NTASKS; t++) {
            scat(buf, " ", sizeof(buf));
            numcat(buf, p->q1000[t], sizeof(buf));
            scat(buf, " ", sizeof(buf));
            numcat(buf, p->tries[t], sizeof(buf));
            scat(buf, " ", sizeof(buf));
            numcat(buf, p->wins[t], sizeof(buf));
        }
        scat(buf, "\n", sizeof(buf));
    }
    return fs_jrk_write("/mnt/jrk/agentos-nauka.txt", buf) >= 0;
}
/* Eco: w serii tickow zapisujemy nauke raz na koncu, nie co tick
   (mniej zapisow JRK/flash). Poza seria zapis jak dotad. */
static int learn_save(void) {
    if (eco_mode && save_deferred > 0) { saves_avoided++; return 1; }
    learn_pending = 0;
    return learn_save_now();
}
static int read_int(const char **sp, int *out) {
    char w[20];
    *sp = next_word(*sp, w, sizeof(w));
    if (!w[0]) return 0;
    int neg = w[0] == '-';
    int v = parse_num(w + (neg ? 1 : 0), -1);
    if (v < 0) return 0;
    *out = neg ? -v : v;
    return 1;
}
static void learn_maybe_load(void) {
    profiles_sync();
    if (learn_loaded) return;
    learn_loaded = 1;
    if (learn_dirty_ram) return;   /* nie nadpisuj nauki z RAM */
    static char buf[16384];
    int n = fs_jrk_read("/mnt/jrk/agentos-nauka.txt", buf, sizeof(buf));
    if (n <= 0) return;
    int file_tasks = 8;            /* format 1: osiem dziedzin */
    const char *s = buf;
    while (*s) {
        /* jedna linia = jeden rekord (migracja formatu 1) */
        char line[1024];
        int li = 0;
        while (*s && *s != '\n' && li < (int)sizeof(line) - 1)
            line[li++] = *s++;
        line[li] = 0;
        if (*s == '\n') s++;
        const char *q = line;
        while (*q == ' ' || *q == '\r') q++;
        if (!*q || *q == '#') continue;
        char name[24];
        q = next_word(q, name, sizeof(name));
        if (streq(name, "format")) {
            int version = 1, tasks_n = 8;
            char word[16];
            if (read_int(&q, &version)) {
                q = next_word(q, word, sizeof(word));
                if (streq(word, "tasks") && read_int(&q, &tasks_n))
                    file_tasks = clampi(tasks_n, 1, 64);
            }
            continue;
        }
        if (streq(name, "mode")) {
            int m = 2, t = 0;
            if (read_int(&q, &m) && read_int(&q, &t)) {
                mode_agent_managed = clampi(m, 0, 2);
                tick_count = t < 0 ? 0 : t;
            }
            continue;
        }
        struct learn_profile *p = profile_for(name);
        if (!p) continue;
        int vals[7], ok = 1;
        for (int i = 0; i < 7; i++)
            if (!read_int(&q, &vals[i])) { ok = 0; break; }
        if (!ok) continue;
        p->episodes = vals[0]; p->successes = vals[1];
        p->failures = vals[2]; p->ema1000 = clampi(vals[3], 0, 1000);
        p->elo = clampi(vals[4], 400, 2800);
        p->last_task = vals[5] >= 0 && vals[5] < NTASKS ? vals[5] : -1;
        p->last_reward = clampi(vals[6], -1, 1);
        for (int t = 0; t < file_tasks; t++) {
            int qv = 0, tries = 0, wins = 0;
            if (!read_int(&q, &qv) || !read_int(&q, &tries) ||
                !read_int(&q, &wins))
                break;
            if (t < NTASKS) {
                p->q1000[t] = clampi(qv, -1000, 1000);
                p->tries[t] = tries < 0 ? 0 : tries;
                p->wins[t] = wins < 0 ? 0 : wins;
            }
        }
    }
}

/* Wybor zadania: najpierw nieprobowane (eksploracja), potem
   UCB-podobny bonus za rzadkie zadania; co piaty epizod
   epsilon-greedy wybiera najrzadziej probowane zadanie. */
static int choose_task(struct learn_profile *p) {
    for (int i = 0; i < NTASKS; i++)
        if (!p->tries[i]) return i;
    if (p->episodes % 5 == 4) {
        int best = 0;
        for (int i = 1; i < NTASKS; i++)
            if (p->tries[i] < p->tries[best]) best = i;
        return best;
    }
    int best = 0, best_score = -100000;
    for (int i = 0; i < NTASKS; i++) {
        int bonus = 240 / (1 + p->tries[i]);
        int score = p->q1000[i] + bonus;
        if (score > best_score) { best_score = score; best = i; }
    }
    return best;
}
static int best_task(struct learn_profile *p) {
    int best = 0;
    for (int i = 1; i < NTASKS; i++)
        if (p->q1000[i] > p->q1000[best]) best = i;
    return best;
}
/* Q-learning/TD: Q += alpha * (nagroda - Q), alpha maleje
   z liczba prob; EMA i Elo aktualizowane rownolegle.
   result: +1 sukces, 0 remis/czesciowy, -1 blad/odmowa. */
static void learn_reward_value(struct learn_profile *p, int task,
                               int result) {
    if (task < 0 || task >= NTASKS) task = 23;
    result = clampi(result, -1, 1);
    int reward = result > 0 ? 1000 : result < 0 ? -650 : 0;
    int alpha_den = 3 + p->tries[task] / 4;
    if (alpha_den > 12) alpha_den = 12;
    p->q1000[task] += (reward - p->q1000[task]) / alpha_den;
    p->q1000[task] = clampi(p->q1000[task], -1000, 1000);
    p->tries[task]++;
    if (result > 0) p->wins[task]++;
    p->episodes++;
    if (result > 0) p->successes++;
    else if (result < 0) p->failures++;
    int ema_target = result > 0 ? 1000 : result < 0 ? 0 : 500;
    p->ema1000 += (ema_target - p->ema1000) / 5;
    p->ema1000 = clampi(p->ema1000, 0, 1000);
    p->elo += result > 0 ? (p->ema1000 > 800 ? 4 : 9)
              : result < 0 ? (p->ema1000 < 250 ? -4 : -9) : 0;
    p->elo = clampi(p->elo, 400, 2800);
    p->last_task = task;
    p->last_reward = result;
    learn_dirty_ram = 1;
}
static void learn_reward(struct learn_profile *p, int task, int ok) {
    learn_reward_value(p, task, ok ? 1 : -1);
}
static int domains_tried(const struct learn_profile *p) {
    int n = 0;
    for (int i = 0; i < NTASKS; i++)
        if (p->tries[i]) n++;
    return n;
}

/* ================= lekcje z bledow (8.4) =================
   Jesli jeden agent napotka problem albo zrobi blad, uczy
   pozostalych: blad/odmowa/nieznana komenda trafia do wspolnego
   rejestru lekcji (nauczyciel, dziedzina, komenda, notatka),
   Q pozostalych agentow w tej dziedzinie lekko spada (ucza sie
   bez popelniania bledu), a przed powtorzeniem tej samej
   komendy inny agent dostaje ostrzezenie z lekcja. Rejestr jest
   w RAM (stale bufory, ring 32), lekcje reczne: agentos code
   teach <agent> <dziedzina> <notatka>. */
#define MAX_LESSONS 32
struct lesson {
    int used;
    char teacher[24];
    int task;
    char cmd[72];
    char note[96];
    int count;
};
static struct lesson lessons[MAX_LESSONS];
static int lesson_cursor;
static int lessons_total;
static struct lesson *lesson_find(const char *teacher,
                                  const char *cmd) {
    for (int i = 0; i < MAX_LESSONS; i++)
        if (lessons[i].used && streq(lessons[i].teacher, teacher) &&
            streq(lessons[i].cmd, cmd))
            return &lessons[i];
    return 0;
}
static void lesson_teach_others(const char *teacher, int task) {
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used || streq(p->name, teacher)) continue;
        p->q1000[task] = clampi(p->q1000[task] - 15, -1000, 1000);
    }
    learn_dirty_ram = 1;
}
static void lesson_record(const char *teacher, int task,
                          const char *cmd, const char *note) {
    if (!teacher || !teacher[0] || !cmd || !cmd[0]) return;
    if (task < 0 || task >= NTASKS) task = 23;
    char key[72];
    scpy(key, cmd, sizeof(key));
    struct lesson *l = lesson_find(teacher, key);
    if (l) { l->count++; lessons_total++; return; }
    l = &lessons[lesson_cursor];
    lesson_cursor = (lesson_cursor + 1) % MAX_LESSONS;
    l->used = 1;
    scpy(l->teacher, teacher, sizeof(l->teacher));
    l->task = task;
    scpy(l->cmd, key, sizeof(l->cmd));
    scpy(l->note, note && note[0] ? note :
         "blad/odmowa: sprawdz skladnie, uprawnienia i grant, "
         "nie powtarzaj bez zmiany", sizeof(l->note));
    l->count = 1;
    lessons_total++;
    lesson_teach_others(teacher, task);
}
static int lessons_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_LESSONS; i++)
        if (lessons[i].used) n++;
    return n;
}
static void print_lessons(void) {
    learn_maybe_load();
    kputs("Lekcje agentow z bledow (wspolny rejestr, ROBIN 8.4): "
          "lekcji=");
    putnum(lessons_count());
    kputs(", zdarzen="); putnum(lessons_total); kputs("\n");
    if (!lessons_count())
        kputs("  (brak lekcji - pierwszy blad agenta utworzy "
              "lekcje dla pozostalych)\n");
    for (int i = 0; i < MAX_LESSONS; i++) {
        struct lesson *l = &lessons[i];
        if (!l->used) continue;
        kputs("  "); kputs(l->teacher);
        kputs(" -> wszyscy ["); kputs(tasks[l->task].id);
        kputs("] x"); putnum(l->count);
        kputs(" komenda: "); kputs(l->cmd);
        kputs("\n    lekcja: "); kputs(l->note); kputs("\n");
    }
    kputs("Reczna lekcja: agentos code teach <agent> <dziedzina> "
          "<notatka>; blad agenta uczy innych automatycznie "
          "(Q dziedziny pozostalych -15, ostrzezenie przed "
          "powtorka komendy).\n");
}
/* Ostrzezenie przed powtorzeniem komendy, ktora juz raz
   zawiodla innego agenta (wola agents.c przed wykonaniem). */
void agentos_lesson_warn(const char *agent, const char *cmd) {
    if (!agent || !cmd) return;
    char key[72];
    scpy(key, cmd, sizeof(key));
    for (int i = 0; i < MAX_LESSONS; i++) {
        struct lesson *l = &lessons[i];
        if (l->used && !streq(l->teacher, agent) &&
            streq(l->cmd, key)) {
            kputs("lekcja od agenta "); kputs(l->teacher);
            kputs(" ["); kputs(tasks[l->task].id);
            kputs("]: ta komenda juz zawiodla x");
            putnum(l->count);
            kputs(" - "); kputs(l->note); kputs("\n");
            return;
        }
    }
}


/* ================= doswiadczenie mentorow (8.5) =================
   Agent, ktory juz cos zrobil (sukces w dziedzinie), uczy
   innych agentow z doswiadczenia - tych, ktorzy jeszcze tego
   nie robili (proby=0 w dziedzinie). Wspolny rejestr
   doswiadczenia (mentor, dziedzina, komenda, notatka, licznik,
   ilu nauczono); nowicjusz dostaje Q dziedziny +10 (lekki
   start, bez falszowania prob/sukcesow i bez uprawnien), a
   przed pierwsza proba tej samej komendy wskazowke mentora.
   Reczne dzielenie: agentos learn share <agent> [dziedzina]. */
#define MAX_EXPERIENCE 32
struct experience {
    int used;
    char mentor[24];
    int task;
    char cmd[72];
    char note[96];
    int count;
    int learners;
    unsigned taught_mask;      /* bit = indeks profilu nauczonego */
};
static struct experience experiences[MAX_EXPERIENCE];
static int experience_cursor;
static int experience_total;
static int experience_novices(const char *mentor, int task) {
    int n = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (p->used && !streq(p->name, mentor) && !p->tries[task])
            n++;
    }
    return n;
}
static struct experience *experience_find(const char *mentor,
                                          const char *cmd) {
    for (int i = 0; i < MAX_EXPERIENCE; i++)
        if (experiences[i].used &&
            streq(experiences[i].mentor, mentor) &&
            streq(experiences[i].cmd, cmd))
            return &experiences[i];
    return 0;
}
static int experience_teach_novices(struct experience *e) {
    int taught = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used || streq(p->name, e->mentor)) continue;
        if (p->tries[e->task]) continue;   /* juz to robil */
        if (e->taught_mask & (1u << i)) continue;
        e->taught_mask |= (1u << i);
        p->q1000[e->task] = clampi(p->q1000[e->task] + 10,
                                   -1000, 850);
        e->learners++;
        taught++;
    }
    if (taught) learn_dirty_ram = 1;
    return taught;
}
static struct experience *experience_record(const char *mentor,
                                            int task,
                                            const char *cmd,
                                            const char *note) {
    if (!mentor || !mentor[0] || !cmd || !cmd[0]) return 0;
    if (task < 0 || task >= NTASKS) task = 23;
    char key[72];
    scpy(key, cmd, sizeof(key));
    struct experience *e = experience_find(mentor, key);
    if (e) {
        e->count++;
        experience_total++;
        experience_teach_novices(e);
        return e;
    }
    if (!experience_novices(mentor, task)) return 0;
    e = &experiences[experience_cursor];
    experience_cursor = (experience_cursor + 1) % MAX_EXPERIENCE;
    e->used = 1;
    scpy(e->mentor, mentor, sizeof(e->mentor));
    e->task = task;
    scpy(e->cmd, key, sizeof(e->cmd));
    scpy(e->note, note && note[0] ? note :
         "mentor juz to zrobil: ta komenda zadzialala, "
         "powtorz ja w tej dziedzinie", sizeof(e->note));
    e->count = 1;
    e->learners = 0;
    e->taught_mask = 0;
    experience_total++;
    experience_teach_novices(e);
    return e;
}
static int experience_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_EXPERIENCE; i++)
        if (experiences[i].used) n++;
    return n;
}
static void print_experience(void) {
    learn_maybe_load();
    kputs("Doswiadczenie agentow-mentorow (wspolny rejestr, "
          "ROBIN 8.5): wpisow=");
    putnum(experience_count());
    kputs(", zdarzen="); putnum(experience_total); kputs("\n");
    if (!experience_count())
        kputs("  (brak - pierwszy sukces agenta w dziedzinie, "
              "ktorej inni jeszcze nie probowali, utworzy wpis)\n");
    for (int i = 0; i < MAX_EXPERIENCE; i++) {
        struct experience *e = &experiences[i];
        if (!e->used) continue;
        kputs("  "); kputs(e->mentor);
        kputs(" -> nowicjusze ["); kputs(tasks[e->task].id);
        kputs("] x"); putnum(e->count);
        kputs(" nauczono="); putnum(e->learners);
        kputs(" komenda: "); kputs(e->cmd);
        kputs("\n    doswiadczenie: "); kputs(e->note);
        kputs("\n");
    }
    kputs("Agent uczy z doswiadczenia tylko tych, ktorzy jeszcze "
          "tego nie robili (proby=0): Q dziedziny nowicjusza +10, "
          "bez falszowania prob i bez zmiany uprawnien. Recznie: "
          "agentos learn share <agent> [dziedzina].\n");
}
/* Wskazowka mentora przed pierwsza proba komendy, ktora inny
   agent juz wykonal z sukcesem (wola agents.c). */
void agentos_experience_hint(const char *agent, const char *cmd) {
    if (!agent || !cmd) return;
    struct learn_profile *me = 0;
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used && streq(profiles[i].name, agent))
            me = &profiles[i];
    char key[72];
    scpy(key, cmd, sizeof(key));
    for (int i = 0; i < MAX_EXPERIENCE; i++) {
        struct experience *e = &experiences[i];
        if (e->used && !streq(e->mentor, agent) &&
            streq(e->cmd, key) &&
            (!me || !me->tries[e->task])) {
            kputs("doswiadczenie mentora "); kputs(e->mentor);
            kputs(" ["); kputs(tasks[e->task].id);
            kputs("]: ta komenda juz zadzialala x");
            putnum(e->count);
            kputs(" - "); kputs(e->note); kputs("\n");
            return;
        }
    }
}
/* Reczne dzielenie sie doswiadczeniem: mentor musi miec sukces
   w dziedzinie (bez dziedziny: jego najlepsza z sukcesami). */
static void experience_share(const char *name, const char *domain) {
    learn_maybe_load();
    struct learn_profile *p = profile_for(name);
    int enabled = 0, can = 0;
    if (!p || !agents_chess_info(name, &enabled, &can)) {
        kputs("agentos learn share: brak agenta '"); kputs(name);
        kputs("' (agentos learn raport)\n");
        return;
    }
    const char *current = agent_api_current();
    if (current[0] && !streq(current, name)) {
        kputs("agentos learn share: agent dzieli sie tylko "
              "wlasnym doswiadczeniem\n");
        return;
    }
    int task = domain && domain[0] ? task_index(domain) : -1;
    if (domain && domain[0] && task < 0) {
        kputs("agentos learn share: nieznana dziedzina '");
        kputs(domain); kputs("' (agentos goals)\n");
        return;
    }
    if (task < 0) {
        int best_wins = 0;
        for (int i = 0; i < NTASKS; i++)
            if (p->wins[i] > best_wins) {
                best_wins = p->wins[i];
                task = i;
            }
    }
    if (task < 0 || !p->wins[task]) {
        kputs("agentos learn share: agent "); kputs(name);
        kputs(" nie ma jeszcze sukcesu");
        if (task >= 0) { kputs(" w dziedzinie ");
                         kputs(tasks[task].id); }
        kputs(" - najpierw sam musi cos zrobic\n");
        return;
    }
    int novices = experience_novices(name, task);
    struct experience *e = experience_record(name, task,
                                             tasks[task].cmd, 0);
    kputs("agentos learn share: mentor "); kputs(name);
    kputs(" ["); kputs(tasks[task].id); kputs("] sukcesow=");
    putnum(p->wins[task]);
    kputs(", nowicjuszy="); putnum(novices);
    if (e) {
        kputs(", nauczono lacznie="); putnum(e->learners);
        kputs(" (Q nowicjuszy +10, rejestr: agentos learn "
              "experience)\n");
    } else {
        kputs(" - wszyscy juz probowali tej dziedziny, "
              "nie ma kogo uczyc\n");
    }
    agents_chess_audit(name, "agentos learn share");
}
/* Podwojna tozsamosc (8.5): agent wbudowany w kernel i
   jednoczesnie uzytkownik agent-<nazwa>. */
static void print_identity(void) {
    learn_maybe_load();
    kputs("Tozsamosc agentow (ROBIN 8.5): kazdy agent jest "
          "wbudowany w kernel ROBIN (rejestr kernel/agents.c, "
          "AgentOS, samonauka w kernelu) i jednoczesnie jest "
          "uzytkownikiem agent-<nazwa> (uid 2000+, typ agent, "
          "nie czlowiek, bez hasla/sudo/logowania). Jedna "
          "tozsamosc, dwa widoki - nie dwie osoby:\n");
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        kputs("  kernel:"); kputs(p->name);
        kputs(" = uzytkownik agent-"); kputs(p->name);
        kputs(" typ=agent epizody="); putnum(p->episodes);
        kputs(" dziedziny="); putnum(domains_tried(p));
        kputs("/"); putnum(NTASKS); kputs("\n");
    }
    kputs("Szczegoly kont: agents user list|show|test; "
          "doswiadczenie mentorow: agentos learn experience; "
          "lekcje z bledow: agentos learn lessons.\n");
}

/* Obserwacja dzialania agenta spoza kolejki AgentOS (8.1):
   kazda komenda agenta uczy jego profil we wlasciwej dziedzinie.
   Zapis JRK jest batchowany eco: co 16 obserwacji albo przy
   raporcie/koncu serii, nie po kazdej komendzie. */
static void learn_observe_task(const char *agent, int task,
                               int result) {
    if (!agent || !agent[0]) return;
    learn_maybe_load();
    struct learn_profile *p = profile_for(agent);
    if (!p) return;
    learn_reward_value(p, task, result);
    learn_pending++;
    if (eco_mode && save_deferred > 0) return;
    if (learn_pending >= 16) {
        learn_pending = 0;
        learn_save_now();
    }
}
void agentos_learn_observe_domain(const char *agent,
                                  const char *domain, int result) {
    int task = domain ? task_index(domain) : -1;
    if (task < 0) task = 23;
    learn_observe_task(agent, task, result);
    /* 8.5: sukces uczy nowicjuszy z doswiadczenia mentora. */
    if (result > 0)
        experience_record(agent, task, tasks[task].cmd, 0);
}
void agentos_learn_observe(const char *agent, const char *cmd,
                           int result) {
    if (!cmd || learn_control_command(cmd)) return;
    int task = classify_command(cmd);
    learn_observe_task(agent, task, result);
    /* 8.4: blad jednego agenta uczy pozostalych (lekcja). */
    if (result < 0) lesson_record(agent, task, cmd, 0);
    /* 8.5: sukces uczy z doswiadczenia tych, ktorzy jeszcze
       tego nie robili (nowicjusze dziedziny). */
    if (result > 0) experience_record(agent, task, cmd, 0);
}

/* ================= status / polityka / plan ================= */
static void print_status(void) {
    learn_maybe_load();
    kputs("AgentOS: system ukierunkowany na zarzadzanie przez "
          "agentow (ROBIN " KERNEL_VERSION ")\n");
    kputs("  tryb: "); kputs(mode_name());
    kputs(mode_agent_managed == 2
          ? " (agenci wykonuja kolejke celow; czlowiek ma weto)\n"
          : mode_agent_managed == 1
          ? " (tick na polecenie czlowieka/agenta)\n"
          : " (autonomia wstrzymana; tick force)\n");
    kputs("  agentow z profilami samonauki: ");
    putnum(profile_count());
    kputs(", wlaczonym z odczytem: "); putnum(enabled_count());
    kputs("\n  tickow zarzadzania: "); putnum(tick_count);
    int episodes = 0, successes = 0;
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) {
            episodes += profiles[i].episodes;
            successes += profiles[i].successes;
        }
    kputs(", epizodow nauki: "); putnum(episodes);
    kputs(", sukcesow: "); putnum(successes); kputs("\n");
    kputs("  samonauka do wszystkiego: ");
    putnum(NTASKS);
    kputs(" dziedzin calego systemu, nie tylko szachy/Snake;\n");
    kputs("  kazda komenda agenta (sukces/odmowa/nieznana) uczy "
          "profil w swojej dziedzinie;\n");
    kputs("  algorytmy kazdego agenta: bandyta UCB/epsilon-greedy, "
          "Q-learning/TD, EMA, Elo;\n");
    kputs("  szachy: minimax alfa-beta + wagi TD (agent vs agent, "
          "turniej/liga).\n");
    kputs("  wykonanie: agent_api_run (uprawnienia per agent, "
          "SELinux, audyt agents log);\n");
    kputs("  pamiec nauki: RAM + /mnt/jrk/agentos-nauka.txt, "
          "jesli JRK zamontowany.\n");
    kputs("  eco (jak najmniej zasobow): ");
    kputs(eco_mode ? "ON" : "OFF");
    kputs(", zapisow JRK oszczedzonych batch: ");
    putnum(saves_avoided);
    kputs(", rund optimize: "); putnum(optimize_rounds);
    kputs(", turniejow snake: "); putnum(snake_tournaments);
    kputs("\n");
    kputs("  skrypty i programy: agentos code langs|create|"
          "compile|run (wszystkie jezyki, biblioteki i "
          "repozytoria); lekcje z bledow: agentos learn lessons\n");
    kputs("  tozsamosc: agenci wbudowani w kernel ROBIN i "
          "jednoczesnie uzytkownicy agent-<nazwa> uid 2000+ "
          "typ agent (agentos identity, agents user list);\n");
    kputs("  doswiadczenie mentorow: agentos learn experience "
          "(wpisow="); putnum(experience_count());
    kputs(") - sukces uczy nowicjuszy dziedziny\n");
    kputs("  komendy: agentos policy|goals|queue|plan|tick|run [n]|"
          "optimize [n]|snake [turniej]|learn raport|code|chess|"
          "test\n");
}
static void print_policy(void) {
    learn_maybe_load();
    kputs("Polityka autonomii AgentOS (tryb: ");
    kputs(mode_name()); kputs(")\n");
    kputs("  1. Cele systemu ida przez kolejke zadan agentow "
          "(agentos goals/queue/plan).\n");
    kputs("  2. Agent wykonuje tylko zadania zgodne z rola i "
          "uprawnieniami; odmowa uczy profil (Q/EMA/Elo).\n");
    kputs("  3. Kazde wykonanie jest audytowane; lockdown i "
          "SELinux Enforcing obowiazuja agentow.\n");
    kputs("  4. Czlowiek/root zachowuje weto: tryb AgentOS, "
          "zarzadzanie agentami i uprawnieniami, klucze SSH,\n");
    kputs("     instalacja systemu, zapis nosnika USB, zasilanie, "
          "operacje niszczace i wysylka na zewnatrz.\n");
    kputs("  5. Agent w kontekscie wlasnego wykonania tickuje "
          "tylko siebie, nie innych agentow.\n");
    kputs("  6. Samonauka do wszystkiego (24 dziedziny) nie zmienia "
          "uprawnien: lepszy wynik\n");
    kputs("     nie daje agentowi nowych praw, a odmowa uczy tak "
          "samo jak sukces.\n");
    kputs("  7. Skrypty/programy: agent tworzy i kompiluje tylko "
          "przez uprawnienia kod/jezyki/biblioteki/getit i audyt; "
          "blad jednego agenta jest lekcja dla pozostalych "
          "(agentos learn lessons).\n");
    kputs("  8. Tozsamosc: agent wbudowany w kernel jest "
          "jednoczesnie uzytkownikiem agent-<nazwa> (typ agent); "
          "sukces mentora uczy nowicjuszy dziedziny z "
          "doswiadczenia (agentos learn experience), bez zmiany "
          "uprawnien.\n");
    kputs("  9. Eco: agenci ulepszaja system przy jak najmniejszych "
          "zasobach (agentos optimize); gry (snake/szachy) maja "
          "limity krokow i stale bufory, bez alokacji.\n");
    kputs("  Zmiana trybu: sudo agentos mode "
          "manual|supervised|agent-managed\n");
}
static void print_goals(void) {
    learn_maybe_load();
    kputs("Cele systemu zarzadzanego przez agentow:\n");
    for (int i = 0; i < NTASKS; i++) {
        int tries = 0, wins = 0;
        for (int p = 0; p < MAX_PROFILES; p++)
            if (profiles[p].used) {
                tries += profiles[p].tries[i];
                wins += profiles[p].wins[i];
            }
        kputs("  "); kputs(tasks[i].id);
        for (int n = slen(tasks[i].id); n < 17; n++) kputs(" ");
        kputs(tasks[i].goal);
        kputs(" ["); kputs(tasks[i].cmd); kputs("] prob=");
        putnum(tries); kputs(" sukcesow="); putnum(wins);
        kputs("\n");
    }
    kputs("  Kolejka obejmuje wszystkie dziedziny; poza nia kazda "
          "komenda agenta\n");
    kputs("  tez uczy profil (klasyfikacja komendy do dziedziny).\n");
}
static struct learn_profile *next_enabled_agent(void) {
    const char *current = agent_api_current();
    if (current && current[0]) {
        int enabled = 0, can = 0;
        if (agents_chess_info(current, &enabled, &can) &&
            enabled && can)
            return profile_for(current);
        return 0;
    }
    for (int k = 0; k < MAX_PROFILES; k++) {
        int i = (next_agent_cursor + k) % MAX_PROFILES;
        if (!profiles[i].used) continue;
        int enabled = 0, can = 0;
        if (agents_chess_info(profiles[i].name, &enabled, &can) &&
            enabled && can) {
            next_agent_cursor = i + 1;
            return &profiles[i];
        }
    }
    return 0;
}
static void print_plan(void) {
    learn_maybe_load();
    kputs("Plan kolejki AgentOS (nastepne zadanie kazdego "
          "wlaczonego agenta):\n");
    int shown = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        int enabled = 0, can = 0;
        if (!agents_chess_info(p->name, &enabled, &can) ||
            !enabled || !can)
            continue;
        int t = choose_task(p);
        kputs("  "); kputs(p->name);
        for (int n = slen(p->name); n < 15; n++) kputs(" ");
        kputs("-> "); kputs(tasks[t].id);
        kputs(" ["); kputs(tasks[t].cmd);
        kputs("] Q="); putnum(p->q1000[t]);
        kputs(" EMA="); putnum(p->ema1000 / 10); kputs("% Elo=");
        putnum(p->elo); kputs("\n");
        shown++;
    }
    if (!shown)
        kputs("  brak wlaczonym agentow z uprawnieniem odczyt\n");
    kputs("Wykonaj jeden krok: agentos tick; kilka: agentos run [n]\n");
}

/* ================= tick zarzadzania ================= */
static int do_tick(int force, int verbose) {
    learn_maybe_load();
    if (mode_agent_managed == 0 && !force) {
        kputs("agentos tick: tryb manual - autonomia wstrzymana "
              "(agentos tick force albo sudo agentos mode "
              "agent-managed)\n");
        return 0;
    }
    if (security_lockdown_active()) {
        kputs("agentos tick: lockdown - zadania agentow "
              "wstrzymane\n");
        security_event("agentos tick: odmowa (lockdown)");
        return 0;
    }
    struct learn_profile *p = next_enabled_agent();
    if (!p) {
        kputs("agentos tick: brak wlaczonym agenta z uprawnieniem "
              "odczyt\n");
        return 0;
    }
    int task = choose_task(p);
    tick_count++;
    if (verbose) {
        kputs("agentos tick #"); putnum(tick_count);
        kputs(": agent "); kputs(p->name);
        kputs(" -> cel "); kputs(tasks[task].id);
        kputs(" ["); kputs(tasks[task].cmd); kputs("]\n");
    }
    static char captured[512];  /* eco: tylko 1. linia wyniku */
    kputs_capture_start(captured, sizeof(captured));
    int ok = agent_api_run(p->name, tasks[task].cmd);
    kputs_capture_end();
    /* nagrode zapisala obserwacja w agent_exec (8.1) */
    int saved = learn_save();
    if (verbose) {
        /* Pierwsza linia wyniku zadania, bez zalewania seriala. */
        char first[120];
        int n = 0;
        while (captured[n] && captured[n] != '\n' &&
               n < (int)sizeof(first) - 1) {
            first[n] = captured[n];
            n++;
        }
        first[n] = 0;
        if (first[0]) {
            kputs("  wynik: "); kputs(first); kputs("\n");
        }
        kputs("  samonauka: "); kputs(p->name);
        kputs(ok ? " nagroda +1" : " nagroda -1");
        kputs(", Q["); kputs(tasks[task].id); kputs("]=");
        putnum(p->q1000[task]);
        kputs(", EMA="); putnum(p->ema1000 / 10);
        kputs("%, Elo="); putnum(p->elo);
        kputs(", epizody="); putnum(p->episodes);
        kputs(saved ? " (zapisano JRK)\n" : " (RAM)\n");
    }
    return ok;
}
static void do_run(int count, int force) {
    if (count < 1) count = 1;
    if (count > 32) count = 32;
    int ok = 0;
    save_deferred++;            /* eco: jeden zapis JRK na serie */
    for (int i = 0; i < count; i++)
        if (do_tick(force, 1)) ok++;
    save_deferred--;
    learn_save();
    kputs("agentos run: tickow "); putnum(count);
    kputs(", sukcesow "); putnum(ok);
    kputs("; raport nauki: agentos learn raport\n");
}

/* ================= raport samonauki ================= */
static void learn_report(void) {
    learn_maybe_load();
    learn_save();               /* raport flushuje batch eco */
    kputs("Samonauka kazdego agenta do wszystkiego (AgentOS): "
          "UCB/epsilon-greedy + Q-learning/TD + EMA + Elo.\n");
    kputs("Profile: "); putnum(profile_count());
    kputs(" agentow; kazdy ma wlasne Q dla ");
    putnum(NTASKS);
    kputs(" dziedzin calego systemu (nie tylko szachy/Snake).\n");
    kputs("Kazda komenda agenta uczy profil: sukces +1, "
          "remis/czesciowy 0, blad/odmowa -1.\n");
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        int enabled = 0, can = 0;
        agents_chess_info(p->name, &enabled, &can);
        int bt = best_task(p);
        kputs("  "); kputs(p->name);
        kputs(enabled ? " [ON] " : " [off] ");
        kputs("epizody="); putnum(p->episodes);
        kputs(" ok/fail="); putnum(p->successes);
        kputs("/"); putnum(p->failures);
        kputs(" EMA="); putnum(p->ema1000 / 10);
        kputs("% Elo="); putnum(p->elo);
        kputs(" dziedziny="); putnum(domains_tried(p));
        kputs("/"); putnum(NTASKS);
        kputs(" najlepsza="); kputs(tasks[bt].id);
        kputs(" Q="); putnum(p->q1000[bt]);
        if (p->last_task >= 0) {
            kputs(" ostatni="); kputs(tasks[p->last_task].id);
            kputs(p->last_reward > 0 ? " (+1)" :
                  p->last_reward < 0 ? " (-1)" : " (0)");
        }
        kputs("\n");
    }
    kputs("Dziedziny: agentos goals; szczegoly: agentos learn "
          "agent <nazwa>; trening wszystkich dziedzin: "
          "agentos learn train [n]\n");
}
static void learn_agent(const char *name) {
    learn_maybe_load();
    struct learn_profile *p = profile_for(name);
    int enabled = 0, can = 0;
    if (!p || !agents_chess_info(name, &enabled, &can)) {
        kputs("agentos learn: brak agenta '"); kputs(name);
        kputs("' (agents list)\n");
        return;
    }
    learn_save();
    kputs("Samonauka agenta do wszystkiego: "); kputs(p->name);
    kputs(enabled ? " [ON]" : " [off]");
    kputs(": epizody="); putnum(p->episodes);
    kputs(", EMA="); putnum(p->ema1000 / 10);
    kputs("%, Elo="); putnum(p->elo);
    kputs(", dziedziny="); putnum(domains_tried(p));
    kputs("/"); putnum(NTASKS); kputs("\n");
    for (int i = 0; i < NTASKS; i++) {
        kputs("  "); kputs(tasks[i].id);
        for (int n = slen(tasks[i].id); n < 17; n++) kputs(" ");
        kputs("Q="); putnum(p->q1000[i]);
        kputs(" proby="); putnum(p->tries[i]);
        kputs(" sukcesy="); putnum(p->wins[i]);
        kputs(" komenda=["); kputs(tasks[i].cmd); kputs("]\n");
    }
}
static void learn_reset(void) {
    learn_maybe_load();
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) {
            char name[24];
            scpy(name, profiles[i].name, sizeof(name));
            profile_defaults(&profiles[i], name);
        }
    tick_count = 0;
    next_agent_cursor = 0;
    learn_dirty_ram = 1;
    int saved = learn_save();
    agents_chess_audit("czlowiek", "agentos learn reset");
    security_event("agentos learn reset (czlowiek)");
    kputs("agentos learn reset: profile samonauki wszystkich "
          "agentow zresetowane");
    kputs(saved ? " (zapisano JRK)\n" : " (RAM)\n");
    kputs("Wagi szachowe TD resetuje osobno: agents learn reset; "
          "profile dziedzin sa wspolne dla calego systemu\n");
}

/* ================= szachy agent-agent ================= */
static void chess_delegate(const char *arg) {
    learn_maybe_load();
    char cmd[128];
    cmd[0] = 0;
    if (!arg[0] || streq(arg, "liga") || streq(arg, "turniej") ||
        streq(arg, "tournament")) {
        scpy(cmd, "szachy turniej", sizeof(cmd));
        kputs("agentos chess: liga agent-agent (kazdy wlaczony "
              "agent z kazdym, wagi TD po kazdej partii)\n");
    } else {
        char a1[24], a2[24];
        const char *rest = next_word(arg, a1, sizeof(a1));
        rest = next_word(rest, a2, sizeof(a2));
        int max_ply = parse_num(rest, 80);
        if (!a1[0] || !a2[0]) {
            kputs("uzycie: agentos chess [agent1 agent2 [max]|"
                  "turniej|liga]\n");
            return;
        }
        if (max_ply < 2) max_ply = 2;
        if (max_ply > 200) max_ply = 200;
        scat(cmd, "szachy auto ", sizeof(cmd));
        scat(cmd, a1, sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        scat(cmd, a2, sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        numcat(cmd, max_ply, sizeof(cmd));
        kputs("agentos chess: agenci graja nawzajem (");
        kputs(a1); kputs(" biale vs "); kputs(a2);
        kputs(" czarne); po partii wagi TD obu agentow\n");
    }
    save_deferred++;
    shell_execute(cmd);
    save_deferred--;
    learn_save();
    kputs("agentos chess: nauka szachowa: agents learn raport; "
          "samonauka systemowa: agentos learn raport\n");
}


/* ================= optimize: ulepszanie, min. zasobow ================= */
/* Tanie audyty rotowane miedzy agentami: kazdy agent probuje
   jednego, wynik (sukces) uczy profil jak tick celu zdrowie,
   a koszt mierzymy bajtami wyniku - im mniej, tym lepiej. */
static const char *const eco_audits[] = {
    "monitor", "info", "uptime", "agents access",
    "security status",
};
#define NECO_AUDITS 5
static void do_optimize(int rounds) {
    learn_maybe_load();
    if (mode_agent_managed == 0) {
        kputs("agentos optimize: tryb manual - autonomia wstrzymana\n");
        return;
    }
    if (security_lockdown_active()) {
        kputs("agentos optimize: lockdown - zadania agentow wstrzymane\n");
        security_event("agentos optimize: odmowa (lockdown)");
        return;
    }
    if (rounds < 1) rounds = 1;
    if (rounds > 16) rounds = 16;
    optimize_rounds++;
    kputs("agentos optimize: agenci probuja ulepszac system, "
          "jak najmniej zasobow (eco ");
    kputs(eco_mode ? "ON" : "OFF"); kputs(")\n");
    kputs("  zastosowane oszczednosci: batch zapisow nauki JRK "
          "(1 zapis na serie zamiast co tick), bufor wyniku ticka "
          "512 B, snake/szachy stale bufory i limity krokow, "
          "Conky Linux co 2 s, demon agentow tylko przy niskim "
          "obciazeniu\n");
    int tried = 0, ok_count = 0, total_cost = 0;
    save_deferred++;
    for (int r = 0; r < rounds; r++) {
        struct learn_profile *p = next_enabled_agent();
        if (!p) break;
        const char *cmd = eco_audits[(optimize_rounds + r) % NECO_AUDITS];
        static char captured[512];
        kputs_capture_start(captured, sizeof(captured));
        int ok = agent_api_run(p->name, cmd);
        kputs_capture_end();
        int cost = slen(captured) + slen(cmd);
        total_cost += cost;
        tried++;
        if (ok) ok_count++;
        /* nagrode zapisala obserwacja audytu w agent_exec */
        kputs("  "); kputs(p->name);
        kputs(" audyt ["); kputs(cmd); kputs("] ");
        kputs(ok ? "OK" : "FAIL");
        kputs(" koszt="); putnum(cost); kputs(" B, EMA=");
        putnum(p->ema1000 / 10); kputs("%\n");
    }
    save_deferred--;
    int saved = learn_save();
    if (!tried)
        kputs("  brak wlaczonym agentow z uprawnieniem odczyt\n");
    kputs("agentos optimize: prob="); putnum(tried);
    kputs(" sukcesow="); putnum(ok_count);
    kputs(" sredni koszt=");
    putnum(tried ? total_cost / tried : 0);
    kputs(" B, zapisow JRK oszczedzonych batch=");
    putnum(saves_avoided);
    kputs(saved ? " (nauka zapisana JRK)\n" : " (nauka w RAM)\n");
    agents_chess_audit(agent_api_current()[0] ? agent_api_current()
                                              : "czlowiek",
                       "agentos optimize");
}

/* ================= snake agentow ================= */
static void snake_one(struct learn_profile *p, int seed, int max_steps) {
    struct snake_agent_result r;
    snake_agent_play(p->name, seed, max_steps, &r);
    p->snake_games++;
    p->snake_total += r.score;
    if (r.score > p->snake_best) p->snake_best = r.score;
    /* nagroda do profilu: dziedzina snake (nie szachy) */
    learn_reward_value(p, 8, r.score >= 100 ? 1 : r.score > 0 ? 0 : -1);
    kputs("  "); kputs(p->name);
    kputs(" wynik="); putnum(r.score);
    kputs(" dlugosc="); putnum(r.len);
    kputs(" kroki="); putnum(r.steps);
    kputs(" jedzenie="); putnum(r.food);
    kputs(r.over ? " kolizja" : " limit");
    kputs(" najlepszy="); putnum(p->snake_best); kputs("\n");
}
static void do_snake(const char *arg) {
    learn_maybe_load();
    if (security_lockdown_active()) {
        kputs("agentos snake: lockdown - zadania agentow wstrzymane\n");
        return;
    }
    char w1[24], w2[24];
    const char *rest = next_word(arg, w1, sizeof(w1));
    next_word(rest, w2, sizeof(w2));
    int max_steps = 600;
    if (w2[0] >= '0' && w2[0] <= '9') max_steps = parse_num(w2, 600);
    else if (w1[0] >= '0' && w1[0] <= '9') max_steps = parse_num(w1, 600);
    if (max_steps < 10) max_steps = 10;
    if (max_steps > 2000) max_steps = 2000;
    save_deferred++;
    if (w1[0] && !streq(w1, "turniej") && !streq(w1, "liga") &&
        !(w1[0] >= '0' && w1[0] <= '9')) {
        struct learn_profile *p = profile_for(w1);
        int enabled = 0, can = 0;
        if (!p || !agents_chess_info(w1, &enabled, &can)) {
            kputs("agentos snake: brak agenta '"); kputs(w1);
            kputs("' (agents list)\n");
            save_deferred--;
            return;
        }
        kputs("agentos snake: agent gra sam (BFS/zachlanny, "
              "stale bufory)\n");
        snake_one(p, snake_tournaments + 1, max_steps);
    } else {
        snake_tournaments++;
        kputs("agentos snake: turniej agentow, kazdy gra sam "
              "(BFS/zachlanny, limit krokow ");
        putnum(max_steps); kputs(")\n");
        int played = 0;
        const char *best_name = "-";
        int best_score = -1;
        for (int i = 0; i < MAX_PROFILES; i++) {
            struct learn_profile *p = &profiles[i];
            if (!p->used) continue;
            int enabled = 0, can = 0;
            if (!agents_chess_info(p->name, &enabled, &can) ||
                !enabled || !can)
                continue;
            int before = p->snake_total;
            snake_one(p, snake_tournaments, max_steps);
            int gained = p->snake_total - before;
            if (gained > best_score) {
                best_score = gained;
                best_name = p->name;
            }
            played++;
        }
        if (!played)
            kputs("  brak wlaczonym agentow z uprawnieniem odczyt\n");
        else {
            kputs("agentos snake: zwyciezca turnieju ");
            kputs(best_name); kputs(" wynik=");
            putnum(best_score); kputs(", graczy=");
            putnum(played); kputs("\n");
        }
    }
    save_deferred--;
    learn_save();
    agents_chess_audit(agent_api_current()[0] ? agent_api_current()
                                              : "czlowiek",
                       "agentos snake");
}


/* ================= skrypty i programy agentow (8.4) =================
   Agenci tworza skrypty, kompilują programy z dostepnych
   bibliotek i repozytoriow oraz programuja we wszystkich
   jezykach ArmaniOS. Kazdy krok idzie przez agent_api_run
   nazwanego agenta: create = kod write na JRK (uprawnienie
   kod), compile/run = komenda jezyka (uprawnienie jezyki),
   biblioteki = crosslib/libs, pakiety/repozytoria = getit/pip
   (uprawnienie getit/biblioteki) - zawsze SELinux, audyt
   i samonauka, a blad tworzy lekcje dla pozostalych agentow.
   Uczciwie: w kernelu ROBIN jezyki to podzbiory userspace
   (silnik Brave ring 3, translator Cython dla C), pelne
   kompilatory (gcc/rustc/javac/kotlinc/node/ruby) sa w wydaniu
   Linux: armani-agents code. */
struct code_lang {
    const char *id, *name, *ext, *source;
    const char *compile_cmd, *run_cmd, *libs;
};
static const struct code_lang code_langs[] = {
    { "armash", "armash/sh", ".sh",
      "#!/bin/armash echo agent-skrypt-armash",
      "armash -c \"echo skrypt-armash-ok\"",
      "armash -c \"echo skrypt-armash-ok\"",
      "biblioteki: armash, busybox, agentlib; repo: getit" },
    { "python", "Python", ".py",
      "import armanios",
      "python -c print(6*7)",
      "python -c \"import armanios; print(armanios.sha256('abc'))\"",
      "biblioteki: armanios/crosslib, agentlib; repo: pip, getit" },
    { "cython", "Cython (C->Python)", ".pyx",
      "int main(void) { return 42; }",
      "cython test", "cython sample",
      "biblioteki: translator Cython, crosslib; repo: getit" },
    { "c", "C", ".c",
      "int main(void) { return 42; }",
      "cython test", "crosslib test",
      "biblioteki: crosslib ABI C, libagentos; kernel: translator "
      "Cython, Linux: gcc/clang; repo: getit/apt" },
    { "rust", "Rust", ".rs",
      "fn main() { println!(\"agent-rust\"); }",
      "rustc test", "rustc sample",
      "biblioteki: armanios::sha256 crosslib; repo: cargo, getit" },
    { "kotlin", "Kotlin", ".kt",
      "fun main() { println(\"agent-kotlin\") }",
      "kotlinc test", "kotlin sample",
      "biblioteki: ArmaniOS.sha256 crosslib; repo: getit/apt" },
    { "ruby", "Ruby", ".rb",
      "puts \"agent-ruby\"",
      "ruby test", "ruby sample",
      "biblioteki: ArmaniOS.sha256 crosslib; repo: gem, getit" },
    { "javascript", "JavaScript", ".js",
      "console.log('agent-js');",
      "javascript test", "js sample",
      "biblioteki: armanios.sha256 crosslib, silnik Brave; "
      "repo: npm, getit" },
    { "node", "Node.js", ".js",
      "console.log('agent-node');",
      "node test", "node sample",
      "biblioteki: require armanios crosslib; repo: npm, getit" },
    { "java", "Java", ".java",
      "public class Main { public static void main(String[] "
      "args) { System.out.println(\"agent-java\"); } }",
      "javac test", "java sample",
      "biblioteki: ArmaniOS.sha256 crosslib; repo: getit/apt" },
    { "html", "HTML/CSS/JS", ".html",
      "<!DOCTYPE html><html><body><h1>agent-html</h1>"
      "</body></html>",
      "html test", "html sample",
      "biblioteki: {{crosslib:sha256:abc}}, Brave; repo: getit" },
};
#define NCODE_LANGS (int)(sizeof(code_langs) / sizeof(code_langs[0]))
static const struct code_lang *code_find_lang(const char *id) {
    for (int i = 0; i < NCODE_LANGS; i++)
        if (streq(code_langs[i].id, id)) return &code_langs[i];
    if (streq(id, "sh") || streq(id, "bash") || streq(id, "shell"))
        return &code_langs[0];
    if (streq(id, "py") || streq(id, "python3"))
        return &code_langs[1];
    if (streq(id, "js")) return &code_langs[7];
    if (streq(id, "nodejs")) return &code_langs[8];
    if (streq(id, "rs")) return &code_langs[4];
    if (streq(id, "kt")) return &code_langs[5];
    if (streq(id, "rb")) return &code_langs[6];
    return 0;
}
static void print_code_langs(void) {
    kputs("Jezyki programowania agentow (agentos code, ROBIN 8.4): "
          "skrypty, kompilacja z bibliotek i repozytoriow, "
          "wszystkie jezyki ArmaniOS\n");
    for (int i = 0; i < NCODE_LANGS; i++) {
        const struct code_lang *l = &code_langs[i];
        kputs("  "); kputs(l->id);
        for (int n = slen(l->id); n < 12; n++) kputs(" ");
        kputs(l->name); kputs(" ("); kputs(l->ext);
        kputs(") compile=["); kputs(l->compile_cmd);
        kputs("] run=["); kputs(l->run_cmd); kputs("]\n");
        kputs("    "); kputs(l->libs); kputs("\n");
    }
    kputs("Tworzenie: agentos code create <agent> <jezyk> [nazwa] "
          "(kod write na JRK, uprawnienie kod); kompilacja: "
          "agentos code compile <agent> <jezyk>; uruchomienie: "
          "agentos code run <agent> <jezyk> (uprawnienie jezyki). "
          "Blad uczy pozostalych agentow: agentos learn lessons.\n");
    kputs("Uczciwie: kernel = podzbiory userspace/crosslib, pelne "
          "kompilatory i repozytoria pakietow sa w wydaniu Linux "
          "(armani-agents code, gcc/rustc/javac/node/ruby/pip).\n");
}
static int code_agent_ok(const char *name) {
    int enabled = 0, can = 0;
    if (!agents_chess_info(name, &enabled, &can)) {
        kputs("agentos code: brak agenta '"); kputs(name);
        kputs("' (agents list)\n");
        return 0;
    }
    return 1;
}
static void code_create(const char *agent, const char *lang_id,
                        const char *name) {
    const struct code_lang *l = code_find_lang(lang_id);
    if (!l || !code_agent_ok(agent)) {
        if (!l) kputs("agentos code: nieznany jezyk "
                      "(agentos code langs)\n");
        return;
    }
    if (!fs_jrk_mounted()) {
        kputs("agentos code create: JRK niezamontowany, skrypt "
              "nie zapisany (sudo mount /dev/ram0 /mnt/jrk)\n");
        lesson_record(agent, 18, "agentos code create",
                      "JRK niezamontowany: najpierw mount JRK, "
                      "potem kod write");
        return;
    }
    char clean[24];
    int n = 0;
    const char *src_name = name && name[0] ? name : "program";
    for (int i = 0; src_name[i] && n < 20; i++) {
        char c = src_name[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_')
            clean[n++] = c;
    }
    if (!n) scpy(clean, "program", sizeof(clean));
    else clean[n] = 0;
    static char cmd[512];
    cmd[0] = 0;
    scat(cmd, "kod write /mnt/jrk/agent-", sizeof(cmd));
    scat(cmd, agent, sizeof(cmd));
    scat(cmd, "-", sizeof(cmd));
    scat(cmd, clean, sizeof(cmd));
    scat(cmd, l->ext, sizeof(cmd));
    scat(cmd, " ", sizeof(cmd));
    scat(cmd, l->source, sizeof(cmd));
    kputs("agentos code create: agent "); kputs(agent);
    kputs(" tworzy skrypt "); kputs(l->name);
    kputs(" przez kod write (uprawnienie kod, audyt)\n");
    int ok = agent_api_run(agent, cmd);
    kputs("agentos code create: ");
    kputs(ok ? "OK /mnt/jrk/agent-" : "FAIL (lekcja dla innych) ");
    if (ok) {
        kputs(agent); kputs("-"); kputs(clean); kputs(l->ext);
    }
    kputs("\n");
}
static void code_compile_run(const char *agent, const char *lang_id,
                             int compile_only) {
    const struct code_lang *l = code_find_lang(lang_id);
    if (!l || !code_agent_ok(agent)) {
        if (!l) kputs("agentos code: nieznany jezyk "
                      "(agentos code langs)\n");
        return;
    }
    const char *cmd = compile_only ? l->compile_cmd : l->run_cmd;
    kputs(compile_only ? "agentos code compile: agent "
                       : "agentos code run: agent ");
    kputs(agent); kputs(" "); kputs(l->name);
    kputs(" ["); kputs(cmd);
    kputs("] (uprawnienie jezyki, biblioteki crosslib, audyt)\n");
    int ok = agent_api_run(agent, cmd);
    kputs(compile_only ? "agentos code compile: "
                       : "agentos code run: ");
    kputs(ok ? "OK\n" : "FAIL (blad zapisany jako lekcja dla "
                        "pozostalych agentow)\n");
}
static void code_teach(const char *agent, const char *domain,
                       const char *note) {
    if (!code_agent_ok(agent)) return;
    int task = task_index(domain);
    if (task < 0 || !note || !note[0]) {
        kputs("uzycie: agentos code teach <agent> <dziedzina> "
              "<notatka> (dziedziny: agentos goals)\n");
        return;
    }
    char key[72];
    key[0] = 0;
    scat(key, "lekcja:", sizeof(key));
    scat(key, domain, sizeof(key));
    scat(key, ":", sizeof(key));
    scat(key, note, sizeof(key));
    lesson_record(agent, task, key, note);
    agents_chess_audit(agent, "agentos code teach");
    kputs("agentos code teach: agent "); kputs(agent);
    kputs(" uczy pozostalych ["); kputs(tasks[task].id);
    kputs("]: "); kputs(note); kputs("\n");
}
static void print_code_test(void) {
    int ok = NCODE_LANGS >= 11;
    for (int i = 0; i < NCODE_LANGS; i++)
        if (!code_langs[i].compile_cmd[0] ||
            !code_langs[i].run_cmd[0] || !code_langs[i].source[0])
            ok = 0;
    if (!code_find_lang("python") || !code_find_lang("rust") ||
        !code_find_lang("node") || !code_find_lang("html"))
        ok = 0;
    kputs("agentos code test: jezykow="); putnum(NCODE_LANGS);
    kputs(" (armash/python/cython/c/rust/kotlin/ruby/"
          "javascript/node/java/html), lekcji=");
    putnum(lessons_count());
    kputs(", skrypty+kompilacja+biblioteki+repozytoria, "
          "nauka na bledach innych agentow\n");
    kputs(ok ? "agentos code test: PASS\n"
             : "agentos code test: FAIL\n");
}
static void do_code(const char *arg) {
    learn_maybe_load();
    char sub[24], a1[24], a2[24];
    const char *rest = next_word(arg, sub, sizeof(sub));
    if (!sub[0] || streq(sub, "langs") || streq(sub, "list") ||
        streq(sub, "jezyki")) {
        print_code_langs();
        return;
    }
    if (streq(sub, "lessons") || streq(sub, "bledy") ||
        streq(sub, "lekcje")) {
        print_lessons();
        return;
    }
    if (streq(sub, "test")) { print_code_test(); return; }
    if (streq(sub, "create") || streq(sub, "utworz") ||
        streq(sub, "skrypt")) {
        rest = next_word(rest, a1, sizeof(a1));
        rest = next_word(rest, a2, sizeof(a2));
        char name[24];
        next_word(rest, name, sizeof(name));
        if (!a1[0] || !a2[0]) {
            kputs("uzycie: agentos code create <agent> <jezyk> "
                  "[nazwa] (agentos code langs)\n");
            return;
        }
        code_create(a1, a2, name);
        return;
    }
    if (streq(sub, "compile") || streq(sub, "kompiluj") ||
        streq(sub, "run") || streq(sub, "uruchom")) {
        int compile_only = streq(sub, "compile") ||
                           streq(sub, "kompiluj");
        rest = next_word(rest, a1, sizeof(a1));
        next_word(rest, a2, sizeof(a2));
        if (!a1[0] || !a2[0]) {
            kputs("uzycie: agentos code compile|run <agent> "
                  "<jezyk> (agentos code langs)\n");
            return;
        }
        code_compile_run(a1, a2, compile_only);
        return;
    }
    if (streq(sub, "teach") || streq(sub, "ucz")) {
        rest = next_word(rest, a1, sizeof(a1));
        rest = next_word(rest, a2, sizeof(a2));
        code_teach(a1, a2, rest);
        return;
    }
    kputs("uzycie: agentos code langs|create <agent> <jezyk> "
          "[nazwa]|compile <agent> <jezyk>|run <agent> <jezyk>|"
          "teach <agent> <dziedzina> <notatka>|lessons|test\n");
}

/* ================= selftest ================= */
int agentos_selftest(void) {
    learn_maybe_load();
    int ok = 1;
    if (profile_count() < 8) ok = 0;
    struct learn_profile *p = profile_for("local");
    if (!p) ok = 0;
    else {
        int task = choose_task(p);
        if (task < 0 || task >= NTASKS) ok = 0;
        int before_q = p->q1000[0];
        struct learn_profile copy = *p;
        learn_reward(&copy, 0, 1);
        if (copy.episodes != p->episodes + 1 ||
            copy.q1000[0] == before_q)
            ok = 0;
    }
    if (!snake_agent_selftest()) ok = 0;
    /* samonauka do wszystkiego: klasyfikator dziedzin */
    if (NTASKS != 24) ok = 0;
    if (classify_command("net status") != 10) ok = 0;
    if (classify_command("brave engine status") != 16) ok = 0;
    if (classify_command("agentos llm") != 22) ok = 0;
    if (classify_command("szachy auto local qwen") != 7) ok = 0;
    if (classify_command("snake auto local") != 8) ok = 0;
    if (classify_command("nieznana-komenda-xyz") != 23) ok = 0;
    if (NCODE_LANGS < 11 || !code_find_lang("python") ||
        !code_find_lang("rust") || !code_find_lang("c"))
        ok = 0;
    if (!learn_control_command("agentos learn raport")) ok = 0;
    if (!learn_control_command("agentos code compile local rust"))
        ok = 0;
    if (learn_control_command("agentos llm")) ok = 0;
    /* 8.5: doswiadczenie - nowicjusze dziedziny bez prob */
    if (p && experience_novices("local", 0) < 0) ok = 0;
    if (experience_count() < 0 || MAX_EXPERIENCE != 32) ok = 0;
    if (p) {
        struct learn_profile copy2 = *p;
        learn_reward_value(&copy2, 10, 0);   /* remis/czesciowy */
        if (copy2.tries[10] != p->tries[10] + 1 ||
            copy2.successes != p->successes ||
            copy2.failures != p->failures)
            ok = 0;
    }
    return ok;
}
static void print_test(void) {
    int ok = agentos_selftest();
    kputs("agentos test: profile agentow="); putnum(profile_count());
    kputs(", cele="); putnum(NTASKS);
    kputs(", UCB/Q-learning/EMA/Elo=");
    kputs(ok ? "OK" : "BLAD");
    kputs(", dziedziny="); putnum(NTASKS);
    kputs(" (samonauka do wszystkiego, klasyfikator komend), "
          "szachy/Snake to tylko 2 dziedziny, optimize eco\n");
    kputs(", code jezykow="); putnum(NCODE_LANGS);
    kputs(" lekcji="); putnum(lessons_count());
    kputs(" (skrypty/kompilacja, nauka na bledach)");
    kputs(", doswiadczenie="); putnum(experience_count());
    kputs(" (mentor uczy nowicjuszy, agent kernel+uzytkownik)\n");
    kputs(ok ? "agentos test: PASS\n" : "agentos test: FAIL\n");
}

/* ================= modele LLM agentow (8.0) =================
   Pelne modele: otwarte wagi (Llama/Mistral/Qwen/DeepSeek) dzialaja
   lokalnie w wydaniu Linux przez Ollama (armani-agents llm pull/chat);
   modele zamkniete (Claude/Gemini/Grok/Codex) tylko przez API z
   kluczem uzytkownika - ich wag nie ma i nie bedzie w ISO/kernelu.
   Kernel ROBIN trzyma rejestr przypisan agent->model i uczciwy status;
   wag LLM nie laduje (RAM/QEMU, brak runtime transformerow). */
struct llm_model { const char *agent, *model, *where; };
static const struct llm_model llm_models[] = {
    {"local",    "qwen2.5:3b",        "lokalnie Ollama (Linux)"},
    {"operator", "qwen2.5:3b",        "lokalnie Ollama (Linux)"},
    {"llama",    "llama3.2:3b",       "lokalnie Ollama (Linux)"},
    {"mistral",  "mistral:7b",        "lokalnie Ollama (Linux)"},
    {"qwen",     "qwen2.5:7b",        "lokalnie Ollama (Linux)"},
    {"deepseek", "deepseek-r1:7b",    "lokalnie Ollama (Linux)"},
    {"claude",   "claude (API)",      "API Anthropic, klucz ANTHROPIC_API_KEY"},
    {"gemini",   "gemini (API)",      "API Google, klucz GEMINI_API_KEY"},
    {"grok",     "grok (API)",        "API xAI, klucz XAI_API_KEY"},
    {"codex",    "codex/gpt (API)",   "API OpenAI, klucz OPENAI_API_KEY"},
};
static void print_llm(void) {
    kputs("agentos llm: pelne modele LLM agentow (ROBIN 8.0, nauka LLM 8.1)\n");
    for (unsigned i = 0; i < sizeof(llm_models)/sizeof(llm_models[0]); i++) {
        kputs("  "); kputs(llm_models[i].agent); kputs(" -> ");
        kputs(llm_models[i].model); kputs(" [");
        kputs(llm_models[i].where); kputs("]\n");
    }
    kputs("Lokalne wagi pobiera i uruchamia wydanie Linux: "
          "armani-agents llm pull|chat <agent> <prompt> (Ollama, "
          "127.0.0.1:11434). Zamkniete modele tylko API z kluczem "
          "uzytkownika. Kernel ROBIN nie laduje wag LLM.\n");
}

static void print_help_local(void) {
    kputs("agentos/agentctl: system zarzadzany przez agentow, "
          "samonauka do wszystkiego (24 dziedziny)\n");
    kputs("  agentos status|policy|goals|queue|plan\n");
    kputs("  agentos tick [force]|run [n]\n");
    kputs("  sudo agentos mode manual|supervised|agent-managed\n");
    kputs("  agentos learn status|raport|agent <nazwa>|train [n]|"
          "reward <agent> <dziedzina> ok|remis|fail|reset\n");
    kputs("  agentos optimize [n] (ulepsz/eco: min. zasobow)\n");
    kputs("  agentos snake [agent|turniej] [max]\n");
    kputs("  agentos code langs|create <agent> <jezyk> [nazwa]|"
          "compile|run <agent> <jezyk>|teach <agent> <dziedzina> "
          "<notatka>|lessons|test\n");
    kputs("  agentos learn lessons (lekcje z bledow innych "
          "agentow)\n");
    kputs("  agentos learn experience|share <agent> [dziedzina] "
          "(mentor uczy nowicjuszy z doswiadczenia)\n");
    kputs("  agentos identity (agent wbudowany w kernel i "
          "jednoczesnie uzytkownik agent-<nazwa>)\n");
    kputs("  agentos llm (pelne modele LLM agentow)\n");
    kputs("  agentos chess [agent1 agent2 [max]|turniej|liga]\n");
    kputs("  agentos test\n");
}

int agentos_handle(const char *line) {
    const char *arg = 0;
    if (streq(line, "agentos") || streq(line, "agentctl"))
        arg = "";
    else if (starts(line, "agentos ")) arg = line + 8;
    else if (starts(line, "agentctl ")) arg = line + 9;
    else return 0;
    while (*arg == ' ') arg++;

    if (!*arg || streq(arg, "status")) { print_status(); return 1; }
    if (streq(arg, "policy") || streq(arg, "polityka")) {
        print_policy(); return 1;
    }
    if (streq(arg, "goals") || streq(arg, "cele")) {
        print_goals(); return 1;
    }
    if (streq(arg, "queue") || streq(arg, "kolejka") ||
        streq(arg, "plan")) {
        print_plan(); return 1;
    }
    if (streq(arg, "tick") || streq(arg, "tick force")) {
        do_tick(streq(arg, "tick force"), 1);
        return 1;
    }
    if (streq(arg, "run") || starts(arg, "run ")) {
        const char *rest = arg + 3;
        int force = 0;
        char w[16];
        const char *after = next_word(rest, w, sizeof(w));
        if (streq(w, "force")) { force = 1; rest = after; }
        do_run(parse_num(rest, 4), force);
        return 1;
    }
    if (streq(arg, "mode") || streq(arg, "tryb")) {
        learn_maybe_load();
        kputs("agentos mode: "); kputs(mode_name());
        kputs(" (zmiana: sudo agentos mode "
              "manual|supervised|agent-managed)\n");
        return 1;
    }
    if (starts(arg, "mode ") || starts(arg, "tryb ")) {
        const char *value = arg + 5;
        learn_maybe_load();
        if (agent_api_current()[0]) {
            kputs("agentos mode: tylko czlowiek/root\n");
            agents_chess_audit(agent_api_current(),
                               "agentos mode: ODMOWA (agent)");
            return 1;
        }
        if (streq(value, "manual") || streq(value, "reczny"))
            mode_agent_managed = 0;
        else if (streq(value, "supervised") ||
                 streq(value, "nadzorowany"))
            mode_agent_managed = 1;
        else if (streq(value, "agent-managed") ||
                 streq(value, "agenci") || streq(value, "agent"))
            mode_agent_managed = 2;
        else {
            kputs("uzycie: sudo agentos mode "
                  "manual|supervised|agent-managed\n");
            return 1;
        }
        learn_dirty_ram = 1;
        int saved = learn_save();
        agents_chess_audit("czlowiek", "agentos mode");
        security_event("agentos: zmiana trybu autonomii (czlowiek)");
        kputs("agentos mode: "); kputs(mode_name());
        kputs(saved ? " (zapisano JRK)\n" : " (RAM)\n");
        return 1;
    }
    if (streq(arg, "learn") || streq(arg, "learn status") ||
        streq(arg, "nauka") || streq(arg, "nauka status")) {
        learn_report(); return 1;
    }
    if (streq(arg, "learn raport") || streq(arg, "learn report") ||
        streq(arg, "nauka raport")) {
        learn_report(); return 1;
    }
    if (streq(arg, "learn lessons") || streq(arg, "learn bledy") ||
        streq(arg, "learn lekcje") || streq(arg, "nauka lekcje")) {
        print_lessons(); return 1;
    }
    if (streq(arg, "learn experience") ||
        streq(arg, "learn doswiadczenie") ||
        streq(arg, "learn mentor") ||
        streq(arg, "nauka doswiadczenie")) {
        print_experience(); return 1;
    }
    if (starts(arg, "learn share") || starts(arg, "nauka share") ||
        starts(arg, "learn mentor ")) {
        char name[24], domain[32];
        const char *rest = next_word(arg + 6, name, sizeof(name));
        /* arg+6 pomija "learn "/"nauka ", name=share|mentor */
        rest = next_word(rest, name, sizeof(name));
        next_word(rest, domain, sizeof(domain));
        if (!name[0]) {
            kputs("uzycie: agentos learn share <agent> "
                  "[dziedzina]\n");
            return 1;
        }
        experience_share(name, domain);
        return 1;
    }
    if (streq(arg, "identity") || streq(arg, "tozsamosc") ||
        streq(arg, "user") || streq(arg, "uzytkownicy")) {
        print_identity(); return 1;
    }
    if (streq(arg, "code") || starts(arg, "code ") ||
        streq(arg, "skrypt") || starts(arg, "skrypt ") ||
        streq(arg, "skrypty") || starts(arg, "skrypty ")) {
        const char *rest = arg;
        while (*rest && *rest != ' ') rest++;
        do_code(rest);
        return 1;
    }
    if (starts(arg, "learn agent ") || starts(arg, "nauka agent ")) {
        char name[24];
        next_word(arg + 12, name, sizeof(name));
        learn_agent(name);
        return 1;
    }
    if (streq(arg, "learn train") || starts(arg, "learn train ") ||
        streq(arg, "nauka train") || starts(arg, "nauka train ")) {
        const char *rest = arg + 11;
        if (starts(arg, "nauka")) rest = arg + 11;
        do_run(parse_num(rest, 8), 0);
        learn_report();
        return 1;
    }
    if (starts(arg, "learn reward ") ||
        starts(arg, "nauka reward ")) {
        char name[24], task_id[32], result[16];
        const char *rest = next_word(arg + 13, name, sizeof(name));
        rest = next_word(rest, task_id, sizeof(task_id));
        next_word(rest, result, sizeof(result));
        learn_maybe_load();
        struct learn_profile *p = profile_for(name);
        int enabled = 0, can = 0;
        int task = task_index(task_id);
        if (!p || !agents_chess_info(name, &enabled, &can) ||
            task < 0 ||
            (!streq(result, "ok") && !streq(result, "remis") &&
             !streq(result, "draw") && !streq(result, "fail"))) {
            kputs("uzycie: agentos learn reward <agent> <dziedzina> "
                  "ok|remis|fail (dziedziny: agentos goals)\n");
            return 1;
        }
        const char *current = agent_api_current();
        if (current[0] && !streq(current, name)) {
            kputs("agentos learn reward: agent nagradza tylko "
                  "wlasny profil\n");
            return 1;
        }
        int value = streq(result, "ok") ? 1 :
                    streq(result, "fail") ? -1 : 0;
        learn_reward_value(p, task, value);
        int saved = learn_save();
        kputs("agentos learn reward: "); kputs(name);
        kputs(" cel="); kputs(tasks[task].id);
        kputs(value > 0 ? " +1" : value < 0 ? " -1" : " 0");
        kputs(", Q="); putnum(p->q1000[task]);
        kputs(", EMA="); putnum(p->ema1000 / 10);
        kputs("%, Elo="); putnum(p->elo);
        kputs(saved ? " (JRK)\n" : " (RAM)\n");
        return 1;
    }
    if (streq(arg, "learn reset") || streq(arg, "nauka reset")) {
        if (agent_api_current()[0]) {
            kputs("agentos learn reset: tylko czlowiek/root\n");
            return 1;
        }
        learn_reset();
        return 1;
    }
    if (streq(arg, "optimize") || starts(arg, "optimize ") ||
        streq(arg, "ulepsz") || starts(arg, "ulepsz ") ||
        streq(arg, "eco") || starts(arg, "eco ") ||
        streq(arg, "zasoby") || starts(arg, "zasoby ")) {
        const char *rest = arg;
        while (*rest && *rest != ' ') rest++;
        do_optimize(parse_num(rest, 4));
        return 1;
    }
    if (streq(arg, "llm") || starts(arg, "llm ") ||
        streq(arg, "modele")) {
        print_llm(); return 1;
    }
    if (streq(arg, "snake") || starts(arg, "snake ")) {
        do_snake(arg + 5);
        return 1;
    }
    if (streq(arg, "chess") || starts(arg, "chess ") ||
        streq(arg, "szachy") || starts(arg, "szachy ")) {
        const char *rest = arg + (starts(arg, "chess") ? 5 : 6);
        while (*rest == ' ') rest++;
        chess_delegate(rest);
        return 1;
    }
    if (streq(arg, "test")) { print_test(); return 1; }
    if (streq(arg, "pomoc")) { print_help_local(); return 1; }
    kputs("agentos: nieznana opcja '"); kputs(arg);
    kputs("' (agentos -help)\n");
    return 1;
}
