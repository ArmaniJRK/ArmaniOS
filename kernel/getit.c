/* getit - natywny menedzer pakietow ArmaniOS, wzorowany na APT.
 *
 * Zrodla sieciowe APT sa wpiete (ROBIN 6.3): "getit update"
 * pobiera przez HTTP/HTTPS indeksy InRelease/Release i
 * dists/<suite>/<komponent>/binary-<arch>/Packages ze zrodel
 * typu apt (Kali i dodane przez "getit sources add"), parsuje
 * pakiety (Package/Version/Description/Filename) do indeksu
 * RAM i zapisuje cache na JRK (/mnt/jrk/getit-cache.txt).
 * Pakiety wbudowane aktywuja sie w RAM jak dotad; upgrade
 * bierze wersje z indeksu sieciowego, gdy jest nowsza.
 * Uczciwy zakres: pobieranie i instalacja zawartosci .deb
 * ze zdalnego repo nie jest wpiete (pakiety Debiana/Kali sa
 * skompresowane i na obca architekture), wiec pakiet tylko
 * z indeksu sieciowego da sie listowac/szukac/podgladac,
 * a install raportuje to wprost. Zrodla producentow (strony
 * WWW sterownikow) nie sa repozytoriami APT i update je
 * pomija z komunikatem.
 */
#include "arch.h"
#include "getit.h"
#include "libs.h"
#include "appclass.h"
#include "security.h"
#include "fs.h"
#include "users.h"
#include "netstack.h"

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

static int ends_with(const char *s, const char *suffix);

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
    char net_version[32];       /* wersja z indeksu sieciowego (update) */
    char installed_version[32]; /* wersja po install/upgrade */
};

static void cmd_amd_pkg(const char *args) {
    (void)args;
    kputs("Pakiet AMD (zrodlo amd w getit sources): wpis indeksu, "
          "pobieranie mikrokodu/firmware niedostepne; wykrywanie "
          "sprzetu: amd-info, amd-gpu.\n");
}
static void cmd_lang_pkg(const char *args) {
    (void)args;
    kputs("Pakiet jezyka userspace ArmaniOS: runtime w ring 3, "
          "komendy rustc/cargo/kotlin/ruby/js/node/java/html, "
          "lista: languages list.\n");
}
static void cmd_gcloud_pkg(const char *args) {
    (void)args;
    kputs("Google Cloud CLI (userspace): gcloud, gsutil i bq. Klucze SSH agentow: gcloud compute ssh-keys upload all. "
          "Konfiguracja: gcloud config set project <id>; "
          "token: gcloud auth set-access-token <token>; "
          "pomoc: gcloud -help.\n");
}
static void cmd_gitrepo_pkg(const char *args) {
    (void)args;
    kputs("git-repo (userspace): repo i git-repo. Start: repo sample, "
          "repo sync, repo list; wlasny manifest: repo init -u "
          "<url-manifestu.xml> -b main; pomoc: repo -help.\n");
}
static void cmd_git_pkg(const char *args) {
    (void)args;
    kputs("git (userspace): lokalne repozytorium /mnt/jrk/.git, "
          "commity SHA-256. Start: git init, git add <plik>, "
          "git commit -m <tekst>, git log; wiele repozytoriow: "
          "repo sync; pomoc: git -help.\n");
}
static void cmd_agentos_pkg(const char *args) {
    (void)args;
    kputs("AgentOS (hybryda): system zarzadzany przez agentow, "
          "samonauka kazdego agenta do wszystkiego (24 dziedziny, kazda komenda agenta uczy profil) i szachy agent-agent. "
          "Start: agentos status, agentos plan, agentos tick, "
          "agentos learn raport, agentos chess local obserwator 40; "
          "pomoc: agentos -help.\n");
}
static void cmd_kali(const char *args) {
    (void)args;
    kputs("Pakiet z repozytorium Kali Linux (zrodlo kali w getit "
          "sources). Indeks Kali pobiera 'getit update' przez "
          "HTTP; zawartosci pakietow .deb system nie pobiera "
          "(skompresowane, obca architektura), wiec to wpis "
          "indeksu, nie pobrana zawartosc.\n");
}

/* Wbudowane repozytorium pakietow (indeks). */
static struct package repo[] = {
    { "hello",    "1.0", "powitanie z nazwa architektury",
      "hello", 0, cmd_hello, 0, 0x558FA688u, "1.1", 0, "", "" },
    { "calc",     "1.2", "kalkulator liczb calkowitych: calc <a> <op> <b>",
      "calc", 0, cmd_calc, 0, 0xCA2A7F99u, "1.3", 0, "", "" },
    { "czas",     "0.5", "licznik komend sesji (brak timera w kernelu)",
      "czas", 0, cmd_czas, 0, 0xD3795ABAu, "0.6", 0, "", "" },
    { "notatnik", "0.9", "notatka w RAM: notatka <tekst>, notatka pokazuje",
      "notatka", "hello", cmd_notatka, 0, 0x4F5724EDu, "1.0", 0, "", "" },
    { "los",      "1.1", "losowanie liczby: los [max]",
      "los", 0, cmd_los, 0, 0x25EEA3F3u, "1.2", 0, "", "" },
    { "monitor",  "0.3", "status systemu i zainstalowanych pakietow",
      "monitor", "calc", cmd_monitor, 0, 0xFD50DB58u, "0.4", 0, "", "" },
    { "rust", "1.0", "Rust userspace: rustc i cargo (podzbior ArmaniOS)",
      "rustc", 0, cmd_lang_pkg, 0, 0x10F2802Eu, "1.1", 0, "", "" },
    { "kotlin", "1.0", "Kotlin userspace: kotlin i kotlinc (podzbior)",
      "kotlin", 0, cmd_lang_pkg, 0, 0x108DAE08u, "1.1", 0, "", "" },
    { "ruby", "1.0", "Ruby userspace: interpreter podzbioru",
      "ruby", 0, cmd_lang_pkg, 0, 0xC2F6CE4Du, "1.1", 0, "", "" },
    { "nodejs", "1.0", "Node.js i JavaScript userspace: node i js",
      "node", 0, cmd_lang_pkg, 0, 0xBD1AFE8Bu, "1.1", 0, "", "" },
    { "openjdk", "1.0", "Java userspace: java i javac (podzbior, bez JVM)",
      "java", 0, cmd_lang_pkg, 0, 0x34E62B3Cu, "1.1", 0, "", "" },
    { "html5", "1.0", "HTML userspace: html, Brave i silnik HTML/CSS/JS",
      "html", 0, cmd_lang_pkg, 0, 0x6786C238u, "1.1", 0, "", "" },
    { "google-cloud-cli", "7.2",
      "Google Cloud CLI: gcloud, gsutil i bq (userspace)",
      "gcloud", 0, cmd_gcloud_pkg, 0, 0xA642797Cu, "7.7", 0, "", "" },
    { "git-repo", "7.6",
      "git-repo: repo/git-repo, manifest XML wielu repozytoriow (userspace)",
      "repo", 0, cmd_gitrepo_pkg, 0, 0xDABD2BCDu, "7.7", 0, "", "" },
    { "git", "7.6",
      "git: lokalne repozytorium JRK, commity SHA-256 (userspace)",
      "git", 0, cmd_git_pkg, 0, 0x1CA6C602u, "7.7", 0, "", "" },
    { "agentos", "8.5",
      "AgentOS: system zarzadzany przez agentow, samonauka do wszystkiego (24 dziedziny), uczenie z doswiadczenia i szachy agent-agent (hybryda)",
      "agentos", 0, cmd_agentos_pkg, 0, 0x6DDFE1B9u, "8.5", 0, "", "" },
    /* Pakiety z repozytorium Kali Linux (zrodlo kali ponizej):
       wpisy indeksu; indeks Kali pobiera apt update. */
    { "kali-themes", "2024.4",
      "motywy Kali Linux (repo kali, indeks przez apt update)",
      "kali-themes", 0, cmd_kali, 0, 0x31C37B74u, "2025.1", 0, "", "" },
    { "kali-wallpapers", "2024.4",
      "tapety Kali Linux (repo kali, indeks przez apt update)",
      "kali-wallpapers", 0, cmd_kali, 0, 0x05994AF2u, "2025.1", 0, "", "" },
    { "amd-microcode", "1.0",
      "mikrokod CPU AMD (zrodlo amd, strona producenta)",
      "amd-microcode", 0, cmd_amd_pkg, 0, 0xD6A2EF21u, "1.1", 0, "", "" },
    { "amdgpu-firmware", "1.0",
      "firmware GPU AMD/ATI (zrodlo amd, strona producenta)",
      "amdgpu-firmware", 0, cmd_amd_pkg, 0, 0x593E0E7Du, "1.1", 0, "", "" },
    { "amd-tools", "1.0",
      "narzedzia AMD64: amd-info i amd-gpu (zrodlo amd)",
      "amd-tools", 0, cmd_amd_pkg, 0, 0x0B6CACF8u, "1.1", 0, "", "" },
    { "kali-menu", "2024.4",
      "menu aplikacji Kali Linux (repo kali, indeks przez apt update)",
      "kali-menu", 0, cmd_kali, 0, 0xAC38F5D8u, "2025.1", 0, "", "" },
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


/* ---------- zrodla instalacji (sources) + sterowniki 3rd party ---
   Typy zrodel: builtin (repo w kernelu), apt (repozytorium
   Debian/Kali: update pobiera InRelease + Packages przez
   HTTP/HTTPS), web (strona producenta sterownikow, nie repo
   APT - update pomija z komunikatem). */
#define SRC_BUILTIN 0
#define SRC_APT 1
#define SRC_WEB 2
struct source {
    char name[24];
    char url[128];        /* baza repo (apt) albo adres strony (web) */
    char suite[32];       /* np. kali-rolling (tylko apt) */
    char components[64];  /* np. "main contrib" (tylko apt) */
    int used;
    int kind;
    int last_status;      /* HTTP ostatniego update, 0 = brak */
    int last_pkgs;        /* pakietow sparsowanych przy update */
    int last_bytes;       /* bajtow indeksu Packages */
    int fetched;          /* update probowal pobrac to zrodlo */
};
#define MAX_SOURCES 16
static struct source sources[MAX_SOURCES] = {
    { "armanios", "builtin://armanios/repo", "", "", 1, SRC_BUILTIN,
      0, 0, 0, 0 },
    { "kali", "http://http.kali.org/kali", "kali-rolling",
      "main contrib non-free non-free-firmware", 1, SRC_APT,
      0, 0, 0, 0 },
    { "amd", "https://www.amd.com/en/support/download/drivers.html",
      "", "", 1, SRC_WEB, 0, 0, 0, 0 },
};
static void src_copy(char *d, const char *s, int max) {
    int i = 0;
    while (s && s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static struct source *find_source(const char *name) {
    for (int i = 0; i < MAX_SOURCES; i++)
        if (sources[i].used && streq(sources[i].name, name))
            return &sources[i];
    return 0;
}
/* Dodaj zrodlo: url http(s)://.../sciezka [suite [komponenty]]
   daje zrodlo apt (domyslnie suite "stable", komponent "main");
   adres strony producenta (instalator) daje zrodlo web, chyba
   ze podano suite. Zwraca 1 przy dodaniu, 0 przy duplikacie/braku
   miejsca. */
static int add_source_full(const char *name, const char *url,
                           const char *suite, const char *components) {
    if (find_source(name)) return 0;          /* bez dublowania */
    for (int i = 0; i < MAX_SOURCES; i++) {
        if (sources[i].used) continue;
        struct source *s = &sources[i];
        for (int k = 0; k < (int)sizeof(*s); k++)
            ((unsigned char *)s)[k] = 0;
        src_copy(s->name, name, 24);
        /* url moze byc linia apt: "http://host/repo suite comp..." */
        char base[128];
        int n = 0;
        while (url[n] && url[n] != ' ' && n < 127) {
            base[n] = url[n]; n++;
        }
        base[n] = 0;
        while (n > 0 && base[n - 1] == '/') base[--n] = 0;
        src_copy(s->url, base, 128);
        const char *rest = url + n;
        while (*rest == ' ') rest++;
        char line_suite[32] = "";
        char line_comp[64] = "";
        if (*rest) {
            int m = 0;
            while (rest[m] && rest[m] != ' ' && m < 31) {
                line_suite[m] = rest[m]; m++;
            }
            line_suite[m] = 0;
            rest += m;
            while (*rest == ' ') rest++;
            src_copy(line_comp, rest, 64);
        }
        if (suite && suite[0]) src_copy(s->suite, suite, 32);
        else src_copy(s->suite, line_suite, 32);
        if (components && components[0])
            src_copy(s->components, components, 64);
        else src_copy(s->components, line_comp, 64);
        if (starts(s->url, "builtin://")) s->kind = SRC_BUILTIN;
        else if (s->suite[0]) s->kind = SRC_APT;
        else if (ends_with(s->url, ".html") ||
                 ends_with(s->url, ".htm") ||
                 contains(s->url, "/download") ||
                 contains(s->url, "/support") ||
                 contains(s->url, "/drivers"))
            s->kind = SRC_WEB;
        else {
            s->kind = SRC_APT;
            src_copy(s->suite, "stable", 32);
        }
        if (s->kind == SRC_APT && !s->components[0])
            src_copy(s->components, "main", 64);
        s->used = 1;
        return 1;
    }
    return 0;
}
int getit_add_source(const char *name, const char *url) {
    return add_source_full(name, url, 0, 0);
}
void getit_print_sources(void) {
    kputs("Zrodla instalacji getit (sources):\n");
    for (int i = 0; i < MAX_SOURCES; i++) {
        struct source *s = &sources[i];
        if (!s->used) continue;
        kputs("  deb "); kputs(s->name); kputs(" ");
        kputs(s->url);
        if (s->kind == SRC_APT) {
            kputs(" "); kputs(s->suite);
            kputs(" "); kputs(s->components);
        } else if (s->kind == SRC_BUILTIN)
            kputs(" (wbudowane w kernel)");
        else
            kputs(" (strona producenta, nie repo APT)");
        if (s->fetched) {
            kputs(" [update: HTTP ");
            putnum(s->last_status);
            kputs(", pakietow ");
            putnum(s->last_pkgs);
            kputs("]");
        }
        kputs("\n");
    }
    kputs("getit update pobiera indeksy ze zrodel apt przez "
          "HTTP/HTTPS; dodawanie: sudo getit sources add <nazwa> "
          "<url> [suite] [komponenty], usuwanie: sudo getit "
          "sources remove <nazwa>.\n");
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

/* ---------- indeks sieciowy (apt update) ----------
   Pakiety sparsowane z Packages zrodel apt. Indeks trzymany
   w RAM (max MAX_REMOTE wpisow), cache podsumowania i wpisow
   zapisywany na JRK, jesli zamontowany. Duze repo (Kali)
   przekracza bufor pobrania, wiec parsujemy poczatek indeksu
   i raportujemy obciecie wprost. */
#define MAX_REMOTE 96
struct remote_pkg {
    char name[40];
    char version[32];
    char desc[80];
    char source[24];
    char filename[96];
};
static struct remote_pkg remote_pkgs[MAX_REMOTE];
static int remote_count;
static int index_updated;
static int cache_loaded;

static struct remote_pkg *find_remote(const char *name) {
    for (int i = 0; i < remote_count; i++)
        if (streq(remote_pkgs[i].name, name)) return &remote_pkgs[i];
    return 0;
}
/* Porownanie wersji w stylu Debiana (segmenty numeryczne
   i tekstowe, epoka przed ':' pomijana w porownaniu liczb).
   Zwraca <0, 0, >0. */
static int version_cmp(const char *a, const char *b) {
    while (*a || *b) {
        while (*a && !((*a >= '0' && *a <= '9') ||
                       (*a >= 'a' && *a <= 'z') ||
                       (*a >= 'A' && *a <= 'Z'))) a++;
        while (*b && !((*b >= '0' && *b <= '9') ||
                       (*b >= 'a' && *b <= 'z') ||
                       (*b >= 'A' && *b <= 'Z'))) b++;
        int na = (*a >= '0' && *a <= '9');
        int nb = (*b >= '0' && *b <= '9');
        if (na && nb) {
            long va = 0, vb = 0;
            while (*a >= '0' && *a <= '9') va = va * 10 + (*a++ - '0');
            while (*b >= '0' && *b <= '9') vb = vb * 10 + (*b++ - '0');
            if (va != vb) return va < vb ? -1 : 1;
        } else {
            while (*a && *b && *a == *b &&
                   !(*a >= '0' && *a <= '9')) { a++; b++; }
            if (*a != *b) {
                if (!*a) return -1;
                if (!*b) return 1;
                return *a < *b ? -1 : 1;
            }
        }
    }
    return 0;
}
static const char *pkg_effective_update(struct package *p) {
    if (p->net_version[0] &&
        version_cmp(p->net_version, p->update_version) > 0)
        return p->net_version;
    return p->update_version;
}
static const char *pkg_installed_version(struct package *p) {
    return p->installed_version[0] ? p->installed_version
                                   : p->version;
}
static int pkg_has_update(struct package *p) {
    return version_cmp(pkg_effective_update(p),
                       pkg_installed_version(p)) > 0;
}
/* Po update: wersja z indeksu sieciowego dla pakietow
   wbudowanych, jesli nowsza niz zainstalowana/wbudowana. */
static void refresh_net_versions(void) {
    for (int i = 0; i < NPKG; i++) {
        struct remote_pkg *r = find_remote(repo[i].name);
        repo[i].net_version[0] = 0;
        if (!r) continue;
        src_copy(repo[i].net_version, r->version, 32);
    }
}
/* Parsuj indeks Packages (stanze oddzielone pusta linia).
   Zwraca liczbe dodanych wpisow z tego zrodla. */
static int parse_packages(const char *text, const char *srcname) {
    int added = 0;
    struct remote_pkg cur;
    int have = 0;
    const char *p = text;
    while (*p) {
        const char *line = p;
        while (*p && *p != '\n') p++;
        int len = (int)(p - line);
        if (*p == '\n') p++;
        if (len && line[len - 1] == '\r') len--;
        if (len == 0) {
            if (have && cur.name[0] && cur.version[0]) {
                struct remote_pkg *old = find_remote(cur.name);
                if (old) {
                    if (version_cmp(cur.version, old->version) > 0)
                        *old = cur;
                } else if (remote_count < MAX_REMOTE) {
                    remote_pkgs[remote_count++] = cur;
                    added++;
                }
            }
            have = 0;
            for (int k = 0; k < (int)sizeof(cur); k++)
                ((unsigned char *)&cur)[k] = 0;
            src_copy(cur.source, srcname, 24);
            continue;
        }
        if (!have) {
            have = 1;
            for (int k = 0; k < (int)sizeof(cur); k++)
                ((unsigned char *)&cur)[k] = 0;
            src_copy(cur.source, srcname, 24);
        }
        struct { const char *field; char *dst; int max; } fields[4] = {
            { "Package:", cur.name, 40 },
            { "Version:", cur.version, 32 },
            { "Description:", cur.desc, 80 },
            { "Filename:", cur.filename, 96 },
        };
        for (int f = 0; f < 4; f++) {
            int fl = 0;
            while (fields[f].field[fl]) fl++;
            if (len <= fl) continue;
            int same = 1;
            for (int k = 0; k < fl; k++)
                if (line[k] != fields[f].field[k]) same = 0;
            if (!same) continue;
            int v = fl;
            while (v < len && line[v] == ' ') v++;
            int o = 0;
            while (v + o < len && o < fields[f].max - 1) {
                fields[f].dst[o] = line[v + o]; o++;
            }
            fields[f].dst[o] = 0;
        }
    }
    return added;
}
/* Pole z InRelease/Release (Suite/Codename/Date/Architectures). */
static void release_field(const char *text, const char *field,
                          char *dst, int max) {
    dst[0] = 0;
    int fl = 0;
    while (field[fl]) fl++;
    const char *p = text;
    while (*p) {
        const char *line = p;
        while (*p && *p != '\n') p++;
        int len = (int)(p - line);
        if (*p == '\n') p++;
        if (len <= fl) continue;
        int same = 1;
        for (int k = 0; k < fl; k++)
            if (line[k] != field[k]) same = 0;
        if (!same) continue;
        int v = fl;
        while (v < len && line[v] == ' ') v++;
        int o = 0;
        while (v + o < len && o < max - 1 && line[v + o] != '\r') {
            dst[o] = line[v + o]; o++;
        }
        dst[o] = 0;
        return;
    }
}
static void url_join(char *dst, int max, const char *base,
                     const char *path) {
    int n = 0;
    while (base[n] && n < max - 1) { dst[n] = base[n]; n++; }
    const char *p = path;
    while (*p && n < max - 1) dst[n++] = *p++;
    dst[n] = 0;
}
static const char *deb_arch(void) {
    const char *a = arch_name();
    if (starts(a, "arm64")) return "arm64";
    if (starts(a, "arm")) return "armhf";
    return "amd64";
}
#define IDX_BUF_MAX 24576
static char idx_buf[IDX_BUF_MAX];
/* Pobierz URL do idx_buf; zwraca dlugosc albo -1, status HTTP. */
static int fetch_index(const char *url, int *status) {
    *status = 0;
    if (starts(url, "https://"))
        return netstack_https_get(url, idx_buf, IDX_BUF_MAX, status);
    return netstack_http_get(url, idx_buf, IDX_BUF_MAX, status);
}
/* Cache indeksu na JRK: naglowek + wpisy "nazwa wersja zrodlo".
   Zapis tylko gdy JRK zamontowany; odczyt leniwie przy
   list/search/show, gdy indeks RAM jest pusty. */
static void cache_save(void) {
    if (!fs_jrk_mounted()) return;
    static char buf[8192];
    int n = 0;
    const char *hdr = "# getit cache indeksu sieciowego\n";
    while (hdr[n] && n < 8100) { buf[n] = hdr[n]; n++; }
    for (int i = 0; i < remote_count && n < 8000; i++) {
        const char *parts[3] = { remote_pkgs[i].name,
                                 remote_pkgs[i].version,
                                 remote_pkgs[i].source };
        for (int k = 0; k < 3; k++) {
            const char *s = parts[k];
            while (*s && n < 8100) buf[n++] = *s++;
            if (n < 8100) buf[n++] = k < 2 ? ' ' : '\n';
        }
    }
    buf[n] = 0;
    if (fs_jrk_write("/mnt/jrk/getit-cache.txt", buf) >= 0)
        kputs("Cache indeksu zapisany: /mnt/jrk/getit-cache.txt\n");
}
static void cache_load(void) {
    if (cache_loaded || remote_count > 0) return;
    cache_loaded = 1;
    if (!fs_jrk_mounted()) return;
    static char buf[8192];
    int len = fs_jrk_read("/mnt/jrk/getit-cache.txt", buf,
                          (int)sizeof(buf));
    if (len <= 0) return;
    const char *p = buf;
    while (*p && remote_count < MAX_REMOTE) {
        const char *line = p;
        while (*p && *p != '\n') p++;
        int llen = (int)(p - line);
        if (*p == '\n') p++;
        if (llen <= 0 || line[0] == '#') continue;
        struct remote_pkg *r = &remote_pkgs[remote_count];
        for (int k = 0; k < (int)sizeof(*r); k++)
            ((unsigned char *)r)[k] = 0;
        char *dst[3] = { r->name, r->version, r->source };
        int maxs[3] = { 40, 32, 24 };
        int f = 0, o = 0;
        for (int i = 0; i < llen && f < 3; i++) {
            if (line[i] == ' ') { dst[f][o] = 0; f++; o = 0; continue; }
            if (o < maxs[f] - 1) dst[f][o++] = line[i];
        }
        if (f < 3) dst[f][o] = 0;
        if (r->name[0] && r->version[0]) remote_count++;
    }
    if (remote_count > 0) {
        index_updated = 1;
        refresh_net_versions();
    }
}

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
    kputs("  getit sources add <nazwa> <url> [suite] [komponenty]\n");
    kputs("                        - dodaj zrodlo apt (sudo)\n");
    kputs("  getit sources remove <nazwa> - usun zrodlo (sudo)\n");
    kputs("  getit drivers         - sterowniki 3rd party (producenci)\n");
    kputs("  getit install <plik.deb> - instalator .deb (sudo)\n");
    kputs("  apt = alias getit (apt install ./plik.deb)\n");
    kputs("  dpkg -i/-l/-r/--info/--example - pakiety .deb\n");
    kputs("update pobiera indeksy InRelease/Packages ze zrodel apt\n");
    kputs("przez HTTP/HTTPS (cache: /mnt/jrk/getit-cache.txt).\n");
    kputs("Zawartosci .deb ze zdalnego repo system nie pobiera\n");
    kputs("(skompresowane, obca architektura); pakiety wbudowane\n");
    kputs("aktywuja sie w RAM i znikaja po reboot.\n");
}

static void print_pkg_line(struct package *p) {
    kputs(p->installed ? (pkg_has_update(p)
                                      ? "[aktualizacja]  "
                                      : "[aktualny]      ")
                       : "[dostepny]      ");
    kputs(p->name);
    kputs(" ");
    kputs(pkg_installed_version(p));
    if (p->installed && pkg_has_update(p)) {
        kputs(" -> "); kputs(pkg_effective_update(p));
        if (p->net_version[0] &&
            streq(pkg_effective_update(p), p->net_version))
            kputs(" (indeks sieciowy)");
    }
    kputs(" - ");
    kputs(p->desc);
    kputs("\n");
}
static void print_remote_line(struct remote_pkg *r) {
    kputs("[indeks "); kputs(r->source); kputs("] ");
    kputs(r->name); kputs(" "); kputs(r->version);
    if (r->desc[0]) { kputs(" - "); kputs(r->desc); }
    kputs("\n");
}

/* apt/getit update: indeks wbudowany + pobranie indeksow
   ze zrodel apt przez HTTP/HTTPS. Blad jednego zrodla nie
   kasuje pozostalych; wszystko audytowane. */
static void do_update(void) {
    if (security_lockdown_active()) {
        kputs("getit: tryb lockdown - update zablokowany\n");
        security_event("getit update: ODMOWA (lockdown)");
        return;
    }
    index_updated = 1;
    remote_count = 0;
    cache_loaded = 1;
    kputs("Pobieranie indeksu pakietow...\n");
    kputs("  armanios (wbudowane): pakietow ");
    putnum(NPKG);
    kputs("\n");
    int have_net = netstack_ensure();
    int ok_sources = 0, fail_sources = 0;
    for (int i = 0; i < MAX_SOURCES; i++) {
        struct source *s = &sources[i];
        if (!s->used || s->kind == SRC_BUILTIN) continue;
        if (s->kind == SRC_WEB) {
            kputs("  "); kputs(s->name);
            kputs(": pominieto (strona producenta, nie repo APT)\n");
            continue;
        }
        s->fetched = 1;
        s->last_status = 0;
        s->last_pkgs = 0;
        s->last_bytes = 0;
        if (!have_net) {
            kputs("  "); kputs(s->name);
            kputs(": BLAD brak sieci (DHCP nieudane)\n");
            fail_sources++;
            continue;
        }
        /* InRelease, a przy 404 Release */
        char url[256], path[160];
        int status = 0;
        url_join(path, 160, "/dists/", s->suite);
        url_join(path, 160, path, "/InRelease");
        url_join(url, 256, s->url, path);
        int n = fetch_index(url, &status);
        if (n < 0 || status == 404) {
            url_join(path, 160, "/dists/", s->suite);
            url_join(path, 160, path, "/Release");
            url_join(url, 256, s->url, path);
            n = fetch_index(url, &status);
        }
        if (n < 0 || status != 200) {
            kputs("  "); kputs(s->name);
            kputs(": BLAD pobierania Release (HTTP ");
            putnum(status);
            kputs(") "); kputs(url); kputs("\n");
            s->last_status = status;
            fail_sources++;
            security_event("getit update: blad zrodla apt (Release)");
            continue;
        }
        char suite_name[64], date[64];
        release_field(idx_buf, "Codename:", suite_name, 64);
        if (!suite_name[0])
            release_field(idx_buf, "Suite:", suite_name, 64);
        release_field(idx_buf, "Date:", date, 64);
        kputs("  "); kputs(s->name); kputs(": Release OK");
        if (suite_name[0]) { kputs(" ("); kputs(suite_name); kputs(")"); }
        if (date[0]) { kputs(", "); kputs(date); }
        kputs("\n");
        /* Packages per komponent */
        int src_pkgs = 0, src_bytes = 0, truncated = 0;
        const char *comp = s->components;
        while (*comp) {
            char cname[32];
            int m = 0;
            while (comp[m] && comp[m] != ' ' && m < 31) {
                cname[m] = comp[m]; m++;
            }
            cname[m] = 0;
            comp += m;
            while (*comp == ' ') comp++;
            if (!cname[0]) continue;
            url_join(path, 160, "/dists/", s->suite);
            url_join(path, 160, path, "/");
            url_join(path, 160, path, cname);
            url_join(path, 160, path, "/binary-");
            url_join(path, 160, path, deb_arch());
            url_join(path, 160, path, "/Packages");
            url_join(url, 256, s->url, path);
            status = 0;
            n = fetch_index(url, &status);
            if (n < 0 || status != 200) {
                kputs("    "); kputs(cname);
                kputs(": BLAD Packages (HTTP ");
                putnum(status); kputs(")\n");
                continue;
            }
            if (n >= IDX_BUF_MAX - 1) truncated = 1;
            src_bytes += n;
            int before = remote_count;
            parse_packages(idx_buf, s->name);
            src_pkgs += remote_count - before;
            s->last_status = status;
        }
        s->last_pkgs = src_pkgs;
        s->last_bytes = src_bytes;
        if (src_bytes > 0) ok_sources++;
        else fail_sources++;
        kputs("    pakietow w indeksie: ");
        putnum(src_pkgs);
        kputs(" ("); putnum(src_bytes); kputs(" B");
        if (truncated)
            kputs(", indeks wiekszy niz bufor - sparsowano poczatek");
        kputs(")\n");
    }
    refresh_net_versions();
    cache_save();
    kputs("Czytanie list pakietow... Gotowe. Pakietow wbudowanych: ");
    putnum(NPKG);
    kputs(", w indeksie sieciowym: ");
    putnum(remote_count);
    kputs(" (zrodla apt OK: ");
    putnum(ok_sources);
    kputs(", bledy: ");
    putnum(fail_sources);
    kputs(")\n");
    security_event("getit update: indeksy zrodel apt pobrane");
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
    src_copy(p->installed_version, p->version, 32);
    kputs("Gotowe. Nowa komenda w shellu: ");
    kputs(p->command);
    kputs("\n");
    appclass_install_event("getit", p->name, p->desc, p->command);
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
    p->installed = 0; p->upgraded = 0; p->installed_version[0] = 0;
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
        } else if (starts(name, "control.tar") ||
                   starts(name, "data.tar")) {
            int is_data = starts(name, "data.tar");
            if (is_data) info->has_data = 1;
            else info->has_control = 1;
            if (streq(name, "control.tar") || streq(name, "data.tar"))
                parse_tar(body, size, is_data, info);
            else if (streq(name, "control.tar.gz") ||
                     streq(name, "data.tar.gz")) {
                static unsigned char plain[65536];
                int pn = lib_gzip_decompress(body, size, plain,
                                             sizeof(plain));
                if (pn < 0) info->compressed = 1;
                else parse_tar(plain, pn, is_data, info);
            } else info->compressed = 1;
        }
        off += 60 + size + (size & 1);
    }
    if (!info->has_binary || !info->has_control || !info->has_data) {
        kputs("deb: niepelny pakiet (wymagane debian-binary, "
              "control.tar, data.tar)\n");
        return 0;
    }
    if (info->compressed) {
        kputs("deb: czlon skompresowany inaczej niz .gz albo "
              "uszkodzony gzip - obslugiwane .tar i .tar.gz "
              "(inflate), .xz/.zst nie\n");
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
    appclass_install_event("deb", p->name, p->desc, p->payload);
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

/* appclass ensure (7.0): zainstaluj brakujacy pakiet wymagany
   przez sklasyfikowany program. Zwraca 1, gdy pakiet istnieje
   i jest zainstalowany po wywolaniu (lockdown/integralnosc
   obsluguje do_install). */
int getit_ensure_package(const char *name) {
    struct package *pkg = find_pkg(name);
    if (!pkg) return 0;
    if (!pkg->installed) do_install(pkg, 0);
    return pkg->installed;
}
int getit_package_installed(const char *name) {
    struct package *pkg = find_pkg(name);
    return pkg && pkg->installed;
}
int getit_package_exists(const char *name) {
    return find_pkg(name) != 0;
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
    if (starts(rest, "sources add ")) {
        /* sources add <nazwa> <url> [suite] [komponenty...] */
        char name[24], url[128], suite[32], comps[64];
        name[0] = url[0] = suite[0] = comps[0] = 0;
        const char *p = rest + 12;
        char *dsts[3] = { name, url, suite };
        int maxs[3] = { 24, 128, 32 };
        for (int f = 0; f < 3 && *p; f++) {
            int o = 0;
            while (*p && *p != ' ') {
                if (o < maxs[f] - 1) dsts[f][o++] = *p;
                p++;
            }
            dsts[f][o] = 0;
            while (*p == ' ') p++;
        }
        src_copy(comps, p, 64);
        if (!name[0] || !url[0]) {
            kputs("uzycie: sudo getit sources add <nazwa> <url> "
                  "[suite] [komponenty]\n");
            return 1;
        }
        if (security_lockdown_active()) {
            kputs("getit: tryb lockdown - zrodla zablokowane\n");
            security_event("getit sources add: ODMOWA (lockdown)");
            return 1;
        }
        if (add_source_full(name, url, suite, comps)) {
            struct source *s = find_source(name);
            kputs("Dodano zrodlo "); kputs(name); kputs(": ");
            kputs(s->url);
            if (s->kind == SRC_APT) {
                kputs(" "); kputs(s->suite);
                kputs(" "); kputs(s->components);
                kputs(" (apt, pobierze je getit update)");
            } else kputs(" (strona producenta)");
            kputs("\n");
            security_event("getit sources add: dodano zrodlo");
        } else {
            kputs("getit: zrodlo juz istnieje albo brak miejsca: ");
            kputs(name); kputs("\n");
        }
        return 1;
    }
    if (starts(rest, "sources remove ")) {
        const char *name = rest + 15;
        struct source *s = find_source(name);
        if (!s) {
            kputs("getit: brak zrodla: "); kputs(name); kputs("\n");
            return 1;
        }
        if (s->kind == SRC_BUILTIN) {
            kputs("getit: zrodla wbudowanego nie da sie usunac\n");
            return 1;
        }
        if (security_lockdown_active()) {
            kputs("getit: tryb lockdown - zrodla zablokowane\n");
            security_event("getit sources remove: ODMOWA (lockdown)");
            return 1;
        }
        s->used = 0;
        kputs("Usunieto zrodlo "); kputs(name); kputs("\n");
        security_event("getit sources remove: usunieto zrodlo");
        return 1;
    }
    if (streq(rest, "drivers") || streq(rest, "drivers 3rdparty")) {
        kputs("Sterowniki 3rd party - producenci i zrodla instalacji:\n");
        for (int i = 0; i < getit_thirdparty_count(); i++) {
            kputs("  "); kputs(getit_thirdparty_id(i));
            kputs(" - "); kputs(getit_thirdparty_name(i));
            kputs("\n      "); kputs(getit_thirdparty_url(i));
            kputs("\n");
        }
        kputs("Wybor podczas instalacji: installer drivers; "
              "strony producentow nie sa repo APT, getit update "
              "pobiera indeksy tylko ze zrodel apt.\n");
        return 1;
    }
    if (streq(rest, "update")) { do_update(); return 1; }
    if (streq(rest, "list")) {
        cache_load();
        if (!index_updated)
            kputs("(indeks nie odswiezony - wpisz 'getit update')\n");
        for (int i = 0; i < NPKG; i++) print_pkg_line(&repo[i]);
        int remote_only = 0;
        for (int i = 0; i < remote_count; i++)
            if (!find_pkg(remote_pkgs[i].name)) remote_only++;
        if (remote_only) {
            kputs("Pakiety z indeksu sieciowego (");
            putnum(remote_only);
            kputs(", bez wbudowanego odpowiednika):\n");
            for (int i = 0; i < remote_count; i++)
                if (!find_pkg(remote_pkgs[i].name))
                    print_remote_line(&remote_pkgs[i]);
        }
        kputs("Pakiety .deb zainstalowane:\n");
        deb_list_installed();
        return 1;
    }
    if (starts(rest, "search ")) {
        cache_load();
        const char *q = rest + 7;
        int found = 0;
        for (int i = 0; i < NPKG; i++) {
            if (contains(repo[i].name, q) || contains(repo[i].desc, q)) {
                print_pkg_line(&repo[i]);
                found++;
            }
        }
        for (int i = 0; i < remote_count; i++) {
            if (find_pkg(remote_pkgs[i].name)) continue;
            if (contains(remote_pkgs[i].name, q) ||
                contains(remote_pkgs[i].desc, q)) {
                print_remote_line(&remote_pkgs[i]);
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
        cache_load();
        struct package *p = find_pkg(rest + 5);
        if (!p) {
            struct remote_pkg *r = find_remote(rest + 5);
            if (!r) { kputs("E: Nie znaleziono pakietu: "); kputs(rest + 5); kputs("\n"); return 1; }
            kputs("Package: "); kputs(r->name); kputs("\n");
            kputs("Version: "); kputs(r->version); kputs("\n");
            kputs("Status: tylko indeks sieciowy (zrodlo ");
            kputs(r->source); kputs("), niezainstalowany\n");
            if (r->filename[0]) {
                kputs("Filename: "); kputs(r->filename); kputs("\n");
            }
            kputs("Description: "); kputs(r->desc); kputs("\n");
            kputs("Instalacja zawartosci .deb ze zdalnego repo "
                  "niedostepna (skompresowana, obca architektura).\n");
            return 1;
        }
        kputs("Package: "); kputs(p->name); kputs("\n");
        kputs("Version: "); kputs(pkg_installed_version(p)); kputs("\n");
        if (p->net_version[0]) {
            kputs("Version (indeks sieciowy): ");
            kputs(p->net_version); kputs("\n");
        }
        kputs("Status: "); kputs(p->installed ? "zainstalowany (RAM)" : "niezainstalowany"); kputs("\n");
        kputs("Komenda: "); kputs(p->command); kputs("\n");
        if (p->depends) { kputs("Depends: "); kputs(p->depends); kputs("\n"); }
        kputs("Description: "); kputs(p->desc); kputs("\n");
        return 1;
    }
    if (starts(rest, "install ")) {
        if (ends_with(rest + 8, ".deb"))
            return deb_install_file(rest + 8);
        cache_load();
        struct package *p = find_pkg(rest + 8);
        if (!p) {
            struct remote_pkg *r = find_remote(rest + 8);
            if (r) {
                kputs("E: "); kputs(r->name); kputs(" ");
                kputs(r->version);
                kputs(" jest tylko w indeksie sieciowym (zrodlo ");
                kputs(r->source);
                kputs("). Instalacja zawartosci .deb ze zdalnego "
                      "repo niedostepna: pakiety sa skompresowane "
                      "i na obca architekture.\n");
                security_event("getit install: pakiet tylko "
                               "z indeksu sieciowego, odmowa");
                return 1;
            }
            kputs("E: Nie znaleziono pakietu: "); kputs(rest + 8); kputs("\n"); return 1;
        }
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
            if (!pkg_has_update(p)) {
                kputs(p->name); kputs(" ");
                kputs(pkg_installed_version(p));
                kputs(" juz najnowszy (newest-wins, bez dublowania)\n");
            } else {
                kputs("Aktualizowanie "); kputs(p->name);
                kputs(" "); kputs(pkg_installed_version(p));
                kputs(" -> "); kputs(pkg_effective_update(p));
                if (p->net_version[0] &&
                    streq(pkg_effective_update(p), p->net_version))
                    kputs(" (indeks sieciowy)");
                kputs("...\n");
                src_copy(p->installed_version,
                         pkg_effective_update(p), 32);
                p->upgraded = 1;
                kputs("Gotowe: "); kputs(p->name); kputs(" ");
                kputs(pkg_installed_version(p)); kputs("\n");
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
    return pkg_installed_version(&repo[i]);
}
const char *getit_pkg_update_version(int i) {
    return pkg_effective_update(&repo[i]);
}
int getit_pkg_installed(int i) { return repo[i].installed; }
int getit_pkg_upgraded(int i) {
    return repo[i].installed && !pkg_has_update(&repo[i]);
}
