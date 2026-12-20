/* Biblioteki zarzadzania systemem dla agentow AI: rejestr
   dziedzin + komendy agents lib / agentlib + przyklady
   skryptow. Wykonanie zawsze przez uprawnienia per agent
   i audyt (agents.c: agent_api_run / agent_api_gate);
   zarzadzanie agentami tylko czlowiek/root. */
#include "agentlib.h"

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int starts(const char *s, const char *p) {
    int i = 0; while (p[i]) { if (s[i] != p[i]) return 0; i++; }
    return 1;
}

static const struct agent_lib libs[] = {
    { "system", "odczyt", "info",
      "system: info, wersja kernela, uptime, srodowisko VM/sandbox",
      "armanios.system()" },
    { "getit", "getit (odczyt: list/search)",
      "getit",
      "pakiety getit/apt: list, search, install, remove, upgrade, sources",
      "armanios.getit('list')" },
    { "apt", "getit (odczyt: list/search)",
      "apt",
      "alias apt=getit, takze instalatory .deb (apt install ./plik.deb)",
      "armanios.apt('list')" },
    { "pip", "getit (odczyt: list/search)",
      "pip",
      "python-pip: moduly natywnego Pythona (list/install/upgrade)",
      "armanios.pip('list')" },
    { "disks", "dyski (operacje: security)",
      "disks",
      "dyski/partycje: Disk Director, testdisk, gparted, blkid, JRK",
      "armanios.disks()" },
    { "network", "siec (odczyt: status)",
      "net",
      "siec: net status (aktywne lacze LAN/Wi-Fi/modem USB, ikona paska)/up/down/dhcp/transport/link, ip/ping/ping6/ipv6, curl/wget, ntp",
      "armanios.network('status')" },
    { "tornet", "siec (daemon start/stop/upstream: sudo czlowieka)",
      "tornet",
      "Tor: tor status|catalog|circuit [new], tornet check <host.onion>|curl <url>|lib (lokalny daemon SOCKS5 127.0.0.1:9050, .onion v3; start/stop tylko czlowiek)",
      "armanios.tornet('status')" },
    { "tls", "siec",
      "tls",
      "TLS 1.3 klient: tls <host>[:port]|selftest (X25519+ChaCha20-Poly1305, certyfikat weryfikowany do roota CA, cacerts)",
      "armanios.tls('selftest')" },
    { "security", "security (odczyt: status)",
      "security",
      "bezpieczenstwo kernela: status, test, integrity, mitigations, random, lockdown, auto-update, log audytu, SELinux",
      "armanios.security('status')" },
    { "selinux", "odczyt (polityka: tylko czlowiek/root)",
      "sestatus",
      "SELinux MAC targeted: sestatus, getenforce, konteksty ls -Z/id -Z/ps -Z, booleany (setenforce/chcon/setsebool: czlowiek/root)",
      "armanios.selinux('status')" },
    { "agents", "odczyt (zarzadzanie: tylko czlowiek)",
      "agents",
      "agenci: list, log, gui, providers (add/perm/enable: czlowiek)",
      "armanios.agents('list')" },
    { "tasks", "odczyt (kill: security)",
      "ps",
      "zadania/procesy: ps, taskmgr, kill, focus",
      "armanios.tasks()" },
    { "devices", "odczyt (wlacz/wylacz: security)",
      "devmgr",
      "urzadzenia i sterowniki: devmgr, lsmod, lscpu/lspci/lsusb",
      "armanios.devices()" },
    { "files", "odczyt (zapis JRK: dyski)",
      "pliki",
      "pliki: drzewo folderow, JRK, mc, archiwa, nano/msedit",
      "armanios.files()" },
    { "crypto", "security (odczyt: status)",
      "crypto",
      "szyfrowanie systemu: crypto status/lock/unlock/passwd",
      "armanios.crypto('status')" },
    { "ssh", "security (klient ssh: tylko czlowiek)",
      "sshd",
      "SSH: sshd status/start/stop, ssh-keygen (klient: czlowiek)",
      "armanios.ssh('status')" },
    { "installer", "odczyt (instalacja: tylko czlowiek)",
      "installer",
      "instalator live: kreator i podsumowanie (run: czlowiek+sudo)",
      "armanios.installer('summary')" },
    { "window", "odczyt", "window",
      "okna pulpitu: list, close, minimize, maximize, restore",
      "armanios.window('list')" },
    { "desktop", "odczyt", "desktop",
      "pulpit GUI: ikony aplikacji, monitor zasobow, pasek zadan",
      "armanios.desktop()" },
    { "logs", "odczyt", "security log",
      "logi i audyt: security log, agents log, dmesg, /var/log",
      "armanios.logs()" },
    { "libs", "odczyt",
      "libs",
      "biblioteki systemowe: libs list|show <nazwa>|test (libc/libcrypto/libjson/libsqlite/libnet/libssl/...)",
      "armanios.libs('list')" },
    { "vt", "security (klucz/upload: tylko czlowiek)",
      "vt",
      "VirusTotal CLI: vt file <plik>|hash <hash>|report|sample (analiza lokalna offline, bez wysylki probek)",
      "armanios.vt('file probka-test.txt')" },
    { "mail", "security (login/send: tylko czlowiek)",
      "protonmail",
      "Proton Mail GUI: skrzynka lokalna RAM, lista/czytanie/szkice (login i wysylka: czlowiek, E2E nieaktywne)",
      "armanios.mail('list')" },
    { "browser", "odczyt (test/render/js/button: kod, nawigacja: siec)",
      "browser",
      "silnik przegladarki HTML/CSS/JS: browser status|test|render|dom|links|buttons|console, brave engine|dom|links|click|button|console|js (ring 3 / fallback kernela)",
      "armanios.browser('status')" },
    { "appclass", "odczyt (run/test: kod)",
      "appclass",
      "klasyfikacja aplikacji kernel/userspace/hybryda i pelna funkcjonalnosc: appclass list|show|run|deps|full|verify|test, klasyfikacja instalacji",
      "armanios.appclass('list')" },
    { "languages", "odczyt (wykonanie kodu: jezyki)",
      "languages",
      "kazdy jezyk: Python/Cython/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML: languages list|test, python/rustc/cargo/kotlin/ruby/js/node/java/html",
      "armanios.languages('list')" },
    { "crosslib", "odczyt (call/test: jezyki)",
      "crosslib",
      "biblioteki cross-jezykowe: crosslib list|langs|show|call|bindings|test, jedno ABI C/Python/Rust/Kotlin/Ruby/JS/Java/Node/HTML",
      "armanios.crosslib('list')" },
    { "gcloud", "odczyt (auth/config set/ssh-keys upload: gcloud)",
      "gcloud",
      "Google Cloud CLI: gcloud config|auth|projects|compute|storage|iam|services, klucze SSH agentow do OS Login (tylko publiczne), gsutil/bq ls (token tylko RAM)",
      "armanios.gcloud('info')" },
    { "gitrepo", "odczyt (init/sync/sample/import: git)",
      "repo",
      "git-repo: repo init|sync|list|status|manifest|forall|sample, manifest XML wielu repozytoriow w /mnt/jrk/.repo (bez git clone)",
      "armanios.gitrepo('list')" },
    { "git", "odczyt (init/add/commit/checkout/config/remote: git)",
      "git",
      "git: lokalne repozytorium /mnt/jrk/.git, init/status/add/commit -m/log/branch/checkout/config/remote/show/diff, commity SHA-256 (bez clone/push)",
      "armanios.git('status')" },
    { "programs", "programy (odczyt: appclass list)",
      "appclass",
      "wszystkie programy ArmaniOS: appclass list|show|deps|full|verify, klasyfikacja kernel/userspace/hybryda; uruchomienie programu wymaga uprawnienia programy albo szczegolowego",
      "armanios.programs('list')" },
    { "agentos", "odczyt (tick/run/train/chess: programy, tryb/reset: czlowiek)",
      "agentos",
      "system zarzadzany przez agentow: agentos status|policy|goals|queue|plan|tick|run|learn raport|train|chess|test",
      "armanios.agentos('status')" },
    { "learn", "odczyt (train/reward: programy, reset: czlowiek)",
      "agentos learn",
      "samonauka kazdego agenta do wszystkiego (24 dziedziny): UCB/epsilon-greedy, Q-learning/TD, EMA, Elo, kazda komenda agenta uczy profil, mentor uczy nowicjuszy z doswiadczenia (learn experience), agent wbudowany w kernel i uzytkownik agent-<nazwa>; agentos learn raport|agent <nazwa>|train [n]|experience",
      "armanios.learn('raport')" },
    { "chess", "programy (agent-agent: wlaczony+odczyt)",
      "agentos chess",
      "szachy agent-agent: agentos chess <a1> <a2> [max]|turniej|liga, minimax alfa-beta i wagi TD",
      "armanios.chess('local obserwator 40')" },
    { "update", "security (odczyt: check)",
      "update",
      "aktualizacje newest-wins: update check/status/apply/auto",
      "armanios.update('check')" },
};
#define NLIBS (int)(sizeof(libs) / sizeof(libs[0]))

int agentlib_count(void) { return NLIBS; }
const struct agent_lib *agentlib_get(int i) {
    return (i >= 0 && i < NLIBS) ? &libs[i] : 0;
}
const struct agent_lib *agentlib_find(const char *name) {
    for (int i = 0; i < NLIBS; i++)
        if (streq(libs[i].name, name)) return &libs[i];
    return 0;
}

static void lib_list(void) {
    kputs("Biblioteki zarzadzania systemem dla agentow AI "
          "(Python: import armanios; C: agent_api_run):\n");
    for (int i = 0; i < NLIBS; i++) {
        kputs("  armanios."); kputs(libs[i].name);
        for (int n = slen(libs[i].name); n < 10; n++) kputs(" ");
        kputs(" ["); kputs(libs[i].perm); kputs("] ");
        kputs(libs[i].desc); kputs("\n");
    }
    kputs("Szczegoly: agents lib <nazwa>; przyklad skryptu: "
          "agents lib example <nazwa>\n");
    kputs("Kazde wywolanie: uprawnienia per agent + audyt; "
          "zarzadzanie agentami tylko czlowiek/root.\n");
}

static void lib_show(const struct agent_lib *l) {
    kputs("Biblioteka agenta: armanios."); kputs(l->name); kputs("\n");
    kputs("  opis:         "); kputs(l->desc); kputs("\n");
    kputs("  uprawnienie:  "); kputs(l->perm); kputs("\n");
    kputs("  komenda:      "); kputs(l->base); kputs(" ...\n");
    kputs("  Python:       "); kputs(l->example); kputs("\n");
    kputs("  C:            agent_api_run(\"<agent>\", \"");
    kputs(l->base); kputs(" ...\")\n");
    kputs("  przyklad:     agents lib example ");
    kputs(l->name); kputs("\n");
}

static void lib_example(const struct agent_lib *l) {
    kputs("# przykladowy skrypt agenta AI: "); kputs(l->name);
    kputs(" (uprawnienie: "); kputs(l->perm); kputs(")\n");
    kputs("import armanios\n");
    kputs("print('ArmaniOS', armanios.version())\n");
    kputs(l->example); kputs("\n");
    if (streq(l->name, "getit") || streq(l->name, "apt")) {
        kputs("armanios.getit('search calc')\n");
        kputs("# instalacja wymaga uprawnienia getit:\n");
        kputs("# armanios.getit('install calc')\n");
    } else if (streq(l->name, "system")) {
        kputs("armanios.tasks()\n");
        kputs("armanios.network('status')\n");
        kputs("armanios.logs()\n");
    } else if (streq(l->name, "security")) {
        kputs("armanios.crypto('status')\n");
        kputs("armanios.update('check')\n");
    }
    kputs("# bez uprawnienia wywolanie konczy sie odmowa "
          "i wpisem w audycie (agents log)\n");
}

int agentlib_handle(const char *line) {
    const char *arg = 0;
    if (streq(line, "agents lib") || streq(line, "agents libs") ||
        streq(line, "agentlib") || streq(line, "agentlib list")) {
        lib_list(); return 1;
    }
    if (starts(line, "agents lib ")) arg = line + 11;
    else if (starts(line, "agentlib ")) arg = line + 9;
    else return 0;
    while (*arg == ' ') arg++;
    if (starts(arg, "example ")) {
        const struct agent_lib *l = agentlib_find(arg + 8);
        if (!l) { kputs("agents lib: nieznana biblioteka '");
                  kputs(arg + 8); kputs("' (lista: agents lib)\n");
                  return 1; }
        lib_example(l); return 1;
    }
    const struct agent_lib *l = agentlib_find(arg);
    if (!l) { kputs("agents lib: nieznana biblioteka '");
              kputs(arg); kputs("' (lista: agents lib)\n");
              return 1; }
    lib_show(l);
    return 1;
}
