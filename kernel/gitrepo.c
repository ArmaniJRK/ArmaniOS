/* git-repo (repo) w ArmaniOS, ROBIN 7.5.
   Zakres i uczciwe limity: kernel/gitrepo.h. */
#include "gitrepo.h"
#include "fs.h"
#include "netstack.h"
#include "security.h"
#include "drivers.h"

static int streq_(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts_(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy_(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void scat_(char *d, const char *s, int max) {
    int n = slen_(d); scpy_(d + n, s, max - n);
}
static const char *skip_sp(const char *s) {
    while (*s == ' ') s++;
    return s;
}
static const char *next_tok(const char *arg, char *tok, int max) {
    arg = skip_sp(arg);
    int n = 0;
    while (arg[n] && arg[n] != ' ' && n < max - 1) {
        tok[n] = arg[n]; n++;
    }
    tok[n] = 0;
    return skip_sp(arg + n);
}
static void putnum_(int v) {
    char rev[12], nb[12]; int r = 0, i = 0;
    if (!v) rev[r++] = '0';
    while (v) { rev[r++] = (char)('0' + v % 10); v /= 10; }
    while (r) nb[i++] = rev[--r];
    nb[i] = 0;
    kputs(nb);
}
static int ends_xml(const char *s) {
    int n = slen_(s);
    return n > 4 && streq_(s + n - 4, ".xml");
}

/* ---------- konfiguracja .repo/config ---------- */
static char cfg_url[160];
static char cfg_branch[64] = "main";
static char cfg_manifest[64] = "default.xml";
static int cfg_loaded;

static void cfg_save(void) {
    if (!fs_jrk_mounted()) return;
    fs_jrk_mkdir("/mnt/jrk/.repo");
    char buf[320]; buf[0] = 0;
    scat_(buf, "manifest-url=", sizeof(buf));
    scat_(buf, cfg_url, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    scat_(buf, "manifest-branch=", sizeof(buf));
    scat_(buf, cfg_branch, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    scat_(buf, "manifest-name=", sizeof(buf));
    scat_(buf, cfg_manifest, sizeof(buf)); scat_(buf, "\n", sizeof(buf));
    fs_jrk_write("/mnt/jrk/.repo/config", buf);
}
static void cfg_load(void) {
    if (cfg_loaded) return;
    cfg_loaded = 1;
    if (!fs_jrk_mounted()) return;
    static char buf[512];
    int n = fs_jrk_read("/mnt/jrk/.repo/config", buf, sizeof(buf));
    if (n <= 0) return;
    const char *p = buf;
    while (*p) {
        char key[32], val[160];
        int ki = 0;
        while (*p && *p != '=' && *p != '\n' && ki < 31) key[ki++] = *p++;
        key[ki] = 0;
        if (*p != '=') { while (*p && *p != '\n') p++; if (*p) p++; continue; }
        p++;
        int vi = 0;
        while (*p && *p != '\n' && vi < 159) val[vi++] = *p++;
        val[vi] = 0;
        if (*p == '\n') p++;
        if (streq_(key, "manifest-url")) scpy_(cfg_url, val, sizeof(cfg_url));
        else if (streq_(key, "manifest-branch") && val[0])
            scpy_(cfg_branch, val, sizeof(cfg_branch));
        else if (streq_(key, "manifest-name") && val[0])
            scpy_(cfg_manifest, val, sizeof(cfg_manifest));
    }
}

/* ---------- parser manifestu XML ---------- */
#define MAX_PROJECTS 32
#define MAX_REMOTES 8
struct project {
    char name[64]; char path[64]; char remote[32]; char revision[64];
};
struct remote { char name[32]; char fetch[128]; };
static struct project projects[MAX_PROJECTS];
static struct remote remotes[MAX_REMOTES];
static int nprojects, nremotes;
static char def_remote[32], def_revision[64];

/* Wartosc atrybutu attr="..." w tagu [tag, tag+len). */
static int attr_val(const char *tag, int len, const char *attr,
                    char *out, int max) {
    int alen = slen_(attr);
    for (int i = 0; i + alen + 1 < len; i++) {
        int ok = 1;
        for (int j = 0; j < alen; j++)
            if (tag[i + j] != attr[j]) { ok = 0; break; }
        if (!ok || tag[i + alen] != '=') continue;
        if (i > 0 && tag[i - 1] != ' ' && tag[i - 1] != '\t' &&
            tag[i - 1] != '\n') continue;
        const char *v = tag + i + alen + 1;
        int rem = len - (i + alen + 1);
        if (rem < 2 || (v[0] != '"' && v[0] != '\'')) continue;
        char q = v[0]; v++; rem--;
        int n = 0;
        while (n < rem && v[n] != q && n < max - 1) { out[n] = v[n]; n++; }
        out[n] = 0;
        return 1;
    }
    out[0] = 0;
    return 0;
}

/* Parsuje manifest XML do tablic projects/remotes.
   Zwraca liczbe projektow. */
static int parse_manifest(const char *xml) {
    nprojects = 0; nremotes = 0;
    def_remote[0] = 0; def_revision[0] = 0;
    const char *p = xml;
    while (*p) {
        const char *lt = p;
        while (*lt && *lt != '<') lt++;
        if (!*lt) break;
        const char *gt = lt;
        while (*gt && *gt != '>') gt++;
        if (!*gt) break;
        int len = (int)(gt - lt);
        if (starts_(lt, "<remote ") && nremotes < MAX_REMOTES) {
            struct remote *r = &remotes[nremotes];
            attr_val(lt, len, "name", r->name, sizeof(r->name));
            attr_val(lt, len, "fetch", r->fetch, sizeof(r->fetch));
            if (r->name[0]) nremotes++;
        } else if (starts_(lt, "<default ")) {
            attr_val(lt, len, "remote", def_remote, sizeof(def_remote));
            attr_val(lt, len, "revision", def_revision,
                     sizeof(def_revision));
        } else if (starts_(lt, "<project ") &&
                   nprojects < MAX_PROJECTS) {
            struct project *pr = &projects[nprojects];
            attr_val(lt, len, "name", pr->name, sizeof(pr->name));
            attr_val(lt, len, "path", pr->path, sizeof(pr->path));
            attr_val(lt, len, "remote", pr->remote, sizeof(pr->remote));
            attr_val(lt, len, "revision", pr->revision,
                     sizeof(pr->revision));
            if (!pr->path[0]) scpy_(pr->path, pr->name, sizeof(pr->path));
            if (!pr->remote[0]) scpy_(pr->remote, def_remote,
                                      sizeof(pr->remote));
            if (!pr->revision[0]) scpy_(pr->revision, def_revision,
                                        sizeof(pr->revision));
            if (pr->name[0]) nprojects++;
        }
        p = gt + 1;
    }
    return nprojects;
}

static const char *remote_fetch(const char *name) {
    for (int i = 0; i < nremotes; i++)
        if (streq_(remotes[i].name, name)) return remotes[i].fetch;
    return "";
}
/* Adres repozytorium projektu: fetch + name (+ .git). */
static void project_url(const struct project *pr, char *out, int max) {
    out[0] = 0;
    const char *fetch = remote_fetch(pr->remote);
    scat_(out, fetch, max);
    int n = slen_(out);
    if (n && out[n - 1] != '/') scat_(out, "/", max);
    scat_(out, pr->name, max);
    n = slen_(out);
    if (!(n > 4 && streq_(out + n - 4, ".git"))) scat_(out, ".git", max);
}

/* Nazwa pliku markera: sciezka projektu bez '/' i kropek. */
static void marker_name(const char *path, char *out, int max) {
    int n = 0;
    for (int i = 0; path[i] && n < max - 5; i++) {
        char c = path[i];
        if (c == '/' || c == '.' || c == ' ') c = '-';
        out[n++] = c;
    }
    out[n] = 0;
    scat_(out, ".txt", max);
}

static const char sample_manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<manifest>\n"
    "  <remote name=\"origin\" fetch=\"https://github.com/ArmaniJRK\" />\n"
    "  <default remote=\"origin\" revision=\"main\" />\n"
    "  <project name=\"ArmaniOS\" path=\"ArmaniOS\" />\n"
    "  <project name=\"dyskretny-komunikator\""
    " path=\"dyskretny-komunikator\" />\n"
    "</manifest>\n";

int gitrepo_selftest(void) {
    int ok = 1;
    int n = parse_manifest(sample_manifest);
    ok = ok && n == 2 && nremotes == 1;
    ok = ok && streq_(projects[0].name, "ArmaniOS");
    ok = ok && streq_(projects[0].remote, "origin");
    ok = ok && streq_(projects[0].revision, "main");
    char url[192];
    project_url(&projects[0], url, sizeof(url));
    ok = ok && streq_(url, "https://github.com/ArmaniJRK/ArmaniOS.git");
    char mk[40];
    marker_name("platform/build", mk, sizeof(mk));
    ok = ok && streq_(mk, "platform-build.txt");
    ok = ok && ends_xml("https://x.pl/default.xml") &&
         !ends_xml("https://x.pl/manifest");
    return ok;
}

/* ---------- komendy ---------- */
static void print_version(void) {
    kputs("repo version " KERNEL_VERSION
          " (git-repo, ArmaniOS/ROBIN " KERNEL_VERSION
          ", port userspace)\n");
    kputs("git-repo " KERNEL_VERSION
          " (init/sync/list/status/manifest/forall/sample)\n");
}
static void print_usage(void) {
    kputs("repo init -u <url-manifestu.xml> [-b galaz] [-m plik.xml]\n");
    kputs("repo sync [projekt...] [-jN] [--force-sync]\n");
    kputs("repo list|status|manifest|forall|sample|test|version\n");
    kputs("repo manifest import <plik.xml> - manifest z JRK\n");
    kputs("pomoc: repo -help, man repo\n");
}

static int cmd_init(const char *arg) {
    char url[160] = "", branch[64] = "", manifest[64] = "";
    while (*arg) {
        char tok[160];
        const char *rest = next_tok(arg, tok, sizeof(tok));
        if (streq_(tok, "-u") || streq_(tok, "--manifest-url"))
            rest = next_tok(rest, url, sizeof(url));
        else if (starts_(tok, "--manifest-url="))
            scpy_(url, tok + 15, sizeof(url));
        else if (streq_(tok, "-b") || streq_(tok, "--manifest-branch"))
            rest = next_tok(rest, branch, sizeof(branch));
        else if (starts_(tok, "--manifest-branch="))
            scpy_(branch, tok + 18, sizeof(branch));
        else if (streq_(tok, "-m") || streq_(tok, "--manifest-name"))
            rest = next_tok(rest, manifest, sizeof(manifest));
        else if (starts_(tok, "--depth"))
            rest = next_tok(rest, tok, sizeof(tok));
        arg = rest;
    }
    if (!url[0]) {
        kputs("repo init: brak -u <url-manifestu>. Przyklad:\n");
        kputs("  repo init -u https://example.com/default.xml"
              " -b main\n");
        kputs("offline: repo sample (przykladowy manifest)\n");
        return 1;
    }
    scpy_(cfg_url, url, sizeof(cfg_url));
    if (branch[0]) scpy_(cfg_branch, branch, sizeof(cfg_branch));
    if (manifest[0]) scpy_(cfg_manifest, manifest, sizeof(cfg_manifest));
    cfg_loaded = 1;
    cfg_save();
    kputs("repo init: manifest ");
    kputs(cfg_url);
    kputs(" (galaz ");
    kputs(cfg_branch);
    kputs(", plik ");
    kputs(cfg_manifest);
    kputs(")\n");
    kputs("konfiguracja zapisana w /mnt/jrk/.repo/config; "
          "dalej: repo sync\n");
    security_event("git-repo: repo init");
    return 1;
}

static char manifest_buf[8192];
static int manifest_in_ram; /* JRK moze byc niezamontowany (live) */
static int load_manifest(void) {
    if (manifest_in_ram) return 1;
    if (!fs_jrk_mounted()) return 0;
    int n = fs_jrk_read("/mnt/jrk/.repo/manifest.xml",
                        manifest_buf, sizeof(manifest_buf));
    if (n > 0) manifest_in_ram = 1;
    return n > 0;
}

static int cmd_sync(const char *arg) {
    cfg_load();
    /* opcjonalny filtr projektow i flagi -jN/--force-sync */
    char filter[64] = "";
    while (*arg) {
        char tok[64];
        arg = next_tok(arg, tok, sizeof(tok));
        if (tok[0] && tok[0] != '-') scpy_(filter, tok, sizeof(filter));
    }
    if (!cfg_url[0] && !load_manifest()) {
        kputs("repo sync: brak manifestu. Najpierw:\n");
        kputs("  repo init -u <url-manifestu.xml> -b main\n");
        kputs("albo offline: repo sample\n");
        return 1;
    }
    if (cfg_url[0] && ends_xml(cfg_url)) {
        int status = 0, n = -1;
        if (starts_(cfg_url, "https://"))
            n = netstack_https_get(cfg_url, manifest_buf,
                                   sizeof(manifest_buf), &status);
        else if (starts_(cfg_url, "http://"))
            n = netstack_http_get(cfg_url, manifest_buf,
                                  sizeof(manifest_buf), &status);
        if (n > 0) {
            manifest_in_ram = 1;
            fs_jrk_mkdir("/mnt/jrk/.repo");
            fs_jrk_write("/mnt/jrk/.repo/manifest.xml", manifest_buf);
            kputs("repo sync: pobrano manifest (HTTP ");
            putnum_(status);
            kputs(")\n");
        } else if (!load_manifest()) {
            kputs("repo sync: nie udalo sie pobrac manifestu "
                  "(DNS/TCP/TLS/timeout; sandbox QEMU moze "
                  "blokowac ruch wychodzacy)\n");
            return 1;
        } else {
            kputs("repo sync: pobranie nieudane, uzywam "
                  "manifestu z JRK\n");
        }
    } else if (cfg_url[0] && !load_manifest()) {
        kputs("repo sync: URL manifestu nie konczy sie .xml - "
              "to repozytorium git manifestu, a ArmaniOS nie ma "
              "jeszcze protokolu git clone.\n");
        kputs("Podaj bezposredni URL pliku .xml albo: "
              "repo manifest import <plik.xml> (z JRK)\n");
        return 1;
    }
    int n = parse_manifest(manifest_buf);
    if (!n) {
        kputs("repo sync: manifest bez projektow <project>\n");
        return 1;
    }
    fs_jrk_mkdir("/mnt/jrk/.repo");
    static char list_buf[4096];
    list_buf[0] = 0;
    int synced = 0;
    for (int i = 0; i < n; i++) {
        struct project *pr = &projects[i];
        if (filter[0] && !streq_(filter, pr->name) &&
            !streq_(filter, pr->path)) continue;
        char url[192];
        project_url(pr, url, sizeof(url));
        scat_(list_buf, pr->path, sizeof(list_buf));
        scat_(list_buf, " ", sizeof(list_buf));
        scat_(list_buf, url, sizeof(list_buf));
        scat_(list_buf, " ", sizeof(list_buf));
        scat_(list_buf, pr->revision, sizeof(list_buf));
        scat_(list_buf, "\n", sizeof(list_buf));
        char mk[40], path[64], body[384];
        marker_name(pr->path, mk, sizeof(mk));
        path[0] = 0;
        scat_(path, "/mnt/jrk/.repo/", sizeof(path));
        scat_(path, mk, sizeof(path));
        body[0] = 0;
        scat_(body, "project=", sizeof(body));
        scat_(body, pr->name, sizeof(body));
        scat_(body, "\npath=", sizeof(body));
        scat_(body, pr->path, sizeof(body));
        scat_(body, "\nremote=", sizeof(body));
        scat_(body, url, sizeof(body));
        scat_(body, "\nrevision=", sizeof(body));
        scat_(body, pr->revision, sizeof(body));
        scat_(body, "\n", sizeof(body));
        fs_jrk_write(path, body);
        kputs("  ");
        kputs(pr->path);
        kputs(" <- ");
        kputs(url);
        kputs(" (");
        kputs(pr->revision);
        kputs(")\n");
        synced++;
    }
    fs_jrk_write("/mnt/jrk/.repo/projects.txt", list_buf);
    kputs("repo sync: projektow ");
    putnum_(synced);
    kputs("/");
    putnum_(n);
    kputs(fs_jrk_mounted() ? ", lista w /mnt/jrk/.repo/projects.txt\n"
                           : " (JRK niezamontowany: stan w RAM, "
                             "trwalosc po sudo mount /dev/ram0 "
                             "/mnt/jrk)\n");
    kputs("uczciwie: struktura .repo przygotowana, ale clone "
          "zawartosci wymaga protokolu git, ktorego ArmaniOS "
          "jeszcze nie ma\n");
    security_event("git-repo: repo sync");
    return 1;
}

static int cmd_list(int status) {
    cfg_load();
    if (status) {
        kputs("git-repo (ArmaniOS):\n");
        kputs("  manifest-url: ");
        kputs(cfg_url[0] ? cfg_url : "(brak, repo init -u ...)");
        kputs("\n  galaz: ");
        kputs(cfg_branch);
        kputs("\n  plik manifestu: ");
        kputs(cfg_manifest);
        kputs("\n");
    }
    if (!load_manifest()) {
        kputs("repo: brak manifestu na JRK "
              "(repo init + repo sync albo repo sample)\n");
        return 1;
    }
    int n = parse_manifest(manifest_buf);
    for (int i = 0; i < n; i++) {
        char url[192];
        project_url(&projects[i], url, sizeof(url));
        kputs(projects[i].path);
        kputs(" : ");
        kputs(url);
        kputs(" (");
        kputs(projects[i].revision);
        kputs(")\n");
    }
    kputs("projektow: ");
    putnum_(n);
    kputs("\n");
    return 1;
}

static int cmd_manifest(const char *arg) {
    char tok[64];
    const char *rest = next_tok(arg, tok, sizeof(tok));
    if (streq_(tok, "import")) {
        char file[64], path[96];
        next_tok(rest, file, sizeof(file));
        if (!file[0]) {
            kputs("repo manifest import <plik.xml> (z /mnt/jrk)\n");
            return 1;
        }
        path[0] = 0;
        if (!starts_(file, "/mnt/jrk/"))
            scat_(path, "/mnt/jrk/", sizeof(path));
        scat_(path, file, sizeof(path));
        int n = fs_jrk_read(path, manifest_buf, sizeof(manifest_buf));
        if (n <= 0) {
            kputs("repo manifest import: brak pliku ");
            kputs(path);
            kputs("\n");
            return 1;
        }
        manifest_in_ram = 1;
        fs_jrk_mkdir("/mnt/jrk/.repo");
        fs_jrk_write("/mnt/jrk/.repo/manifest.xml", manifest_buf);
        int np = parse_manifest(manifest_buf);
        kputs("repo manifest import: ");
        kputs(path);
        kputs(", projektow ");
        putnum_(np);
        kputs("; dalej: repo sync\n");
        return 1;
    }
    if (!load_manifest()) {
        kputs("repo manifest: brak manifestu "
              "(repo sample albo repo sync)\n");
        return 1;
    }
    kputs(manifest_buf);
    if (manifest_buf[0] &&
        manifest_buf[slen_(manifest_buf) - 1] != '\n') kputs("\n");
    return 1;
}

static int cmd_sample(void) {
    scpy_(cfg_url, "sample (offline)", sizeof(cfg_url));
    scpy_(cfg_branch, "main", sizeof(cfg_branch));
    scpy_(cfg_manifest, "default.xml", sizeof(cfg_manifest));
    cfg_loaded = 1;
    cfg_save();
    scpy_(manifest_buf, sample_manifest, sizeof(manifest_buf));
    manifest_in_ram = 1;
    fs_jrk_mkdir("/mnt/jrk/.repo");
    fs_jrk_write("/mnt/jrk/.repo/manifest.xml", sample_manifest);
    kputs("repo sample: przykladowy manifest zapisany w "
          "/mnt/jrk/.repo/manifest.xml\n");
    kputs("dalej: repo sync, repo list\n");
    return 1;
}

int gitrepo_handle(const char *line) {
    const char *arg = 0;
    if (streq_(line, "repo") || streq_(line, "git-repo")) arg = "";
    else if (starts_(line, "repo ")) arg = line + 5;
    else if (starts_(line, "git-repo ")) arg = line + 9;
    else return 0;
    arg = skip_sp(arg);
    char sub[32];
    const char *rest = next_tok(arg, sub, sizeof(sub));
    if (!sub[0] || streq_(sub, "help")) { print_usage(); return 1; }
    if (streq_(sub, "version") || streq_(sub, "--version")) {
        print_version(); return 1;
    }
    if (streq_(sub, "init")) return cmd_init(rest);
    if (streq_(sub, "sync")) return cmd_sync(rest);
    if (streq_(sub, "list") || streq_(sub, "forall"))
        return cmd_list(0);
    if (streq_(sub, "status")) return cmd_list(1);
    if (streq_(sub, "manifest")) return cmd_manifest(rest);
    if (streq_(sub, "sample")) return cmd_sample();
    if (streq_(sub, "test")) {
        kputs(gitrepo_selftest() ? "repo test: PASS\n"
                                 : "repo test: FAIL\n");
        return 1;
    }
    kputs("repo: nieznana podkomenda '");
    kputs(sub);
    kputs("'\n");
    print_usage();
    return 1;
}
