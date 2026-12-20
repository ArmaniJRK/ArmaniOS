/* git w ArmaniOS, ROBIN 7.6. Zakres i uczciwe limity:
   kernel/git.h. */
#include "git.h"
#include "fs.h"
#include "libs.h"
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

/* ---------- stan repozytorium (RAM + JRK .git) ---------- */
#define GIT_MAX_BRANCHES 8
#define GIT_MAX_STAGED 16
#define GIT_MAX_COMMITS 16
struct git_commit {
    char hash[65];
    char parent[65];
    char branch[32];
    char msg[96];
};
static int git_initialized;
static int git_loaded;
static char git_branch[32] = "main";
static char git_branches[GIT_MAX_BRANCHES][32];
static int git_nbranches;
static char git_staged[GIT_MAX_STAGED][64];
static int git_nstaged;
static struct git_commit git_commits[GIT_MAX_COMMITS];
static int git_ncommits;
static char git_user_name[48];
static char git_user_email[64];
static char git_remote_origin[160];

static void git_save(void) {
    if (!fs_jrk_mounted() || !git_initialized) return;
    fs_jrk_mkdir("/mnt/jrk/.git");
    static char buf[2048];
    buf[0] = 0;
    scat_(buf, "ref: refs/heads/", sizeof(buf));
    scat_(buf, git_branch, sizeof(buf));
    scat_(buf, "\n", sizeof(buf));
    fs_jrk_write("/mnt/jrk/.git/HEAD", buf);
    buf[0] = 0;
    scat_(buf, "user.name=", sizeof(buf));
    scat_(buf, git_user_name, sizeof(buf));
    scat_(buf, "\nuser.email=", sizeof(buf));
    scat_(buf, git_user_email, sizeof(buf));
    scat_(buf, "\nremote.origin.url=", sizeof(buf));
    scat_(buf, git_remote_origin, sizeof(buf));
    scat_(buf, "\n", sizeof(buf));
    fs_jrk_write("/mnt/jrk/.git/config", buf);
    buf[0] = 0;
    for (int i = 0; i < git_nbranches; i++) {
        scat_(buf, git_branches[i], sizeof(buf));
        scat_(buf, "\n", sizeof(buf));
    }
    fs_jrk_write("/mnt/jrk/.git/branches", buf);
    buf[0] = 0;
    for (int i = 0; i < git_nstaged; i++) {
        scat_(buf, git_staged[i], sizeof(buf));
        scat_(buf, "\n", sizeof(buf));
    }
    fs_jrk_write("/mnt/jrk/.git/index", buf);
    buf[0] = 0;
    for (int i = 0; i < git_ncommits; i++) {
        scat_(buf, git_commits[i].hash, sizeof(buf));
        scat_(buf, " ", sizeof(buf));
        scat_(buf, git_commits[i].parent, sizeof(buf));
        scat_(buf, " ", sizeof(buf));
        scat_(buf, git_commits[i].branch, sizeof(buf));
        scat_(buf, " ", sizeof(buf));
        scat_(buf, git_commits[i].msg, sizeof(buf));
        scat_(buf, "\n", sizeof(buf));
    }
    fs_jrk_write("/mnt/jrk/.git/log", buf);
}

/* Wczytaj linie z bufora do tablicy nazw (branches/index). */
static int load_names(const char *path, char names[][64], int max,
                      int name_max) {
    static char buf[1024];
    int n = fs_jrk_read(path, buf, sizeof(buf));
    if (n <= 0) return 0;
    int count = 0;
    const char *p = buf;
    while (*p && count < max) {
        int i = 0;
        while (p[i] && p[i] != '\n' && i < name_max - 1) {
            names[count][i] = p[i]; i++;
        }
        names[count][i] = 0;
        while (p[i] && p[i] != '\n') i++;
        p += i + (p[i] == '\n' ? 1 : 0);
        if (names[count][0]) count++;
    }
    return count;
}

static void git_load(void) {
    if (git_loaded) return;
    git_loaded = 1;
    if (!fs_jrk_mounted()) return;
    static char buf[2048];
    int n = fs_jrk_read("/mnt/jrk/.git/HEAD", buf, sizeof(buf));
    if (n <= 0) return;
    git_initialized = 1;
    const char *ref = "ref: refs/heads/";
    if (starts_(buf, ref)) {
        int i = 0;
        const char *p = buf + slen_(ref);
        while (p[i] && p[i] != '\n' && i < 31) {
            git_branch[i] = p[i]; i++;
        }
        git_branch[i] = 0;
    }
    static char names[GIT_MAX_STAGED][64];
    git_nbranches = load_names("/mnt/jrk/.git/branches", names,
                               GIT_MAX_BRANCHES, 32);
    for (int i = 0; i < git_nbranches; i++)
        scpy_(git_branches[i], names[i], 32);
    git_nstaged = load_names("/mnt/jrk/.git/index", git_staged,
                             GIT_MAX_STAGED, 64);
    n = fs_jrk_read("/mnt/jrk/.git/config", buf, sizeof(buf));
    if (n > 0) {
        const char *p = buf;
        while (*p) {
            char key[32], val[160];
            int ki = 0;
            while (p[ki] && p[ki] != '=' && p[ki] != '\n' && ki < 31) {
                key[ki] = p[ki]; ki++;
            }
            key[ki] = 0;
            if (p[ki] != '=') break;
            const char *v = p + ki + 1;
            int vi = 0;
            while (v[vi] && v[vi] != '\n' && vi < 159) {
                val[vi] = v[vi]; vi++;
            }
            val[vi] = 0;
            if (streq_(key, "user.name"))
                scpy_(git_user_name, val, sizeof(git_user_name));
            else if (streq_(key, "user.email"))
                scpy_(git_user_email, val, sizeof(git_user_email));
            else if (streq_(key, "remote.origin.url"))
                scpy_(git_remote_origin, val,
                      sizeof(git_remote_origin));
            p = v + vi + (v[vi] == '\n' ? 1 : 0);
        }
    }
    n = fs_jrk_read("/mnt/jrk/.git/log", buf, sizeof(buf));
    if (n > 0) {
        const char *p = buf;
        while (*p && git_ncommits < GIT_MAX_COMMITS) {
            struct git_commit *c = &git_commits[git_ncommits];
            p = next_tok(p, c->hash, sizeof(c->hash));
            p = next_tok(p, c->parent, sizeof(c->parent));
            p = next_tok(p, c->branch, sizeof(c->branch));
            int i = 0;
            while (p[i] && p[i] != '\n' && i < 95) {
                c->msg[i] = p[i]; i++;
            }
            c->msg[i] = 0;
            p += i + (p[i] == '\n' ? 1 : 0);
            if (c->hash[0]) git_ncommits++;
        }
    }
}

static const char *git_head_hash(void) {
    for (int i = git_ncommits - 1; i >= 0; i--)
        if (streq_(git_commits[i].branch, git_branch))
            return git_commits[i].hash;
    return "0000000000000000000000000000000000000000000000000000000000000000";
}

static void git_commit_hash(const char *parent, const char *msg,
                            char *out /* 65 */) {
    static char material[1024];
    material[0] = 0;
    scat_(material, "commit ", sizeof(material));
    scat_(material, parent, sizeof(material));
    scat_(material, "\n", sizeof(material));
    scat_(material, git_branch, sizeof(material));
    scat_(material, "\n", sizeof(material));
    scat_(material, msg, sizeof(material));
    scat_(material, "\n", sizeof(material));
    for (int i = 0; i < git_nstaged; i++) {
        scat_(material, git_staged[i], sizeof(material));
        scat_(material, "\n", sizeof(material));
    }
    lib_sha256_hex((const unsigned char *)material,
                   slen_(material), out);
}

int git_selftest(void) {
    char h1[65], h2[65];
    const char *zero =
        "0000000000000000000000000000000000000000000000000000000000000000";
    git_commit_hash(zero, "test", h1);
    git_commit_hash(zero, "test", h2);
    if (!streq_(h1, h2) || slen_(h1) != 64) return 0;
    git_commit_hash(h1, "test", h2);
    if (streq_(h1, h2)) return 0;   /* rodzic zmienia hash */
    return 1;
}

static void print_usage(void) {
    kputs("git (ArmaniOS): init|status|add <plik>|commit -m "
          "<wiadomosc>|log|branch [nazwa]|checkout <galaz>|\n"
          "  config [user.name <x>|user.email <x>|list]|"
          "remote [-v|add origin <url>]|show|diff|test|version\n"
          "repozytorium lokalne /mnt/jrk/.git, commity SHA-256; "
          "bez clone/fetch/push (remote tylko w config)\n");
}

static int need_repo(void) {
    git_load();
    if (git_initialized) return 1;
    kputs("fatal: not a git repository (git init)\n");
    return 0;
}

static int cmd_init(void) {
    git_load();
    if (git_initialized) {
        kputs("Reinitialized existing Git repository in "
              "/mnt/jrk/.git/ (galaz ");
        kputs(git_branch); kputs(")\n");
        return 1;
    }
    git_initialized = 1;
    scpy_(git_branch, "main", sizeof(git_branch));
    git_nbranches = 1;
    scpy_(git_branches[0], "main", 32);
    git_save();
    security_event("git: init repozytorium /mnt/jrk/.git");
    kputs("Initialized empty Git repository in /mnt/jrk/.git/ "
          "(galaz main)\n");
    return 1;
}

static int cmd_status(void) {
    if (!need_repo()) return 1;
    kputs("On branch "); kputs(git_branch); kputs("\n");
    if (!git_ncommits)
        kputs("No commits yet\n");
    if (git_nstaged) {
        kputs("Changes to be committed:\n");
        for (int i = 0; i < git_nstaged; i++) {
            kputs("  new file:   "); kputs(git_staged[i]);
            kputs("\n");
        }
    } else {
        kputs("nothing to commit, working tree clean\n");
    }
    return 1;
}

static int cmd_add(const char *rest) {
    if (!need_repo()) return 1;
    char file[64];
    next_tok(rest, file, sizeof(file));
    if (!file[0]) {
        kputs("git add: podaj plik (git add <plik>)\n");
        return 1;
    }
    if (fs_jrk_mounted() && !starts_(file, "/")) {
        static char path[96];
        path[0] = 0;
        scat_(path, "/mnt/jrk/", sizeof(path));
        scat_(path, file, sizeof(path));
        static char probe[64];
        if (fs_jrk_read(path, probe, sizeof(probe)) < 0 &&
            fs_jrk_flags(path) < 0) {
            kputs("fatal: pathspec '"); kputs(file);
            kputs("' did not match any files\n");
            return 1;
        }
    }
    for (int i = 0; i < git_nstaged; i++)
        if (streq_(git_staged[i], file)) {
            kputs("git add: "); kputs(file);
            kputs(" juz w indeksie\n");
            return 1;
        }
    if (git_nstaged >= GIT_MAX_STAGED) {
        kputs("git add: indeks pelny (16 plikow)\n");
        return 1;
    }
    scpy_(git_staged[git_nstaged++], file, 64);
    git_save();
    kputs("git add: "); kputs(file); kputs(" -> indeks\n");
    return 1;
}

static int cmd_commit(const char *rest) {
    if (!need_repo()) return 1;
    const char *msg = rest;
    if (starts_(rest, "-m ")) msg = skip_sp(rest + 3);
    else if (starts_(rest, "--message ")) msg = skip_sp(rest + 10);
    if (!msg[0]) {
        kputs("git commit: podaj wiadomosc (git commit -m <tekst>)\n");
        return 1;
    }
    if (!git_nstaged) {
        kputs("nothing to commit, working tree clean "
              "(najpierw git add <plik>)\n");
        return 1;
    }
    if (git_ncommits >= GIT_MAX_COMMITS) {
        kputs("git commit: limit commitow w RAM/JRK (16)\n");
        return 1;
    }
    struct git_commit *c = &git_commits[git_ncommits];
    scpy_(c->parent, git_head_hash(), sizeof(c->parent));
    scpy_(c->branch, git_branch, sizeof(c->branch));
    scpy_(c->msg, msg, sizeof(c->msg));
    git_commit_hash(c->parent, c->msg, c->hash);
    git_ncommits++;
    int files = git_nstaged;
    git_nstaged = 0;
    git_save();
    security_event("git: commit");
    kputs("["); kputs(git_branch); kputs(" ");
    char short_hash[13];
    scpy_(short_hash, c->hash, sizeof(short_hash));
    kputs(short_hash); kputs("] "); kputs(c->msg);
    kputs("\n "); putnum_(files);
    kputs(" file(s) changed\n");
    return 1;
}

static int cmd_log(void) {
    if (!need_repo()) return 1;
    int shown = 0;
    for (int i = git_ncommits - 1; i >= 0; i--) {
        if (!streq_(git_commits[i].branch, git_branch)) continue;
        kputs("commit "); kputs(git_commits[i].hash); kputs("\n");
        kputs("Author: ");
        kputs(git_user_name[0] ? git_user_name : "Armani");
        if (git_user_email[0]) {
            kputs(" <"); kputs(git_user_email); kputs(">");
        }
        kputs("\n    "); kputs(git_commits[i].msg); kputs("\n\n");
        shown++;
    }
    if (!shown)
        kputs("fatal: your current branch '");
    if (!shown) {
        kputs(git_branch);
        kputs("' does not have any commits yet\n");
    }
    return 1;
}

static int cmd_branch(const char *rest) {
    if (!need_repo()) return 1;
    char name[32];
    next_tok(rest, name, sizeof(name));
    if (!name[0]) {
        for (int i = 0; i < git_nbranches; i++) {
            kputs(streq_(git_branches[i], git_branch) ? "* " : "  ");
            kputs(git_branches[i]); kputs("\n");
        }
        return 1;
    }
    for (int i = 0; i < git_nbranches; i++)
        if (streq_(git_branches[i], name)) {
            kputs("fatal: a branch named '"); kputs(name);
            kputs("' already exists\n");
            return 1;
        }
    if (git_nbranches >= GIT_MAX_BRANCHES) {
        kputs("git branch: limit galezi (8)\n");
        return 1;
    }
    scpy_(git_branches[git_nbranches++], name, 32);
    git_save();
    security_event("git: branch");
    kputs("git branch: utworzono galaz "); kputs(name); kputs("\n");
    return 1;
}

static int cmd_checkout(const char *rest) {
    if (!need_repo()) return 1;
    char name[32];
    const char *after = next_tok(rest, name, sizeof(name));
    if (streq_(name, "-b")) {
        next_tok(after, name, sizeof(name));
        if (!name[0]) {
            kputs("git checkout: podaj nazwe galezi\n");
            return 1;
        }
        cmd_branch(name);
    }
    for (int i = 0; i < git_nbranches; i++)
        if (streq_(git_branches[i], name)) {
            scpy_(git_branch, name, sizeof(git_branch));
            git_save();
            security_event("git: checkout");
            kputs("Switched to branch '"); kputs(name);
            kputs("'\n");
            return 1;
        }
    kputs("error: pathspec '"); kputs(name);
    kputs("' did not match any branch\n");
    return 1;
}

static int cmd_config(const char *rest) {
    git_load();
    char key[32];
    const char *after = next_tok(rest, key, sizeof(key));
    if (!key[0] || streq_(key, "list") || streq_(key, "--list")) {
        kputs("user.name=");
        kputs(git_user_name[0] ? git_user_name : "(brak)");
        kputs("\nuser.email=");
        kputs(git_user_email[0] ? git_user_email : "(brak)");
        kputs("\nremote.origin.url=");
        kputs(git_remote_origin[0] ? git_remote_origin : "(brak)");
        kputs("\n");
        return 1;
    }
    if (!after[0]) {
        if (streq_(key, "user.name")) kputs(git_user_name);
        else if (streq_(key, "user.email")) kputs(git_user_email);
        else if (streq_(key, "remote.origin.url"))
            kputs(git_remote_origin);
        else kputs("(brak)");
        kputs("\n");
        return 1;
    }
    if (streq_(key, "user.name"))
        scpy_(git_user_name, after, sizeof(git_user_name));
    else if (streq_(key, "user.email"))
        scpy_(git_user_email, after, sizeof(git_user_email));
    else if (streq_(key, "remote.origin.url"))
        scpy_(git_remote_origin, after, sizeof(git_remote_origin));
    else {
        kputs("git config: nieznany klucz '"); kputs(key);
        kputs("' (user.name|user.email|remote.origin.url)\n");
        return 1;
    }
    git_save();
    kputs("git config: "); kputs(key); kputs("="); kputs(after);
    kputs("\n");
    return 1;
}

static int cmd_remote(const char *rest) {
    git_load();
    char sub[16];
    const char *after = next_tok(rest, sub, sizeof(sub));
    if (!sub[0] || streq_(sub, "-v")) {
        if (git_remote_origin[0]) {
            kputs("origin\t"); kputs(git_remote_origin);
            kputs(" (fetch)\norigin\t"); kputs(git_remote_origin);
            kputs(" (push)\n");
        } else {
            kputs("git remote: brak remote "
                  "(git remote add origin <url>)\n");
        }
        return 1;
    }
    if (streq_(sub, "add")) {
        char name[32];
        const char *url = next_tok(after, name, sizeof(name));
        if (!streq_(name, "origin") || !url[0]) {
            kputs("git remote: uzycie: git remote add origin "
                  "<url>\n");
            return 1;
        }
        scpy_(git_remote_origin, url, sizeof(git_remote_origin));
        git_save();
        security_event("git: remote add origin");
        kputs("git remote: origin -> "); kputs(url);
        kputs(" (push/pull: brak protokolu git, uczciwie)\n");
        return 1;
    }
    kputs("git remote: nieznana podkomenda '"); kputs(sub);
    kputs("'\n");
    return 1;
}

static int cmd_show(void) {
    if (!need_repo()) return 1;
    const char *head = git_head_hash();
    for (int i = git_ncommits - 1; i >= 0; i--)
        if (streq_(git_commits[i].hash, head)) {
            kputs("commit "); kputs(head); kputs("\n    ");
            kputs(git_commits[i].msg); kputs("\n");
            return 1;
        }
    kputs("git show: brak commitow na galezi ");
    kputs(git_branch); kputs("\n");
    return 1;
}

static int cmd_diff(void) {
    if (!need_repo()) return 1;
    if (!git_nstaged) {
        kputs("git diff: brak zmian w indeksie\n");
        return 1;
    }
    for (int i = 0; i < git_nstaged; i++) {
        kputs("diff --git a/"); kputs(git_staged[i]);
        kputs(" b/"); kputs(git_staged[i]);
        kputs("\nnew file (indeks)\n");
    }
    return 1;
}

int git_handle(const char *line) {
    const char *arg = 0;
    if (streq_(line, "git")) arg = "";
    else if (starts_(line, "git ")) arg = line + 4;
    else return 0;
    arg = skip_sp(arg);
    char sub[32];
    const char *rest = next_tok(arg, sub, sizeof(sub));
    if (!sub[0] || streq_(sub, "help")) { print_usage(); return 1; }
    if (streq_(sub, "version") || streq_(sub, "--version")) {
        kputs("git version " KERNEL_VERSION
              " (ArmaniOS, lokalne repozytorium JRK, "
              "commity SHA-256)\n");
        return 1;
    }
    if (streq_(sub, "init")) return cmd_init();
    if (streq_(sub, "status")) return cmd_status();
    if (streq_(sub, "add")) return cmd_add(rest);
    if (streq_(sub, "commit")) return cmd_commit(rest);
    if (streq_(sub, "log")) return cmd_log();
    if (streq_(sub, "branch")) return cmd_branch(rest);
    if (streq_(sub, "checkout") || streq_(sub, "switch"))
        return cmd_checkout(rest);
    if (streq_(sub, "config")) return cmd_config(rest);
    if (streq_(sub, "remote")) return cmd_remote(rest);
    if (streq_(sub, "show")) return cmd_show();
    if (streq_(sub, "diff")) return cmd_diff();
    if (streq_(sub, "test")) {
        kputs(git_selftest() ? "git test: PASS\n"
                             : "git test: FAIL\n");
        return 1;
    }
    if (streq_(sub, "clone") || streq_(sub, "fetch") ||
        streq_(sub, "pull") || streq_(sub, "push")) {
        kputs("git "); kputs(sub);
        kputs(": brak protokolu git w ArmaniOS (uczciwie) - "
              "repozytorium lokalne, manifesty: repo sync\n");
        return 1;
    }
    kputs("git: '"); kputs(sub);
    kputs("' is not a git command\n");
    print_usage();
    return 1;
}
