/* armash - domyslny shell ArmaniOS (/bin/armash), na wzor bash.
   Patrz armash.h. Uczciwy zakres: jeden proces kernela, wiec
   potoki/przekierowania dzialaja przez przechwytywanie wyjscia
   kputs do bufora RAM i pliki JRK, a nie przez osobne procesy;
   skladnia jest bash-owa (zmienne, aliasy, |, >, >>, <, ;, &&). */
#include "armash.h"
#include "users.h"
#include "vfs.h"
#include "fs.h"
#include "drivers.h"

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int max) {
    int i = 0; while (s[i] && i < max - 1) { d[i] = s[i]; i++; } d[i] = 0;
}
static void scat(char *d, const char *s, int max) {
    int n = slen(d); scpy(d + n, s, max - n);
}
static void putnum(int v) {
    char tmp[16]; int n = 0;
    if (v == 0) { kputs("0"); return; }
    if (v < 0) { kputs("-"); v = -v; }
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    char out[16]; int i = 0;
    while (n) out[i++] = tmp[--n];
    out[i] = 0; kputs(out);
}
static const char *skip_spaces(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    return s;
}
static const char *next_word(const char *s, char *buf, int max) {
    s = skip_spaces(s);
    int n = 0;
    while (s[n] && s[n] != ' ' && s[n] != '\t' && n < max - 1) {
        buf[n] = s[n]; n++;
    }
    buf[n] = 0;
    return skip_spaces(s + n);
}

/* ---------- zmienne srodowiskowe ---------- */
#define MAX_VARS 24
struct var { char name[24]; char value[96]; int exported; int used; };
static struct var vars[MAX_VARS];
static int last_status;
static int script_depth;
static int exit_requested;

static struct var *find_var(const char *name) {
    for (int i = 0; i < MAX_VARS; i++)
        if (vars[i].used && streq(vars[i].name, name)) return &vars[i];
    return 0;
}
static void set_var(const char *name, const char *value, int exported) {
    struct var *v = find_var(name);
    if (!v) {
        for (int i = 0; i < MAX_VARS; i++)
            if (!vars[i].used) { v = &vars[i]; break; }
        if (!v) return;
        v->used = 1;
        scpy(v->name, name, 24);
        v->exported = 0;
    }
    scpy(v->value, value, 96);
    if (exported >= 0) v->exported = exported;
}
static const char *get_var(const char *name) {
    struct var *v = find_var(name);
    return v ? v->value : "";
}
static void sync_dynamic_vars(void) {
    if (!find_var("SHELL")) set_var("SHELL", "/bin/armash", 1);
    if (!find_var("PATH")) set_var("PATH", "/bin:/usr/bin", 1);
    if (!find_var("HOSTNAME")) set_var("HOSTNAME", "armanios", 1);
    if (!find_var("TERM")) set_var("TERM", "serial", 1);
    set_var("USER", users_current_name(), 1);
    set_var("HOME", streq(users_current_name(), "root")
                    ? "/root" : "/home/armani", 1);
    set_var("PWD", vfs_cwd(), 1);
}

/* ---------- aliasy ---------- */
#define MAX_ALIASES 10
struct alias { char name[24]; char value[96]; int used; };
/* alias domyslny Armaniego: apt=getit */
static struct alias aliases[MAX_ALIASES] = { { "apt", "getit", 1 } };
static struct alias *find_alias(const char *name) {
    for (int i = 0; i < MAX_ALIASES; i++)
        if (aliases[i].used && streq(aliases[i].name, name))
            return &aliases[i];
    return 0;
}

/* ---------- historia ---------- */
#define HIST_MAX 24
static char hist[HIST_MAX][128];
static int hist_total;
void armash_history_add(const char *line) {
    if (!line[0]) return;
    if (hist_total &&
        streq(hist[(hist_total - 1) % HIST_MAX], line)) return;
    scpy(hist[hist_total % HIST_MAX], line, 128);
    hist_total++;
}
int armash_history_count(void) {
    return hist_total < HIST_MAX ? hist_total : HIST_MAX;
}
const char *armash_history_get(int idx) {
    int count = armash_history_count();
    if (idx < 0 || idx >= count) return "";
    int start = hist_total - count;
    return hist[(start + idx) % HIST_MAX];
}

/* ---------- rozszerzanie $VAR, ~, cudzyslowy ---------- */
static void expand(const char *in, char *out, int max) {
    sync_dynamic_vars();
    int o = 0;
    int sq = 0, dq = 0;
    for (int i = 0; in[i] && o < max - 1; i++) {
        char c = in[i];
        /* cudzyslow zagniezdzony (np. python -c "armanios.getit('list')")
           zostaje w tekscie - potrzebuje go interpreter Pythona */
        if (c == '\'' && dq) { out[o++] = c; continue; }
        if (c == '"' && sq) { out[o++] = c; continue; }
        if (c == '\'' && !dq) { sq = !sq; continue; }
        if (c == '"' && !sq) { dq = !dq; continue; }
        if (c == '~' && !sq && !dq &&
            (i == 0 || in[i - 1] == ' ') &&
            (in[i + 1] == '/' || in[i + 1] == ' ' || !in[i + 1])) {
            const char *home = get_var("HOME");
            for (int k = 0; home[k] && o < max - 1; k++) out[o++] = home[k];
            continue;
        }
        if (c == '$' && !sq) {
            char name[24]; int n = 0;
            if (in[i + 1] == '?') {
                char nb[8]; int v = last_status, t = 0;
                if (!v) nb[t++] = '0';
                char rev[8]; int r = 0;
                while (v) { rev[r++] = (char)('0' + v % 10); v /= 10; }
                while (r) nb[t++] = rev[--r];
                nb[t] = 0;
                for (int k = 0; nb[k] && o < max - 1; k++) out[o++] = nb[k];
                i++;
                continue;
            }
            if (in[i + 1] == '$') { out[o++] = '1'; i++; continue; }
            int braced = in[i + 1] == '{';
            int j = i + (braced ? 2 : 1);
            while (in[j] && n < 23 &&
                   ((in[j] >= 'A' && in[j] <= 'Z') ||
                    (in[j] >= 'a' && in[j] <= 'z') ||
                    (in[j] >= '0' && in[j] <= '9') || in[j] == '_'))
                name[n++] = in[j++];
            name[n] = 0;
            if (braced && in[j] == '}') j++;
            if (!n) { out[o++] = '$'; continue; }
            const char *val = get_var(name);
            for (int k = 0; val[k] && o < max - 1; k++) out[o++] = val[k];
            i = j - 1;
            continue;
        }
        out[o++] = c;
    }
    out[o] = 0;
}

/* ---------- stdin potoku / przekierowania ---------- */
#define IO_BUF 8192
static char stdin_buf[IO_BUF];
static int stdin_active;

static int load_file(const char *path, char *buf, int max) {
    char full[96];
    if (starts(path, "/mnt/jrk/")) scpy(full, path, 96);
    else if (path[0] != '/') {
        scpy(full, "/mnt/jrk/", 96); scat(full, path, 96);
    } else full[0] = 0;
    if (full[0] && fs_jrk_read(full, buf, max) >= 0) return 1;
    /* pliki wirtualne VFS: przechwyc wyjscie 'cat <plik>' */
    char cmd[128]; scpy(cmd, "cat ", 128); scat(cmd, path, 128);
    kputs_capture_start(buf, max);
    int ok = shell_execute_raw(cmd);
    kputs_capture_end();
    if (!ok || starts(buf, "cat:")) return 0;
    return 1;
}
static int save_file(const char *path, const char *text, int append) {
    char full[96];
    if (starts(path, "/mnt/jrk/")) scpy(full, path, 96);
    else if (path[0] != '/') {
        scpy(full, "/mnt/jrk/", 96); scat(full, path, 96);
    } else {
        kputs("armash: przekierowanie zapisu tylko do JRK "
              "(/mnt/jrk/<plik> albo nazwa wzgledna)\n");
        return 0;
    }
    static char combined[IO_BUF];
    combined[0] = 0;
    if (append) {
        if (fs_jrk_read(full, combined, IO_BUF) < 0) combined[0] = 0;
    }
    scat(combined, text, IO_BUF);
    if (fs_jrk_write(full, combined) < 0) {
        kputs("armash: nie zapisano "); kputs(full);
        kputs(" (JRK niezamontowany? sudo mount /dev/ram0 /mnt/jrk)\n");
        return 0;
    }
    return 1;
}

/* ---------- builtiny na stdin: grep/wc/head/tail/cat ---------- */
static int contains(const char *s, const char *sub) {
    if (!*sub) return 1;
    for (; *s; s++) {
        const char *a = s, *b = sub;
        while (*a && *b && *a == *b) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}
static void each_line(const char *text,
                      void (*cb)(const char *line, void *ctx),
                      void *ctx) {
    char line[160];
    int n = 0;
    for (int i = 0; ; i++) {
        if (text[i] == '\n' || !text[i]) {
            line[n] = 0;
            if (n || text[i] == '\n') cb(line, ctx);
            n = 0;
            if (!text[i]) break;
        } else if (n < 159) line[n++] = text[i];
    }
}
struct grep_ctx { const char *pat; int invert; int count_only; int hits; };
static void grep_cb(const char *line, void *ctx_) {
    struct grep_ctx *c = ctx_;
    int hit = contains(line, c->pat);
    if (c->invert) hit = !hit;
    if (hit) {
        c->hits++;
        if (!c->count_only) { kputs(line); kputs("\n"); }
    }
}
struct wc_ctx { int lines, words, bytes; };
static void wc_cb(const char *line, void *ctx_) {
    struct wc_ctx *c = ctx_;
    c->lines++;
    c->bytes += slen(line) + 1;
    int in_word = 0;
    for (int i = 0; line[i]; i++) {
        if (line[i] == ' ' || line[i] == '\t') in_word = 0;
        else if (!in_word) { in_word = 1; c->words++; }
    }
}
struct head_ctx { int left; int skip; };
static void head_cb(const char *line, void *ctx_) {
    struct head_ctx *c = ctx_;
    if (c->skip > 0) { c->skip--; return; }
    if (c->left > 0) { kputs(line); kputs("\n"); c->left--; }
}

static int run_script_file(const char *path);
static int run_script_file_args(const char *path, const char *args);
static int exec_single(char *cmd);   /* jedna komenda bez potoku */

/* ---------- builtiny ---------- */
static int builtin(const char *cmd) {
    char word[32];
    const char *rest = next_word(cmd, word, sizeof(word));

    /* Zasada -help/man takze dla builtinow armash: pomoc z
       rejestru help.c, nie wykonanie builtina (echo -help ma
       pokazac pomoc, nie wypisac "-help"). */
    if ((streq(rest, "-help") || streq(rest, "--help") ||
         streq(rest, "help")) &&
        (streq(word, "echo") || streq(word, "cd") ||
         streq(word, "pwd") || streq(word, "export") ||
         streq(word, "env") || streq(word, "printenv") ||
         streq(word, "alias") || streq(word, "unalias") ||
         streq(word, "history") || streq(word, "exit") ||
         streq(word, "grep") || streq(word, "wc") ||
         streq(word, "head") || streq(word, "tail") ||
         streq(word, "cat") || streq(word, "armash") ||
         streq(word, "source"))) {
        last_status = shell_execute_raw(cmd) ? 0 : 1;
        return 1;
    }

    if (streq(word, "echo")) {
        int newline = 1;
        if (starts(rest, "-n ") || streq(rest, "-n")) {
            newline = 0;
            rest = skip_spaces(rest + 2);
        }
        kputs(rest);
        if (newline) kputs("\n");
        last_status = 0;
        return 1;
    }
    if (streq(word, "cd") || streq(word, "pwd")) {
        last_status = shell_execute_raw(cmd) ? 0 : 1;
        sync_dynamic_vars();
        return 1;
    }
    if (streq(word, "export")) {
        if (!*rest) {
            sync_dynamic_vars();
            for (int i = 0; i < MAX_VARS; i++)
                if (vars[i].used && vars[i].exported) {
                    kputs("declare -x "); kputs(vars[i].name);
                    kputs("=\""); kputs(vars[i].value); kputs("\"\n");
                }
            last_status = 0;
            return 1;
        }
        char assign[128]; scpy(assign, rest, 128);
        char *eq = 0;
        for (int i = 0; assign[i]; i++)
            if (assign[i] == '=') { eq = assign + i; break; }
        if (eq) {
            *eq = 0;
            set_var(assign, eq + 1, 1);
            if (streq(assign, "PATH")) {
                char raw[128]; scpy(raw, "export PATH=", 128);
                scat(raw, eq + 1, 128);
                shell_execute_raw(raw);
            }
            kputs(assign); kputs("="); kputs(eq + 1); kputs("\n");
        } else {
            struct var *v = find_var(rest);
            if (v) v->exported = 1;
            else set_var(rest, "", 1);
            kputs("export "); kputs(rest); kputs("\n");
        }
        last_status = 0;
        return 1;
    }
    if (streq(word, "env") || streq(word, "printenv") ||
        streq(word, "set")) {
        sync_dynamic_vars();
        for (int i = 0; i < MAX_VARS; i++)
            if (vars[i].used &&
                (streq(word, "set") || vars[i].exported)) {
                kputs(vars[i].name); kputs("=");
                kputs(vars[i].value); kputs("\n");
            }
        last_status = 0;
        return 1;
    }
    if (streq(word, "alias")) {
        if (!*rest) {
            int any = 0;
            for (int i = 0; i < MAX_ALIASES; i++)
                if (aliases[i].used) {
                    any = 1;
                    kputs("alias "); kputs(aliases[i].name);
                    kputs("='"); kputs(aliases[i].value); kputs("'\n");
                }
            if (!any) kputs("(brak aliasow; alias ll='ls /bin')\n");
            last_status = 0;
            return 1;
        }
        char assign[128]; scpy(assign, rest, 128);
        char *eq = 0;
        for (int i = 0; assign[i]; i++)
            if (assign[i] == '=') { eq = assign + i; break; }
        if (!eq) {
            struct alias *a = find_alias(rest);
            if (a) {
                kputs("alias "); kputs(a->name); kputs("='");
                kputs(a->value); kputs("'\n");
                last_status = 0;
            } else {
                kputs("alias: brak aliasu "); kputs(rest); kputs("\n");
                last_status = 1;
            }
            return 1;
        }
        *eq = 0;
        struct alias *a = find_alias(assign);
        if (!a)
            for (int i = 0; i < MAX_ALIASES; i++)
                if (!aliases[i].used) { a = &aliases[i]; break; }
        if (!a) { kputs("alias: brak miejsca\n"); last_status = 1; return 1; }
        a->used = 1;
        scpy(a->name, assign, 24);
        scpy(a->value, eq + 1, 96);
        kputs("alias "); kputs(a->name); kputs("='");
        kputs(a->value); kputs("'\n");
        last_status = 0;
        return 1;
    }
    if (streq(word, "unalias")) {
        struct alias *a = find_alias(rest);
        if (a) a->used = 0;
        kputs(a ? "unalias: usunieto\n" : "unalias: brak aliasu\n");
        last_status = a ? 0 : 1;
        return 1;
    }
    if (streq(word, "history")) {
        if (streq(rest, "-c")) {
            hist_total = 0;
            kputs("history: wyczyszczona\n");
            last_status = 0;
            return 1;
        }
        int n = armash_history_count();
        for (int i = 0; i < n; i++) {
            kputs("  "); putnum(i + 1); kputs("  ");
            kputs(armash_history_get(i)); kputs("\n");
        }
        if (!n) kputs("(historia pusta)\n");
        last_status = 0;
        return 1;
    }
    if (streq(word, "exit") || streq(word, "quit") ||
        streq(word, "logout")) {
        if (script_depth > 0) {
            exit_requested = 1;
            kputs("exit (koniec skryptu armash)\n");
        } else {
            kputs("exit: armash jest domyslnym shellem kernela - "
                  "nie ma dokad wyjsc (halt/reboot: sudo)\n");
        }
        last_status = 0;
        return 1;
    }
    if (streq(word, "true")) { last_status = 0; return 1; }
    if (streq(word, "false")) { last_status = 1; return 1; }
    if (streq(word, "grep")) {
        char pat[64];
        const char *r = next_word(rest, pat, sizeof(pat));
        int invert = 0, count_only = 0;
        while (pat[0] == '-' && pat[1]) {
            for (int i = 1; pat[i]; i++) {
                if (pat[i] == 'v') invert = 1;
                if (pat[i] == 'c') count_only = 1;
            }
            r = next_word(r, pat, sizeof(pat));
        }
        if (!pat[0]) {
            kputs("uzycie: grep [-vc] <wzorzec> [plik]\n");
            last_status = 2;
            return 1;
        }
        static char text[IO_BUF];
        if (*r) {
            if (!load_file(r, text, IO_BUF)) {
                kputs("grep: brak pliku "); kputs(r); kputs("\n");
                last_status = 2;
                return 1;
            }
        } else if (stdin_active) scpy(text, stdin_buf, IO_BUF);
        else {
            kputs("grep: brak stdin (uzyj potoku albo pliku)\n");
            last_status = 2;
            return 1;
        }
        struct grep_ctx c = { pat, invert, count_only, 0 };
        each_line(text, grep_cb, &c);
        if (count_only) { putnum(c.hits); kputs("\n"); }
        last_status = c.hits ? 0 : 1;
        return 1;
    }
    if (streq(word, "wc")) {
        static char text[IO_BUF];
        const char *file = rest;
        int lines_only = 0;
        if (starts(rest, "-l")) {
            lines_only = 1;
            file = skip_spaces(rest + 2);
        }
        if (*file) {
            if (!load_file(file, text, IO_BUF)) {
                kputs("wc: brak pliku "); kputs(file); kputs("\n");
                last_status = 1;
                return 1;
            }
        } else if (stdin_active) scpy(text, stdin_buf, IO_BUF);
        else { kputs("wc: brak stdin\n"); last_status = 1; return 1; }
        struct wc_ctx c = { 0, 0, 0 };
        if (text[0]) each_line(text, wc_cb, &c);
        if (lines_only) { putnum(c.lines); kputs("\n"); }
        else {
            putnum(c.lines); kputs(" "); putnum(c.words);
            kputs(" "); putnum(c.bytes); kputs("\n");
        }
        last_status = 0;
        return 1;
    }
    if (streq(word, "head") || streq(word, "tail")) {
        int want = 10;
        const char *file = rest;
        if (starts(rest, "-n ")) {
            want = 0;
            const char *p = rest + 3;
            while (*p >= '0' && *p <= '9') want = want * 10 + (*p++ - '0');
            file = skip_spaces(p);
        }
        static char text[IO_BUF];
        if (*file) {
            if (!load_file(file, text, IO_BUF)) {
                kputs(word); kputs(": brak pliku "); kputs(file);
                kputs("\n");
                last_status = 1;
                return 1;
            }
        } else if (stdin_active) scpy(text, stdin_buf, IO_BUF);
        else { kputs(word); kputs(": brak stdin\n"); last_status = 1; return 1; }
        struct wc_ctx wc = { 0, 0, 0 };
        if (text[0]) each_line(text, wc_cb, &wc);
        struct head_ctx hc;
        hc.left = want;
        hc.skip = streq(word, "tail") && wc.lines > want
                  ? wc.lines - want : 0;
        each_line(text, head_cb, &hc);
        last_status = 0;
        return 1;
    }
    if (streq(word, "cat") && !*rest && stdin_active) {
        kputs(stdin_buf);
        last_status = 0;
        return 1;
    }
    if (streq(word, "armash")) {
        if (!*rest) {
            kputs("armash (ArmaniOS shell, /bin/armash) - juz jestes "
                  "w armash: to domyslny shell kernela\n");
            kputs("builtiny: cd pwd echo export alias history env "
                  "exit grep wc head tail source\n");
            kputs("skrypt: armash <plik.sh>; pomoc: armash --help\n");
            last_status = 0;
            return 1;
        }
        if (streq(rest, "--help") || streq(rest, "-h")) {
            kputs("armash - shell ArmaniOS na wzor bash (/bin/armash, "
                  "domyslny: echo $SHELL)\n");
            kputs("  zmienne: X=wartosc, echo $X, export X=wartosc, env\n");
            kputs("  aliasy: alias ll='ls /bin', alias, unalias ll\n");
            kputs("  historia: history, strzalki gora/dol (PS/2/serial)\n");
            kputs("  potoki: ls /bin | grep getit | wc -l\n");
            kputs("  przekierowania: echo tekst > /mnt/jrk/plik.txt, "
                  "cat < /mnt/jrk/plik.txt\n");
            kputs("  skrypty: ./plik.sh, plik.sh (JRK/PATH), "
                  "armash plik.sh, source plik.sh, "
                  "armash -c 'komenda'\n");
            kputs("  .sh ma domyslnie flage wykonywalnosci i "
                  "shebang #!/bin/armash; chmod +x|-x zmienia\n");
            kputs("  laczenie: cmd1; cmd2, cmd1 && cmd2, cmd1 || cmd2\n");
            kputs("Wszystkie komendy systemu dzialaja w armash.\n");
            last_status = 0;
            return 1;
        }
        if (streq(rest, "--version")) {
            kputs("armash 1.0 (ArmaniOS kernel " KERNEL_VERSION ")\n");
            last_status = 0;
            return 1;
        }
        if (starts(rest, "-c ")) {
            char sub[160]; scpy(sub, rest + 3, 160);
            last_status = armash_exec(sub) ? last_status : 127;
            return 1;
        }
        last_status = run_script_file(rest) ? 0 : 1;
        return 1;
    }
    if (streq(word, "source") || streq(word, ".")) {
        if (!*rest) {
            kputs("uzycie: source <plik.sh>\n");
            last_status = 1;
            return 1;
        }
        last_status = run_script_file(rest) ? 0 : 1;
        return 1;
    }
    return 0;
}

/* Skrypt .sh: plik JRK albo wbudowany przyklad hello.sh. */
static const char *builtin_script(const char *path) {
    if (streq(path, "hello.sh") ||
        streq(path, "/home/armani/hello.sh") ||
        streq(path, "~/hello.sh"))
        return "#!/bin/armash\n"
               "echo Witaj z armash, $USER!\n"
               "echo Shell domyslny: $SHELL\n"
               "pwd\n"
               "ls /bin | grep armash\n";
    return 0;
}
static int run_script_file(const char *path) {
    return run_script_file_args(path, "");
}
static int run_script_file_args(const char *path, const char *args) {
    if (script_depth >= 4) {
        kputs("armash: za glebokie zagniezdzenie skryptow\n");
        return 0;
    }
    static char text[IO_BUF];
    const char *bs = builtin_script(path);
    if (bs) scpy(text, bs, IO_BUF);
    else if (!load_file(path, text, IO_BUF)) {
        kputs("armash: brak skryptu "); kputs(path);
        kputs(" (JRK: /mnt/jrk/<plik>.sh, przyklad: armash hello.sh)\n");
        return 0;
    }
    /* shebang: #!/bin/armash (albo /bin/sh) - inny interpreter
       uczciwie odrzucamy zamiast udawac wykonanie */
    if (starts(text, "#!") && !contains(text, "armash") &&
        !starts(text, "#!/bin/sh") &&
        !starts(text, "#!/usr/bin/env sh")) {
        kputs("armash: nieznany interpreter w shebang (wymagany "
              "#!/bin/armash)\n");
        return 0;
    }
    /* argumenty skryptu: $0 = sciezka, $1..$9 = argumenty */
    set_var("0", path, 0);
    {
        const char *a = args;
        for (int i = 1; i <= 9; i++) {
            char word[64], name[2] = { (char)('0' + i), 0 };
            a = next_word(a, word, sizeof(word));
            set_var(name, word, 0);
            if (!*a && !word[0]) break;
        }
    }
    script_depth++;
    int saved_exit = exit_requested;
    exit_requested = 0;
    char line[160];
    int n = 0;
    for (int i = 0; ; i++) {
        if (text[i] == '\n' || !text[i]) {
            line[n] = 0;
            const char *p = skip_spaces(line);
            if (*p && *p != '#') armash_exec(p);
            n = 0;
            if (!text[i] || exit_requested) break;
        } else if (n < 159) line[n++] = text[i];
    }
    exit_requested = saved_exit;
    script_depth--;
    return 1;
}

/* Jedna komenda (po rozszerzeniu): przypisanie, alias, builtin
   albo komenda systemu przez shell_execute_raw. */
static int exec_single(char *cmd) {
    char *p = (char *)skip_spaces(cmd);
    if (!*p || *p == '#') { last_status = 0; return 1; }
    /* przypisanie NAME=wartosc (bez spacji przed =) */
    int name_ok = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
                  *p == '_';
    if (name_ok) {
        int i = 0;
        while (p[i] && ((p[i] >= 'A' && p[i] <= 'Z') ||
                        (p[i] >= 'a' && p[i] <= 'z') ||
                        (p[i] >= '0' && p[i] <= '9') || p[i] == '_'))
            i++;
        if (p[i] == '=' && i > 0 && i < 24) {
            char name[24];
            for (int k = 0; k < i; k++) name[k] = p[k];
            name[i] = 0;
            const char *after = skip_spaces(p + i + 1);
            /* wartosc to pierwsze slowo; reszta = komenda z env
               (uproszczenie: ustaw zmienna i wykonaj reszte) */
            char value[96];
            const char *rest = next_word(p + i + 1, value, 96);
            if (!*rest) {
                set_var(name, value, -1);
                last_status = 0;
                return 1;
            }
            (void)after;
            set_var(name, value, 1);
            char sub[160]; scpy(sub, rest, 160);
            return exec_single(sub);
        }
    }
    /* Pliki .sh uruchamiane domyslnie jako program shella:
       ./skrypt.sh, skrypt.sh (JRK/PATH), /mnt/jrk/skrypt.sh.
       Wymagana flaga wykonywalnosci (domyslnie ustawiana przy
       zapisie .sh; zmienia ja chmod +x|-x). */
    {
        char word[64];
        const char *rest = next_word(p, word, sizeof(word));
        int wl = slen(word);
        if (wl > 3 && streq(word + wl - 3, ".sh")) {
            char full[96];
            if (starts(word, "/mnt/jrk/") ||
                starts(word, "/home/armani/"))
                scpy(full, word, 96);
            else if (starts(word, "./")) {
                const char *cwd = vfs_cwd();
                if (starts(cwd, "/mnt/jrk")) {
                    scpy(full, cwd, 96); scat(full, "/", 96);
                    scat(full, word + 2, 96);
                } else {
                    scpy(full, "/mnt/jrk/", 96);
                    scat(full, word + 2, 96);
                }
            } else {
                scpy(full, "/mnt/jrk/", 96); scat(full, word, 96);
            }
            int flags = fs_jrk_flags(full);
            if (flags >= 0 && !(flags & FS_JRK_FLAG_EXEC)) {
                kputs("armash: "); kputs(full);
                kputs(" nie ma flagi wykonywalnosci "
                      "(chmod +x "); kputs(full); kputs(")\n");
                last_status = 126;
                return 1;
            }
            last_status = run_script_file_args(
                flags >= 0 ? full : word, rest) ? 0 : 1;
            return 1;
        }
        if (wl > 4 && streq(word + wl - 4, ".deb")) {
            kputs("armash: "); kputs(word);
            kputs(" to instalator .deb [flaga: instalacja przez "
                  "getit/apt] - zainstaluj: sudo apt install ");
            kputs(word); kputs("\n");
            last_status = 0;
            return 1;
        }
    }
    if (builtin(p)) return 1;
    int ok = shell_execute_raw(p);
    last_status = ok ? 0 : 127;
    return ok;
}

/* Potok: etapy rozdzielone '|' (nie '||'), przekierowania
   < plik, > plik, >> plik w ostatnim etapie / na wejsciu. */
static int exec_pipeline(char *cmd) {
    /* wytnij przekierowania */
    char in_file[64], out_file[64];
    in_file[0] = 0; out_file[0] = 0;
    int append = 0;
    char cleaned[192];
    int o = 0, sq = 0, dq = 0;
    for (int i = 0; cmd[i] && o < 191; i++) {
        char c = cmd[i];
        if (c == '\'') sq = !sq;
        if (c == '"') dq = !dq;
        if (!sq && !dq && (c == '>' || c == '<')) {
            int is_out = c == '>';
            if (is_out && cmd[i + 1] == '>') { append = 1; i++; }
            const char *p = skip_spaces(cmd + i + 1);
            char target[64];
            const char *after = next_word(p, target, 64);
            if (is_out) scpy(out_file, target, 64);
            else scpy(in_file, target, 64);
            i = (int)(after - cmd) - 1;
            continue;
        }
        cleaned[o++] = c;
    }
    cleaned[o] = 0;

    /* podziel na etapy potoku */
    char stages[4][192];
    int nstages = 0;
    int start = 0;
    sq = 0; dq = 0;
    for (int i = 0; ; i++) {
        char c = cleaned[i];
        if (c == '\'') sq = !sq;
        if (c == '"') dq = !dq;
        if ((!c || (c == '|' && !sq && !dq)) && nstages < 4) {
            int len = i - start;
            if (len > 191) len = 191;
            for (int k = 0; k < len; k++) stages[nstages][k] = cleaned[start + k];
            stages[nstages][len] = 0;
            nstages++;
            start = i + 1;
            if (!c) break;
        }
        if (!c) break;
    }

    static char pipe_buf[IO_BUF];
    static char stage_out[IO_BUF];
    int saved_stdin_active = stdin_active;
    static char saved_stdin[IO_BUF];
    scpy(saved_stdin, stdin_buf, IO_BUF);

    if (in_file[0]) {
        if (!load_file(in_file, stdin_buf, IO_BUF)) {
            kputs("armash: brak pliku wejsciowego ");
            kputs(in_file); kputs("\n");
            last_status = 1;
            return 1;
        }
        stdin_active = 1;
    }

    int recognized = 1;
    for (int s = 0; s < nstages; s++) {
        int last = s == nstages - 1;
        char expanded[192];
        /* alias pierwszego slowa etapu */
        char first[32];
        const char *rest = next_word(stages[s], first, 32);
        struct alias *a = find_alias(first);
        char stage_cmd[192];
        if (a) {
            scpy(stage_cmd, a->value, 192);
            if (*rest) { scat(stage_cmd, " ", 192); scat(stage_cmd, rest, 192); }
        } else scpy(stage_cmd, stages[s], 192);
        expand(stage_cmd, expanded, 192);
        { int e = slen(expanded);
          while (e > 0 && (expanded[e - 1] == ' ' ||
                           expanded[e - 1] == '\t'))
              expanded[--e] = 0; }

        if (!last || out_file[0]) {
            stage_out[0] = 0;
            kputs_capture_start(stage_out, IO_BUF);
            recognized = exec_single(expanded);
            kputs_capture_end();
            if (!last) {
                scpy(pipe_buf, stage_out, IO_BUF);
                scpy(stdin_buf, pipe_buf, IO_BUF);
                stdin_active = 1;
            }
        } else {
            recognized = exec_single(expanded);
        }
        if (!recognized && nstages > 1) {
            kputs("armash: nieznana komenda w potoku: ");
            kputs(expanded); kputs("\n");
            recognized = 1;   /* potok obsluzony, blad zaraportowany */
            last_status = 127;
            break;
        }
    }
    if (out_file[0])
        if (!save_file(out_file, stage_out, append))
            last_status = 1;

    stdin_active = saved_stdin_active;
    scpy(stdin_buf, saved_stdin, IO_BUF);
    return recognized;
}

int armash_exec(const char *line) {
    char buf[192];
    scpy(buf, skip_spaces(line), 192);
    if (!buf[0]) { last_status = 0; return 1; }
    /* protokol @agent to nie shell: bez ekspansji cudzyslowow/zmiennych,
       walidacje i uprawnienia robi agents.c (biblioteki agenta) */
    if (buf[0] == '@' && buf[1] == 'a' && buf[2] == 'g' &&
        buf[3] == 'e' && buf[4] == 'n' && buf[5] == 't') {
        int ok = shell_execute_raw(buf);
        last_status = ok ? 0 : 127;
        return ok;
    }
    /* rozdziel ; && || na najwyzszym poziomie (bez cudzyslowow) */
    int sq = 0, dq = 0;
    for (int i = 0; buf[i]; i++) {
        char c = buf[i];
        if (c == '\'') sq = !sq;
        if (c == '"') dq = !dq;
        if (sq || dq) continue;
        int is_semi = c == ';';
        int is_and = c == '&' && buf[i + 1] == '&';
        int is_or = c == '|' && buf[i + 1] == '|';
        if (is_semi || is_and || is_or) {
            char left[192];
            int len = i < 191 ? i : 191;
            for (int k = 0; k < len; k++) left[k] = buf[k];
            left[len] = 0;
            const char *right = skip_spaces(buf + i + (is_semi ? 1 : 2));
            int ok = exec_pipeline(left);
            if (!ok) return 0;
            if (is_and && last_status != 0) return 1;
            if (is_or && last_status == 0) return 1;
            if (!*right) return 1;
            return armash_exec(right);
        }
    }
    return exec_pipeline(buf);
}
