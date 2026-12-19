/* BusyBox + uname (kernel ROBIN 3.2).
   BusyBox: jeden program /bin/busybox, applety jak w BusyBox:
   ls cat echo cp mv rm mkdir ps kill grep sed awk sh.
   ls/cat/echo/ps/kill/mkdir/rm deleguja do komend kernela
   (te same uprawnienia i audyt), cp/mv/grep/sed/awk dzialaja
   na plikach JRK, sh to armash. */
#include "busybox.h"
#include "arch.h"
#include "drivers.h"
#include "fs.h"
#include "users.h"
#include "security.h"

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int m) {
    int i = 0; while (s[i] && i < m - 1) { d[i] = s[i]; i++; } d[i] = 0;
}
static void scat(char *d, const char *s, int m) {
    scpy(d + slen(d), s, m - slen(d));
}

static const char *applets[] = {
    "ls", "cat", "echo", "cp", "mv", "rm", "mkdir",
    "ps", "kill", "grep", "sed", "awk", "sh",
};
#define NAPPLETS (int)(sizeof(applets) / sizeof(applets[0]))

static void busybox_list(void) {
    kputs("BusyBox ArmaniOS (kernel ROBIN " KERNEL_VERSION
          ") - applety:\n");
    for (int i = 0; i < NAPPLETS; i++) {
        kputs("  "); kputs(applets[i]); kputs("\n");
    }
    kputs("uzycie: busybox <aplet> [argumenty]   "
          "lista: busybox --list\n");
}

/* sciezka JRK: bezwzgledna albo nazwa w /mnt/jrk */
static void jrk_path(char *dst, const char *arg, int max) {
    dst[0] = 0;
    if (arg[0] == '/') scpy(dst, arg, max);
    else { scat(dst, "/mnt/jrk/", max); scat(dst, arg, max); }
}
/* rozdziel dwa argumenty spacjami; zwraca 1, gdy sa oba */
static int two_args(const char *args, char *a, char *b, int max) {
    while (*args == ' ') args++;
    int i = 0;
    while (args[i] && args[i] != ' ' && i < max - 1) { a[i] = args[i]; i++; }
    a[i] = 0;
    args += i;
    while (*args == ' ') args++;
    scpy(b, args, max);
    return a[0] && b[0];
}

static int applet_cp_mv(const char *args, int move) {
    char src[64], dst[64], sp[96], dp[96];
    if (!two_args(args, src, dst, 64)) {
        kputs(move ? "busybox mv: uzycie: busybox mv <zrodlo> <cel>\n"
                   : "busybox cp: uzycie: busybox cp <zrodlo> <cel>\n");
        return 1;
    }
    jrk_path(sp, src, 96); jrk_path(dp, dst, 96);
    static char buf[8192];
    int len = fs_jrk_read(sp, buf, sizeof(buf));
    if (len < 0) {
        kputs("busybox: nie moge odczytac "); kputs(sp);
        kputs(" (plik JRK? zamontuj: sudo mkfs.jrk; "
              "sudo mount /dev/ram0 /mnt/jrk)\n");
        return 1;
    }
    if (!fs_jrk_write(dp, buf)) {
        kputs("busybox: blad zapisu "); kputs(dp); kputs("\n");
        return 1;
    }
    kputs(move ? "busybox mv: przeniesiono " : "busybox cp: skopiowano ");
    kputs(sp); kputs(" -> "); kputs(dp); kputs("\n");
    if (move) {
        char cmd[128]; cmd[0] = 0;
        scat(cmd, "rm ", 128); scat(cmd, sp, 128);
        shell_execute(cmd);
    }
    return 1;
}

static int applet_grep(const char *args) {
    char pat[64], file[64], path[96];
    if (!two_args(args, pat, file, 64)) {
        kputs("busybox grep: uzycie: busybox grep <wzor> <plik>\n");
        return 1;
    }
    jrk_path(path, file, 96);
    static char buf[8192];
    if (fs_jrk_read(path, buf, sizeof(buf)) < 0) {
        kputs("busybox grep: nie moge odczytac "); kputs(path);
        kputs("\n"); return 1;
    }
    int hits = 0;
    const char *p = buf;
    while (*p) {
        const char *e = p;
        while (*e && *e != '\n') e++;
        /* czy wzor wystepuje w linii p..e */
        int found = 0, pl = slen(pat);
        for (const char *q = p; q + pl <= e && !found; q++) {
            int ok = 1;
            for (int i = 0; i < pl; i++)
                if (q[i] != pat[i]) ok = 0;
            if (ok) found = 1;
        }
        if (found) {
            char line[128]; int n = 0;
            while (p + n < e && n < 127) { line[n] = p[n]; n++; }
            line[n] = 0; kputs(line); kputs("\n"); hits++;
        }
        p = *e ? e + 1 : e;
    }
    if (!hits) kputs("busybox grep: brak trafien\n");
    return 1;
}

/* sed 's/stary/nowy/' <plik> - podstawowe podstawienie */
static int applet_sed(const char *args) {
    while (*args == ' ') args++;
    if (!starts(args, "s/")) {
        kputs("busybox sed: uzycie: busybox sed s/stary/nowy/ <plik>\n");
        return 1;
    }
    char from[48], to[48], file[64], path[96];
    const char *p = args + 2;
    int i = 0;
    while (p[i] && p[i] != '/' && i < 47) { from[i] = p[i]; i++; }
    from[i] = 0; p += i + 1; i = 0;
    while (p[i] && p[i] != '/' && i < 47) { to[i] = p[i]; i++; }
    to[i] = 0; p += i + 1;
    while (*p == ' ') p++;
    scpy(file, p, 64);
    if (!from[0] || !file[0]) {
        kputs("busybox sed: uzycie: busybox sed s/stary/nowy/ <plik>\n");
        return 1;
    }
    jrk_path(path, file, 96);
    static char buf[8192];
    if (fs_jrk_read(path, buf, sizeof(buf)) < 0) {
        kputs("busybox sed: nie moge odczytac "); kputs(path);
        kputs("\n"); return 1;
    }
    int fl = slen(from);
    for (const char *q = buf; *q; q++) {
        int ok = 1;
        for (int k = 0; k < fl; k++)
            if (q[k] != from[k]) ok = 0;
        if (ok && fl > 0) { kputs(to); q += fl - 1; }
        else { char c[2] = { *q, 0 }; kputs(c); }
    }
    kputs("\n");
    return 1;
}

/* awk '{print $N}' <plik> - N-ta kolumna kazdej linii */
static int applet_awk(const char *args) {
    const char *dollar = 0;
    for (const char *p = args; *p; p++)
        if (*p == '$') dollar = p;
    if (!dollar || dollar[1] < '1' || dollar[1] > '9') {
        kputs("busybox awk: uzycie: busybox awk '{print $1}' <plik>\n");
        return 1;
    }
    int col = dollar[1] - '0';
    /* ostatni argument = plik */
    const char *file = args;
    for (const char *p = args; *p; p++)
        if (*p == ' ' && p[1]) file = p + 1;
    char path[96]; jrk_path(path, file, 96);
    static char buf[8192];
    if (fs_jrk_read(path, buf, sizeof(buf)) < 0) {
        kputs("busybox awk: nie moge odczytac "); kputs(path);
        kputs("\n"); return 1;
    }
    const char *p = buf;
    while (*p) {
        const char *e = p;
        while (*e && *e != '\n') e++;
        const char *q = p; int c = 1;
        while (q < e && c < col) {
            while (q < e && *q != ' ' && *q != '\t') q++;
            while (q < e && (*q == ' ' || *q == '\t')) q++;
            c++;
        }
        if (c == col && q < e) {
            while (q < e && *q != ' ' && *q != '\t') {
                char ch[2] = { *q, 0 }; kputs(ch); q++;
            }
        }
        kputs("\n");
        p = *e ? e + 1 : e;
    }
    return 1;
}

static int run_applet(const char *name, const char *args) {
    if (streq(name, "cp")) return applet_cp_mv(args, 0);
    if (streq(name, "mv")) return applet_cp_mv(args, 1);
    if (streq(name, "grep")) return applet_grep(args);
    if (streq(name, "sed")) return applet_sed(args);
    if (streq(name, "awk")) return applet_awk(args);
    /* delegacja do komend kernela: ls/cat/echo/ps/kill/mkdir/rm/sh */
    char cmd[160]; cmd[0] = 0;
    scat(cmd, streq(name, "sh") ? "armash" : name, 160);
    if (args && args[0]) { scat(cmd, " ", 160); scat(cmd, args, 160); }
    if (streq(name, "kill"))
        security_event("busybox: applet kill");
    return shell_execute(cmd);
}

static int cmd_uname(const char *args) {
    while (args && *args == ' ') args++;
    if (args && streq(args, "-s")) { kputs(KERNEL_NAME "\n"); return 1; }
    if (args && streq(args, "-r")) { kputs(KERNEL_VERSION "\n"); return 1; }
    if (args && streq(args, "-m")) { kputs(arch_name()); kputs("\n"); return 1; }
    /* uname / uname -a */
    kputs(KERNEL_NAME " " KERNEL_VERSION " ArmaniOS ");
    kputs(arch_name());
    kputs(" (kernel ROBIN, live/RAM)\n");
    return 1;
}

int busybox_handle(const char *line) {
    if (streq(line, "uname")) return cmd_uname(0);
    if (starts(line, "uname ")) return cmd_uname(line + 6);
    if (streq(line, "busybox") || streq(line, "busybox --list") ||
        streq(line, "busybox --help") || streq(line, "busybox -help")) {
        busybox_list();
        return 1;
    }
    if (starts(line, "busybox ")) {
        const char *rest = line + 8;
        char name[24]; int i = 0;
        while (rest[i] && rest[i] != ' ' && i < 23) {
            name[i] = rest[i]; i++;
        }
        name[i] = 0;
        const char *args = rest + i;
        while (*args == ' ') args++;
        for (int k = 0; k < NAPPLETS; k++)
            if (streq(name, applets[k]))
                return run_applet(name, args);
        kputs("busybox: nieznany aplet '"); kputs(name);
        kputs("' (lista: busybox --list)\n");
        return 1;
    }
    return 0;
}
