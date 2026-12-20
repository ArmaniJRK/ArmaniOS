/* Domyslne drzewo folderow ArmaniOS w RAM. Patrz vfs.h.
   Programy schowane w folderach: /bin (systemowe) i /usr/bin
   (pakiety getit). Na pulpicie tylko ikony aplikacji z
   /usr/share/applications. Zawartosc plikow wirtualnych jest
   generowana z prawdziwych danych kernela. */
#include "vfs.h"
#include "arch.h"
#include "drivers.h"
#include "getit.h"
#include "security.h"
#include "users.h"
#include "ssh.h"
#include "help.h"
#include "locale.h"
#include "selinux.h"
#include "usermode.h"

typedef unsigned long long u64;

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
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void scat(char *d, const char *s, int max) {
    int n = slen(d); scpy(d + n, s, max - n);
}
static void num_str(char *dst, u64 v) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) {
        u64 q = 0; unsigned rem = 0;
        for (int i = 63; i >= 0; i--) {
            rem = (rem << 1) | (unsigned)((v >> i) & 1);
            if (rem >= 10) { rem -= 10; q |= (u64)1 << i; }
        }
        tmp[n++] = (char)('0' + rem);
        v = q;
    }
    int i = 0;
    while (n) dst[i++] = tmp[--n];
    dst[i] = 0;
}

/* ---------- drzewo folderow ---------- */
static const char *dirs[] = {
    "/", "/bin", "/usr", "/usr/bin", "/usr/share",
    "/usr/share/applications", "/usr/share/man",
    "/usr/share/man/man1", "/etc", "/home", "/home/armani",
    "/root", "/var", "/var/log", "/proc", "/dev", "/opt",
    "/mnt", "/mnt/jrk", "/etc/ssh", "/home/armani/.ssh", "/root/.ssh",
    "/etc/selinux", "/etc/selinux/targeted",
    "/etc/selinux/targeted/contexts",
    "/etc/selinux/targeted/contexts/files",
    "/sys", "/sys/fs", "/sys/fs/selinux",
};
#define NDIRS (int)(sizeof(dirs) / sizeof(dirs[0]))

/* Pliki wirtualne (poza /bin i /usr/bin, ktore sa dynamiczne). */
static const char *files[] = {
    "/etc/os-release", "/etc/hostname", "/etc/passwd",
    "/etc/sudoers", "/etc/ntp.conf", "/etc/localtime",
    "/etc/locale.conf", "/etc/vconsole.conf",
    "/etc/ssh/sshd_config", "/etc/ssh/ssh_host_key.pub",
    "/etc/selinux/config",
    "/etc/selinux/targeted/contexts/files/file_contexts",
    "/sys/fs/selinux/enforce", "/sys/fs/selinux/policyvers",
    "/sys/fs/selinux/mls",
    "/home/armani/.ssh/authorized_keys",
    "/home/armani/.ssh/id_armanios.pub",
    "/home/armani/.ssh/id_armanios", "/home/armani/.ssh/config",
    "/root/.ssh/authorized_keys", "/root/.ssh/id_armanios.pub",
    "/home/armani/czytaj.txt", "/home/armani/README.md",
    "/home/armani/hello.sh",
    "/proc/cpuinfo", "/proc/meminfo", "/proc/uptime",
    "/proc/version", "/proc/cmdline",
    "/var/log/audit.log", "/var/log/dmesg.log",
    "/dev/null", "/dev/console", "/dev/serial",
    "/opt/README",
    "/usr/share/applications/terminal.desktop",
    "/usr/share/applications/dyski.desktop",
    "/usr/share/applications/siec.desktop",
    "/usr/share/applications/agenci.desktop",
    "/usr/share/applications/bezpieczenstwo.desktop",
    "/usr/share/applications/pliki.desktop",
    "/usr/share/applications/snake.desktop",
    "/usr/share/applications/szachy.desktop",
    "/usr/share/applications/brave.desktop",
    "/usr/share/applications/zadania.desktop",
    "/usr/share/applications/urzadzenia.desktop",
    "/usr/share/applications/atom.desktop",
    "/usr/share/applications/mc.desktop",
    "/usr/share/applications/archiwa.desktop",
    "/usr/share/applications/instalator.desktop",
    "/usr/share/applications/zegar.desktop",
    "/usr/share/applications/ustawienia.desktop",
    "/usr/share/applications/programy.desktop",
    "/usr/share/applications/nano.desktop",
    "/usr/share/applications/msedit.desktop",
    "/usr/share/applications/remmina.desktop",
    "/usr/share/applications/putty.desktop",
    "/usr/share/applications/dzwiek.desktop",
    "/usr/share/applications/gemini.desktop",
    "/usr/share/applications/grok.desktop",
    "/usr/share/applications/claude.desktop",
    "/usr/share/applications/chatgpt.desktop",
    "/usr/share/applications/protonmail.desktop",
    "/usr/share/applications/gimp.desktop",
    "/usr/share/applications/vlc.desktop",
    "/usr/share/applications/gom.desktop",
    "/usr/share/applications/rufus.desktop",
};
#define NFILES (int)(sizeof(files) / sizeof(files[0]))

static char cwd[64] = "/home/armani";
const char *vfs_cwd(void) { return cwd; }

static int is_dir(const char *path) {
    for (int i = 0; i < NDIRS; i++)
        if (streq(dirs[i], path)) return 1;
    return 0;
}
static int is_file(const char *path) {
    for (int i = 0; i < NFILES; i++)
        if (streq(files[i], path)) return 1;
    /* programy w /bin i /usr/bin sa plikami wykonywalnymi */
    if (starts(path, "/bin/") && users_in_bin(path + 5)) return 1;
    if (starts(path, "/usr/bin/") &&
        getit_is_installed_command(path + 9)) return 1;
    /* strony man: /usr/share/man/man1/<program>.1 */
    if (starts(path, "/usr/share/man/man1/")) {
        char name[32];
        scpy(name, path + 20, sizeof(name));
        int n = slen(name);
        if (n > 2 && name[n - 2] == '.' && name[n - 1] == '1') {
            name[n - 2] = 0;
            if (help_is_program(name)) return 1;
        }
    }
    return 0;
}

/* Rozwiaz sciezke wzgledna/bezwzgledna do kanonicznej.
   Obsluguje ~, ., .. i podwojne /. Zwraca 1 = OK. */
static int resolve(const char *arg, char *out, int max) {
    char tmp[128];
    if (!arg || !*arg) { scpy(out, cwd, max); return 1; }
    if (streq(arg, "~")) { scpy(tmp, "/home/armani", sizeof(tmp)); }
    else if (starts(arg, "~/")) {
        scpy(tmp, "/home/armani/", sizeof(tmp));
        scat(tmp, arg + 2, sizeof(tmp));
    } else if (arg[0] == '/') {
        scpy(tmp, arg, sizeof(tmp));
    } else {
        scpy(tmp, cwd, sizeof(tmp));
        if (!streq(cwd, "/")) scat(tmp, "/", sizeof(tmp));
        scat(tmp, arg, sizeof(tmp));
    }
    /* kanonizacja segmentow */
    char parts[16][32];
    int np = 0;
    const char *p = tmp;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char seg[32]; int i = 0;
        while (p[i] && p[i] != '/' && i < 31) { seg[i] = p[i]; i++; }
        seg[i] = 0;
        p += i;
        while (*p && *p != '/') p++;   /* za dlugi segment: przytnij */
        if (streq(seg, ".")) continue;
        if (streq(seg, "..")) { if (np > 0) np--; continue; }
        if (np < 16) scpy(parts[np++], seg, 32);
    }
    out[0] = 0;
    if (!np) { scpy(out, "/", max); return 1; }
    for (int i = 0; i < np; i++) {
        scat(out, "/", max);
        scat(out, parts[i], max);
    }
    return 1;
}

static int root_only(const char *path) {
    return streq(path, "/root") || starts(path, "/root/");
}
static int deny_root(const char *what, const char *path) {
    if (!root_only(path) || users_is_root()) return 0;
    kputs(what); kputs(": "); kputs(path);
    kputs(": brak dostepu (wymaga root/sudo)\n");
    security_event("vfs: proba dostepu do /root bez root");
    return 1;
}

/* ---------- listowanie ---------- */
static void print_entry(const char *name, int isdir) {
    kputs("  "); kputs(name);
    if (isdir) kputs("/");
    kputs("\n");
}
/* Dzieci katalogu z listy sciezek (dirs albo files). */
static void list_children(const char *dir, const char **list, int n,
                          int children_are_dirs) {
    int dl = slen(dir);
    for (int i = 0; i < n; i++) {
        const char *path = list[i];
        if (streq(path, dir)) continue;
        const char *rest;
        if (streq(dir, "/")) {
            if (path[0] != '/') continue;
            rest = path + 1;
        } else {
            if (!starts(path, dir) || path[dl] != '/') continue;
            rest = path + dl + 1;
        }
        if (!*rest) continue;
        int slash = 0;
        for (int k = 0; rest[k]; k++) if (rest[k] == '/') slash = 1;
        if (slash) continue;   /* tylko bezposrednie dzieci */
        print_entry(rest, children_are_dirs);
    }
}
static void print_bin_prog(const char *name) { print_entry(name, 0); }
static void print_man_page(const char *name) {
    kputs("  "); kputs(name); kputs(".1\n");
}
static void print_usr_prog(const char *name) {
    if (users_in_bin(name)) return;  /* monitor jest juz w /bin */
    print_entry(name, 0);
}

static int cmd_ls(const char *arg) {
    char path[96];
    resolve(arg, path, sizeof(path));
    if (deny_root("ls", path)) return 1;
    if (is_file(path)) { kputs(path); kputs("\n"); return 1; }
    if (!is_dir(path)) {
        kputs("ls: brak katalogu/pliku '"); kputs(path);
        kputs("' (drzewo: tree /)\n");
        return 1;
    }
    kputs(path); kputs(":\n");
    if (streq(path, "/bin")) {
        users_each_bin(print_bin_prog);
        return 1;
    }
    if (streq(path, "/usr/bin")) {
        if (!getit_each_installed_command(print_usr_prog))
            kputs("  (pusto - zainstaluj pakiet: "
                  "sudo getit install calc)\n");
        return 1;
    }
    if (streq(path, "/usr/share/man/man1")) {
        help_each(print_man_page);
        return 1;
    }
    list_children(path, dirs, NDIRS, 1);
    list_children(path, files, NFILES, 0);
    if (streq(path, "/home/armani"))
        kputs("  (pliki zyja w RAM, znikaja po reboot)\n");
    if (streq(path, "/root"))
        kputs("  (pusto - pliki root tylko w RAM/JRK)\n");
    if (streq(path, "/opt"))
        kputs("  (tu trafiaja programy dodatkowe)\n");
    return 1;
}

static int cmd_cd(const char *arg) {
    char path[96];
    if (!arg || !*arg) arg = "~";
    resolve(arg, path, sizeof(path));
    if (deny_root("cd", path)) return 1;
    if (!is_dir(path)) {
        kputs("cd: brak katalogu '"); kputs(path); kputs("'\n");
        return 1;
    }
    scpy(cwd, path, sizeof(cwd));
    kputs(cwd); kputs("\n");
    return 1;
}

/* ---------- tree ---------- */
static void tree_rec(const char *dir, int depth) {
    for (int i = 0; i < depth; i++) kputs("  ");
    kputs(dir); if (!streq(dir, "/")) kputs("/"); kputs("\n");
    if (depth > 6) return;
    /* pliki tego katalogu */
    if (streq(dir, "/bin")) {
        users_each_bin(print_bin_prog);
    } else if (streq(dir, "/usr/share/man/man1")) {
        help_each(print_man_page);
    } else if (streq(dir, "/usr/bin")) {
        getit_each_installed_command(print_usr_prog);
    } else {
        int dl = slen(dir);
        for (int i = 0; i < NFILES; i++) {
            const char *path = files[i];
            const char *rest;
            if (streq(dir, "/")) rest = path + 1;
            else {
                if (!starts(path, dir) || path[dl] != '/') continue;
                rest = path + dl + 1;
            }
            int slash = 0;
            for (int k = 0; rest[k]; k++) if (rest[k] == '/') slash = 1;
            if (!slash && *rest) {
                for (int s = 0; s < depth + 1; s++) kputs("  ");
                kputs(rest); kputs("\n");
            }
        }
    }
    /* podkatalogi */
    int dl = slen(dir);
    for (int i = 0; i < NDIRS; i++) {
        const char *path = dirs[i];
        if (streq(path, dir)) continue;
        const char *rest;
        if (streq(dir, "/")) rest = path + 1;
        else {
            if (!starts(path, dir) || path[dl] != '/') continue;
            rest = path + dl + 1;
        }
        int slash = 0;
        for (int k = 0; rest[k]; k++) if (rest[k] == '/') slash = 1;
        if (!slash && *rest) tree_rec(path, depth + 1);
    }
}
static int cmd_tree(const char *arg) {
    char path[96];
    resolve(arg && *arg ? arg : "/", path, sizeof(path));
    if (deny_root("tree", path)) return 1;
    if (!is_dir(path)) {
        kputs("tree: brak katalogu '"); kputs(path); kputs("'\n");
        return 1;
    }
    kputs("drzewo folderow ArmaniOS (wirtualne, w RAM; programy "
          "schowane w /bin i /usr/bin):\n");
    tree_rec(path, 0);
    return 1;
}

/* ---------- cat: zawartosc plikow wirtualnych ---------- */
extern char _load_start, _bss_end;
static void cat_file(const char *path) {
    char nb[24];
    if (selinux_cat_file(path)) return;
    if (ssh_cat_file(path)) return;
    if (streq(path, "/etc/os-release")) {
        kputs("NAME=\"ArmaniOS\"\n");
        kputs("VERSION=\"" KERNEL_VERSION "\"\n");
        kputs("ID=armanios\n");
        kputs("KERNEL=\"" KERNEL_NAME " " KERNEL_VERSION "\"\n");
        kputs("PRETTY_NAME=\"ArmaniOS (kernel " KERNEL_NAME " "
              KERNEL_VERSION ", live, RAM)\"\n");
        kputs("ARCH="); kputs(arch_name()); kputs("\n");
        return;
    }
    if (streq(path, "/etc/hostname")) { kputs("armanios\n"); return; }
    if (streq(path, "/etc/passwd")) {
        for (int i = 0; i < users_count(); i++) {
            char name[32]; int uid = 0, sudo = 0;
            if (!users_get(i, name, sizeof(name), &uid, &sudo, 0))
                continue;
            char nb[16]; int v = uid, tn = 0;
            char rev[16]; int rn = 0;
            if (!v) rev[rn++] = '0';
            while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
            while (rn) nb[tn++] = rev[--rn];
            nb[tn] = 0;
            kputs(name); kputs(":x:"); kputs(nb); kputs(":");
            kputs(nb); kputs(":");
            /* GECOS jawnie odroznia konto agenta od czlowieka. */
            kputs(users_is_agent_account(name)
                      ? "ArmaniOS agent (nie czlowiek)"
                      : "ArmaniOS czlowiek");
            kputs(":");
            kputs(uid == 0 ? "/root" : "/home/");
            if (uid != 0) kputs(name);
            kputs(users_is_agent_account(name)
                      ? ":/usr/sbin/nologin\n" : ":/bin/armash\n");
        }
        return;
    }
    if (streq(path, "/etc/sudoers")) {
        kputs("# sudoers: konta z sudo (zainstalowany: hashe na JRK, "
              "live: RAM)\n");
        for (int i = 0; i < users_count(); i++) {
            char name[32]; int uid = 0, sudo = 0;
            if (!users_get(i, name, sizeof(name), &uid, &sudo, 0))
                continue;
            if (uid == 0 || sudo) {
                kputs(name); kputs(" ALL=(ALL) ALL\n");
            }
        }
        kputs("# konta agent-<nazwa> (typ agent): bez sudo; "
              "agent-admin dziala w ramach uprawnien agenta\n");
        return;
    }
    if (streq(path, "/etc/ntp.conf")) {
        kputs("# NTP: Uniwersytet Mikolaja Kopernika w Toruniu\n");
        kputs("server ntp.zegar.umk.pl\n");
        kputs("server zegar.umk.pl\n");
        kputs("# NTP daje UTC; zegar pokazuje strefe z /etc/localtime\n");
        return;
    }
    if (streq(path, "/etc/localtime")) {
        kputs(drivers_timezone_name()); kputs("\n");
        return;
    }
    if (streq(path, "/etc/locale.conf")) {
        kputs("LANG="); kputs(locale_language_locale()); kputs("\n");
        kputs("# jezyk systemu: "); kputs(locale_language_name());
        kputs(" ("); kputs(locale_language_code());
        kputs("); zmiana: sudo language set pl|en, GUI: ustawienia\n");
        return;
    }
    if (streq(path, "/etc/vconsole.conf")) {
        kputs("KEYMAP="); kputs(locale_keyboard_code()); kputs("\n");
        kputs("# uklad klawiatury: "); kputs(locale_keyboard_name());
        kputs("; te same uklady dla jezyka pl i en; ");
        kputs("zmiana: sudo keyboard set <uklad>\n");
        return;
    }
    if (streq(path, "/home/armani/czytaj.txt")) {
        kputs("Witaj w ArmaniOS " KERNEL_VERSION ".\n");
        kputs("Programy sa schowane w /bin i /usr/bin, na pulpicie "
              "tylko ikony aplikacji (desktop).\n");
        kputs("Drzewo folderow: tree /   Pliki: pliki   Gra: snake\n");
        kputs("Wszystko zyje w RAM i znika po reboot (wersja live).\n");
        return;
    }
    if (streq(path, "/home/armani/README.md")) {
        kputs("# ArmaniOS " KERNEL_VERSION "\n\n");
        kputs("Kernel bare-metal w C, pulpit framebuffer, shell "
              "armash (/bin/armash),\n");
        kputs("agenci AI (agents providers), getit, JRK, "
              "instalator graficzny live.\n");
        kputs("Terminal Atom na dole: armash - wpisz help.\n");
        return;
    }
    if (streq(path, "/home/armani/hello.sh")) {
        kputs("#!/bin/armash\n");
        kputs("echo Witaj z armash, $USER!\n");
        kputs("echo Shell domyslny: $SHELL\n");
        kputs("pwd\nls /bin | grep armash\n");
        return;
    }
    if (streq(path, "/proc/cpuinfo")) {
        kputs("processor\t: 0\n");
        kputs("model name\t: "); kputs(drivers_cpu_name()); kputs("\n");
        kputs("architektura\t: "); kputs(arch_name()); kputs("\n");
        return;
    }
    if (streq(path, "/proc/meminfo")) {
        u64 total_kib = 0, free_kib = 0;
        usermode_mem_stats(&total_kib, &free_kib);
        num_str(nb, total_kib);
        kputs("MemTotal:\t"); kputs(nb); kputs(" KiB\n");
        num_str(nb, free_kib);
        kputs("MemFree:\t"); kputs(nb); kputs(" KiB\n");
        num_str(nb, (u64)(&_bss_end - &_load_start) / 1024);
        kputs("KernelRAM:\t"); kputs(nb); kputs(" KiB\n");
        kputs("Filesystem:\tRAM (wirtualny, brak dysku)\n");
        return;
    }
    if (streq(path, "/proc/uptime")) {
        num_str(nb, drivers_uptime_seconds());
        kputs(nb); kputs(".00\n");
        return;
    }
    if (streq(path, "/proc/version")) {
        kputs(KERNEL_NAME " " KERNEL_VERSION " (ArmaniOS kernel, ");
        kputs(arch_name()); kputs(")\n");
        return;
    }
    if (streq(path, "/proc/cmdline")) {
        kputs("live console=serial desktop=lxde-style\n");
        return;
    }
    if (streq(path, "/var/log/audit.log")) {
        security_print_log();
        return;
    }
    if (streq(path, "/var/log/dmesg.log")) {
        kputs("(log startowy: komenda dmesg)\n");
        return;
    }
    if (streq(path, "/dev/null")) return;   /* pusty jak prawdziwy */
    if (streq(path, "/dev/console") || streq(path, "/dev/serial")) {
        kputs("(urzadzenie znakowe: konsola szeregowa)\n");
        return;
    }
    if (streq(path, "/opt/README")) {
        kputs("/opt: programy dodatkowe spoza /bin i /usr/bin.\n");
        kputs("Na razie pusto - pakiety instaluje getit do /usr/bin.\n");
        return;
    }
    if (starts(path, "/usr/share/applications/")) {
        const char *name = path + 24;
        kputs("[Desktop Entry]\nType=Application\nName=");
        /* nazwa bez .desktop */
        char tmp[40]; scpy(tmp, name, sizeof(tmp));
        int n = slen(tmp);
        if (n > 8) tmp[n - 8] = 0;
        kputs(tmp); kputs("\n");
        kputs("Exec=");
        if (streq(tmp, "terminal")) kputs("desktop");
        else if (streq(tmp, "dyski")) kputs("disks");
        else if (streq(tmp, "siec")) kputs("net gui");
        else if (streq(tmp, "agenci")) kputs("agents gui");
        else if (streq(tmp, "bezpieczenstwo")) kputs("security status");
        else if (streq(tmp, "pliki")) kputs("pliki");
        else if (streq(tmp, "snake")) kputs("snake");
        else if (streq(tmp, "szachy")) kputs("szachy gui");
        else if (streq(tmp, "brave")) kputs("brave");
        else if (streq(tmp, "atom")) kputs("atom");
        else if (streq(tmp, "instalator")) kputs("installer");
        else if (streq(tmp, "zadania")) kputs("taskmgr");
        else if (streq(tmp, "urzadzenia")) kputs("devmgr");
        else if (streq(tmp, "mc")) kputs("mc gui");
        else if (streq(tmp, "archiwa")) kputs("archiwum gui");
        else if (streq(tmp, "zegar")) kputs("clock gui");
        else if (streq(tmp, "ustawienia")) kputs("ustawienia");
        else if (streq(tmp, "dzwiek")) kputs("mikser");
        else if (streq(tmp, "gom")) kputs("gom");
        else kputs(tmp);
        kputs("\nIcon="); kputs(tmp); kputs("\n");
        return;
    }
    if (starts(path, "/usr/share/man/man1/")) {
        char name[32];
        scpy(name, path + 20, sizeof(name));
        int n = slen(name);
        if (n > 2) name[n - 2] = 0;
        if (help_print_man(name)) return;
    }
    if (starts(path, "/bin/") || starts(path, "/usr/bin/")) {
        kputs(path);
        kputs(": program wbudowany w kernel (rejestr w RAM), "
              "uruchomienie: ");
        kputs(starts(path, "/bin/") ? path + 5 : path + 9);
        kputs("\n");
        return;
    }
    kputs("cat: brak pliku '"); kputs(path); kputs("'\n");
}
static int cmd_cat(const char *arg) {
    if (!arg || !*arg) { kputs("uzycie: cat <plik>\n"); return 1; }
    char path[96];
    resolve(arg, path, sizeof(path));
    if (deny_root("cat", path)) return 1;
    if (is_dir(path)) {
        kputs("cat: "); kputs(path); kputs(" to katalog (ls ");
        kputs(path); kputs(")\n");
        return 1;
    }
    if (!is_file(path)) {
        kputs("cat: brak pliku '"); kputs(path); kputs("'\n");
        return 1;
    }
    cat_file(path);
    return 1;
}

/* ---------- okno GUI Pliki ---------- */
static char gui_lines_buf[16][72];
static int gui_n;
static void gui_add(const char *s) {
    if (gui_n < 16) scpy(gui_lines_buf[gui_n++], s, 72);
}
static void gui_bin_prog(const char *name) {
    if (gui_n >= 15) return;
    char tmp[72]; scpy(tmp, "  /bin/", sizeof(tmp));
    scat(tmp, name, sizeof(tmp));
    gui_add(tmp);
}
int vfs_gui_lines(char lines[][72], int max_lines) {
    gui_n = 0;
    gui_add("Menedzer plikow - drzewo folderow (RAM)");
    gui_add("/  bin/ usr/ etc/ home/ root/ var/ proc/ dev/ opt/");
    gui_add("  /usr/share/applications: ikony pulpitu");
    gui_add("  /home/armani (cwd shella), /var/log/audit.log");
    gui_add("Programy schowane w /bin (nie na pulpicie):");
    users_each_bin(gui_bin_prog);
    if (gui_n < 16) gui_add("Komendy: ls, cd, pwd, tree /, cat <plik>");
    int n = gui_n < max_lines ? gui_n : max_lines;
    for (int i = 0; i < n; i++) scpy(lines[i], gui_lines_buf[i], 72);
    return n;
}

int vfs_handle(const char *line) {
    if (streq(line, "ls")) return cmd_ls("");
    if (starts(line, "ls ")) return cmd_ls(line + 3);
    if (streq(line, "cd")) return cmd_cd("");
    if (starts(line, "cd ")) return cmd_cd(line + 3);
    if (streq(line, "pwd")) { kputs(cwd); kputs("\n"); return 1; }
    if (streq(line, "tree")) return cmd_tree("");
    if (starts(line, "tree ")) return cmd_tree(line + 5);
    if (streq(line, "cat")) return cmd_cat("");
    if (starts(line, "cat ")) return cmd_cat(line + 4);
    return 0;
}

int vfs_list(const char *path, char names[][32], int max) {
    char canon[96];
    if (!resolve(path && path[0] ? path : cwd, canon, sizeof(canon))) return -1;
    if (!is_dir(canon)) return -1;
    int n = 0;
    /* podkatalogi i pliki bezposrednio w canon */
    for (int pass = 0; pass < 2; pass++) {
        int total = pass == 0 ? NDIRS : NFILES;
        for (int i = 0; i < total && n < max; i++) {
            const char *full = pass == 0 ? dirs[i] : files[i];
            if (streq(full, canon)) continue;
            const char *rest = 0;
            if (streq(canon, "/")) { if (full[0]=='/') rest = full + 1; }
            else if (starts(full, canon) && full[slen(canon)] == '/')
                rest = full + slen(canon) + 1;
            if (!rest || !*rest) continue;
            int slash = 0; for (const char *q=rest;*q;q++) if (*q=='/') slash=1;
            if (slash) continue;
            scpy(names[n++], rest, 32);
        }
    }
    return n;
}
