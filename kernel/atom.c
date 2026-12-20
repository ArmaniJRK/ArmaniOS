/* Atom GUI - patrz atom.h. Model: drzewo plikow /home/armani,
   zakladki edytora, menu kontekstowe, panel terminala (armash). */
#include "atom.h"
#include "desktop.h"
#include "users.h"
#include "vfs.h"
#include "languages.h"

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

static char current_file[48] = "README.md";
static char terminal_dir[64] = "/home/armani";
static int context_menu_open = 1;   /* jak na zdjeciu: menu widoczne */

const char *atom_current_file(void) { return current_file; }
const char *atom_terminal_dir(void) { return terminal_dir; }

static const char *tree_entries[] = {
    "v home/armani",
    "  README.md",
    "  hello.sh",
    "  czytaj.txt",
    "  .ssh/",
    "v mnt/jrk (JRK)",
    "  (pliki uzytkownika)",
    "> bin/ (programy)",
    "> usr/bin (getit)",
    "> etc/",
    "> opt/",
};
#define NTREE (int)(sizeof(tree_entries) / sizeof(tree_entries[0]))

static const char *readme_lines[] = {
    "# ArmaniOS",
    "",
    "Kernel bare-metal w C, pulpit framebuffer,",
    "shell armash (/bin/armash), agenci AI,",
    "getit, JRK, instalator graficzny live.",
    "",
    "Terminal na dole: armash - wpisz help.",
};
#define NREADME (int)(sizeof(readme_lines) / sizeof(readme_lines[0]))

int atom_gui_lines(char lines[][72], int max_lines) {
    int n = 0;
    if (n < max_lines) scpy(lines[n++],
        "Atom - edytor/terminal (drzewo | zakladki | terminal)", 72);
    if (n < max_lines) {
        lines[n][0] = 0;
        scat(lines[n], "Zakladki: [", 72);
        scat(lines[n], current_file, 72);
        scat(lines[n], " [", 72); scat(lines[n], languages_syntax_for_file(current_file), 72); scat(lines[n], "]", 72);
        scat(lines[n], " x] [hello.sh] [+]", 72);
        n++;
    }
    for (int i = 0; i < NTREE && n < max_lines - 8; i++) {
        lines[n][0] = 0;
        scat(lines[n], tree_entries[i], 72);
        scat(lines[n], "   | ", 72);
        if (i < NREADME) scat(lines[n], readme_lines[i], 72);
        n++;
    }
    if (context_menu_open && n < max_lines)
        scpy(lines[n++], "Menu kontekstowe: [Open Terminal Here] "
                         "[New File] [Rename] [Delete]", 72);
    if (n < max_lines) {
        lines[n][0] = 0;
        scat(lines[n], "--- panel terminala (armash) w ", 72);
        scat(lines[n], terminal_dir, 72);
        scat(lines[n], " ---", 72);
        n++;
    }
    if (n < max_lines) {
        lines[n][0] = 0;
        scat(lines[n], users_current_name(), 72);
        scat(lines[n], "@armanios:~$ _", 72);
        n++;
    }
    if (n < max_lines)
        scpy(lines[n++], "Komendy: atom open <plik>, atom terminal-here, "
                         "desktop (framebuffer)", 72);
    return n;
}

static void print_atom_text(void) {
    char lines[24][72];
    int n = atom_gui_lines(lines, 24);
    kputs("+-- Atom        [ _ ] [ [] ] [ X ] --+\n");
    for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
    kputs("'desktop' rysuje Atom na framebufferze (x86_64): drzewo "
          "po lewej, zakladki, menu, terminal na dole\n");
}

int atom_handle(const char *line) {
    if (streq(line, "atom") || streq(line, "atom gui")) {
        desktop_open_app(13);
        print_atom_text();
        return 1;
    }
    if (starts(line, "atom open ")) {
        scpy(current_file, line + 10, 48);
        desktop_open_app(13);
        kputs("atom: otwarto zakladke "); kputs(current_file);
        kputs("\n");
        print_atom_text();
        return 1;
    }
    if (streq(line, "atom terminal-here") ||
        streq(line, "atom terminal")) {
        scpy(terminal_dir, vfs_cwd(), 64);
        desktop_open_app(13);
        kputs("atom: Open Terminal Here - panel terminala armash w ");
        kputs(terminal_dir); kputs("\n");
        print_atom_text();
        return 1;
    }
    if (streq(line, "atom tree")) {
        for (int i = 0; i < NTREE; i++) {
            kputs(tree_entries[i]); kputs("\n");
        }
        return 1;
    }
    if (starts(line, "atom ")) {
        /* atom <plik> jak w Atomie: otworz plik w zakladce */
        scpy(current_file, line + 5, 48);
        desktop_open_app(13);
        kputs("atom: otwarto "); kputs(current_file); kputs("\n");
        print_atom_text();
        return 1;
    }
    return 0;
}
