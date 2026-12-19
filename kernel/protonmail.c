/* Proton Mail GUI (ROBIN 4.0). Zakres uczciwy: lokalna sesja
   i skrzynka w RAM (foldery, lista, czytanie, pisanie, szkice,
   kosz, szukanie). Prawdziwe logowanie do Proton (SRP + API
   HTTPS + klucze OpenPGP) i szyfrowanie E2E NIE sa
   zaimplementowane - status raportuje to wprost, hasel nie
   przyjmujemy ani nie zapisujemy, nic nie jest wysylane. */
#include "protonmail.h"
#include "desktop.h"
#include "security.h"
#include "users.h"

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
static const char *token1(const char *s, char *buf, int max) {
    buf[0] = 0;
    while (*s == ' ') s++;
    int n = 0;
    while (s[n] && s[n] != ' ' && n < max - 1) { buf[n] = s[n]; n++; }
    buf[n] = 0;
    s += n;
    while (*s == ' ') s++;
    return s;
}
static int atoi_small(const char *s) {
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}
static int has_at(const char *s) {
    for (int i = 0; s[i]; i++) if (s[i] == '@' && i > 0 && s[i + 1]) return 1;
    return 0;
}
static int contains(const char *s, const char *sub) {
    if (!sub[0]) return 1;
    for (int i = 0; s[i]; i++) {
        int j = 0;
        while (sub[j] && s[i + j] == sub[j]) j++;
        if (!sub[j]) return 1;
    }
    return 0;
}
static void num_str(char *dst, int v) {
    char tmp[12]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    int i = 0; while (n) dst[i++] = tmp[--n]; dst[i] = 0;
}

/* foldery: 0=odebrane 1=wyslane 2=szkice 3=kosz */
static const char *folder_name(int f) {
    return f == 0 ? "Odebrane" : f == 1 ? "Wyslane" :
           f == 2 ? "Szkice" : "Kosz";
}
struct mail {
    int folder;
    int unread;
    char from[40];
    char to[40];
    char subject[56];
    char body[160];
};
#define MAX_MAIL 24
static struct mail box[MAX_MAIL];
static int box_count;
static int box_seeded;
static char account[48];
static int logged;
static int cur_folder;
static int selected = -1;   /* indeks w box[] zaznaczonej wiadomosci */

static void seed_box(void) {
    if (box_seeded) return;
    box_seeded = 1;
    struct mail *m;
    m = &box[box_count++];
    m->folder = 0; m->unread = 1;
    scpy(m->from, "Proton Mail (lokalnie)", 40);
    scpy(m->to, "armani", 40);
    scpy(m->subject, "Witaj w Proton Mail na ArmaniOS", 56);
    scpy(m->body, "To lokalna skrzynka w RAM. Prawdziwe konto Proton "
                   "wymaga API HTTPS i kluczy OpenPGP - jeszcze nie ma.", 160);
    m = &box[box_count++];
    m->folder = 0; m->unread = 1;
    scpy(m->from, "ArmaniOS ROBIN", 40);
    scpy(m->to, "armani", 40);
    scpy(m->subject, "Szyfrowanie E2E: status uczciwy", 56);
    scpy(m->body, "Wiadomosci w tej aplikacji nie sa szyfrowane E2E "
                   "ani wysylane. System szyfruje JRK (ChaCha20).", 160);
    m = &box[box_count++];
    m->folder = 2; m->unread = 0;
    scpy(m->from, "armani", 40);
    scpy(m->to, "", 40);
    scpy(m->subject, "Szkic: pierwsza wiadomosc", 56);
    scpy(m->body, "Edytuj: protonmail compose <adres> <temat> :: <tresc>", 160);
}
static int folder_count(int f) {
    int n = 0;
    for (int i = 0; i < box_count; i++) if (box[i].folder == f) n++;
    return n;
}
static int folder_unread(int f) {
    int n = 0;
    for (int i = 0; i < box_count; i++)
        if (box[i].folder == f && box[i].unread) n++;
    return n;
}
/* n-ta (1-based) wiadomosc w folderze -> indeks box[] albo -1 */
static int mail_at(int folder, int nth) {
    for (int i = 0; i < box_count; i++)
        if (box[i].folder == folder && --nth == 0) return i;
    return -1;
}

int protonmail_gui_lines(char lines[][72], int max_lines) {
    seed_box();
    int n = 0;
    if (n < max_lines) scpy(lines[n++],
        "Proton Mail - poczta szyfrowana (GUI, sesja lokalna RAM)", 72);
    if (n < max_lines) {
        lines[n][0] = 0;
        scat(lines[n], "Konto: ", 72);
        scat(lines[n], logged ? account : "niezalogowany", 72);
        scat(lines[n], logged ? " [sesja lokalna, haslo niezapisane]"
                              : " [Zaloguj] protonmail login <email>", 72);
        n++;
    }
    if (n < max_lines) {
        lines[n][0] = 0;
        for (int f = 0; f < 4; f++) {
            char nb[8]; num_str(nb, folder_count(f));
            scat(lines[n], f == cur_folder ? ">" : " ", 72);
            scat(lines[n], folder_name(f), 72);
            scat(lines[n], " (", 72); scat(lines[n], nb, 72);
            if (folder_unread(f)) {
                char ub[8]; num_str(ub, folder_unread(f));
                scat(lines[n], ", nowych ", 72); scat(lines[n], ub, 72);
            }
            scat(lines[n], ")  ", 72);
        }
        n++;
    }
    if (n < max_lines) {
        lines[n][0] = 0;
        scat(lines[n], "Folder: ", 72);
        scat(lines[n], folder_name(cur_folder), 72);
        scat(lines[n], "  [Nowa] protonmail compose <adres> <temat> :: <tresc>", 72);
        n++;
    }
    int shown = 0;
    for (int i = 0; i < box_count && n < max_lines && shown < 8; i++) {
        if (box[i].folder != cur_folder) continue;
        shown++;
        char nb[8]; num_str(nb, shown);
        lines[n][0] = 0;
        scat(lines[n], i == selected ? "> " : "  ", 72);
        scat(lines[n], nb, 72);
        scat(lines[n], box[i].unread ? ". [nowa] " : ". ", 72);
        scat(lines[n], cur_folder == 0 ? box[i].from : box[i].to, 72);
        scat(lines[n], " - ", 72);
        scat(lines[n], box[i].subject, 72);
        n++;
    }
    if (!shown && n < max_lines)
        scpy(lines[n++], "  (brak wiadomosci w tym folderze)", 72);
    if (n < max_lines) scpy(lines[n++],
        "[Czytaj] protonmail read <nr>  [Folder] protonmail folder <nazwa>", 72);
    if (n < max_lines) scpy(lines[n++],
        "[Szukaj] protonmail search <tekst>  [Kosz] protonmail delete <nr>", 72);
    if (n < max_lines) scpy(lines[n++],
        "E2E OpenPGP: NIEAKTYWNE (brak API Proton/kluczy) - nic nie wysylane", 72);
    return n;
}
static void print_window(void) {
    desktop_open_app(25);
    char lines[16][72];
    int n = protonmail_gui_lines(lines, 16);
    kputs("+-- Proton Mail (GUI)        [ _ ] [ [] ] [ X ] --+\n");
    for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
    kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
}
static void list_folder(int folder) {
    cur_folder = folder;
    kputs("Proton Mail / "); kputs(folder_name(folder)); kputs(":\n");
    int shown = 0;
    for (int i = 0; i < box_count; i++) {
        if (box[i].folder != folder) continue;
        shown++;
        char nb[8]; num_str(nb, shown);
        kputs("  "); kputs(nb); kputs(". ");
        if (box[i].unread) kputs("[nowa] ");
        kputs(folder == 0 ? box[i].from : box[i].to);
        kputs(" - "); kputs(box[i].subject); kputs("\n");
    }
    if (!shown) kputs("  (brak wiadomosci)\n");
}
static int need_login(void) {
    if (logged) return 0;
    kputs("Proton Mail: najpierw zaloguj sie: "
          "protonmail login <email>\n");
    kputs("Hasla nie podawaj: ArmaniOS go nie przyjmuje ani "
          "nie zapisuje.\n");
    return 1;
}

static int cmd_protonmail(const char *args) {
    seed_box();
    char sub[24];
    const char *rest = token1(args, sub, sizeof(sub));
    if (!args[0] || streq(sub, "gui")) { print_window(); return 1; }
    if (streq(sub, "login") || streq(sub, "zaloguj")) {
        char email[48]; token1(rest, email, sizeof(email));
        if (!has_at(email)) {
            kputs("protonmail login <email> (np. armani@proton.me)\n");
            kputs("Hasla nie podawaj: nie jest przyjmowane ani "
                  "zapisywane.\n");
            return 1;
        }
        scpy(account, email, 48);
        logged = 1;
        kputs("Proton Mail: formularz logowania dla ");
        kputs(email); kputs("\n");
        kputs("UWAGA uczciwie: prawdziwe logowanie do Proton "
              "(SRP/API HTTPS/OpenPGP) niedostepne - utworzono "
              "tylko lokalna sesje w RAM, hasla nie zapisano.\n");
        security_event("protonmail: lokalna sesja logowania (RAM)");
        print_window();
        return 1;
    }
    if (streq(sub, "logout") || streq(sub, "wyloguj")) {
        logged = 0; account[0] = 0;
        kputs("Proton Mail: wylogowano, sesja lokalna usunieta "
              "z RAM (skrzynka RAM zostaje do reboot)\n");
        security_event("protonmail: wylogowanie sesji lokalnej");
        return 1;
    }
    if (streq(sub, "status")) {
        kputs("Proton Mail: ");
        if (logged) { kputs("zalogowany lokalnie jako ");
                      kputs(account); kputs("\n"); }
        else kputs("niezalogowany\n");
        kputs("Polaczenie z Proton: niedostepne (brak API "
              "Proton/SRP/OpenPGP; stack TCP/IP i TLS sa)\n");
        kputs("Szyfrowanie E2E: NIEAKTYWNE - wiadomosci lokalne "
              "w RAM, nie wysylane; JRK szyfruje system (ChaCha20)\n");
        char nb[8]; num_str(nb, box_count);
        kputs("Skrzynka lokalna: "); kputs(nb);
        kputs(" wiadomosci (RAM, znika po reboot)\n");
        return 1;
    }
    if (streq(sub, "folders") || streq(sub, "foldery")) {
        for (int f = 0; f < 4; f++) {
            char nb[8]; num_str(nb, folder_count(f));
            kputs("  "); kputs(folder_name(f));
            kputs(": "); kputs(nb); kputs("\n");
        }
        return 1;
    }
    if (need_login()) return 1;
    if (streq(sub, "list") || streq(sub, "lista") ||
        streq(sub, "inbox") || streq(sub, "odebrane")) {
        list_folder(0);
        return 1;
    }
    if (streq(sub, "folder")) {
        char name[24]; token1(rest, name, sizeof(name));
        int f = streq(name, "odebrane") || streq(name, "inbox") ? 0 :
                streq(name, "wyslane") || streq(name, "sent") ? 1 :
                streq(name, "szkice") || streq(name, "drafts") ? 2 :
                streq(name, "kosz") || streq(name, "trash") ? 3 : -1;
        if (f < 0) {
            kputs("protonmail folder odebrane|wyslane|szkice|kosz\n");
            return 1;
        }
        list_folder(f);
        return 1;
    }
    if (streq(sub, "read") || streq(sub, "czytaj") ||
        streq(sub, "open")) {
        int idx = mail_at(cur_folder, atoi_small(rest));
        if (idx < 0) {
            kputs("Proton Mail: brak wiadomosci o tym numerze w "
                  "folderze "); kputs(folder_name(cur_folder));
            kputs("\n");
            return 1;
        }
        selected = idx;
        box[idx].unread = 0;
        kputs("Od: "); kputs(box[idx].from); kputs("\n");
        kputs("Do: "); kputs(box[idx].to[0] ? box[idx].to : account);
        kputs("\nTemat: "); kputs(box[idx].subject); kputs("\n");
        kputs("Szyfrowanie: brak E2E (wiadomosc lokalna RAM)\n---\n");
        kputs(box[idx].body); kputs("\n");
        return 1;
    }
    if (streq(sub, "compose") || streq(sub, "nowa") ||
        streq(sub, "write") || streq(sub, "send") ||
        streq(sub, "wyslij")) {
        /* compose <adres> <temat...> | <tresc> */
        char to[40];
        const char *r = token1(rest, to, sizeof(to));
        if (!has_at(to) || !r[0]) {
            kputs("protonmail compose <adres> <temat> :: <tresc>\n");
            return 1;
        }
        if (box_count >= MAX_MAIL) {
            kputs("Proton Mail: skrzynka lokalna pelna (RAM)\n");
            return 1;
        }
        struct mail *m = &box[box_count];
        m->folder = streq(sub, "send") || streq(sub, "wyslij") ? 1 : 2;
        m->unread = 0;
        scpy(m->from, account, 40);
        scpy(m->to, to, 40);
        /* temat do '::', tresc po '::' (nie '|': potok armash) */
        int ti = 0;
        while (r[ti] && !(r[ti] == ':' && r[ti + 1] == ':') && ti < 55) {
            m->subject[ti] = r[ti]; ti++;
        }
        m->subject[ti] = 0;
        while (ti > 0 && m->subject[ti - 1] == ' ')
            m->subject[--ti] = 0;
        const char *body = r + ti;
        while (*body == ' ' || *body == ':') body++;
        scpy(m->body, body[0] ? body : "(bez tresci)", 160);
        selected = box_count;
        box_count++;
        cur_folder = m->folder;
        if (m->folder == 1) {
            kputs("Proton Mail: wiadomosc zapisana w Wyslane "
                  "(lokalnie RAM). UWAGA: NIE wyslano do Proton "
                  "(brak API/E2E), nic nie udaje wysylki.\n");
            security_event("protonmail: wiadomosc lokalna (bez wysylki)");
        } else {
            kputs("Proton Mail: szkic zapisany lokalnie (RAM). "
                  "Wyslij: protonmail send <adres> <temat> :: <tresc>\n");
        }
        print_window();
        return 1;
    }
    if (streq(sub, "delete") || streq(sub, "usun") ||
        streq(sub, "trash")) {
        int idx = mail_at(cur_folder, atoi_small(rest));
        if (idx < 0) {
            kputs("Proton Mail: brak wiadomosci o tym numerze\n");
            return 1;
        }
        if (box[idx].folder == 3) {
            for (int i = idx; i + 1 < box_count; i++) {
                box[i].folder = box[i + 1].folder;
                box[i].unread = box[i + 1].unread;
                scpy(box[i].from, box[i + 1].from, 40);
                scpy(box[i].to, box[i + 1].to, 40);
                scpy(box[i].subject, box[i + 1].subject, 56);
                scpy(box[i].body, box[i + 1].body, 160);
            }
            box_count--;
            selected = -1;
            kputs("Proton Mail: usunieto na stale (lokalnie RAM)\n");
        } else {
            box[idx].folder = 3;
            kputs("Proton Mail: przeniesiono do Kosza\n");
        }
        security_event("protonmail: usuniecie wiadomosci lokalnej");
        return 1;
    }
    if (streq(sub, "search") || streq(sub, "szukaj")) {
        if (!rest[0]) {
            kputs("protonmail search <tekst>\n");
            return 1;
        }
        int found = 0;
        for (int i = 0; i < box_count; i++) {
            if (contains(box[i].subject, rest) ||
                contains(box[i].from, rest) ||
                contains(box[i].body, rest)) {
                found++;
                kputs("  ["); kputs(folder_name(box[i].folder));
                kputs("] "); kputs(box[i].from);
                kputs(" - "); kputs(box[i].subject); kputs("\n");
            }
        }
        if (!found) kputs("Proton Mail: brak wynikow\n");
        return 1;
    }
    kputs("protonmail: gui|login <email>|logout|status|folders|"
          "list|folder <nazwa>|read <nr>|compose|send|delete <nr>|"
          "search <tekst>\n");
    return 1;
}

int protonmail_handle(const char *line) {
    if (streq(line, "protonmail")) return cmd_protonmail("");
    if (starts(line, "protonmail ")) return cmd_protonmail(line + 11);
    if (streq(line, "proton")) return cmd_protonmail("");
    if (starts(line, "proton ")) return cmd_protonmail(line + 7);
    return 0;
}
