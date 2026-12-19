/* Gemini/Grok/Claude/ChatGPT GUI + pendrive USB (ROBIN 3.6).
   Zakres uczciwy: brak stacku TCP/IP = brak prawdziwego
   logowania u dostawcy i brak odpowiedzi modelu; formularze
   GUI i lokalna sesja w RAM, hasla nieprzyjmowane/niezapisywane.
   Pendrive: kontroler USB wykrywany z PCI, cel mass-storage
   /dev/sdb (drugi dysk ATA w QEMU), montowanie /mnt/usb w RAM,
   instalacja systemu delegowana do instalatora (sudo+INSTALUJ,
   ostrzezenie o kasowaniu calego pendrive'a). */
#include "aiapps.h"
#include "drivers.h"
#include "desktop.h"
#include "security.h"
#include "users.h"

typedef unsigned long long u64;
int shell_execute(const char *line);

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
static void num_str(char *dst, u64 v) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) {
        u64 q = 0; unsigned rem = 0;
        for (int i = 63; i >= 0; i--) {
            rem = (rem << 1) | (unsigned)((v >> i) & 1);
            if (rem >= 10) { rem -= 10; q |= (u64)1 << i; }
        }
        tmp[n++] = (char)('0' + rem); v = q;
    }
    int i = 0; while (n) dst[i++] = tmp[--n]; dst[i] = 0;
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
static int has_at(const char *s) {
    for (int i = 0; s[i]; i++) if (s[i] == '@' && i > 0 && s[i + 1]) return 1;
    return 0;
}

/* ================= aplikacje AI ================= */
struct aiapp {
    const char *id;        /* komenda */
    const char *name;      /* nazwa GUI */
    const char *vendor;
    int win;               /* id okna pulpitu */
    char account[48];      /* email lokalnej sesji (RAM) */
    char method[24];       /* istniejace/google/nowe */
    int logged;
    int chats;
    char last_q[64];
};
static struct aiapp apps[4] = {
    { "gemini",  "Google Gemini", "Google",    21, "", "", 0, 0, "" },
    { "grok",    "Grok",          "xAI",       22, "", "", 0, 0, "" },
    { "Muse",  "Muse",        "Anthropic", 23, "", "", 0, 0, "" },
    { "chatgpt", "ChatGPT",       "OpenAI",    24, "", "", 0, 0, "" },
};
static struct aiapp *app_by_win(int win) {
    for (int i = 0; i < 4; i++) if (apps[i].win == win) return &apps[i];
    return 0;
}

int aiapp_gui_lines(int which, char lines[][72], int max_lines) {
    struct aiapp *a = app_by_win(which);
    int n = 0;
    if (!a) return 0;
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], a->name, 72); scat(lines[n], " (", 72);
        scat(lines[n], a->vendor, 72); scat(lines[n], ") - czat AI", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Konto: ", 72);
        if (a->logged) {
            scat(lines[n], a->account, 72);
            scat(lines[n], " [sesja lokalna RAM, metoda: ", 72);
            scat(lines[n], a->method, 72); scat(lines[n], "]", 72);
        } else scat(lines[n], "niezalogowany", 72);
        n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "[Zaloguj] ", 72); scat(lines[n], a->id, 72);
        scat(lines[n], " login <email>", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "[Zaloguj przez Google] ", 72);
        scat(lines[n], a->id, 72);
        scat(lines[n], " login-google <email>", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "[Utworz nowe konto] ", 72);
        scat(lines[n], a->id, 72);
        scat(lines[n], " register <email>", 72); n++; }
    if (n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "[Wyloguj] ", 72); scat(lines[n], a->id, 72);
        scat(lines[n], " logout   [Czat] ", 72); scat(lines[n], a->id, 72);
        scat(lines[n], " chat <tekst>", 72); n++; }
    if (a->chats && n < max_lines) { lines[n][0] = 0;
        scat(lines[n], "Ostatnie pytanie: ", 72);
        scat(lines[n], a->last_q, 72); n++; }
    if (n < max_lines) scpy(lines[n++],
        "Prawdziwe logowanie/model: wymaga HTTPS/TLS (kolejny etap)", 72);
    if (n < max_lines) scpy(lines[n++],
        "Hasla nie sa przyjmowane ani zapisywane; sesja tylko w RAM", 72);
    return n;
}
static void print_app_window(struct aiapp *a) {
    desktop_open_app(a->win);
    char lines[16][72];
    int n = aiapp_gui_lines(a->win, lines, 16);
    kputs("+-- "); kputs(a->name);
    kputs(" (GUI)        [ _ ] [ [] ] [ X ] --+\n");
    for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
    kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
}
static int do_login(struct aiapp *a, const char *method,
                    const char *email) {
    if (!email[0] || !has_at(email)) {
        kputs(a->id); kputs(": podaj email konta, np. ");
        kputs(a->id); kputs(" login armani@example.com\n");
        kputs("Hasla nie podawaj: ArmaniOS go nie przyjmuje ani "
              "nie zapisuje.\n");
        return 1;
    }
    scpy(a->account, email, 48);
    scpy(a->method, method, 24);
    a->logged = 1;
    kputs(a->name); kputs(": formularz ");
    kputs(streq(method, "google") ? "logowania przez Google" :
          streq(method, "nowe") ? "tworzenia nowego konta" :
          "logowania na istniejace konto");
    kputs(" wypelniony dla "); kputs(email); kputs("\n");
    kputs("UWAGA uczciwie: prawdziwe logowanie u dostawcy ");
    kputs(a->vendor);
    kputs(" niedostepne - wymaga HTTPS/TLS (stack TCP/IP jest). "
          "Utworzono tylko lokalna sesje w RAM, hasla nie zapisano.\n");
    security_event("aiapp: lokalna sesja logowania (RAM, bez sieci)");
    print_app_window(a);
    return 1;
}
static int cmd_aiapp(struct aiapp *a, const char *args) {
    char sub[24], arg[56];
    if (!args[0] || streq(args, "gui")) { print_app_window(a); return 1; }
    const char *rest = token1(args, sub, sizeof(sub));
    token1(rest, arg, sizeof(arg));
    if (streq(sub, "login") || streq(sub, "zaloguj"))
        return do_login(a, "istniejace", arg);
    if (streq(sub, "login-google") || streq(sub, "google") ||
        streq(sub, "zaloguj-google"))
        return do_login(a, "google", arg);
    if (streq(sub, "register") || streq(sub, "nowe-konto") ||
        streq(sub, "utworz-konto"))
        return do_login(a, "nowe", arg);
    if (streq(sub, "logout") || streq(sub, "wyloguj")) {
        a->logged = 0; a->account[0] = 0; a->method[0] = 0;
        kputs(a->name); kputs(": wylogowano, sesja lokalna "
                               "usunieta z RAM\n");
        security_event("aiapp: wylogowanie sesji lokalnej");
        return 1;
    }
    if (streq(sub, "status")) {
        kputs(a->name); kputs(": ");
        if (a->logged) {
            kputs("zalogowany lokalnie jako "); kputs(a->account);
            kputs(" (metoda: "); kputs(a->method); kputs(")\n");
        } else kputs("niezalogowany\n");
        kputs("Polaczenie z dostawca: niedostepne (brak TLS; stack "
              "TCP/IP); klucz API: agents apikey (tylko RAM)\n");
        return 1;
    }
    if (streq(sub, "chat") || streq(sub, "ask") || streq(sub, "czat")) {
        if (!a->logged) {
            kputs(a->name);
            kputs(": najpierw zaloguj sie w GUI (login / "
                  "login-google / register)\n");
            return 1;
        }
        if (!rest[0]) {
            kputs(a->id); kputs(" chat <tekst pytania>\n");
            return 1;
        }
        scpy(a->last_q, rest, 64);
        a->chats++;
        kputs("Ty: "); kputs(rest); kputs("\n");
        kputs(a->name);
        kputs(": odpowiedz modelu niedostepna - brak TLS; stack "
              "TCP/IP, wiadomosci nie wyslano do ");
        kputs(a->vendor);
        kputs(" (sesja lokalna RAM, nic nie udaje odpowiedzi AI)\n");
        security_event("aiapp: czat lokalny (bez sieci)");
        return 1;
    }
    kputs(a->id);
    kputs(": gui|login <email>|login-google <email>|"
          "register <email>|logout|status|chat <tekst>\n");
    return 1;
}

/* ================= pendrive USB ================= */
static int usb_mounted;
static void pendrive_status(void) {
    struct usb_info usb; drivers_usb_info(&usb);
    struct disk_info d; drivers_disk_info_n(1, &d);
    kputs("pendrive USB (mass storage):\n");
    kputs("  kontroler USB: ");
    kputs(usb.present ? usb.name : "brak (ARM/ARM64 virt: brak hosta USB)");
    kputs("\n");
    kputs("  cel /dev/sdb: ");
    if (d.present) {
        char nb[16]; num_str(nb, d.sectors >> 11);
        kputs(d.model); kputs(", "); kputs(nb); kputs(" MiB (");
        kputs(d.kind); kputs(") - kandydat pendrive/cel instalacji\n");
    } else kputs("brak urzadzenia mass-storage (podlacz pendrive/"
                 "drugi dysk w VM)\n");
    kputs("  montowanie: ");
    kputs(usb_mounted ? "/mnt/usb zamontowany (widok RAM)\n"
                      : "niezamontowany (pendrive mount)\n");
    kputs("  UWAGA: enumeracja urzadzen USB hosta nie jest jeszcze "
          "zaimplementowana;\n         w QEMU cel to drugi dysk ATA "
          "/dev/sdb, raportowany wprost.\n");
}
static int cmd_pendrive(const char *args) {
    char sub[24];
    const char *rest = token1(args, sub, sizeof(sub));
    (void)rest;
    if (!args[0] || streq(sub, "list") || streq(sub, "status") ||
        streq(sub, "gui")) {
        pendrive_status();
        kputs("Komendy: pendrive mount|umount|install INSTALUJ "
              "(install: sudo, kasuje caly pendrive!)\n");
        kputs("Instalator GUI: installer pendrive, potem "
              "sudo installer run INSTALUJ\n");
        return 1;
    }
    if (streq(sub, "mount")) {
        struct disk_info d; drivers_disk_info_n(1, &d);
        if (!d.present) {
            kputs("pendrive mount: brak urzadzenia mass-storage "
                  "/dev/sdb - nic nie zamontowano\n");
            return 1;
        }
        usb_mounted = 1;
        kputs("pendrive: zamontowano /dev/sdb w /mnt/usb "
              "(widok RAM, odczyt metadanych)\n");
        security_event("pendrive: mount /mnt/usb");
        return 1;
    }
    if (streq(sub, "umount") || streq(sub, "unmount")) {
        usb_mounted = 0;
        kputs("pendrive: odmontowano /mnt/usb (bezpieczne "
              "odlaczenie)\n");
        return 1;
    }
    if (streq(sub, "install") || streq(sub, "instaluj")) {
        if (!streq(rest, "INSTALUJ")) {
            kputs("pendrive install: UWAGA - instalacja systemu "
                  "KASUJE CALA zawartosc pendrive'a /dev/sdb.\n");
            kputs("Potwierdz: sudo pendrive install INSTALUJ\n");
            pendrive_status();
            return 1;
        }
        if (users_agent_active()) {
            kputs("pendrive: agent AI nie instaluje bez "
                  "potwierdzenia czlowieka (odmowa)\n");
            security_event("pendrive: odmowa instalacji przez agenta");
            return 1;
        }
        kputs("pendrive: instalacja ArmaniOS na pendrive "
              "/dev/sdb (cala zawartosc zostanie usunieta)\n");
        shell_execute("installer pendrive");
        shell_execute("installer run INSTALUJ");
        return 1;
    }
    kputs("pendrive: list|status|mount|umount|install INSTALUJ\n");
    return 1;
}

int aiapps_handle(const char *line) {
    for (int i = 0; i < 4; i++) {
        int idlen = slen(apps[i].id);
        if (streq(line, apps[i].id))
            return cmd_aiapp(&apps[i], "");
        if (starts(line, apps[i].id) && line[idlen] == ' ')
            return cmd_aiapp(&apps[i], line + idlen + 1);
    }
    if (streq(line, "pendrive")) return cmd_pendrive("");
    if (starts(line, "pendrive ")) return cmd_pendrive(line + 9);
    return 0;
}
