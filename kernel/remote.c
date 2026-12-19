/* Remmina GUI, PuTTY, usb-modeswitch, macchanger, adb (2.9).
   Zakres uczciwy: brak stacku TCP/IP i hosta USB dla modemow/
   Androida - polaczenia RDP/VNC/telnet i urzadzenia USB sa
   raportowane jako niedostepne. SSH dziala przez istniejacy
   transport loopback kernela (ssh.c). MAC zmieniany jest w
   rejestrze kernela (ifconfig/net widza nowy adres), adres
   staly karty jest zachowany i da sie go przywrocic. */
#include "remote.h"
#include "drivers.h"
#include "desktop.h"
#include "security.h"
#include "ssh.h"
#include "users.h"

typedef unsigned char u8;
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
    int i = 0; while (s[i] && i < max - 1) { d[i] = s[i]; i++; } d[i] = 0;
}
static void scat(char *d, const char *s, int max) {
    int n = slen(d); scpy(d + n, s, max - n);
}
static int contains(const char *s, const char *sub) {
    int sl = slen(sub);
    for (int i = 0; s[i]; i++) {
        int same = 1;
        for (int k = 0; k < sl; k++)
            if (s[i + k] != sub[k]) same = 0;
        if (same) return 1;
    }
    return 0;
}
/* n-ty token (oddzielony spacjami) do buf; zwraca wskaznik za
   tokenem albo 0. */
static const char *token(const char *s, int idx, char *buf, int max) {
    buf[0] = 0;
    for (int t = 0;; t++) {
        while (*s == ' ') s++;
        if (!*s) return 0;
        const char *start = s;
        while (*s && *s != ' ') s++;
        if (t == idx) {
            int n = (int)(s - start);
            if (n > max - 1) n = max - 1;
            for (int i = 0; i < n; i++) buf[i] = start[i];
            buf[n] = 0;
            while (*s == ' ') s++;
            return s;
        }
    }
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
static void hex2(char *dst, unsigned v) {
    const char *h = "0123456789abcdef";
    dst[0] = h[(v >> 4) & 15]; dst[1] = h[v & 15]; dst[2] = 0;
}
static void mac_str(char *dst, const u8 mac[6]) {
    dst[0] = 0;
    for (int i = 0; i < 6; i++) {
        char b[4]; hex2(b, mac[i]);
        scat(dst, b, 24);
        if (i < 5) scat(dst, ":", 24);
    }
}

/* ================= Remmina: profile zdalnego pulpitu ============ */
struct profile {
    char name[24];
    char proto[8];    /* RDP/VNC/SSH/SPICE */
    char host[40];    /* host[:port] */
    int used;
};
#define NPROF 8
static struct profile remmina_profiles[NPROF] = {
    { "dom-ssh",    "SSH", "armani@localhost:22", 1 },
    { "serwer-rdp", "RDP", "192.168.1.10:3389",   1 },
    { "biuro-vnc",  "VNC", "192.168.1.20:5900",   1 },
};
static struct profile putty_sessions[NPROF] = {
    { "localhost-ssh", "SSH",    "armani@localhost:22", 1 },
    { "konsola-serial","SERIAL", "serial0:115200",      1 },
    { "router-telnet", "TELNET", "192.168.1.1:23",      1 },
};

static int proto_ok(const char *p, const char *const *list, int n) {
    for (int i = 0; i < n; i++) if (streq(p, list[i])) return 1;
    return 0;
}
static void upper(char *s) {
    for (int i = 0; s[i]; i++)
        if (s[i] >= 'a' && s[i] <= 'z') s[i] -= 32;
}
static int profile_add(struct profile *tab, const char *name,
                       const char *proto, const char *host) {
    for (int i = 0; i < NPROF; i++)
        if (tab[i].used && streq(tab[i].name, name)) return -1;
    for (int i = 0; i < NPROF; i++) {
        if (tab[i].used) continue;
        scpy(tab[i].name, name, 24);
        scpy(tab[i].proto, proto, 8);
        scpy(tab[i].host, host, 40);
        tab[i].used = 1;
        return i;
    }
    return -2;
}
static struct profile *profile_find(struct profile *tab,
                                    const char *name) {
    for (int i = 0; i < NPROF; i++)
        if (tab[i].used && streq(tab[i].name, name)) return &tab[i];
    return 0;
}
static void profile_list(struct profile *tab, const char *what) {
    kputs(what); kputs(":\n");
    int any = 0;
    for (int i = 0; i < NPROF; i++) {
        if (!tab[i].used) continue;
        any = 1;
        kputs("  "); kputs(tab[i].name);
        kputs("  ["); kputs(tab[i].proto); kputs("] ");
        kputs(tab[i].host); kputs("\n");
    }
    if (!any) kputs("  (brak)\n");
}
static int profile_lines(struct profile *tab, char lines[][72],
                         int max, int start) {
    int n = start;
    for (int i = 0; i < NPROF && n < max; i++) {
        if (!tab[i].used) continue;
        lines[n][0] = 0;
        scat(lines[n], "  ", 72);
        scat(lines[n], tab[i].name, 72);
        scat(lines[n], "  [", 72);
        scat(lines[n], tab[i].proto, 72);
        scat(lines[n], "] ", 72);
        scat(lines[n], tab[i].host, 72);
        n++;
    }
    return n;
}

int remmina_gui_lines(char lines[][72], int max_lines) {
    int n = 0;
    scpy(lines[n++], "Remmina - zdalny pulpit (RDP/VNC/SSH/SPICE)", 72);
    scpy(lines[n++], "Polaczenia:", 72);
    n = profile_lines(remmina_profiles, lines, max_lines - 3, n);
    scpy(lines[n++], "[Polacz] remmina connect <nazwa>", 72);
    scpy(lines[n++], "[Nowe] remmina add <nazwa> <rdp|vnc|ssh|spice> "
                     "<host[:port]>", 72);
    scpy(lines[n++], "SSH localhost dziala (loopback); RDP/VNC: brak "
                     "stacku TCP/IP", 72);
    return n;
}
int putty_gui_lines(char lines[][72], int max_lines) {
    int n = 0;
    scpy(lines[n++], "PuTTY - SSH/telnet/serial", 72);
    scpy(lines[n++], "Zapisane sesje:", 72);
    n = profile_lines(putty_sessions, lines, max_lines - 3, n);
    scpy(lines[n++], "[Otworz] putty ssh armani@localhost [komenda]", 72);
    scpy(lines[n++], "[Nowa] putty add <nazwa> <ssh|telnet|serial> "
                     "<host[:port]>", 72);
    scpy(lines[n++], "SSH localhost dziala (loopback); telnet: brak "
                     "stacku TCP/IP", 72);
    return n;
}
static void print_window(const char *title, int which,
                         int (*lines_fn)(char[][72], int)) {
    desktop_open_app(which);
    char lines[16][72];
    int n = lines_fn(lines, 16);
    kputs("+-- "); kputs(title);
    kputs("        [ _ ] [ [] ] [ X ] --+\n");
    for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
    kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
}

/* Polaczenie SSH przez istniejacy transport loopback kernela;
   reszta protokolow uczciwie niedostepna bez stacku TCP/IP. */
static void connect_profile(const char *tool, struct profile *p) {
    kputs(tool); kputs(": laczenie z "); kputs(p->name);
    kputs(" ["); kputs(p->proto); kputs("] ");
    kputs(p->host); kputs("\n");
    if (streq(p->proto, "SSH") && contains(p->host, "localhost")) {
        security_event("remmina/putty: sesja SSH localhost (loopback)");
        ssh_handle("ssh armani@localhost");
        return;
    }
    if (streq(p->proto, "SERIAL")) {
        kputs(tool);
        kputs(": konsola serial to ta konsola kernela (serial0) - "
              "jestes juz podlaczony\n");
        return;
    }
    kputs(tool); kputs(": polaczenie "); kputs(p->proto);
    kputs(" niedostepne - stack TCP/IP jest (dhclient), ale "
          "protokol tego polaczenia nie jest jeszcze wpiety "
          "(profil zapisany, nic nie udaje polaczenia)\n");
    security_event("remmina/putty: odmowa polaczenia sieciowego "
                   "(protokol nie wpiety w stack)");
}

static int cmd_remmina(const char *args) {
    char sub[24], a[40], b[40], c[48];
    if (!args[0] || streq(args, "gui")) {
        print_window("Remmina (zdalny pulpit GUI)", 17,
                     remmina_gui_lines);
        return 1;
    }
    token(args, 0, sub, sizeof(sub));
    if (streq(sub, "list")) {
        profile_list(remmina_profiles, "Remmina - polaczenia");
        kputs("Polacz: remmina connect <nazwa>; nowe: remmina add "
              "<nazwa> <rdp|vnc|ssh|spice> <host[:port]>\n");
        return 1;
    }
    if (streq(sub, "add")) {
        if (!token(args, 1, a, sizeof(a)) ||
            !token(args, 2, b, sizeof(b)) ||
            !token(args, 3, c, sizeof(c))) {
            kputs("remmina add: uzycie: remmina add <nazwa> "
                  "<rdp|vnc|ssh|spice> <host[:port]>\n");
            return 1;
        }
        upper(b);
        const char *const protos[] = { "RDP", "VNC", "SSH", "SPICE" };
        if (!proto_ok(b, protos, 4)) {
            kputs("remmina add: protokol musi byc rdp|vnc|ssh|spice\n");
            return 1;
        }
        int r = profile_add(remmina_profiles, a, b, c);
        if (r == -1) kputs("remmina add: profil o tej nazwie juz jest\n");
        else if (r == -2) kputs("remmina add: brak miejsca (max 8)\n");
        else {
            kputs("remmina: dodano polaczenie "); kputs(a);
            kputs(" ["); kputs(b); kputs("] "); kputs(c); kputs("\n");
        }
        return 1;
    }
    if (streq(sub, "remove") || streq(sub, "delete")) {
        token(args, 1, a, sizeof(a));
        struct profile *p = profile_find(remmina_profiles, a);
        if (!p) { kputs("remmina: brak profilu o tej nazwie\n"); return 1; }
        p->used = 0;
        kputs("remmina: usunieto polaczenie "); kputs(a); kputs("\n");
        return 1;
    }
    if (streq(sub, "connect")) {
        token(args, 1, a, sizeof(a));
        struct profile *p = profile_find(remmina_profiles, a);
        if (!p) {
            kputs("remmina connect: brak profilu '"); kputs(a);
            kputs("' (lista: remmina list)\n");
            return 1;
        }
        connect_profile("remmina", p);
        return 1;
    }
    kputs("remmina: nieznana opcja (gui|list|add|remove|connect)\n");
    return 1;
}

static int cmd_putty(const char *args) {
    char sub[24], a[40], b[40], c[48];
    if (!args[0] || streq(args, "gui")) {
        print_window("PuTTY (SSH/telnet/serial)", 18, putty_gui_lines);
        return 1;
    }
    token(args, 0, sub, sizeof(sub));
    if (streq(sub, "list")) {
        profile_list(putty_sessions, "PuTTY - zapisane sesje");
        kputs("Otworz: putty ssh armani@localhost [komenda]; "
              "putty connect <sesja>\n");
        return 1;
    }
    if (streq(sub, "add")) {
        if (!token(args, 1, a, sizeof(a)) ||
            !token(args, 2, b, sizeof(b)) ||
            !token(args, 3, c, sizeof(c))) {
            kputs("putty add: uzycie: putty add <nazwa> "
                  "<ssh|telnet|serial> <host[:port]>\n");
            return 1;
        }
        upper(b);
        const char *const protos[] = { "SSH", "TELNET", "SERIAL" };
        if (!proto_ok(b, protos, 3)) {
            kputs("putty add: protokol musi byc ssh|telnet|serial\n");
            return 1;
        }
        int r = profile_add(putty_sessions, a, b, c);
        if (r == -1) kputs("putty add: sesja o tej nazwie juz jest\n");
        else if (r == -2) kputs("putty add: brak miejsca (max 8)\n");
        else {
            kputs("putty: dodano sesje "); kputs(a);
            kputs(" ["); kputs(b); kputs("] "); kputs(c); kputs("\n");
        }
        return 1;
    }
    if (streq(sub, "remove") || streq(sub, "delete")) {
        token(args, 1, a, sizeof(a));
        struct profile *p = profile_find(putty_sessions, a);
        if (!p) { kputs("putty: brak sesji o tej nazwie\n"); return 1; }
        p->used = 0;
        kputs("putty: usunieto sesje "); kputs(a); kputs("\n");
        return 1;
    }
    if (streq(sub, "connect") || streq(sub, "load")) {
        token(args, 1, a, sizeof(a));
        struct profile *p = profile_find(putty_sessions, a);
        if (!p) {
            kputs("putty connect: brak sesji '"); kputs(a);
            kputs("' (lista: putty list)\n");
            return 1;
        }
        connect_profile("putty", p);
        return 1;
    }
    if (streq(sub, "ssh")) {
        /* putty ssh [user@host] [komenda] -> istniejacy klient ssh */
        char line[96]; line[0] = 0;
        scat(line, "ssh", 96);
        const char *rest = token(args, 0, sub, sizeof(sub));
        if (rest && rest[0]) { scat(line, " ", 96); scat(line, rest, 96); }
        else scat(line, " armani@localhost", 96);
        kputs("PuTTY: sesja SSH (transport loopback kernela)\n");
        security_event("putty: sesja SSH przez loopback");
        ssh_handle(line);
        return 1;
    }
    if (streq(sub, "telnet")) {
        token(args, 1, a, sizeof(a));
        kputs("putty telnet "); kputs(a[0] ? a : "<host>");
        kputs(": stack TCP/IP jest, ale klient telnet nie jest "
              "jeszcze wpiety (kolejny etap)\n");
        security_event("putty: odmowa telnet (klient nie wpiety)");
        return 1;
    }
    if (streq(sub, "serial")) {
        kputs("PuTTY serial: konsola serial0 to ta konsola kernela "
              "(115200 8N1) - jestes juz podlaczony\n");
        return 1;
    }
    kputs("putty: nieznana opcja (gui|list|add|connect|ssh|telnet|"
          "serial)\n");
    return 1;
}

/* ================= usb-modeswitch ================================= */
struct usb_rule {
    const char *vid_pid;    /* tryb poczatkowy (CD-ROM) */
    const char *target;     /* tryb modemu */
    const char *device;
    const char *method;
};
static const struct usb_rule usb_rules[] = {
    { "12d1:1446", "12d1:1506", "Huawei E3276/E3372 (HiLink)",
      "HuaweiNewMode" },
    { "12d1:1f01", "12d1:1001", "Huawei E353/E3131", "HuaweiMode" },
    { "19d2:2000", "19d2:0016", "ZTE MF190/MF626", "ZTEMode" },
    { "19d2:1225", "19d2:1405", "ZTE MF823/MF831", "StandardEject" },
    { "1199:0fff", "1199:68a2", "Sierra Wireless MC77xx",
      "SierraMode" },
    { "0af0:6971", "0af0:7601", "Option GlobeTrotter HSUPA",
      "OptionMode" },
    { "1bbb:f000", "1bbb:0017", "Alcatel OneTouch X220",
      "AlcatelMode" },
    { "05c6:1000", "05c6:6000", "Qualcomm MSM (generic)",
      "StandardEject" },
};
#define NUSBRULES (int)(sizeof(usb_rules) / sizeof(usb_rules[0]))

static int cmd_usb_modeswitch(const char *args) {
    char sub[24], a[32];
    struct usb_info usb; drivers_usb_info(&usb);
    token(args, 0, sub, sizeof(sub));
    if (!args[0] || streq(sub, "list") || streq(sub, "--list")) {
        kputs("usb-modeswitch: przelaczanie trybow modemow USB "
              "(CD-ROM -> modem)\n");
        kputs("Kontroler USB: ");
        kputs(usb.present ? usb.name : "brak (QEMU virt bez USB)");
        kputs("\n");
        kputs("Urzadzenia USB: brak modemu do przelaczenia "
              "(kernel nie enumeruje urzadzen USB hosta; "
              "szczegoly kontrolera: lsusb)\n");
        kputs("Reguly znanych modemow: ");
        { char nb[12]; num_str(nb, (u64)NUSBRULES); kputs(nb); }
        kputs(" (usb-modeswitch rules)\n");
        kputs("Przelaczenie: sudo usb-modeswitch switch <vid:pid>\n");
        return 1;
    }
    if (streq(sub, "rules")) {
        kputs("usb-modeswitch: reguly (tryb CD-ROM -> tryb modemu):\n");
        for (int i = 0; i < NUSBRULES; i++) {
            kputs("  "); kputs(usb_rules[i].vid_pid);
            kputs(" -> "); kputs(usb_rules[i].target);
            kputs("  "); kputs(usb_rules[i].device);
            kputs("  ["); kputs(usb_rules[i].method); kputs("]\n");
        }
        return 1;
    }
    if (streq(sub, "switch")) {
        token(args, 1, a, sizeof(a));
        const struct usb_rule *r = 0;
        for (int i = 0; i < NUSBRULES; i++)
            if (streq(a, usb_rules[i].vid_pid)) r = &usb_rules[i];
        if (!r) {
            kputs("usb-modeswitch switch: brak reguly dla '");
            kputs(a); kputs("' (lista: usb-modeswitch rules)\n");
            return 1;
        }
        kputs("usb-modeswitch: regula "); kputs(r->vid_pid);
        kputs(" -> "); kputs(r->target);
        kputs(" ("); kputs(r->device); kputs(", ");
        kputs(r->method); kputs(")\n");
        kputs("Urzadzenie "); kputs(a);
        kputs(" nieobecne na magistrali USB - nic nie przelaczono "
              "(brak hosta USB dla modemow w kernelu, uczciwie)\n");
        security_event("usb-modeswitch: proba przelaczenia, "
                       "urzadzenie nieobecne");
        return 1;
    }
    kputs("usb-modeswitch: nieznana opcja (list|rules|switch "
          "<vid:pid>)\n");
    return 1;
}

/* ================= macchanger ===================================== */
static unsigned mac_counter;
static int parse_mac(const char *s, u8 mac[6]) {
    for (int i = 0; i < 6; i++) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            char ch = s[i * 3 + k];
            v <<= 4;
            if (ch >= '0' && ch <= '9') v |= (unsigned)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') v |= (unsigned)(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') v |= (unsigned)(ch - 'A' + 10);
            else return 0;
        }
        mac[i] = (u8)v;
        if (i < 5 && s[i * 3 + 2] != ':') return 0;
    }
    return s[17] == 0;
}
static void mac_show(void) {
    struct net_info net; drivers_net_info(&net);
    if (!net.present) {
        kputs("macchanger: brak karty sieciowej (eth0 nie istnieje)\n");
        return;
    }
    char m[24];
    kputs("Current MAC:   ");
    if (net.mac_valid) { mac_str(m, net.mac); kputs(m); }
    else kputs("(nieodczytany)");
    kputs(" ("); kputs(net.name); kputs(")\n");
    u8 perm[6];
    if (drivers_mac_permanent(perm)) {
        mac_str(m, perm);
        kputs("Permanent MAC: "); kputs(m); kputs("\n");
    }
}
static int cmd_macchanger(const char *args) {
    char sub[24], a[32];
    struct net_info net; drivers_net_info(&net);
    token(args, 0, sub, sizeof(sub));
    if (!args[0] || streq(sub, "-s") || streq(sub, "--show") ||
        streq(sub, "eth0")) {
        mac_show();
        kputs("Zmiana (sudo): macchanger -r eth0 (losowy), "
              "-m <MAC> eth0 (wlasny), -p eth0 (przywroc staly)\n");
        return 1;
    }
    if (streq(sub, "-l") || streq(sub, "--list")) {
        kputs("macchanger -l: znani producenci (OUI):\n"
              "  52:54:00 QEMU/KVM   00:0c:29 VMware\n"
              "  08:00:27 VirtualBox 00:15:5d Hyper-V\n"
              "  00:1b:21 Intel      00:e0:4c Realtek\n");
        return 1;
    }
    if (!net.present) {
        kputs("macchanger: brak karty sieciowej - nic nie zmieniono\n");
        return 1;
    }
    /* zmiana/przywracanie: bramka sudo w users.c + audyt tutaj */
    if (streq(sub, "-p") || streq(sub, "--permanent")) {
        if (drivers_set_mac(0)) {
            kputs("macchanger: przywrocono staly MAC karty\n");
            mac_show();
            security_event("macchanger: przywrocono staly MAC eth0");
        } else kputs("macchanger: staly MAC nieznany\n");
        return 1;
    }
    u8 mac[6];
    if (streq(sub, "-r") || streq(sub, "--random")) {
        u64 seed = drivers_uptime_seconds() * 2654435761u +
                   (++mac_counter) * 40503u + 0x9e3779b9u;
        for (int i = 0; i < 6; i++) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            mac[i] = (u8)(seed >> 56);
        }
        mac[0] = (u8)((mac[0] & 0xfc) | 0x02); /* lokalny, unicast */
    } else if (streq(sub, "-m") || streq(sub, "--mac")) {
        token(args, 1, a, sizeof(a));
        if (!parse_mac(a, mac)) {
            kputs("macchanger -m: zly format MAC (oczekiwane "
                  "aa:bb:cc:dd:ee:ff)\n");
            return 1;
        }
        if (mac[0] & 1) {
            kputs("macchanger -m: adres multicast/broadcast "
                  "odrzucony (pierwszy bajt musi byc parzysty)\n");
            return 1;
        }
        int zero = 1;
        for (int i = 0; i < 6; i++) if (mac[i]) zero = 0;
        if (zero) {
            kputs("macchanger -m: adres zerowy odrzucony\n");
            return 1;
        }
    } else {
        kputs("macchanger: nieznana opcja (-s|-l|-r|-m <MAC>|-p "
              "[eth0])\n");
        return 1;
    }
    char before[24], after[24];
    mac_str(before, net.mac);
    if (!drivers_set_mac(mac)) {
        kputs("macchanger: karta nie przyjmuje zmiany MAC\n");
        return 1;
    }
    mac_str(after, mac);
    kputs("macchanger: eth0 MAC "); kputs(before);
    kputs(" -> "); kputs(after); kputs("\n");
    kputs("(rejestr kernela; ifconfig/net widza nowy adres, "
          "przywroc: sudo macchanger -p eth0)\n");
    security_event("macchanger: zmieniono MAC eth0 (sudo)");
    return 1;
}

/* ================= adb ============================================ */
static int adb_server = 1;
static int cmd_adb(const char *args) {
    char sub[24], a[48];
    token(args, 0, sub, sizeof(sub));
    if (!args[0] || streq(sub, "devices")) {
        kputs("List of devices attached\n");
        kputs("(brak urzadzen Android - kernel nie ma hosta USB "
              "dla adb ani stacku TCP/IP dla adb connect)\n");
        return 1;
    }
    if (streq(sub, "version")) {
        kputs("Android Debug Bridge version 1.0.41 (ArmaniOS, "
              "wbudowany)\nVersion 35.0.2-armanios\n");
        return 1;
    }
    if (streq(sub, "start-server")) {
        adb_server = 1;
        kputs("adb: serwer uruchomiony (RAM, port 5037 lokalnie)\n");
        return 1;
    }
    if (streq(sub, "kill-server")) {
        adb_server = 0;
        kputs("adb: serwer zatrzymany\n");
        return 1;
    }
    if (!adb_server) {
        kputs("adb: serwer zatrzymany (adb start-server)\n");
        return 1;
    }
    if (streq(sub, "connect")) {
        token(args, 1, a, sizeof(a));
        kputs("adb connect "); kputs(a[0] ? a : "<host:port>");
        kputs(": niedostepne - adb po sieci nie jest wpiete w stack\n");
        return 1;
    }
    if (streq(sub, "shell") || streq(sub, "install") ||
        streq(sub, "push") || streq(sub, "pull") ||
        streq(sub, "logcat") || streq(sub, "reboot") ||
        streq(sub, "uninstall")) {
        kputs("adb "); kputs(sub);
        kputs(": error: no devices/emulators found "
              "(brak urzadzenia Android na USB)\n");
        security_event("adb: komenda bez urzadzenia Android");
        return 1;
    }
    kputs("adb: nieznana komenda (devices|version|shell|install|"
          "push|pull|logcat|reboot|connect|start-server|"
          "kill-server)\n");
    return 1;
}

int remote_handle(const char *line) {
    if (streq(line, "remmina")) return cmd_remmina("");
    if (starts(line, "remmina ")) return cmd_remmina(line + 8);
    if (streq(line, "putty")) return cmd_putty("");
    if (starts(line, "putty ")) return cmd_putty(line + 6);
    if (streq(line, "usb-modeswitch") || streq(line, "usbmodeswitch"))
        return cmd_usb_modeswitch("");
    if (starts(line, "usb-modeswitch "))
        return cmd_usb_modeswitch(line + 15);
    if (starts(line, "usbmodeswitch "))
        return cmd_usb_modeswitch(line + 14);
    if (streq(line, "macchanger")) return cmd_macchanger("");
    if (starts(line, "macchanger ")) return cmd_macchanger(line + 11);
    if (streq(line, "adb")) return cmd_adb("");
    if (starts(line, "adb ")) return cmd_adb(line + 4);
    return 0;
}
