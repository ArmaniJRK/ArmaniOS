/* Pulpit ArmaniOS (kernel 0.9) - lekki interfejs graficzny
   wzorowany na LXDE/Openbox: panel (pasek zadan) + okna, bez
   compositora i bez ciezkich bibliotek - jak LXDE na slabym
   sprzecie, tak tu wszystko rysuje sam kernel.
   - monitor zasobow PO PRAWEJ stronie pulpitu (default),
   - okno terminala jak panel terminala w Atomie (prompt,
     historia komend, kolorowanie ANSI w trybie tekstowym),
   - ikony aplikacji: Terminal, Dyski, Siec, Agenci,
     Bezpieczenstwo, Pliki, Snake (programy w /bin),
   - tryb tekstowy na serialu: wszystkie architektury,
   - framebuffer Bochs VBE 1024x768x32: x86_64 (QEMU std VGA),
     prawdziwe piksele + font 8x16.
   Narzedzia sieciowe ifconfig/ip/ping/curl/net na stacku
   TCP/IP z kernel/netstack.c (DHCP/DNS/TCP/HTTP, 3.7). */
#include "desktop.h"
#include "tools.h"
#include "arch.h"
#include "drivers.h"
#include "agents.h"
#include "vfs.h"
#include "snake.h"
#include "chess.h"
#include "security.h"
#include "font8x16.h"
#include "fs.h"
#include "browser.h"
#include "tasks.h"
#include "installer.h"
#include "input.h"
#include "atom.h"
#include "programs.h"
#include "editor.h"
#include "getit.h"
#include "remote.h"
#include "aiapps.h"
#include "protonmail.h"
#include "media.h"
#include "netstack.h"
#include "locale.h"
#include "rufus.h"
#include "logo_bitmap.h"
#include "persist.h"
#include "selinux.h"
#ifdef ARCH_X86_64
#include "wallpaper_bitmap.h"
#endif

typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned long long u64;

/* Motyw okien GUI (ROBIN 7.3): zolte tlo/pola i zielone
   paski tytulu, ramki oraz przyciski akcji. Jedna paleta dla
   wszystkich aplikacji z interfejsem, takze okien specjalnych
   (Brave/Atom/Dyski/Programy/Szachy/GIMP/VLC/GOM/Rufus/Agenci). */
#define GUI_YELLOW       0xFFF59Du
#define GUI_YELLOW_PALE  0xFFFDE7u
#define GUI_YELLOW_FIELD 0xFFF9C4u
#define GUI_YELLOW_BTN   0xFDD835u
#define GUI_GREEN        0x2E7D32u
#define GUI_GREEN_DARK   0x1B5E20u
#define GUI_GREEN_PALE   0xE8F5E9u
#define GUI_GREEN_BTN    0x43A047u
#define GUI_TEXT         0x17351Bu
#define GUI_TEXT_MUTED   0x4E6B45u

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
static void num_str(char *dst, u64 v, int base, int width) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) {
        u64 q = 0; u32 rem = 0;
        for (int i = 63; i >= 0; i--) {
            rem = (rem << 1) | (u32)((v >> i) & 1);
            if (rem >= (u32)base) { rem -= (u32)base; q |= (u64)1 << i; }
        }
        tmp[n++] = (char)(rem < 10 ? '0' + rem : 'a' + rem - 10);
        v = q;
    }
    int i = 0;
    while (width > n) { dst[i++] = base == 16 ? '0' : ' '; width--; }
    while (n) dst[i++] = tmp[--n];
    dst[i] = 0;
}

/* ---------- historia terminala (jak w Atomie: strzalki/historia) --- */
#define HIST 8
static char history[HIST][64];
static int hist_count, cmd_count;
void desktop_history_add(const char *line) {
    cmd_count++;
    scpy(history[hist_count % HIST], line, 64);
    hist_count++;
}
int desktop_command_count(void) { return cmd_count; }

/* ---------- stan sieci (interfejs zarzadzania polaczeniem) ------- */
static int net_admin_up = 1;   /* eth0 administracyjnie wlaczony */
/* Aktywne lacze internetowe dla ikony w pasku (4.2): ikona przy
   zegarze pokazuje typ polaczenia, ktore faktycznie dziala -
   LAN (Ethernet e1000/virtio-net z linkiem), Wi-Fi albo modem
   USB. Kernel nie ma stacku 802.11 ani enumeracji modemow USB,
   wiec Wi-Fi/modem nie staja sie aktywne same z wykrycia karty/
   kontrolera; do testow ikony sluzy jawna symulacja
   'net link wifi|usb|lan|off' (w pasku oznaczona *), a
   'net link auto' wraca do wykrywania. */
enum { LINK_NONE = 0, LINK_LAN = 1, LINK_WIFI = 2, LINK_USB = 3 };
static int net_link_override = -1;  /* -1=auto, inaczej LINK_* */
static int net_link_type(void) {
    if (net_link_override >= 0) return net_link_override;
    if (!net_admin_up) return LINK_NONE;
    struct net_info net; drivers_net_info(&net);
    if (net.present && net.link) return LINK_LAN;
    return LINK_NONE;
}
static const char *net_link_name(int t) {
    switch (t) {
    case LINK_LAN: return "LAN";
    case LINK_WIFI: return "Wi-Fi";
    case LINK_USB: return "Modem USB";
    default: return "brak";
    }
}
static const char *net_link_iface(int t) {
    switch (t) {
    case LINK_LAN: return "eth0";
    case LINK_WIFI: return "wlan0";
    case LINK_USB: return "usb0";
    default: return "-";
    }
}
static int taskbar_autohide = 1;  /* pasek samoukrywajacy (default) */
static int taskbar_visible = 1;   /* pokazany po 'taskbar show'/desktop */
static int start_menu_open;       /* menu aplikacji spod logo na pasku */
static int app_open;  /* 0=brak 1=dyski 2=siec 3=agenci 4=pliki 5=snake 6=bezpieczenstwo 7=brave 8=zadania 9=urzadzenia */
/* Stan okien (1.2): 0=zamkniete 1=otwarte 2=zminimalizowane do paska
   3=zmaksymalizowane. Przyciski po prawej stronie paska tytulu:
   [ _ ] MINIMALIZUJ  [ [] ] MAKSYMALIZUJ  [ X ] ZAMKNIJ. */
static int win_state[32];
static const char *app_title(int which);
static void cmd_app_window(int which);
static const char *win_state_name(int st){
    return st==1?"otwarte":st==2?"zminimalizowane do paska":
           st==3?"zmaksymalizowane":"zamkniete";
}
static int app_by_name(const char *name){
    struct {const char *n;int id;} map[]={
        {"dyski",1},{"disks",1},{"siec",2},{"net",2},{"agenci",3},
        {"agents",3},{"pliki",4},{"files",4},{"snake",5},
        {"bezpieczenstwo",6},{"security",6},{"brave",7},
        {"zadania",8},{"taskmgr",8},{"urzadzenia",9},{"devmgr",9},
        {"instalator",10},{"installer",10},{"zainstaluj",10},
        {"mc",11},{"archiwum",12},{"tar",12},{"zip",12},{"unzip",12},{"atom",13},
        {"programy",14},{"sklep",14},{"store",14},{"pip",14},
        {"nano",15},{"msedit",16},{"remmina",17},{"putty",18},
        {"dzwiek",19},{"mikser",19},{"sound",19},{"alsamixer",19},
        {"szachy",20},{"chess",20},
        {"gemini",21},{"grok",22},{"Muse",23},{"chatgpt",24},
        {"protonmail",25},{"proton",25},{"poczta",25},
        {"gimp",26},{"vlc",27},{"gom",28},{"gom-audio",28},{"gomaudio",28},
        {"zegar",29},{"clock",29},{"timezone",29},{"strefa",29},
        {"ustawienia",30},{"settings",30},{"jezyk",30},
        {"language",30},{"klawiatura",30},{"keyboard",30},
        {"rufus",31},{"armanirufus",31},
        {"terminal",0}};
    for(unsigned i=0;i<sizeof(map)/sizeof(map[0]);i++)
        if(streq(name,map[i].n))return map[i].id;
    return -1;
}

/* Pasek zadan na dole pokazuje TYLKO aktualnie uruchomione
   programy: aktywny (na wierzchu), zminimalizowane i zasloniete
   innym oknem. Ikony aplikacji nieuruchomionych zostaja na
   pulpicie, w pasku ich nie ma. */
static const char *app_short(int which) {
    switch (which) {
    case 1: return "Dyski"; case 2: return "Siec";
    case 3: return "Agenci"; case 4: return "Pliki";
    case 5: return "Snake"; case 6: return "Ochrona";
    case 7: return "Brave"; case 8: return "Zadania";
    case 9: return "Urzadzenia"; case 10: return "Instalator";
    case 11: return "MC"; case 12: return "Archiwa";
    case 13: return "Atom";
    case 14: return "Programy";
    case 15: return "nano";
    case 16: return "msedit";
    case 17: return "Remmina";
    case 18: return "PuTTY";
    case 19: return "Dzwiek";
    case 20: return "Szachy";
    case 21: return "Gemini"; case 22: return "Grok";
    case 23: return "Muse"; case 24: return "ChatGPT";
    case 25: return "Proton Mail";
    case 26: return "GIMP";
    case 27: return "VLC";
    case 28: return "GOM Audio";
    case 29: return "Zegar";
    case 30: return "Ustawienia";
    case 31: return "Rufus";
    default: return "Aplikacja";
    }
}
static int win_covered(int i) {  /* otwarte, ale zasloniete innym */
    return i != app_open && (win_state[i] == 1 || win_state[i] == 3);
}
static void promote_window(void) {
    /* po zamknieciu/minimalizacji aktywnego okna nastepne otwarte
       (wczesniej zasloniete) wychodzi na wierzch */
    if (app_open && win_state[app_open] != 2 && win_state[app_open])
        return;
    app_open = 0;
    for (int i = 1; i <= 31; i++)
        if (win_state[i] == 1 || win_state[i] == 3) app_open = i;
}


/* ---------- autorozmieszczanie ikon pulpitu (ROBIN 5.1) ----------
   Rejestr ikon aplikacji GUI (tylko aplikacje, bez narzedzi
   terminalowych): kolejnosc ikon w siatce slotow pulpitu,
   sortowanie wg nazwy/kategorii, uklad reczny (move), menu
   pulpitu i zapis ukladu na JRK (/mnt/jrk/desktop-icons.txt).
   Siatka: kolumna 1: 14 slotow co 48 px, kolumna 2: 11 slotow
   co 56 px, kolumna 3/dol: 7 slotow (GIMP..Dzwiek) - sloty nie
   wchodza pod okno terminala/monitora ani pasek zadan. */
#define DESK_ICONS 32
struct desk_icon { const char *name; int app; const char *cat; u32 bg; };
static const struct desk_icon desk_icons[DESK_ICONS] = {
    { "Terminal", 0, "System", 0x263238 },
    { "Dyski", 1, "System", 0x455A64 },
    { "Siec", 2, "Siec", 0x1565C0 },
    { "Agenci", 3, "Agenci", 0x6A1B9A },
    { "Ochrona", 6, "Bezpieczenstwo", 0x2E7D32 },
    { "Pliki", 4, "Pliki", 0xF9A825 },
    { "Snake", 5, "Gry", 0x43A047 },
    { "Brave", 7, "Internet", 0xFB542B },
    { "Zadania", 8, "System", 0x00838F },
    { "Urzadz.", 9, "System", 0x5D4037 },
    { "Instaluj", 10, "System", 0x1565C0 },
    { "MC", 11, "Pliki", 0x00695C },
    { "Archiwa", 12, "Pliki", 0x6D4C41 },
    { "Atom", 13, "Edytory", 0x40C7A0 },
    { "Programy", 14, "Programy", 0x2E7D32 },
    { "nano", 15, "Edytory", 0x37474F },
    { "msedit", 16, "Edytory", 0x1565C0 },
    { "Remmina", 17, "Siec", 0x1565C0 },
    { "PuTTY", 18, "Siec", 0x000000 },
    { "Szachy", 20, "Gry", 0x5D4037 },
    { "Gemini", 21, "AI", 0x4285F4 },
    { "Grok", 22, "AI", 0x111111 },
    { "Muse", 23, "AI", 0xD97757 },
    { "ChatGPT", 24, "AI", 0x10A37F },
    { "Proton Mail", 25, "Poczta", 0x6D4AFF },
    { "GIMP", 26, "Multimedia", 0x5D4037 },
    { "VLC", 27, "Multimedia", 0xF57C00 },
    { "GOM Audio", 28, "Multimedia", 0x1565C0 },
    { "Zegar", 29, "Ustawienia", 0x37474F },
    { "Ustawienia", 30, "Ustawienia", 0x455A64 },
    { "Rufus", 31, "Narzedzia", 0x00838F },
    { "Dzwiek", 19, "Multimedia", 0x00838F },
};
static int icon_order[DESK_ICONS];      /* slot -> ikona */
static int icon_manual_x[DESK_ICONS], icon_manual_y[DESK_ICONS];
static int icon_auto_arrange = 1;       /* autorozmieszczanie ON */
static int icon_sort_mode;              /* 0 domyslna 1 nazwa 2 kategoria */
static int icon_layout_saved;           /* 1 RAM, 2 JRK */
static int icon_saved_order[DESK_ICONS];
static int icon_saved_x[DESK_ICONS], icon_saved_y[DESK_ICONS];
static int icon_saved_auto, icon_saved_sort, icon_saved_valid;
static int icon_state_ready;
static int desktop_menu_open, desktop_menu_x, desktop_menu_y;
#ifdef ARCH_X86_64
static int draw_fb(int verbose);
static int fb_active;
#endif
static void icon_slot_pos(int slot, int *x, int *y) {
    if (slot < 14) { *x = 16; *y = 28 + slot * 48; }
    else if (slot < 25) { *x = 84; *y = 28 + (slot - 14) * 56; }
    else if (slot < 29) { *x = 152; *y = 492 + (slot - 25) * 56; }
    else if (slot == 29) { *x = 224; *y = 660; }
    else if (slot == 30) { *x = 296; *y = 660; }
    else { *x = 368; *y = 660; }
}
static void icons_ensure(void) {
    if (icon_state_ready) return;
    for (int i = 0; i < DESK_ICONS; i++) {
        icon_order[i] = i;
        icon_slot_pos(i, &icon_manual_x[i], &icon_manual_y[i]);
    }
    icon_state_ready = 1;
}
static int icon_slot_of(int icon) {
    icons_ensure();
    for (int s = 0; s < DESK_ICONS; s++)
        if (icon_order[s] == icon) return s;
    return icon;
}
static void icon_pos(int icon, int *x, int *y) {
    icons_ensure();
    if (icon_auto_arrange) icon_slot_pos(icon_slot_of(icon), x, y);
    else { *x = icon_manual_x[icon]; *y = icon_manual_y[icon]; }
}
static const char *icon_sort_name(void) {
    return icon_sort_mode == 1 ? "nazwa" :
           icon_sort_mode == 2 ? "kategoria" : "domyslna";
}
static void icons_snap_manual(void) {
    icons_ensure();
    for (int s = 0; s < DESK_ICONS; s++)
        icon_slot_pos(s, &icon_manual_x[icon_order[s]],
                      &icon_manual_y[icon_order[s]]);
}
static void icons_arrange(void) {
    icons_ensure();
    icon_auto_arrange = 1;
    icons_snap_manual();
}
static int icon_str_cmp(const char *a, const char *b) {
    for (;;) {
        int ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return ca - cb;
        if (!ca) return 0;
        a++; b++;
    }
}
static void icons_sort(int mode) {
    icons_ensure();
    icon_sort_mode = mode;
    if (mode == 0) {
        for (int i = 0; i < DESK_ICONS; i++) icon_order[i] = i;
    } else {
        for (int i = 0; i < DESK_ICONS; i++)
            for (int j = i + 1; j < DESK_ICONS; j++) {
                const struct desk_icon *a = &desk_icons[icon_order[i]];
                const struct desk_icon *b = &desk_icons[icon_order[j]];
                int c = mode == 2 ? icon_str_cmp(a->cat, b->cat) : 0;
                if (!c) c = icon_str_cmp(a->name, b->name);
                if (c > 0) {
                    int t = icon_order[i];
                    icon_order[i] = icon_order[j]; icon_order[j] = t;
                }
            }
    }
    icons_arrange();   /* sortowanie = nowa kolejnosc w siatce */
}
static void icons_reset(void) {
    icons_ensure();
    icon_sort_mode = 0;
    for (int i = 0; i < DESK_ICONS; i++) icon_order[i] = i;
    icons_arrange();
}
static int icons_save(void) {
    icons_ensure();
    char buf[1024]; buf[0] = 0;
    scat(buf, "ArmaniOS desktop icons v1\n", 1024);
    scat(buf, icon_auto_arrange ? "auto=1\n" : "auto=0\n", 1024);
    scat(buf, "sort=", 1024); scat(buf, icon_sort_name(), 1024);
    scat(buf, "\norder=", 1024);
    for (int s = 0; s < DESK_ICONS; s++) {
        char nb[12]; num_str(nb, (u64)icon_order[s], 10, 0);
        scat(buf, nb, 1024);
        if (s + 1 < DESK_ICONS) scat(buf, ",", 1024);
    }
    scat(buf, "\n", 1024);
    for (int i = 0; i < DESK_ICONS; i++) {
        char nb[12];
        scat(buf, "pos", 1024);
        num_str(nb, (u64)i, 10, 0); scat(buf, nb, 1024);
        scat(buf, "=", 1024);
        num_str(nb, (u64)icon_manual_x[i], 10, 0); scat(buf, nb, 1024);
        scat(buf, ",", 1024);
        num_str(nb, (u64)icon_manual_y[i], 10, 0); scat(buf, nb, 1024);
        scat(buf, "\n", 1024);
    }
    for (int i = 0; i < DESK_ICONS; i++) {
        icon_saved_order[i] = icon_order[i];
        icon_saved_x[i] = icon_manual_x[i];
        icon_saved_y[i] = icon_manual_y[i];
    }
    icon_saved_auto = icon_auto_arrange;
    icon_saved_sort = icon_sort_mode;
    icon_saved_valid = 1;
    int ok = fs_jrk_write("/mnt/jrk/desktop-icons.txt", buf) >= 0;
    icon_layout_saved = ok ? 2 : 1;
    return ok ? 2 : 1;
}
static const char *icon_find(const char *buf, const char *key) {
    int kl = slen(key);
    for (int i = 0; buf[i]; i++) {
        int j = 0;
        while (j < kl && buf[i + j] == key[j]) j++;
        if (j == kl) return buf + i + kl;
    }
    return 0;
}
static int icon_parse_int(const char **pp) {
    const char *p = *pp; int v = 0, any = 0;
    while (*p == ' ' || *p == '=') p++;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p++ - '0'); any = 1; }
    *pp = p;
    return any ? v : -1;
}
static int icons_load(void) {
    icons_ensure();
    char buf[1024];
    if (fs_jrk_read("/mnt/jrk/desktop-icons.txt", buf, 1024) < 0) {
        if (!icon_saved_valid) return 0;
        for (int i = 0; i < DESK_ICONS; i++) {
            icon_order[i] = icon_saved_order[i];
            icon_manual_x[i] = icon_saved_x[i];
            icon_manual_y[i] = icon_saved_y[i];
        }
        icon_auto_arrange = icon_saved_auto;
        icon_sort_mode = icon_saved_sort;
        icon_layout_saved = 1;
        return 1;
    }
    const char *p = icon_find(buf, "order=");
    if (!p) return 0;
    int order[DESK_ICONS]; int seen[DESK_ICONS];
    for (int i = 0; i < DESK_ICONS; i++) seen[i] = 0;
    for (int s = 0; s < DESK_ICONS; s++) {
        int v = icon_parse_int(&p);
        if (v < 0 || v >= DESK_ICONS || seen[v]) return 0;
        seen[v] = 1; order[s] = v;
        if (*p == ',') p++;
    }
    for (int s = 0; s < DESK_ICONS; s++) icon_order[s] = order[s];
    p = icon_find(buf, "auto=");
    icon_auto_arrange = !(p && p[0] == '0');
    p = icon_find(buf, "sort=");
    icon_sort_mode = p && starts(p, "nazwa") ? 1 :
                     p && starts(p, "kategoria") ? 2 : 0;
    for (int i = 0; i < DESK_ICONS; i++) {
        char key[12]; key[0] = 0;
        scat(key, "pos", 12);
        { char nb[12]; num_str(nb, (u64)i, 10, 0); scat(key, nb, 12); }
        scat(key, "=", 12);
        p = icon_find(buf, key);
        if (p) {
            int x = icon_parse_int(&p);
            if (*p == ',') p++;
            int y = icon_parse_int(&p);
            if (x >= 0 && x < 980 && y >= 28 && y < 700) {
                icon_manual_x[i] = x; icon_manual_y[i] = y;
            }
        }
    }
    if (icon_auto_arrange) icons_snap_manual();
    icon_layout_saved = 2;
    return 2;
}
static void icons_status(int list) {
    icons_ensure();
    kputs("Ikony pulpitu: autorozmieszczanie ");
    kputs(icon_auto_arrange ? "WLACZONE (siatka slotow)\n"
                            : "wylaczone (uklad reczny, move)\n");
    kputs("  sortowanie: "); kputs(icon_sort_name());
    kputs(", ikon: 32, siatka: kol.1 14x48px, kol.2 11x56px, "
          "kol.3/dol 7 slotow\n");
    kputs("  zapis ukladu: ");
    kputs(icon_layout_saved == 2 ? "/mnt/jrk/desktop-icons.txt (JRK)\n" :
          icon_layout_saved == 1 ? "migawka RAM (JRK niezamontowany; "
              "sudo mkfs.jrk + sudo mount /dev/ram0 /mnt/jrk)\n"
          : "jeszcze niezapisany (desktop icons save)\n");
    if (list) {
        for (int s = 0; s < DESK_ICONS; s++) {
            int icon = icon_order[s], x, y;
            icon_pos(icon, &x, &y);
            char nb[12];
            kputs("  slot "); num_str(nb, (u64)s, 10, 0); kputs(nb);
            kputs(": "); kputs(desk_icons[icon].name);
            kputs(" ["); kputs(desk_icons[icon].cat); kputs("] (");
            num_str(nb, (u64)x, 10, 0); kputs(nb); kputs(",");
            num_str(nb, (u64)y, 10, 0); kputs(nb); kputs(")\n");
        }
    }
    kputs("Komendy: desktop icons arrange [on|off]|sort "
          "nazwa|kategoria|domyslna|status|list|save|load|reset|"
          "move <aplikacja> <x> <y>; menu pulpitu: desktop menu\n");
}
static void icons_redraw(void) {
#ifdef ARCH_X86_64
    if (fb_active) draw_fb(0);
#endif
}
static int cmd_desktop_icons(const char *args) {
    icons_ensure();
    if (!args || !args[0] || streq(args, "status")) {
        icons_status(0); return 1;
    }
    if (streq(args, "list")) { icons_status(1); return 1; }
    if (streq(args, "arrange") || streq(args, "arrange on") ||
        streq(args, "auto") || streq(args, "auto on")) {
        icons_arrange();
        kputs("desktop icons: autorozmieszczanie WLACZONE - ikony "
              "ulozone w siatce slotow pulpitu\n");
        icons_status(0); icons_redraw(); return 1;
    }
    if (streq(args, "arrange off") || streq(args, "auto off")) {
        icons_snap_manual();   /* zamroz biezace pozycje */
        icon_auto_arrange = 0;
        kputs("desktop icons: autorozmieszczanie wylaczone - "
              "pozycje zamrozone (move <aplikacja> <x> <y>)\n");
        icons_redraw(); return 1;
    }
    if (streq(args, "sort") || starts(args, "sort ")) {
        const char *v = args + 4; while (*v == ' ') v++;
        if (!*v || streq(v, "nazwa") || streq(v, "name"))
            icons_sort(1);
        else if (streq(v, "kategoria") || streq(v, "category") ||
                 streq(v, "kat"))
            icons_sort(2);
        else if (streq(v, "domyslna") || streq(v, "default"))
            icons_sort(0);
        else {
            kputs("desktop icons sort: nazwa|kategoria|domyslna\n");
            return 1;
        }
        kputs("desktop icons: posortowane (");
        kputs(icon_sort_name());
        kputs(") i autorozmieszczone w siatce; pierwsze: ");
        for (int s = 0; s < 5; s++) {
            kputs(desk_icons[icon_order[s]].name);
            if (s < 4) kputs(", ");
        }
        kputs("\n");
        icons_redraw(); return 1;
    }
    if (streq(args, "save") || streq(args, "zapisz")) {
        if (icons_save() == 2)
            kputs("desktop icons: uklad zapisany do "
                  "/mnt/jrk/desktop-icons.txt (JRK, RAM live)\n");
        else
            kputs("desktop icons: uklad zapisany jako migawka RAM "
                  "(JRK niezamontowany; po sudo mkfs.jrk i sudo "
                  "mount /dev/ram0 /mnt/jrk save zapisze na JRK)\n");
        return 1;
    }
    if (streq(args, "load") || streq(args, "wczytaj")) {
        int loaded = icons_load();
        if (loaded) {
            kputs(loaded == 2 ? "desktop icons: uklad wczytany z "
                  "/mnt/jrk/desktop-icons.txt\n"
                  : "desktop icons: uklad wczytany z migawki RAM\n");
            icons_status(0); icons_redraw();
        } else
            kputs("desktop icons: brak zapisanego ukladu "
                  "(/mnt/jrk/desktop-icons.txt)\n");
        return 1;
    }
    if (streq(args, "reset")) {
        icons_reset();
        kputs("desktop icons: uklad zresetowany do domyslnego, "
              "autorozmieszczanie wlaczone\n");
        icons_redraw(); return 1;
    }
    if (starts(args, "move ")) {
        const char *p = args + 5;
        char name[24]; int n = 0;
        while (*p && *p != ' ' && n < 23) name[n++] = *p++;
        name[n] = 0;
        int x = icon_parse_int(&p), y = icon_parse_int(&p);
        int app = app_by_name(name), icon = -1;
        for (int i = 0; i < DESK_ICONS; i++)
            if (desk_icons[i].app == app && app >= 0) icon = i;
        if (icon < 0 || x < 0 || x >= 980 || y < 28 || y >= 700) {
            kputs("desktop icons move: uzycie move <aplikacja> "
                  "<x 0-979> <y 28-699> (np. move brave 400 300)\n");
            return 1;
        }
        if (icon_auto_arrange) icons_snap_manual();
        icon_auto_arrange = 0;
        icon_manual_x[icon] = x; icon_manual_y[icon] = y;
        kputs("desktop icons: przeniesiono ");
        kputs(desk_icons[icon].name);
        kputs(" (uklad reczny, autorozmieszczanie wylaczone; "
              "arrange przywraca siatke)\n");
        icons_redraw(); return 1;
    }
    kputs("desktop icons: arrange [on|off]|sort "
          "nazwa|kategoria|domyslna|status|list|save|load|reset|"
          "move <aplikacja> <x> <y>\n");
    return 1;
}
/* Menu pulpitu (klik pustego miejsca / desktop menu). */
static const char *desktop_menu_items[5] = {
    "Autorozmiesc ikony", "Sortuj wg nazwy",
    "Sortuj wg kategorii", "Zapisz uklad ikon",
    "Resetuj uklad ikon" };
static void desktop_menu_action(int item) {
    if (item == 0) cmd_desktop_icons("arrange");
    else if (item == 1) cmd_desktop_icons("sort nazwa");
    else if (item == 2) cmd_desktop_icons("sort kategoria");
    else if (item == 3) cmd_desktop_icons("save");
    else if (item == 4) cmd_desktop_icons("reset");
}
static int cmd_desktop_menu(const char *args) {
    if (args && args[0] >= '1' && args[0] <= '5' && !args[1]) {
        desktop_menu_open = 0;
        desktop_menu_action(args[0] - '1');
        return 1;
    }
    if (args && streq(args, "close")) {
        desktop_menu_open = 0;
        kputs("menu pulpitu: zamkniete\n");
        icons_redraw(); return 1;
    }
    desktop_menu_open = 1;
    desktop_menu_x = 360; desktop_menu_y = 300;
    kputs("Menu pulpitu (klik pustego miejsca pulpitu albo "
          "desktop menu):\n");
    for (int i = 0; i < 5; i++) {
        char nb[12];
        kputs("  "); num_str(nb, (u64)(i + 1), 10, 0); kputs(nb);
        kputs(". "); kputs(desktop_menu_items[i]); kputs("\n");
    }
    { char nb[12];
      kputs("Pozycja menu: (");
      num_str(nb, (u64)desktop_menu_x, 10, 0); kputs(nb); kputs(",");
      num_str(nb, (u64)desktop_menu_y, 10, 0); kputs(nb);
      kputs(desktop_menu_open ? ") otwarte\n" : ") zamkniete\n"); }
    kputs("Klik pozycji mysza albo komendy desktop icons "
          "arrange|sort nazwa|sort kategoria|save|reset; "
          "zamkniecie: desktop menu close\n");
    icons_redraw();
    return 1;
}

static void mac_str(char *dst, const struct net_info *n) {
    dst[0] = 0;
    for (int i = 0; i < 6; i++) {
        char b[8]; num_str(b, n->mac[i], 16, 2);
        scat(dst, b, 24);
        if (i < 5) scat(dst, ":", 24);
    }
}


/* ---------- NTP: serwer UMK w Toruniu (domyslny) ------------------
   ntp.zegar.umk.pl - stratum 1, Polski Optyczny Zegar Atomowy,
   Instytut Fizyki UMK / Krajowe Laboratorium FAMO (zrodlo:
   pl.wikipedia.org/wiki/Serwer_czasu). Alias: zegar.umk.pl.
   Synchronizacja przez UDP/123 na stacku TCP/IP (3.7). */
#define NTP_SERVER "ntp.zegar.umk.pl"
#define NTP_ALIAS  "zegar.umk.pl"
static void cmd_ntp(const char *args) {
    if (args && streq(args, "sync")) {
        unsigned epoch = netstack_ntp(NTP_SERVER);
        if (epoch) {
            char nb[16]; num_str(nb, epoch, 10, 0);
            drivers_set_utc_epoch(epoch);
            char loc[32], utc[32];
            drivers_format_epoch(loc, 32, epoch, 1);
            drivers_format_epoch(utc, 32, epoch, 0);
            kputs("ntp sync: czas z " NTP_SERVER " epoch=");
            kputs(nb); kputs(" (UDP/123), zegar ustawiony (RAM)\n");
            kputs("ntp sync: UTC "); kputs(utc); kputs("\n");
            kputs("ntp sync: czas lokalny "); kputs(loc); kputs(" ");
            kputs(drivers_timezone_abbr()); kputs(" (");
            kputs(drivers_timezone_name());
            kputs(") - pasek i date pokazuja te strefe\n");
        } else kputs("ntp sync: brak odpowiedzi " NTP_SERVER
                     " (DNS/UDP timeout)\n");
        return;
    }
    kputs("ntp: serwer domyslny " NTP_SERVER " (alias " NTP_ALIAS ")\n");
    kputs("     Uniwersytet Mikolaja Kopernika w Toruniu, stratum 1,\n");
    kputs("     Polski Optyczny Zegar Atomowy (Instytut Fizyki UMK / "
          "KL FAMO)\n");
    kputs("     port 123/udp; synchronizacja: ntp sync\n");
    char dt[32];
    if (drivers_datetime_str(dt, 32)) {
        kputs("     czas lokalny: "); kputs(dt); kputs(" ");
        kputs(drivers_timezone_abbr()); kputs(" (");
        kputs(drivers_timezone_name());
        kputs("); RTC/NTP w UTC, strefa: clock gui\n");
    }
}


/* ---------- ustawienia zegara: strefa czasowa (4.7) --------------
   GUI Zegar (ikona na pulpicie, klik daty/czasu w pasku, menu
   logo) + komendy clock/timezone/timedatectl. Domyslnie
   Europe/Warsaw; lista stref z biezacym przesunieciem i DST;
   zmiana systemowa przez sudo (agenci: tylko odczyt).
   Pasek, date i ntp sync pokazuja czas lokalny tej strefy,
   RTC/NTP trzymaja UTC. */
static void tz_offset_str(char *dst, int max, int minutes) {
    dst[0] = 0;
    scat(dst, "UTC", max);
    scat(dst, minutes < 0 ? "-" : "+", max);
    int a = minutes < 0 ? -minutes : minutes;
    char nb[12];
    num_str(nb, (u64)(a / 60), 10, 0); scat(dst, nb, max);
    if (a % 60) {
        scat(dst, ":", max);
        num_str(nb, (u64)(a % 60), 10, 2); scat(dst, nb, max);
    }
}
static int clock_gui_lines(char lines[][72], int max) {
    int n = 0;
    unsigned epoch = 0;
    int have = drivers_utc_epoch(&epoch);
    char loc[32], utc[32], off[16];
    if (have) {
        drivers_format_epoch(loc, 32, epoch, 1);
        drivers_format_epoch(utc, 32, epoch, 0);
    } else { scpy(loc, "RTC niedostepny", 32); scpy(utc, "-", 32); }
    tz_offset_str(off, 16, drivers_timezone_offset_minutes());
    scpy(lines[n++], "Ustawienia zegara - strefa czasowa", 72);
    scpy(lines[n], "Czas lokalny: ", 72); scat(lines[n], loc, 72);
    scat(lines[n], " ", 72); scat(lines[n], drivers_timezone_abbr(), 72);
    scat(lines[n], "  Strefa: ", 72);
    scat(lines[n], drivers_timezone_name(), 72);
    scat(lines[n], " (", 72); scat(lines[n], off, 72);
    scat(lines[n], drivers_timezone_is_dst() ? ", DST)" : ")", 72);
    n++;
    scpy(lines[n], "UTC (RTC/NTP): ", 72); scat(lines[n], utc, 72); n++;
    scpy(lines[n++], "Wybierz strefe (klik wiersza albo komenda):", 72);
    for (int i = 0; i < drivers_timezone_count() && n < max - 1; i++) {
        char zo[16];
        tz_offset_str(zo, 16, drivers_timezone_offset_at(i));
        scpy(lines[n], streq(drivers_timezone_name_at(i),
              drivers_timezone_name()) ? "> " : "  ", 72);
        scat(lines[n], drivers_timezone_name_at(i), 72);
        scat(lines[n], "  ", 72); scat(lines[n], zo, 72);
        scat(lines[n], " ", 72);
        scat(lines[n], drivers_timezone_abbr_at(i), 72);
        n++;
    }
    scpy(lines[n++], "Zmiana: sudo timezone set <strefa>; NTP: ntp sync (UTC->lokalny)", 72);
    return n;
}
static void cmd_clock_status(void) {
    unsigned epoch = 0;
    char loc[32], utc[32], off[16];
    tz_offset_str(off, 16, drivers_timezone_offset_minutes());
    kputs("clock: strefa czasowa "); kputs(drivers_timezone_name());
    kputs(" ("); kputs(off); kputs(" ");
    kputs(drivers_timezone_abbr());
    kputs(drivers_timezone_is_dst() ? ", czas letni DST" : "");
    kputs(")\n");
    if (drivers_utc_epoch(&epoch)) {
        drivers_format_epoch(loc, 32, epoch, 1);
        drivers_format_epoch(utc, 32, epoch, 0);
        kputs("clock: czas lokalny "); kputs(loc); kputs(" ");
        kputs(drivers_timezone_abbr()); kputs("\n");
        kputs("clock: UTC "); kputs(utc);
        kputs(" (RTC/NTP w UTC)\n");
    } else kputs("clock: RTC niedostepny\n");
    kputs("clock: lista stref: timezone list; GUI: clock gui; "
          "zmiana: sudo timezone set <strefa>\n");
}
static void cmd_timezone_list(void) {
    kputs("Strefy czasowe (biezace przesuniecie z DST, > = wybrana):\n");
    for (int i = 0; i < drivers_timezone_count(); i++) {
        char off[16];
        tz_offset_str(off, 16, drivers_timezone_offset_at(i));
        kputs(streq(drivers_timezone_name_at(i),
              drivers_timezone_name()) ? "> " : "  ");
        kputs(drivers_timezone_name_at(i)); kputs("  ");
        kputs(off); kputs(" ");
        kputs(drivers_timezone_abbr_at(i)); kputs("\n");
    }
    kputs("Zmiana: sudo timezone set <strefa>\n");
}
static void cmd_clock(const char *args) {
    if (!args || !args[0] || streq(args, "status")) {
        cmd_clock_status(); return;
    }
    if (streq(args, "gui") || streq(args, "settings") ||
        streq(args, "ustawienia")) { cmd_app_window(29); return; }
    if (streq(args, "list") || streq(args, "list-timezones")) {
        cmd_timezone_list(); return;
    }
    const char *zone = 0;
    if (starts(args, "set ")) zone = args + 4;
    else if (starts(args, "set-timezone ")) zone = args + 13;
    else if (starts(args, "timezone ")) zone = args + 9;
    else zone = args;
    while (*zone == ' ') zone++;
    if (drivers_timezone_set(zone)) {
        kputs("clock: strefa czasowa ustawiona na ");
        kputs(drivers_timezone_name()); kputs(" (");
        char off[16];
        tz_offset_str(off, 16, drivers_timezone_offset_minutes());
        kputs(off); kputs(" "); kputs(drivers_timezone_abbr());
        kputs("); pasek i date pokazuja nowy czas lokalny\n");
        persist_save();
        cmd_clock_status();
    } else {
        kputs("clock: nieznana strefa '"); kputs(zone);
        kputs("' (lista: timezone list)\n");
    }
}


/* ---------- ustawienia: jezyk PL/EN i klawiatura (4.8) ----------
   GUI Ustawienia (ikona na pulpicie, menu logo, klik [PL] w
   pasku) + komendy language/jezyk, keyboard/klawiatura.
   Jezyki: polski (domyslny) i angielski, takze przy instalacji.
   Rodzaje ukladu klawiatury sa takie same dla obu jezykow:
   pl / pl-qwertz / en-us / en-gb do wyboru niezaleznie od
   jezyka. Zmiana systemowa przez sudo (agenci: tylko odczyt),
   pasek pokazuje uklad, PS/2 mapuje klawisze wg ukladu. */
static int settings_gui_lines(char lines[][72], int max) {
    int n = 0;
    scpy(lines[n++], "Ustawienia - jezyk i uklad klawiatury", 72);
    scpy(lines[n], "Jezyk systemu: ", 72);
    scat(lines[n], locale_language_name(), 72);
    scat(lines[n], " (", 72); scat(lines[n], locale_language_code(), 72);
    scat(lines[n], ", ", 72); scat(lines[n], locale_language_locale(), 72);
    scat(lines[n], ")", 72); n++;
    scpy(lines[n++], "Wybierz jezyk (klik wiersza albo komenda):", 72);
    for (int i = 0; i < locale_language_count() && n < max - 1; i++) {
        scpy(lines[n], streq(locale_language_code_at(i),
              locale_language_code()) ? "> " : "  ", 72);
        scat(lines[n], locale_language_code_at(i), 72);
        scat(lines[n], " - ", 72);
        scat(lines[n], locale_language_name_at(i), 72);
        n++;
    }
    scpy(lines[n], "Uklad klawiatury: ", 72);
    scat(lines[n], locale_keyboard_name(), 72);
    scat(lines[n], " [", 72); scat(lines[n], locale_keyboard_short(), 72);
    scat(lines[n], "]", 72); n++;
    scpy(lines[n++], "Te same uklady dla jezyka pl i en (klik/komenda):", 72);
    for (int i = 0; i < locale_keyboard_count() && n < max - 1; i++) {
        scpy(lines[n], streq(locale_keyboard_code_at(i),
              locale_keyboard_code()) ? "> " : "  ", 72);
        scat(lines[n], locale_keyboard_code_at(i), 72);
        scat(lines[n], " - ", 72);
        scat(lines[n], locale_keyboard_name_at(i), 72);
        n++;
    }
    scpy(lines[n++], "Zmiana: sudo language set pl|en; sudo keyboard set <uklad>", 72);
    scpy(lines[n++], "Przy instalacji: installer lang pl|en, installer keyboard <uklad>", 72);
    scpy(lines[n++], "Pasek pokazuje uklad [PL]/[EN-US]; wybor zyje w RAM (live)", 72);
    return n;
}
static void cmd_language_status(void) {
    kputs("language: jezyk systemu "); kputs(locale_language_name());
    kputs(" ("); kputs(locale_language_code()); kputs(", ");
    kputs(locale_language_locale()); kputs(")\n");
    kputs("language: uklad klawiatury "); kputs(locale_keyboard_name());
    kputs(" ["); kputs(locale_keyboard_short()); kputs("]\n");
    kputs("language: lista: language list; GUI: ustawienia gui; "
          "zmiana: sudo language set pl|en\n");
}
static void cmd_language(const char *args) {
    if (!args || !args[0] || streq(args, "status")) {
        cmd_language_status(); return;
    }
    if (streq(args, "gui") || streq(args, "settings") ||
        streq(args, "ustawienia")) { cmd_app_window(30); return; }
    if (streq(args, "list")) {
        kputs("Jezyki systemu (> = wybrany):\n");
        for (int i = 0; i < locale_language_count(); i++) {
            kputs(streq(locale_language_code_at(i),
                  locale_language_code()) ? "> " : "  ");
            kputs(locale_language_code_at(i)); kputs(" - ");
            kputs(locale_language_name_at(i)); kputs("\n");
        }
        kputs("Zmiana: sudo language set pl|en\n");
        return;
    }
    const char *code = starts(args, "set ") ? args + 4 : args;
    while (*code == ' ') code++;
    if (locale_language_set(code)) {
        kputs("language: jezyk systemu ustawiony na ");
        kputs(locale_language_name()); kputs(" (");
        kputs(locale_language_code()); kputs(", ");
        kputs(locale_language_locale());
        kputs("); uklad klawiatury bez zmian [");
        kputs(locale_keyboard_short());
        kputs("] - te same uklady dla pl i en\n");
        persist_save();
        cmd_language_status();
    } else {
        kputs("language: nieznany jezyk '"); kputs(code);
        kputs("' (dostepne: pl|en, lista: language list)\n");
    }
}
static void cmd_keyboard_status(void) {
    kputs("keyboard: uklad klawiatury "); kputs(locale_keyboard_name());
    kputs(" ("); kputs(locale_keyboard_code()); kputs(") [");
    kputs(locale_keyboard_short()); kputs("] w pasku\n");
    kputs("keyboard: jezyk systemu "); kputs(locale_language_name());
    kputs(" ("); kputs(locale_language_code());
    kputs("); te same uklady dla pl i en\n");
    kputs("keyboard: lista: keyboard list; GUI: ustawienia gui; "
          "zmiana: sudo keyboard set <uklad>\n");
}
static void cmd_keyboard(const char *args) {
    if (!args || !args[0] || streq(args, "status")) {
        cmd_keyboard_status(); return;
    }
    if (streq(args, "gui") || streq(args, "settings") ||
        streq(args, "ustawienia")) { cmd_app_window(30); return; }
    if (streq(args, "list")) {
        kputs("Uklady klawiatury (te same dla jezyka pl i en, "
              "> = wybrany):\n");
        for (int i = 0; i < locale_keyboard_count(); i++) {
            kputs(streq(locale_keyboard_code_at(i),
                  locale_keyboard_code()) ? "> " : "  ");
            kputs(locale_keyboard_code_at(i)); kputs(" - ");
            kputs(locale_keyboard_name_at(i)); kputs("\n");
        }
        kputs("Zmiana: sudo keyboard set pl|pl-qwertz|en-us|en-gb\n");
        return;
    }
    const char *code = starts(args, "set ") ? args + 4 : args;
    while (*code == ' ') code++;
    if (locale_keyboard_set(code)) {
        kputs("keyboard: uklad klawiatury ustawiony na ");
        kputs(locale_keyboard_name()); kputs(" (");
        kputs(locale_keyboard_code()); kputs("); pasek pokazuje [");
        kputs(locale_keyboard_short());
        kputs("], PS/2 mapuje wg ukladu\n");
        persist_save();
        cmd_keyboard_status();
    } else {
        kputs("keyboard: nieznany uklad '"); kputs(code);
        kputs("' (dostepne: pl|pl-qwertz|en-us|en-gb, "
              "lista: keyboard list)\n");
    }
}
static void cmd_settings(const char *args) {
    if (!args || !args[0] || streq(args, "gui") ||
        streq(args, "ustawienia")) { cmd_app_window(30); return; }
    if (streq(args, "status")) {
        cmd_language_status(); cmd_keyboard_status(); return;
    }
    if (starts(args, "jezyk ")) {
        char buf[32]; buf[0] = 0; scat(buf, "set ", 32);
        scat(buf, args + 6, 32); cmd_language(buf); return;
    }
    if (starts(args, "language ")) {
        char buf[32]; buf[0] = 0; scat(buf, "set ", 32);
        scat(buf, args + 9, 32); cmd_language(buf); return;
    }
    if (starts(args, "keyboard ")) {
        char buf[40]; buf[0] = 0; scat(buf, "set ", 40);
        scat(buf, args + 9, 40); cmd_keyboard(buf); return;
    }
    if (starts(args, "klawiatura ")) {
        char buf[40]; buf[0] = 0; scat(buf, "set ", 40);
        scat(buf, args + 11, 40); cmd_keyboard(buf); return;
    }
    kputs("ustawienia: gui | status | jezyk pl|en | "
          "keyboard pl|pl-qwertz|en-us|en-gb\n");
}

/* ---------- pasek: dzwiek + ikona sieci + [LAN] + [PL] + data -- */
/* Kolejnosc po prawej stronie paska (4.6/4.8): ikona glosnika +
   [Dzwiek: ..%], ikona aktywnego lacza, nazwa polaczenia
   [LAN]/[Wi-Fi]/[Modem USB], uklad klawiatury [PL]/[EN-US]
   (klik: Ustawienia), na koncu data i czas. Czesci osobno,
   zeby ikone sieci narysowac miedzy [Dzwiek] a [LAN]. */
static void taskbar_parts(char *snd_part, char *link_part,
                          char *kbd_part, char *dt_part) {
    struct net_info net; drivers_net_info(&net);
    struct sound_info snd; drivers_sound_info(&snd);
    snd_part[0] = 0; link_part[0] = 0; kbd_part[0] = 0; dt_part[0] = 0;
    scat(snd_part, snd.muted ? "[Dzwiek: mute]" : "[Dzwiek: ", 32);
    if (!snd.muted) {
        char vb[12]; num_str(vb, (u64)snd.volume, 10, 0);
        scat(snd_part, vb, 32); scat(snd_part, "%]", 32);
    }
    { int lt = net_link_type();
      if (lt != LINK_NONE) {
          scat(link_part, "[", 32);
          scat(link_part, net_link_name(lt), 32);
          if (net_link_override >= 0) scat(link_part, "*", 32);
          scat(link_part, "]", 32);
      } else {
          scat(link_part, "[Siec: ", 32);
          scat(link_part, net_link_override == LINK_NONE ? "brak" :
                    !net.present ? "brak" :
                    !net_admin_up ? "DOWN" : "link DOWN", 32);
          scat(link_part, "]", 32);
      } }
    scat(kbd_part, "[", 32);
    scat(kbd_part, locale_keyboard_short(), 32);
    scat(kbd_part, "]", 32);
    if (!drivers_datetime_str(dt_part, 32))
        scpy(dt_part, "RTC niedostepny", 32);
}
static void taskbar_right(char *dst, int max) {
    char snd_part[32], link_part[32], kbd_part[32], dt_part[32];
    taskbar_parts(snd_part, link_part, kbd_part, dt_part);
    dst[0] = 0;
    scat(dst, snd_part, max); scat(dst, " ", max);
    scat(dst, link_part, max); scat(dst, " ", max);
    scat(dst, kbd_part, max); scat(dst, "  ", max);
    scat(dst, dt_part, max);
}
/* Pozycje X prawej strony paska graficznego (framebuffer):
   glosnik, [Dzwiek], ikona sieci, [LAN], [PL], data/czas. */
static void __attribute__((unused)) taskbar_layout(
                           int *spk_x, int *snd_x, int *net_x,
                           int *link_x, int *kbd_x, int *dt_x,
                           char *snd_part, char *link_part,
                           char *kbd_part, char *dt_part) {
    taskbar_parts(snd_part, link_part, kbd_part, dt_part);
    *dt_x = 1024 - 10 - 8 * slen(dt_part);   /* FB_W, zdefiniowane nizej */
    *kbd_x = *dt_x - 16 - 8 * slen(kbd_part);
    *link_x = *kbd_x - 8 - 8 * slen(link_part);
    *net_x = *link_x - 36;          /* ikona lacza 28 px + odstep */
    *snd_x = *net_x - 8 - 8 * slen(snd_part);
    *spk_x = *snd_x - 34;           /* ikona glosnika + odstep */
}
static void print_taskbar_text(void) {
    if (!taskbar_visible) {
        kputs("\033[1;37;42m-- pasek ukryty (auto-hide) - "
              "'taskbar show' pokazuje --\033[0m\n");
        return;
    }
    char tb[96]; taskbar_right(tb, 96);
    /* tylko uruchomione: aktywny wyrozniony, zminimalizowany :min,
       zasloniety innym oknem :zasloniete; brak uruchomionych =
       pasek pusty poza ikona sieci i zegarem po prawej */
    if (start_menu_open) {
        kputs("\033[1;37;40m Menu ArmaniOS (logo): [Terminal] [Dyski] "
              "[Siec] [Agenci] [Ochrona] [Pliki] [Snake] [Szachy] [Brave] "
              "[Zadania] [Urzadzenia] [Zainstaluj] [MC] [Archiwa] "
              "[Atom] [Programy] [nano] [msedit] [Remmina] [PuTTY] [Dzwiek] [Gemini] [Grok] [Muse] [ChatGPT] [Proton Mail] [GIMP] [VLC] [GOM Audio] [Zegar] [Ustawienia] [Rufus] \033[0m\n");
    }
    /* logo ArmaniOS zamiast przycisku START (lewy koniec paska) */
    kputs("\033[1;37;40m [logo ArmaniOS] \033[1;37;42m ");
    for (int i = 1; i <= 31; i++) if (win_state[i]) {
        if (i == app_open && win_state[i] != 2)
            kputs("\033[1;30;47m[>");
        else
            kputs("[");
        kputs(app_short(i));
        if (win_state[i] == 2) kputs(":min");
        else if (win_covered(i)) kputs(":zasloniete");
        else if (win_state[i] == 3) kputs(":max");
        if (i == app_open && win_state[i] != 2)
            kputs("<]\033[1;37;42m ");
        else
            kputs("] ");
    }
    kputs(tb);
    kputs(" \033[0m\n");
    if (taskbar_autohide)
        kputs("(pasek samoukrywajacy: po 'desktop' chowa sie; "
              "'taskbar show|hide|auto on|auto off')\n");
}

/* ---------- dyski: testdisk / gparted (tylko odczyt) -------------- */
static unsigned rd32(const unsigned char *p) {
    return (unsigned)p[0] | ((unsigned)p[1] << 8) |
           ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}
static const char *part_type_name(unsigned t) {
    switch (t) {
    case 0x83: return "Linux";
    case 0x82: return "Linux swap";
    case 0x0B: case 0x0C: return "FAT32";
    case 0x0E: return "FAT16";
    case 0x07: return "NTFS/exFAT";
    case 0xEF: return "EFI System (ESP)";
    case 0xEE: return "GPT protective";
    case 0x05: case 0x0F: return "extended";
    default: return "inny";
    }
}
static void disk_lines(char lines[][72], int *count) {
    int i = 0; char nb[24];
    struct disk_info d; drivers_disk_info(&d);
    if (!d.present) {
        scpy(lines[i++], "Brak dysku (ATA/virtio-blk niewykryty)", 72);
        *count = i; return;
    }
    scpy(lines[i], "Dysk: ", 72); scat(lines[i], d.model, 72); i++;
    scpy(lines[i], "Typ: ", 72); scat(lines[i], d.kind, 72);
    scat(lines[i], ", rozmiar: ", 72);
    num_str(nb, d.sectors >> 11, 10, 0); scat(lines[i], nb, 72);
    scat(lines[i], " MiB (", 72);
    num_str(nb, d.sectors, 10, 0); scat(lines[i], nb, 72);
    scat(lines[i], " sektorow)", 72); i++;
    if (!d.readable) {
        scpy(lines[i++], "Odczyt sektorow niedostepny (virtio-blk: "
                         "brak kolejek) - partycji nie odczytano", 72);
        *count = i; return;
    }
    static unsigned char sec[512];
    if (!drivers_disk_read_sector(0, sec)) {
        scpy(lines[i++], "Blad odczytu sektora 0 (ATA PIO)", 72);
        *count = i; return;
    }
    scpy(lines[i], "Sektor 0: sygnatura 0x", 72);
    num_str(nb, sec[511], 16, 2); scat(lines[i], nb, 72);
    num_str(nb, sec[510], 16, 2); scat(lines[i], nb, 72);
    scat(lines[i], sec[510] == 0x55 && sec[511] == 0xAA
         ? " (MBR OK)" : " (brak sygnatury MBR)", 72); i++;
    int gpt = 0;
    for (int p = 0; p < 4; p++) {
        const unsigned char *e = sec + 446 + p * 16;
        unsigned type = e[4], start = rd32(e + 8), size = rd32(e + 12);
        if (!type || !size) continue;
        if (type == 0xEE) gpt = 1;
        scpy(lines[i], "  p", 72);
        num_str(nb, (u64)(p + 1), 10, 0); scat(lines[i], nb, 72);
        scat(lines[i], ": 0x", 72);
        num_str(nb, type, 16, 2); scat(lines[i], nb, 72);
        scat(lines[i], " ", 72);
        scat(lines[i], part_type_name(type), 72);
        scat(lines[i], ", LBA ", 72);
        num_str(nb, start, 10, 0); scat(lines[i], nb, 72);
        scat(lines[i], ", ", 72);
        num_str(nb, size >> 11, 10, 0); scat(lines[i], nb, 72);
        scat(lines[i], " MiB", 72);
        if (e[0] == 0x80) scat(lines[i], " [boot]", 72);
        { const char *fs = type == 0xEE ? 0 : fs_detect_at(start);
          scat(lines[i], " FS=", 72);
          scat(lines[i], fs ? fs : "nieznany", 72); }
        i++;
    }
    if (gpt && drivers_disk_read_sector(1, sec)) {
        int sig = sec[0]=='E' && sec[1]=='F' && sec[2]=='I' &&
                  sec[3]==' ' && sec[4]=='P' && sec[5]=='A' &&
                  sec[6]=='R' && sec[7]=='T';
        scpy(lines[i++], sig ? "GPT: naglowek 'EFI PART' OK (LBA1)"
                             : "GPT: brak naglowka EFI PART", 72);
        if (sig && drivers_disk_read_sector(2, sec)) {
            for (int p = 0; p < 4; p++) {
                const unsigned char *e = sec + p * 128;
                int empty = 1;
                for (int k = 0; k < 16; k++) if (e[k]) empty = 0;
                if (empty) continue;
                unsigned first = rd32(e + 32), last = rd32(e + 40);
                scpy(lines[i], "  GPT partycja ", 72);
                num_str(nb, (u64)(p + 1), 10, 0); scat(lines[i], nb, 72);
                scat(lines[i], ": LBA ", 72);
                num_str(nb, first, 10, 0); scat(lines[i], nb, 72);
                scat(lines[i], "-", 72);
                num_str(nb, last, 10, 0); scat(lines[i], nb, 72);
                scat(lines[i], ", ", 72);
                num_str(nb, (last >= first ? last - first + 1 : 0) >> 11,
                        10, 0);
                scat(lines[i], nb, 72); scat(lines[i], " MiB", 72);
                i++;
            }
        }
    }
    *count = i;
}
static void print_lines(char lines[][72], int n) {
    for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
}
static void cmd_testdisk(void) {
    kputs("testdisk (wbudowana biblioteka ArmaniOS, tylko odczyt)\n");
    char lines[14][72]; int n;
    disk_lines(lines, &n);
    print_lines(lines, n);
    struct disk_info d; drivers_disk_info(&d);
    if (d.present && d.readable) {
        static unsigned char sec[512];
        kputs("Analiza sygnatur:\n");
        if (drivers_disk_read_sector(0, sec))
            kputs(sec[510] == 0x55 && sec[511] == 0xAA
                  ? "  MBR/bootloader: wykryty (HOOD stage1)\n"
                  : "  MBR: brak sygnatury\n");
        /* FAT boot sector partycji ESP zwykle pod LBA partycji;
           ISO9660: 'CD001' w sektorze 64 (2048*16/512) */
        if (drivers_disk_read_sector(64, sec) &&
            sec[1]=='C' && sec[2]=='D' && sec[3]=='0' &&
            sec[4]=='0' && sec[5]=='1')
            kputs("  ISO9660: wykryty (obraz CD)\n");
        kputs("Odzyskiwanie: raport gotowy; zapis/naprawa tablicy "
              "ZABLOKOWANE (tryb tylko-odczyt, obraz live chroniony)\n");
    }
}
static void cmd_gparted(const char *args) {
    if (args && (streq(args, "format") || streq(args, "delete") ||
                 streq(args, "usun") || starts(args, "format ") ||
                 starts(args, "delete "))) {
        kputs("gparted: operacja destrukcyjna ZABLOKOWANA "
              "(symulacja: nic nie zmieniono, obraz live chroniony)\n");
        return;
    }
    kputs("gparted (tekstowy, tylko odczyt; GUI: 'disks')\n");
    char lines[14][72]; int n;
    disk_lines(lines, &n);
    print_lines(lines, n);
    kputs("Operacje format/usun: zablokowane (symulacja)\n");
}

/* ---------- aplikacja GUI: zarzadzanie polaczeniem ---------------- */
static void net_lines(char lines[][72], int *count) {
    int i = 0;
    struct net_info net; drivers_net_info(&net);
    scpy(lines[i++], "Polaczenie sieciowe", 72);
    if (!net.present) {
        scpy(lines[i++], "eth0: brak karty sieciowej", 72);
    } else {
        scpy(lines[i], "eth0: ", 72); scat(lines[i], net.name, 72); i++;
        scpy(lines[i], "MAC: ", 72);
        if (net.mac_valid) { char m[24]; mac_str(m, &net);
                             scat(lines[i], m, 72); }
        else scat(lines[i], "(nieodczytany)", 72);
        i++;
        scpy(lines[i], "Link: ", 72);
        scat(lines[i], !net_admin_up ? "DOWN (admin, wlacz: net up)" :
                       net.link ? "UP" : "DOWN", 72); i++;
        scpy(lines[i], "IP: ", 72);
        { char ab[24]; netstack_addr_str(ab, 24); scat(lines[i], ab, 72); }
        scat(lines[i], " (stack TCP/IP, DHCP)", 72); i++;
    }
    { int lt = net_link_type();
      scpy(lines[i], "Aktywne lacze: ", 72);
      scat(lines[i], net_link_name(lt), 72);
      scat(lines[i], " (", 72); scat(lines[i], net_link_iface(lt), 72);
      scat(lines[i], net_link_override >= 0 ? ", symulacja*)" : ")", 72);
      i++;
      scpy(lines[i++], "Ikona w pasku miedzy [Dzwiek] a [LAN] = typ lacza "
                       "(klik: Siec)", 72); }
    scpy(lines[i], "NTP: ", 72); scat(lines[i], NTP_SERVER, 72);
    scat(lines[i], " (UMK Torun)", 72); i++;
    scpy(lines[i], "Transport: ", 72); scat(lines[i], net_transport_name(), 72); scat(lines[i], " (net transport http|https|tor)", 72); i++;
    scpy(lines[i++], "Przyciski: [net up] [net down] [net dhcp] "
                     "[ntp sync]", 72);
    *count = i;
}
static const char *app_title(int which) {
    switch (which) {
    case 1: return "Zarzadzanie dyskami (Acronis Disk Director)";
    case 2: return "Zarzadzanie polaczeniem (GUI)";
    case 3: return "Agenci AI (GUI)";
    case 4: return "Pliki - menedzer plikow (GUI)";
    case 5: return "Snake (gra)";
    case 6: return "Bezpieczenstwo (GUI)";
    case 7: return "Brave (przegladarka GUI)";
    case 8: return "Menedzer zadan (procesow)";
    case 9: return "Menedzer urzadzen";
    case 10: return "Zainstaluj ArmaniOS (instalator GUI)";
    case 11: return "Midnight Commander (GUI)";
    case 12: return "Menedzer archiwow (GUI)";
    case 13: return "Atom (edytor/terminal)";
    case 14: return "Programy (getit + python-pip)";
    case 15: return "nano (edytor tekstu)";
    case 16: return "msedit (edytor tekstu)";
    case 17: return "Remmina (zdalny pulpit GUI)";
    case 18: return "PuTTY (SSH/telnet/serial)";
    case 19: return "Sterowanie dzwiekiem (mikser)";
    case 20: return "Szachy (GUI)";
    case 21: return "Google Gemini (GUI)";
    case 22: return "Grok (GUI)";
    case 23: return "Muse (GUI)";
    case 24: return "ChatGPT (GUI)";
    case 25: return "Proton Mail (GUI)";
    case 26: return "GIMP (edytor grafiki GUI)";
    case 27: return "VLC (odtwarzacz wideo GUI)";
    case 28: return "GOM Audio (odtwarzacz audio GUI)";
    case 29: return "Ustawienia zegara (strefa czasowa)";
    case 30: return "Ustawienia (jezyk i klawiatura)";
    case 31: return "Rufus (bootowalny nosnik USB)";
    default: return "Aplikacja";
    }
}

/* ---------- wspolne kontrolki GUI wszystkich programow (5.7) -----
   Jak panel Agentow (5.6), kazdy program GUI ma pasek kontrolek
   na dole okna: pole wyboru jako rozwijane menu (dropdown),
   przyciski + (dodaj/wlacz/nastepny), - (usun/wylacz/poprzedni)
   i Wykonaj (zastosuj wybrana wartosc), klik mysza oraz
   komendy odpowiedniki:
     gui dropdown|choose <wartosc>|plus|minus|action|status
     <aplikacja> gui dropdown|choose <wartosc>|plus|minus|action|status
   Wybor i przyciski wykonuja prawdziwe komendy programu
   (szablon %s = wybrana wartosc), mutacje ida przez sudo tam,
   gdzie program tego wymaga. Agenci (3) maja wlasny, bogatszy
   panel z 5.6 i nie uzywaja tego paska. */
struct gui_opt { const char *value; const char *cmd; };
struct gui_ctl {
    const char *field;
    const char *plus_label;  const char *plus_cmd;
    const char *minus_label; const char *minus_cmd;
    int nopts; const struct gui_opt *opts;
};
#define GO(v,c) { v, c }
static const struct gui_opt o_disks[] = {
    GO("sda","disks select sda"), GO("sdb","disks select sdb"),
    GO("ram0","disks select ram0") };
static const struct gui_opt o_net[] = {
    GO("auto","net link auto"), GO("lan","net link lan"),
    GO("wifi","net link wifi"), GO("usb","net link usb"),
    GO("off","net link off") };
static const struct gui_opt o_files[] = {
    GO("/home/armani","ls /home/armani"), GO("/mnt/jrk","ls /mnt/jrk"),
    GO("/bin","ls /bin"), GO("/etc","ls /etc") };
static const struct gui_opt o_snake[] = {
    GO("wolny",0), GO("normalny",0), GO("szybki",0) };
static const struct gui_opt o_security[] = {
    GO("on","sudo security auto-update on"),
    GO("off","sudo security auto-update off") };
static const struct gui_opt o_brave[] = {
    GO("home","brave home"), GO("welcome","brave brave://welcome"),
    GO("newtab","brave brave://newtab"),
    GO("settings","brave brave://settings"),
    GO("bookmarks","brave brave://bookmarks"),
    GO("history","brave brave://history"),
    GO("downloads","brave brave://downloads"),
    GO("rewards","brave brave://rewards"),
    GO("shields","brave brave://shields"),
    GO("vpn","brave brave://vpn"),
    GO("engine-test","brave brave://engine-test"),
    GO("engine","brave engine status"), GO("dom","brave dom") };
static const struct gui_opt o_tasks[] = {
    GO("snake","taskmgr select snake"), GO("brave","taskmgr select brave"),
    GO("atom","taskmgr select atom") };
static const struct gui_opt o_devices[] = {
    GO("rescan","sudo devmgr rescan"), GO("hardware","devmgr hardware") };
static const struct gui_opt o_installer[] = {
    GO("pl","installer lang pl"), GO("en","installer lang en") };
static const struct gui_opt o_mc[] = {
    GO("/bin","ls /bin"), GO("/mnt/jrk","ls /mnt/jrk") };
static const struct gui_opt o_archive[] = {
    GO("paczka.jrk","tar list paczka.jrk") };
static const struct gui_opt o_atom[] = {
    GO("README.md","atom open README.md"),
    GO("hello.sh","atom open hello.sh"),
    GO("czytaj.txt","atom open czytaj.txt") };
static const struct gui_opt o_programy[] = {
    GO("calc","getit show calc"), GO("snake","getit show snake"),
    GO("requests","pip show requests"), GO("numpy","pip show numpy") };
static const struct gui_opt o_nano[] = {
    GO("/mnt/jrk/notatka.txt",0), GO("/mnt/jrk/plik.txt",0) };
static const struct gui_opt o_remmina[] = {
    GO("rdp",0), GO("vnc",0), GO("ssh",0), GO("spice",0) };
static const struct gui_opt o_putty[] = {
    GO("ssh",0), GO("telnet",0), GO("serial",0) };
static const struct gui_opt o_sound[] = {
    GO("0","sound volume 0"), GO("25","sound volume 25"),
    GO("50","sound volume 50"), GO("70","sound volume 70"),
    GO("100","sound volume 100") };
static const struct gui_opt o_chess[] = {
    GO("nowa","szachy nowa"), GO("plansza","szachy plansza"),
    GO("partia","szachy partia") };
static const struct gui_opt o_gemini[] = { GO("status","gemini status") };
static const struct gui_opt o_grok[] = { GO("status","grok status") };
static const struct gui_opt o_claude[] = { GO("status","Muse status") };
static const struct gui_opt o_chatgpt[] = { GO("status","chatgpt status") };
static const struct gui_opt o_proton[] = {
    GO("odebrane","protonmail folder odebrane"),
    GO("wyslane","protonmail folder wyslane"),
    GO("szkice","protonmail folder szkice"),
    GO("kosz","protonmail folder kosz") };
static const struct gui_opt o_gimp[] = {
    GO("czerwony","gimp color czerwony"), GO("zielony","gimp color zielony"),
    GO("niebieski","gimp color niebieski"), GO("zolty","gimp color zolty") };
static const struct gui_opt o_vlc[] = {
    GO("50","vlc rate 50"), GO("100","vlc rate 100"),
    GO("150","vlc rate 150"), GO("200","vlc rate 200") };
static const struct gui_opt o_gom[] = {
    GO("flat","gom eq flat"), GO("rock","gom eq rock"),
    GO("pop","gom eq pop"), GO("jazz","gom eq jazz"),
    GO("bas","gom eq bas") };
static const struct gui_opt o_clock[] = {
    GO("Europe/Warsaw","sudo timezone set Europe/Warsaw"),
    GO("Europe/London","sudo timezone set Europe/London"),
    GO("America/New_York","sudo timezone set America/New_York"),
    GO("Asia/Tokyo","sudo timezone set Asia/Tokyo") };
static const struct gui_opt o_settings[] = {
    GO("pl","sudo language set pl"), GO("en","sudo language set en"),
    GO("kb-pl","sudo keyboard set pl"),
    GO("kb-en-us","sudo keyboard set en-us") };
static const struct gui_opt o_rufus[] = {
    GO("mbr","rufus scheme mbr"), GO("gpt","rufus scheme gpt"),
    GO("fat32","rufus fs fat32"), GO("ntfs","rufus fs ntfs"),
    GO("exfat","rufus fs exfat") };
#define GC(f,pl,pc,ml,mc,o) { f, pl, pc, ml, mc, \
    (int)(sizeof(o)/sizeof((o)[0])), o }
static const struct gui_ctl gui_ctls[32] = {
    {0,0,0,0,0,0,0},
    GC("Dysk","+ Partycja","sudo disks op create",
       "- Partycja","sudo disks op delete",o_disks),
    GC("Lacze","+ Wlacz","net up","- Wylacz","net down",o_net),
    {0,0,0,0,0,0,0},   /* Agenci: wlasny panel 5.6 */
    GC("Folder","+ Folder","mkdir /mnt/jrk/nowy-folder",
       "- Folder","rm /mnt/jrk/nowy-folder",o_files),
    GC("Poziom","+ Start","snake gui",
       "- Zamknij","window close snake",o_snake),
    GC("Auto-update","+ Lockdown","sudo security lockdown on",
       "- Lockdown","sudo security lockdown off",o_security),
    GC("Strona","+ Karta","brave tab new",
       "- Karta","brave tab close",o_brave),
    GC("Proces","+ Start","taskmgr start %s",
       "- Kill","sudo taskmgr kill",o_tasks),
    GC("Akcja","+ Rescan","sudo devmgr rescan",
       "- Sprzet","devmgr hardware",o_devices),
    GC("Jezyk","+ Podsumowanie","installer summary",
       "- Anuluj","window close instalator",o_installer),
    GC("Panel","+ Plik","touch /mnt/jrk/nowy.txt",
       "- Plik","rm /mnt/jrk/nowy.txt",o_mc),
    GC("Archiwum","+ Utworz","tar create paczka.jrk",
       "- Usun","rm /mnt/jrk/paczka.jrk",o_archive),
    GC("Plik","+ Terminal","atom terminal-here",
       "- Zamknij","window close atom",o_atom),
    GC("Pakiet","+ Instaluj","sudo getit install %s",
       "- Usun","sudo getit remove %s",o_programy),
    GC("Plik","+ Utworz","touch %s","- Usun","rm %s",o_nano),
    GC("Plik","+ Utworz","touch %s","- Usun","rm %s",o_nano),
    GC("Protokol","+ Polaczenie","remmina add gui-%s %s localhost",
       "- Polaczenie","remmina remove gui-%s",o_remmina),
    GC("Protokol","+ Sesja","putty add gui-%s %s localhost",
       "- Sesja","putty remove gui-%s",o_putty),
    GC("Glosnosc %","+ Dzwiek","sound unmute",
       "- Wycisz","sound mute",o_sound),
    GC("Tryb","+ Nowa","szachy nowa","- Cofnij","szachy cofnij",o_chess),
    GC("Akcja","+ Czat","gemini chat czesc",
       "- Wyloguj","gemini logout",o_gemini),
    GC("Akcja","+ Czat","grok chat czesc",
       "- Wyloguj","grok logout",o_grok),
    GC("Akcja","+ Czat","Muse chat czesc",
       "- Wyloguj","Muse logout",o_claude),
    GC("Akcja","+ Czat","chatgpt chat czesc",
       "- Wyloguj","chatgpt logout",o_chatgpt),
    GC("Folder","+ Wiadomosc",
       "protonmail compose armani@proton.me Test :: Czesc",
       "- Usun","protonmail delete 1",o_proton),
    GC("Kolor","+ Warstwa","gimp layer 1","- Cofnij","gimp undo",o_gimp),
    GC("Tempo %","+ Nastepny","vlc next",
       "- Poprzedni","vlc prev",o_vlc),
    GC("Equalizer","+ Nastepny","gom next",
       "- Poprzedni","gom prev",o_gom),
    GC("Strefa","+ Lista","clock list","- Status","clock status",o_clock),
    GC("Jezyk/klawiatura","+ PL","sudo keyboard set pl",
       "- EN-US","sudo keyboard set en-us",o_settings),
    GC("Schemat/FS","+ Obraz","rufus sample",
       "- Status","rufus status",o_rufus),
};
static int gui_sel[32] = { [19] = 3 }; /* wybrana opcja; Dzwiek: 70% jak mikser */
static int gui_open_app;       /* ktore menu jest otwarte (0=brak) */
static const struct gui_ctl *gui_ctl_of(int which) {
    if (which < 1 || which > 31 || !gui_ctls[which].field) return 0;
    return &gui_ctls[which];
}
static const char *gui_sel_value(int which) {
    const struct gui_ctl *c = gui_ctl_of(which);
    if (!c) return "-";
    int i = gui_sel[which];
    if (i < 0 || i >= c->nopts) i = 0;
    return c->opts[i].value;
}
/* Geometria okna i paska kontrolek: wspolna dla rysowania
   i klikniec myszy. Duze okna jak Brave/Atom/Agenci. */
#ifdef ARCH_X86_64
static void app_window_rect(int which, int *x, int *y, int *w, int *h) {
    int large = win_state[which] == 3 || which == 1 || which == 3 ||
        which == 7 || which == 13 || which == 14 || which == 20 ||
        which == 26 || which == 27 || which == 28 || which == 29 ||
        which == 30 || which == 31;
    *x = large ? 84 : 140; *y = large ? 36 : 110;
    *w = large ? 920 : 590; *h = large ? 660 : 340;
}
static void gui_bar_rect(int which, int *x, int *y, int *w, int *h) {
    int wx, wy, ww, wh;
    app_window_rect(which, &wx, &wy, &ww, &wh);
    *x = wx + 12; *y = wy + wh - 54; *w = ww - 24; *h = 42;
}
static void gui_field_rect(int which, int *x, int *y, int *w, int *h) {
    int bx, by, bw, bh;
    gui_bar_rect(which, &bx, &by, &bw, &bh);
    *x = bx + 8; *y = by + 4; *h = 34;
    *w = bw > 700 ? 340 : 180;
}
static void gui_plus_rect(int which, int *x, int *y, int *w, int *h) {
    int fx, fy, fw, fh;
    gui_field_rect(which, &fx, &fy, &fw, &fh);
    *x = fx + fw + (fw > 300 ? 16 : 10); *y = fy;
    *w = fw > 300 ? 160 : 118; *h = fh;
}
static void gui_minus_rect(int which, int *x, int *y, int *w, int *h) {
    int px, py, pw, ph;
    gui_plus_rect(which, &px, &py, &pw, &ph);
    *x = px + pw + (pw > 140 ? 12 : 8); *y = py; *w = pw; *h = ph;
}
static void gui_action_rect(int which, int *x, int *y, int *w, int *h) {
    int mx, my, mw, mh;
    gui_minus_rect(which, &mx, &my, &mw, &mh);
    *x = mx + mw + (mw > 140 ? 12 : 8); *y = my; *w = mw; *h = mh;
}
static void gui_menu_rect(int which, int *x, int *y, int *w, int *h) {
    const struct gui_ctl *c = gui_ctl_of(which);
    int fx, fy, fw, fh;
    gui_field_rect(which, &fx, &fy, &fw, &fh);
    *x = fx; *w = fw;
    *h = (c ? c->nopts : 0) * 26 + 4;
    *y = fy - *h - 4;
}
#endif
/* Wykonaj szablon komendy, %s zastap wybranym wartoscia. */
static void gui_run_template(int which, const char *tpl) {
    if (!tpl) {
        kputs("gui: wybor zapisany: "); kputs(gui_sel_value(which));
        kputs(" ("); kputs(app_title(which)); kputs(")\n");
        return;
    }
    char cmd[128]; int n = 0;
    const char *v = gui_sel_value(which);
    for (int i = 0; tpl[i] && n < 126; i++) {
        if (tpl[i] == '%' && tpl[i + 1] == 's') {
            for (int j = 0; v[j] && n < 126; j++) cmd[n++] = v[j];
            i++;
        } else cmd[n++] = tpl[i];
    }
    cmd[n] = 0;
    kputs("gui: "); kputs(cmd); kputs("\n");
    shell_execute(cmd);
}
static void gui_controls_status(int which) {
    const struct gui_ctl *c = gui_ctl_of(which);
    if (!c) {
        kputs("gui: Agenci maja wlasny panel (agents gui status)\n");
        return;
    }
    kputs("gui "); kputs(app_short(which)); kputs(": [");
    kputs(c->field); kputs(": "); kputs(gui_sel_value(which));
    kputs(" v] ["); kputs(c->plus_label); kputs("] [");
    kputs(c->minus_label); kputs("] [Wykonaj] menu ");
    kputs(gui_open_app == which ? "otwarte" : "zamkniete");
    kputs("\n  opcje:");
    for (int i = 0; i < c->nopts; i++) {
        kputs(i == gui_sel[which] ? " [x]" : " [ ]");
        kputs(c->opts[i].value);
    }
    kputs("\n  motyw okien: zolty/zielony; przyciski: [+] [-] "
          "[Wykonaj], pole wyboru: rozwijane menu\n");
    kputs("  komendy: gui dropdown|choose <wartosc>|plus|minus|"
          "action|status|theme\n");
}
static int gui_controls_action(int which, const char *sub) {
    const struct gui_ctl *c = gui_ctl_of(which);
    if (!c) {
        kputs("gui: Agenci maja wlasny panel: agents gui "
              "dropdown|choose|plus|minus|status\n");
        return 1;
    }
    desktop_open_app(which);
    if (!sub || !sub[0] || streq(sub, "status") ||
        streq(sub, "controls")) {
        gui_controls_status(which);
        return 1;
    }
    if (streq(sub, "dropdown") || streq(sub, "dropdown open")) {
        gui_open_app = gui_open_app == which ? 0 : which;
        kputs("gui: rozwijane menu "); kputs(c->field);
        kputs(gui_open_app ? " otwarte (gui choose <wartosc>)\n"
                           : " zamkniete\n");
        gui_controls_status(which);
        return 1;
    }
    if (streq(sub, "dropdown close") || streq(sub, "close")) {
        gui_open_app = 0;
        kputs("gui: rozwijane menu zamkniete\n");
        return 1;
    }
    if (starts(sub, "choose ")) {
        const char *v = sub + 7;
        for (int i = 0; i < c->nopts; i++) {
            if (!streq(v, c->opts[i].value)) continue;
            gui_sel[which] = i;
            gui_open_app = 0;
            kputs("gui: wybrano "); kputs(c->field); kputs(" = ");
            kputs(v); kputs("\n");
            gui_run_template(which, c->opts[i].cmd);
            return 1;
        }
        kputs("gui choose: nieznana wartosc, opcje:");
        for (int i = 0; i < c->nopts; i++) {
            kputs(" "); kputs(c->opts[i].value);
        }
        kputs("\n");
        return 1;
    }
    if (streq(sub, "plus") || streq(sub, "add-button")) {
        kputs("gui [+]: "); kputs(c->plus_label); kputs("\n");
        gui_run_template(which, c->plus_cmd);
        return 1;
    }
    if (streq(sub, "minus") || streq(sub, "remove-button")) {
        kputs("gui [-]: "); kputs(c->minus_label); kputs("\n");
        gui_run_template(which, c->minus_cmd);
        return 1;
    }
    if (streq(sub, "action") || streq(sub, "button") ||
        streq(sub, "apply") || streq(sub, "wykonaj")) {
        int i = gui_sel[which];
        if (i < 0 || i >= c->nopts) i = 0;
        kputs("gui [Wykonaj]: "); kputs(c->field); kputs(" = ");
        kputs(c->opts[i].value); kputs("\n");
        gui_run_template(which, c->opts[i].cmd);
        return 1;
    }
    if (streq(sub, "theme") || streq(sub, "motyw")) {
        kputs("gui: motyw okien zolty/zielony (zolte tlo i pola, "
              "zielone paski tytulu, ramki i przyciski)\n");
        return 1;
    }
    kputs("uzycie: gui dropdown|choose <wartosc>|plus|minus|action|"
          "status|theme (albo <aplikacja> gui ...)\n");
    return 1;
}

static int app_lines(int which, char lines[][72]) {
    if (which == 1) return diskdirector_lines(lines, 24);
    if (which == 14) return programs_gui_lines(lines, 24);
    if (which == 15 || which == 16) return editor_gui_lines(which, lines, 24);
    if (which == 17) return remmina_gui_lines(lines, 16);
    if (which == 18) return putty_gui_lines(lines, 16);
    if (which == 19) {
        struct sound_info snd; drivers_sound_info(&snd);
        int n = 0; char nb[12];
        scpy(lines[n++], "Sterowanie dzwiekiem", 72);
        scpy(lines[n], "Urzadzenie: ", 72);
        scat(lines[n], snd.present ? snd.name :
             snd.pc_speaker ? "PC speaker" : "brak karty", 72); n++;
        scpy(lines[n], "Glosnosc Master: [", 72);
        int bars = snd.muted ? 0 : snd.volume / 5;
        for (int i = 0; i < 20; i++) scat(lines[n], i < bars ? "#" : "-", 72);
        scat(lines[n], "] ", 72);
        num_str(nb, (u64)snd.volume, 10, 0); scat(lines[n], nb, 72);
        scat(lines[n], snd.muted ? "% [mute]" : "%", 72); n++;
        scpy(lines[n++], "Komendy: sound volume 0-100 | sound mute | sound unmute", 72);
        scpy(lines[n++], "alsamixer 50 | aplay test | ikona w pasku przed ikona lacza i [LAN]", 72);
        return n;
    }
    if (which == 3) return agents_gui_lines(lines, 24);
    if (which == 4) return vfs_gui_lines(lines, 16);
    if (which == 5) return snake_gui_lines(lines, 16);
    if (which == 20) return chess_gui_lines(lines, 16);
    if (which >= 21 && which <= 24) return aiapp_gui_lines(which, lines, 16);
    if (which == 25) return protonmail_gui_lines(lines, 16);
    if (which == 26) return gimp_gui_lines(lines, 16);
    if (which == 27) return vlc_gui_lines(lines, 16);
    if (which == 28) return gom_gui_lines(lines, 16);
    if (which == 29) return clock_gui_lines(lines, 24);
    if (which == 30) return settings_gui_lines(lines, 24);
    if (which == 31) return rufus_gui_lines(lines, 16);
    if (which == 7) return brave_gui_lines(lines, 24);
    if (which == 8) return tasks_gui_lines(lines, 16);
    if (which == 9) return devices_gui_lines(lines, 16);
    if (which == 10) return installer_gui_lines(lines, 17);
    if (which == 11) return mc_gui_lines(lines, 16);
    if (which == 12) return archive_gui_lines(lines, 16);
    if (which == 13) return atom_gui_lines(lines, 24);
    if (which == 6) {
        int n = 0;
        scpy(lines[n++], "Bezpieczenstwo ArmaniOS", 72);
        scpy(lines[n], "Lockdown: ", 72);
        scat(lines[n], security_lockdown_active() ? "WLACZONY" : "wylaczony", 72);
        n++;
        scpy(lines[n++], "Szczegoly: security status, audyt: security log", 72);
        scpy(lines[n++], "Auto-update: security auto-update status", 72);
        scpy(lines[n], "SELinux: ", 72);
        scat(lines[n], selinux_mode_name(), 72);
        scat(lines[n], " targeted (sestatus, ausearch)", 72); n++;
        {
            char ctx[80];
            selinux_current_context(ctx, sizeof(ctx));
            scpy(lines[n], "Kontekst: ", 72);
            scat(lines[n], ctx, 72); n++;
        }
        return n;
    }
    { int n; net_lines(lines, &n); return n; }
}
void desktop_open_app(int which) {
    app_open = which;
    if (which >= 1 && which <= 31 && win_state[which] != 3)
        win_state[which] = 1;
}
static void cmd_app_window(int which) {
    desktop_open_app(which);
    char lines[24][72]; int n = app_lines(which, lines);
    kputs("+-- "); kputs(app_title(which));
    kputs("        [ _ ] [ [] ] [ X ] --+\n");
    kputs("    MINIMALIZUJ  MAKSYMALIZUJ  ZAMKNIJ (window "
          "minimize|maximize|close)\n");
    print_lines(lines, n);
    if (gui_ctl_of(which)) {
        const struct gui_ctl *c = gui_ctl_of(which);
        kputs("Kontrolki GUI: ["); kputs(c->field); kputs(": ");
        kputs(gui_sel_value(which)); kputs(" v] [");
        kputs(c->plus_label); kputs("] ["); kputs(c->minus_label);
        kputs("] [Wykonaj] (motyw zolty/zielony; gui dropdown|"
              "choose <wartosc>|plus|minus|action)\n");
        if (gui_open_app == which) {
            for (int i = 0; i < c->nopts; i++) {
                kputs(i == gui_sel[which] ? "  [x] " : "  [ ] ");
                kputs(c->opts[i].value); kputs("\n");
            }
        }
    }
    kputs("'desktop' rysuje okno na pulpicie/framebufferze\n");
}

/* ---------- monitor zasobow (dane prawdziwe z kernela) ------------ */
extern char _load_start, _bss_end;
static void monitor_lines(char lines[][48], int *count) {
    int i = 0;
    char nb[24];
    scpy(lines[i++], "MONITOR ZASOBOW", 48);
    scpy(lines[i], "CPU: ", 48);
    scat(lines[i], drivers_cpu_name(), 48); i++;
    scpy(lines[i], "arch: ", 48); scat(lines[i], arch_name(), 48);
    scat(lines[i], "  kernel ", 48); scat(lines[i], KERNEL_NAME, 48);
    scat(lines[i], " ", 48); scat(lines[i], KERNEL_VERSION, 48); i++;
    num_str(nb, (u64)(&_bss_end - &_load_start) / 1024, 10, 0);
    scpy(lines[i], "RAM kernela: ", 48); scat(lines[i], nb, 48);
    scat(lines[i], " KiB", 48); i++;
    num_str(nb, drivers_uptime_seconds(), 10, 0);
    scpy(lines[i], "uptime: ", 48); scat(lines[i], nb, 48);
    scat(lines[i], " s", 48); i++;
    num_str(nb, (u64)cmd_count, 10, 0);
    scpy(lines[i], "komend sesji: ", 48); scat(lines[i], nb, 48); i++;
    int act, tot; drivers_counts(&act, &tot);
    scpy(lines[i], "sterowniki: ", 48);
    num_str(nb, (u64)act, 10, 0); scat(lines[i], nb, 48);
    scat(lines[i], "/", 48);
    num_str(nb, (u64)tot, 10, 0); scat(lines[i], nb, 48);
    scat(lines[i], " aktywnych", 48); i++;
    struct net_info net; drivers_net_info(&net);
    scpy(lines[i], "siec: ", 48);
    { int lt = net_link_type();
      if (lt != LINK_NONE) {
          scat(lines[i], net_link_name(lt), 48);
          scat(lines[i], " ", 48);
          scat(lines[i], net_link_iface(lt), 48);
          if (net_link_override >= 0) scat(lines[i], " (symulacja)", 48);
      } else if (!net.present) scat(lines[i], "brak karty", 48);
      else if (!net_admin_up) scat(lines[i], "eth0 DOWN (admin)", 48);
      else scat(lines[i], "eth0 link DOWN", 48); }
    i++;
    { char nb2[24]; num_str(nb2, (u64)tasks_count_running(), 10, 0); scpy(lines[i], "zadania aktywne: ", 48); scat(lines[i], nb2, 48); i++; }
    scpy(lines[i++], "agenci: agents list", 48);
    *count = i;
}
static void cmd_monitor(void) {
    char lines[12][48]; int n;
    monitor_lines(lines, &n);
    for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
}

/* ---------- tapeta pulpitu: bialy wegorz (5.2) ------------------ */
static int wallpaper_on = 1;   /* domyslnie wlaczona */
int desktop_wallpaper_on(void) { return wallpaper_on; }
void desktop_wallpaper_set(int on) { wallpaper_on = on ? 1 : 0; }
static int cmd_wallpaper(const char *args) {
    if (!args || !args[0] || streq(args, "status")) {
        kputs("wallpaper: ");
        kputs(wallpaper_on ? "WLACZONA - bialy wegorz, zielone oczy, "
                             "ciemnozielone tlo (256x192 RGB565, "
                             "skalowana do 1024x768)\n"
                           : "wylaczona - jednolite tlo pulpitu\n");
        kputs("Komendy: wallpaper status|set|off (alias: tapeta)\n");
        return 1;
    }
    if (streq(args, "set") || streq(args, "on") ||
        streq(args, "wegorz") || streq(args, "bialy-wegorz")) {
        wallpaper_on = 1;
        persist_save();
        kputs("wallpaper: ustawiona tapeta z bialym wegorzem\n");
#ifdef ARCH_X86_64
        draw_fb(0);
#endif
        return 1;
    }
    if (streq(args, "off")) {
        wallpaper_on = 0;
        persist_save();
        kputs("wallpaper: tapeta wylaczona, jednolite tlo pulpitu\n");
#ifdef ARCH_X86_64
        draw_fb(0);
#endif
        return 1;
    }
    kputs("uzycie: wallpaper status|set|off\n");
    return 1;
}

/* ---------- pulpit tekstowy (serial, wszystkie architektury) ------ */
/* Szerokosc 100: terminal 66 + monitor 30 po prawej (default). */
static void pad_to(const char *s, int width) {
    int n = slen(s);
    if (n > width) { /* przytnij, zeby ramka sie nie rozjechala */
        char tmp[64]; scpy(tmp, s, width + 1); kputs(tmp); return;
    }
    kputs(s);
    for (int i = n; i < width; i++) kputs(" ");
}
static void cmd_desktop_text(void) {
    char mon[12][48]; int mn;
    monitor_lines(mon, &mn);
    kputs("\033[1;33;42m ArmaniOS (kernel " KERNEL_NAME " " KERNEL_VERSION ")"
          " - pulpit (LXDE/Openbox style)   ikony aplikacji:\033[0m\n");
    icons_ensure();
    for (int sl = 0; sl < DESK_ICONS; sl++) {
        kputs(" ["); kputs(desk_icons[icon_order[sl]].name); kputs("]");
    }
    kputs(icon_auto_arrange ? " (autorozmieszczanie: siatka)\n"
                            : " (uklad reczny)\n");
    kputs("+------------------------------------------------------------------+"
          "------------------------------+\n");
    /* wiersze: lewa = terminal Atom, prawa = monitor */
    const char *term_head = "| TERMINAL (jak panel w Atomie)";
    pad_to(term_head, 67);
    kputs("| ");
    pad_to(mon[0], 28); kputs("|\n");
    int rows = mn > 9 ? mn : 9;
    for (int r = 0; r < rows; r++) {
        char left[80]; left[0] = 0;
        scat(left, "| ", 80);
        if (r == rows - 1) {
            scat(left, "\033[1;32marmani@armanios:~$\033[0m _", 80);
        } else if (r < hist_count && r < HIST) {
            int start = hist_count > HIST ? hist_count - HIST : 0;
            int idx = (start + r) % HIST;
            if (history[idx][0]) {
                scat(left, "\033[36m$\033[0m ", 80);
                scat(left, history[idx], 80);
            }
        }
        /* pad liczony bez kodow ANSI: przyblizenie stalą szerokoscia */
        kputs(left);
        int vis = slen(left);
        /* odejmij dlugosc sekwencji ANSI w left */
        for (int k = 0; left[k]; k++)
            if (left[k] == '\033') {
                int j = k;
                while (left[j] && left[j] != 'm') j++;
                vis -= (j - k + 1);
                k = j;
            }
        for (int k = vis; k < 67; k++) kputs(" ");
        kputs("| ");
        pad_to(r + 1 < mn ? mon[r + 1] : "", 28);
        kputs("|\n");
    }
    kputs("+------------------------------------------------------------------+"
          "------------------------------+\n");
    if (app_open && win_state[app_open] == 2) {
        kputs("[okno zminimalizowane do paska: ");
        kputs(app_title(app_open));
        kputs(" - 'window restore' przywraca]\n");
    } else if (app_open) {
        char lines[24][72]; int ln = app_lines(app_open, lines);
        kputs("[okno: "); kputs(app_title(app_open));
        kputs(win_state[app_open] == 3 ? " (zmaksymalizowane)" : "");
        kputs("        [ _ ] [ [] ] [ X ]]\n");
        kputs("    MINIMALIZUJ  MAKSYMALIZUJ  ZAMKNIJ\n");
        print_lines(lines, ln);
    }
    print_taskbar_text();
    kputs("Komendy dalej w shellu ponizej; 'desktop fb' rysuje pulpit "
          "na framebufferze (x86_64).\n");
}

/* ---------- framebuffer Bochs VBE (x86_64, QEMU std VGA) ---------- */
#ifdef ARCH_X86_64
static inline void outw_(u16 port, u16 v) {
    __asm__ volatile("outw %0, %1" :: "a"(v), "Nd"(port));
}
static inline u16 inw_(u16 port) {
    u16 v; __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(port)); return v;
}
#define VBE_INDEX 0x01CE
#define VBE_DATA  0x01CF
static void vbe_write(u16 reg, u16 v) { outw_(VBE_INDEX, reg); outw_(VBE_DATA, v); }
static u16 vbe_read(u16 reg) { outw_(VBE_INDEX, reg); return inw_(VBE_DATA); }

#define FB_W 1024
#define FB_H 768
static volatile u32 *fb;
static void fb_rect(int x, int y, int w, int h, u32 color) {
    for (int j = y; j < y + h && j < FB_H; j++)
        for (int i = x; i < x + w && i < FB_W; i++)
            if (i >= 0 && j >= 0) fb[j * FB_W + i] = color;
}

/* Tapeta: bilinearowe skalowanie bitmapy 256x192 RGB565 do
   calego framebuffera 1024x768. */
static void fb_draw_wallpaper(void) {
    for (int y = 0; y < FB_H; y++) {
        /* kadr przesuniety w dol i w prawo, zeby glowa wegorza
           byla widoczna pod oknem terminala i obok monitora */
        int yy = y - 320; if (yy < 0) yy = 0;
        int sy = yy * (WALLPAPER_H - 1) * 256 / FB_H;
        int y0 = sy >> 8, fy = sy & 255;
        if (y0 > WALLPAPER_H - 2) y0 = WALLPAPER_H - 2;
        for (int x = 0; x < FB_W; x++) {
            int xx = x - 160; if (xx < 0) xx = 0;
            int sx = xx * (WALLPAPER_W - 1) * 256 / FB_W;
            int x0 = sx >> 8, fx = sx & 255;
            if (x0 > WALLPAPER_W - 2) x0 = WALLPAPER_W - 2;
            u32 c00 = wallpaper_bitmap[y0 * WALLPAPER_W + x0];
            u32 c10 = wallpaper_bitmap[y0 * WALLPAPER_W + x0 + 1];
            u32 c01 = wallpaper_bitmap[(y0 + 1) * WALLPAPER_W + x0];
            u32 c11 = wallpaper_bitmap[(y0 + 1) * WALLPAPER_W + x0 + 1];
            int r = (int)((((c00 >> 11) & 31) * (256 - fx) * (256 - fy) +
                           ((c10 >> 11) & 31) * fx * (256 - fy) +
                           ((c01 >> 11) & 31) * (256 - fx) * fy +
                           ((c11 >> 11) & 31) * fx * fy) >> 16);
            int g = (int)((((c00 >> 5) & 63) * (256 - fx) * (256 - fy) +
                           ((c10 >> 5) & 63) * fx * (256 - fy) +
                           ((c01 >> 5) & 63) * (256 - fx) * fy +
                           ((c11 >> 5) & 63) * fx * fy) >> 16);
            int b = (int)(((c00 & 31) * (256 - fx) * (256 - fy) +
                           (c10 & 31) * fx * (256 - fy) +
                           (c01 & 31) * (256 - fx) * fy +
                           (c11 & 31) * fx * fy) >> 16);
            fb[y * FB_W + x] = ((u32)(r << 3) << 16) |
                               ((u32)(g << 2) << 8) | (u32)(b << 3);
        }
    }
}
static void fb_text(int x, int y, const char *s, u32 color) {
    for (int n = 0; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (c < 32 || c > 126) c = '?';
        for (int row = 0; row < 16; row++) {
            u8 bits = font8x16[c - 32][row];
            for (int col = 0; col < 8; col++)
                if (bits & (0x80 >> col)) {
                    int px = x + n * 8 + col, py = y + row;
                    if (px < FB_W && py < FB_H) fb[py * FB_W + px] = color;
                }
        }
    }
}

/* Tekst skalowany (font 8x16 x scale) - naglowki Brave. */
static void fb_text_big(int x, int y, const char *s, u32 color, int scale) {
    for (int n = 0; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (c < 32 || c > 126) c = '?';
        for (int row = 0; row < 16; row++) {
            u8 bits = font8x16[c - 32][row];
            for (int col = 0; col < 8; col++)
                if (bits & (0x80 >> col))
                    fb_rect(x + (n * 8 + col) * scale, y + row * scale,
                            scale, scale, color);
        }
    }
}
static void fb_circle(int cx, int cy, int r, u32 color) {
    for (int j = -r; j <= r; j++)
        for (int i = -r; i <= r; i++)
            if (i * i + j * j <= r * r) fb_rect(cx + i, cy + j, 1, 1, color);
}

/* Ikona aktywnego lacza w pasku (4.2), 28x22 w (x,y): LAN =
   wtyczka Ethernet z kablem, Wi-Fi = luki fal + kropka, modem
   USB = pendrive/modem z wtykiem USB i kreskami zasiegu,
   brak = przekreslona ikona sieci. Klik otwiera Siec. */
static void fb_net_link_icon(int x, int y) {
    int lt = net_link_type();
    u32 c = lt == LINK_NONE ? 0x90A4AE : 0x7EE787;
    if (lt == LINK_LAN) {
        fb_rect(x + 8, y, 12, 10, c);          /* wtyczka RJ45 */
        fb_rect(x + 10, y + 2, 2, 6, 0x10222E);
        fb_rect(x + 13, y + 2, 2, 6, 0x10222E);
        fb_rect(x + 16, y + 2, 2, 6, 0x10222E);
        fb_rect(x + 11, y + 10, 6, 4, c);      /* zatrzask/kabel */
        fb_rect(x + 13, y + 14, 2, 8, c);
    } else if (lt == LINK_WIFI) {
        for (int r = 12; r >= 4; r -= 4)
            for (int i = -r; i <= r; i++) {
                int j = r - (i * i) / (r + 1);
                fb_rect(x + 14 + i, y + 16 - j, 2, 2, c);
            }
        fb_circle(x + 14, y + 18, 2, c);
    } else if (lt == LINK_USB) {
        fb_rect(x + 10, y, 8, 6, c);           /* wtyk USB */
        fb_rect(x + 12, y + 2, 2, 2, 0x10222E);
        fb_rect(x + 15, y + 2, 2, 2, 0x10222E);
        fb_rect(x + 7, y + 6, 14, 16, c);      /* korpus modemu */
        fb_rect(x + 10, y + 15, 2, 4, 0x10222E);
        fb_rect(x + 13, y + 12, 2, 7, 0x10222E);
        fb_rect(x + 16, y + 9, 2, 10, 0x10222E);
    } else {
        fb_rect(x + 4, y + 8, 20, 3, c);
        fb_rect(x + 12, y + 3, 3, 16, c);
        for (int i = 0; i < 22; i++)
            fb_rect(x + 3 + i, y + 20 - i, 2, 2, 0xFF5252);
    }
    if (net_link_override >= 0 && lt != LINK_NONE)
        fb_text(x + 24, y, "*", 0xFFD54F);     /* symulacja */
}

/* ---------- logo ArmaniOS ----------------------------------------
   Identyczne logo jak na wideo Armaniego: bialy gotycki monogram
   w tarczy z kolcami na czarnym tle, odtworzone bitmapa 1-bit
   rysowana przez kernel (kernel/logo_bitmap.h, proporcje 201x214
   z klatki frontowej; bez wklejania klatki wideo do repo).
   Faza animacji zweza obraz (obrot 3D jak na wideo). */
static void fb_logo(int cx, int cy, int h, int phase) {
    static const int width_pct[8] = {100, 82, 55, 30, 55, 82, 100, 92};
    int w = h * LOGO_W / LOGO_H * width_pct[phase & 7] / 100;
    if (w < 4) w = 4;
    int x0 = cx - w / 2, y0 = cy - h / 2;
    for (int y = 0; y < h; y++) {
        int sy = y * LOGO_H / h;
        for (int x = 0; x < w; x++) {
            int sx = x * LOGO_W / w;
            if (logo_bitmap[sy][sx / 8] & (0x80 >> (sx % 8)))
                fb_rect(x0 + x, y0 + y, 1, 1, 0xFFFFFF);
        }
    }
}
static void fb_delay(int n) {
    for (int k = 0; k < n; k++) {
        drivers_startup_sound_poll();
        drivers_shutdown_sound_poll();
        for (volatile int i = 0; i < 400000; i++) { }
    }
}
static int fb_init(void) {
    u32 bar = drivers_fb_bar();
    if (!bar || vbe_read(0) < 0xB0C0) return 0;
    vbe_write(4, 0); vbe_write(1, FB_W); vbe_write(2, FB_H);
    vbe_write(3, 32); vbe_write(4, 0x41);
    fb = (volatile u32 *)(unsigned long)bar;
    fb_active = 1;
    return 1;
}
/* Ekran ladowania: czarne tlo, animowane logo, nazwa i pasek
   postepu. Klatki rysuje kernel; faza logo imituje obrot. */
static void fb_boot_frame(int progress, int phase, const char *status) {
    fb_rect(0, 0, FB_W, FB_H, 0x000000);
    fb_logo(FB_W / 2, 300, 340, phase);
    const char *name = "ArmaniOS";
    fb_text_big(FB_W / 2 - slen(name) * 16, 512, name, 0xFFFFFF, 4);
    const char *sub = "kernel " KERNEL_NAME " " KERNEL_VERSION " - ladowanie systemu";
    fb_text(FB_W / 2 - slen(sub) * 4, 592, sub, 0xB0BEC5);
    int bx = FB_W / 2 - 220, by = 640;
    fb_rect(bx - 2, by - 2, 444, 16, 0x37474F);
    fb_rect(bx, by, 440 * progress / 100, 12, 0xFFFFFF);
    fb_text(FB_W / 2 - slen(status) * 4, by + 28, status, 0x90A4AE);
}
/* Glowa lwa Brave rysowana wlasnymi ksztaltami kernela:
   pomaranczowa tarcza + biala twarz (bez zasobow Brave). */
static void fb_lion(int cx, int cy, int s) {
    /* tarcza: prostokat + trojkatny dol */
    fb_rect(cx - 3 * s, cy - 4 * s, 6 * s, 6 * s, 0xFB542B);
    for (int j = 0; j < 3 * s; j++)
        fb_rect(cx - 3 * s + j / 2, cy + 2 * s + j, 6 * s - j, 1, 0xFB542B);
    fb_rect(cx - 3 * s, cy - 4 * s, s, s, 0xE64A19);
    fb_rect(cx + 2 * s, cy - 4 * s, s, s, 0xE64A19);
    /* biala twarz lwa */
    fb_rect(cx - 2 * s, cy - 3 * s, 4 * s, 3 * s, 0xFFFFFF);
    fb_rect(cx - s, cy, 2 * s, 2 * s, 0xFFFFFF);
    fb_rect(cx - 2 * s + s / 2, cy - 2 * s, s / 2 + 2, s / 2 + 2, 0xFB542B);
    fb_rect(cx + s, cy - 2 * s, s / 2 + 2, s / 2 + 2, 0xFB542B);
    fb_rect(cx - s / 2, cy - s / 2, s, s / 2, 0xFB542B); /* nos */
    fb_rect(cx - s / 4, cy + s, s / 2, s, 0xFB542B);     /* broda */
}
/* Szerokosc karty Brave (wspolna dla rysowania i klikniec). */
static int brave_tab_w(void) {
    int n = brave_tab_count();
    int w = (920 - 150) / (n > 0 ? n : 1);
    if (w > 220) w = 220;
    if (w < 86) w = 86;
    return w;
}
/* Okno Brave jak na zrzucie prawdziwego Brave Armaniego:
   pasek kart (aktywna biala, x, +), pasek adresu
   (wstecz/dalej/odswiez/home/gwiazdka, Shields w polu adresu,
   ikony Shields/Rewards/VPN/menu po prawej), pasek zakladek,
   strona startowa z gradientem fioletowo-rozowym, wzgorzami,
   lwem, karta "Privacy. By Default." i niebieskim przyciskiem.
   Strony brave:// i http na bialej karcie tresci. */
static void fb_draw_brave(int wx, int wy, int ww, int wh) {
    const char *url = brave_current_url();
    int priv = brave_private_on();
    /* pasek kart */
    fb_rect(wx, wy, ww, 34, priv ? GUI_GREEN_DARK : GUI_YELLOW);
    int tw = brave_tab_w();
    for (int t = 0; t < brave_tab_count(); t++) {
        int tx = wx + 8 + t * (tw + 4);
        int active = t == brave_active_tab();
        fb_rect(tx, wy + 6, tw, 28,
                active ? GUI_GREEN_PALE : (priv ? GUI_GREEN : GUI_YELLOW_BTN));
        fb_lion(tx + 16, wy + 20, 3);
        char title[32];
        scpy(title, brave_tab_title_at(t), (tw - 52) / 8 + 1);
        fb_text(tx + 32, wy + 12, title,
                active ? 0x202124 : 0x5F6368);
        fb_text(tx + tw - 18, wy + 12, "x", 0x5F6368);
    }
    fb_text(wx + 16 + brave_tab_count() * (tw + 4), wy + 12, "+",
            priv ? 0xFFFFFF : 0x5F6368);   /* nowa karta */
    if (priv)
        fb_text(wx + ww - 260, wy + 12, "Tryb prywatny", 0xFFFFFF);
    /* przyciski okna po prawej: minimalizuj/maksymalizuj/zamknij */
    { const char *btns[3] = { "_", "[]", "X" };
      const u32 btn_bg[3] = { GUI_GREEN, GUI_GREEN, GUI_YELLOW_BTN };
      for (int b = 0; b < 3; b++) {
          int bx = wx + ww - 108 + b * 36;
          fb_rect(bx, wy + 6, 32, 22, btn_bg[b]);
          fb_text(bx + (b == 1 ? 8 : 12), wy + 9, btns[b], 0xFFFFFF);
      } }
    /* pasek adresu */
    int ay = wy + 34;
    fb_rect(wx, ay, ww, 40, GUI_YELLOW_PALE);
    fb_text(wx + 14, ay + 12, "<",
            brave_can_back() ? 0x202124 : 0xBDC1C6);   /* wstecz */
    fb_text(wx + 38, ay + 12, ">",
            brave_can_forward() ? 0x202124 : 0xBDC1C6); /* dalej */
    fb_circle(wx + 72, ay + 20, 8, 0x5F6368);            /* odswiez */
    fb_circle(wx + 72, ay + 20, 5, 0xFFFFFF);
    fb_rect(wx + 66, ay + 10, 12, 5, 0xFFFFFF);
    fb_text(wx + 92, ay + 12, "H", 0x5F6368);            /* home */
    fb_text(wx + 112, ay + 12, "*", 0xFB8C00);           /* gwiazdka */
    fb_rect(wx + 132, ay + 6, ww - 372, 28, GUI_GREEN_PALE); /* pole adresu */
    fb_rect(wx + 142, ay + 12, 14, 16,
            brave_shields_on() ? 0xFB542B : 0x9AA0A6);   /* Shields */
    fb_rect(wx + 146, ay + 16, 6, 8, 0xFFFFFF);
    { char shown[64]; scpy(shown, url, 58);
      fb_text(wx + 166, ay + 12, shown, 0x202124); }
    /* ikony po prawej: Shields, Rewards, VPN, menu */
    int ix = wx + ww - 220;
    fb_rect(ix, ay + 10, 16, 20,
            brave_shields_on() ? 0xFB542B : 0x9AA0A6);
    fb_rect(ix + 4, ay + 14, 8, 10, 0xFFFFFF);
    fb_lion(ix + 48, ay + 20, 3);                        /* Rewards */
    if (!brave_rewards_on())
        fb_rect(ix + 38, ay + 30, 20, 3, 0x9AA0A6);
    fb_rect(ix + 78, ay + 8, 58, 24,
            brave_vpn_on() ? 0x2E7D32 : 0xF1F3F4);       /* VPN */
    fb_text(ix + 88, ay + 12, "VPN",
            brave_vpn_on() ? 0xFFFFFF : 0x202124);
    fb_text(ix + 152, ay + 10, "=", 0x5F6368);           /* menu */
    fb_text(ix + 152, ay + 17, "=", 0x5F6368);
    fb_text(ix + 152, ay + 24, "=", 0x5F6368);
    /* pasek zakladek */
    int py = ay + 40;
    if (brave_bookmarks_bar_on()) {
        fb_rect(wx, py, ww, 26, GUI_YELLOW);
        fb_text(wx + 12, py + 5, "*", 0xFB8C00);
        int bx = wx + 32;
        if (!brave_bookmark_count())
            fb_text(bx, py + 5, "Zakladki: brak (gwiazdka dodaje)",
                    0x80868B);
        for (int b = 0; b < brave_bookmark_count() && bx < wx + ww - 160;
             b++) {
            char short_u[24];
            scpy(short_u, brave_bookmark_at(b), 20);
            fb_text(bx, py + 5, short_u, 0x3C4043);
            bx += 8 * slen(short_u) + 24;
        }
        py += 26;
    }
    int ph = wy + wh - py;
    int welcome = streq(url, "brave://welcome") ||
                  streq(url, "about:armanios");
    if (welcome) {
        /* strona: gradient fioletowo-rozowy jak na zrzucie */
        for (int j = 0; j < ph; j++) {
            int t = ph ? j * 255 / ph : 0;
            u32 r = 0x5E + (0xF0 - 0x5E) * t / 255;
            u32 g = 0x35 + (0x9A - 0x35) * t / 255;
            u32 b = 0xB1 - (0xB1 - 0x8E) * t / 255;
            fb_rect(wx, py + j, ww, 1, (r << 16) | (g << 8) | b);
        }
        /* wzgorza na dole + dekoracje (+, trojkaty, kropki) */
        for (int i = 0; i < ww; i++) {
            int hill = ph - 46 - (i * i) / (ww * 5);
            if (hill < ph - 150) hill = ph - 150;
            fb_rect(wx + i, py + hill, 1, ph - hill, 0x4A2C82);
        }
        fb_circle(wx + 90, py + 90, 6, 0xFFAB91);
        fb_circle(wx + ww - 110, py + 70, 8, 0xCE93D8);
        fb_circle(wx + ww - 220, py + 150, 5, 0xFFFFFF);
        fb_text_big(wx + 150, py + 140, "+", 0xFF8A65, 2);
        fb_text_big(wx + ww - 200, py + 190, "+", 0xBA68C8, 2);
        for (int j = 0; j < 34; j++)
            fb_rect(wx + ww - 150 - j, py + 250 + j, 2 * j, 1,
                    0x9575CD);
        int cx = wx + ww / 2;
        /* karta tresci (jasniejsza, jak na zrzucie) */
        fb_rect(cx - 310, py + 56, 620, 360, 0x8E6BC8);
        fb_rect(cx - 310, py + 56, 620, 4, 0xB39DDB);
        fb_lion(cx, py + 128, 11);                       /* duzy lew */
        const char *h = "Privacy. By Default.";
        fb_text_big(cx - slen(h) * 8, py + 196, h, 0xFFFFFF, 2);
        const char *s1 = "Get Brave protection on every link you click. Just set";
        const char *s2 = "Brave as default and browse. Privately.";
        fb_text(cx - slen(s1) * 4, py + 244, s1, 0xF3E5F5);
        fb_text(cx - slen(s2) * 4, py + 266, s2, 0xF3E5F5);
        fb_rect(cx - 150, py + 300, 300, 40, 0x3D5AFE);  /* przycisk */
        fb_rect(cx - 150, py + 300, 300, 6, 0x536DFE);
        const char *btn = brave_default_browser()
            ? "Brave is your default browser"
            : "Set Brave as default browser";
        fb_text(cx - slen(btn) * 4, py + 312, btn, 0xFFFFFF);
        fb_text(cx - 16, py + 358, "Skip", 0xFFFFFF);
        char tr[64]; tr[0] = 0; scat(tr, "transport: ", 64);
        scat(tr, net_transport_name(), 64);
        if (net_transport_is_tor() || brave_vpn_on())
            scat(tr, " (Tor)", 64);
        fb_text(wx + 14, py + 8, tr, 0xFFFFFF);
    } else if (browser_has_document() && browser_line_count() > 0 &&
               (streq(url, "brave://engine-test") ||
                starts(url, "file://") || starts(url, "http://") ||
                starts(url, "https://"))) {
        /* dokument HTML/CSS/JS: linie ze stylem silnika
           (kolory tla/tekstu, pogrubienie, wyrownanie, rozmiar) */
        { char t0[80]; unsigned bg0 = 0xFFFFFF;
          browser_styled_line(0, t0, sizeof(t0), 0, &bg0, 0, 0, 0);
          fb_rect(wx, py, ww, ph, bg0); }
        int ty = py + 14;
        for (int r = 0; r < browser_line_count() &&
                        ty < wy + wh - 70; r++) {
            char text[80];
            unsigned fg = 0x111111, bg = 0xFFFFFF;
            int bold = 0, align = 0, size = 1;
            if (!browser_styled_line(r, text, sizeof(text),
                                     &fg, &bg, &bold, &align, &size))
                break;
            int scale = size >= 3 ? 2 : 1;
            int lh = scale == 2 ? 40 : 22;
            fb_rect(wx + 8, ty - 4, ww - 16, lh, bg);
            int tw2 = slen(text) * 8 * scale;
            int tx = wx + 36;
            if (align == 1) tx = wx + (ww - tw2) / 2;
            else if (align == 2) tx = wx + ww - 36 - tw2;
            if (tx < wx + 12) tx = wx + 12;
            if (scale == 2) {
                fb_text_big(tx, ty, text, fg, 2);
                if (bold) fb_text_big(tx + 2, ty, text, fg, 2);
            } else {
                fb_text(tx, ty, text, fg);
                if (bold) fb_text(tx + 1, ty, text, fg);
            }
            ty += lh;
        }
        fb_text(wx + 36, wy + wh - 84,
                "silnik HTML/CSS/JS: brave dom|links|click|button|console|js",
                0x5F6368);
    } else {
        /* tresc strony / brave:// na bialym tle */
        fb_rect(wx, py, ww, ph, priv ? 0x1E1E2E : 0xFFFFFF);
        char lines[24][72]; int ln = brave_gui_lines(lines, 24);
        int start = brave_bookmarks_bar_on() ? 4 : 3;
        int ty = py + 18;
        for (int i = start; i < ln && ty < wy + wh - 80; i++) {
            fb_text(wx + 36, ty, lines[i],
                    priv ? 0xE8EAF6 : 0x202124);
            ty += 22;
        }
    }
}

/* Okno Atom jak na zdjeciu: drzewo plikow po lewej, zakladki
   edytora, menu kontekstowe "Open Terminal Here", panel
   terminala (armash) na dole. */
static void fb_draw_atom(int wx, int wy, int ww, int wh) {
    fb_rect(wx, wy, ww, wh, GUI_YELLOW);              /* okno zolte */
    fb_rect(wx, wy, ww, 28, GUI_GREEN);              /* pasek tytulu zielony */
    fb_text(wx + 10, wy + 6, "Atom - README.md - ArmaniOS", GUI_YELLOW_PALE);
    { const char *btns[3] = { "_", "[]", "X" };
      const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
      for (int b = 0; b < 3; b++) {
          int bx = wx + ww - 108 + b * 36;
          fb_rect(bx, wy + 4, 32, 20, btn_bg[b]);
          fb_text(bx + (b == 1 ? 8 : 12), wy + 6, btns[b], 0xFFFFFF);
      } }
    /* drzewo plikow po lewej */
    int tw = 220;
    fb_rect(wx, wy + 28, tw, wh - 28, GUI_GREEN_PALE);
    fb_text(wx + 10, wy + 36, "Project", GUI_GREEN_DARK);
    const char *tree[] = { "v home/armani", "  README.md", "  hello.sh",
        "  czytaj.txt", "  .ssh/", "v mnt/jrk (JRK)",
        "  (pliki uzytkownika)", "> bin/", "> usr/bin (getit)",
        "> etc/", "> opt/" };
    for (int i = 0; i < 11; i++) {
        int ty2 = wy + 62 + i * 22;
        if (i == 1) fb_rect(wx + 4, ty2 - 3, tw - 8, 20, GUI_YELLOW);
        fb_text(wx + 12, ty2, tree[i],
                GUI_TEXT);
    }
    /* zakladki edytora */
    int ex = wx + tw;
    fb_rect(ex, wy + 28, ww - tw, 32, GUI_GREEN);
    fb_rect(ex + 6, wy + 32, 150, 28, GUI_YELLOW);
    fb_text(ex + 16, wy + 38, atom_current_file(), GUI_TEXT);
    fb_text(ex + 138, wy + 38, "x", 0x9DA5B4);
    fb_rect(ex + 162, wy + 32, 120, 28, GUI_GREEN_PALE);
    fb_text(ex + 172, wy + 38, "hello.sh", 0x9DA5B4);
    fb_text(ex + 292, wy + 38, "+", 0x9DA5B4);
    /* edytor: README.md z numerami linii */
    fb_rect(ex, wy + 60, ww - tw, wh - 60 - 170, GUI_YELLOW_PALE);
    const char *code[] = { "# ArmaniOS", "",
        "Kernel bare-metal w C, pulpit framebuffer,",
        "shell armash (/bin/armash), agenci AI,",
        "getit, JRK, instalator graficzny live.", "",
        "Terminal na dole: armash - wpisz help.", "",
        "## Dostawcy agentow", "agents providers",
        "sudo agents provider openai", "", "## Sterowniki",
        "bluetoothctl / iw / ifconfig / input status" };
    for (int i = 0; i < 14; i++) {
        char nb[8]; num_str(nb, (u64)(i + 1), 10, 2);
        fb_text(ex + 10, wy + 74 + i * 22, nb, 0x636D83);
        fb_text(ex + 42, wy + 74 + i * 22, code[i],
                i == 0 || i == 8 || i == 12 ? GUI_GREEN_DARK : GUI_TEXT);
    }
    /* menu kontekstowe (jak na zdjeciu) */
    int mx = wx + 250, my = wy + 270;
    fb_rect(mx, my, 250, 128, GUI_YELLOW);
    fb_rect(mx, my, 250, 2, GUI_GREEN);
    const char *menu[] = { "Open Terminal Here", "New File",
                           "New Folder", "Rename", "Delete" };
    for (int i = 0; i < 5; i++) {
        if (i == 0) fb_rect(mx + 4, my + 6, 242, 22, GUI_GREEN);
        fb_text(mx + 14, my + 10 + i * 24, menu[i],
                i == 0 ? GUI_YELLOW_PALE : GUI_TEXT);
    }
    /* panel terminala na dole */
    int py = wy + wh - 170;
    fb_rect(ex, py, ww - tw, 170, GUI_GREEN_DARK);
    fb_rect(ex, py, ww - tw, 24, GUI_GREEN);
    fb_text(ex + 10, py + 4, "Terminal (armash) - ", 0x9DA5B4);
    fb_text(ex + 170, py + 4, atom_terminal_dir(), 0x7EE787);
    int ty = py + 36;
    int start = hist_count > 4 ? hist_count - 4 : 0;
    for (int h = start; h < hist_count && ty < py + 130; h++) {
        char line[80]; line[0] = 0;
        scat(line, "armani@armanios:~$ ", 80);
        scat(line, history[h % HIST], 80);
        fb_text(ex + 10, ty, line, 0xABB2BF);
        ty += 22;
    }
    fb_text(ex + 10, ty, "armani@armanios:~$ _", 0x7EE787);
}

/* Okno Disk Director w stylu Acronis (5.9): ciemnoniebieski
   naglowek, toolbar operacji, lista dyskow po lewej, graficzny
   pasek partycji z segmentem nieprzydzielonym i zaznaczeniem,
   tabela partycji, panel operacji oczekujacych, pasek statusu.
   Klik myszy wykonuje prawdziwe komendy (toolbar: sudo disks
   op ..., Zastosuj/Cofnij, klik dysku/segmentu wybiera). */
static const char *dd_toolbar_labels[11] = {
    "Utworz", "Usun", "Formatuj", "Rozmiar", "Przenies", "Podziel",
    "Polacz", "Etykieta", "Sprawdz", "Zastosuj", "Cofnij"
};
static const char *dd_toolbar_cmds[11] = {
    "sudo disks op create 64", "sudo disks op delete",
    "sudo disks op format", "sudo disks op resize",
    "sudo disks op move", "sudo disks op split",
    "sudo disks op merge", "sudo disks op label DANE",
    "sudo disks op check", "sudo disks apply", "disks undo"
};
/* Segmenty paska partycji (wspolna geometria rysowania i klikniec).
   Zwraca liczbe segmentow; ostatni moze byc nieprzydzielony
   (slot 0). parts posortowane wg startu przez wywolujacego. */
static int dd_bar_segments(const struct dd_part *parts, int np,
                           unsigned total, int bx, int bw,
                           int *xs, int *ws, int *slots) {
    if (!total) return 0;
    int cx = bx, n = 0;
    unsigned used = 0;
    for (int i = 0; i < np && n < 8; i++) {
        int seg = (int)((u64)bw * parts[i].sectors / total);
        if (seg < 64) seg = 64;
        if (cx + seg > bx + bw) seg = bx + bw - cx;
        if (seg <= 0) break;
        xs[n] = cx; ws[n] = seg; slots[n] = parts[i].slot; n++;
        cx += seg;
        used += parts[i].sectors;
    }
    if (cx < bx + bw && total > used + 2048 && n < 8) {
        xs[n] = cx; ws[n] = bx + bw - cx; slots[n] = 0; n++;
    }
    return n;
}
static void dd_sort_parts(struct dd_part *parts, int np) {
    for (int i = 0; i < np; i++)
        for (int j = i + 1; j < np; j++)
            if (parts[j].start < parts[i].start) {
                struct dd_part t = parts[i];
                parts[i] = parts[j]; parts[j] = t;
            }
}
static void fb_draw_disks(int wx, int wy, int ww, int wh) {
    fb_rect(wx, wy, ww, wh, GUI_YELLOW);
    fb_rect(wx, wy, ww, 30, GUI_GREEN);
    fb_text(wx + 12, wy + 7,
            "Acronis Disk Director - Zarzadzanie dyskami (ArmaniOS)",
            0xFFFFFF);
    { const char *btns[3] = { "_", "[]", "X" };
      const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
      for (int b = 0; b < 3; b++) {
          int bx = wx + ww - 108 + b * 36;
          fb_rect(bx, wy + 5, 32, 20, btn_bg[b]);
          fb_text(bx + (b == 1 ? 8 : 12), wy + 7, btns[b], 0xFFFFFF);
      } }
    /* toolbar operacji */
    for (int i = 0; i < 11; i++) {
        int ox = wx + 12 + i * 81;
        u32 bg = i == 9 ? GUI_GREEN : i == 10 ? GUI_YELLOW_BTN : GUI_YELLOW_PALE;
        fb_rect(ox, wy + 38, 75, 40, bg);
        fb_rect(ox, wy + 38, 75, 4, GUI_GREEN);
        fb_text(ox + 6, wy + 52, dd_toolbar_labels[i],
                i == 9 ? GUI_YELLOW_PALE : GUI_TEXT);
    }
    int sel_disk = diskdirector_selected_disk();
    int sel_part = diskdirector_selected_part();
    /* lista dyskow po lewej */
    fb_rect(wx + 12, wy + 88, 210, 470, GUI_YELLOW_PALE);
    fb_text(wx + 22, wy + 96, "Dyski", GUI_GREEN_DARK);
    const char *disk_names[3] = { "/dev/sda", "/dev/sdb", "/dev/ram0" };
    const char *disk_sub[3] = { "LIVE", "cel MBR", "JRK" };
    for (int i = 0; i < 3; i++) {
        int ry = wy + 118 + i * 54;
        if (i == sel_disk) {
            fb_rect(wx + 16, ry, 202, 48, GUI_GREEN_PALE);
            fb_rect(wx + 16, ry, 202, 3, GUI_GREEN);
        }
        fb_text(wx + 24, ry + 6, disk_names[i], GUI_TEXT);
        char tmp[26]; tmp[0] = 0;
        if (i == 2) scpy(tmp, "JRK ramdysk 256 KiB", 26);
        else {
            struct disk_info di;
            drivers_disk_info_n(i, &di);
            if (di.present) {
                scat(tmp, di.model, 26);
                scat(tmp, " ", 26);
                char nb[12];
                num_str(nb, di.sectors >> 11, 10, 0);
                scat(tmp, nb, 26);
                scat(tmp, " MiB", 26);
            } else scpy(tmp, "(brak dysku)", 26);
        }
        fb_text(wx + 24, ry + 24, tmp, 0x546E7A);
        fb_text(wx + 150, ry + 6, disk_sub[i],
                i == 0 ? 0xC62828 : 0x2E7D32);
    }
    fb_text(wx + 22, wy + 296, "Klik dysku = wybor", 0x546E7A);
    fb_text(wx + 22, wy + 320, "disks select sda|sdb|ram0", 0x546E7A);
    fb_text(wx + 22, wy + 344, "disks part pN", 0x546E7A);
    fb_text(wx + 22, wy + 368, "disks properties", 0x546E7A);
    fb_text(wx + 22, wy + 392, "disks check", 0x546E7A);
    fb_text(wx + 22, wy + 416, "sudo disks op ...", 0x546E7A);
    fb_text(wx + 22, wy + 440, "sudo disks apply", 0x546E7A);
    fb_text(wx + 22, wy + 464, "disks plan / undo", 0x546E7A);
    fb_text(wx + 22, wy + 500, "sda: symulacja", 0xC62828);
    fb_text(wx + 22, wy + 524, "sdb: edycje MBR", 0x2E7D32);
    /* graficzny pasek partycji */
    int bx = wx + 238, bw = ww - 262;
    fb_text(bx, wy + 96, "Pasek partycji (klik segmentu = wybor)",
            GUI_GREEN_DARK);
    struct dd_part parts[8]; unsigned total = 0;
    int np = diskdirector_partitions(parts, 8, &total);
    struct dd_part sorted[8];
    for (int i = 0; i < np; i++) sorted[i] = parts[i];
    dd_sort_parts(sorted, np);
    const u32 cols[] = { 0x42A5F5, 0x66BB6A, 0xFFA726, 0xAB47BC,
                         0x26A69A, 0xEF5350, 0x5C6BC0, 0x8D6E63 };
    fb_rect(bx, wy + 118, bw, 84, 0xCFD8DC);
    if (!np || !total) {
        fb_text(bx + 16, wy + 150,
                "Brak partycji / dysk niedostepny", 0x37474F);
    } else {
        int xs[8], ws[8], slots[8];
        int ns = dd_bar_segments(sorted, np, total, bx, bw,
                                 xs, ws, slots);
        unsigned used = 0;
        for (int i = 0; i < np; i++) used += sorted[i].sectors;
        for (int i = 0; i < ns; i++) {
            if (slots[i] == 0) {
                fb_rect(xs[i] + 2, wy + 120, ws[i] - 4, 80, 0xB0BEC5);
                for (int hx = xs[i] + 8; hx < xs[i] + ws[i] - 8;
                     hx += 14)
                    fb_rect(hx, wy + 120, 3, 80, 0x90A4AE);
                fb_text(xs[i] + 8, wy + 130, "Nieprzydzielone",
                        0x37474F);
                char nb[24]; nb[0] = 0;
                num_str(nb, (total > used + 2048 ?
                             total - used - 2048 : 0) >> 11, 10, 0);
                scat(nb, " MiB", 24);
                fb_text(xs[i] + 8, wy + 152, nb, 0x37474F);
                continue;
            }
            const struct dd_part *pt = &sorted[i];
            fb_rect(xs[i] + 2, wy + 120, ws[i] - 4, 80,
                    cols[(pt->slot - 1) % 8]);
            if (pt->slot == sel_part) {
                fb_rect(xs[i], wy + 118, ws[i], 4, 0xFFFFFF);
                fb_rect(xs[i], wy + 198, ws[i], 4, 0xFFFFFF);
                fb_rect(xs[i], wy + 118, 4, 84, 0xFFFFFF);
                fb_rect(xs[i] + ws[i] - 4, wy + 118, 4, 84, 0xFFFFFF);
                fb_rect(xs[i], wy + 118, ws[i], 2, GUI_TEXT);
                fb_rect(xs[i], wy + 200, ws[i], 2, GUI_TEXT);
            }
            char tmp[24]; scpy(tmp, pt->label, 24);
            fb_text(xs[i] + 8, wy + 128, tmp, 0xFFFFFF);
            fb_text(xs[i] + 8, wy + 148, pt->fs, 0xFFFFFF);
            char nb[24]; nb[0] = 0;
            num_str(nb, pt->sectors >> 11, 10, 0);
            scat(nb, " MiB", 24);
            fb_text(xs[i] + 8, wy + 168, nb, 0xFFFFFF);
            if (pt->name[0] && pt->name[0] != '-')
                fb_text(xs[i] + 8, wy + 186, pt->name, 0xFFFFFF);
        }
    }
    /* tabela partycji */
    int ty0 = wy + 216;
    fb_rect(bx, ty0, bw, 210, 0xFFFFFF);
    fb_rect(bx, ty0, bw, 28, GUI_TEXT);
    const char *cols_h[6] = { "Partycja", "FS", "Rozmiar", "Boot",
                              "Etykieta", "Status" };
    const int cols_x[6] = { 12, 150, 250, 360, 430, 540 };
    for (int c = 0; c < 6; c++)
        fb_text(bx + cols_x[c], ty0 + 6, cols_h[c], 0xFFFFFF);
    const char *status = sel_disk == 0 ? "live, odczyt" :
                         sel_disk == 2 ? "JRK rw" : "cel, MBR";
    for (int i = 0; i < np; i++) {
        int ry = ty0 + 34 + i * 34;
        if (parts[i].slot == sel_part)
            fb_rect(bx + 4, ry - 4, bw - 8, 30, 0xE3F2FD);
        fb_text(bx + cols_x[0], ry, parts[i].label, 0x10222E);
        fb_text(bx + cols_x[1], ry, parts[i].fs, 0x10222E);
        char nb[24]; nb[0] = 0;
        num_str(nb, parts[i].sectors >> 11, 10, 0);
        scat(nb, " MiB", 24);
        fb_text(bx + cols_x[2], ry, nb, 0x10222E);
        fb_text(bx + cols_x[3], ry, parts[i].boot ? "tak" : "-",
                0x10222E);
        fb_text(bx + cols_x[4], ry, parts[i].name, 0x10222E);
        fb_text(bx + cols_x[5], ry, status, 0x10222E);
    }
    if (!np)
        fb_text(bx + 12, ty0 + 40, "(brak partycji)", 0x546E7A);
    /* panel operacji oczekujacych */
    int py = wy + 438;
    fb_rect(bx, py, bw, 120, 0xFFF8E1);
    fb_rect(bx, py, bw, 26, 0xEF6C00);
    char hdr[64]; hdr[0] = 0;
    scat(hdr, "Operacje oczekujace (plan): ", 64);
    { char nb[12]; num_str(nb, (u64)diskdirector_pending_count(),
                           10, 0); scat(hdr, nb, 64); }
    scat(hdr, "  - Zastosuj/Cofnij na toolbarze", 64);
    fb_text(bx + 12, py + 5, hdr, 0xFFFFFF);
    int pc = diskdirector_pending_count();
    if (!pc)
        fb_text(bx + 12, py + 38,
                "(brak - kliknij operacje na toolbarze albo "
                "sudo disks op ...)", 0x546E7A);
    for (int i = 0; i < pc && i < 4; i++) {
        char pl[64];
        diskdirector_pending_line(i, pl, sizeof(pl));
        char row[72]; row[0] = 0;
        scat(row, "* ", 72); scat(row, pl, 72);
        fb_text(bx + 12, py + 38 + i * 20, row, 0x10222E);
    }
    /* pasek statusu */
    int sy = wy + wh - 92;
    fb_rect(wx + 12, sy, ww - 24, 26, GUI_TEXT);
    char st[110]; st[0] = 0;
    scat(st, "Wybrany: ", 110);
    scat(st, disk_names[sel_disk], 110);
    scat(st, " p", 110);
    { char nb[8]; num_str(nb, (u64)sel_part, 10, 0); scat(st, nb, 110); }
    scat(st, " | Plan: ", 110);
    { char nb[8]; num_str(nb, (u64)pc, 10, 0); scat(st, nb, 110); }
    scat(st, " operacji | op/apply: sudo, audyt security | "
             "sda chroniony (symulacja)", 110);
    fb_text(wx + 22, sy + 5, st, 0xFFFFFF);
}
/* Okno Programy: lista getit (lewa) i python-pip (prawa),
   status kolorami: zielony aktualny, pomaranczowy aktualizacja,
   szary dostepny. */
static void fb_draw_programy(int wx, int wy, int ww, int wh) {
    fb_rect(wx, wy, ww, wh, GUI_YELLOW);
    fb_rect(wx, wy, ww, 28, 0x2E7D32);
    fb_text(wx + 10, wy + 6, "Programy - instalacja/aktualizacja (getit + python-pip)", 0xFFFFFF);
    { const char *btns[3] = { "_", "[]", "X" };
      const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
      for (int b = 0; b < 3; b++) {
          int bx = wx + ww - 108 + b * 36;
          fb_rect(bx, wy + 4, 32, 20, btn_bg[b]);
          fb_text(bx + (b == 1 ? 8 : 12), wy + 6, btns[b], 0xFFFFFF);
      } }
    int colw = (ww - 36) / 2;
    fb_rect(wx + 12, wy + 42, colw, wh - 96, GUI_YELLOW_PALE);
    fb_rect(wx + 24 + colw, wy + 42, colw, wh - 96, GUI_GREEN_PALE);
    fb_text(wx + 24, wy + 52, "GETIT (sudo getit install/upgrade)", 0x2E7D32);
    int ty = wy + 84;
    for (int i = 0; i < getit_pkg_count(); i++) {
        u32 dot = !getit_pkg_installed(i) ? 0x9E9E9E :
                  getit_pkg_upgraded(i) ? 0x43A047 : 0xFB8C00;
        fb_circle(wx + 34, ty + 7, 6, dot);
        char line[56]; line[0] = 0;
        scat(line, getit_pkg_name(i), 56); scat(line, " ", 56);
        scat(line, getit_pkg_installed_version(i), 56);
        if (getit_pkg_installed(i) && !getit_pkg_upgraded(i)) {
            scat(line, " -> ", 56);
            scat(line, getit_pkg_update_version(i), 56);
        }
        fb_text(wx + 50, ty, line, 0x10222E);
        char tmp[52]; scpy(tmp, getit_pkg_desc(i), 52);
        fb_text(wx + 50, ty + 20, tmp, 0x546E7A);
        ty += 52;
    }
    int rx = wx + 24 + colw;
    fb_text(rx + 12, wy + 52, "PYTHON-PIP (pip install/--upgrade)", 0x1565C0);
    ty = wy + 84;
    for (int i = 0; i < pip_count(); i++) {
        struct pip_info pi; pip_info_at(i, &pi);
        u32 dot = !pi.installed ? 0x9E9E9E :
                  pi.upgraded ? 0x43A047 : 0xFB8C00;
        fb_circle(rx + 22, ty + 7, 6, dot);
        char line[56]; line[0] = 0;
        scat(line, pi.name, 56); scat(line, " ", 56);
        scat(line, pi.installed && pi.upgraded
             ? pi.update_version : pi.version, 56);
        if (pi.installed && !pi.upgraded) {
            scat(line, " -> ", 56); scat(line, pi.update_version, 56);
        }
        fb_text(rx + 38, ty, line, 0x10222E);
        char tmp[52]; scpy(tmp, pi.desc, 52);
        fb_text(rx + 38, ty + 20, tmp, 0x546E7A);
        ty += 52;
    }
    fb_text(wx + 16, wy + wh - 40,
            "Zielony=aktualny  Pomaranczowy=aktualizacja  Szary=dostepny",
            0x37474F);
    fb_text(wx + 16, wy + wh - 20,
            "sudo getit install calc | sudo getit upgrade calc | pip install requests",
            0x37474F);
}

/* Okno Szachy (framebuffer): plansza 8x8 z figurami (litery),
   wspolrzedne, status partii i podpowiedzi komend. */
static void fb_draw_chess(int x, int y, int w, int h) {
    fb_rect(x, y, w, h, GUI_YELLOW);
    fb_rect(x, y, w, 26, GUI_GREEN);
    fb_text(x + 10, y + 5, "Szachy (GUI)", 0xFFFFFF);
    const char *btns[3] = { "_", "[]", "X" };
    const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
    for (int b = 0; b < 3; b++) {
        int bx = x + w - 108 + b * 36;
        fb_rect(bx, y + 3, 32, 20, btn_bg[b]);
        fb_text(bx + (b == 1 ? 8 : 12), y + 5, btns[b], 0xFFFFFF);
    }
    char pieces[64], status[96], detail[96];
    chess_gui_board(pieces, status, sizeof(status),
                    detail, sizeof(detail));
    int bx = x + 44, by = y + 56, sq = 66;
    fb_rect(bx - 8, by - 8, sq * 8 + 16, sq * 8 + 16, 0x5D4037);
    for (int r = 0; r < 8; r++)
        for (int f = 0; f < 8; f++) {
            u32 col = (r + f) % 2 == 0 ? 0xF0D9B5 : 0xB58863;
            fb_rect(bx + f * sq, by + r * sq, sq, sq, col);
            char pc = pieces[r * 8 + f];
            if (pc != '.') {
                char t[2] = { pc, 0 };
                int white = pc >= 'A' && pc <= 'Z';
                /* cien + litera figury (biale jasne, czarne ciemne) */
                fb_text_big(bx + f * sq + 22, by + r * sq + 10, t,
                            white ? 0x333333 : 0xEEEEEE, 3);
                fb_text_big(bx + f * sq + 20, by + r * sq + 8, t,
                            white ? 0xFFFFFF : 0x111111, 3);
            }
        }
    for (int f = 0; f < 8; f++) {
        char t[2] = { (char)('a' + f), 0 };
        fb_text(bx + f * sq + 29, by + sq * 8 + 12, t, 0x10222E);
        char rn[2] = { (char)('8' - f), 0 };
        fb_text(bx - 24, by + f * sq + 25, rn, 0x10222E);
    }
    int px = bx + sq * 8 + 36, py = by + 8;
    fb_text(px, py, "SZACHY", 0x10222E); py += 30;
    fb_text(px, py, status, 0x10222E); py += 24;
    fb_text(px, py, detail, 0x10222E); py += 40;
    const char *hints[] = {
        "Terminal: szachy",
        "Ruch: szachy e2e4",
        "Vs agent: szachy vs local",
        "Auto: szachy auto",
        "  local obserwator",
        "Turniej: szachy turniej",
        "PGN: szachy partia",
        "Nauka: agents learn",
        "  raport",
        "",
        "Silnik: minimax",
        "alfa-beta, gleb. 2-3.",
        "Samonauka: wagi TD",
        "kazdego agenta.",
    };
    for (unsigned i = 0; i < sizeof(hints) / sizeof(hints[0]); i++) {
        fb_text(px, py, hints[i], 0x37474F);
        py += 22;
    }
}

/* Okna multimedialne GIMP/VLC/GOM Audio (4.4): GIMP rysuje
   prawdziwe plotno z warstw, VLC ekran ze stozkiem i paskiem
   postepu, GOM Audio slupki equalizera; linie GUI pod spodem. */
static void fb_draw_media(int which, int x, int y, int w, int h) {
    u32 bg = which == 26 ? 0x3E2723 : which == 27 ? 0x212121 : 0x10222E;
    fb_rect(x, y, w, h, GUI_YELLOW);
    fb_rect(x, y, w, 26, GUI_GREEN);
    fb_text(x + 10, y + 5, app_title(which), 0xFFFFFF);
    const char *btns[3] = { "_", "[]", "X" };
    const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
    for (int b = 0; b < 3; b++) {
        int bx = x + w - 108 + b * 36;
        fb_rect(bx, y + 3, 32, 20, btn_bg[b]);
        fb_text(bx + (b == 1 ? 8 : 12), y + 5, btns[b], 0xFFFFFF);
    }
    if (which == 26) {
        /* pasek narzedzi + paleta po lewej, plotno w srodku */
        fb_rect(x + 16, y + 44, 92, 420, 0x4E342E);
        const char *tools[] = { "Pedzel", "Linia", "Prostok.",
                                "Kolo", "Wypeln.", "Filtry",
                                "Warstwy", "Cofnij" };
        for (int i = 0; i < 8; i++) {
            fb_rect(x + 24, y + 56 + i * 44, 76, 34, 0x6D4C41);
            fb_text(x + 30, y + 65 + i * 44, tools[i], 0xFFFFFF);
        }
        const u32 pal[] = { 0xE53935, 0x43A047, 0x1E88E5, 0xFDD835,
                            0x6D4AFF, 0x000000, 0xFFFFFF, 0xFB8C00 };
        for (int i = 0; i < 8; i++)
            fb_rect(x + 24 + (i % 4) * 20, y + 416 + (i / 4) * 22,
                    16, 16, pal[i]);
        int cw = gimp_canvas_w(), ch = gimp_canvas_h();
        int scale = 512 / cw; if (scale < 1) scale = 1;
        int cx = x + 140, cy = y + 56;
        fb_rect(cx - 6, cy - 6, cw * scale + 12, ch * scale + 12,
                0x263238);
        for (int py = 0; py < ch; py++)
            for (int px = 0; px < cw; px++)
                fb_rect(cx + px * scale, cy + py * scale,
                        scale, scale, gimp_canvas_pixel(px, py));
        char lines[16][72];
        int ln = gimp_gui_lines(lines, 16);
        int ly = cy + ch * scale + 28;
        for (int i = 0; i < ln && ly < y + h - 24; i++, ly += 20)
            fb_text(cx, ly, lines[i], 0x10222E);
        return;
    }
    /* VLC / GOM Audio: ekran + pasek postepu + lista */
    int state, pos, dur, vol;
    media_player_state(which, &state, &pos, &dur, &vol);
    fb_rect(x + 60, y + 48, w - 120, 300, bg);
    if (which == 27) {          /* stozek VLC na ekranie */
        int cx = x + w / 2, cy = y + 90;
        for (int r = 0; r < 150; r++) {
            int wdt = 24 + r;
            fb_rect(cx - wdt / 2, cy + r, wdt, 1,
                    (r / 30) % 2 ? 0xFFFFFF : 0xF57C00);
        }
        fb_rect(cx - 95, cy + 152, 190, 16, 0xF57C00);
    } else {                    /* slupki equalizera GOM */
        const u32 cols[] = { 0x43A047, 0xFDD835, 0xFB8C00,
                             0xE53935, 0x1E88E5 };
        for (int i = 0; i < 24; i++) {
            int bh = state == 1 ? 40 + (i * 37 + pos * 13) % 180
                                : 30;
            fb_rect(x + 110 + i * 30, y + 330 - bh, 20, bh,
                    cols[i % 5]);
        }
    }
    fb_text(x + 70, y + 58,
            state == 1 ? "PLAY" : state == 2 ? "PAUZA" : "STOP",
            0x7EE787);
    int bw = w - 120;
    fb_rect(x + 60, y + 368, bw, 14, 0xB0BEC5);
    if (dur > 0)
        fb_rect(x + 60, y + 368, bw * pos / dur, 14, 0xF57C00);
    char lines[16][72];
    int ln = which == 27 ? vlc_gui_lines(lines, 16)
                         : gom_gui_lines(lines, 16);
    int ly = y + 404;
    for (int i = 0; i < ln && ly < y + h - 24; i++, ly += 20)
        fb_text(x + 60, ly, lines[i], 0x10222E);
}
/* Okno Rufusa (4.9): pola jak w Rufusie (urzadzenie, obraz,
   schemat, system docelowy), pasek postepu i przycisk START. */
static void fb_draw_rufus(int x, int y, int w, int h) {
    fb_rect(x, y, w, h, GUI_YELLOW);
    fb_rect(x, y, w, 26, GUI_GREEN);
    fb_text(x + 10, y + 5, app_title(31), 0xFFFFFF);
    const char *btns[3] = { "_", "[]", "X" };
    const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
    for (int b = 0; b < 3; b++) {
        int bx = x + w - 108 + b * 36;
        fb_rect(bx, y + 3, 32, 20, btn_bg[b]);
        fb_text(bx + (b == 1 ? 8 : 12), y + 5, btns[b], 0xFFFFFF);
    }
    /* pendrive po lewej */
    fb_rect(x + 70, y + 60, 60, 44, 0xB0BEC5);
    fb_rect(x + 82, y + 72, 12, 20, 0x37474F);
    fb_rect(x + 106, y + 72, 12, 20, 0x37474F);
    fb_rect(x + 52, y + 104, 96, 190, 0x00838F);
    fb_rect(x + 88, y + 150, 24, 70, 0xFFFFFF);
    fb_rect(x + 72, y + 210, 56, 20, 0xFFFFFF);
    fb_text(x + 64, y + 310, "pendrive USB", 0x37474F);
    fb_text(x + 80, y + 332, "/dev/sdb", 0x37474F);
    /* pola wyboru z linii GUI */
    char lines[16][72];
    int ln = rufus_gui_lines(lines, 16);
    int ly = y + 52;
    for (int i = 1; i < ln && ly < y + h - 120; i++, ly += 34) {
        fb_rect(x + 200, ly, w - 240, 28, GUI_YELLOW_FIELD);
        fb_rect(x + 200, ly, w - 240, 2, 0xB0BEC5);
        fb_text(x + 212, ly + 6, lines[i], 0x10222E);
    }
    /* pasek postepu + START */
    int bw = w - 240;
    fb_rect(x + 200, y + h - 104, bw, 18, 0xB0BEC5);
    if (rufus_progress() > 0)
        fb_rect(x + 200, y + h - 104, bw * rufus_progress() / 100,
                18, rufus_done() ? 0x43A047 : 0x00838F);
    fb_rect(x + w - 220, y + h - 72, 180, 44,
            rufus_done() ? GUI_GREEN_BTN : GUI_GREEN_DARK);
    fb_text(x + w - 164, y + h - 58,
            rufus_done() ? "GOTOWE" : "START", 0xFFFFFF);
    fb_text(x + 200, y + h - 58,
            "sudo rufus write ZAPISZ (kasuje pendrive!)",
            GUI_YELLOW_BTN);
}


/* Dopieszczony panel GUI Agentow (ROBIN 5.6): lista agentow
   po lewej, wybrany agent i formularz po prawej. Pola wyboru
   (filtr, uprawnienie, rodzaj i rola nowego agenta) sa
   rozwijanymi menu (dropdown), uprawnienia maja checkboxy
   [x]/[ ], a dodawanie/usuwanie agenta oraz nadawanie/
   odbieranie uprawnienia odbywa sie przyciskami +/-.
   Geometria wspolna dla rysowania i klikniec myszy. */
static int gui_in_rect(int x, int y, int rx, int ry, int rw, int rh) {
    return x >= rx && x < rx + rw && y >= ry && y < ry + rh;
}
static void agents_field_rect(int dd, int *x, int *y, int *w, int *h) {
    /* okno Agentow zawsze 84,36,920,660 (jak Brave/Atom) */
    switch (dd) {
    case AGENTS_DD_FILTER: *x = 108; *y = 124; *w = 240; *h = 36; break;
    case AGENTS_DD_PERM:   *x = 676; *y = 288; *w = 196; *h = 38; break;
    case AGENTS_DD_KIND:   *x = 676; *y = 404; *w = 280; *h = 36; break;
    default:               *x = 676; *y = 480; *w = 280; *h = 36; break;
    }
}
static int agents_option_h(int dd) {
    return dd == AGENTS_DD_KIND ? 24 :
           dd == AGENTS_DD_FILTER ? 30 : 28;
}
static void agents_dropdown_rect(int dd, int *x, int *y,
                                 int *w, int *h) {
    int fx, fy, fw, fh;
    agents_field_rect(dd, &fx, &fy, &fw, &fh);
    *x = fx; *y = fy + fh + 4;
    *w = dd == AGENTS_DD_PERM ? 280 : fw;
    *h = agents_gui_dropdown_count() * agents_option_h(dd) + 4;
}
static void fb_dropdown_field(int x, int y, int w, int h,
                              const char *label, const char *value,
                              int open) {
    fb_rect(x, y, w, h, GUI_YELLOW_FIELD);
    fb_rect(x, y, w, 2, open ? GUI_GREEN_DARK : GUI_GREEN);
    fb_rect(x, y + h - 2, w, 2, open ? GUI_GREEN_DARK : GUI_GREEN);
    fb_rect(x, y, 2, h, open ? GUI_GREEN_DARK : GUI_GREEN);
    fb_rect(x + w - 2, y, 2, h, open ? GUI_GREEN_DARK : GUI_GREEN);
    char text[64]; text[0] = 0;
    scat(text, label, sizeof(text)); scat(text, ": ", sizeof(text));
    scat(text, value, sizeof(text));
    char tmp[40]; scpy(tmp, text, sizeof(tmp));
    fb_text(x + 10, y + h / 2 - 8, tmp, GUI_TEXT);
    fb_rect(x + w - 34, y + 2, 32, h - 4,
            open ? GUI_GREEN_DARK : GUI_GREEN);
    fb_text(x + w - 22, y + h / 2 - 8, "v",
            GUI_YELLOW_PALE);
}
static void fb_gui_button(int x, int y, int w, int h,
                          const char *label, u32 bg) {
    fb_rect(x, y, w, h, bg);
    fb_rect(x, y, w, 3, GUI_YELLOW_PALE);
    fb_rect(x, y + h - 3, w, 3, GUI_GREEN_DARK);
    fb_rect(x, y, 3, h, GUI_GREEN_DARK);
    fb_rect(x + w - 3, y, 3, h, GUI_GREEN_DARK);
    int tx = x + (w - slen(label) * 8) / 2;
    if (tx < x + 4) tx = x + 4;
    fb_text(tx, y + h / 2 - 8, label,
            bg == GUI_YELLOW_BTN ? GUI_TEXT : GUI_YELLOW_PALE);
}
static void fb_draw_agents(int x, int y, int w, int h) {
    struct agents_gui_state st;
    agents_gui_get_state(&st);
    fb_rect(x, y, w, h, GUI_YELLOW);
    fb_rect(x, y, w, 26, GUI_GREEN);
    fb_text(x + 10, y + 5, "Agenci AI (GUI) - dropdowny i +/-",
            0xFFFFFF);
    const char *btns[3] = { "_", "[]", "X" };
    const u32 btn_bg[3] = { 0x455A64, 0x455A64, GUI_YELLOW_BTN };
    for (int b = 0; b < 3; b++) {
        int bx = x + w - 108 + b * 36;
        fb_rect(bx, y + 3, 32, 20, btn_bg[b]);
        fb_text(bx + (b == 1 ? 8 : 12), y + 5, btns[b], 0xFFFFFF);
    }
    /* lewy panel: filtr (dropdown) + lista agentow */
    fb_rect(x + 24, y + 48, 520, 560, GUI_YELLOW_PALE);
    fb_rect(x + 24, y + 48, 520, 3, GUI_GREEN);
    fb_text(x + 40, y + 62, "Lista agentow", GUI_GREEN_DARK);
    fb_text(x + 360, y + 62, "klik = zaznacz", GUI_TEXT_MUTED);
    { int fx, fy, fw, fh;
      agents_field_rect(AGENTS_DD_FILTER, &fx, &fy, &fw, &fh);
      fb_dropdown_field(fx, fy, fw, fh, "Filtr", st.filter,
                        st.dropdown == AGENTS_DD_FILTER); }
    fb_text(x + 40, y + 140, "Stan   Agent            Rodzaj / rola",
            GUI_GREEN);
    struct agents_gui_item items[16];
    int n = agents_gui_items(items, 16);
    for (int i = 0; i < n; i++) {
        int ry = y + 164 + i * 27;
        if (items[i].selected)
            fb_rect(x + 32, ry, 504, 25, GUI_YELLOW);
        fb_rect(x + 40, ry + 3, 44, 19,
                items[i].enabled ? GUI_GREEN_BTN : GUI_YELLOW_BTN);
        fb_text(x + 48, ry + 5, items[i].enabled ? "ON" : "off",
                0xFFFFFF);
        char tmp[36]; scpy(tmp, items[i].name, sizeof(tmp));
        fb_text(x + 96, ry + 5, tmp, GUI_TEXT);
        char detail[48]; detail[0] = 0;
        scat(detail, items[i].kind, sizeof(detail));
        scat(detail, " / ", sizeof(detail));
        scat(detail, items[i].role, sizeof(detail));
        scat(detail, items[i].builtin ? " [wbud.]" : " [dodany]",
             sizeof(detail));
        scpy(tmp, detail, sizeof(tmp));
        fb_text(x + 272, ry + 5, tmp, GUI_TEXT_MUTED);
    }
    if (!n)
        fb_text(x + 40, y + 170, "(brak agentow dla tego filtra)",
                GUI_TEXT_MUTED);
    /* prawy panel: wybrany agent, uprawnienie, nowy agent */
    fb_rect(x + 568, y + 48, 328, 560, GUI_GREEN_PALE);
    fb_rect(x + 568, y + 48, 328, 3, GUI_GREEN);
    fb_text(x + 592, y + 62, "Wybrany agent", GUI_GREEN_DARK);
    { char tmp[20]; scpy(tmp, st.selected, sizeof(tmp));
      fb_text_big(x + 592, y + 86, tmp, GUI_TEXT, 2); }
    { char detail[64]; detail[0] = 0;
      scat(detail, st.selected_kind, sizeof(detail));
      scat(detail, " / ", sizeof(detail));
      scat(detail, st.selected_role, sizeof(detail));
      char tmp[40]; scpy(tmp, detail, sizeof(tmp));
      fb_text(x + 592, y + 124, tmp, GUI_TEXT_MUTED); }
    fb_text(x + 592, y + 146,
            st.selected_builtin ? "wbudowany - tylko wylaczysz"
                                : "dodany - mozesz usunac [-]",
            GUI_TEXT_MUTED);
    fb_gui_button(x + 592, y + 168, 280, 38,
                  st.selected_enabled ? "Wylacz agenta"
                                      : "Wlacz agenta",
                  st.selected_enabled ? GUI_GREEN : GUI_GREEN_BTN);
    fb_text(x + 592, y + 228, "Uprawnienie (rozwijane menu):",
            GUI_GREEN_DARK);
    { int fx, fy, fw, fh;
      agents_field_rect(AGENTS_DD_PERM, &fx, &fy, &fw, &fh);
      fb_dropdown_field(fx, fy, fw, fh, st.perm,
                        st.perm_on ? "ON" : "off",
                        st.dropdown == AGENTS_DD_PERM); }
    fb_gui_button(x + 796, y + 252, 38, 38, "+", GUI_GREEN_BTN);
    fb_gui_button(x + 840, y + 252, 38, 38, "-", GUI_YELLOW_BTN);
    fb_text(x + 592, y + 302, "[+] nadaj  [-] odbierz uprawnienie",
            GUI_TEXT_MUTED);
    fb_text(x + 592, y + 330, "Nowy agent:", GUI_GREEN_DARK);
    fb_text(x + 592, y + 352, "Rodzaj (rozwijane menu):", GUI_TEXT_MUTED);
    { int fx, fy, fw, fh;
      agents_field_rect(AGENTS_DD_KIND, &fx, &fy, &fw, &fh);
      fb_dropdown_field(fx, fy, fw, fh, "Rodzaj", st.new_kind,
                        st.dropdown == AGENTS_DD_KIND); }
    fb_text(x + 592, y + 428, "Rola (rozwijane menu):", GUI_TEXT_MUTED);
    { int fx, fy, fw, fh;
      agents_field_rect(AGENTS_DD_ROLE, &fx, &fy, &fw, &fh);
      fb_dropdown_field(fx, fy, fw, fh, "Rola", st.new_role,
                        st.dropdown == AGENTS_DD_ROLE); }
    fb_gui_button(x + 592, y + 500, 136, 48, "+ Dodaj", GUI_GREEN_BTN);
    fb_gui_button(x + 736, y + 500, 136, 48, "- Usun", GUI_YELLOW_BTN);
    fb_text(x + 592, y + 560, "Zmiany: sudo (haslo), audyt:",
            GUI_TEXT_MUTED);
    fb_text(x + 592, y + 582, "agents log", GUI_TEXT_MUTED);
    /* otwarte rozwijane menu na wierzchu paneli */
    if (st.dropdown != AGENTS_DD_NONE) {
        int dx, dy, dw, dh;
        agents_dropdown_rect(st.dropdown, &dx, &dy, &dw, &dh);
        fb_rect(dx - 2, dy - 2, dw + 4, dh + 4, GUI_GREEN_DARK);
        fb_rect(dx, dy, dw, dh, GUI_YELLOW_FIELD);
        int oh = agents_option_h(st.dropdown);
        int count = agents_gui_dropdown_count();
        for (int i = 0; i < count; i++) {
            char value[24], label[64]; int current;
            agents_gui_dropdown_option(i, value, sizeof(value),
                                       label, sizeof(label),
                                       &current);
            int oy = dy + 2 + i * oh;
            if (current) fb_rect(dx + 2, oy, dw - 4, oh - 2,
                                 GUI_GREEN_PALE);
            char tmp[32]; scpy(tmp, label, sizeof(tmp));
            fb_text(dx + 10, oy + oh / 2 - 8, tmp, GUI_TEXT);
            if (current)
                fb_text(dx + dw - 22, oy + oh / 2 - 8, "<",
                        GUI_GREEN_DARK);
        }
    }
}

/* Jedna ikona pulpitu z rejestru (5.1): kafelek Material +
   glif aplikacji + etykieta; pozycja z autorozmieszczania
   (siatka slotow) albo ukladu recznego. */
static void fb_draw_desk_icon(int icon, int x, int y, int label) {
    u32 bg = desk_icons[icon].bg, w = 0xFFFFFF;
    if (label) {   /* drugi przebieg: tylko etykieta na wierzchu */
        int lx = x + 24 - slen(desk_icons[icon].name) * 4;
        if (lx < 2) lx = 2;
        fb_text(lx, y + 40, desk_icons[icon].name, 0xFFFFFF);
        return;
    }
    fb_rect(x + 4, y, 40, 40, bg);
    fb_rect(x, y + 4, 48, 32, bg);
    switch (icon) {
    case 0: fb_text(x + 12, y + 16, ">_", w); break;
    case 1:
        fb_rect(x + 10, y + 10, 28, 28, w);
        fb_rect(x + 14, y + 14, 20, 20, bg);
        fb_rect(x + 21, y + 21, 6, 6, w); break;
    case 2:
        fb_rect(x + 10, y + 14, 28, 4, w);
        fb_rect(x + 15, y + 22, 18, 4, w);
        fb_rect(x + 20, y + 30, 8, 4, w);
        fb_rect(x + 22, y + 38, 4, 4, w); break;
    case 3:
        fb_rect(x + 19, y + 9, 10, 10, w);
        fb_rect(x + 12, y + 24, 24, 14, w); break;
    case 4:
        fb_rect(x + 13, y + 8, 22, 24, w);
        fb_rect(x + 18, y + 32, 12, 8, w);
        fb_text(x + 20, y + 16, "v", bg); break;
    case 5:
        fb_rect(x + 8, y + 16, 32, 22, w);
        fb_rect(x + 8, y + 11, 14, 6, w); break;
    case 6:
        fb_rect(x + 9, y + 32, 24, 6, w);
        fb_rect(x + 27, y + 18, 6, 20, w);
        fb_rect(x + 12, y + 12, 6, 6, 0xE53935); break;
    case 7:   /* Brave: pomaranczowy lew (glowa) */
        fb_rect(x + 11, y + 8, 26, 30, w);
        fb_rect(x + 16, y + 16, 5, 5, bg);
        fb_rect(x + 27, y + 16, 5, 5, bg);
        fb_rect(x + 18, y + 28, 12, 4, bg); break;
    case 8:
        fb_rect(x + 10, y + 28, 7, 12, w);
        fb_rect(x + 20, y + 20, 7, 20, w);
        fb_rect(x + 30, y + 12, 7, 28, w); break;
    case 9:
        fb_rect(x + 13, y + 13, 22, 22, w);
        fb_rect(x + 19, y + 19, 10, 10, bg);
        fb_rect(x + 8, y + 20, 5, 3, w); fb_rect(x + 35, y + 20, 5, 3, w);
        fb_rect(x + 20, y + 8, 3, 5, w); fb_rect(x + 20, y + 35, 3, 5, w);
        break;
    case 10:
        fb_rect(x + 21, y + 8, 6, 18, w);
        fb_rect(x + 14, y + 22, 20, 6, w);
        fb_rect(x + 10, y + 34, 28, 6, w); break;
    case 11:
        fb_rect(x + 8, y + 10, 15, 24, w);
        fb_rect(x + 25, y + 10, 15, 24, w); break;
    case 12:
        fb_rect(x + 9, y + 14, 30, 24, w);
        fb_rect(x + 9, y + 20, 30, 4, bg); break;
    case 13:
        fb_circle(x + 24, y + 20, 5, w);
        fb_rect(x + 8, y + 18, 32, 3, w);
        fb_rect(x + 22, y + 6, 3, 30, w);
        fb_rect(x + 12, y + 10, 3, 22, w);
        fb_rect(x + 33, y + 10, 3, 22, w); break;
    case 14:  /* Programy: torba sklepu */
        fb_rect(x + 12, y + 14, 24, 18, w);
        fb_rect(x + 18, y + 8, 12, 8, w);
        fb_rect(x + 20, y + 20, 8, 8, bg); break;
    case 15: case 16:   /* edytory: kartka */
        fb_rect(x + 14, y + 8, 20, 26, w);
        fb_rect(x + 17, y + 13, 14, 2, bg);
        fb_rect(x + 17, y + 18, 14, 2, bg);
        fb_rect(x + 17, y + 23, 10, 2, bg); break;
    case 17:  /* Remmina: monitor */
        fb_rect(x + 10, y + 10, 28, 20, w);
        fb_rect(x + 14, y + 14, 20, 12, bg);
        fb_rect(x + 20, y + 32, 8, 4, w); break;
    case 18:  /* PuTTY */
        fb_text(x + 12, y + 14, ">_", w);
        fb_rect(x + 10, y + 30, 28, 3, 0x7EE787); break;
    case 19:  /* Szachy: szachownica */
        for (int r = 0; r < 4; r++)
            for (int f = 0; f < 4; f++)
                fb_rect(x + 8 + f * 8, y + 4 + r * 8, 8, 8,
                        (r + f) % 2 == 0 ? 0xF0D9B5 : 0xB58863);
        break;
    case 20: fb_text_big(x + 14, y + 4, "G", w, 2); break;
    case 21: fb_text_big(x + 14, y + 4, "X", w, 2); break;
    case 22: fb_text_big(x + 14, y + 4, "C", w, 2); break;
    case 23: fb_text_big(x + 14, y + 4, "O", w, 2); break;
    case 24:  /* Proton Mail: koperta */
        fb_rect(x + 9, y + 12, 30, 20, w);
        fb_rect(x + 12, y + 15, 24, 3, bg);
        fb_rect(x + 18, y + 18, 12, 3, bg); break;
    case 25:  /* GIMP: pedzel */
        fb_rect(x + 30, y + 6, 6, 18, w);
        fb_rect(x + 24, y + 22, 14, 6, w);
        fb_rect(x + 18, y + 28, 10, 8, 0xE53935); break;
    case 26:  /* VLC: stozek */
        for (int r = 0; r < 24; r++) {
            int wdt = 6 + r;
            fb_rect(x + 24 - wdt / 2, y + 8 + r, wdt, 1,
                    (r / 6) % 2 ? w : 0xF57C00);
        }
        fb_rect(x + 10, y + 32, 28, 5, w); break;
    case 27:  /* GOM Audio: nutka */
        fb_rect(x + 28, y + 8, 4, 22, w);
        fb_rect(x + 28, y + 8, 12, 6, w);
        fb_circle(x + 24, y + 32, 7, w); break;
    case 28:  /* Zegar */
        fb_circle(x + 24, y + 20, 17, w);
        fb_circle(x + 24, y + 20, 14, bg);
        fb_rect(x + 23, y + 9, 3, 12, w);
        fb_rect(x + 24, y + 19, 10, 3, w); break;
    case 29:  /* Ustawienia: trybik */
        fb_circle(x + 24, y + 20, 15, w);
        fb_circle(x + 24, y + 20, 9, bg);
        fb_rect(x + 21, y + 2, 6, 8, w);
        fb_rect(x + 21, y + 30, 6, 8, w);
        fb_rect(x + 6, y + 17, 8, 6, w);
        fb_rect(x + 34, y + 17, 8, 6, w); break;
    case 31:  /* Dzwiek: glosnik */
        fb_rect(x + 8, y + 16, 8, 10, w);
        fb_rect(x + 16, y + 12, 6, 18, w);
        fb_rect(x + 26, y + 14, 4, 14, w);
        fb_rect(x + 33, y + 10, 4, 22, w); break;
    default:  /* Rufus: pendrive USB */
        fb_rect(x + 18, y + 4, 12, 10, w);
        fb_rect(x + 20, y + 7, 3, 4, bg);
        fb_rect(x + 25, y + 7, 3, 4, bg);
        fb_rect(x + 15, y + 14, 18, 22, w);
        fb_rect(x + 21, y + 18, 6, 10, bg);
        fb_rect(x + 18, y + 26, 12, 4, bg); break;
    }
}

/* Pasek kontrolek GUI (5.7) na dole okna kazdego programu:
   pole wyboru (dropdown) + przyciski +/- jak w Agentach.
   Otwarte menu rysowane nad paskiem, opcje z checkboxami. */
static void fb_draw_gui_controls(int which) {
    const struct gui_ctl *c = gui_ctl_of(which);
    if (!c) return;
    int bx, by, bw, bh;
    gui_bar_rect(which, &bx, &by, &bw, &bh);
    fb_rect(bx, by, bw, bh, GUI_GREEN_PALE);
    fb_rect(bx, by, bw, 3, GUI_YELLOW_BTN);
    fb_rect(bx, by + bh - 3, bw, 3, GUI_GREEN);
    int fx, fy, fw, fh;
    gui_field_rect(which, &fx, &fy, &fw, &fh);
    fb_dropdown_field(fx, fy, fw, fh, c->field,
                      gui_sel_value(which),
                      gui_open_app == which);
    int px, py, pw, ph;
    gui_plus_rect(which, &px, &py, &pw, &ph);
    fb_gui_button(px, py, pw, ph, c->plus_label, GUI_GREEN_BTN);
    int mx, my, mw, mh;
    gui_minus_rect(which, &mx, &my, &mw, &mh);
    fb_gui_button(mx, my, mw, mh, c->minus_label, GUI_YELLOW_BTN);
    { int ax, ay, aw, ah;
      gui_action_rect(which, &ax, &ay, &aw, &ah);
      fb_gui_button(ax, ay, aw, ah, "Wykonaj", GUI_GREEN_DARK); }
    if (gui_open_app == which) {
        int dx, dy, dw, dh;
        gui_menu_rect(which, &dx, &dy, &dw, &dh);
        fb_rect(dx, dy, dw, dh, GUI_YELLOW_FIELD);
        fb_rect(dx, dy, dw, 2, GUI_GREEN);
        fb_rect(dx, dy + dh - 2, dw, 2, GUI_GREEN);
        fb_rect(dx, dy, 2, dh, GUI_GREEN);
        fb_rect(dx + dw - 2, dy, 2, dh, GUI_GREEN);
        for (int i = 0; i < c->nopts; i++) {
            int oy = dy + 2 + i * 26;
            if (i == gui_sel[which])
                fb_rect(dx + 2, oy, dw - 4, 26, GUI_GREEN_PALE);
            char line[64]; line[0] = 0;
            scat(line, i == gui_sel[which] ? "[x] " : "[ ] ",
                 sizeof(line));
            scat(line, c->opts[i].value, sizeof(line));
            fb_text(dx + 12, oy + 5, line, GUI_TEXT);
        }
    }
}
static int draw_fb(int verbose) {


    if (!fb_init()) {
        kputs("desktop fb: brak framebuffera VGA/VBE na PCI\n");
        return 1;
    }

    if (wallpaper_on) fb_draw_wallpaper();   /* tapeta: bialy wegorz */
    else fb_rect(0, 0, FB_W, FB_H, 0x1B3A4B); /* jednolite tlo */
    fb_rect(0, 0, FB_W, 28, GUI_GREEN);                /* gorny pasek */
    fb_text(10, 6, "ArmaniOS (kernel " KERNEL_NAME " " KERNEL_VERSION ")"
            " - pulpit (LXDE/Openbox style)", GUI_YELLOW_PALE);
    /* Ikony aplikacji z rejestru (5.1): autorozmieszczanie
       w siatce slotow albo uklad reczny; kolejnosc po
       sortowaniu (desktop icons sort nazwa|kategoria). */
    icons_ensure();
    for (int pass = 0; pass < 2; pass++)
        for (int sl = 0; sl < DESK_ICONS; sl++) {
            int icon = icon_order[sl], ix, iy;
            icon_pos(icon, &ix, &iy);
            fb_draw_desk_icon(icon, ix, iy, pass);
        }
    /* okno terminala (Atom) */
    fb_rect(120, 48, 600, 430, GUI_GREEN_DARK);
    fb_rect(120, 48, 600, 24, GUI_GREEN);
    fb_text(130, 52, "Terminal - armash (/bin/armash)", GUI_YELLOW_PALE);
    { const char *btns[3] = { "_", "[]", "X" };
      const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
      for (int b = 0; b < 3; b++) {
          int bx = 120 + 600 - 108 + b * 36;
          fb_rect(bx, 51, 32, 18, btn_bg[b]);
          fb_text(bx + (b == 1 ? 8 : 12), 52, btns[b], 0xFFFFFF);
      } }
    int ty = 84;
    int start = hist_count > 10 ? hist_count - 10 : 0;
    for (int h = start; h < hist_count && ty < 440; h++) {
        char line[80]; line[0] = 0;
        scat(line, "$ ", 80);
        scat(line, history[h % HIST], 80);
        fb_text(130, ty, line, 0x7EE787);
        ty += 20;
    }
    fb_text(130, ty, "armani@armanios:~$ _", 0x7EE787);
    /* monitor zasobow PO PRAWEJ (default) */
    fb_rect(740, 48, 268, 430, GUI_YELLOW);
    fb_rect(740, 48, 268, 24, GUI_GREEN);
    char mon[12][48]; int mn;
    monitor_lines(mon, &mn);
    for (int i = 0; i < mn; i++) {
        char tmp[34]; scpy(tmp, mon[i], 34); /* szerokosc okna */
        fb_text(750, 56 + i * 22, tmp,
                i == 0 ? GUI_YELLOW_PALE : GUI_TEXT);
    }
    /* okno aplikacji GUI, jesli otwarte (nie zminimalizowane).
       Przyciski po prawej stronie paska tytulu:
       [ _ ] MINIMALIZUJ, [ [] ] MAKSYMALIZUJ, [ X ] ZAMKNIJ. */
    if (app_open && win_state[app_open] != 2) {
        int maxed = win_state[app_open] == 3 || app_open == 29 ||
                    app_open == 30;
        int wx = maxed ? 84 : 140, wy = maxed ? 36 : 110;
        int ww = maxed ? 920 : 590, wh = maxed ? 660 : 340;
        if (app_open == 7) {
            /* Brave: duze okno jak prawdziwa przegladarka */
            fb_draw_brave(84, 36, 920, 660);
        } else if (app_open == 13) {
            /* Atom: duze okno edytora jak na zdjeciu */
            fb_draw_atom(84, 36, 920, 660);
        } else if (app_open == 1) {
            /* Disk Director w stylu Acronis: duze okno */
            fb_draw_disks(84, 36, 920, 660);
        } else if (app_open == 14) {
            /* Programy getit/pip: duze okno sklepu */
            fb_draw_programy(84, 36, 920, 660);
        } else if (app_open == 20) {
            /* Szachy: duze okno z plansza i figurami */
            fb_draw_chess(84, 36, 920, 660);
        } else if (app_open >= 26 && app_open <= 28) {
            /* GIMP/VLC/GOM: duze okna multimedialne */
            fb_draw_media(app_open, 84, 36, 920, 660);
        } else if (app_open == 31) {
            /* Rufus: duze okno bootowalnego nosnika USB */
            fb_draw_rufus(84, 36, 920, 660);
        } else if (app_open == 3) {
            /* Agenci: duzy panel z dropdownami i +/- */
            fb_draw_agents(84, 36, 920, 660);
        } else {
        fb_rect(wx, wy, ww, wh, GUI_YELLOW);
        fb_rect(wx, wy, ww, 26, GUI_GREEN);
        fb_text(wx + 10, wy + 5, app_title(app_open), GUI_YELLOW_PALE);
        /* przyciski: minimalizuj / maksymalizuj / zamknij */
        const char *btns[3] = { "_", "[]", "X" };
        const u32 btn_bg[3] = { GUI_GREEN_DARK, GUI_GREEN_DARK, GUI_YELLOW_BTN };
        for (int b = 0; b < 3; b++) {
            int bx = wx + ww - 108 + b * 36;
            fb_rect(bx, wy + 3, 32, 20, btn_bg[b]);
            fb_text(bx + (b == 1 ? 8 : 12), wy + 5, btns[b], 0xFFFFFF);
        }
        char lines[24][72]; int ln = app_lines(app_open, lines);
        int maxrows = maxed ? 30 : 15;
        for (int i = 0; i < ln && i < maxrows; i++) {
            char tmp[72]; scpy(tmp, lines[i], 72);
            fb_text(wx + 10, wy + 36 + i * 20, tmp, GUI_TEXT);
        }
        }
    }
    if (app_open && win_state[app_open] != 2) {
        int fx, fy, fw, fh;
        app_window_rect(app_open, &fx, &fy, &fw, &fh);
        fb_rect(fx, fy, fw, 4, GUI_YELLOW_BTN);
        fb_rect(fx, fy + fh - 4, fw, 4, GUI_GREEN);
        fb_rect(fx, fy, 4, fh, GUI_GREEN);
        fb_rect(fx + fw - 4, fy, 4, fh, GUI_GREEN);
        fb_draw_gui_controls(app_open);
    }
    /* pasek zadan na dole (samoukrywajacy): ikona sieci + zegar */
    if (taskbar_visible) {
        fb_rect(0, FB_H - 36, FB_W, 36, GUI_GREEN);
        /* logo ArmaniOS zamiast przycisku START (lewy koniec):
           klik otwiera menu aplikacji (komenda: menu) */
        fb_rect(0, FB_H - 36, 56, 36, start_menu_open ? GUI_GREEN_DARK : GUI_YELLOW_BTN);
        fb_logo(28, FB_H - 18, 28, 0);
        if (start_menu_open) {
            const char *items[] = { "Terminal", "Dyski", "Siec",
                "Agenci", "Ochrona", "Pliki", "Snake", "Brave",
                "Zadania", "Urzadzenia", "Zainstaluj", "MC",
                "Archiwa", "Atom", "Programy", "nano", "msedit",
                "Remmina", "PuTTY", "Dzwiek", "Szachy",
                "Gemini", "Grok", "Muse", "ChatGPT", "Proton Mail",
                "GIMP", "VLC", "GOM Audio", "Zegar", "Ustawienia",
                "Rufus" };
            int mh = 32 * 20 + 44;
            fb_rect(0, FB_H - 36 - mh, 230, mh, GUI_YELLOW);
            fb_rect(0, FB_H - 36 - mh, 230, 40, GUI_GREEN);
            fb_logo(30, FB_H - 36 - mh + 20, 32, 0);
            fb_text(52, FB_H - 36 - mh + 6, "ArmaniOS", GUI_YELLOW_PALE);
            fb_text(52, FB_H - 36 - mh + 22,
                    "kernel " KERNEL_NAME " " KERNEL_VERSION, GUI_YELLOW);
            for (int i = 0; i < 32; i++)
                fb_text(18, FB_H - 36 - mh + 46 + i * 20,
                        items[i], GUI_TEXT);
        }
        /* tylko uruchomione programy: aktywny jasny, zminimalizowany
           szary, zasloniety ciemny; nieuruchomionych ikon tu nie ma */
        int tx = 64;
        for (int i = 1; i <= 31; i++) if (win_state[i]) {
            char lbl[40]; lbl[0] = 0;
            scat(lbl, app_short(i), 40);
            if (win_state[i] == 2) scat(lbl, ":min", 40);
            else if (win_covered(i)) scat(lbl, ":zasloniete", 40);
            else if (win_state[i] == 3) scat(lbl, ":max", 40);
            int tw = 8 * slen(lbl) + 16;
            int active = i == app_open && win_state[i] != 2;
            fb_rect(tx, FB_H - 32, tw, 28,
                    active ? GUI_YELLOW_BTN :
                    win_state[i] == 2 ? GUI_GREEN_PALE : GUI_GREEN_DARK);
            fb_text(tx + 8, FB_H - 26, lbl, active ? GUI_TEXT : GUI_YELLOW_PALE);
            tx += tw + 6;
        }
        /* prawa strona paska w kolejnosci (4.6): ikona glosnika,
           [Dzwiek: ..%], ikona aktywnego lacza, [LAN]/[Wi-Fi]/
           [Modem USB], data i czas; klik ikony lacza albo nazwy
           otwiera Siec, klik glosnika/[Dzwiek] otwiera mikser */
        char snd_part[32], link_part[32], kbd_part[32], dt_part[32];
        int spk_x, snd_x, net_x, link_x, kbd_x, dt_x;
        taskbar_layout(&spk_x, &snd_x, &net_x, &link_x, &kbd_x,
                       &dt_x, snd_part, link_part, kbd_part, dt_part);
        {
            struct sound_info snd; drivers_sound_info(&snd);
            int ix = spk_x, iy = FB_H - 29;
            fb_rect(ix, iy + 7, 6, 8, 0xFFFFFF);
            fb_rect(ix + 6, iy + 4, 5, 14, 0xFFFFFF);
            fb_rect(ix + 11, iy + 2, 4, 18, 0xFFFFFF);
            if (snd.muted) {
                fb_rect(ix + 17, iy + 6, 10, 3, 0xFF5252);
                fb_rect(ix + 20, iy + 3, 3, 16, 0xFF5252);
            } else {
                int bars = snd.volume / 34;
                for (int b = 0; b <= bars && b < 3; b++)
                    fb_rect(ix + 17 + b * 5, iy + 8 - b * 3, 3,
                            6 + b * 6, 0x7EE787);
            }
        }
        fb_text(snd_x, FB_H - 26, snd_part, 0x7EE787);
        /* ikona lacza miedzy [Dzwiek] a nazwa polaczenia [LAN] */
        fb_net_link_icon(net_x, FB_H - 29);
        fb_text(link_x, FB_H - 26, link_part, 0x7EE787);
        /* uklad klawiatury [PL]/[EN-US] (klik: Ustawienia) */
        fb_text(kbd_x, FB_H - 26, kbd_part, 0xFFD54F);
        fb_text(dt_x, FB_H - 26, dt_part, 0x7EE787);
    } else {
        fb_rect(0, FB_H - 4, FB_W, 4, GUI_YELLOW_BTN); /* ukryty pasek */
    }
    /* menu pulpitu (5.1): klik pustego miejsca / desktop menu */
    if (desktop_menu_open) {
        int mx = desktop_menu_x, my = desktop_menu_y;
        fb_rect(mx, my, 252, 24 + 5 * 24 + 6, GUI_YELLOW);
        fb_rect(mx, my, 252, 24, GUI_GREEN);
        fb_text(mx + 10, my + 4, "Menu pulpitu - ikony", GUI_YELLOW_PALE);
        for (int i = 0; i < 5; i++)
            fb_text(mx + 14, my + 30 + i * 24,
                    desktop_menu_items[i], GUI_TEXT);
    }
    /* kursor myszy PS/2 na wierzchu */
    if (input_mouse_ready()) {
        int cx, cy, btn;
        input_mouse_state(&cx, &cy, &btn);
        for (int j = 0; j < 16; j++) {
            int wdt = j < 12 ? j / 2 + 2 : 14 - j;
            fb_rect(cx, cy + j, wdt, 1, 0xFFFFFF);
            fb_rect(cx, cy + j, 1, 1, 0x000000);
        }
        if (btn & 1) fb_circle(cx, cy, 4, 0xFF5252);
    }
    if (verbose)
        kputs("desktop fb: pulpit narysowany na framebufferze "
              "1024x768x32 (monitor po prawej, kursor myszy PS/2)\n");
    return 1;
}
static int cmd_desktop_fb(void) { return draw_fb(1); }

/* Mysz PS/2: klik ikon pulpitu i przyciskow okien [_][[]][X],
   w Atomie takze "Open Terminal Here" z menu kontekstowego. */
void desktop_mouse_moved(void) {
    if (fb_active) draw_fb(0);
}
void desktop_mouse_click(int x, int y) {
    /* menu pulpitu na wierzchu: klik pozycji wykonuje akcje,
       klik poza menu zamyka je */
    if (desktop_menu_open) {
        int mx = desktop_menu_x, my = desktop_menu_y;
        desktop_menu_open = 0;
        if (x >= mx && x < mx + 252 && y >= my + 24 &&
            y < my + 24 + 5 * 24) {
            int item = (y - my - 24) / 24;
            kputs("mysz: menu pulpitu - ");
            kputs(desktop_menu_items[item]); kputs("\n");
            desktop_menu_action(item);
        } else kputs("mysz: menu pulpitu zamkniete\n");
        draw_fb(0);
        return;
    }
    /* przyciski aktywnego okna */
    if (app_open && win_state[app_open] != 2) {
        int maxed = win_state[app_open] == 3 || app_open == 7 ||
                    app_open == 13 || app_open == 1 ||
                    app_open == 14 || app_open == 20 || app_open == 3 ||
                    app_open == 29 ||
                    app_open == 30 || app_open == 31 ||
                    (app_open >= 26 && app_open <= 28);
        int wx = maxed ? 84 : 140, wy = maxed ? 36 : 110;
        int ww = maxed ? 920 : 590;
        for (int b = 0; b < 3; b++) {
            int bx = wx + ww - 108 + b * 36;
            if (x >= bx && x < bx + 32 && y >= wy && y < wy + 30) {
                int which = app_open;
                if (b == 0) {
                    win_state[which] = 2;
                    promote_window();
                    kputs("mysz: klik [_] MINIMALIZUJ - ");
                } else if (b == 1) {
                    win_state[which] =
                        win_state[which] == 3 ? 1 : 3;
                    kputs("mysz: klik [[]] MAKSYMALIZUJ - ");
                } else {
                    win_state[which] = 0;
                    app_open = 0;
                    promote_window();
                    kputs("mysz: klik [X] ZAMKNIJ - ");
                }
                kputs(app_title(which)); kputs("\n");
                draw_fb(0);
                return;
            }
        }
        /* Disk Director (5.9): klik toolbaru dodaje operacje
           do planu prawdziwa komenda sudo disks op ... (haslo
           sudo na serialu), Zastosuj/Cofnij, klik dysku wybiera
           dysk, klik segmentu paska wybiera partycje. */
        if (app_open == 1) {
            int dwx = 84, dwy = 36;
            if (y >= dwy + 38 && y < dwy + 78) {
                for (int i = 0; i < 11; i++) {
                    int ox = dwx + 12 + i * 81;
                    if (x >= ox && x < ox + 75) {
                        kputs("mysz: klik toolbaru Disk Director: ");
                        kputs(dd_toolbar_labels[i]); kputs("\n");
                        shell_execute(dd_toolbar_cmds[i]);
                        draw_fb(0);
                        return;
                    }
                }
            }
            if (x >= dwx + 16 && x < dwx + 218 &&
                y >= dwy + 118 && y < dwy + 118 + 3 * 54) {
                int i = (y - (dwy + 118)) / 54;
                const char *cmds[3] = { "disks select sda",
                    "disks select sdb", "disks select ram0" };
                kputs("mysz: klik dysku w Disk Director\n");
                shell_execute(cmds[i]);
                draw_fb(0);
                return;
            }
            int bx = dwx + 238, bw = 920 - 262;
            if (x >= bx && x < bx + bw &&
                y >= dwy + 118 && y < dwy + 202) {
                struct dd_part parts[8]; unsigned total = 0;
                int np = diskdirector_partitions(parts, 8, &total);
                dd_sort_parts(parts, np);
                int xs[8], ws[8], slots[8];
                int ns = dd_bar_segments(parts, np, total, bx, bw,
                                         xs, ws, slots);
                for (int i = 0; i < ns; i++) {
                    if (x < xs[i] || x >= xs[i] + ws[i]) continue;
                    if (slots[i] == 0) {
                        kputs("mysz: segment nieprzydzielony "
                              "(Utworz dodaje partycje)\n");
                    } else {
                        char cmd[32]; cmd[0] = 0;
                        scat(cmd, "disks part p", sizeof(cmd));
                        char nb[8];
                        num_str(nb, (u64)slots[i], 10, 0);
                        scat(cmd, nb, sizeof(cmd));
                        kputs("mysz: klik segmentu partycji "
                              "Disk Director\n");
                        shell_execute(cmd);
                    }
                    draw_fb(0);
                    return;
                }
            }
        }
        /* Wspolne kontrolki GUI (5.7): dropdown pola wyboru
           i przyciski +/- kazdego programu (poza Agentami,
           ktore maja wlasny panel nizej). */
        if (app_open != 3 && gui_ctl_of(app_open)) {
            const struct gui_ctl *c = gui_ctl_of(app_open);
            if (gui_open_app == app_open) {
                int dx, dy, dw, dh;
                gui_menu_rect(app_open, &dx, &dy, &dw, &dh);
                int handled = 0;
                for (int i = 0; i < c->nopts; i++) {
                    int oy = dy + 2 + i * 26;
                    if (!gui_in_rect(x, y, dx, oy, dw, 26)) continue;
                    char cmd[96]; cmd[0] = 0;
                    scat(cmd, "gui choose ", sizeof(cmd));
                    scat(cmd, c->opts[i].value, sizeof(cmd));
                    kputs("mysz: klik opcji rozwijanego menu GUI\n");
                    shell_execute(cmd);
                    handled = 1;
                    break;
                }
                if (!handled) {
                    kputs("mysz: zamykam rozwijane menu GUI\n");
                    shell_execute("gui dropdown close");
                }
                draw_fb(0);
                return;
            }
            int fx, fy, fw, fh;
            gui_field_rect(app_open, &fx, &fy, &fw, &fh);
            if (gui_in_rect(x, y, fx, fy, fw, fh)) {
                kputs("mysz: klik pola wyboru GUI "
                      "(rozwijane menu)\n");
                shell_execute("gui dropdown");
                draw_fb(0);
                return;
            }
            int px, py, pw, ph;
            gui_plus_rect(app_open, &px, &py, &pw, &ph);
            if (gui_in_rect(x, y, px, py, pw, ph)) {
                kputs("mysz: klik przycisku [+] GUI\n");
                shell_execute("gui plus");
                draw_fb(0);
                return;
            }
            int mx2, my2, mw2, mh2;
            gui_minus_rect(app_open, &mx2, &my2, &mw2, &mh2);
            if (gui_in_rect(x, y, mx2, my2, mw2, mh2)) {
                kputs("mysz: klik przycisku [-] GUI\n");
                shell_execute("gui minus");
                draw_fb(0);
                return;
            }
            int ax, ay, aw, ah;
            gui_action_rect(app_open, &ax, &ay, &aw, &ah);
            if (gui_in_rect(x, y, ax, ay, aw, ah)) {
                kputs("mysz: klik przycisku [Wykonaj] GUI\n");
                shell_execute("gui action");
                draw_fb(0);
                return;
            }
        }
        /* Brave (5.8): klik kart, +, x, wstecz/dalej/odswiez/
           home/gwiazdki, ikon Shields/Rewards/VPN/menu i
           przycisku strony welcome - prawdziwe komendy brave. */
        if (app_open == 7) {
            const char *cmd = 0;
            char cmdbuf[64]; cmdbuf[0] = 0;
            int tw = brave_tab_w();
            if (y >= 36 && y < 70) {
                for (int t = 0; t < brave_tab_count() && !cmd; t++) {
                    int tx = 92 + t * (tw + 4);
                    if (x >= tx + tw - 24 && x < tx + tw) {
                        scat(cmdbuf, "brave tab close ", sizeof(cmdbuf));
                        char nb[12]; num_str(nb, (u64)(t + 1), 10, 0);
                        scat(cmdbuf, nb, sizeof(cmdbuf));
                        cmd = cmdbuf;
                    } else if (x >= tx && x < tx + tw) {
                        scat(cmdbuf, "brave tab ", sizeof(cmdbuf));
                        char nb[12]; num_str(nb, (u64)(t + 1), 10, 0);
                        scat(cmdbuf, nb, sizeof(cmdbuf));
                        cmd = cmdbuf;
                    }
                }
                int plus_x = 100 + brave_tab_count() * (tw + 4);
                if (!cmd && x >= plus_x - 8 && x < plus_x + 24)
                    cmd = "brave tab new";
            } else if (y >= 70 && y < 110) {
                if (x >= 92 && x < 116) cmd = "brave back";
                else if (x >= 116 && x < 140) cmd = "brave forward";
                else if (x >= 140 && x < 168) cmd = "brave reload";
                else if (x >= 168 && x < 190) cmd = "brave home";
                else if (x >= 190 && x < 212) cmd = "brave bookmark add";
                else if (x >= 784 && x < 812) cmd = "brave shields";
                else if (x >= 812 && x < 856) cmd = "brave rewards";
                else if (x >= 856 && x < 928)
                    cmd = brave_vpn_on() ? "brave vpn off"
                                         : "brave vpn on";
                else if (x >= 928 && x < 968) cmd = "brave menu";
            } else if (brave_bookmarks_bar_on() && y >= 110 && y < 136 &&
                       brave_bookmark_count() > 0 && x >= 116) {
                cmd = "brave bookmark open 1";
            } else if (streq(brave_current_url(), "brave://welcome") ||
                       streq(brave_current_url(), "about:armanios")) {
                int py = brave_bookmarks_bar_on() ? 136 : 110;
                if (x >= 394 && x < 694 && y >= py + 300 &&
                    y < py + 340)
                    cmd = "brave default";
                else if (x >= 510 && x < 580 && y >= py + 350 &&
                         y < py + 380)
                    cmd = "brave brave://newtab";
            }
            if (cmd) {
                kputs("mysz: klik paska Brave\n");
                shell_execute(cmd);
                draw_fb(0);
                return;
            }
        }
        /* Menedzer zadan: przycisk [ Kill proces ] w oknie GUI.
           Wiersz przyciskow to linia 11 okna (tytul+naglowek+9 zadan),
           rysowana od wy+36+11*20; klik zaznacza tez wiersz zadania. */
        if (app_open == 8) {
            int awx = maxed ? 84 : 140, awy = maxed ? 36 : 110;
            int row = (y - (awy + 36)) / 20;
            if (x >= awx + 10 && row >= 2 && row <= 10) {
                char cmd[40]; cmd[0] = 0;
                scat(cmd, "taskmgr select ", 40);
                char nb[12]; num_str(nb, (u64)(row - 1), 10, 0);
                scat(cmd, nb, 40);
                shell_execute(cmd);
                draw_fb(0);
                return;
            }
            if (x >= awx + 10 && x < awx + 10 + 15 * 8 &&
                y >= awy + 36 + 11 * 20 && y < awy + 36 + 12 * 20) {
                kputs("mysz: klik [ Kill proces ] w menedzerze zadan\n");
                /* kill wymaga sudo: bez root odmowa z podpowiedzia */
                shell_execute("taskmgr kill");
                draw_fb(0);
                return;
            }
        }
        /* Agenci AI (5.6): rozwijane menu pol wyboru
           (filtr/uprawnienie/rodzaj/rola), przyciski +/-
           dodaj/usun agenta i nadaj/odbierz uprawnienie,
           klik wiersza zaznacza agenta. Mutacje przez sudo
           (haslo), jak komendy odpowiedniki agents gui ... */
        if (app_open == 3) {
            struct agents_gui_state st;
            agents_gui_get_state(&st);
            if (st.dropdown != AGENTS_DD_NONE) {
                int dx, dy, dw, dh;
                agents_dropdown_rect(st.dropdown, &dx, &dy, &dw, &dh);
                int oh = agents_option_h(st.dropdown);
                int count = agents_gui_dropdown_count();
                int handled = 0;
                for (int i = 0; i < count; i++) {
                    int oy = dy + 2 + i * oh;
                    if (!gui_in_rect(x, y, dx, oy, dw, oh)) continue;
                    char value[24], label[64]; int current;
                    agents_gui_dropdown_option(i, value,
                        sizeof(value), label, sizeof(label),
                        &current);
                    char cmd[96]; cmd[0] = 0;
                    if (st.dropdown == AGENTS_DD_PERM) {
                        /* klik checkboxa uprawnienia: przelacz */
                        scat(cmd, "sudo agents gui perm-choose ",
                             sizeof(cmd));
                    } else {
                        scat(cmd, "agents gui choose ", sizeof(cmd));
                    }
                    scat(cmd, value, sizeof(cmd));
                    kputs("mysz: klik opcji rozwijanego menu "
                          "Agentow\n");
                    shell_execute(cmd);
                    handled = 1;
                    break;
                }
                if (!handled) {
                    kputs("mysz: zamykam rozwijane menu Agentow\n");
                    shell_execute("agents gui dropdown close");
                }
                draw_fb(0);
                return;
            }
            static const int fields[4] = { AGENTS_DD_FILTER,
                AGENTS_DD_PERM, AGENTS_DD_KIND, AGENTS_DD_ROLE };
            static const char *field_cmd[4] = {
                "agents gui dropdown filter",
                "agents gui dropdown perm",
                "agents gui dropdown kind",
                "agents gui dropdown role" };
            for (int i = 0; i < 4; i++) {
                int fx, fy, fw, fh;
                agents_field_rect(fields[i], &fx, &fy, &fw, &fh);
                if (gui_in_rect(x, y, fx, fy, fw, fh)) {
                    kputs("mysz: klik pola wyboru Agentow "
                          "(rozwijane menu)\n");
                    shell_execute(field_cmd[i]);
                    draw_fb(0);
                    return;
                }
            }
            struct agents_gui_item items[16];
            int n = agents_gui_items(items, 16);
            for (int i = 0; i < n; i++) {
                if (!gui_in_rect(x, y, 116, 200 + i * 27, 504, 25))
                    continue;
                char cmd[64]; cmd[0] = 0;
                scat(cmd, "agents select ", sizeof(cmd));
                scat(cmd, items[i].name, sizeof(cmd));
                kputs("mysz: klik agenta (zaznaczam)\n");
                shell_execute(cmd);
                draw_fb(0);
                return;
            }
            const char *cmd = 0;
            if (gui_in_rect(x, y, 676, 204, 280, 38))
                cmd = "sudo agents gui toggle";
            else if (gui_in_rect(x, y, 880, 288, 38, 38))
                cmd = "sudo agents gui perm-plus";
            else if (gui_in_rect(x, y, 924, 288, 38, 38))
                cmd = "sudo agents gui perm-minus";
            else if (gui_in_rect(x, y, 676, 536, 136, 48))
                cmd = "sudo agents gui plus";
            else if (gui_in_rect(x, y, 820, 536, 136, 48))
                cmd = "sudo agents gui minus";
            if (cmd) {
                kputs("mysz: klik przycisku +/- w panelu "
                      "Agentow\n");
                shell_execute(cmd);
                draw_fb(0);
                return;
            }
        }
        /* Zegar: klik wiersza strefy = sudo timezone set <strefa>
           (bez root odmowa z podpowiedzia, jak inne ustawienia) */
        if (app_open == 29) {
            int awx = maxed ? 84 : 140, awy = maxed ? 36 : 110;
            int row = (y - (awy + 36)) / 20;
            int zi = row - 4;   /* wiersze stref od linii 4 GUI */
            if (x >= awx + 10 && zi >= 0 &&
                zi < drivers_timezone_count()) {
                char cmd[64]; cmd[0] = 0;
                scat(cmd, "sudo timezone set ", 64);
                scat(cmd, drivers_timezone_name_at(zi), 64);
                kputs("mysz: klik strefy czasowej w ustawieniach "
                      "zegara\n");
                shell_execute(cmd);
                draw_fb(0);
                return;
            }
        }
        /* Ustawienia: klik wiersza jezyka/ukladu = sudo set */
        if (app_open == 30) {
            int awx = maxed ? 84 : 140, awy = maxed ? 36 : 110;
            int row = (y - (awy + 36)) / 20;
            char cmd[64]; cmd[0] = 0;
            if (x >= awx + 10 && row >= 3 && row < 5) {
                scat(cmd, "sudo language set ", 64);
                scat(cmd, locale_language_code_at(row - 3), 64);
            } else if (x >= awx + 10 && row >= 7 && row < 11) {
                scat(cmd, "sudo keyboard set ", 64);
                scat(cmd, locale_keyboard_code_at(row - 7), 64);
            }
            if (cmd[0]) {
                kputs("mysz: klik wiersza w ustawieniach "
                      "(jezyk/klawiatura)\n");
                shell_execute(cmd);
                draw_fb(0);
                return;
            }
        }
        /* Atom: Open Terminal Here w menu kontekstowym */
        if (app_open == 13 && x >= 84 + 250 && x < 84 + 500 &&
            y >= 36 + 270 && y < 36 + 270 + 32) {
            kputs("mysz: klik Open Terminal Here (Atom)\n");
            shell_execute("atom terminal-here");
            draw_fb(0);
            return;
        }
    }
    /* prawa strona paska (4.6): glosnik + [Dzwiek], ikona lacza,
       [LAN]/[Wi-Fi]/[Modem USB], data/czas. Klik ikony lacza
       albo nazwy polaczenia = Siec (GUI); klik glosnika albo
       [Dzwiek] = mikser. */
    if (y >= FB_H - 36) {
        char snd_part[32], link_part[32], kbd_part[32], dt_part[32];
        int spk_x, snd_x, net_x, link_x, kbd_x, dt_x;
        taskbar_layout(&spk_x, &snd_x, &net_x, &link_x, &kbd_x,
                       &dt_x, snd_part, link_part, kbd_part, dt_part);
        if ((x >= net_x && x < link_x) ||
            (x >= link_x && x < link_x + 8 * slen(link_part))) {
            kputs("mysz: klik ikony lacza w pasku - Siec (");
            kputs(net_link_name(net_link_type()));
            kputs(")\n");
            desktop_open_app(2);
            draw_fb(0);
            return;
        }
        if (x >= spk_x && x < net_x) {
            kputs("mysz: klik ikony dzwieku w pasku - mikser\n");
            desktop_open_app(19);
            draw_fb(0);
            return;
        }
        if (x >= kbd_x && x < kbd_x + 8 * slen(kbd_part)) {
            kputs("mysz: klik ukladu klawiatury w pasku - "
                  "Ustawienia (jezyk i klawiatura)\n");
            desktop_open_app(30);
            draw_fb(0);
            return;
        }
        if (x >= dt_x) {
            kputs("mysz: klik daty/czasu w pasku - ustawienia "
                  "zegara (strefa czasowa)\n");
            desktop_open_app(29);
            draw_fb(0);
            return;
        }
    }
    /* logo na pasku zamiast START: klik otwiera/zamyka menu */
    if (y >= FB_H - 36 && x < 56) {
        start_menu_open = !start_menu_open;
        taskbar_visible = 1;
        kputs(start_menu_open ? "mysz: klik logo - menu aplikacji "
                                "otwarte\n"
                              : "mysz: klik logo - menu zamkniete\n");
        draw_fb(0);
        return;
    }
    if (start_menu_open && x < 230) {
        static const int menu_app[32] = { 0, 1, 2, 3, 6, 4, 5, 7,
                                          8, 9, 10, 11, 12, 13, 14, 15,
                                          16, 17, 18, 19, 20, 21, 22, 23,
                                          24, 25, 26, 27, 28, 29, 30, 31 };
        int mh = 32 * 20 + 44;
        int top = FB_H - 36 - mh + 44;
        if (y >= top && y < top + 32 * 20) {
            int idx = (y - top) / 20;
            start_menu_open = 0;
            kputs("mysz: menu logo - otwieram aplikacje\n");
            if (menu_app[idx] == 0) app_open = 0;
            else desktop_open_app(menu_app[idx]);
            draw_fb(0);
            return;
        }
    }
    /* ikony pulpitu z rejestru (5.1): pozycja z siatki
       autorozmieszczania albo ukladu recznego */
    icons_ensure();
    for (int sl = 0; sl < DESK_ICONS; sl++) {
        int icon = icon_order[sl], ix, iy;
        icon_pos(icon, &ix, &iy);
        if (x >= ix - 8 && x < ix + 56 && y >= iy && y < iy + 48) {
            kputs("mysz: klik ikony ");
            kputs(desk_icons[icon].name); kputs("\n");
            if (desk_icons[icon].app == 0) app_open = 0;
            else desktop_open_app(desk_icons[icon].app);
            draw_fb(0);
            return;
        }
    }
    /* klik pustego miejsca pulpitu otwiera menu pulpitu
       (nie na oknie terminala/monitora/pasku) */
    if (y < FB_H - 36 &&
        !(x >= 120 && x < 720 && y >= 48 && y < 478) &&
        !(x >= 740 && y >= 48 && y < 478) &&
        !(app_open && win_state[app_open] != 2)) {
        desktop_menu_open = 1;
        desktop_menu_x = x > FB_W - 260 ? FB_W - 260 : x;
        desktop_menu_y = y > FB_H - 190 ? FB_H - 190 : y;
        kputs("mysz: klik pustego pulpitu - menu pulpitu "
              "(autorozmieszczanie/sortowanie ikon)\n");
        draw_fb(0);
        return;
    }
    kputs("mysz: klik (");
    { char nb[12]; num_str(nb, (u64)x, 10, 0); kputs(nb); }
    kputs(",");
    { char nb[12]; num_str(nb, (u64)y, 10, 0); kputs(nb); }
    kputs(") - brak ikony/przycisku w tym miejscu\n");
    if (fb_active) draw_fb(0);
}
#else
void desktop_mouse_moved(void) { }
void desktop_mouse_click(int x, int y) { (void)x; (void)y; }
#endif /* ARCH_X86_64 */

/* ---------- narzedzia sieciowe (uczciwie bez stacku TCP/IP) ------- */
static void cmd_ifconfig(void) {
    struct net_info net; drivers_net_info(&net);
    kputs("lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n");
    kputs("        inet 127.0.0.1  netmask 255.0.0.0 (petla kernela)\n");
    if (!net.present) {
        kputs("eth0: brak karty sieciowej (sprawdz lspci / virtio)\n");
        return;
    }
    kputs("eth0: flags=");
    kputs(net_admin_up ? "4163<UP,BROADCAST,RUNNING,MULTICAST>"
                       : "4098<BROADCAST,MULTICAST>");
    kputs("  mtu 1500\n");
    kputs("        ether ");
    if (net.mac_valid) { char m[24]; mac_str(m, &net); kputs(m); }
    else kputs("(MAC nieodczytany)");
    kputs("  ("); kputs(net.name); kputs(")\n");
    if (netstack_configured()) {
        char ab[24], gb[24], db[24];
        netstack_addr_str(ab, 24); netstack_gw_str(gb, 24);
        netstack_dns_str(db, 24);
        kputs("        inet "); kputs(ab);
        kputs("  brama "); kputs(gb);
        kputs("  dns "); kputs(db); kputs(" (DHCP)\n");
    } else kputs("        inet: brak adresu IP (dhclient / net dhcp)\n");
    kputs("        link: ");
    kputs(!net_admin_up ? "DOWN (wylaczony: net up)\n"
                        : net.link ? "UP (fizycznie)\n" : "DOWN\n");
    { unsigned long long rx, tx; drivers_net_stats(&rx, &tx);
      char nb[24];
      kputs("        RX pakiety: "); num_str(nb, rx, 10, 0); kputs(nb);
      kputs("  TX pakiety: "); num_str(nb, tx, 10, 0); kputs(nb);
      kputs("\n"); }
}
static void cmd_iwconfig(void) {
    struct radio_info wlan; drivers_wlan_info(&wlan);
    kputs("lo        no wireless extensions.\n");
    kputs("eth0      no wireless extensions. (Ethernet)\n");
    if (!wlan.present) {
        kputs("iwconfig: brak karty Wi-Fi/WLAN (wykrywanie PCI/USB: "
              "lsmod wlan, iw); QEMU jej nie udostepnia\n");
        return;
    }
    kputs("wlan0     "); kputs(wlan.name);
    kputs("\n          ESSID:off/any (brak stacku 802.11)\n");
}
static void cmd_nmap(const char *args) {
    struct net_info net; drivers_net_info(&net);
    kputs("nmap (wbudowana biblioteka ArmaniOS, stack TCP/IP)\n");
    if (args && args[0]) {
        kputs("Cel: "); kputs(args); kputs("\n");
        kputs("Test osiagalnosci (ICMP): ping "); kputs(args);
        kputs("\n");
    }
    kputs("Skan uslug lokalnych kernela (localhost):\n");
    kputs("PORT     STATE  SERVICE\n");
    kputs("serial   open   konsola/shell ArmaniOS\n");
    kputs("agent    "); 
    kputs("closed agent serial (wlacza czlowiek: agents enable serial)\n");
    kputs("getit    open   menedzer pakietow (repo wbudowane)\n");
    kputs("hood     open   program startowy HOOD\n");
    kputs("eth0     ");
    kputs(net.present ? (net.link && net_admin_up
          ? "link   karta obecna, stack TCP/IP\n" : "down   karta obecna\n")
          : "absent brak karty sieciowej\n");
}
static void cmd_net(const char *args) {
    struct net_info net; drivers_net_info(&net);
    if (!args || !args[0] || streq(args, "status")) {
        kputs("net (interfejs zarzadzania polaczeniem, jak nmcli):\n");
        kputs("  eth0: ");
        if (!net.present) kputs("brak karty\n");
        else {
            kputs(net.name);
            kputs(net_admin_up ? ", admin UP" : ", admin DOWN");
            kputs(net.link ? ", link UP" : ", link DOWN");
            { char ab[24]; netstack_addr_str(ab, 24);
              kputs(", IP: "); kputs(ab); kputs("\n"); }
        }
        { int lt = net_link_type();
          struct radio_info wlan; drivers_wlan_info(&wlan);
          struct usb_info usb; drivers_usb_info(&usb);
          kputs("  aktywne lacze: "); kputs(net_link_name(lt));
          kputs(" ("); kputs(net_link_iface(lt)); kputs(")");
          kputs(net_link_override >= 0 ? " [symulacja]" : " [auto]");
          kputs(" - ikona w pasku miedzy [Dzwiek] a nazwa polaczenia: [");
          kputs(lt == LINK_NONE ? "Siec: brak/DOWN" :
                net_link_name(lt));
          if (net_link_override >= 0 && lt != LINK_NONE) kputs("*");
          kputs("], klik otwiera Siec\n");
          kputs("  wlan0: ");
          kputs(wlan.present ? wlan.name : "brak karty Wi-Fi");
          kputs(wlan.present ? " (wykryta, brak stacku 802.11 - "
                               "nieaktywna)\n" : "\n");
          kputs("  modem USB: ");
          kputs(usb.present ? usb.name : "brak kontrolera USB");
          kputs(" (kernel nie enumeruje modemow USB - "
                "nieaktywny)\n");
          kputs("  symulacja ikony: net link wifi|usb|lan|off, "
                "powrot: net link auto\n"); }
        kputs("  lo: UP, 127.0.0.1\n");
        kputs(netstack_configured() ? "  internet: stack TCP/IP aktywny (ping/curl)\n" : "  internet: po DHCP (net dhcp)\n");
        kputs("  ntp: " NTP_SERVER " (UMK Torun)\n");
        kputs("  transport: "); kputs(net_transport_name()); kputs(" (net transport http|https|tor)\n");
        kputs("Komendy: net status|list|up|down|dhcp|dns <ip>|ntp|gui|transport|link auto|lan|wifi|usb|off\n");
        return;
    }
    if (streq(args, "list")) { cmd_ifconfig(); return; }
    if (streq(args, "up")) {
        net_admin_up = 1; netstack_set_admin(1);
        kputs("net: eth0 administracyjnie WLACZONY\n");
        return;
    }
    if (streq(args, "down")) {
        net_admin_up = 0; netstack_set_admin(0);
        kputs("net: eth0 administracyjnie WYLACZONY\n");
        return;
    }
    if (starts(args, "dns ")) {
        if (netstack_set_dns(args + 4)) {
            kputs("net: serwer DNS ustawiony na ");
            kputs(args + 4); kputs("\n");
        } else kputs("net dns: zly adres IP\n");
        return;
    }
    if (streq(args, "dhcp")) {
        netstack_dhcp();
        return;
    }
    if (streq(args, "ntp")) { cmd_ntp(0); return; }
    if (streq(args, "gui")) { cmd_app_window(2); return; }
    if (streq(args, "link") || starts(args, "link ") ||
        streq(args, "simulate") || starts(args, "simulate ")) {
        const char *v = starts(args, "link") ? args + 4 : args + 8;
        while (*v == ' ') v++;
        if (!*v || streq(v, "status")) {
            kputs("net link: aktywne lacze ");
            kputs(net_link_name(net_link_type()));
            kputs(net_link_override >= 0 ? " (symulacja)\n"
                                         : " (auto)\n");
            kputs("net link auto|lan|wifi|usb|off - symulacja "
                  "ikony paska (Wi-Fi/modem USB bez stacku/"
                  "enumeracji dzialaja tylko jako symulacja)\n");
            return;
        }
        if (streq(v, "auto")) net_link_override = -1;
        else if (streq(v, "lan") || streq(v, "ethernet"))
            net_link_override = LINK_LAN;
        else if (streq(v, "wifi") || streq(v, "wi-fi") ||
                 streq(v, "wlan")) net_link_override = LINK_WIFI;
        else if (streq(v, "usb") || streq(v, "modem") ||
                 streq(v, "usb-modem")) net_link_override = LINK_USB;
        else if (streq(v, "off") || streq(v, "none") ||
                 streq(v, "brak")) net_link_override = LINK_NONE;
        else {
            kputs("net link: nieznany typ (auto|lan|wifi|usb|off)\n");
            return;
        }
        kputs("net link: ikona paska = [");
        kputs(net_link_name(net_link_type()));
        if (net_link_override >= 0 &&
            net_link_type() != LINK_NONE) kputs("*");
        kputs(net_link_override >= 0 ? "] (symulacja)\n"
                                     : "] (auto)\n");
        return;
    }
    if (streq(args, "transport")) { net_transport_handle(0); return; }
    if (starts(args, "transport ")) { net_transport_handle(args + 10); return; }
    kputs("net: nieznana opcja (status|list|up|down|dhcp|ntp|gui|transport|link)\n");
}


/* ---------- okna: ZAMKNIJ / MINIMALIZUJ / MAKSYMALIZUJ ---------- */
static int cmd_window(const char *args) {
    if (!args || !args[0] || streq(args, "list")) {
        kputs("Okna aplikacji (przyciski: [ _ ] MINIMALIZUJ, "
              "[ [] ] MAKSYMALIZUJ, [ X ] ZAMKNIJ):\n");
        int any = 0;
        for (int i = 1; i <= 31; i++) if (win_state[i]) {
            any = 1;
            kputs("  "); kputs(app_title(i)); kputs(": ");
            kputs(win_state_name(win_state[i]));
            if (i == app_open && win_state[i] != 2)
                kputs(" (aktywne, na wierzchu, w pasku wyroznione)");
            else if (win_covered(i))
                kputs(" (zasloniete innym oknem, w pasku :zasloniete)");
            kputs("\n");
        }
        if (!any) kputs("  (brak otwartych okien; otworz np. 'disks')\n");
        kputs("Komendy: window close|minimize|maximize|restore "
              "[aplikacja], window list\n");
        return 1;
    }
    char action[24]; int n = 0;
    const char *p = args;
    while (*p && *p != ' ' && n < 23) action[n++] = *p++;
    action[n] = 0;
    while (*p == ' ') p++;
    int which = *p ? app_by_name(p) : app_open;
    if (which <= 0) {
        kputs("window: brak aktywnego okna / nieznana aplikacja "
              "(dyski|siec|agenci|pliki|snake|szachy|bezpieczenstwo|brave|"
              "zadania|urzadzenia|gemini|grok|Muse|chatgpt|protonmail|gimp|vlc|gom|zegar|ustawienia|rufus)\n");
        return 1;
    }
    if (streq(action, "close") || streq(action, "zamknij")) {
        win_state[which] = 0;
        if (app_open == which) { app_open = 0; promote_window(); }
        kputs("window: ZAMKNIJ [X] - zamknieto okno ");
        kputs(app_title(which)); kputs("\n");
    } else if (streq(action, "minimize") || streq(action, "minimalizuj")) {
        win_state[which] = 2;
        if (app_open == which) promote_window();
        kputs("window: MINIMALIZUJ [ _ ] - okno ");
        kputs(app_title(which));
        kputs(" zminimalizowane do paska zadan\n");
    } else if (streq(action, "maximize") || streq(action, "maksymalizuj")) {
        win_state[which] = 3; app_open = which;
        kputs("window: MAKSYMALIZUJ [ [] ] - okno ");
        kputs(app_title(which)); kputs(" zmaksymalizowane\n");
    } else if (streq(action, "restore") || streq(action, "przywroc") ||
               streq(action, "focus")) {
        win_state[which] = 1; app_open = which;
        kputs("window: przywrocono/przelaczono na okno ");
        kputs(app_title(which)); kputs("\n");
    } else {
        kputs("window: nieznana akcja (close|minimize|maximize|"
              "restore|list)\n");
        return 1;
    }
    return 1;
}


/* Ekran ladowania systemu z logo (start kernela i komenda
   'logo'): framebuffer x86_64 z animacja, tekstowo na ARM. */
void desktop_boot_splash(void) {
#ifdef ARCH_X86_64
    if (fb_init()) {
        const char *steps[] = { "sterowniki", "agenci AI",
            "zabezpieczenia", "konta i shell armash", "pulpit" };
        for (int i = 0; i < 5; i++) {
            fb_boot_frame((i + 1) * 20, i, steps[i]);
            fb_delay(18);
        }
        fb_boot_frame(100, 0, "gotowe");
        fb_delay(10);
        kputs("logo: ekran ladowania ArmaniOS (framebuffer, "
              "animowane logo + pasek postepu)\n");
        return;
    }
#endif
    kputs("        /\\  /\\\n"
          "       /  \\/  \\   ArmaniOS " KERNEL_VERSION "\n"
          "      |  [P]   |  ladowanie systemu\n"
          "       \\      /\n"
          "        \\____/\n"
          "logo: ekran ladowania (tekstowo, brak framebuffera)\n"
          "[####################] 100%\n");
}
static void cmd_logo(void) { desktop_boot_splash(); }
static void cmd_start_menu(void) {
    start_menu_open = !start_menu_open;
    taskbar_visible = 1;
    kputs(start_menu_open
        ? "menu: otwarte spod logo ArmaniOS na pasku (zamiast START); "
          "wybierz aplikacje ikona/komenda, 'menu' zamyka\n"
        : "menu: zamkniete\n");
    print_taskbar_text();
#ifdef ARCH_X86_64
    if (fb_active) draw_fb(0);
#endif
}

/* Dyspozytor wspolnych kontrolek GUI: wolany z kernel.c PRZED
   handlerami programow, zeby '<aplikacja> gui dropdown|plus|...'
   dzialalo takze dla programow z wlasnym handlerem (programy,
   nano, atom, gemini, gimp, rufus...). */
int desktop_gui_handle(const char *line) {
/* Wspolne kontrolki GUI (5.7): gui dropdown|choose|plus|
   minus|status dla aktywnego okna oraz <aplikacja> gui ...
   dla dowolnego programu GUI. */
if (starts(line, "gui ") &&
    (starts(line + 4, "dropdown") || starts(line + 4, "choose ") ||
     streq(line + 4, "plus") || streq(line + 4, "minus") ||
     streq(line + 4, "action") || streq(line + 4, "button") ||
     streq(line + 4, "apply") || streq(line + 4, "wykonaj") ||
     streq(line + 4, "theme") || streq(line + 4, "motyw") ||
     streq(line + 4, "status") || streq(line + 4, "controls") ||
     streq(line + 4, "add-button") ||
     streq(line + 4, "remove-button"))) {
    if (!app_open && (streq(line + 4, "theme") ||
                      streq(line + 4, "motyw"))) {
        kputs("gui: motyw okien zolty/zielony (zolte tlo i pola, "
              "zielone paski tytulu, ramki i przyciski)\n");
        return 1;
    }
    if (!app_open) {
        kputs("gui: brak aktywnego okna (otworz np. 'brave' "
              "albo 'gui brave dropdown')\n");
        return 1;
    }
    int which = app_open;
    gui_controls_action(which, line + 4);
    cmd_app_window(which);
    return 1;
}
if (starts(line, "gui ") && app_by_name(line + 4) > 0) {
    cmd_app_window(app_by_name(line + 4));
    return 1;
}
{
    /* <aplikacja> gui dropdown|choose|plus|minus|status */
    char first[24]; int fn = 0;
    while (line[fn] && line[fn] != ' ' && fn < 23) {
        first[fn] = line[fn]; fn++;
    }
    first[fn] = 0;
    int which = app_by_name(first);
    if (which > 0 && which != 3 && line[fn] == ' ' &&
        starts(line + fn + 1, "gui ") &&
        (starts(line + fn + 5, "dropdown") ||
         starts(line + fn + 5, "choose ") ||
         streq(line + fn + 5, "plus") ||
         streq(line + fn + 5, "minus") ||
         streq(line + fn + 5, "action") ||
         streq(line + fn + 5, "button") ||
         streq(line + fn + 5, "apply") ||
         streq(line + fn + 5, "wykonaj") ||
         streq(line + fn + 5, "theme") ||
         streq(line + fn + 5, "motyw") ||
         streq(line + fn + 5, "status") ||
         streq(line + fn + 5, "controls"))) {
        gui_controls_action(which, line + fn + 5);
        cmd_app_window(which);
        return 1;
    }
    if (starts(line, "gui ") && fn == 3) {
        /* gui <aplikacja> dropdown|choose|plus|minus|status */
        char second[24]; int sn = 0;
        const char *rest = line + 4;
        while (rest[sn] && rest[sn] != ' ' && sn < 23) {
            second[sn] = rest[sn]; sn++;
        }
        second[sn] = 0;
        int w2 = app_by_name(second);
        if (w2 > 0 && rest[sn] == ' ' &&
            (starts(rest + sn + 1, "dropdown") ||
             starts(rest + sn + 1, "choose ") ||
             streq(rest + sn + 1, "plus") ||
             streq(rest + sn + 1, "minus") ||
             streq(rest + sn + 1, "action") ||
             streq(rest + sn + 1, "button") ||
             streq(rest + sn + 1, "apply") ||
             streq(rest + sn + 1, "wykonaj") ||
             streq(rest + sn + 1, "theme") ||
             streq(rest + sn + 1, "motyw") ||
             streq(rest + sn + 1, "status"))) {
            gui_controls_action(w2, rest + sn + 1);
            cmd_app_window(w2);
            return 1;
        }
    }
}
    return 0;
}

int desktop_handle(const char *line) {
    if (desktop_gui_handle(line)) return 1;
    if (streq(line, "mikser") || streq(line, "dzwiek") ||
        streq(line, "sound gui") || streq(line, "alsamixer gui")) {
        cmd_app_window(19); return 1;
    }
    if (streq(line, "wallpaper") || streq(line, "tapeta"))
        return cmd_wallpaper(0);
    if (starts(line, "wallpaper ")) return cmd_wallpaper(line + 10);
    if (starts(line, "tapeta ")) return cmd_wallpaper(line + 7);
    if (streq(line, "logo")) { cmd_logo(); return 1; }
    if (streq(line, "menu") || streq(line, "start")) {
        cmd_start_menu(); return 1;
    }
    if (streq(line, "window")) return cmd_window(0);
    if (starts(line, "window ")) return cmd_window(line + 7);
    if (streq(line, "agents gui") || starts(line, "agents gui ")) {
        const char *sub = starts(line, "agents gui ")
                          ? line + 11 : "";
        if (starts(sub, "dropdown") || starts(sub, "choose ") ||
            streq(sub, "plus") || streq(sub, "minus") ||
            starts(sub, "perm-") || streq(sub, "toggle") ||
            streq(sub, "status") || streq(sub, "add-button") ||
            streq(sub, "remove-button")) {
            /* komendy odpowiedniki klikniec panelu Agentow */
            agents_handle(line);
            cmd_app_window(3); return 1;
        }
        if (sub[0] && !agents_gui_set_filter(sub)) {
            kputs("uzycie: agents gui "
                  "[wszyscy|wbudowani|dodani|wlaczeni|wylaczeni] | "
                  "dropdown filter|kind|role|perm|close | "
                  "choose <wartosc> | plus|minus|perm-plus|"
                  "perm-minus|toggle|status\n");
            return 1;
        }
        cmd_app_window(3); return 1;
    }
    if (streq(line, "pliki") || streq(line, "files")) {
        cmd_app_window(4); return 1;
    }
    if (streq(line, "snake gui")) { cmd_app_window(5); return 1; }
    if (streq(line, "bezpieczenstwo")) { cmd_app_window(6); return 1; }
    if (streq(line, "desktop icons") ||
        starts(line, "desktop icons "))
        return cmd_desktop_icons(line[13] ? line + 14 : 0);
    if (streq(line, "gui icons") || starts(line, "gui icons "))
        return cmd_desktop_icons(line[9] ? line + 10 : 0);
    if (streq(line, "pulpit ikony") ||
        starts(line, "pulpit ikony "))
        return cmd_desktop_icons(line[12] ? line + 13 : 0);
    if (starts(line, "desktop sort") ||
        starts(line, "desktop arrange"))
        return cmd_desktop_icons(line + 8);
    if (streq(line, "desktop menu"))
        return cmd_desktop_menu(0);
    if (starts(line, "desktop menu "))
        return cmd_desktop_menu(line + 13);
    if (streq(line, "terminal")) {
        app_open = 0;
        taskbar_visible = 1;
        cmd_desktop_text();
#ifdef ARCH_X86_64
        cmd_desktop_fb();
#endif
        if (taskbar_autohide) taskbar_visible = 0;
        return 1;
    }
    if (streq(line, "desktop") || streq(line, "gui")) {
        taskbar_visible = 1;
        cmd_desktop_text();
#ifdef ARCH_X86_64
        cmd_desktop_fb();
#endif
        if (taskbar_autohide) {
            taskbar_visible = 0;
            kputs("(pasek samoukryl sie - 'taskbar show' albo "
                  "najazd na dolna krawedz)\n");
        }
        return 1;
    }
    if (streq(line, "testdisk") || starts(line, "testdisk ")) {
        cmd_testdisk(); return 1;
    }
    if (streq(line, "gparted")) { cmd_gparted(0); return 1; }
    if (starts(line, "gparted ")) { cmd_gparted(line + 8); return 1; }
    if (streq(line, "disks") || streq(line, "dyski")) {
        cmd_app_window(1); return 1;
    }
    if (streq(line, "clock") || streq(line, "timezone") ||
        streq(line, "timedatectl") || streq(line, "zegar") ||
        streq(line, "strefa")) { cmd_clock(0); return 1; }
    if (starts(line, "clock ")) { cmd_clock(line + 6); return 1; }
    if (starts(line, "timezone ")) { cmd_clock(line + 9); return 1; }
    if (starts(line, "timedatectl ")) {
        cmd_clock(line + 12); return 1;
    }
    if (starts(line, "zegar ")) { cmd_clock(line + 6); return 1; }
    if (streq(line, "language") || streq(line, "jezyk")) {
        cmd_language(0); return 1;
    }
    if (starts(line, "language ")) { cmd_language(line + 9); return 1; }
    if (starts(line, "jezyk ")) { cmd_language(line + 6); return 1; }
    if (streq(line, "keyboard") || streq(line, "klawiatura")) {
        cmd_keyboard(0); return 1;
    }
    if (starts(line, "keyboard ")) { cmd_keyboard(line + 9); return 1; }
    if (starts(line, "klawiatura ")) {
        cmd_keyboard(line + 11); return 1;
    }
    if (streq(line, "ustawienia") || streq(line, "settings")) {
        cmd_settings(0); return 1;
    }
    if (starts(line, "ustawienia ")) {
        cmd_settings(line + 11); return 1;
    }
    if (starts(line, "settings ")) { cmd_settings(line + 9); return 1; }
    if (streq(line, "ntp") || streq(line, "ntp status")) {
        cmd_ntp(0); return 1;
    }
    if (starts(line, "ntp ")) { cmd_ntp(line + 4); return 1; }
    if (streq(line, "taskbar") || streq(line, "taskbar show")) {
        taskbar_visible = 1; print_taskbar_text(); return 1;
    }
    if (streq(line, "taskbar hide")) {
        taskbar_visible = 0; print_taskbar_text(); return 1;
    }
    if (streq(line, "taskbar auto on")) {
        taskbar_autohide = 1;
        kputs("taskbar: samoukrywanie WLACZONE\n"); return 1;
    }
    if (streq(line, "taskbar auto off")) {
        taskbar_autohide = 0; taskbar_visible = 1;
        kputs("taskbar: samoukrywanie wylaczone, pasek widoczny\n");
        print_taskbar_text(); return 1;
    }
    if (streq(line, "desktop fb") || streq(line, "gui fb")) {
#ifdef ARCH_X86_64
        return cmd_desktop_fb();
#else
        kputs("desktop fb: framebuffer tylko x86_64; pulpit "
              "tekstowy:\n");
        cmd_desktop_text();
        return 1;
#endif
    }
    if (streq(line, "monitor") || streq(line, "top")) {
        cmd_monitor();
        return 1;
    }
    if (streq(line, "ifconfig") || starts(line, "ifconfig ")) {
        cmd_ifconfig();
        return 1;
    }
    if (streq(line, "iwconfig") || starts(line, "iwconfig ")) {
        cmd_iwconfig();
        return 1;
    }
    if (streq(line, "nmap")) { cmd_nmap(0); return 1; }
    if (starts(line, "nmap ")) { cmd_nmap(line + 5); return 1; }
    if (streq(line, "net")) { cmd_net(0); return 1; }
    if (starts(line, "net ")) { cmd_net(line + 4); return 1; }
    if (streq(line, "nmcli")) { cmd_net(0); return 1; }
    if (starts(line, "nmcli ")) { cmd_net(line + 6); return 1; }
    return 0;
}
