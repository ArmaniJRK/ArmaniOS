/* PS/2 klawiatura + mysz (i8042, polling) - patrz input.h.
   Prawdziwe sterowniki sprzetowe na x86_64: inicjalizacja
   kontrolera, tlumaczenie scancodow set 1, pakiety myszy.
   Bez przerwan (brak IDT): petla shella odpytuje input_poll_char
   rownolegle z serialem, wiec obie konsoles dzialaja naraz. */
#include "input.h"
#include "arch.h"
#include "locale.h"

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

#ifdef ARCH_X86_64
typedef unsigned char u8;
typedef unsigned short u16;
static inline void outb(u16 port, u8 v) {
    __asm__ volatile("outb %0, %1" :: "a"(v), "Nd"(port));
}
static inline u8 inb(u16 port) {
    u8 v; __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port)); return v;
}

#define PS2_DATA 0x60
#define PS2_STAT 0x64
#define PS2_CMD  0x64

static int kbd_ready, mouse_ready;
static int mouse_x = 512, mouse_y = 384, mouse_buttons;
static int mouse_moved_flag;
static int click_pending, click_x, click_y;
static unsigned kbd_chars, mouse_packets;
static int shift_down, caps_lock, e0_prefix;
static u8 mouse_pkt[3];
static int mouse_pkt_n;

static int wait_write(void) {
    for (int i = 0; i < 100000; i++)
        if (!(inb(PS2_STAT) & 0x02)) return 1;
    return 0;
}
static int wait_read(void) {
    for (int i = 0; i < 100000; i++)
        if (inb(PS2_STAT) & 0x01) return 1;
    return 0;
}
static void flush(void) {
    for (int i = 0; i < 64 && (inb(PS2_STAT) & 0x01); i++)
        (void)inb(PS2_DATA);
}
/* Wyslij komende do urzadzenia (aux=1: mysz przez 0xD4) i czekaj
   na ACK 0xFA. Resend 0xFE / brak odpowiedzi = porazka. */
static int ps2_send(int aux, u8 byte) {
    if (aux) {
        if (!wait_write()) return 0;
        outb(PS2_CMD, 0xD4);
    }
    if (!wait_write()) return 0;
    outb(PS2_DATA, byte);
    for (int i = 0; i < 8; i++) {
        if (!wait_read()) return 0;
        u8 r = inb(PS2_DATA);
        if (r == 0xFA) return 1;          /* ACK */
        if (r == 0xFE) return 0;          /* resend: nie ponawiamy */
        /* inne bajty (np. ID myszy) pomijamy */
    }
    return 0;
}

int input_init(void) {
    kbd_ready = 0; mouse_ready = 0;
    /* wylacz oba porty i oproznij bufor */
    if (wait_write()) outb(PS2_CMD, 0xAD);
    if (wait_write()) outb(PS2_CMD, 0xA7);
    flush();
    /* konfiguracja: bez przerwan (polling), zegary portow wlaczone,
       translacja scancodow na set 1 wlaczona */
    if (wait_write()) {
        outb(PS2_CMD, 0x20);
        if (wait_read()) {
            u8 cfg = inb(PS2_DATA);
            cfg &= (u8)~0x03;             /* IRQ1/IRQ12 off */
            cfg &= (u8)~0x30;             /* zegar kbd+mysz on */
            cfg |= 0x40;                  /* translacja set 1 */
            if (wait_write()) {
                outb(PS2_CMD, 0x60);
                if (wait_write()) outb(PS2_DATA, cfg);
            }
        }
    }
    /* self-test kontrolera */
    if (!wait_write()) return 0;
    outb(PS2_CMD, 0xAA);
    if (!wait_read() || inb(PS2_DATA) != 0x55) return 0;
    /* wlacz porty */
    if (wait_write()) outb(PS2_CMD, 0xAE);   /* klawiatura */
    if (wait_write()) outb(PS2_CMD, 0xA8);   /* mysz */
    flush();
    /* klawiatura: wlacz skanowanie */
    kbd_ready = ps2_send(0, 0xF4);
    /* mysz: ustawienia domyslne + wlacz raportowanie pakietow */
    if (ps2_send(1, 0xF6))
        mouse_ready = ps2_send(1, 0xF4);
    flush();
    return (kbd_ready ? 1 : 0) | (mouse_ready ? 2 : 0);
}
int input_kbd_ready(void) { return kbd_ready; }
int input_mouse_ready(void) { return mouse_ready; }

/* Scancodes set 1 -> znaki. Baza QWERTY (pl programisty i
   en-us); pl-qwertz zamienia Y/Z, en-gb ma brytyjskie symbole
   (Shift+2 = ", Shift+' = @, klawisz \\ = #/~). Polskie znaki
   AltGr ukladu pl nie mieszcza sie w konsoli ASCII shella. */
static const char sc_plain[128] = {
    0, 27, '1','2','3','4','5','6','7','8','9','0','-','=', '\b', '\t',
    'q','w','e','r','t','y','u','i','o','p','[',']', '\n', 0, 'a','s',
    'd','f','g','h','j','k','l',';','\'','`', 0, '\\', 'z','x','c','v',
    'b','n','m',',','.','/', 0, '*', 0, ' ', 0, 0,0,0,0,0,0,0,0,0,0,
    0,0, '7','8','9','-','4','5','6','+','1','2','3','0','.', 0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
};
static const char sc_shift[128] = {
    0, 27, '!','@','#','$','%','^','&','*','(',')','_','+', '\b', '\t',
    'Q','W','E','R','T','Y','U','I','O','P','{','}', '\n', 0, 'A','S',
    'D','F','G','H','J','K','L',':','"','~', 0, '|', 'Z','X','C','V',
    'B','N','M','<','>','?', 0, '*', 0, ' ', 0, 0,0,0,0,0,0,0,0,0,0,
    0,0, '7','8','9','-','4','5','6','+','1','2','3','0','.', 0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
};

static int kbd_byte(u8 sc) {
    if (sc == 0xE0) { e0_prefix = 1; return -1; }
    if (e0_prefix) {
        e0_prefix = 0;
        if (sc & 0x80) return -1;         /* zwolnienie klawisza */
        switch (sc) {
        case 0x48: return KEY_UP;
        case 0x50: return KEY_DOWN;
        case 0x4B: return KEY_LEFT;
        case 0x4D: return KEY_RIGHT;
        case 0x47: return KEY_HOME;
        case 0x4F: return KEY_END;
        case 0x53: return KEY_DEL;
        case 0x1C: return '\n';           /* Enter numeryczny */
        case 0x35: return '/';
        default: return -1;
        }
    }
    if (sc == 0x2A || sc == 0x36) { shift_down = 1; return -1; }
    if (sc == 0xAA || sc == 0xB6) { shift_down = 0; return -1; }
    if (sc == 0x3A) { caps_lock = !caps_lock; return -1; }
    if (sc & 0x80) return -1;             /* zwolnienie */
    char c = shift_down ? sc_shift[sc] : sc_plain[sc];
    const char *layout = locale_keyboard_code();
    if (layout[0] == 'p' && layout[2] == '-') {
        /* pl-qwertz: Y i Z zamienione miejscami */
        if (sc == 0x15) c = shift_down ? 'Z' : 'z';
        else if (sc == 0x2C) c = shift_down ? 'Y' : 'y';
    } else if (layout[3] == 'g') {
        /* en-gb: brytyjskie symbole */
        if (sc == 0x03 && shift_down) c = '"';
        else if (sc == 0x28 && shift_down) c = '@';
        else if (sc == 0x2B) c = shift_down ? '~' : '#';
    }
    if (!c) return -1;
    if (caps_lock && c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    else if (caps_lock && shift_down && c >= 'A' && c <= 'Z')
        c = (char)(c - 'A' + 'a');
    kbd_chars++;
    return (unsigned char)c;
}

static void mouse_byte(u8 b) {
    if (mouse_pkt_n == 0 && !(b & 0x08)) return;  /* synchronizacja */
    mouse_pkt[mouse_pkt_n++] = b;
    if (mouse_pkt_n < 3) return;
    mouse_pkt_n = 0;
    mouse_packets++;
    int dx = mouse_pkt[1];
    int dy = mouse_pkt[2];
    if (mouse_pkt[0] & 0x10) dx -= 256;
    if (mouse_pkt[0] & 0x20) dy -= 256;
    if (mouse_pkt[0] & 0xC0) { dx = 0; dy = 0; }  /* overflow */
    mouse_x += dx;
    mouse_y -= dy;                        /* PS/2: +dy = w gore */
    if (mouse_x < 0) mouse_x = 0;
    if (mouse_x > 1023) mouse_x = 1023;
    if (mouse_y < 0) mouse_y = 0;
    if (mouse_y > 767) mouse_y = 767;
    int prev = mouse_buttons;
    mouse_buttons = mouse_pkt[0] & 0x07;
    if (dx || dy) mouse_moved_flag = 1;
    if ((mouse_buttons & 1) && !(prev & 1)) {
        click_pending = 1;
        click_x = mouse_x; click_y = mouse_y;
    }
}

int input_poll_char(void) {
    /* Odpytuj i8042: bajty myszy obslugujemy od razu (ruch/klik),
       znak klawiatury zwracamy do petli shella. */
    for (int i = 0; i < 32; i++) {
        u8 st = inb(PS2_STAT);
        if (!(st & 0x01)) return -1;
        u8 b = inb(PS2_DATA);
        if (st & 0x20) {                  /* AUX = mysz */
            mouse_byte(b);
            continue;
        }
        int c = kbd_byte(b);
        if (c >= 0) return c;
    }
    return -1;
}

void input_mouse_state(int *x, int *y, int *buttons) {
    *x = mouse_x; *y = mouse_y; *buttons = mouse_buttons;
}
int input_mouse_moved(void) {
    int m = mouse_moved_flag;
    mouse_moved_flag = 0;
    return m;
}
int input_mouse_click(int *x, int *y) {
    if (!click_pending) return 0;
    click_pending = 0;
    *x = click_x; *y = click_y;
    return 1;
}
void input_counters(unsigned *kc, unsigned *mp) {
    *kc = kbd_chars; *mp = mouse_packets;
}
#else
/* ARM/ARM64 QEMU virt: brak i8042/PS/2, wejscie tylko serial. */
int input_init(void) { return 0; }
int input_kbd_ready(void) { return 0; }
int input_mouse_ready(void) { return 0; }
int input_poll_char(void) { return -1; }
void input_mouse_state(int *x, int *y, int *buttons) {
    *x = 0; *y = 0; *buttons = 0;
}
int input_mouse_moved(void) { return 0; }
int input_mouse_click(int *x, int *y) { (void)x; (void)y; return 0; }
void input_counters(unsigned *kc, unsigned *mp) { *kc = 0; *mp = 0; }
#endif

#ifdef ARCH_X86_64
static void putnum(unsigned v) {
    char tmp[16]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    char out[16]; int i = 0;
    while (n) out[i++] = tmp[--n];
    out[i] = 0;
    kputs(out);
}
#endif

int input_handle(const char *line) {
    if (!streq(line, "input") && !streq(line, "input status") &&
        !streq(line, "klawiatura") && !streq(line, "mysz"))
        return 0;
#ifdef ARCH_X86_64
    unsigned kc, mp;
    input_counters(&kc, &mp);
    int x, y, btn;
    input_mouse_state(&x, &y, &btn);
    kputs("input (PS/2 i8042, polling, rownolegle z serialem):\n");
    kputs("  klawiatura PS/2: ");
    kputs(input_kbd_ready() ? "gotowa (scancodes set 1 -> shell)\n"
                            : "NIE odpowiada\n");
    kputs("  uklad klawiatury: "); kputs(locale_keyboard_name());
    kputs(" ["); kputs(locale_keyboard_short());
    kputs("] (keyboard list, zmiana: sudo keyboard set <uklad>)\n");
    kputs("  mysz PS/2: ");
    kputs(input_mouse_ready() ? "gotowa (pakiety 3-bajtowe, kursor "
                                "na framebufferze, klik ikon/okien)\n"
                              : "NIE odpowiada\n");
    kputs("  kursor: x="); putnum((unsigned)x);
    kputs(" y="); putnum((unsigned)y);
    kputs(" przyciski="); putnum((unsigned)btn); kputs("\n");
    kputs("  znaki z klawiatury: "); putnum(kc);
    kputs(", pakiety myszy: "); putnum(mp); kputs("\n");
#else
    kputs("input: brak PS/2/i8042 na ");
    kputs(arch_name());
    kputs(" (QEMU virt) - klawiatura i mysz niedostepne, "
          "wejscie tylko serial PL011\n");
#endif
    return 1;
}
