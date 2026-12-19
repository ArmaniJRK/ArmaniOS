/* Gra Snake wbudowana w ArmaniOS. Patrz snake.h.
   Plansza tekstowa na serialu, WASD/strzalki, jeden klawisz =
   jeden krok (serial blokujacy - gra turowa, uczciwie).
   Enter/spacja = krok w biezacym kierunku, q = wyjscie. */
#include "snake.h"
#include "arch.h"
#include "drivers.h"

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void scpy(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void putnum(int v) {
    char buf[16]; int i = 0;
    if (v == 0) { kputs("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + v % 10); v /= 10; }
    while (i > 0) { char c[2] = { buf[--i], 0 }; kputs(c); }
}

#define SW 24
#define SH 14
#define SMAX (SW * SH)
static int sx[SMAX], sy[SMAX];   /* segmenty weza, [0] = glowa */
static int slen_;
static int dirx, diry;
static int foodx, foody;
static int score;
static unsigned rng_state;

static unsigned rng(void) {
    rng_state = rng_state * 1103515245u + 12345u;
    return (rng_state >> 16) & 0x7FFF;
}
static int on_snake(int x, int y) {
    for (int i = 0; i < slen_; i++)
        if (sx[i] == x && sy[i] == y) return 1;
    return 0;
}
static void place_food(void) {
    for (int tries = 0; tries < 200; tries++) {
        int x = (int)(rng() % SW);
        int y = (int)(rng() % SH);
        if (!on_snake(x, y)) { foodx = x; foody = y; return; }
    }
    foodx = 0; foody = 0;
}
static void draw(void) {
    kputs("\033[H\033[2J");   /* home + czysc (terminal ANSI) */
    kputs("SNAKE  wynik: "); putnum(score);
    kputs("  dlugosc: "); putnum(slen_);
    kputs("  WASD/strzalki, Enter=krok, q=wyjscie\n");
    kputs("+");
    for (int x = 0; x < SW; x++) kputs("--");
    kputs("+\n");
    for (int y = 0; y < SH; y++) {
        kputs("|");
        for (int x = 0; x < SW; x++) {
            if (x == sx[0] && y == sy[0]) kputs("@@");
            else if (on_snake(x, y)) kputs("##");
            else if (x == foodx && y == foody) kputs("**");
            else kputs("  ");
        }
        kputs("|\n");
    }
    kputs("+");
    for (int x = 0; x < SW; x++) kputs("--");
    kputs("+\n");
}
/* Jeden krok. Zwraca 0 = koniec gry (kolizja). */
static int step(void) {
    int nx = sx[0] + dirx;
    int ny = sy[0] + diry;
    if (nx < 0 || nx >= SW || ny < 0 || ny >= SH) return 0;
    int eating = (nx == foodx && ny == foody);
    /* kolizja z cialem (ogon ucieka, chyba ze jemy) */
    int check = eating ? slen_ : slen_ - 1;
    for (int i = 0; i < check; i++)
        if (sx[i] == nx && sy[i] == ny) return 0;
    for (int i = slen_; i > 0; i--) {
        sx[i] = sx[i - 1]; sy[i] = sy[i - 1];
    }
    sx[0] = nx; sy[0] = ny;
    if (eating) {
        slen_++;
        score += 10;
        place_food();
    }
    return 1;
}

static int last_score = -1;
static int last_len;
static int last_over;   /* 1 = kolizja, 0 = wyjscie q */

static void play(void) {
    rng_state = (unsigned)drivers_uptime_seconds() * 2654435761u
              + 0x5EEDu + (unsigned)score;
    slen_ = 3;
    sx[0] = SW / 2;     sy[0] = SH / 2;
    sx[1] = SW / 2 - 1; sy[1] = SH / 2;
    sx[2] = SW / 2 - 2; sy[2] = SH / 2;
    dirx = 1; diry = 0;
    score = 0;
    place_food();
    kputs("Snake: WASD albo strzalki, Enter/spacja = krok prosto, "
          "q = wyjscie.\n");
    kputs("Zjadaj ** , nie uderzaj w sciane ani w siebie.\n");
    draw();
    for (;;) {
        int c = serial_getc();
        if (c == 'q' || c == 'Q') { last_over = 0; break; }
        int ndx = dirx, ndy = diry;
        if (c == 'w' || c == 'W') { ndx = 0; ndy = -1; }
        else if (c == 's' || c == 'S') { ndx = 0; ndy = 1; }
        else if (c == 'a' || c == 'A') { ndx = -1; ndy = 0; }
        else if (c == 'd' || c == 'D') { ndx = 1; ndy = 0; }
        else if (c == 27) {   /* strzalki: ESC [ A/B/C/D */
            int c2 = serial_getc();
            if (c2 == '[') {
                int c3 = serial_getc();
                if (c3 == 'A') { ndx = 0; ndy = -1; }
                else if (c3 == 'B') { ndx = 0; ndy = 1; }
                else if (c3 == 'C') { ndx = 1; ndy = 0; }
                else if (c3 == 'D') { ndx = -1; ndy = 0; }
                else continue;
            } else continue;
        }
        else if (c == '\r' || c == '\n' || c == ' ') {
            /* krok w biezacym kierunku */
        }
        else continue;   /* inny klawisz: ignoruj, bez kroku */
        /* zakaz zawracania o 180 stopni */
        if (!(ndx == -dirx && ndy == -diry)) { dirx = ndx; diry = ndy; }
        if (!step()) { last_over = 1; break; }
        draw();
    }
    last_score = score;
    last_len = slen_;
    draw();
    if (last_over) kputs("KONIEC GRY - kolizja! ");
    else kputs("Snake: wyjscie (q). ");
    kputs("Wynik: "); putnum(score);
    kputs(", dlugosc weza: "); putnum(slen_);
    kputs("\n");
}

int snake_gui_lines(char lines[][72], int max_lines) {
    int i = 0;
    if (i < max_lines) scpy(lines[i++], "Snake - gra (komenda: snake)", 72);
    if (i < max_lines)
        scpy(lines[i++], "Sterowanie: WASD/strzalki, Enter=krok, q=wyjscie", 72);
    if (last_score >= 0 && i < max_lines) {
        char tmp[72]; scpy(tmp, "Ostatnia gra: wynik ", sizeof(tmp));
        char nb[16]; int n = 0, v = last_score;
        if (!v) nb[n++] = '0';
        char rev[16]; int rn = 0;
        while (v > 0) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
        while (rn) nb[n++] = rev[--rn];
        nb[n] = 0;
        int tl = 0; while (tmp[tl]) tl++;
        scpy(tmp + tl, nb, (int)sizeof(tmp) - tl);
        tl = 0; while (tmp[tl]) tl++;
        scpy(tmp + tl, last_over ? " (kolizja)" : " (wyjscie q)",
             (int)sizeof(tmp) - tl);
        scpy(lines[i++], tmp, 72);
        (void)last_len;
    } else if (i < max_lines) {
        scpy(lines[i++], "Jeszcze nie grales w tej sesji.", 72);
    }
    if (i < max_lines)
        scpy(lines[i++], "Plansza tekstowa na serialu, gra turowa.", 72);
    return i;
}

int snake_handle(const char *line) {
    if (streq(line, "snake")) { play(); return 1; }
    return 0;
}
