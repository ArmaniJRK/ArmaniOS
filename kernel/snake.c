/* Gra Snake wbudowana w ArmaniOS (agenci: auto, ROBIN 7.9). Patrz snake.h.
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

/* ===== Snake agentow (7.9): auto-gra, jak najmniej zasobow =====
   Stale bufory planszy 24x14, zero alokacji, BFS (kolejka na
   stosie) do jedzenia z omijaniem ciala; gdy drogi brak, ruch
   maksymalizujacy wolna przestrzen (flood fill z limitem).
   Co trzeci agent (wg hasha nazwy) gra zachlannie (Manhattan) -
   rozne style daja rozne wyniki w turnieju agentos snake. */
static unsigned name_hash(const char *s) {
    unsigned h = 5381;
    while (*s) h = h * 33 + (unsigned char)*s++;
    return h;
}
static int cell_blocked(int x, int y, int ignore_tail) {
    if (x < 0 || x >= SW || y < 0 || y >= SH) return 1;
    int check = ignore_tail ? slen_ - 1 : slen_;
    for (int i = 0; i < check; i++)
        if (sx[i] == x && sy[i] == y) return 1;
    return 0;
}
/* BFS glowa->jedzenie; zwraca pierwszy krok (dx,dy) albo 0. */
static int bfs_step(int rot, int *odx, int *ody) {
    static const int dxs[4] = {1, 0, -1, 0};
    static const int dys[4] = {0, 1, 0, -1};
    static short prev[SMAX];
    static short queue[SMAX];
    for (int i = 0; i < SMAX; i++) prev[i] = -2;
    int qh = 0, qt = 0;
    int start = sy[0] * SW + sx[0];
    int goal = foody * SW + foodx;
    prev[start] = -1;
    queue[qt++] = (short)start;
    while (qh < qt) {
        int cur = queue[qh++];
        if (cur == goal) break;
        int cx = cur % SW, cy = cur / SW;
        for (int k = 0; k < 4; k++) {
            int d = (k + rot) & 3;
            int nx = cx + dxs[d], ny = cy + dys[d];
            if (cell_blocked(nx, ny, 1)) continue;
            int ni = ny * SW + nx;
            if (prev[ni] != -2) continue;
            prev[ni] = (short)cur;
            queue[qt++] = (short)ni;
        }
    }
    if (prev[goal] == -2) return 0;
    int cur = goal;
    while (prev[cur] != -1 && prev[cur] != start) cur = prev[cur];
    if (prev[cur] == -1) return 0;   /* jedzenie na glowie */
    *odx = (cur % SW) - sx[0];
    *ody = (cur / SW) - sy[0];
    return 1;
}
static int flood_free(int x, int y) {
    static unsigned char seen[SMAX];
    static short queue[SMAX];
    for (int i = 0; i < SMAX; i++) seen[i] = 0;
    int qh = 0, qt = 0, n = 0;
    queue[qt++] = (short)(y * SW + x);
    seen[y * SW + x] = 1;
    while (qh < qt && n < 96) {      /* limit: oszczednie */
        int cur = queue[qh++]; n++;
        int cx = cur % SW, cy = cur / SW;
        static const int dxs[4] = {1, -1, 0, 0};
        static const int dys[4] = {0, 0, 1, -1};
        for (int k = 0; k < 4; k++) {
            int nx = cx + dxs[k], ny = cy + dys[k];
            if (cell_blocked(nx, ny, 1)) continue;
            int ni = ny * SW + nx;
            if (seen[ni]) continue;
            seen[ni] = 1;
            queue[qt++] = (short)ni;
        }
    }
    return n;
}
static int agent_choose(int greedy, int rot) {
    static const int dxs[4] = {1, 0, -1, 0};
    static const int dys[4] = {0, 1, 0, -1};
    if (!greedy) {
        int dx, dy;
        if (bfs_step(rot, &dx, &dy) &&
            !(dx == -dirx && dy == -diry)) {
            dirx = dx; diry = dy;
            return 1;
        }
    }
    int best = -1, best_score = -100000;
    for (int k = 0; k < 4; k++) {
        int d = (k + rot) & 3;
        int dx = dxs[d], dy = dys[d];
        if (dx == -dirx && dy == -diry) continue;
        int nx = sx[0] + dx, ny = sy[0] + dy;
        int eating = (nx == foodx && ny == foody);
        if (cell_blocked(nx, ny, !eating)) continue;
        int dist = (nx > foodx ? nx - foodx : foodx - nx) +
                   (ny > foody ? ny - foody : foody - ny);
        int score = greedy ? -dist * 8 + flood_free(nx, ny) / 4
                           : flood_free(nx, ny) * 4 - dist;
        if (dx == dirx && dy == diry) score += 2;
        if (score > best_score) { best_score = score; best = d; }
    }
    if (best < 0) return 0;
    dirx = dxs[best]; diry = dys[best];
    return 1;
}
int snake_agent_play(const char *name, int seed, int max_steps,
                     struct snake_agent_result *out) {
    if (!name || !name[0]) name = "local";
    if (max_steps < 10) max_steps = 10;
    if (max_steps > 2000) max_steps = 2000;
    unsigned h = name_hash(name);
    rng_state = h ^ (unsigned)(seed * 2654435761u) ^ 0x5EEDu;
    slen_ = 3;
    sx[0] = SW / 2;     sy[0] = SH / 2;
    sx[1] = SW / 2 - 1; sy[1] = SH / 2;
    sx[2] = SW / 2 - 2; sy[2] = SH / 2;
    dirx = 1; diry = 0;
    score = 0;
    place_food();
    int greedy = (h % 3) == 0;
    int rot = (int)(h & 3);
    int steps = 0, over = 0;
    while (steps < max_steps) {
        if (!agent_choose(greedy, rot)) { over = 1; break; }
        if (!step()) { over = 1; break; }
        steps++;
    }
    last_score = score;
    last_len = slen_;
    last_over = over;
    if (out) {
        out->score = score;
        out->len = slen_;
        out->steps = steps;
        out->food = score / 10;
        out->over = over;
    }
    return score;
}
int snake_agent_selftest(void) {
    struct snake_agent_result r;
    snake_agent_play("local", 7, 400, &r);
    return r.steps > 10 && r.len >= 3 && r.score == r.food * 10;
}
static int parse_tail_num(const char *s, int fallback) {
    int v = 0, any = 0;
    while (*s == ' ') s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s++ - '0'); any = 1;
        if (v > 100000) break;
    }
    return any ? v : fallback;
}

int snake_handle(const char *line) {
    if (streq(line, "snake")) { play(); return 1; }
    if (streq(line, "snake test")) {
        kputs(snake_agent_selftest()
              ? "snake test: PASS (auto BFS/zachlanny, stale bufory)\n"
              : "snake test: FAIL\n");
        return 1;
    }
    if (streq(line, "snake auto") ||
        (line[0]=='s' && line[5]==' ' && line[6]=='a')) {
        /* snake auto [agent] [max] */
        char name[24]; int n = 0;
        const char *s = line + 10;
        while (*s == ' ') s++;
        while (s[n] && s[n] != ' ' && n < 23) { name[n] = s[n]; n++; }
        name[n] = 0;
        int max_steps = parse_tail_num(s + n, 600);
        struct snake_agent_result r;
        snake_agent_play(n ? name : "local", 1, max_steps, &r);
        kputs("snake auto: agent "); kputs(n ? name : "local");
        kputs(" wynik="); putnum(r.score);
        kputs(" dlugosc="); putnum(r.len);
        kputs(" kroki="); putnum(r.steps);
        kputs(" jedzenie="); putnum(r.food);
        kputs(r.over ? " koniec=kolizja\n" : " koniec=limit krokow\n");
        return 1;
    }
    return 0;
}
