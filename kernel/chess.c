/* Szachy ArmaniOS. Patrz chess.h.
   Plansza: sq[64], a1=0 .. h8=63; figury P=1 N=2 B=3 R=4 Q=5
   K=6, znak = kolor (biale +, czarne -). Silnik: negamax
   alfa-beta, ocena = wagi agenta x cechy (material, mobilnosc,
   bezpieczenstwo krola, centrum) + tabele pozycyjne. Samonauka:
   po partii wagi agenta zmienia regula TD-podobna (blad wyniku
   wzgledem przewidywania z materialu x srednie cechy partii). */
#include "chess.h"
#include "agents.h"
#include "agentos.h"
#include "desktop.h"
#include "drivers.h"
#include "fs.h"
#include "arch.h"
#include "input.h"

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
static void putnum(int v) {
    char buf[16]; int i = 0;
    if (v < 0) { kputs("-"); v = -v; }
    if (!v) { kputs("0"); return; }
    while (v > 0) { buf[i++] = (char)('0' + v % 10); v /= 10; }
    while (i > 0) { char c[2] = { buf[--i], 0 }; kputs(c); }
}
static void numcat(char *d, int v, int max) {
    char buf[16], out[16]; int i = 0, o = 0;
    if (v < 0) { out[o++] = '-'; v = -v; }
    if (!v) buf[i++] = '0';
    while (v > 0) { buf[i++] = (char)('0' + v % 10); v /= 10; }
    while (i > 0) out[o++] = buf[--i];
    out[o] = 0;
    scat(d, out, max);
}
static const char *next_word(const char *s, char *buf, int max) {
    while (*s == ' ' || *s == '\n' || *s == '\t') s++;
    int n = 0;
    while (s[n] && s[n] != ' ' && s[n] != '\n' && s[n] != '\t' &&
           n < max - 1) { buf[n] = s[n]; n++; }
    buf[n] = 0;
    s += n;
    while (*s == ' ' || *s == '\n' || *s == '\t') s++;
    return s;
}
static int parse_num(const char *s, int dflt) {
    if (!s || !*s) return dflt;
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v > 0 ? v : dflt;
}
static unsigned rng_state = 0xC0FFEEu;
static unsigned rng(void) {
    rng_state = rng_state * 1103515245u + 12345u;
    return (rng_state >> 16) & 0x7FFF;
}

/* ================= plansza i ruchy ================= */
#define EMPTY 0
#define PAWN 1
#define KNIGHT 2
#define BISHOP 3
#define ROOK 4
#define QUEEN 5
#define KING 6
#define WHITE 1
#define BLACK (-1)

struct board {
    signed char sq[64];
    int side;          /* WHITE / BLACK: czyj ruch */
    int castling;      /* bity: 1=WK 2=WQ 4=BK 8=BQ */
    int ep;            /* pole bicia w przelocie albo -1 */
    int halfmove;      /* polruchy od bicia/ruchu pionem (50 ruchow) */
    int fullmove;
};
struct move {
    signed char from, to, promo;   /* promo: typ figury albo 0 */
    signed char capture;           /* zbita figura (znak) albo 0 */
    signed char flags;             /* 1=roszada K, 2=roszada Q, 4=ep */
};
#define MAX_MOVES 256
#define MAX_PLY 512

static int file_of(int s) { return s & 7; }
static int rank_of(int s) { return s >> 3; }
static int on_board(int f, int r) { return f >= 0 && f < 8 && r >= 0 && r < 8; }
static int color_of(int p) { return p > 0 ? WHITE : p < 0 ? BLACK : 0; }
static int type_of(int p) { return p < 0 ? -p : p; }

static void board_init(struct board *b) {
    static const signed char back[8] = { ROOK, KNIGHT, BISHOP, QUEEN,
                                        KING, BISHOP, KNIGHT, ROOK };
    for (int i = 0; i < 64; i++) b->sq[i] = EMPTY;
    for (int f = 0; f < 8; f++) {
        b->sq[f] = back[f];
        b->sq[8 + f] = PAWN;
        b->sq[48 + f] = -PAWN;
        b->sq[56 + f] = (signed char)-back[f];
    }
    b->side = WHITE;
    b->castling = 1 | 2 | 4 | 8;
    b->ep = -1;
    b->halfmove = 0;
    b->fullmove = 1;
}

static void board_copy(struct board *d, const struct board *b) {
    for (int i = 0; i < 64; i++) d->sq[i] = b->sq[i];
    d->side = b->side;
    d->castling = b->castling;
    d->ep = b->ep;
    d->halfmove = b->halfmove;
    d->fullmove = b->fullmove;
}

/* Czy pole s jest atakowane przez kolor by? */
static int attacked(const struct board *b, int s, int by) {
    int f = file_of(s), r = rank_of(s);
    /* piony */
    int pr = r - by;   /* pion atakujacy stoi rzad nizej (dla bialych) */
    for (int df = -1; df <= 1; df += 2)
        if (on_board(f + df, pr) &&
            b->sq[pr * 8 + f + df] == by * PAWN) return 1;
    static const int kd[8][2] = { {1,2},{2,1},{2,-1},{1,-2},
                                  {-1,-2},{-2,-1},{-2,1},{-1,2} };
    for (int i = 0; i < 8; i++) {
        int nf = f + kd[i][0], nr = r + kd[i][1];
        if (on_board(nf, nr) && b->sq[nr * 8 + nf] == by * KNIGHT)
            return 1;
    }
    for (int df = -1; df <= 1; df++)
        for (int dr = -1; dr <= 1; dr++) {
            if (!df && !dr) continue;
            if (on_board(f + df, r + dr) &&
                b->sq[(r + dr) * 8 + f + df] == by * KING) return 1;
        }
    static const int rd[4][2] = { {1,0},{-1,0},{0,1},{0,-1} };
    static const int bd[4][2] = { {1,1},{1,-1},{-1,1},{-1,-1} };
    for (int i = 0; i < 4; i++) {
        int nf = f, nr = r;
        for (;;) {
            nf += rd[i][0]; nr += rd[i][1];
            if (!on_board(nf, nr)) break;
            int p = b->sq[nr * 8 + nf];
            if (p) {
                if (color_of(p) == by &&
                    (type_of(p) == ROOK || type_of(p) == QUEEN))
                    return 1;
                break;
            }
        }
        nf = f; nr = r;
        for (;;) {
            nf += bd[i][0]; nr += bd[i][1];
            if (!on_board(nf, nr)) break;
            int p = b->sq[nr * 8 + nf];
            if (p) {
                if (color_of(p) == by &&
                    (type_of(p) == BISHOP || type_of(p) == QUEEN))
                    return 1;
                break;
            }
        }
    }
    return 0;
}
static int king_sq(const struct board *b, int color) {
    for (int i = 0; i < 64; i++)
        if (b->sq[i] == color * KING) return i;
    return -1;
}
static int in_check(const struct board *b, int color) {
    int k = king_sq(b, color);
    return k >= 0 && attacked(b, k, -color);
}

static void add_move(struct move *mv, int *n, int from, int to,
                     int promo, int capture, int flags) {
    if (*n >= MAX_MOVES) return;
    mv[*n].from = (signed char)from;
    mv[*n].to = (signed char)to;
    mv[*n].promo = (signed char)promo;
    mv[*n].capture = (signed char)capture;
    mv[*n].flags = (signed char)flags;
    (*n)++;
}

/* Ruchy pseudolegalne (bez sprawdzania szacha wlasnego krola,
   ale roszada sprawdza pola przechodzone). */
static int gen_pseudo(const struct board *b, struct move *mv) {
    int n = 0, side = b->side;
    static const int kd[8][2] = { {1,2},{2,1},{2,-1},{1,-2},
                                  {-1,-2},{-2,-1},{-2,1},{-1,2} };
    static const int dirs[8][2] = { {1,0},{-1,0},{0,1},{0,-1},
                                    {1,1},{1,-1},{-1,1},{-1,-1} };
    for (int s = 0; s < 64; s++) {
        int p = b->sq[s];
        if (color_of(p) != side) continue;
        int t = type_of(p), f = file_of(s), r = rank_of(s);
        if (t == PAWN) {
            int dir = side, start_rank = side == WHITE ? 1 : 6;
            int promo_rank = side == WHITE ? 7 : 0;
            int one = s + dir * 8;
            if (on_board(f, r + dir) && !b->sq[one]) {
                if (r + dir == promo_rank) {
                    for (int pr = QUEEN; pr >= KNIGHT; pr--)
                        add_move(mv, &n, s, one, pr, 0, 0);
                } else {
                    add_move(mv, &n, s, one, 0, 0, 0);
                    int two = s + dir * 16;
                    if (r == start_rank && !b->sq[two])
                        add_move(mv, &n, s, two, 0, 0, 0);
                }
            }
            for (int df = -1; df <= 1; df += 2) {
                int nf = f + df, nr = r + dir;
                if (!on_board(nf, nr)) continue;
                int to = nr * 8 + nf;
                int q = b->sq[to];
                if (q && color_of(q) == -side) {
                    if (nr == promo_rank) {
                        for (int pr = QUEEN; pr >= KNIGHT; pr--)
                            add_move(mv, &n, s, to, pr, q, 0);
                    } else add_move(mv, &n, s, to, 0, q, 0);
                } else if (to == b->ep) {
                    add_move(mv, &n, s, to, 0, -side * PAWN, 4);
                }
            }
        } else if (t == KNIGHT || t == KING) {
            for (int i = 0; i < 8; i++) {
                int df = t == KNIGHT ? kd[i][0] : dirs[i][0];
                int dr = t == KNIGHT ? kd[i][1] : dirs[i][1];
                int nf = f + df, nr = r + dr;
                if (!on_board(nf, nr)) continue;
                int to = nr * 8 + nf, q = b->sq[to];
                if (!q || color_of(q) == -side)
                    add_move(mv, &n, s, to, 0, q, 0);
            }
            if (t == KING) {
                int home = side == WHITE ? 4 : 60;
                int kb = side == WHITE ? 1 : 4;
                int qb = side == WHITE ? 2 : 8;
                if (s == home && !in_check(b, side)) {
                    if ((b->castling & kb) && !b->sq[home + 1] &&
                        !b->sq[home + 2] &&
                        b->sq[home + 3] == side * ROOK &&
                        !attacked(b, home + 1, -side) &&
                        !attacked(b, home + 2, -side))
                        add_move(mv, &n, s, home + 2, 0, 0, 1);
                    if ((b->castling & qb) && !b->sq[home - 1] &&
                        !b->sq[home - 2] && !b->sq[home - 3] &&
                        b->sq[home - 4] == side * ROOK &&
                        !attacked(b, home - 1, -side) &&
                        !attacked(b, home - 2, -side))
                        add_move(mv, &n, s, home - 2, 0, 0, 2);
                }
            }
        } else {   /* figury liniowe B/R/Q */
            int lo = t == BISHOP ? 4 : 0;
            int hi = t == ROOK ? 4 : 8;
            for (int i = lo; i < hi; i++) {
                int nf = f, nr = r;
                for (;;) {
                    nf += dirs[i][0]; nr += dirs[i][1];
                    if (!on_board(nf, nr)) break;
                    int to = nr * 8 + nf, q = b->sq[to];
                    if (!q) add_move(mv, &n, s, to, 0, 0, 0);
                    else {
                        if (color_of(q) == -side)
                            add_move(mv, &n, s, to, 0, q, 0);
                        break;
                    }
                }
            }
        }
    }
    return n;
}

static void make_move(struct board *b, const struct move *m) {
    int p = b->sq[m->from];
    int side = color_of(p);
    b->halfmove = (type_of(p) == PAWN || m->capture) ? 0
                                                     : b->halfmove + 1;
    b->ep = -1;
    if (type_of(p) == PAWN) {
        int d = m->to - m->from;
        if (d == 16 || d == -16) b->ep = (m->from + m->to) / 2;
    }
    if (m->flags & 4)   /* bicie w przelocie: zdejmij piona obok */
        b->sq[m->to - side * 8] = EMPTY;
    b->sq[m->to] = m->promo ? (signed char)(side * m->promo) : (signed char)p;
    b->sq[m->from] = EMPTY;
    if (m->flags & 1) {   /* roszada krotka: wieza h->f */
        b->sq[m->to - 1] = b->sq[m->to + 1];
        b->sq[m->to + 1] = EMPTY;
    } else if (m->flags & 2) {   /* roszada dluga: wieza a->d */
        b->sq[m->to + 1] = b->sq[m->to - 2];
        b->sq[m->to - 2] = EMPTY;
    }
    /* prawa roszady */
    if (type_of(p) == KING)
        b->castling &= side == WHITE ? ~(1 | 2) : ~(4 | 8);
    if (m->from == 0 || m->to == 0) b->castling &= ~2;
    if (m->from == 7 || m->to == 7) b->castling &= ~1;
    if (m->from == 56 || m->to == 56) b->castling &= ~8;
    if (m->from == 63 || m->to == 63) b->castling &= ~4;
    if (side == BLACK) b->fullmove++;
    b->side = -side;
}

/* Ruchy legalne: pseudolegalne minus zostawiajace krola w szachu. */
static int gen_legal(const struct board *b, struct move *mv) {
    struct move pseudo[MAX_MOVES];
    int np = gen_pseudo(b, pseudo), n = 0;
    for (int i = 0; i < np; i++) {
        struct board c; board_copy(&c, b);
        make_move(&c, &pseudo[i]);
        if (!in_check(&c, b->side)) mv[n++] = pseudo[i];
    }
    return n;
}

static unsigned board_hash(const struct board *b) {
    unsigned h = 2166136261u;
    for (int i = 0; i < 64; i++) {
        h ^= (unsigned)(b->sq[i] + 8);
        h *= 16777619u;
    }
    h ^= (unsigned)(b->side + 2) * 2654435761u;
    h ^= (unsigned)b->castling * 40503u;
    h ^= (unsigned)(b->ep + 1) * 65599u;
    return h;
}
static int insufficient_material(const struct board *b) {
    int minors = 0;
    for (int i = 0; i < 64; i++) {
        int t = type_of(b->sq[i]);
        if (t == PAWN || t == ROOK || t == QUEEN) return 0;
        if (t == BISHOP || t == KNIGHT) minors++;
    }
    return minors <= 1;
}

/* ================= profile agentow i samonauka ================= */
#define MAX_PROFILES 16
struct profile {
    char name[24];
    int used;
    int w_material, w_mobility, w_king, w_center;   /* wagi oceny */
    int games, wins, draws, losses;
    int last_delta[4];      /* ostatnia zmiana wag (nauka) */
};
static struct profile profiles[MAX_PROFILES];
static int learn_loaded_jrk;
static int learn_load_done;

static void profile_defaults(struct profile *p, const char *name) {
    scpy(p->name, name, sizeof(p->name));
    /* lekko rozne wagi startowe per agent (hash nazwy), zeby
       agenci grali inaczej i bylo sie czego uczyc */
    unsigned h = 0;
    for (int i = 0; name[i]; i++) h = h * 33 + (unsigned char)name[i];
    p->w_material = 100;
    p->w_mobility = 3 + (int)(h % 4);          /* 3..6 */
    p->w_king = 9 + (int)((h >> 3) % 8);       /* 9..16 */
    p->w_center = 4 + (int)((h >> 6) % 6);     /* 4..9 */
    p->games = p->wins = p->draws = p->losses = 0;
    for (int i = 0; i < 4; i++) p->last_delta[i] = 0;
    p->used = 1;
}
static struct profile *profile_for(const char *name) {
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used && streq(profiles[i].name, name))
            return &profiles[i];
    for (int i = 0; i < MAX_PROFILES; i++)
        if (!profiles[i].used) {
            profile_defaults(&profiles[i], name);
            return &profiles[i];
        }
    return 0;
}
/* Synchronizuj profile z rejestrem agentow (wszyscy agenci,
   takze dodani pozniej i wylaczeni - kazdy ma wagi i statystyki). */
static void profiles_sync(void) {
    char names[MAX_PROFILES][24];
    int n = agents_chess_list(names, MAX_PROFILES);
    for (int i = 0; i < n; i++) profile_for(names[i]);
}
static void weights_str(const struct profile *p, char *dst, int max) {
    dst[0] = 0;
    scat(dst, "material=", max); numcat(dst, p->w_material, max);
    scat(dst, " mobilnosc=", max); numcat(dst, p->w_mobility, max);
    scat(dst, " krol=", max); numcat(dst, p->w_king, max);
    scat(dst, " centrum=", max); numcat(dst, p->w_center, max);
}
static int clampi(int v, int lo, int hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

/* Zapis wag/statystyk na JRK (jesli zamontowany). 1 = zapisano. */
static int learn_save_jrk(void) {
    static char buf[2048];
    buf[0] = 0;
    scat(buf, "# ArmaniOS szachy: wagi samonauki agentow\n",
         sizeof(buf));
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct profile *p = &profiles[i];
        if (!p->used) continue;
        scat(buf, p->name, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->w_material, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->w_mobility, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->w_king, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->w_center, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->games, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->wins, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->draws, sizeof(buf)); scat(buf, " ", sizeof(buf));
        numcat(buf, p->losses, sizeof(buf)); scat(buf, "\n", sizeof(buf));
    }
    return fs_jrk_write("/mnt/jrk/szachy-nauka.txt", buf) >= 0;
}
static int learn_load_jrk(void) {
    static char buf[2048];
    int n = fs_jrk_read("/mnt/jrk/szachy-nauka.txt", buf, sizeof(buf));
    if (n <= 0) return 0;
    const char *s = buf;
    int loaded = 0;
    while (*s) {
        while (*s == '\n' || *s == ' ') s++;
        if (!*s) break;
        if (*s == '#') { while (*s && *s != '\n') s++; continue; }
        char name[24];
        s = next_word(s, name, sizeof(name));
        int vals[8], ok = 1;
        for (int i = 0; i < 8; i++) {
            char w[16];
            s = next_word(s, w, sizeof(w));
            if (!w[0]) { ok = 0; break; }
            int neg = w[0] == '-';
            vals[i] = parse_num(w + (neg ? 1 : 0), 0);
            if (neg) vals[i] = -vals[i];
        }
        if (!ok || !name[0]) break;
        struct profile *p = profile_for(name);
        if (!p) break;
        p->w_material = clampi(vals[0], 50, 200);
        p->w_mobility = clampi(vals[1], 0, 20);
        p->w_king = clampi(vals[2], 0, 40);
        p->w_center = clampi(vals[3], 0, 20);
        p->games = vals[4]; p->wins = vals[5];
        p->draws = vals[6]; p->losses = vals[7];
        loaded++;
    }
    return loaded;
}
static void learn_maybe_load(void) {
    if (learn_load_done) return;
    /* nie nadpisuj nauki z RAM starszym plikiem JRK */
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used && profiles[i].games > 0) {
            learn_load_done = 1;
            return;
        }
    if (learn_load_jrk() > 0) {
        learn_loaded_jrk = 1;
        learn_load_done = 1;
    }
}

/* ================= ocena pozycji ================= */
static const int piece_value[7] = { 0, 100, 320, 330, 500, 900, 0 };
/* Tabele pozycyjne (z perspektywy bialych, a1..h8), skromne. */
static int pst(int t, int s, int color) {
    int f = file_of(s), r = rank_of(s);
    if (color == BLACK) r = 7 - r;
    int cf = f < 4 ? f : 7 - f;          /* 0 brzeg .. 3 centrum */
    int cr = r < 4 ? r : 7 - r;
    switch (t) {
    case PAWN:   return r * 6 + (cf >= 2 && r >= 3 ? 10 : 0);
    case KNIGHT: return (cf + cr) * 6 - 12;
    case BISHOP: return (cf + cr) * 4 - 6;
    case ROOK:   return r == 6 ? 18 : cf * 2;
    case QUEEN:  return (cf + cr) * 2;
    case KING:   return (3 - cf) * 8 + (r == 0 ? 14 : r == 1 ? 4 : -r * 8);
    default: return 0;
    }
}
/* Cechy pozycji z perspektywy bialych:
   f[0] material (centypiony), f[1] mobilnosc (ruchy pseudolegalne
   figur lekkich/ciezkich), f[2] bezpieczenstwo krola (oslona
   pionowa), f[3] centrum (zajete pola centralne). */
static void features(const struct board *b, int f[4]) {
    f[0] = f[1] = f[2] = f[3] = 0;
    for (int s = 0; s < 64; s++) {
        int p = b->sq[s];
        if (!p) continue;
        int c = color_of(p), t = type_of(p);
        f[0] += c * (piece_value[t] + pst(t, s, c));
        int file = file_of(s), rank = rank_of(s);
        if (file >= 2 && file <= 5 && rank >= 2 && rank <= 5)
            f[3] += c * (t == PAWN ? 3 : 2);
        if (file >= 3 && file <= 4 && rank >= 3 && rank <= 4)
            f[3] += c * 2;
    }
    /* mobilnosc: liczymy ruchy pseudolegalne obu stron */
    struct move mv[MAX_MOVES];
    struct board tmp; board_copy(&tmp, b);
    tmp.side = WHITE;
    int nw = 0, nb = 0, n = gen_pseudo(&tmp, mv);
    for (int i = 0; i < n; i++)
        if (type_of(b->sq[mv[i].from]) != PAWN) nw++;
    tmp.side = BLACK;
    n = gen_pseudo(&tmp, mv);
    for (int i = 0; i < n; i++)
        if (type_of(b->sq[mv[i].from]) != PAWN) nb++;
    f[1] = nw - nb;
    /* bezpieczenstwo krola: wlasne piony wokol krola */
    for (int c = WHITE; c >= BLACK; c -= 2) {
        int k = king_sq(b, c);
        if (k < 0) continue;
        int shield = 0;
        for (int df = -1; df <= 1; df++)
            for (int dr = -1; dr <= 1; dr++) {
                int nf = file_of(k) + df, nr = rank_of(k) + dr;
                if (on_board(nf, nr) && b->sq[nr * 8 + nf] == c * PAWN)
                    shield++;
            }
        f[2] += c * shield * 2;
    }
}
static int evaluate(const struct board *b, const struct profile *p) {
    int f[4];
    features(b, f);
    return p->w_material * f[0] / 100 + p->w_mobility * f[1] +
           p->w_king * f[2] + p->w_center * f[3];
}

/* ================= silnik: negamax alfa-beta ================= */
#define MATE_SCORE 100000
static int move_order_score(const struct board *b,
                            const struct move *m) {
    int s = 0;
    if (m->capture)
        s += 10 * piece_value[type_of(m->capture)] -
             piece_value[type_of(b->sq[m->from])] / 10;
    if (m->promo) s += piece_value[m->promo];
    return s;
}
static void order_moves(const struct board *b, struct move *mv, int n) {
    for (int i = 1; i < n; i++) {
        struct move m = mv[i];
        int sc = move_order_score(b, &m), j = i - 1;
        while (j >= 0 && move_order_score(b, &mv[j]) < sc) {
            mv[j + 1] = mv[j]; j--;
        }
        mv[j + 1] = m;
    }
}
static int search(struct board *b, int depth, int alpha, int beta,
                  const struct profile *p, int ply) {
    if (b->halfmove >= 100 || insufficient_material(b)) return 0;
    struct move mv[MAX_MOVES];
    int n = gen_legal(b, mv);
    if (!n)
        return in_check(b, b->side) ? -MATE_SCORE + ply : 0;
    if (depth == 0) return b->side * evaluate(b, p);
    order_moves(b, mv, n);
    int best = -MATE_SCORE - 1;
    for (int i = 0; i < n; i++) {
        struct board c; board_copy(&c, b);
        make_move(&c, &mv[i]);
        int sc = -search(&c, depth - 1, -beta, -alpha, p, ply + 1);
        if (sc > best) best = sc;
        if (best > alpha) alpha = best;
        if (alpha >= beta) break;
    }
    return best;
}

/* Stan biezacej partii (wspolny dla terminala/GUI/auto). */
static struct board game;
static int game_started;
static struct board history[MAX_PLY];
static unsigned hash_history[MAX_PLY + 1];
static int ply_count;                 /* wykonane polruchy */
static char san_history[MAX_PLY][12];
static char white_name[24] = "czlowiek";
static char black_name[24] = "czlowiek";
static int game_over;                 /* 0 gra, 1 biale, -1 czarne, 2 remis */
static char game_result[64] = "";
static char last_pgn[8192];
static int have_pgn;
/* Srednie cechy partii per kolor (do samonauki). */
static int feat_sum[2][4], feat_count[2];

static int repetitions(const struct board *b) {
    unsigned h = board_hash(b);
    int c = 0;
    for (int i = 0; i <= ply_count && i <= MAX_PLY; i++)
        if (hash_history[i] == h) c++;
    return c;
}

/* Wybor ruchu agenta: alfa-beta + kara za powtorzenia pozycji
   + losowosc miedzy ruchami o zblizonej ocenie. */
static int engine_pick(struct board *b, const struct profile *p,
                       int depth, struct move *out) {
    struct move mv[MAX_MOVES];
    int n = gen_legal(b, mv);
    if (!n) return 0;
    order_moves(b, mv, n);
    int scores[MAX_MOVES];
    int best = -MATE_SCORE - 1;
    for (int i = 0; i < n; i++) {
        struct board c; board_copy(&c, b);
        make_move(&c, &mv[i]);
        int sc = -search(&c, depth - 1, -MATE_SCORE, MATE_SCORE, p, 1);
        /* unikaj krecenia sie w kolko: kara za powtorzenie */
        if (b == &game) {
            unsigned h = board_hash(&c);
            int seen = 0;
            for (int k = 0; k <= ply_count && k <= MAX_PLY; k++)
                if (hash_history[k] == h) seen++;
            if (seen >= 2) sc -= 250;
            else if (seen == 1) sc -= 35;
        }
        scores[i] = sc;
        if (sc > best) best = sc;
    }
    int cand[MAX_MOVES], nc = 0;
    for (int i = 0; i < n; i++)
        if (scores[i] >= best - 8) cand[nc++] = i;
    *out = mv[cand[rng() % (unsigned)nc]];
    return 1;
}

/* ================= notacja, partia, PGN ================= */
static char piece_letter(int t) {
    return " PNBRQK"[t];
}
static void square_str(int s, char out[3]) {
    out[0] = (char)('a' + file_of(s));
    out[1] = (char)('1' + rank_of(s));
    out[2] = 0;
}
/* SAN (angielskie litery figur, jak w PGN). */
static void move_san(const struct board *b, const struct move *m,
                     char out[12]) {
    out[0] = 0;
    if (m->flags & 1) { scpy(out, "O-O", 12); }
    else if (m->flags & 2) { scpy(out, "O-O-O", 12); }
    else {
        int t = type_of(b->sq[m->from]);
        char sq[3]; square_str(m->to, sq);
        if (t == PAWN) {
            if (m->capture) {
                char tmp[3] = { (char)('a' + file_of(m->from)), 'x', 0 };
                scat(out, tmp, 12);
            }
            scat(out, sq, 12);
            if (m->promo) {
                char tmp[3] = { '=', piece_letter(m->promo), 0 };
                scat(out, tmp, 12);
            }
        } else {
            char tmp[2] = { piece_letter(t), 0 };
            scat(out, tmp, 12);
            /* rozroznienie: inna figura tego typu tez moze tam isc */
            struct move mv[MAX_MOVES];
            int n = gen_legal(b, mv), amb = 0, same_file = 0;
            for (int i = 0; i < n; i++)
                if (mv[i].to == m->to && mv[i].from != m->from &&
                    type_of(b->sq[mv[i].from]) == t) {
                    amb = 1;
                    if (file_of(mv[i].from) == file_of(m->from))
                        same_file = 1;
                }
            if (amb) {
                char d[2] = { same_file
                    ? (char)('1' + rank_of(m->from))
                    : (char)('a' + file_of(m->from)), 0 };
                scat(out, d, 12);
            }
            if (m->capture) scat(out, "x", 12);
            scat(out, sq, 12);
        }
    }
    /* + / # po ruchu */
    struct board c; board_copy(&c, b);
    make_move(&c, m);
    if (in_check(&c, c.side)) {
        struct move mv[MAX_MOVES];
        scat(out, gen_legal(&c, mv) ? "+" : "#", 12);
    }
}
static void move_uci(const struct move *m, char out[6]) {
    square_str(m->from, out);
    square_str(m->to, out + 2);
    if (m->promo) {
        out[4] = (char)(piece_letter(m->promo) - 'A' + 'a');
        out[5] = 0;
    } else out[4] = 0;
}

static void build_pgn(void) {
    last_pgn[0] = 0;
    scat(last_pgn, "[Event \"ArmaniOS szachy\"]\n", sizeof(last_pgn));
    scat(last_pgn, "[Site \"ArmaniOS ROBIN ", sizeof(last_pgn));
    scat(last_pgn, KERNEL_VERSION, sizeof(last_pgn));
    scat(last_pgn, "\"]\n[White \"", sizeof(last_pgn));
    scat(last_pgn, white_name, sizeof(last_pgn));
    scat(last_pgn, "\"]\n[Black \"", sizeof(last_pgn));
    scat(last_pgn, black_name, sizeof(last_pgn));
    scat(last_pgn, "\"]\n[Result \"", sizeof(last_pgn));
    scat(last_pgn, game_over == 1 ? "1-0" : game_over == -1 ? "0-1"
                  : game_over == 2 ? "1/2-1/2" : "*",
         sizeof(last_pgn));
    scat(last_pgn, "\"]\n\n", sizeof(last_pgn));
    for (int i = 0; i < ply_count; i++) {
        if (i % 2 == 0) {
            numcat(last_pgn, i / 2 + 1, sizeof(last_pgn));
            scat(last_pgn, ". ", sizeof(last_pgn));
        }
        scat(last_pgn, san_history[i], sizeof(last_pgn));
        scat(last_pgn, " ", sizeof(last_pgn));
        if (i % 12 == 11) scat(last_pgn, "\n", sizeof(last_pgn));
    }
    scat(last_pgn, game_over == 1 ? "1-0" : game_over == -1 ? "0-1"
                   : game_over == 2 ? "1/2-1/2" : "*",
         sizeof(last_pgn));
    scat(last_pgn, "\n", sizeof(last_pgn));
    have_pgn = 1;
}
static int save_pgn_jrk(void) {
    if (!have_pgn) build_pgn();
    return fs_jrk_write("/mnt/jrk/partia.pgn", last_pgn) >= 0;
}

/* Samonauka po partii: regula TD-podobna.
   blad = wynik - przewidywanie (z sredniego materialu partii);
   waga_i += lr * blad * znak(srednia cecha_i), z ograniczeniami.
   Prosty algorytm, nie siec neuronowa. */
static void learn_after_game(struct profile *p, int color, int result) {
    /* result: +1 wygrana, 0 remis, -1 przegrana (perspektywa agenta) */
    int idx = color == WHITE ? 0 : 1;
    int avg[4];
    for (int i = 0; i < 4; i++)
        avg[i] = feat_count[idx]
            ? feat_sum[idx][i] / feat_count[idx] : 0;
    /* cechy sa z perspektywy bialych; przelicz na agenta */
    for (int i = 0; i < 4; i++) avg[i] *= color;
    int predicted = clampi(avg[0] / 6, -50, 50);    /* -50..50 */
    int err = result * 100 - predicted;              /* -200..200 */
    int *w[4] = { &p->w_material, &p->w_mobility,
                  &p->w_king, &p->w_center };
    static const int lo[4] = { 50, 0, 0, 0 };
    static const int hi[4] = { 200, 20, 40, 20 };
    static const int scale[4] = { 25, 60, 60, 60 };
    int any = 0;
    for (int i = 0; i < 4; i++) {
        int sign = avg[i] > 0 ? 1 : avg[i] < 0 ? -1 : 0;
        int delta = err * sign / scale[i];
        if (!delta && sign && err) delta = err > 0 ? sign : -sign;
        int nw = clampi(*w[i] + delta, lo[i], hi[i]);
        p->last_delta[i] = nw - *w[i];
        if (p->last_delta[i]) any = 1;
        *w[i] = nw;
    }
    if (!any) {
        /* partia bez wyraznych cech: maly krok eksploracyjny
           w mobilnosci, zeby nauka byla widoczna i odwracalna */
        int delta = result >= 0 ? 1 : -1;
        int nw = clampi(p->w_mobility + delta, 0, 20);
        if (nw == p->w_mobility) nw = clampi(p->w_mobility - delta, 0, 20);
        p->last_delta[1] = nw - p->w_mobility;
        p->w_mobility = nw;
    }
    p->games++;
    if (result > 0) p->wins++;
    else if (result < 0) p->losses++;
    else p->draws++;
}

static void new_game(const char *white, const char *black) {
    board_init(&game);
    game_started = 1;
    ply_count = 0;
    hash_history[0] = board_hash(&game);
    scpy(white_name, white, sizeof(white_name));
    scpy(black_name, black, sizeof(black_name));
    game_over = 0;
    game_result[0] = 0;
    have_pgn = 0;
    for (int c = 0; c < 2; c++) {
        feat_count[c] = 0;
        for (int i = 0; i < 4; i++) feat_sum[c][i] = 0;
    }
    rng_state ^= (unsigned)drivers_uptime_seconds() * 2654435761u
               + (unsigned)(white[0] * 131 + black[0]);
    if (!rng_state) rng_state = 0x5EEDu;
}

/* Czy partia skonczona? Ustawia game_over/game_result. */
static int check_game_end(void) {
    if (game_over) return 1;
    struct move mv[MAX_MOVES];
    int n = gen_legal(&game, mv);
    if (!n) {
        if (in_check(&game, game.side)) {
            game_over = game.side == WHITE ? -1 : 1;
            scpy(game_result, "MAT", sizeof(game_result));
        } else {
            game_over = 2;
            scpy(game_result, "PAT (remis)", sizeof(game_result));
        }
        return 1;
    }
    if (game.halfmove >= 100) {
        game_over = 2;
        scpy(game_result, "remis: regula 50 ruchow",
             sizeof(game_result));
        return 1;
    }
    if (repetitions(&game) >= 3) {
        game_over = 2;
        scpy(game_result, "remis: trzykrotne powtorzenie pozycji",
             sizeof(game_result));
        return 1;
    }
    if (insufficient_material(&game)) {
        game_over = 2;
        scpy(game_result, "remis: za malo materialu na mata",
             sizeof(game_result));
        return 1;
    }
    return 0;
}

/* Wykonaj ruch w biezacej partii (zapis historii/cech/SAN). */
static void apply_move(const struct move *m) {
    if (ply_count < MAX_PLY) {
        board_copy(&history[ply_count], &game);
        move_san(&game, m, san_history[ply_count]);
    }
    int idx = game.side == WHITE ? 0 : 1;
    int f[4];
    features(&game, f);
    for (int i = 0; i < 4; i++) feat_sum[idx][i] += f[i];
    feat_count[idx]++;
    make_move(&game, m);
    ply_count++;
    if (ply_count <= MAX_PLY)
        hash_history[ply_count] = board_hash(&game);
    check_game_end();
}

/* Zakonczenie partii: PGN, samonauka agentow, audyt, zapis JRK.
   learn_white/learn_black: profile agentow albo 0 (czlowiek). */
static void finish_game(struct profile *pw, struct profile *pb,
                        int quiet) {
    build_pgn();
    int rw = game_over == 1 ? 1 : game_over == -1 ? -1 : 0;
    if (pw) learn_after_game(pw, WHITE, rw);
    if (pb) learn_after_game(pb, BLACK, -rw);
    /* wynik partii uczy tez wspolny profil dziedzin (8.1) */
    if (pw) agentos_learn_observe_domain(pw->name, "szachy", rw);
    if (pb) agentos_learn_observe_domain(pb->name, "szachy", -rw);
    if (pw) agents_chess_audit(pw->name, "szachy: partia zakonczona");
    if (pb) agents_chess_audit(pb->name, "szachy: partia zakonczona");
    int saved_pgn = save_pgn_jrk();
    int saved_learn = learn_save_jrk();
    if (!quiet) {
        kputs("Partia zapisana w RAM (PGN: szachy partia)");
        if (saved_pgn) kputs(", na JRK: /mnt/jrk/partia.pgn");
        if (saved_learn) kputs("; wagi nauki: /mnt/jrk/szachy-nauka.txt");
        if (!saved_pgn)
            kputs("; JRK niezamontowany - zapis tylko w RAM");
        kputs("\n");
    }
}

static void print_board(void) {
    if (!game_started) new_game("czlowiek", "czlowiek");
    kputs("    a  b  c  d  e  f  g  h\n");
    for (int r = 7; r >= 0; r--) {
        char rn[2] = { (char)('1' + r), 0 };
        kputs("  "); kputs(rn); kputs(" ");
        for (int f = 0; f < 8; f++) {
            int p = game.sq[r * 8 + f];
            char c = p ? piece_letter(type_of(p)) : '.';
            if (p < 0) c = (char)(c - 'A' + 'a');
            char cell[4] = { ' ', c, ' ', 0 };
            kputs(cell);
        }
        kputs(" "); kputs(rn); kputs("\n");
    }
    kputs("    a  b  c  d  e  f  g  h\n");
    kputs("Biale: "); kputs(white_name);
    kputs(" | Czarne: "); kputs(black_name);
    kputs(" | ruch: "); putnum(game.fullmove);
    kputs(game_over ? " | koniec: " : " | graja: ");
    if (game_over) {
        kputs(game_result);
        kputs(game_over == 1 ? " (1-0)" :
              game_over == -1 ? " (0-1)" : " (1/2-1/2)");
    } else {
        kputs(game.side == WHITE ? "biale" : "czarne");
        if (in_check(&game, game.side)) kputs(" (SZACH!)");
    }
    kputs("\n");
}

/* ================= parsowanie ruchu czlowieka ================= */
static int parse_square(const char *s) {
    if (s[0] < 'a' || s[0] > 'h' || s[1] < '1' || s[1] > '8')
        return -1;
    return (s[1] - '1') * 8 + (s[0] - 'a');
}
/* Ruch w notacji e2e4 / e7e8q albo prostej SAN: e4, exd5,
   Sf3/Nf3, Wxe1/Rxe1, O-O, O-O-O, e8=Q. Zwraca 1 = legalny. */
static int parse_move(const char *s, struct move *out) {
    struct move mv[MAX_MOVES];
    int n = gen_legal(&game, mv);
    /* roszada */
    if (streq(s, "O-O") || streq(s, "0-0")) {
        for (int i = 0; i < n; i++)
            if (mv[i].flags & 1) { *out = mv[i]; return 1; }
        return 0;
    }
    if (streq(s, "O-O-O") || streq(s, "0-0-0")) {
        for (int i = 0; i < n; i++)
            if (mv[i].flags & 2) { *out = mv[i]; return 1; }
        return 0;
    }
    /* UCI: e2e4, e7e8q */
    if (slen(s) >= 4 && parse_square(s) >= 0 &&
        parse_square(s + 2) >= 0) {
        int from = parse_square(s), to = parse_square(s + 2);
        int promo = 0;
        if (s[4]) {
            char c = s[4];
            if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
            for (int t = KNIGHT; t <= QUEEN; t++)
                if (piece_letter(t) == c) promo = t;
        }
        for (int i = 0; i < n; i++)
            if (mv[i].from == from && mv[i].to == to &&
                (mv[i].promo == promo ||
                 (!promo && mv[i].promo == QUEEN))) {
                *out = mv[i];
                return 1;
            }
        return 0;
    }
    /* prosta SAN */
    char buf[16];
    scpy(buf, s, sizeof(buf));
    int bl = slen(buf);
    while (bl > 0 && (buf[bl - 1] == '+' || buf[bl - 1] == '#'))
        buf[--bl] = 0;
    int promo = 0;
    if (bl >= 2 && buf[bl - 2] == '=') {
        char c = buf[bl - 1];
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        for (int t = KNIGHT; t <= QUEEN; t++)
            if (piece_letter(t) == c) promo = t;
        buf[bl - 2] = 0;
        bl -= 2;
    }
    if (bl < 2) return 0;
    int to = parse_square(buf + bl - 2);
    if (to < 0) return 0;
    int want_type = PAWN, want_file = -1, want_rank = -1;
    char c0 = buf[0];
    /* litery figur: EN PNBRQK, PL: pions brak, S=skoczek,
       G=goniec, W=wieza, H=hetman, K=krol */
    struct { char c; int t; } letters[] = {
        { 'N', KNIGHT }, { 'S', KNIGHT }, { 'B', BISHOP },
        { 'G', BISHOP }, { 'R', ROOK }, { 'W', ROOK },
        { 'Q', QUEEN }, { 'H', QUEEN }, { 'K', KING },
    };
    int pos = 0;
    for (unsigned i = 0; i < sizeof(letters) / sizeof(letters[0]); i++)
        if (c0 == letters[i].c) { want_type = letters[i].t; pos = 1; }
    /* rozroznienie / kolumna bicia piona: e4, exd5, Nbd7, R1e2 */
    for (int i = pos; i < bl - 2; i++) {
        if (buf[i] >= 'a' && buf[i] <= 'h') want_file = buf[i] - 'a';
        else if (buf[i] >= '1' && buf[i] <= '8')
            want_rank = buf[i] - '1';
        else if (buf[i] != 'x') return 0;
    }
    int found = 0;
    for (int i = 0; i < n; i++) {
        if (mv[i].to != to) continue;
        if (type_of(game.sq[mv[i].from]) != want_type) continue;
        if (want_file >= 0 && file_of(mv[i].from) != want_file)
            continue;
        if (want_rank >= 0 && rank_of(mv[i].from) != want_rank)
            continue;
        if (mv[i].promo && mv[i].promo != (promo ? promo : QUEEN))
            continue;
        *out = mv[i];
        found++;
    }
    return found == 1;
}

/* ================= gra czlowiek / vs agent ================= */
static struct profile *vs_agent;      /* agent przeciwnik czlowieka */
static int vs_agent_color;            /* kolor agenta w trybie vs */
static int vs_finished_learned;

static struct profile *agent_checked(const char *name) {
    profiles_sync();
    learn_maybe_load();
    int enabled = 0, can = 0;
    if (!agents_chess_info(name, &enabled, &can)) {
        kputs("szachy: brak agenta '"); kputs(name);
        kputs("' (lista: agents list)\n");
        return 0;
    }
    if (!enabled) {
        kputs("szachy: agent '"); kputs(name);
        kputs("' jest wylaczony - czlowiek wlacza: sudo agents "
              "enable "); kputs(name); kputs("\n");
        agents_chess_audit(name, "szachy: ODMOWA (agent wylaczony)");
        return 0;
    }
    if (!can) {
        kputs("szachy: agent '"); kputs(name);
        kputs("' nie ma uprawnienia odczyt - gra agentow wymaga "
              "uprawnien (agents perm "); kputs(name);
        kputs(" odczyt on)\n");
        agents_chess_audit(name, "szachy: ODMOWA (brak odczyt)");
        return 0;
    }
    return profile_for(name);
}

static void announce_end(void) {
    print_board();
    kputs("KONIEC PARTII: "); kputs(game_result);
    kputs(game_over == 1 ? " - wygrywaja biale (1-0)\n" :
          game_over == -1 ? " - wygrywaja czarne (0-1)\n" :
          " (1/2-1/2)\n");
}

/* Ruch agenta w biezacej partii (tryb vs). */
static void agent_reply(void) {
    if (game_over || !vs_agent) return;
    struct move m;
    if (!engine_pick(&game, vs_agent, 3, &m)) return;
    char san[12], uci[6];
    move_san(&game, &m, san);
    move_uci(&m, uci);
    kputs("agent "); kputs(vs_agent->name);
    kputs(" gra: "); kputs(san);
    kputs(" ("); kputs(uci); kputs(")\n");
    apply_move(&m);
    if (game_over && !vs_finished_learned) {
        vs_finished_learned = 1;
        announce_end();
        finish_game(vs_agent_color == WHITE ? vs_agent : 0,
                    vs_agent_color == BLACK ? vs_agent : 0, 0);
    }
}

static int human_move(const char *s) {
    if (!game_started) new_game("czlowiek", "czlowiek");
    if (game_over) {
        kputs("szachy: partia zakonczona ("); kputs(game_result);
        kputs(") - nowa: szachy nowa\n");
        return 1;
    }
    if (vs_agent && game.side == vs_agent_color) {
        kputs("szachy: ruch agenta "); kputs(vs_agent->name);
        kputs(" (szachy vs "); kputs(vs_agent->name);
        kputs(" albo szachy nowa)\n");
        return 1;
    }
    struct move m;
    if (!parse_move(s, &m)) {
        kputs("szachy: ruch '"); kputs(s);
        kputs("' NIELEGALNY - odrzucony, plansza bez zmian. "
              "Notacja: e2e4 albo e4/Sf3/O-O\n");
        print_board();
        return 1;
    }
    char san[12];
    move_san(&game, &m, san);
    kputs("ruch: "); kputs(san); kputs("\n");
    apply_move(&m);
    if (game_over) {
        announce_end();
        if (vs_agent && !vs_finished_learned) {
            vs_finished_learned = 1;
            finish_game(vs_agent_color == WHITE ? vs_agent : 0,
                        vs_agent_color == BLACK ? vs_agent : 0, 0);
        } else if (!vs_agent) {
            build_pgn();
            save_pgn_jrk();
        }
        return 1;
    }
    print_board();
    if (vs_agent) {
        agent_reply();
        if (!game_over) print_board();
    }
    return 1;
}

/* ================= auto: agent vs agent ================= */
/* Jedna partia agent-agent do konca (mat/pat/remis/max polruchow).
   Wypisuje ruchy zwiezle; uczy obu agentow; audyt. */
static void play_auto(struct profile *pw, struct profile *pb,
                      int max_ply, int verbose) {
    char wn[24], bn[24];
    scpy(wn, pw->name, sizeof(wn));
    scpy(bn, pb->name, sizeof(bn));
    char before_w[96], before_b[96];
    weights_str(pw, before_w, sizeof(before_w));
    weights_str(pb, before_b, sizeof(before_b));
    new_game(wn, bn);
    vs_agent = 0;
    agents_chess_audit(wn, "szachy auto: start (biale)");
    agents_chess_audit(bn, "szachy auto: start (czarne)");
    if (verbose) {
        kputs("szachy auto: "); kputs(wn);
        kputs(" (biale) vs "); kputs(bn);
        kputs(" (czarne), max "); putnum(max_ply);
        kputs(" polruchow, silnik minimax alfa-beta glebokosc 2\n");
        kputs("wagi przed: "); kputs(wn); kputs(" [");
        kputs(before_w); kputs("] | "); kputs(bn); kputs(" [");
        kputs(before_b); kputs("]\n");
    }
    while (!game_over && ply_count < max_ply) {
        struct profile *p = game.side == WHITE ? pw : pb;
        struct move m;
        if (!engine_pick(&game, p, 2, &m)) break;
        if (verbose) {
            if (ply_count % 2 == 0) {
                putnum(ply_count / 2 + 1); kputs(". ");
            }
            char san[12];
            move_san(&game, &m, san);
            kputs(san); kputs(" ");
            if (ply_count % 2 == 1) kputs("\n");
        }
        apply_move(&m);
    }
    if (!game_over) {
        game_over = 2;
        scpy(game_result, "remis: limit polruchow (max)",
             sizeof(game_result));
    }
    if (verbose) {
        kputs("\n");
        print_board();
        kputs("KONIEC PARTII: "); kputs(game_result);
        kputs(game_over == 1 ? " - wygrywa " :
              game_over == -1 ? " - wygrywa " : " (1/2-1/2)\n");
        if (game_over == 1) { kputs(wn); kputs(" (1-0)\n"); }
        if (game_over == -1) { kputs(bn); kputs(" (0-1)\n"); }
    }
    finish_game(pw, pb, verbose ? 0 : 1);
    if (verbose) {
        char after[96];
        kputs("samonauka (TD): wagi po partii:\n");
        weights_str(pw, after, sizeof(after));
        kputs("  "); kputs(wn); kputs(" ["); kputs(after);
        kputs("] partie="); putnum(pw->games);
        kputs(" W/R/P="); putnum(pw->wins); kputs("/");
        putnum(pw->draws); kputs("/"); putnum(pw->losses);
        kputs("\n");
        weights_str(pb, after, sizeof(after));
        kputs("  "); kputs(bn); kputs(" ["); kputs(after);
        kputs("] partie="); putnum(pb->games);
        kputs(" W/R/P="); putnum(pb->wins); kputs("/");
        putnum(pb->draws); kputs("/"); putnum(pb->losses);
        kputs("\n");
        kputs("PGN: szachy partia | nauka: szachy nauka, "
              "agents learn raport\n");
    }
}

static void cmd_turniej(void) {
    profiles_sync();
    learn_maybe_load();
    struct profile *players[MAX_PROFILES];
    int np = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        if (!profiles[i].used) continue;
        int enabled = 0, can = 0;
        if (agents_chess_info(profiles[i].name, &enabled, &can) &&
            enabled && can)
            players[np++] = &profiles[i];
    }
    if (np < 2) {
        kputs("szachy turniej: potrzeba co najmniej 2 wlaczonym "
              "agentow z uprawnieniem odczyt\n");
        return;
    }
    int points2[MAX_PROFILES];   /* punkty x2 */
    for (int i = 0; i < np; i++) points2[i] = 0;
    kputs("szachy turniej: kazdy z kazdym, "); putnum(np);
    kputs(" agentow, max 80 polruchow/partie, glebokosc 2\n");
    int games = 0;
    for (int i = 0; i < np; i++)
        for (int j = i + 1; j < np; j++) {
            play_auto(players[i], players[j], 80, 0);
            games++;
            kputs("  "); kputs(players[i]->name); kputs(" vs ");
            kputs(players[j]->name); kputs(": ");
            kputs(game_result);
            kputs(game_over == 1 ? " 1-0\n" :
                  game_over == -1 ? " 0-1\n" : " 1/2-1/2\n");
            if (game_over == 1) points2[i] += 2;
            else if (game_over == -1) points2[j] += 2;
            else { points2[i]++; points2[j]++; }
        }
    kputs("Tabela turnieju ("); putnum(games); kputs(" partii):\n");
    /* proste sortowanie malejaco po punktach */
    int order[MAX_PROFILES];
    for (int i = 0; i < np; i++) order[i] = i;
    for (int i = 1; i < np; i++) {
        int o = order[i], j = i - 1;
        while (j >= 0 && points2[order[j]] < points2[o]) {
            order[j + 1] = order[j]; j--;
        }
        order[j + 1] = o;
    }
    for (int i = 0; i < np; i++) {
        struct profile *p = players[order[i]];
        kputs("  "); putnum(i + 1); kputs(". "); kputs(p->name);
        kputs(" pkt="); putnum(points2[order[i]] / 2);
        if (points2[order[i]] % 2) kputs(".5");
        kputs(" partie="); putnum(p->games);
        kputs(" W/R/P="); putnum(p->wins); kputs("/");
        putnum(p->draws); kputs("/"); putnum(p->losses);
        kputs("\n");
    }
    kputs("Wagi po turnieju: agents learn raport; ostatnia partia "
          "PGN: szachy partia\n");
}

/* ================= raport samonauki ================= */
static void learn_report(int full) {
    profiles_sync();
    learn_maybe_load();
    int total_games = 0, agents = 0;
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) {
            agents++;
            total_games += profiles[i].games;
        }
    kputs("Samonauka agentow (szachy): proste algorytmy TD w kernelu, "
          "nie siec neuronowa.\n");
    kputs("Kazdy agent ma wagi oceny: material, mobilnosc, "
          "bezpieczenstwo krola, centrum;\n");
    kputs("po partii wagi zmienia blad wyniku (TD) x srednie cechy "
          "partii. Pamiec: RAM");
    kputs(learn_loaded_jrk ? " + wczytana z JRK" : "");
    kputs("; zapis na JRK (/mnt/jrk/szachy-nauka.txt), jesli "
          "zamontowany.\n");
    kputs("Agentow z profilami: "); putnum(agents);
    kputs(", rozegranych partii agentow: "); putnum(total_games);
    kputs("\n");
    if (!full) {
        kputs("Szczegoly: agents learn raport | szachy nauka\n");
        return;
    }
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct profile *p = &profiles[i];
        if (!p->used) continue;
        int enabled = 0, can = 0;
        agents_chess_info(p->name, &enabled, &can);
        char w[96];
        weights_str(p, w, sizeof(w));
        kputs("  "); kputs(p->name);
        kputs(enabled ? " [ON] " : " [off] ");
        kputs(w);
        kputs(" partie="); putnum(p->games);
        kputs(" W/R/P="); putnum(p->wins); kputs("/");
        putnum(p->draws); kputs("/"); putnum(p->losses);
        if (p->games) {
            kputs(" ostatnia zmiana wag: ");
            putnum(p->last_delta[0]); kputs(",");
            putnum(p->last_delta[1]); kputs(",");
            putnum(p->last_delta[2]); kputs(",");
            putnum(p->last_delta[3]);
        }
        kputs("\n");
    }
}
static void learn_reset(void) {
    profiles_sync();
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) {
            char name[24];
            scpy(name, profiles[i].name, sizeof(name));
            profile_defaults(&profiles[i], name);
        }
    learn_loaded_jrk = 0;
    learn_load_done = 0;
    int saved = learn_save_jrk();
    kputs("agents learn reset: wagi i statystyki wszystkich agentow "
          "zresetowane do startowych");
    kputs(saved ? " (zapisano na JRK)\n" : " (RAM; JRK niezamontowany)\n");
    agents_chess_audit("czlowiek", "agents learn reset");
}

/* ================= terminal interaktywny ================= */
static void chess_help_text(void) {
    kputs("Szachy ArmaniOS: pelna logika (roszada, bicie w "
          "przelocie, promocja,\n");
    kputs("szach/mat/pat, remis 50 ruchow i powtorzenia). "
          "Komendy:\n");
    kputs("  szachy                - gra w terminalu (ruch: e2e4 "
          "albo e4, q wyjscie)\n");
    kputs("  szachy gui            - okno Szachy na pulpicie "
          "(ikona Szachy)\n");
    kputs("  szachy nowa           - nowa partia czlowiek-czlowiek\n");
    kputs("  szachy ruch e2e4      - ruch (tez: szachy e2e4, "
          "szachy e4, szachy Sf3)\n");
    kputs("  szachy plansza        - pokaz plansze\n");
    kputs("  szachy cofnij         - cofnij ostatni ruch\n");
    kputs("  szachy vs <agent>     - Ty biale, agent czarne "
          "(glebokosc 3)\n");
    kputs("  szachy vs <agent> czarne - agent biale, Ty czarne\n");
    kputs("  szachy auto <a1> <a2> [max] - agent vs agent do konca\n");
    kputs("  szachy turniej        - kazdy wlaczony agent z kazdym\n");
    kputs("  szachy partia         - zapis partii PGN (RAM/JRK)\n");
    kputs("  szachy nauka          - wagi i statystyki samonauki\n");
    kputs("  agents learn status|raport|reset - samonauka agentow\n");
    kputs("Gra czlowieka wolna; agenci graja przez uprawnienia "
          "(wlaczony + odczyt), audyt: agents log.\n");
}

static void interactive(void) {
    if (!game_started) new_game("czlowiek", "czlowiek");
    kputs("SZACHY - ruch: e2e4 albo e4/Sf3/O-O; komendy: plansza, "
          "cofnij, nowa, q\n");
    print_board();
    for (;;) {
        if (game_over) break;
        kputs("szachy> ");
        char line[64];
        int n = 0;
        for (;;) {
            int c = serial_poll();
            if (c < 0) c = input_poll_char();
            if (c < 0) continue;
            if (c == '\r' || c == '\n') {
                serial_putc('\r'); serial_putc('\n');
                break;
            }
            if ((c == 0x7f || c == 0x08) && n > 0) {
                n--; kputs("\b \b"); continue;
            }
            if (c >= 32 && c < 127 && n < 63) {
                line[n++] = (char)c;
                serial_putc((char)c);
            }
        }
        line[n] = 0;
        if (streq(line, "q") || streq(line, "wyjscie") ||
            streq(line, "quit")) {
            kputs("szachy: wyjscie (partia zostaje; szachy plansza)\n");
            return;
        }
        if (!line[0]) continue;
        if (streq(line, "plansza")) { print_board(); continue; }
        if (streq(line, "pomoc") || streq(line, "help")) {
            chess_help_text(); continue;
        }
        if (streq(line, "nowa")) {
            vs_agent = 0;
            new_game("czlowiek", "czlowiek");
            print_board();
            continue;
        }
        if (streq(line, "cofnij")) {
            /* obsluga ponizej przez wspolna sciezke */
            char cmd[80];
            scpy(cmd, "szachy cofnij", sizeof(cmd));
            chess_handle(cmd);
            continue;
        }
        human_move(line);
    }
}

/* ================= GUI: linie i plansza ================= */
int chess_gui_lines(char lines[][72], int max_lines) {
    if (!game_started) new_game("czlowiek", "czlowiek");
    int i = 0;
    if (i < max_lines)
        scpy(lines[i++], "Szachy - terminal: szachy | vs agent: "
                         "szachy vs local", 72);
    if (i < max_lines)
        scpy(lines[i++], "    a  b  c  d  e  f  g  h", 72);
    for (int r = 7; r >= 0 && i < max_lines; r--) {
        char *l = lines[i];
        l[0] = 0;
        char rn[4] = { ' ', ' ', (char)('1' + r), 0 };
        scat(l, rn, 72);
        for (int f = 0; f < 8; f++) {
            int p = game.sq[r * 8 + f];
            char c = p ? piece_letter(type_of(p)) : '.';
            if (p < 0) c = (char)(c - 'A' + 'a');
            char cell[4] = { ' ', c, ' ', 0 };
            scat(l, cell, 72);
        }
        scat(l, rn + 2, 72);
        i++;
    }
    if (i < max_lines) {
        char *l = lines[i];
        l[0] = 0;
        scat(l, "Biale: ", 72); scat(l, white_name, 72);
        scat(l, " | Czarne: ", 72); scat(l, black_name, 72);
        scat(l, " | ruch ", 72); numcat(l, game.fullmove, 72);
        i++;
    }
    if (i < max_lines) {
        char *l = lines[i];
        l[0] = 0;
        if (game_over) {
            scat(l, "Koniec: ", 72); scat(l, game_result, 72);
        } else {
            scat(l, "Graja: ", 72);
            scat(l, game.side == WHITE ? "biale" : "czarne", 72);
            if (in_check(&game, game.side)) scat(l, " (SZACH!)", 72);
        }
        scat(l, " | auto: szachy auto local obserwator", 72);
        i++;
    }
    if (i < max_lines)
        scpy(lines[i++], "Samonauka agentow: agents learn raport; "
                         "PGN: szachy partia", 72);
    return i;
}
void chess_gui_board(char pieces[64], char *status, int status_max,
                     char *detail, int detail_max) {
    if (!game_started) new_game("czlowiek", "czlowiek");
    int k = 0;
    for (int r = 7; r >= 0; r--)
        for (int f = 0; f < 8; f++) {
            int p = game.sq[r * 8 + f];
            char c = p ? piece_letter(type_of(p)) : '.';
            if (p < 0) c = (char)(c - 'A' + 'a');
            pieces[k++] = c;
        }
    status[0] = 0;
    scat(status, "Biale: ", status_max);
    scat(status, white_name, status_max);
    scat(status, "  Czarne: ", status_max);
    scat(status, black_name, status_max);
    detail[0] = 0;
    if (game_over) {
        scat(detail, "Koniec: ", detail_max);
        scat(detail, game_result, detail_max);
    } else {
        scat(detail, "Ruch ", detail_max);
        numcat(detail, game.fullmove, detail_max);
        scat(detail, ": ", detail_max);
        scat(detail, game.side == WHITE ? "biale" : "czarne",
             detail_max);
        if (in_check(&game, game.side))
            scat(detail, " (SZACH!)", detail_max);
    }
}

/* ================= dyspozytor komend ================= */
int chess_handle(const char *line) {
    /* samonauka: agents learn status|raport|reset */
    if (starts(line, "agents learn")) {
        const char *arg = line + 12;
        while (*arg == ' ') arg++;
        if (!*arg || streq(arg, "status")) { learn_report(0); return 1; }
        if (streq(arg, "raport") || streq(arg, "report")) {
            learn_report(1); return 1;
        }
        if (streq(arg, "reset")) { learn_reset(); return 1; }
        kputs("uzycie: agents learn status|raport|reset\n");
        return 1;
    }
    const char *rest = 0;
    if (streq(line, "szachy") || streq(line, "chess")) {
        interactive();
        return 1;
    }
    if (starts(line, "szachy ")) rest = line + 7;
    else if (starts(line, "chess ")) rest = line + 6;
    else return 0;
    while (*rest == ' ') rest++;

    if (!*rest) { interactive(); return 1; }
    if (streq(rest, "gui")) {
        if (!game_started) new_game("czlowiek", "czlowiek");
        desktop_open_app(20);
        char lines[16][72];
        int n = chess_gui_lines(lines, 16);
        kputs("+-- Szachy (GUI)        [ _ ] [ [] ] [ X ] --+\n");
        kputs("    MINIMALIZUJ  MAKSYMALIZUJ  ZAMKNIJ\n");
        for (int i = 0; i < n; i++) { kputs(lines[i]); kputs("\n"); }
        kputs("'desktop' rysuje okno z plansza na pulpicie/"
              "framebufferze\n");
        return 1;
    }
    if (streq(rest, "nowa") || streq(rest, "new")) {
        vs_agent = 0;
        vs_finished_learned = 0;
        new_game("czlowiek", "czlowiek");
        kputs("szachy: nowa partia czlowiek-czlowiek\n");
        print_board();
        return 1;
    }
    if (streq(rest, "plansza") || streq(rest, "board")) {
        print_board();
        return 1;
    }
    if (streq(rest, "cofnij") || streq(rest, "undo")) {
        if (!game_started || ply_count == 0) {
            kputs("szachy: nie ma ruchu do cofniecia\n");
            return 1;
        }
        int steps = vs_agent && ply_count >= 2 ? 2 : 1;
        ply_count -= steps;
        board_copy(&game, &history[ply_count]);
        game_over = 0;
        game_result[0] = 0;
        vs_finished_learned = 0;
        kputs("szachy: cofnieto ");
        kputs(steps == 2 ? "2 polruchy (Ty + agent)\n" : "ruch\n");
        print_board();
        return 1;
    }
    if (starts(rest, "ruch ")) { human_move(rest + 5); return 1; }
    if (starts(rest, "move ")) { human_move(rest + 5); return 1; }
    if (starts(rest, "vs ")) {
        char name[24];
        const char *arg = next_word(rest + 3, name, sizeof(name));
        struct profile *p = agent_checked(name);
        if (!p) return 1;
        int agent_white = streq(arg, "czarne") || streq(arg, "black");
        vs_agent = p;
        vs_agent_color = agent_white ? WHITE : BLACK;
        vs_finished_learned = 0;
        new_game(agent_white ? p->name : "czlowiek",
                 agent_white ? "czlowiek" : p->name);
        agents_chess_audit(p->name, "szachy vs: start");
        kputs("szachy vs "); kputs(p->name);
        kputs(agent_white ? ": agent biale, Ty czarne. "
                          : ": Ty biale, agent czarne. ");
        kputs("Ruch: szachy e2e4 (albo szachy e4); silnik "
              "minimax alfa-beta glebokosc 3.\n");
        print_board();
        if (agent_white) {
            agent_reply();
            if (!game_over) print_board();
        }
        return 1;
    }
    if (starts(rest, "auto ")) {
        char n1[24], n2[24];
        const char *arg = next_word(rest + 5, n1, sizeof(n1));
        arg = next_word(arg, n2, sizeof(n2));
        int max_ply = parse_num(arg, 200);
        if (max_ply > MAX_PLY) max_ply = MAX_PLY;
        struct profile *pw = agent_checked(n1);
        if (!pw) return 1;
        struct profile *pb = agent_checked(n2);
        if (!pb) return 1;
        play_auto(pw, pb, max_ply, 1);
        return 1;
    }
    if (streq(rest, "turniej") || streq(rest, "tournament")) {
        cmd_turniej();
        return 1;
    }
    if (streq(rest, "partia") || streq(rest, "pgn")) {
        if (!game_started && !have_pgn) {
            kputs("szachy partia: brak partii (szachy nowa / "
                  "szachy auto ...)\n");
            return 1;
        }
        build_pgn();
        kputs(last_pgn);
        int saved = save_pgn_jrk();
        kputs(saved ? "Zapisano tez na JRK: /mnt/jrk/partia.pgn\n"
                    : "Zapis w RAM; JRK niezamontowany "
                      "(sudo mkfs.jrk; sudo mount /dev/ram0 /mnt/jrk)\n");
        return 1;
    }
    if (streq(rest, "nauka") || streq(rest, "learn")) {
        learn_report(1);
        return 1;
    }
    if (streq(rest, "pomoc")) { chess_help_text(); return 1; }
    /* sam ruch: szachy e2e4 / szachy e4 / szachy Sf3 / szachy O-O */
    {
        char w[16];
        next_word(rest, w, sizeof(w));
        if (streq(w, rest)) { human_move(rest); return 1; }
    }
    kputs("szachy: nieznana opcja '"); kputs(rest);
    kputs("' (szachy -help)\n");
    return 1;
}
