/* AgentOS: system zarzadzany przez agentow, samonauka i szachy.
   Patrz agentos.h. Algorytmy sa celowo proste i deterministyczne
   (kernel bez FPU): UCB/epsilon-greedy wybiera zadanie, Q-learning
   aktualizuje wartosc zadania po nagrodzie, EMA sledzi
   skutecznosc, a Elo porownuje agentow. Szachy maja osobne wagi
   TD w chess.c; tu agenci graja ze soba przez szachy auto/turniej.
   ROBIN 7.9: agenci probuja ulepszac system przy jak najmniejszych
   zasobach (agentos optimize, tryb eco: batch zapisow nauki na JRK
   zamiast zapisu co tick, maly bufor wyniku) i graja w Snake
   (agentos snake, auto-gra BFS/zachlanna ze snake.c). */
#include "agentos.h"
#include "agents.h"
#include "agentlib.h"
#include "armash.h"
#include "fs.h"
#include "security.h"
#include "snake.h"

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) {
        if (*s++ != *p++) return 0;
    }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void scat(char *dst, const char *src, int max) {
    int n = slen(dst);
    scpy(dst + n, src, max - n);
}
static void putnum(int v) {
    char tmp[16], out[16];
    int n = 0, i = 0;
    if (v < 0) { kputs("-"); v = -v; }
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) out[i++] = tmp[--n];
    out[i] = 0;
    kputs(out);
}
static void numcat(char *dst, int v, int max) {
    char tmp[16], out[16];
    int n = 0, i = 0;
    if (v < 0) { scat(dst, "-", max); v = -v; }
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) out[i++] = tmp[--n];
    out[i] = 0;
    scat(dst, out, max);
}
static const char *next_word(const char *s, char *buf, int max) {
    while (*s == ' ') s++;
    int n = 0;
    while (s[n] && s[n] != ' ' && n < max - 1) { buf[n] = s[n]; n++; }
    buf[n] = 0;
    s += n;
    while (*s == ' ') s++;
    return s;
}
static int parse_num(const char *s, int fallback) {
    int v = 0, any = 0;
    while (*s == ' ') s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s++ - '0');
        any = 1;
        if (v > 100000) break;
    }
    return any ? v : fallback;
}
static int clampi(int v, int lo, int hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

/* ================= cele i kolejka zadan ================= */
#define NTASKS 8
struct task_def {
    const char *id;
    const char *goal;
    const char *cmd;
    const char *perm;
};
static const struct task_def tasks[NTASKS] = {
    { "zdrowie", "stan systemu i srodowiska", "info", "odczyt" },
    { "bezpieczenstwo", "zabezpieczenia i audyt",
      "security status", "security" },
    { "agenci", "dostep i uprawnienia agentow",
      "agents access", "odczyt" },
    { "jezyki", "jezyki programowania userspace",
      "languages list", "odczyt" },
    { "biblioteki", "biblioteki cross-jezykowe",
      "crosslib list", "odczyt" },
    { "cloud", "Google Cloud CLI", "gcloud info", "odczyt" },
    { "git", "repozytorium git", "git status", "odczyt" },
    { "szachy", "samonauka szachowa agentow",
      "szachy nauka", "programy" },
};
static int task_index(const char *id) {
    for (int i = 0; i < NTASKS; i++)
        if (streq(tasks[i].id, id)) return i;
    if (streq(id, "health")) return 0;
    if (streq(id, "security")) return 1;
    if (streq(id, "agents")) return 2;
    if (streq(id, "languages")) return 3;
    if (streq(id, "libs")) return 4;
    if (streq(id, "gcloud")) return 5;
    if (streq(id, "chess")) return 7;
    return -1;
}

/* ================= profile samonauki agentow ================= */
#define MAX_PROFILES 16
struct learn_profile {
    char name[24];
    int used;
    int episodes, successes, failures;
    int ema1000;                 /* skutecznosc EMA x1000 */
    int elo;
    int q1000[NTASKS];           /* Q-learning x1000 */
    int tries[NTASKS];
    int wins[NTASKS];
    int last_task;
    int last_reward;
    int snake_games, snake_best, snake_total;  /* RAM, 7.9 */
};
static struct learn_profile profiles[MAX_PROFILES];
static int mode_agent_managed = 2;  /* 0 manual, 1 supervised, 2 agent */
static int tick_count;
static int next_agent_cursor;
static int learn_loaded;
static int learn_dirty_ram;
static int eco_mode = 1;        /* 7.9: jak najmniej zasobow */
static int save_deferred;       /* batch zapisow JRK w eco */
static int saves_avoided;       /* ile zapisow oszczedzil batch */
static int optimize_rounds;
static int snake_tournaments;

static const char *mode_name(void) {
    return mode_agent_managed == 2 ? "agent-managed" :
           mode_agent_managed == 1 ? "supervised" : "manual";
}
static void profile_defaults(struct learn_profile *p, const char *name) {
    scpy(p->name, name, sizeof(p->name));
    p->used = 1;
    p->episodes = p->successes = p->failures = 0;
    p->ema1000 = 500;
    unsigned h = 0;
    for (int i = 0; name[i]; i++) h = h * 33 + (unsigned char)name[i];
    p->elo = 1180 + (int)(h % 41);       /* lekki rozrzut startowy */
    for (int i = 0; i < NTASKS; i++) {
        p->q1000[i] = 450 + (int)((h >> (i % 8)) % 101);
        p->tries[i] = p->wins[i] = 0;
    }
    p->last_task = -1;
    p->last_reward = 0;
    p->snake_games = p->snake_best = p->snake_total = 0;
}
static struct learn_profile *profile_for(const char *name) {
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
static void profiles_sync(void) {
    char names[MAX_PROFILES][24];
    int n = agents_chess_list(names, MAX_PROFILES);
    for (int i = 0; i < n; i++) profile_for(names[i]);
}
static int profile_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) n++;
    return n;
}
static int enabled_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        int enabled = 0, can = 0;
        if (profiles[i].used &&
            agents_chess_info(profiles[i].name, &enabled, &can) &&
            enabled && can)
            n++;
    }
    return n;
}

/* Zapis/odczyt nauki na JRK. Format tekstowy, bez sekretow:
   mode tick
   agent episodes successes failures ema elo last_task last_reward
         q0 tries0 wins0 ... q7 tries7 wins7 */
static int learn_save_now(void) {
    if (!fs_jrk_mounted()) return 0;
    static char buf[4096];
    buf[0] = 0;
    scat(buf, "# ArmaniOS AgentOS: samonauka agentow\n", sizeof(buf));
    scat(buf, "mode ", sizeof(buf));
    numcat(buf, mode_agent_managed, sizeof(buf));
    scat(buf, " ", sizeof(buf));
    numcat(buf, tick_count, sizeof(buf));
    scat(buf, "\n", sizeof(buf));
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        scat(buf, p->name, sizeof(buf));
        int head[7] = { p->episodes, p->successes, p->failures,
                        p->ema1000, p->elo, p->last_task,
                        p->last_reward };
        for (int k = 0; k < 7; k++) {
            scat(buf, " ", sizeof(buf));
            numcat(buf, head[k], sizeof(buf));
        }
        for (int t = 0; t < NTASKS; t++) {
            scat(buf, " ", sizeof(buf));
            numcat(buf, p->q1000[t], sizeof(buf));
            scat(buf, " ", sizeof(buf));
            numcat(buf, p->tries[t], sizeof(buf));
            scat(buf, " ", sizeof(buf));
            numcat(buf, p->wins[t], sizeof(buf));
        }
        scat(buf, "\n", sizeof(buf));
    }
    return fs_jrk_write("/mnt/jrk/agentos-nauka.txt", buf) >= 0;
}
/* Eco: w serii tickow zapisujemy nauke raz na koncu, nie co tick
   (mniej zapisow JRK/flash). Poza seria zapis jak dotad. */
static int learn_save(void) {
    if (eco_mode && save_deferred > 0) { saves_avoided++; return 1; }
    return learn_save_now();
}
static int read_int(const char **sp, int *out) {
    char w[20];
    *sp = next_word(*sp, w, sizeof(w));
    if (!w[0]) return 0;
    int neg = w[0] == '-';
    int v = parse_num(w + (neg ? 1 : 0), -1);
    if (v < 0) return 0;
    *out = neg ? -v : v;
    return 1;
}
static void learn_maybe_load(void) {
    profiles_sync();
    if (learn_loaded) return;
    learn_loaded = 1;
    if (learn_dirty_ram) return;   /* nie nadpisuj nauki z RAM */
    static char buf[4096];
    int n = fs_jrk_read("/mnt/jrk/agentos-nauka.txt", buf, sizeof(buf));
    if (n <= 0) return;
    const char *s = buf;
    while (*s) {
        while (*s == '\n' || *s == ' ' || *s == '\r') s++;
        if (!*s) break;
        if (*s == '#') { while (*s && *s != '\n') s++; continue; }
        char name[24];
        s = next_word(s, name, sizeof(name));
        if (streq(name, "mode")) {
            int m = 2, t = 0;
            if (read_int(&s, &m) && read_int(&s, &t)) {
                mode_agent_managed = clampi(m, 0, 2);
                tick_count = t < 0 ? 0 : t;
            }
            continue;
        }
        struct learn_profile *p = profile_for(name);
        if (!p) break;
        int vals[7 + NTASKS * 3], ok = 1;
        for (int i = 0; i < 7 + NTASKS * 3; i++)
            if (!read_int(&s, &vals[i])) { ok = 0; break; }
        if (!ok) break;
        p->episodes = vals[0]; p->successes = vals[1];
        p->failures = vals[2]; p->ema1000 = clampi(vals[3], 0, 1000);
        p->elo = clampi(vals[4], 400, 2800);
        p->last_task = vals[5]; p->last_reward = vals[6];
        for (int t = 0; t < NTASKS; t++) {
            p->q1000[t] = clampi(vals[7 + t * 3], -1000, 1000);
            p->tries[t] = vals[8 + t * 3];
            p->wins[t] = vals[9 + t * 3];
        }
    }
}

/* Wybor zadania: najpierw nieprobowane (eksploracja), potem
   UCB-podobny bonus za rzadkie zadania; co piaty epizod
   epsilon-greedy wybiera najrzadziej probowane zadanie. */
static int choose_task(struct learn_profile *p) {
    for (int i = 0; i < NTASKS; i++)
        if (!p->tries[i]) return i;
    if (p->episodes % 5 == 4) {
        int best = 0;
        for (int i = 1; i < NTASKS; i++)
            if (p->tries[i] < p->tries[best]) best = i;
        return best;
    }
    int best = 0, best_score = -100000;
    for (int i = 0; i < NTASKS; i++) {
        int bonus = 240 / (1 + p->tries[i]);
        int score = p->q1000[i] + bonus;
        if (score > best_score) { best_score = score; best = i; }
    }
    return best;
}
static int best_task(struct learn_profile *p) {
    int best = 0;
    for (int i = 1; i < NTASKS; i++)
        if (p->q1000[i] > p->q1000[best]) best = i;
    return best;
}
/* Q-learning/TD: Q += alpha * (nagroda - Q), alpha maleje
   z liczba prob; EMA i Elo aktualizowane rownolegle. */
static void learn_reward(struct learn_profile *p, int task, int ok) {
    int reward = ok ? 1000 : -650;
    int alpha_den = 3 + p->tries[task] / 4;
    if (alpha_den > 12) alpha_den = 12;
    p->q1000[task] += (reward - p->q1000[task]) / alpha_den;
    p->q1000[task] = clampi(p->q1000[task], -1000, 1000);
    p->tries[task]++;
    if (ok) p->wins[task]++;
    p->episodes++;
    if (ok) p->successes++; else p->failures++;
    p->ema1000 += ((ok ? 1000 : 0) - p->ema1000) / 5;
    p->ema1000 = clampi(p->ema1000, 0, 1000);
    p->elo += ok ? (p->ema1000 > 800 ? 4 : 9)
                 : (p->ema1000 < 250 ? -4 : -9);
    p->elo = clampi(p->elo, 400, 2800);
    p->last_task = task;
    p->last_reward = ok ? 1 : -1;
    learn_dirty_ram = 1;
}

/* ================= status / polityka / plan ================= */
static void print_status(void) {
    learn_maybe_load();
    kputs("AgentOS: system ukierunkowany na zarzadzanie przez "
          "agentow (ROBIN 7.9)\n");
    kputs("  tryb: "); kputs(mode_name());
    kputs(mode_agent_managed == 2
          ? " (agenci wykonuja kolejke celow; czlowiek ma weto)\n"
          : mode_agent_managed == 1
          ? " (tick na polecenie czlowieka/agenta)\n"
          : " (autonomia wstrzymana; tick force)\n");
    kputs("  agentow z profilami samonauki: ");
    putnum(profile_count());
    kputs(", wlaczonym z odczytem: "); putnum(enabled_count());
    kputs("\n  tickow zarzadzania: "); putnum(tick_count);
    int episodes = 0, successes = 0;
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) {
            episodes += profiles[i].episodes;
            successes += profiles[i].successes;
        }
    kputs(", epizodow nauki: "); putnum(episodes);
    kputs(", sukcesow: "); putnum(successes); kputs("\n");
    kputs("  algorytmy kazdego agenta: bandyta UCB/epsilon-greedy, "
          "Q-learning/TD, EMA, Elo;\n");
    kputs("  szachy: minimax alfa-beta + wagi TD (agent vs agent, "
          "turniej/liga).\n");
    kputs("  wykonanie: agent_api_run (uprawnienia per agent, "
          "SELinux, audyt agents log);\n");
    kputs("  pamiec nauki: RAM + /mnt/jrk/agentos-nauka.txt, "
          "jesli JRK zamontowany.\n");
    kputs("  eco (jak najmniej zasobow): ");
    kputs(eco_mode ? "ON" : "OFF");
    kputs(", zapisow JRK oszczedzonych batch: ");
    putnum(saves_avoided);
    kputs(", rund optimize: "); putnum(optimize_rounds);
    kputs(", turniejow snake: "); putnum(snake_tournaments);
    kputs("\n");
    kputs("  komendy: agentos policy|goals|queue|plan|tick|run [n]|"
          "optimize [n]|snake [turniej]|learn raport|chess|test\n");
}
static void print_policy(void) {
    learn_maybe_load();
    kputs("Polityka autonomii AgentOS (tryb: ");
    kputs(mode_name()); kputs(")\n");
    kputs("  1. Cele systemu ida przez kolejke zadan agentow "
          "(agentos goals/queue/plan).\n");
    kputs("  2. Agent wykonuje tylko zadania zgodne z rola i "
          "uprawnieniami; odmowa uczy profil (Q/EMA/Elo).\n");
    kputs("  3. Kazde wykonanie jest audytowane; lockdown i "
          "SELinux Enforcing obowiazuja agentow.\n");
    kputs("  4. Czlowiek/root zachowuje weto: tryb AgentOS, "
          "zarzadzanie agentami i uprawnieniami, klucze SSH,\n");
    kputs("     instalacja systemu, zapis nosnika USB, zasilanie, "
          "operacje niszczace i wysylka na zewnatrz.\n");
    kputs("  5. Agent w kontekscie wlasnego wykonania tickuje "
          "tylko siebie, nie innych agentow.\n");
    kputs("  6. Samonauka nie zmienia uprawnien: lepszy wynik "
          "nie daje agentowi nowych praw.\n");
    kputs("  7. Eco: agenci ulepszaja system przy jak najmniejszych "
          "zasobach (agentos optimize); gry (snake/szachy) maja "
          "limity krokow i stale bufory, bez alokacji.\n");
    kputs("  Zmiana trybu: sudo agentos mode "
          "manual|supervised|agent-managed\n");
}
static void print_goals(void) {
    learn_maybe_load();
    kputs("Cele systemu zarzadzanego przez agentow:\n");
    for (int i = 0; i < NTASKS; i++) {
        int tries = 0, wins = 0;
        for (int p = 0; p < MAX_PROFILES; p++)
            if (profiles[p].used) {
                tries += profiles[p].tries[i];
                wins += profiles[p].wins[i];
            }
        kputs("  "); kputs(tasks[i].id);
        for (int n = slen(tasks[i].id); n < 17; n++) kputs(" ");
        kputs(tasks[i].goal);
        kputs(" ["); kputs(tasks[i].cmd); kputs("] prob=");
        putnum(tries); kputs(" sukcesow="); putnum(wins);
        kputs("\n");
    }
    kputs("  zasoby    ulepszanie przy jak najmniejszych zasobach "
          "[agentos optimize] prob=");
    putnum(optimize_rounds); kputs("\n");
    kputs("  snake     agenci graja w Snake (BFS/zachlanny) "
          "[agentos snake turniej] turniejow=");
    putnum(snake_tournaments); kputs("\n");
}
static struct learn_profile *next_enabled_agent(void) {
    const char *current = agent_api_current();
    if (current && current[0]) {
        int enabled = 0, can = 0;
        if (agents_chess_info(current, &enabled, &can) &&
            enabled && can)
            return profile_for(current);
        return 0;
    }
    for (int k = 0; k < MAX_PROFILES; k++) {
        int i = (next_agent_cursor + k) % MAX_PROFILES;
        if (!profiles[i].used) continue;
        int enabled = 0, can = 0;
        if (agents_chess_info(profiles[i].name, &enabled, &can) &&
            enabled && can) {
            next_agent_cursor = i + 1;
            return &profiles[i];
        }
    }
    return 0;
}
static void print_plan(void) {
    learn_maybe_load();
    kputs("Plan kolejki AgentOS (nastepne zadanie kazdego "
          "wlaczonego agenta):\n");
    int shown = 0;
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        int enabled = 0, can = 0;
        if (!agents_chess_info(p->name, &enabled, &can) ||
            !enabled || !can)
            continue;
        int t = choose_task(p);
        kputs("  "); kputs(p->name);
        for (int n = slen(p->name); n < 15; n++) kputs(" ");
        kputs("-> "); kputs(tasks[t].id);
        kputs(" ["); kputs(tasks[t].cmd);
        kputs("] Q="); putnum(p->q1000[t]);
        kputs(" EMA="); putnum(p->ema1000 / 10); kputs("% Elo=");
        putnum(p->elo); kputs("\n");
        shown++;
    }
    if (!shown)
        kputs("  brak wlaczonym agentow z uprawnieniem odczyt\n");
    kputs("Wykonaj jeden krok: agentos tick; kilka: agentos run [n]\n");
}

/* ================= tick zarzadzania ================= */
static int do_tick(int force, int verbose) {
    learn_maybe_load();
    if (mode_agent_managed == 0 && !force) {
        kputs("agentos tick: tryb manual - autonomia wstrzymana "
              "(agentos tick force albo sudo agentos mode "
              "agent-managed)\n");
        return 0;
    }
    if (security_lockdown_active()) {
        kputs("agentos tick: lockdown - zadania agentow "
              "wstrzymane\n");
        security_event("agentos tick: odmowa (lockdown)");
        return 0;
    }
    struct learn_profile *p = next_enabled_agent();
    if (!p) {
        kputs("agentos tick: brak wlaczonym agenta z uprawnieniem "
              "odczyt\n");
        return 0;
    }
    int task = choose_task(p);
    tick_count++;
    if (verbose) {
        kputs("agentos tick #"); putnum(tick_count);
        kputs(": agent "); kputs(p->name);
        kputs(" -> cel "); kputs(tasks[task].id);
        kputs(" ["); kputs(tasks[task].cmd); kputs("]\n");
    }
    static char captured[512];  /* eco: tylko 1. linia wyniku */
    kputs_capture_start(captured, sizeof(captured));
    int ok = agent_api_run(p->name, tasks[task].cmd);
    kputs_capture_end();
    learn_reward(p, task, ok);
    int saved = learn_save();
    if (verbose) {
        /* Pierwsza linia wyniku zadania, bez zalewania seriala. */
        char first[120];
        int n = 0;
        while (captured[n] && captured[n] != '\n' &&
               n < (int)sizeof(first) - 1) {
            first[n] = captured[n];
            n++;
        }
        first[n] = 0;
        if (first[0]) {
            kputs("  wynik: "); kputs(first); kputs("\n");
        }
        kputs("  samonauka: "); kputs(p->name);
        kputs(ok ? " nagroda +1" : " nagroda -1");
        kputs(", Q["); kputs(tasks[task].id); kputs("]=");
        putnum(p->q1000[task]);
        kputs(", EMA="); putnum(p->ema1000 / 10);
        kputs("%, Elo="); putnum(p->elo);
        kputs(", epizody="); putnum(p->episodes);
        kputs(saved ? " (zapisano JRK)\n" : " (RAM)\n");
    }
    return ok;
}
static void do_run(int count, int force) {
    if (count < 1) count = 1;
    if (count > 32) count = 32;
    int ok = 0;
    save_deferred++;            /* eco: jeden zapis JRK na serie */
    for (int i = 0; i < count; i++)
        if (do_tick(force, 1)) ok++;
    save_deferred--;
    learn_save();
    kputs("agentos run: tickow "); putnum(count);
    kputs(", sukcesow "); putnum(ok);
    kputs("; raport nauki: agentos learn raport\n");
}

/* ================= raport samonauki ================= */
static void learn_report(void) {
    learn_maybe_load();
    kputs("Samonauka kazdego agenta (AgentOS): UCB/epsilon-greedy "
          "+ Q-learning/TD + EMA + Elo.\n");
    kputs("Profile: "); putnum(profile_count());
    kputs(" agentow; kazdy ma wlasne Q dla ");
    putnum(NTASKS); kputs(" celow systemu.\n");
    for (int i = 0; i < MAX_PROFILES; i++) {
        struct learn_profile *p = &profiles[i];
        if (!p->used) continue;
        int enabled = 0, can = 0;
        agents_chess_info(p->name, &enabled, &can);
        int bt = best_task(p);
        kputs("  "); kputs(p->name);
        kputs(enabled ? " [ON] " : " [off] ");
        kputs("epizody="); putnum(p->episodes);
        kputs(" ok/fail="); putnum(p->successes);
        kputs("/"); putnum(p->failures);
        kputs(" EMA="); putnum(p->ema1000 / 10);
        kputs("% Elo="); putnum(p->elo);
        kputs(" najlepszy cel="); kputs(tasks[bt].id);
        kputs(" Q="); putnum(p->q1000[bt]);
        if (p->last_task >= 0) {
            kputs(" ostatni="); kputs(tasks[p->last_task].id);
            kputs(p->last_reward > 0 ? " (+1)" : " (-1)");
        }
        kputs("\n");
    }
    kputs("Szczegoly: agentos learn agent <nazwa>; trening: "
          "agentos learn train [n]; szachy: agentos chess; "
          "snake: agentos snake turniej\n");
}
static void learn_agent(const char *name) {
    learn_maybe_load();
    struct learn_profile *p = profile_for(name);
    int enabled = 0, can = 0;
    if (!p || !agents_chess_info(name, &enabled, &can)) {
        kputs("agentos learn: brak agenta '"); kputs(name);
        kputs("' (agents list)\n");
        return;
    }
    kputs("Samonauka agenta "); kputs(p->name);
    kputs(enabled ? " [ON]" : " [off]");
    kputs(": epizody="); putnum(p->episodes);
    kputs(", EMA="); putnum(p->ema1000 / 10);
    kputs("%, Elo="); putnum(p->elo); kputs("\n");
    for (int i = 0; i < NTASKS; i++) {
        kputs("  "); kputs(tasks[i].id);
        for (int n = slen(tasks[i].id); n < 17; n++) kputs(" ");
        kputs("Q="); putnum(p->q1000[i]);
        kputs(" proby="); putnum(p->tries[i]);
        kputs(" sukcesy="); putnum(p->wins[i]);
        kputs(" komenda=["); kputs(tasks[i].cmd); kputs("]\n");
    }
}
static void learn_reset(void) {
    learn_maybe_load();
    for (int i = 0; i < MAX_PROFILES; i++)
        if (profiles[i].used) {
            char name[24];
            scpy(name, profiles[i].name, sizeof(name));
            profile_defaults(&profiles[i], name);
        }
    tick_count = 0;
    next_agent_cursor = 0;
    learn_dirty_ram = 1;
    int saved = learn_save();
    agents_chess_audit("czlowiek", "agentos learn reset");
    security_event("agentos learn reset (czlowiek)");
    kputs("agentos learn reset: profile samonauki wszystkich "
          "agentow zresetowane");
    kputs(saved ? " (zapisano JRK)\n" : " (RAM)\n");
    kputs("Wagi szachowe TD resetuje osobno: agents learn reset\n");
}

/* ================= szachy agent-agent ================= */
static void chess_delegate(const char *arg) {
    learn_maybe_load();
    char cmd[128];
    cmd[0] = 0;
    if (!arg[0] || streq(arg, "liga") || streq(arg, "turniej") ||
        streq(arg, "tournament")) {
        scpy(cmd, "szachy turniej", sizeof(cmd));
        kputs("agentos chess: liga agent-agent (kazdy wlaczony "
              "agent z kazdym, wagi TD po kazdej partii)\n");
    } else {
        char a1[24], a2[24];
        const char *rest = next_word(arg, a1, sizeof(a1));
        rest = next_word(rest, a2, sizeof(a2));
        int max_ply = parse_num(rest, 80);
        if (!a1[0] || !a2[0]) {
            kputs("uzycie: agentos chess [agent1 agent2 [max]|"
                  "turniej|liga]\n");
            return;
        }
        if (max_ply < 2) max_ply = 2;
        if (max_ply > 200) max_ply = 200;
        scat(cmd, "szachy auto ", sizeof(cmd));
        scat(cmd, a1, sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        scat(cmd, a2, sizeof(cmd));
        scat(cmd, " ", sizeof(cmd));
        numcat(cmd, max_ply, sizeof(cmd));
        kputs("agentos chess: agenci graja nawzajem (");
        kputs(a1); kputs(" biale vs "); kputs(a2);
        kputs(" czarne); po partii wagi TD obu agentow\n");
    }
    shell_execute(cmd);
    kputs("agentos chess: nauka szachowa: agents learn raport; "
          "samonauka systemowa: agentos learn raport\n");
}


/* ================= optimize: ulepszanie, min. zasobow ================= */
/* Tanie audyty rotowane miedzy agentami: kazdy agent probuje
   jednego, wynik (sukces) uczy profil jak tick celu zdrowie,
   a koszt mierzymy bajtami wyniku - im mniej, tym lepiej. */
static const char *const eco_audits[] = {
    "monitor", "info", "uptime", "agents access",
    "security status",
};
#define NECO_AUDITS 5
static void do_optimize(int rounds) {
    learn_maybe_load();
    if (mode_agent_managed == 0) {
        kputs("agentos optimize: tryb manual - autonomia wstrzymana\n");
        return;
    }
    if (security_lockdown_active()) {
        kputs("agentos optimize: lockdown - zadania agentow wstrzymane\n");
        security_event("agentos optimize: odmowa (lockdown)");
        return;
    }
    if (rounds < 1) rounds = 1;
    if (rounds > 16) rounds = 16;
    optimize_rounds++;
    kputs("agentos optimize: agenci probuja ulepszac system, "
          "jak najmniej zasobow (eco ");
    kputs(eco_mode ? "ON" : "OFF"); kputs(")\n");
    kputs("  zastosowane oszczednosci: batch zapisow nauki JRK "
          "(1 zapis na serie zamiast co tick), bufor wyniku ticka "
          "512 B, snake/szachy stale bufory i limity krokow, "
          "Conky Linux co 2 s, demon agentow tylko przy niskim "
          "obciazeniu\n");
    int tried = 0, ok_count = 0, total_cost = 0;
    save_deferred++;
    for (int r = 0; r < rounds; r++) {
        struct learn_profile *p = next_enabled_agent();
        if (!p) break;
        const char *cmd = eco_audits[(optimize_rounds + r) % NECO_AUDITS];
        static char captured[512];
        kputs_capture_start(captured, sizeof(captured));
        int ok = agent_api_run(p->name, cmd);
        kputs_capture_end();
        int cost = slen(captured) + slen(cmd);
        total_cost += cost;
        tried++;
        if (ok) ok_count++;
        learn_reward(p, 0, ok);   /* cel zdrowie/zasoby */
        kputs("  "); kputs(p->name);
        kputs(" audyt ["); kputs(cmd); kputs("] ");
        kputs(ok ? "OK" : "FAIL");
        kputs(" koszt="); putnum(cost); kputs(" B, EMA=");
        putnum(p->ema1000 / 10); kputs("%\n");
    }
    save_deferred--;
    int saved = learn_save();
    if (!tried)
        kputs("  brak wlaczonym agentow z uprawnieniem odczyt\n");
    kputs("agentos optimize: prob="); putnum(tried);
    kputs(" sukcesow="); putnum(ok_count);
    kputs(" sredni koszt=");
    putnum(tried ? total_cost / tried : 0);
    kputs(" B, zapisow JRK oszczedzonych batch=");
    putnum(saves_avoided);
    kputs(saved ? " (nauka zapisana JRK)\n" : " (nauka w RAM)\n");
    agents_chess_audit(agent_api_current()[0] ? agent_api_current()
                                              : "czlowiek",
                       "agentos optimize");
}

/* ================= snake agentow ================= */
static void snake_one(struct learn_profile *p, int seed, int max_steps) {
    struct snake_agent_result r;
    snake_agent_play(p->name, seed, max_steps, &r);
    p->snake_games++;
    p->snake_total += r.score;
    if (r.score > p->snake_best) p->snake_best = r.score;
    /* nagroda do profilu: cel szachy (gry/samonauka) */
    learn_reward(p, 7, r.score > 0);
    kputs("  "); kputs(p->name);
    kputs(" wynik="); putnum(r.score);
    kputs(" dlugosc="); putnum(r.len);
    kputs(" kroki="); putnum(r.steps);
    kputs(" jedzenie="); putnum(r.food);
    kputs(r.over ? " kolizja" : " limit");
    kputs(" najlepszy="); putnum(p->snake_best); kputs("\n");
}
static void do_snake(const char *arg) {
    learn_maybe_load();
    if (security_lockdown_active()) {
        kputs("agentos snake: lockdown - zadania agentow wstrzymane\n");
        return;
    }
    char w1[24], w2[24];
    const char *rest = next_word(arg, w1, sizeof(w1));
    next_word(rest, w2, sizeof(w2));
    int max_steps = 600;
    if (w2[0] >= '0' && w2[0] <= '9') max_steps = parse_num(w2, 600);
    else if (w1[0] >= '0' && w1[0] <= '9') max_steps = parse_num(w1, 600);
    if (max_steps < 10) max_steps = 10;
    if (max_steps > 2000) max_steps = 2000;
    save_deferred++;
    if (w1[0] && !streq(w1, "turniej") && !streq(w1, "liga") &&
        !(w1[0] >= '0' && w1[0] <= '9')) {
        struct learn_profile *p = profile_for(w1);
        int enabled = 0, can = 0;
        if (!p || !agents_chess_info(w1, &enabled, &can)) {
            kputs("agentos snake: brak agenta '"); kputs(w1);
            kputs("' (agents list)\n");
            save_deferred--;
            return;
        }
        kputs("agentos snake: agent gra sam (BFS/zachlanny, "
              "stale bufory)\n");
        snake_one(p, snake_tournaments + 1, max_steps);
    } else {
        snake_tournaments++;
        kputs("agentos snake: turniej agentow, kazdy gra sam "
              "(BFS/zachlanny, limit krokow ");
        putnum(max_steps); kputs(")\n");
        int played = 0;
        const char *best_name = "-";
        int best_score = -1;
        for (int i = 0; i < MAX_PROFILES; i++) {
            struct learn_profile *p = &profiles[i];
            if (!p->used) continue;
            int enabled = 0, can = 0;
            if (!agents_chess_info(p->name, &enabled, &can) ||
                !enabled || !can)
                continue;
            int before = p->snake_total;
            snake_one(p, snake_tournaments, max_steps);
            int gained = p->snake_total - before;
            if (gained > best_score) {
                best_score = gained;
                best_name = p->name;
            }
            played++;
        }
        if (!played)
            kputs("  brak wlaczonym agentow z uprawnieniem odczyt\n");
        else {
            kputs("agentos snake: zwyciezca turnieju ");
            kputs(best_name); kputs(" wynik=");
            putnum(best_score); kputs(", graczy=");
            putnum(played); kputs("\n");
        }
    }
    save_deferred--;
    learn_save();
    agents_chess_audit(agent_api_current()[0] ? agent_api_current()
                                              : "czlowiek",
                       "agentos snake");
}

/* ================= selftest ================= */
int agentos_selftest(void) {
    learn_maybe_load();
    int ok = 1;
    if (profile_count() < 8) ok = 0;
    struct learn_profile *p = profile_for("local");
    if (!p) ok = 0;
    else {
        int task = choose_task(p);
        if (task < 0 || task >= NTASKS) ok = 0;
        int before_q = p->q1000[0];
        struct learn_profile copy = *p;
        learn_reward(&copy, 0, 1);
        if (copy.episodes != p->episodes + 1 ||
            copy.q1000[0] == before_q)
            ok = 0;
    }
    if (!snake_agent_selftest()) ok = 0;
    return ok;
}
static void print_test(void) {
    int ok = agentos_selftest();
    kputs("agentos test: profile agentow="); putnum(profile_count());
    kputs(", cele="); putnum(NTASKS);
    kputs(", UCB/Q-learning/EMA/Elo=");
    kputs(ok ? "OK" : "BLAD");
    kputs(", szachy agent-agent=szachy auto/turniej, "
          "snake auto/turniej, optimize eco batch JRK\n");
    kputs(ok ? "agentos test: PASS\n" : "agentos test: FAIL\n");
}

static void print_help_local(void) {
    kputs("agentos/agentctl: system zarzadzany przez agentow, "
          "samonauka i szachy agent-agent\n");
    kputs("  agentos status|policy|goals|queue|plan\n");
    kputs("  agentos tick [force]|run [n]\n");
    kputs("  sudo agentos mode manual|supervised|agent-managed\n");
    kputs("  agentos learn status|raport|agent <nazwa>|train [n]|"
          "reward <agent> <cel> ok|fail|reset\n");
    kputs("  agentos optimize [n] (ulepsz/eco: min. zasobow)\n");
    kputs("  agentos snake [agent|turniej] [max]\n");
    kputs("  agentos chess [agent1 agent2 [max]|turniej|liga]\n");
    kputs("  agentos test\n");
}

int agentos_handle(const char *line) {
    const char *arg = 0;
    if (streq(line, "agentos") || streq(line, "agentctl"))
        arg = "";
    else if (starts(line, "agentos ")) arg = line + 8;
    else if (starts(line, "agentctl ")) arg = line + 9;
    else return 0;
    while (*arg == ' ') arg++;

    if (!*arg || streq(arg, "status")) { print_status(); return 1; }
    if (streq(arg, "policy") || streq(arg, "polityka")) {
        print_policy(); return 1;
    }
    if (streq(arg, "goals") || streq(arg, "cele")) {
        print_goals(); return 1;
    }
    if (streq(arg, "queue") || streq(arg, "kolejka") ||
        streq(arg, "plan")) {
        print_plan(); return 1;
    }
    if (streq(arg, "tick") || streq(arg, "tick force")) {
        do_tick(streq(arg, "tick force"), 1);
        return 1;
    }
    if (streq(arg, "run") || starts(arg, "run ")) {
        const char *rest = arg + 3;
        int force = 0;
        char w[16];
        const char *after = next_word(rest, w, sizeof(w));
        if (streq(w, "force")) { force = 1; rest = after; }
        do_run(parse_num(rest, 4), force);
        return 1;
    }
    if (streq(arg, "mode") || streq(arg, "tryb")) {
        learn_maybe_load();
        kputs("agentos mode: "); kputs(mode_name());
        kputs(" (zmiana: sudo agentos mode "
              "manual|supervised|agent-managed)\n");
        return 1;
    }
    if (starts(arg, "mode ") || starts(arg, "tryb ")) {
        const char *value = arg + 5;
        learn_maybe_load();
        if (agent_api_current()[0]) {
            kputs("agentos mode: tylko czlowiek/root\n");
            agents_chess_audit(agent_api_current(),
                               "agentos mode: ODMOWA (agent)");
            return 1;
        }
        if (streq(value, "manual") || streq(value, "reczny"))
            mode_agent_managed = 0;
        else if (streq(value, "supervised") ||
                 streq(value, "nadzorowany"))
            mode_agent_managed = 1;
        else if (streq(value, "agent-managed") ||
                 streq(value, "agenci") || streq(value, "agent"))
            mode_agent_managed = 2;
        else {
            kputs("uzycie: sudo agentos mode "
                  "manual|supervised|agent-managed\n");
            return 1;
        }
        learn_dirty_ram = 1;
        int saved = learn_save();
        agents_chess_audit("czlowiek", "agentos mode");
        security_event("agentos: zmiana trybu autonomii (czlowiek)");
        kputs("agentos mode: "); kputs(mode_name());
        kputs(saved ? " (zapisano JRK)\n" : " (RAM)\n");
        return 1;
    }
    if (streq(arg, "learn") || streq(arg, "learn status") ||
        streq(arg, "nauka") || streq(arg, "nauka status")) {
        learn_report(); return 1;
    }
    if (streq(arg, "learn raport") || streq(arg, "learn report") ||
        streq(arg, "nauka raport")) {
        learn_report(); return 1;
    }
    if (starts(arg, "learn agent ") || starts(arg, "nauka agent ")) {
        char name[24];
        next_word(arg + 12, name, sizeof(name));
        learn_agent(name);
        return 1;
    }
    if (streq(arg, "learn train") || starts(arg, "learn train ") ||
        streq(arg, "nauka train") || starts(arg, "nauka train ")) {
        const char *rest = arg + 11;
        if (starts(arg, "nauka")) rest = arg + 11;
        do_run(parse_num(rest, 8), 0);
        learn_report();
        return 1;
    }
    if (starts(arg, "learn reward ") ||
        starts(arg, "nauka reward ")) {
        char name[24], task_id[32], result[16];
        const char *rest = next_word(arg + 13, name, sizeof(name));
        rest = next_word(rest, task_id, sizeof(task_id));
        next_word(rest, result, sizeof(result));
        learn_maybe_load();
        struct learn_profile *p = profile_for(name);
        int enabled = 0, can = 0;
        int task = task_index(task_id);
        if (!p || !agents_chess_info(name, &enabled, &can) ||
            task < 0 ||
            (!streq(result, "ok") && !streq(result, "fail"))) {
            kputs("uzycie: agentos learn reward <agent> <cel> "
                  "ok|fail (cele: agentos goals)\n");
            return 1;
        }
        const char *current = agent_api_current();
        if (current[0] && !streq(current, name)) {
            kputs("agentos learn reward: agent nagradza tylko "
                  "wlasny profil\n");
            return 1;
        }
        learn_reward(p, task, streq(result, "ok"));
        int saved = learn_save();
        kputs("agentos learn reward: "); kputs(name);
        kputs(" cel="); kputs(tasks[task].id);
        kputs(streq(result, "ok") ? " +1" : " -1");
        kputs(", Q="); putnum(p->q1000[task]);
        kputs(", EMA="); putnum(p->ema1000 / 10);
        kputs("%, Elo="); putnum(p->elo);
        kputs(saved ? " (JRK)\n" : " (RAM)\n");
        return 1;
    }
    if (streq(arg, "learn reset") || streq(arg, "nauka reset")) {
        if (agent_api_current()[0]) {
            kputs("agentos learn reset: tylko czlowiek/root\n");
            return 1;
        }
        learn_reset();
        return 1;
    }
    if (streq(arg, "optimize") || starts(arg, "optimize ") ||
        streq(arg, "ulepsz") || starts(arg, "ulepsz ") ||
        streq(arg, "eco") || starts(arg, "eco ") ||
        streq(arg, "zasoby") || starts(arg, "zasoby ")) {
        const char *rest = arg;
        while (*rest && *rest != ' ') rest++;
        do_optimize(parse_num(rest, 4));
        return 1;
    }
    if (streq(arg, "snake") || starts(arg, "snake ")) {
        do_snake(arg + 5);
        return 1;
    }
    if (streq(arg, "chess") || starts(arg, "chess ") ||
        streq(arg, "szachy") || starts(arg, "szachy ")) {
        const char *rest = arg + (starts(arg, "chess") ? 5 : 6);
        while (*rest == ' ') rest++;
        chess_delegate(rest);
        return 1;
    }
    if (streq(arg, "test")) { print_test(); return 1; }
    if (streq(arg, "pomoc")) { print_help_local(); return 1; }
    kputs("agentos: nieznana opcja '"); kputs(arg);
    kputs("' (agentos -help)\n");
    return 1;
}
