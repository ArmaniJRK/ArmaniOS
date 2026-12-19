/* Daemon Tor ArmaniOS: usluga, lokalny SOCKS5, katalog
   przekaznikow, wybor obwodu, bootstrap. Ograniczenia
   prawdziwej sieci Tor opisane w tordaemon.h. */
#include "tordaemon.h"
#include "netstack.h"
#include "security.h"
#include "drivers.h"
#include "agentlib.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void scat(char *dst, const char *src, int max) {
    int n = slen(dst); scpy(dst + n, src, max - n);
}
static void num_str(char *dst, u64 v) {
    char tmp[24]; int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
    int i = 0;
    while (n) dst[i++] = tmp[--n];
    dst[i] = 0;
}
static void kputnum(u64 v) { char b[24]; num_str(b, v); kputs(b); }
static int parse_num(const char **p) {
    int v = 0, any = 0;
    while (**p >= '0' && **p <= '9') {
        v = v * 10 + (**p - '0'); (*p)++; any = 1;
    }
    return any ? v : -1;
}

/* ---------- katalog przekaznikow ---------- */
#define RELAY_GUARD 1
#define RELAY_EXIT  2
#define RELAY_FAST  4
#define RELAY_STABLE 8
#define MAX_RELAYS 64
struct relay {
    char name[24];
    char ip[16];
    char country[4];
    int orport;
    int flags;
    int bw_kbps;
    int family;          /* ta sama rodzina = nie w jednym obwodzie */
};
static struct relay catalog[MAX_RELAYS];
static int catalog_n = 0;
static int catalog_seed = 1;    /* 1 = seed startowy, 0 = konsensus */

/* Seed startowy: adresy z zakresow dokumentacyjnych
   TEST-NET (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
   NIE prawdziwe relay'e. Prawdziwy katalog: tor catalog
   refresh <url konsensusu>. */
static const struct relay seed_catalog[] = {
    { "seed-guard-pl1", "192.0.2.11", "pl", 9001,
      RELAY_GUARD|RELAY_FAST|RELAY_STABLE, 85000, 1 },
    { "seed-guard-de1", "198.51.100.12", "de", 9001,
      RELAY_GUARD|RELAY_FAST|RELAY_STABLE, 120000, 2 },
    { "seed-guard-nl1", "203.0.113.13", "nl", 443,
      RELAY_GUARD|RELAY_FAST, 64000, 3 },
    { "seed-guard-fr1", "192.0.2.14", "fr", 9001,
      RELAY_GUARD|RELAY_STABLE, 47000, 4 },
    { "seed-guard-se1", "198.51.100.15", "se", 9001,
      RELAY_GUARD|RELAY_FAST|RELAY_STABLE, 93000, 5 },
    { "seed-mid-pl1", "203.0.113.21", "pl", 9001,
      RELAY_FAST|RELAY_STABLE, 55000, 6 },
    { "seed-mid-de1", "192.0.2.22", "de", 9001,
      RELAY_FAST, 78000, 2 },
    { "seed-mid-cz1", "198.51.100.23", "cz", 9001,
      RELAY_FAST|RELAY_STABLE, 41000, 7 },
    { "seed-mid-at1", "203.0.113.24", "at", 443,
      RELAY_STABLE, 36000, 8 },
    { "seed-mid-fi1", "192.0.2.25", "fi", 9001,
      RELAY_FAST|RELAY_STABLE, 69000, 9 },
    { "seed-exit-de1", "198.51.100.31", "de", 9001,
      RELAY_EXIT|RELAY_FAST|RELAY_STABLE, 110000, 10 },
    { "seed-exit-nl1", "203.0.113.32", "nl", 443,
      RELAY_EXIT|RELAY_FAST, 88000, 11 },
    { "seed-exit-fr1", "192.0.2.33", "fr", 9001,
      RELAY_EXIT|RELAY_STABLE, 52000, 12 },
    { "seed-exit-se1", "198.51.100.34", "se", 9001,
      RELAY_EXIT|RELAY_FAST|RELAY_STABLE, 97000, 13 },
    { "seed-exit-ch1", "203.0.113.35", "ch", 9001,
      RELAY_EXIT|RELAY_FAST, 73000, 14 },
    { "seed-guard-exit1", "192.0.2.41", "de", 9001,
      RELAY_GUARD|RELAY_EXIT|RELAY_FAST, 66000, 15 },
};
static void catalog_load_seed(void) {
    catalog_n = (int)(sizeof(seed_catalog) / sizeof(seed_catalog[0]));
    for (int i = 0; i < catalog_n; i++) catalog[i] = seed_catalog[i];
    catalog_seed = 1;
}
static int subnet16(const char *ip) {
    const char *p = ip;
    int a = parse_num(&p);
    if (*p == '.') p++;
    int b = parse_num(&p);
    if (a < 0 || b < 0) return -1;
    return a * 256 + b;
}

/* ---------- stan daemona ---------- */
static int running = 0;
static int bootstrap_pct = 0;
static char upstream_host[64] = "10.0.2.2";  /* host QEMU user-net */
static int upstream_port = 9050;
static int upstream_on = 1;
static int circuit_idx[3] = { -1, -1, -1 };  /* guard/middle/exit */
static int circuit_id = 0;
static u64 stat_connects = 0, stat_failures = 0;
static u32 rng_state = 0x9e3779b9u;
static char daemon_log[10][96];
static int daemon_log_n = 0;

static void dlog(const char *msg) {
    if (daemon_log_n < 10) {
        scpy(daemon_log[daemon_log_n++], msg, 96);
    } else {
        for (int i = 1; i < 10; i++)
            scpy(daemon_log[i - 1], daemon_log[i], 96);
        scpy(daemon_log[9], msg, 96);
    }
}
static u32 rng_next(void) {
    /* xorshift32; ziarno z uptime+licznika (nie kryptograficzny) */
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}
int tordaemon_running(void) { return running; }
int tordaemon_bootstrap_percent(void) { return bootstrap_pct; }

/* Wybor przekaznika: wazony pasmem, z wykluczeniem roli,
   tej samej /16 i rodziny co juz wybrane w obwodzie. */
static int pick_relay(int need_flags, int forbid_exit) {
    u32 total = 0;
    for (int i = 0; i < catalog_n; i++) {
        if ((catalog[i].flags & need_flags) != need_flags) continue;
        if (forbid_exit && (catalog[i].flags & RELAY_EXIT)) continue;
        int bad = 0;
        for (int j = 0; j < 3; j++) {
            int c = circuit_idx[j];
            if (c < 0) continue;
            if (c == i) bad = 1;
            if (catalog[c].family == catalog[i].family) bad = 1;
            if (subnet16(catalog[c].ip) == subnet16(catalog[i].ip))
                bad = 1;
        }
        if (!bad) total += (u32)catalog[i].bw_kbps;
    }
    if (!total) return -1;
    u32 pick = rng_next() % total;
    for (int i = 0; i < catalog_n; i++) {
        if ((catalog[i].flags & need_flags) != need_flags) continue;
        if (forbid_exit && (catalog[i].flags & RELAY_EXIT)) continue;
        int bad = 0;
        for (int j = 0; j < 3; j++) {
            int c = circuit_idx[j];
            if (c < 0) continue;
            if (c == i) bad = 1;
            if (catalog[c].family == catalog[i].family) bad = 1;
            if (subnet16(catalog[c].ip) == subnet16(catalog[i].ip))
                bad = 1;
        }
        if (bad) continue;
        if (pick < (u32)catalog[i].bw_kbps) return i;
        pick -= (u32)catalog[i].bw_kbps;
    }
    return -1;
}
static int build_circuit(void) {
    circuit_idx[0] = circuit_idx[1] = circuit_idx[2] = -1;
    circuit_idx[0] = pick_relay(RELAY_GUARD, 0);
    circuit_idx[2] = pick_relay(RELAY_EXIT, 0);
    circuit_idx[1] = pick_relay(RELAY_FAST, 1);
    if (circuit_idx[0] < 0 || circuit_idx[1] < 0 ||
        circuit_idx[2] < 0)
        return 0;
    circuit_id++;
    char ev[96];
    scpy(ev, "tor: obwod #", 96);
    char nb[12]; num_str(nb, (u64)circuit_id); scat(ev, nb, 96);
    scat(ev, " ", 96); scat(ev, catalog[circuit_idx[0]].name, 96);
    scat(ev, " -> ", 96); scat(ev, catalog[circuit_idx[1]].name, 96);
    scat(ev, " -> ", 96); scat(ev, catalog[circuit_idx[2]].name, 96);
    dlog(ev);
    security_event(ev);
    return 1;
}
static void print_circuit(void) {
    if (circuit_idx[0] < 0) {
        kputs("tor circuit: brak obwodu (daemon zatrzymany "
              "albo katalog za maly)\n");
        return;
    }
    const char *roles[3] = { "guard ", "middle", "exit  " };
    kputs("tor circuit #"); kputnum((u64)circuit_id);
    kputs(catalog_seed ? " (katalog seed startowy)\n"
                       : " (katalog z konsensusu)\n");
    for (int i = 0; i < 3; i++) {
        const struct relay *r = &catalog[circuit_idx[i]];
        kputs("  "); kputs(roles[i]); kputs(" ");
        kputs(r->name); kputs(" ["); kputs(r->country);
        kputs("] "); kputs(r->ip); kputs(":");
        kputnum((u64)r->orport); kputs(" ");
        kputnum((u64)(r->bw_kbps / 1000)); kputs(" Mbit/s\n");
    }
    kputs("  transport do sieci Tor: ");
    if (upstream_on) {
        kputs("upstream SOCKS5 "); kputs(upstream_host);
        kputs(":"); kputnum((u64)upstream_port); kputs("\n");
    } else {
        kputs("BRAK (upstream none) - CONNECT odrzucane, "
              "bez polaczen bezposrednich\n");
    }
}

/* ---------- klient SOCKS5 (upstream / proxy zewnetrzne) ---------- */
static int read_exact(u8 *buf, int len, int timeout_ms) {
    int got = 0;
    while (got < len) {
        int n = netstack_tcp_recv(buf + got, len - got, timeout_ms);
        if (n <= 0) return 0;
        got += n;
    }
    return 1;
}
int tor_socks5_connect(const char *proxy_host, int proxy_port,
                       const char *host, int port) {
    if (!netstack_tcp_open(proxy_host, proxy_port)) return 0;
    u8 greet[3] = { 5, 1, 0 };
    u8 resp[300];
    if (!netstack_tcp_send(greet, 3) || !read_exact(resp, 2, 4000) ||
        resp[0] != 5 || resp[1] != 0) {
        netstack_tcp_close();
        return 0;
    }
    int hl = slen(host);
    if (hl > 255) { netstack_tcp_close(); return 0; }
    u8 req[300];
    req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3;
    req[4] = (u8)hl;
    for (int i = 0; i < hl; i++) req[5 + i] = (u8)host[i];
    req[5 + hl] = (u8)(port >> 8);
    req[6 + hl] = (u8)port;
    if (!netstack_tcp_send(req, 7 + hl) ||
        !read_exact(resp, 4, 20000)) {
        netstack_tcp_close();
        return 0;
    }
    if (resp[0] != 5 || resp[1] != 0) {
        netstack_tcp_close();
        return 0;
    }
    int skip = 0;
    if (resp[3] == 1) skip = 4;
    else if (resp[3] == 3) {
        if (!read_exact(resp, 1, 4000)) {
            netstack_tcp_close(); return 0;
        }
        skip = resp[0];
    } else if (resp[3] == 4) skip = 16;
    if (skip > 0 && !read_exact(resp, skip + 2, 4000)) {
        netstack_tcp_close();
        return 0;
    }
    return 1;
}
static int upstream_reachable(void) {
    if (!upstream_on) return 0;
    if (!netstack_tcp_open(upstream_host, upstream_port)) return 0;
    u8 greet[3] = { 5, 1, 0 };
    u8 resp[2];
    int ok = netstack_tcp_send(greet, 3) &&
             read_exact(resp, 2, 4000) &&
             resp[0] == 5 && resp[1] == 0;
    netstack_tcp_close();
    return ok;
}

int tordaemon_connect(const char *host, int port) {
    if (!running) {
        kputs("tor: daemon Tor nie dziala - uruchom: "
              "sudo tor start\n");
        stat_failures++;
        return 0;
    }
    if (!upstream_on) {
        kputs("tor: brak transportu do sieci Tor "
              "(upstream none); kernel nie laczy bezposrednio "
              "i nie udaje anonimowosci. Ustaw: "
              "sudo tor upstream <host> <port>\n");
        stat_failures++;
        return 0;
    }
    if (!tor_socks5_connect(upstream_host, upstream_port,
                            host, port)) {
        kputs("tor: CONNECT przez upstream SOCKS5 ");
        kputs(upstream_host); kputs(":");
        kputnum((u64)upstream_port);
        kputs(" nieudane (brak demona Tor na upstream albo "
              "cel nieosiagalny)\n");
        stat_failures++;
        dlog("tor: CONNECT nieudane (upstream/cel)");
        return 0;
    }
    stat_connects++;
    char ev[128];
    scpy(ev, "net: tor daemon CONNECT ", 128);
    scat(ev, host, 128); scat(ev, ":", 128);
    char nb[12]; num_str(nb, (u64)port); scat(ev, nb, 128);
    scat(ev, " obwod #", 128);
    num_str(nb, (u64)circuit_id); scat(ev, nb, 128);
    security_event(ev);
    dlog(ev);
    return 1;
}

/* ---------- start/stop/status ---------- */
static void bootstrap_step(int pct, const char *msg) {
    bootstrap_pct = pct;
    kputs("tor: Bootstrapped "); kputnum((u64)pct);
    kputs("% ("); kputs(msg); kputs(")\n");
    char ev[96];
    scpy(ev, "tor: bootstrap ", 96);
    char nb[12]; num_str(nb, (u64)pct); scat(ev, nb, 96);
    scat(ev, "% ", 96); scat(ev, msg, 96);
    dlog(ev);
}
static int daemon_start(void) {
    if (running) {
        kputs("tor: daemon juz dziala (SOCKS5 127.0.0.1:9050, "
              "bootstrap ");
        kputnum((u64)bootstrap_pct); kputs("%)\n");
        return 1;
    }
    rng_state ^= (u32)(drivers_uptime_seconds() * 2654435761u) ^
                 (u32)(circuit_id + 1) * 40503u;
    if (!rng_state) rng_state = 0x9e3779b9u;
    running = 1;
    bootstrap_step(0, "start daemona Tor w ArmaniOS");
    bootstrap_step(10, "konfiguracja: SOCKS5 127.0.0.1:9050");
    if (!catalog_n) catalog_load_seed();
    bootstrap_step(25, catalog_seed
        ? "katalog przekaznikow: seed startowy"
        : "katalog przekaznikow: z konsensusu");
    if (netstack_ensure())
        bootstrap_step(40, "siec: adres IP (DHCP) gotowy");
    else
        bootstrap_step(40, "siec: brak adresu IP (DHCP nieudane)");
    if (build_circuit())
        bootstrap_step(60, "obwod guard->middle->exit wybrany");
    else
        bootstrap_step(60, "obwod: katalog za maly");
    if (!upstream_on) {
        bootstrap_step(80, "transport: upstream none - "
                           "CONNECT bedzie odrzucane");
    } else if (upstream_reachable()) {
        bootstrap_step(80, "transport: upstream SOCKS5 odpowiada");
        bootstrap_step(100, "done - tornet/Brave/curl --tor "
                            "przez lokalny daemon");
    } else {
        bootstrap_step(80, "transport: upstream SOCKS5 NIE "
                           "odpowiada (uruchom Tor na upstream "
                           "albo: sudo tor upstream <host> <port>)");
    }
    security_event("tor: daemon start (czlowiek sudo)");
    return 1;
}
static int daemon_stop(void) {
    if (!running) {
        kputs("tor: daemon nie dziala\n");
        return 1;
    }
    running = 0;
    bootstrap_pct = 0;
    circuit_idx[0] = circuit_idx[1] = circuit_idx[2] = -1;
    dlog("tor: daemon stop");
    security_event("tor: daemon stop (czlowiek sudo)");
    kputs("tor: daemon zatrzymany (SOCKS5 127.0.0.1:9050 "
          "niedostepne)\n");
    return 1;
}
static void daemon_status(void) {
    kputs("tor: daemon Tor ArmaniOS (usluga w kernelu)\n");
    kputs("  stan: "); kputs(running ? "dziala" : "zatrzymany");
    kputs(", bootstrap "); kputnum((u64)bootstrap_pct);
    kputs("%\n");
    kputs("  SOCKS5 lokalnie: 127.0.0.1:9050 "
          "(tornet/Brave/curl --tor, w procesie kernela)\n");
    kputs("  katalog: "); kputnum((u64)catalog_n);
    kputs(catalog_seed ? " przekaznikow (seed startowy, "
                         "TEST-NET - nie prawdziwe relay'e)\n"
                       : " przekaznikow (z konsensusu)\n");
    kputs("  upstream SOCKS5: ");
    if (upstream_on) {
        kputs(upstream_host); kputs(":");
        kputnum((u64)upstream_port);
        kputs(" (transport do prawdziwej sieci Tor)\n");
    } else kputs("none (CONNECT odrzucane, bez bezposrednich)\n");
    kputs("  polaczenia: "); kputnum(stat_connects);
    kputs(" udanych, "); kputnum(stat_failures);
    kputs(" nieudanych\n");
    if (running) print_circuit();
    kputs("  ograniczenie: kernel nie implementuje komorek "
          "Tor (ntor/CREATE2/EXTEND2); prawdziwy obwod buduje "
          "upstream Tor. Bez upstream daemon nie udaje "
          "anonimowosci.\n");
    kputs("  komendy: sudo tor start|stop|restart, "
          "tor status|bootstrap|catalog|circuit [new]|log|"
          "config|upstream\n");
}

/* ---------- katalog: odswiezanie z konsensusu ---------- */
/* Parsuje linie konsensusu Tor:
   r <nazwa> <id> <digest> <data> <czas> <ip> <orport> <dirport>
   s <flagi...>   (Guard/Exit/Fast/Stable)
   w Bandwidth=<kbps>
   Podpisy authorities NIE sa weryfikowane (brak magazynu
   kluczy) - raportowane wprost. */
static int catalog_refresh(const char *url) {
    static char body[32768];
    int status = 0;
    int n = netstack_http_get(url, body, (int)sizeof(body), &status);
    if (n <= 0 || status != 200) {
        kputs("tor catalog refresh: nie pobrano konsensusu "
              "(HTTP ");
        kputnum((u64)status);
        kputs(") z "); kputs(url); kputs("\n");
        return 0;
    }
    struct relay fresh[MAX_RELAYS];
    int fn = 0;
    int i = 0;
    while (i < n) {
        int line_start = i;
        while (i < n && body[i] != '\n') i++;
        int line_end = i;
        if (i < n) i++;
        if (line_end - line_start < 2) continue;
        if (body[line_start] == 'r' && body[line_start + 1] == ' ' &&
            fn < MAX_RELAYS) {
            /* tokeny: r nazwa id digest data czas ip orport dir */
            char tok[9][64];
            int tn = 0, ti = 0;
            for (int j = line_start; j < line_end && tn < 9; j++) {
                if (body[j] == ' ') {
                    tok[tn][ti] = 0; tn++; ti = 0;
                } else if (ti < 63) tok[tn][ti++] = body[j];
            }
            if (tn < 9) { tok[tn][ti] = 0; tn++; }
            if (tn >= 8) {
                struct relay *r = &fresh[fn];
                scpy(r->name, tok[1], 24);
                scpy(r->ip, tok[6], 16);
                scpy(r->country, "??", 4);
                const char *p = tok[7];
                r->orport = parse_num(&p);
                if (r->orport <= 0) r->orport = 9001;
                r->flags = 0;
                r->bw_kbps = 1000;
                r->family = fn + 1000;
                fn++;
            }
        } else if (body[line_start] == 's' &&
                   body[line_start + 1] == ' ' && fn > 0) {
            struct relay *r = &fresh[fn - 1];
            for (int j = line_start; j + 5 < line_end; j++) {
                if (starts(body + j, "Guard")) r->flags |= RELAY_GUARD;
                if (starts(body + j, "Exit")) r->flags |= RELAY_EXIT;
                if (starts(body + j, "Fast")) r->flags |= RELAY_FAST;
                if (starts(body + j, "Stable"))
                    r->flags |= RELAY_STABLE;
            }
        } else if (body[line_start] == 'w' &&
                   body[line_start + 1] == ' ' && fn > 0) {
            for (int j = line_start; j + 10 < line_end; j++)
                if (starts(body + j, "Bandwidth=")) {
                    const char *p = body + j + 10;
                    int bw = parse_num(&p);
                    if (bw > 0) fresh[fn - 1].bw_kbps = bw;
                }
        }
    }
    if (fn < 3) {
        kputs("tor catalog refresh: za malo przekaznikow w "
              "odpowiedzi (");
        kputnum((u64)fn);
        kputs("), katalog bez zmian\n");
        return 0;
    }
    for (int j = 0; j < fn; j++) catalog[j] = fresh[j];
    catalog_n = fn;
    catalog_seed = 0;
    kputs("tor catalog refresh: wczytano ");
    kputnum((u64)fn);
    kputs(" przekaznikow z konsensusu (pierwsze 32 KiB, "
          "podpisy authorities NIEZWERYFIKOWANE - brak "
          "magazynu kluczy)\n");
    dlog("tor: katalog odswiezony z konsensusu");
    security_event("tor: katalog odswiezony z konsensusu "
                   "(podpisy niezweryfikowane)");
    if (running) build_circuit();
    return 1;
}
static void catalog_print(void) {
    if (!catalog_n) catalog_load_seed();
    kputs("tor catalog: "); kputnum((u64)catalog_n);
    kputs(catalog_seed
        ? " przekaznikow (seed startowy, adresy TEST-NET, "
          "nie prawdziwe relay'e)\n"
        : " przekaznikow (z konsensusu, podpisy "
          "niezweryfikowane)\n");
    for (int i = 0; i < catalog_n; i++) {
        const struct relay *r = &catalog[i];
        kputs("  "); kputs(r->name); kputs(" [");
        kputs(r->country); kputs("] "); kputs(r->ip);
        kputs(":"); kputnum((u64)r->orport); kputs(" ");
        if (r->flags & RELAY_GUARD) kputs("Guard ");
        if (r->flags & RELAY_EXIT) kputs("Exit ");
        if (r->flags & RELAY_FAST) kputs("Fast ");
        if (r->flags & RELAY_STABLE) kputs("Stable ");
        kputnum((u64)(r->bw_kbps / 1000)); kputs(" Mbit/s\n");
    }
    kputs("  odswiezenie: tor catalog refresh "
          "<http://host/tor/status-vote/current/consensus>\n");
}

/* ---------- komendy ---------- */
static const char *arg_after(const char *line, const char *cmd) {
    const char *p = line + slen(cmd);
    while (*p == ' ') p++;
    return p;
}
static int agent_context(void) {
    const char *a = agent_api_current();
    return a && a[0];
}
int tordaemon_handle(const char *line) {
    const char *args = 0;
    if (streq(line, "tordaemon")) { daemon_status(); return 1; }
    if (starts(line, "tordaemon ")) args = arg_after(line, "tordaemon");
    else if (starts(line, "tor ")) args = arg_after(line, "tor");
    else return 0;
    if (streq(args, "start") || streq(args, "stop") ||
        streq(args, "restart")) {
        if (agent_context()) {
            kputs("tor: start/stop daemona tylko czlowiek "
                  "z sudo (agent AI nie zarzadza daemonem)\n");
            security_event("tor: agent probowal start/stop "
                           "daemona - odmowa");
            return 1;
        }
        if (streq(args, "start")) return daemon_start();
        if (streq(args, "stop")) return daemon_stop();
        daemon_stop();
        return daemon_start();
    }
    if (streq(args, "status") || streq(args, "bootstrap")) {
        daemon_status();
        return 1;
    }
    if (streq(args, "socks")) {
        kputs("tor socks: lokalny endpoint SOCKS5 "
              "127.0.0.1:9050, daemon ");
        kputs(running ? "dziala" : "zatrzymany (sudo tor start)");
        kputs("; tornet/Brave/curl --tor uzywaja go "
              "automatycznie\n");
        return 1;
    }
    if (streq(args, "circuit")) {
        if (running) print_circuit();
        else if (upstream_reachable()) {
            kputs("tor circuit: daemon lokalny zatrzymany, "
                  "ale upstream SOCKS5 ");
            kputs(upstream_host); kputs(":");
            kputnum((u64)upstream_port);
            kputs(" odpowiada - uruchom: sudo tor start\n");
        } else {
            kputs("tor circuit: obwod NIEUSTANOWIONY - daemon "
                  "zatrzymany (sudo tor start), upstream "
                  "SOCKS5 nie odpowiada\n");
        }
        return 1;
    }
    if (streq(args, "circuit new")) {
        if (!running) {
            kputs("tor circuit new: daemon zatrzymany "
                  "(sudo tor start)\n");
            return 1;
        }
        rng_next();
        if (build_circuit()) print_circuit();
        else kputs("tor circuit new: katalog za maly\n");
        return 1;
    }
    if (streq(args, "catalog")) { catalog_print(); return 1; }
    if (starts(args, "catalog refresh ")) {
        const char *url = arg_after(args, "catalog refresh");
        char u[256]; scpy(u, url, 256);
        for (int i = 0; u[i]; i++) if (u[i] == ' ') u[i] = 0;
        catalog_refresh(u);
        return 1;
    }
    if (streq(args, "log")) {
        if (!daemon_log_n) kputs("tor log: pusty\n");
        for (int i = 0; i < daemon_log_n; i++) {
            kputs("  "); kputs(daemon_log[i]); kputs("\n");
        }
        return 1;
    }
    if (streq(args, "config")) {
        kputs("tor config (RAM):\n");
        kputs("  SocksPort 127.0.0.1:9050\n");
        kputs("  UpstreamSocks ");
        if (upstream_on) {
            kputs(upstream_host); kputs(":");
            kputnum((u64)upstream_port); kputs("\n");
        } else kputs("none\n");
        kputs("  Catalog ");
        kputs(catalog_seed ? "seed-startowy\n" : "konsensus\n");
        kputs("  CircuitBuildTimeout 60, NewCircuitPeriod "
              "reczna (tor circuit new)\n");
        return 1;
    }
    if (streq(args, "upstream") || starts(args, "upstream ")) {
        const char *a = arg_after(args, "upstream");
        if (!*a) {
            kputs("tor upstream: ");
            if (upstream_on) {
                kputs(upstream_host); kputs(":");
                kputnum((u64)upstream_port); kputs("\n");
            } else kputs("none\n");
            return 1;
        }
        if (agent_context()) {
            kputs("tor: upstream zmienia tylko czlowiek "
                  "z sudo\n");
            security_event("tor: agent probowal zmienic "
                           "upstream - odmowa");
            return 1;
        }
        if (streq(a, "none")) {
            upstream_on = 0;
            kputs("tor upstream: none (CONNECT odrzucane, "
                  "bez polaczen bezposrednich)\n");
            security_event("tor: upstream none (czlowiek sudo)");
            dlog("tor: upstream none");
            return 1;
        }
        char host[64]; int hi = 0;
        while (*a && *a != ' ' && hi < 63) host[hi++] = *a++;
        host[hi] = 0;
        while (*a == ' ') a++;
        const char *p = a;
        int port = parse_num(&p);
        if (!host[0] || port < 1 || port > 65535) {
            kputs("uzycie: sudo tor upstream <host> <port> | "
                  "sudo tor upstream none\n");
            return 1;
        }
        scpy(upstream_host, host, 64);
        upstream_port = port;
        upstream_on = 1;
        kputs("tor upstream: ustawiono "); kputs(upstream_host);
        kputs(":"); kputnum((u64)upstream_port); kputs("\n");
        security_event("tor: upstream zmieniony (czlowiek sudo)");
        dlog("tor: upstream zmieniony");
        return 1;
    }
    if (streq(args, "selftest")) { tordaemon_selftest(); return 1; }
    return 0;   /* check/curl/lib/proxy: tornet */
}
int tordaemon_selftest(void) {
    int errors = 0;
    if (!catalog_n) catalog_load_seed();
    int saved[3] = { circuit_idx[0], circuit_idx[1], circuit_idx[2] };
    if (!build_circuit()) errors++;
    else {
        if (!(catalog[circuit_idx[0]].flags & RELAY_GUARD)) errors++;
        if (!(catalog[circuit_idx[2]].flags & RELAY_EXIT)) errors++;
        if (catalog[circuit_idx[1]].flags & RELAY_EXIT) errors++;
        for (int i = 0; i < 3; i++)
            for (int j = i + 1; j < 3; j++) {
                if (circuit_idx[i] == circuit_idx[j]) errors++;
                if (catalog[circuit_idx[i]].family ==
                    catalog[circuit_idx[j]].family) errors++;
                if (subnet16(catalog[circuit_idx[i]].ip) ==
                    subnet16(catalog[circuit_idx[j]].ip)) errors++;
            }
    }
    circuit_idx[0] = saved[0];
    circuit_idx[1] = saved[1];
    circuit_idx[2] = saved[2];
    kputs(errors ? "tor selftest: BLEDY\n"
                 : "tor selftest: OK (katalog, wybor obwodu "
                   "guard/middle/exit, wykluczenia /16+rodzina)\n");
    return errors;
}
