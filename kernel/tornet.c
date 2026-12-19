/* Biblioteka tornet: .onion v3, SOCKS5 do demona Tor,
   HTTP/HTTPS przez tunel. Ograniczenia w tornet.h. */
#include "tornet.h"
#include "netstack.h"
#include "tls.h"
#include "security.h"
#include "tordaemon.h"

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

/* ---------- SHA3-256 (Keccak-f1600, do sumy .onion) ---------- */
static u64 rol64(u64 x, int n) {
    /* n=0: przesuniecie o 64 to UB (ARM64 daje 0, x86 maskuje) */
    return n ? (x << n) | (x >> (64 - n)) : x;
}
static void keccak_f(u64 st[25]) {
    static const u64 rc[24] = {
        0x0000000000000001ULL,0x0000000000008082ULL,
        0x800000000000808aULL,0x8000000080008000ULL,
        0x000000000000808bULL,0x0000000080000001ULL,
        0x8000000080008081ULL,0x8000000000008009ULL,
        0x000000000000008aULL,0x0000000000000088ULL,
        0x0000000080008009ULL,0x000000008000000aULL,
        0x000000008000808bULL,0x800000000000008bULL,
        0x8000000000008089ULL,0x8000000000008003ULL,
        0x8000000000008002ULL,0x8000000000000080ULL,
        0x000000000000800aULL,0x800000008000000aULL,
        0x8000000080008081ULL,0x8000000000008080ULL,
        0x0000000080000001ULL,0x8000000080008008ULL };
    static const int rho[25] = {
        0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39,
        41,45,15,21,8, 18,2,61,56,14 };
    static const int pi[25] = {
        0,10,20,5,15, 16,1,11,21,6, 7,17,2,12,22,
        23,8,18,3,13, 14,24,9,19,4 };
    for (int round = 0; round < 24; round++) {
        u64 c[5], d[5], b[25];
        for (int x = 0; x < 5; x++)
            c[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20];
        for (int x = 0; x < 5; x++)
            d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        for (int i = 0; i < 25; i++) st[i] ^= d[i % 5];
        for (int i = 0; i < 25; i++)
            b[pi[i]] = rol64(st[i], rho[i]);
        for (int y = 0; y < 5; y++)
            for (int x = 0; x < 5; x++)
                st[x + 5*y] = b[x + 5*y] ^
                    ((~b[(x + 1) % 5 + 5*y]) & b[(x + 2) % 5 + 5*y]);
        st[0] ^= rc[round];
    }
}
static void sha3_256(const u8 *msg, int len, u8 out[32]) {
    u64 st[25];
    for (int i = 0; i < 25; i++) st[i] = 0;
    const int rate = 136;               /* 1088 bitow */
    int off = 0;
    while (len - off >= rate) {
        for (int i = 0; i < rate; i++)
            st[i >> 3] ^= (u64)msg[off + i] << (8 * (i & 7));
        keccak_f(st);
        off += rate;
    }
    int rem = len - off;
    for (int i = 0; i < rem; i++)
        st[i >> 3] ^= (u64)msg[off + i] << (8 * (i & 7));
    st[rem >> 3] ^= (u64)0x06 << (8 * (rem & 7));  /* padding SHA3 */
    st[(rate - 1) >> 3] ^= (u64)0x80 << (8 * ((rate - 1) & 7));
    keccak_f(st);
    for (int i = 0; i < 32; i++)
        out[i] = (u8)(st[i >> 3] >> (8 * (i & 7)));
}

/* ---------- .onion v3 ---------- */
static int base32_val(char c) {
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return 26 + (c - '2');
    return -1;
}
int tornet_is_onion(const char *host) {
    int len = slen(host);
    if (len < 6 || !streq(host + len - 6, ".onion")) return 0;
    int name_len = len - 6;
    if (name_len != 56) return -1;      /* v3: 56 znakow base32 */
    u8 raw[35];
    for (int i = 0; i < 35; i++) raw[i] = 0;
    u32 acc = 0; int bits = 0, out = 0;
    for (int i = 0; i < 56; i++) {
        int v = base32_val(host[i]);
        if (v < 0) return -1;
        acc = (acc << 5) | (u32)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            raw[out++] = (u8)(acc >> bits);
        }
    }
    if (out != 35 || raw[34] != 3) return -1;   /* wersja 3 */
    u8 msg[15 + 32 + 1];
    const char *prefix = ".onion checksum";
    for (int i = 0; i < 15; i++) msg[i] = (u8)prefix[i];
    for (int i = 0; i < 32; i++) msg[15 + i] = raw[i];
    msg[47] = 3;
    u8 hash[32];
    sha3_256(msg, 48, hash);
    if (hash[0] != raw[32] || hash[1] != raw[33]) return -1;
    return 1;
}

/* ---------- proxy SOCKS5 ---------- */
static char proxy_host[64] = "127.0.0.1";  /* lokalny daemon Tor */
static int proxy_port = 9050;              /* SocksPort daemona */
int tornet_set_proxy(const char *host, int port) {
    if (!host[0] || port < 1 || port > 65535) return 0;
    scpy(proxy_host, host, 64);
    proxy_port = port;
    char ev[128];
    scpy(ev, "net: tornet proxy ustawione na ", 128);
    scat(ev, proxy_host, 128); scat(ev, ":", 128);
    char nb[12]; num_str(nb, (u64)port); scat(ev, nb, 128);
    security_event(ev);
    return 1;
}
void tornet_proxy_str(char *dst, int max) {
    scpy(dst, proxy_host, max);
    scat(dst, ":", max);
    char nb[12]; num_str(nb, (u64)proxy_port); scat(dst, nb, max);
}
static int io_send(void *ctx, const u8 *data, int len) {
    (void)ctx;
    return netstack_tcp_send(data, len);
}
static int io_recv(void *ctx, u8 *data, int max, int timeout_ms) {
    (void)ctx;
    return netstack_tcp_recv(data, max, timeout_ms);
}
static int read_exact(u8 *buf, int len, int timeout_ms) {
    int got = 0;
    while (got < len) {
        int n = netstack_tcp_recv(buf + got, len - got, timeout_ms);
        if (n <= 0) return 0;
        got += n;
    }
    return 1;
}
/* Polacz przez SOCKS5: domyslnie lokalny daemon Tor
   (127.0.0.1:9050, tordaemon.c), albo zewnetrzne proxy
   ustawione przez tornet proxy <host> <port>.
   Po sukcesie strumien TCP jest tunelem do celu. */
static int socks_connect(const char *host, int port) {
    int ok;
    if (streq(proxy_host, "127.0.0.1") && proxy_port == 9050) {
        ok = tordaemon_connect(host, port);
    } else {
        ok = tor_socks5_connect(proxy_host, proxy_port, host, port);
        if (!ok) {
            char pb[80]; tornet_proxy_str(pb, 80);
            kputs("tornet: brak demona Tor pod SOCKS5 ");
            kputs(pb);
            kputs(" (uruchom lokalny: sudo tor start, albo "
                  "tornet proxy 127.0.0.1 9050)\n");
        }
    }
    if (!ok) return 0;
    char ev[128];
    scpy(ev, "net: tornet SOCKS5 CONNECT ", 128);
    scat(ev, host, 128); scat(ev, ":", 128);
    char nb[12]; num_str(nb, (u64)port); scat(ev, nb, 128);
    scat(ev, tornet_is_onion(host) == 1 ? " (.onion)" : "", 128);
    security_event(ev);
    return 1;
}
int tornet_proxy_reachable(void) {
    if (streq(proxy_host, "127.0.0.1") && proxy_port == 9050)
        return tordaemon_running();
    if (!netstack_tcp_open(proxy_host, proxy_port)) return 0;
    u8 greet[3] = {5, 1, 0};
    u8 resp[2];
    int ok = netstack_tcp_send(greet, 3) && read_exact(resp, 2, 4000) &&
             resp[0] == 5 && resp[1] == 0;
    netstack_tcp_close();
    return ok;
}

/* ---------- URL + HTTP przez tunel ---------- */
static int parse_url(const char *url, int *https, char *host, int hmax,
                     int *port, const char **path) {
    const char *p;
    if (starts(url, "https://")) { *https = 1; p = url + 8; *port = 443; }
    else if (starts(url, "http://")) { *https = 0; p = url + 7; *port = 80; }
    else return 0;
    int hi = 0;
    while (*p && *p != '/' && *p != ':' && hi < hmax - 1)
        host[hi++] = *p++;
    host[hi] = 0;
    if (!hi) return 0;
    if (*p == ':') {
        p++; int v = 0;
        while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
        if (v > 0 && v < 65536) *port = v;
    }
    *path = *p ? p : "/";
    return 1;
}
static int dechunk(char *buf, int len) {
    int r = 0, w = 0;
    while (r < len) {
        int size = 0, digits = 0;
        while (r < len && buf[r] != '\r' && buf[r] != '\n') {
            char c = buf[r++];
            int v = -1;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else if (c == ';') {
                while (r < len && buf[r] != '\r' && buf[r] != '\n') r++;
                break;
            }
            if (v >= 0) { size = size * 16 + v; digits++; }
        }
        while (r < len && (buf[r] == '\r' || buf[r] == '\n')) r++;
        if (!digits || size == 0) break;
        if (size > len - r) size = len - r;
        for (int i = 0; i < size; i++) buf[w++] = buf[r++];
        while (r < len && (buf[r] == '\r' || buf[r] == '\n')) r++;
    }
    buf[w] = 0;
    return w;
}
static int http_over_tunnel(const char *host, int port,
                            const char *path, char *out, int max,
                            int *status) {
    static char req[640];
    req[0] = 0;
    scat(req, "GET ", 640); scat(req, path, 640);
    scat(req, " HTTP/1.1\r\nHost: ", 640); scat(req, host, 640);
    if (port != 80) {
        scat(req, ":", 640);
        char nb[12]; num_str(nb, (u64)port); scat(req, nb, 640);
    }
    scat(req, "\r\nUser-Agent: ArmaniOS-ROBIN (tornet)\r\n"
              "Accept: */*\r\nConnection: close\r\n\r\n", 640);
    if (!netstack_tcp_send((const u8 *)req, slen(req))) return -1;
    static char resp[16384];
    int resp_len = 0;
    for (;;) {
        int room = (int)sizeof(resp) - 1 - resp_len;
        if (room <= 0) break;
        int n = netstack_tcp_recv((u8 *)resp + resp_len, room, 8000);
        if (n <= 0) break;
        resp_len += n;
    }
    if (resp_len <= 0) return -1;
    resp[resp_len] = 0;
    if (status && resp_len > 12 && resp[0] == 'H') {
        int s = 0;
        for (int i = 9; i < 12 && resp[i] >= '0' && resp[i] <= '9'; i++)
            s = s * 10 + (resp[i] - '0');
        *status = s;
    }
    int body = 0, chunked = 0;
    for (int i = 0; i + 3 < resp_len; i++)
        if (resp[i] == '\r' && resp[i+1] == '\n' &&
            resp[i+2] == '\r' && resp[i+3] == '\n') {
            body = i + 4; break;
        }
    for (int i = 0; i + 7 < body; i++) {
        const char *w = "chunked";
        int ok = 1;
        for (int j = 0; j < 7; j++) {
            char c = resp[i + j];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c != w[j]) ok = 0;
        }
        if (ok) chunked = 1;
    }
    int blen = resp_len - body;
    int olen = blen < max - 1 ? blen : max - 1;
    for (int i = 0; i < olen; i++) out[i] = resp[body + i];
    out[olen] = 0;
    if (chunked) olen = dechunk(out, olen);
    return olen;
}
static int tornet_get(const char *url, int want_https, char *out,
                      int max, int *status) {
    if (status) *status = 0;
    int https = 0, port = 0;
    char host[128];
    const char *path = "/";
    if (!parse_url(url, &https, host, 128, &port, &path) ||
        https != want_https) {
        kputs("tornet: zly URL (oczekiwano ");
        kputs(want_https ? "https://" : "http://");
        kputs("host[:port]/sciezka)\n");
        return -1;
    }
    int onion = tornet_is_onion(host);
    if (onion < 0) {
        kputs("tornet: niepoprawny adres .onion v3: ");
        kputs(host);
        kputs(" (56 znakow base32 + suma SHA3-256)\n");
        return -1;
    }
    if (!socks_connect(host, port)) return -1;
    int n;
    if (https) {
        struct tls_io io;
        io.ctx = 0; io.send = io_send; io.recv = io_recv;
        n = tls_https_get(&io, host, port, path, out, max, status, 0);
    } else {
        n = http_over_tunnel(host, port, path, out, max, status);
    }
    netstack_tcp_close();
    if (n >= 0) {
        char ev[128];
        scpy(ev, "net: tornet ", 128);
        scat(ev, https ? "HTTPS" : "HTTP", 128);
        scat(ev, " GET przez Tor do ", 128);
        scat(ev, host, 128);
        security_event(ev);
    }
    return n;
}
int tornet_http_get(const char *url, char *out, int max, int *status) {
    return tornet_get(url, 0, out, max, status);
}
int tornet_https_get(const char *url, char *out, int max, int *status) {
    return tornet_get(url, 1, out, max, status);
}

/* ---------- komendy ---------- */
static void tornet_status(void) {
    char pb[80]; tornet_proxy_str(pb, 80);
    kputs("tornet: biblioteka transportu Tor (SOCKS5 + .onion v3)\n");
    kputs("  proxy demona Tor: "); kputs(pb);
    kputs(" (domyslnie lokalny daemon: sudo tor start)\n");
    kputs("  daemon: tor start|stop|status|catalog|circuit "
          "(katalog, wybor guard->middle->exit, log)\n");
    kputs("  obwod do prawdziwej sieci Tor: transport "
          "upstream SOCKS5 daemona (tor upstream); kernel "
          "nie implementuje komorek Tor (ntor/CREATE2)\n");
    kputs("  sprawdzanie proxy: tornet circuit "
          "(TCP + powitanie SOCKS5)\n");
    kputs("  uzycie: tornet curl <http://|.onion|https://...>, "
          "brave w transporcie tor\n");
}
static const char *arg_after(const char *line, const char *cmd) {
    const char *p = line + slen(cmd);
    while (*p == ' ') p++;
    return p;
}
int tornet_handle(const char *line) {
    const char *args = 0;
    if (streq(line, "tornet") || streq(line, "tor")) {
        tornet_status();
        return 1;
    }
    if (starts(line, "tornet ")) args = arg_after(line, "tornet");
    else if (starts(line, "tor ")) args = arg_after(line, "tor");
    else return 0;
    if (streq(args, "status")) { tornet_status(); return 1; }
    if (streq(args, "circuit")) {
        char pb[80]; tornet_proxy_str(pb, 80);
        if (tornet_proxy_reachable()) {
            kputs("tor: daemon Tor dziala, SOCKS5 ");
            kputs(pb);
            kputs(" (szczegoly obwodu: tor circuit)\n");
        } else {
            kputs("tor: daemon Tor nie dziala na SOCKS5 ");
            kputs(pb);
            kputs(" - obwod NIEUSTANOWIONY (uruchom: "
                  "sudo tor start)\n");
        }
        return 1;
    }
    if (starts(args, "check ")) {
        const char *host = arg_after(args, "check");
        char h[128]; scpy(h, host, 128);
        for (int i = 0; h[i]; i++) if (h[i] == ' ') h[i] = 0;
        int r = tornet_is_onion(h);
        if (r == 1) {
            kputs("tornet: "); kputs(h);
            kputs(" - poprawny adres .onion v3 "
                  "(wersja 3, suma SHA3-256 OK)\n");
        } else if (r < 0) {
            kputs("tornet: "); kputs(h);
            kputs(" - NIEPOPRAWNY .onion "
                  "(56 znakow base32, wersja 3, suma SHA3-256)\n");
        } else {
            kputs("tornet: "); kputs(h);
            kputs(" - zwykla nazwa (nie .onion), przez Tor "
                  "DNS rozwiaze demon\n");
        }
        return 1;
    }
    if (streq(args, "proxy") || starts(args, "proxy ")) {
        const char *a = arg_after(args, "proxy");
        if (!*a) {
            char pb[80]; tornet_proxy_str(pb, 80);
            kputs("tornet proxy: "); kputs(pb); kputs("\n");
            return 1;
        }
        char host[64]; int hi = 0;
        while (*a && *a != ' ' && hi < 63) host[hi++] = *a++;
        host[hi] = 0;
        while (*a == ' ') a++;
        int port = 0;
        while (*a >= '0' && *a <= '9') port = port * 10 + (*a++ - '0');
        if (!port) port = 9050;
        if (tornet_set_proxy(host, port)) {
            char pb[80]; tornet_proxy_str(pb, 80);
            kputs("tornet proxy: ustawiono "); kputs(pb); kputs("\n");
        } else kputs("uzycie: tornet proxy <host> <port>\n");
        return 1;
    }
    if (starts(args, "curl ")) {
        const char *url = arg_after(args, "curl");
        char u[256]; scpy(u, url, 256);
        for (int i = 0; u[i]; i++) if (u[i] == ' ') u[i] = 0;
        static char body[8192];
        int status = 0;
        int n = starts(u, "https://")
                    ? tornet_https_get(u, body, (int)sizeof(body),
                                       &status)
                    : tornet_http_get(u, body, (int)sizeof(body),
                                      &status);
        if (n < 0) {
            kputs("tornet curl: nie udalo sie pobrac przez Tor\n");
            return 1;
        }
        kputs("HTTP "); kputnum((u64)status);
        kputs(" przez Tor, cialo "); kputnum((u64)n);
        kputs(" bajtow\n");
        kputs(body);
        if (n && body[n - 1] != '\n') kputs("\n");
        return 1;
    }
    if (streq(args, "lib")) {
        kputs("Biblioteka tornet (C, kernel/tornet.h):\n");
        kputs("  tornet_is_onion(host) - walidacja .onion v3\n");
        kputs("  tornet_http_get(url,out,max,&status)\n");
        kputs("  tornet_https_get(url,out,max,&status) "
              "(TLS 1.3 przez tunel)\n");
        kputs("  tornet_set_proxy(host,port), "
              "tornet_proxy_reachable()\n");
        kputs("Agenci AI: armanios.tornet('status') / "
              "agent_api_run(agent, \"tornet curl ...\") - "
              "uprawnienie siec + audyt.\n");
        return 1;
    }
    if (streq(args, "selftest")) { tornet_selftest(); return 1; }
    kputs("uzycie: tornet status|circuit|proxy [<host> <port>]|"
          "check <host>|curl <url>|lib|selftest\n");
    return 1;
}
int tornet_selftest(void) {
    int errors = 0;
    /* adres v3 wygenerowany z klucza 00..1f (suma SHA3-256) */
    if (tornet_is_onion(
            "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp"
            "3kead.onion") != 1)
        errors++;
    if (tornet_is_onion(
            "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp"
            "3keae.onion") != -1)
        errors++;
    if (tornet_is_onion("example.com") != 0) errors++;
    if (tornet_is_onion("krotki.onion") != -1) errors++;
    kputs(errors ? "tornet selftest: BLEDY\n"
                 : "tornet selftest: OK (.onion v3 + SHA3-256)\n");
    return errors;
}
