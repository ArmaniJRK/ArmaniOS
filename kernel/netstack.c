/* Stack TCP/IP ArmaniOS (kernel ROBIN 3.8).
   Ethernet + ARP + IPv4 + ICMP + UDP + DHCP + DNS + TCP klient
   + HTTP GET, synchronicznie (polling), jedno polaczenie TCP
   naraz. Firewall domyslny: przyjmujemy tylko odpowiedzi na
   nasze zapytania/polaczenia; reszta odrzucana i liczona.
   Polaczenia audytowane (security log). HTTPS: TLS 1.3
   (tls.c), Tor: biblioteka tornet (SOCKS5), IPv6: link-local
   EUI-64 + SLAAC/NDP/ICMPv6 (na dole pliku). */
#include "netstack.h"
#include "drivers.h"
#include "security.h"
#include "tls.h"
#include "x509.h"
#include "tornet.h"
#include "libs.h"

typedef unsigned int u32;
typedef unsigned short u16;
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
static u16 rd16(const u8 *p) { return (u16)((p[0] << 8) | p[1]); }
static u32 rd32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) |
           ((u32)p[2] << 8) | p[3];
}
static void wr16(u8 *p, u16 v) { p[0] = (u8)(v >> 8); p[1] = (u8)v; }
static void wr32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u16 csum(const u8 *data, int len, u32 sum) {
    while (len > 1) { sum += rd16(data); data += 2; len -= 2; }
    if (len) sum += (u32)data[0] << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (u16)~sum;
}

/* ---------- stan interfejsu ---------- */
static u8 my_mac[6];
static u8 my_ip[4], my_mask[4], my_gw[4], my_dns[4];
static int have_ip, admin_up = 1, stack_ready;
static u16 ip_id = 1;
static unsigned long long fw_dropped, fw_accepted;
static u8 frame_buf[1600];

static void ip_str(char *dst, int max, const u8 ip[4]) {
    dst[0] = 0;
    for (int i = 0; i < 4; i++) {
        char nb[8]; num_str(nb, ip[i]);
        if (i) scat(dst, ".", max);
        scat(dst, nb, max);
    }
}
static int parse_ip(const char *s, u8 ip[4]) {
    for (int part = 0; part < 4; part++) {
        if (*s < '0' || *s > '9') return 0;
        int v = 0, digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 3) {
            v = v * 10 + (*s++ - '0'); digits++;
        }
        if (v > 255) return 0;
        ip[part] = (u8)v;
        if (part < 3) { if (*s != '.') return 0; s++; }
    }
    return *s == 0;
}
static int ip_eq(const u8 a[4], const u8 b[4]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}
static void ipv6_init(void);
static int stack_init(void) {
    if (stack_ready) return 1;
    struct net_info net; drivers_net_info(&net);
    if (!net.present) return 0;
    for (int i = 0; i < 6; i++) my_mac[i] = net.mac[i];
    if (!drivers_net_hw_init()) return 0;
    stack_ready = 1;
    ipv6_init();        /* link-local + DAD + Router Solicitation */
    return 1;
}
int netstack_configured(void) { return have_ip; }
int netstack_admin_up(void) { return admin_up; }
void netstack_set_admin(int up) { admin_up = up; }
void netstack_addr_str(char *dst, int max) {
    if (!have_ip) { scpy(dst, "brak (dhclient)", max); return; }
    ip_str(dst, max, my_ip);
    int bits = 0;
    for (int i = 0; i < 4; i++) {
        u8 m = my_mask[i];
        while (m) { bits += m & 1; m >>= 1; }
    }
    char nb[8]; scat(dst, "/", max); num_str(nb, (u64)bits);
    scat(dst, nb, max);
}
void netstack_gw_str(char *dst, int max) { ip_str(dst, max, my_gw); }
void netstack_dns_str(char *dst, int max) { ip_str(dst, max, my_dns); }

/* ---------- ARP ---------- */
struct arp_entry { u8 ip[4]; u8 mac[6]; int valid; };
static struct arp_entry arp_cache[8];
static void arp_learn(const u8 ip[4], const u8 mac[6]) {
    for (int i = 0; i < 8; i++)
        if (arp_cache[i].valid && ip_eq(arp_cache[i].ip, ip)) {
            for (int b = 0; b < 6; b++) arp_cache[i].mac[b] = mac[b];
            return;
        }
    for (int i = 0; i < 8; i++)
        if (!arp_cache[i].valid) {
            arp_cache[i].valid = 1;
            for (int b = 0; b < 4; b++) arp_cache[i].ip[b] = ip[b];
            for (int b = 0; b < 6; b++) arp_cache[i].mac[b] = mac[b];
            return;
        }
}
static int arp_lookup(const u8 ip[4], u8 mac[6]) {
    for (int i = 0; i < 8; i++)
        if (arp_cache[i].valid && ip_eq(arp_cache[i].ip, ip)) {
            for (int b = 0; b < 6; b++) mac[b] = arp_cache[i].mac[b];
            return 1;
        }
    return 0;
}

/* ---------- odbior i przetwarzanie ramek ---------- */
static u8 udp_inbox[1200];
static int udp_inbox_len, udp_inbox_port;
static u8 icmp_reply_seq[256];
static void tcp_process(const u8 *src_ip, const u8 *seg, int len);
static int tcp_connect(const u8 ip[4], u16 port);
static unsigned char *tcp_rx_ptr(void);
static int *tcp_rx_len_ptr(void);
static int tcp_send_all(const u8 *data, int len);
static void tcp_close(void);
static void process_frame(const u8 *f, int len);
static void process_frame6(const u8 *f, int len);

static int poll_once(void) {
    int n = drivers_net_recv(frame_buf, (int)sizeof(frame_buf));
    if (n <= 0) return 0;
    process_frame(frame_buf, n);
    return 1;
}

static int send_eth(const u8 dst_mac[6], u16 ethertype,
                    const u8 *payload, int len) {
    static u8 out[1600];
    if (len + 14 > (int)sizeof(out)) return 0;
    for (int i = 0; i < 6; i++) { out[i] = dst_mac[i]; out[6 + i] = my_mac[i]; }
    wr16(out + 12, ethertype);
    for (int i = 0; i < len; i++) out[14 + i] = payload[i];
    int total = 14 + len;
    if (total < 60) {           /* minimalna ramka Ethernet */
        for (int i = total; i < 60; i++) out[i] = 0;
        total = 60;
    }
    return drivers_net_send(out, total);
}
static const u8 bcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static int arp_resolve(const u8 ip[4], u8 mac[6]) {
    if (arp_lookup(ip, mac)) return 1;
    u8 req[28];
    wr16(req, 1); wr16(req + 2, 0x0800);
    req[4] = 6; req[5] = 4; wr16(req + 6, 1);
    for (int i = 0; i < 6; i++) req[8 + i] = my_mac[i];
    for (int i = 0; i < 4; i++) req[14 + i] = my_ip[i];
    for (int i = 0; i < 6; i++) req[18 + i] = 0;
    for (int i = 0; i < 4; i++) req[24 + i] = ip[i];
    for (int tries = 0; tries < 3; tries++) {
        send_eth(bcast_mac, 0x0806, req, 28);
        u64 t0 = drivers_net_ms();
        while (drivers_net_ms() - t0 < 700) {
            poll_once();
            if (arp_lookup(ip, mac)) return 1;
        }
    }
    return 0;
}
static int next_hop_mac(const u8 dst[4], u8 mac[6]) {
    int local = 1;
    for (int i = 0; i < 4; i++)
        if ((dst[i] & my_mask[i]) != (my_ip[i] & my_mask[i])) local = 0;
    return arp_resolve(local ? dst : my_gw, mac);
}
static int send_ip(const u8 dst[4], u8 proto, const u8 *payload, int len) {
    static u8 pkt[1600];
    if (len + 20 > (int)sizeof(pkt)) return 0;
    u8 mac[6];
    int broadcast = (dst[0] == 255 && dst[1] == 255 &&
                     dst[2] == 255 && dst[3] == 255);
    if (broadcast) { for (int i = 0; i < 6; i++) mac[i] = 0xFF; }
    else if (!next_hop_mac(dst, mac)) return 0;
    pkt[0] = 0x45; pkt[1] = 0;
    wr16(pkt + 2, (u16)(20 + len));
    wr16(pkt + 4, ip_id++);
    wr16(pkt + 6, 0x4000);              /* DF */
    pkt[8] = 64; pkt[9] = proto;
    wr16(pkt + 10, 0);
    for (int i = 0; i < 4; i++) { pkt[12 + i] = my_ip[i]; pkt[16 + i] = dst[i]; }
    wr16(pkt + 10, csum(pkt, 20, 0));
    for (int i = 0; i < len; i++) pkt[20 + i] = payload[i];
    return send_eth(mac, 0x0800, pkt, 20 + len);
}
static int send_udp(const u8 dst[4], u16 sport, u16 dport,
                    const u8 *data, int len) {
    static u8 seg[1400];
    if (len + 8 > (int)sizeof(seg)) return 0;
    wr16(seg, sport); wr16(seg + 2, dport);
    wr16(seg + 4, (u16)(8 + len)); wr16(seg + 6, 0);
    for (int i = 0; i < len; i++) seg[8 + i] = data[i];
    u32 pseudo = ((u32)my_ip[0] << 8 | my_ip[1]) +
                 ((u32)my_ip[2] << 8 | my_ip[3]) +
                 ((u32)dst[0] << 8 | dst[1]) +
                 ((u32)dst[2] << 8 | dst[3]) + 17 + (u32)(8 + len);
    wr16(seg + 6, csum(seg, 8 + len, pseudo));
    return send_ip(dst, 17, seg, 8 + len);
}

static void process_frame(const u8 *f, int len) {
    if (len < 14) return;
    u16 type = rd16(f + 12);
    if (type == 0x0806 && len >= 42) {          /* ARP */
        const u8 *a = f + 14;
        if (rd16(a) == 1 && rd16(a + 2) == 0x0800) {
            arp_learn(a + 14, a + 8);
            if (rd16(a + 6) == 1 && have_ip && ip_eq(a + 24, my_ip)) {
                u8 rep[28];
                wr16(rep, 1); wr16(rep + 2, 0x0800);
                rep[4] = 6; rep[5] = 4; wr16(rep + 6, 2);
                for (int i = 0; i < 6; i++) rep[8 + i] = my_mac[i];
                for (int i = 0; i < 4; i++) rep[14 + i] = my_ip[i];
                for (int i = 0; i < 6; i++) rep[18 + i] = a[8 + i];
                for (int i = 0; i < 4; i++) rep[24 + i] = a[14 + i];
                send_eth(a + 8, 0x0806, rep, 28);
            }
        }
        return;
    }
    if (type == 0x86DD) { process_frame6(f, len); return; }
    if (type != 0x0800 || len < 34) { fw_dropped++; return; }
    const u8 *ip = f + 14;
    int ihl = (ip[0] & 0xF) * 4;
    if ((ip[0] >> 4) != 4 || ihl < 20 || len < 14 + ihl) {
        fw_dropped++; return;
    }
    int total = rd16(ip + 2);
    if (total > len - 14) total = len - 14;
    const u8 *src = ip + 12, *dst = ip + 16;
    int to_me = have_ip && ip_eq(dst, my_ip);
    int bcast = (dst[0] == 255 && dst[1] == 255 &&
                 dst[2] == 255 && dst[3] == 255);
    if (!to_me && !bcast) { fw_dropped++; return; }  /* firewall */
    arp_learn(src, f + 6);
    const u8 *pay = ip + ihl;
    int plen = total - ihl;
    if (plen < 0) return;
    if (ip[9] == 1 && plen >= 8) {              /* ICMP */
        if (pay[0] == 0) {                      /* echo reply */
            icmp_reply_seq[pay[7]] = 1;
            fw_accepted++;
        } else {
            fw_dropped++;   /* echo request: firewall domyslny */
        }
    } else if (ip[9] == 17 && plen >= 8) {      /* UDP */
        int dport = rd16(pay + 2);
        int ulen = rd16(pay + 4) - 8;
        if (ulen > plen - 8) ulen = plen - 8;
        if (dport == 68 || dport == 5353 || dport == 123) {
            if (ulen > (int)sizeof(udp_inbox)) ulen = sizeof(udp_inbox);
            for (int i = 0; i < ulen; i++) udp_inbox[i] = pay[8 + i];
            udp_inbox_len = ulen;
            udp_inbox_port = dport;
            fw_accepted++;
        } else fw_dropped++;
    } else if (ip[9] == 6 && plen >= 20) {      /* TCP */
        tcp_process(src, pay, plen);
    } else fw_dropped++;
}

/* ---------- DHCP ---------- */
static u32 dhcp_xid = 0x41524F42u;              /* "AROB" */
static int dhcp_wait_msg(int want_type, u8 offered[4], u8 server[4]) {
    u64 t0 = drivers_net_ms();
    while (drivers_net_ms() - t0 < 3000) {
        if (!poll_once()) continue;
        if (udp_inbox_port != 68 || udp_inbox_len < 240) continue;
        const u8 *m = udp_inbox;
        if (m[0] != 2 || rd32(m + 4) != dhcp_xid) continue;
        if (rd32(m + 236) != 0x63825363u) continue;
        int type = 0;
        const u8 *opt = m + 240;
        int olen = udp_inbox_len - 240;
        u8 mask[4] = {255, 255, 255, 0}, gw[4] = {0,0,0,0},
           dns[4] = {0,0,0,0}, srv[4] = {0,0,0,0};
        for (int i = 0; i + 1 < olen && opt[i] != 255; ) {
            if (opt[i] == 0) { i++; continue; }
            int l = opt[i + 1];
            if (i + 2 + l > olen) break;
            if (opt[i] == 53 && l >= 1) type = opt[i + 2];
            else if (opt[i] == 1 && l >= 4)
                for (int b = 0; b < 4; b++) mask[b] = opt[i + 2 + b];
            else if (opt[i] == 3 && l >= 4)
                for (int b = 0; b < 4; b++) gw[b] = opt[i + 2 + b];
            else if (opt[i] == 6 && l >= 4)
                for (int b = 0; b < 4; b++) dns[b] = opt[i + 2 + b];
            else if (opt[i] == 54 && l >= 4)
                for (int b = 0; b < 4; b++) srv[b] = opt[i + 2 + b];
            i += 2 + l;
        }
        if (type != want_type) continue;
        for (int b = 0; b < 4; b++) {
            offered[b] = m[16 + b];
            server[b] = srv[b] ? srv[b] : m[20 + b];
        }
        if (want_type == 5) {                   /* ACK: zapisz config */
            for (int b = 0; b < 4; b++) {
                my_ip[b] = offered[b]; my_mask[b] = mask[b];
                my_gw[b] = gw[b]; my_dns[b] = dns[b];
            }
            if (!my_dns[0]) { my_dns[0] = 10; my_dns[1] = 0;
                               my_dns[2] = 2; my_dns[3] = 3; }
            have_ip = 1;
        }
        udp_inbox_len = 0; udp_inbox_port = 0;
        return 1;
    }
    return 0;
}

static void dhcp_send(int type, const u8 *req_ip, const u8 *server) {
    static u8 m[300];
    for (int i = 0; i < 300; i++) m[i] = 0;
    m[0] = 1; m[1] = 1; m[2] = 6;               /* BOOTREQUEST, eth */
    wr32(m + 4, dhcp_xid);
    wr16(m + 10, 0x8000);                       /* broadcast flag */
    for (int i = 0; i < 6; i++) m[28 + i] = my_mac[i];
    wr32(m + 236, 0x63825363u);
    int o = 240;
    m[o++] = 53; m[o++] = 1; m[o++] = (u8)type;
    if (req_ip) {
        m[o++] = 50; m[o++] = 4;
        for (int i = 0; i < 4; i++) m[o++] = req_ip[i];
    }
    if (server) {
        m[o++] = 54; m[o++] = 4;
        for (int i = 0; i < 4; i++) m[o++] = server[i];
    }
    m[o++] = 55; m[o++] = 4;                    /* parameter request */
    m[o++] = 1; m[o++] = 3; m[o++] = 6; m[o++] = 15;
    m[o++] = 12; m[o++] = 8;                    /* hostname */
    const char *hn = "armanios";
    for (int i = 0; i < 8; i++) m[o++] = (u8)hn[i];
    m[o++] = 255;
    u8 bcast[4] = {255, 255, 255, 255};
    u8 saved_ip[4];
    for (int i = 0; i < 4; i++) { saved_ip[i] = my_ip[i]; my_ip[i] = 0; }
    send_udp(bcast, 68, 67, m, o);
    for (int i = 0; i < 4; i++) my_ip[i] = saved_ip[i];
}
int netstack_dhcp(void) {
    if (!admin_up) { kputs("dhcp: eth0 wylaczony (net up)\n"); return 0; }
    if (!stack_init()) {
        kputs("dhcp: brak karty sieciowej/TX-RX (e1000/virtio-net)\n");
        return 0;
    }
    dhcp_xid += (u32)drivers_net_ms();
    u8 offered[4], server[4];
    for (int tries = 0; tries < 3; tries++) {
        udp_inbox_len = 0; udp_inbox_port = 0;
        dhcp_send(1, 0, 0);                     /* DISCOVER */
        if (!dhcp_wait_msg(2, offered, server)) continue;   /* OFFER */
        udp_inbox_len = 0; udp_inbox_port = 0;
        dhcp_send(3, offered, server);          /* REQUEST */
        if (dhcp_wait_msg(5, offered, server)) {            /* ACK */
            char ipb[24], gwb[24], dnsb[24];
            netstack_addr_str(ipb, 24);
            netstack_gw_str(gwb, 24);
            netstack_dns_str(dnsb, 24);
            kputs("dhcp: adres "); kputs(ipb);
            kputs(" brama "); kputs(gwb);
            kputs(" dns "); kputs(dnsb); kputs("\n");
            security_event("net: DHCP przydzielil adres IP");
            return 1;
        }
    }
    kputs("dhcp: brak odpowiedzi serwera DHCP (timeout)\n");
    return 0;
}
int netstack_set_dns(const char *ip) {
    u8 parsed[4];
    if (!parse_ip(ip, parsed)) return 0;
    for (int i = 0; i < 4; i++) my_dns[i] = parsed[i];
    return 1;
}
int netstack_ensure(void) {
    if (have_ip) return 1;
    return netstack_dhcp();
}

/* ---------- DNS ---------- */
static u16 dns_id = 0x1234;
static int dns_query(const char *name, int qtype, u8 *out_ip,
                     int out_len) {
    if (qtype == 1 && parse_ip(name, out_ip)) return 1;
    if (!netstack_ensure()) return 0;
    static u8 q[300];
    dns_id += 7;
    wr16(q, dns_id); wr16(q + 2, 0x0100);      /* RD */
    wr16(q + 4, 1); wr16(q + 6, 0); wr16(q + 8, 0); wr16(q + 10, 0);
    int o = 12;
    const char *p = name;
    while (*p) {
        const char *dot = p;
        while (*dot && *dot != '.') dot++;
        int l = (int)(dot - p);
        if (l == 0 || l > 63 || o + l + 6 > 300) return 0;
        q[o++] = (u8)l;
        for (int i = 0; i < l; i++) q[o++] = (u8)p[i];
        p = *dot ? dot + 1 : dot;
    }
    q[o++] = 0;
    wr16(q + o, (u16)qtype); wr16(q + o + 2, 1); o += 4; /* A/AAAA */
    for (int tries = 0; tries < 2; tries++) {
        udp_inbox_len = 0; udp_inbox_port = 0;
        if (!send_udp(my_dns, 5353, 53, q, o)) return 0;
        u64 t0 = drivers_net_ms();
        while (drivers_net_ms() - t0 < 2500) {
            if (!poll_once()) continue;
            if (udp_inbox_port != 5353 || udp_inbox_len < 12) continue;
            const u8 *m = udp_inbox;
            if (rd16(m) != dns_id || !(m[2] & 0x80)) continue;
            int qd = rd16(m + 4), an = rd16(m + 6);
            int pos = 12;
            for (int i = 0; i < qd && pos < udp_inbox_len; i++) {
                while (pos < udp_inbox_len && m[pos]) {
                    if ((m[pos] & 0xC0) == 0xC0) { pos++; break; }
                    pos += m[pos] + 1;
                }
                pos += 5;
            }
            for (int i = 0; i < an && pos + 12 <= udp_inbox_len; i++) {
                if ((m[pos] & 0xC0) == 0xC0) pos += 2;
                else {
                    while (pos < udp_inbox_len && m[pos]) pos += m[pos] + 1;
                    pos++;
                }
                if (pos + 10 > udp_inbox_len) break;
                int type = rd16(m + pos);
                int rdlen = rd16(m + pos + 8);
                pos += 10;
                if (type == qtype && rdlen == out_len &&
                    pos + out_len <= udp_inbox_len) {
                    for (int b = 0; b < out_len; b++)
                        out_ip[b] = m[pos + b];
                    return 1;
                }
                pos += rdlen;
            }
            return 0;
        }
    }
    /* Fallback DNS-over-TCP (RFC 7766): gdy UDP/53 jest
       filtrowane, zapytanie idzie TCP z prefiksem dlugosci. */
    if (tcp_connect(my_dns, 53)) {
        static u8 tq[302];
        wr16(tq, (u16)o);
        for (int i = 0; i < o; i++) tq[2 + i] = q[i];
        int sent = tcp_send_all(tq, o + 2);
        u64 t0 = drivers_net_ms();
        while (sent && drivers_net_ms() - t0 < 3000) {
            poll_once();
            if (*tcp_rx_len_ptr() >= 14) break;
        }
        int got = *tcp_rx_len_ptr();
        static u8 resp[1200];
        if (got > (int)sizeof(resp)) got = sizeof(resp);
        for (int i = 0; i < got; i++) resp[i] = tcp_rx_ptr()[i];
        tcp_close();
        if (got >= 14) {
            const u8 *m = resp + 2;
            int mlen = got - 2;
            if (rd16(m) == dns_id && (m[2] & 0x80)) {
                int qd = rd16(m + 4), an = rd16(m + 6);
                int pos = 12;
                for (int i = 0; i < qd && pos < mlen; i++) {
                    while (pos < mlen && m[pos]) {
                        if ((m[pos] & 0xC0) == 0xC0) { pos++; break; }
                        pos += m[pos] + 1;
                    }
                    pos += 5;
                }
                for (int i = 0; i < an && pos + 12 <= mlen; i++) {
                    if ((m[pos] & 0xC0) == 0xC0) pos += 2;
                    else {
                        while (pos < mlen && m[pos]) pos += m[pos] + 1;
                        pos++;
                    }
                    if (pos + 10 > mlen) break;
                    int type = rd16(m + pos);
                    int rdlen = rd16(m + pos + 8);
                    pos += 10;
                    if (type == qtype && rdlen == out_len &&
                        pos + out_len <= mlen) {
                        for (int b = 0; b < out_len; b++)
                            out_ip[b] = m[pos + b];
                        return 1;
                    }
                    pos += rdlen;
                }
            }
        }
    }
    return 0;
}

static int dns_resolve(const char *name, u8 ip[4]) {
    return dns_query(name, 1, ip, 4);
}
static int dns_resolve6(const char *name, u8 ip[16]) {
    return dns_query(name, 28, ip, 16);         /* AAAA */
}

/* ---------- ICMP ping ---------- */
static int cmd_ping(const char *host, int count) {
    u8 ip[4];
    if (!dns_resolve(host, ip)) {
        kputs("ping: nie moge rozwiazac "); kputs(host); kputs("\n");
        return 0;
    }
    char ipb[24]; ip_str(ipb, 24, ip);
    kputs("PING "); kputs(host); kputs(" ("); kputs(ipb);
    kputs(") 56 bajtow danych\n");
    int got = 0;
    for (int seq = 1; seq <= count; seq++) {
        u8 pkt[64];
        pkt[0] = 8; pkt[1] = 0; wr16(pkt + 2, 0);
        wr16(pkt + 4, 0x4152); wr16(pkt + 6, (u16)seq);
        for (int i = 8; i < 64; i++) pkt[i] = (u8)i;
        wr16(pkt + 2, csum(pkt, 64, 0));
        icmp_reply_seq[seq & 0xFF] = 0;
        u64 t0 = drivers_net_ms();
        if (!send_ip(ip, 1, pkt, 64)) {
            kputs("ping: brak trasy/ARP do "); kputs(ipb); kputs("\n");
            break;
        }
        int ok = 0;
        while (drivers_net_ms() - t0 < 2000) {
            poll_once();
            if (icmp_reply_seq[seq & 0xFF]) { ok = 1; break; }
        }
        if (ok) {
            got++;
            kputs("64 bajty z "); kputs(ipb);
            kputs(": icmp_seq="); kputnum((u64)seq);
            kputs(" czas="); kputnum(drivers_net_ms() - t0);
            kputs(" ms\n");
        } else {
            kputs("ping: timeout icmp_seq="); kputnum((u64)seq);
            kputs("\n");
        }
    }
    kputs("--- "); kputs(host); kputs(" ping: wyslano ");
    kputnum((u64)count); kputs(", odebrano "); kputnum((u64)got);
    kputs(" ---\n");
    return got > 0;
}

/* ---------- TCP (klient, jedno polaczenie) ---------- */
#define TCP_RX_MAX 32768
static u8 tcp_rx[TCP_RX_MAX];
static int tcp_rx_len, tcp_rx_pos;
static unsigned char *tcp_rx_ptr(void) { return tcp_rx; }
static int *tcp_rx_len_ptr(void) { return &tcp_rx_len; }
static u32 tcp_snd_una, tcp_snd_nxt, tcp_rcv_nxt;
static u16 tcp_lport, tcp_rport;
static u8 tcp_rip[4];
static int tcp_state;   /* 0 zamkniete 1 SYN_SENT 2 ESTABLISHED 3 FIN */
static int tcp_got_fin, tcp_got_rst;
static u16 tcp_port_counter = 40000;

static int tcp_send_seg(u8 flags, const u8 *data, int len) {
    static u8 seg[1500];
    if (len + 20 > (int)sizeof(seg)) return 0;
    wr16(seg, tcp_lport); wr16(seg + 2, tcp_rport);
    wr32(seg + 4, tcp_snd_nxt);
    wr32(seg + 8, tcp_rcv_nxt);
    seg[12] = 5 << 4; seg[13] = flags;
    wr16(seg + 14, 8192); wr16(seg + 16, 0); wr16(seg + 18, 0);
    for (int i = 0; i < len; i++) seg[20 + i] = data[i];
    u32 pseudo = ((u32)my_ip[0] << 8 | my_ip[1]) +
                 ((u32)my_ip[2] << 8 | my_ip[3]) +
                 ((u32)tcp_rip[0] << 8 | tcp_rip[1]) +
                 ((u32)tcp_rip[2] << 8 | tcp_rip[3]) + 6 +
                 (u32)(20 + len);
    wr16(seg + 16, csum(seg, 20 + len, pseudo));
    return send_ip(tcp_rip, 6, seg, 20 + len);
}
static void tcp_process(const u8 *src_ip, const u8 *seg, int len) {
    if (tcp_state == 0 || !ip_eq(src_ip, tcp_rip) ||
        rd16(seg) != tcp_rport || rd16(seg + 2) != tcp_lport) {
        fw_dropped++;                   /* firewall: nie nasze */
        return;
    }
    fw_accepted++;
    u32 seq = rd32(seg + 4), ack = rd32(seg + 8);
    int hlen = (seg[12] >> 4) * 4;
    u8 flags = seg[13];
    if (hlen < 20 || hlen > len) return;
    if (flags & 0x04) { tcp_got_rst = 1; tcp_state = 0; return; }
    if (flags & 0x10) {                 /* ACK */
        if ((int)(ack - tcp_snd_una) > 0 &&
            (int)(ack - tcp_snd_nxt) <= 0)
            tcp_snd_una = ack;
    }
    if (tcp_state == 1 && (flags & 0x12) == 0x12) {  /* SYN+ACK */
        tcp_rcv_nxt = seq + 1;
        tcp_snd_nxt = tcp_snd_una = ack;
        tcp_state = 2;
        tcp_send_seg(0x10, 0, 0);
        return;
    }
    if (tcp_state >= 2) {
        int dlen = len - hlen;
        if (dlen > 0 && seq == tcp_rcv_nxt) {
            int room = TCP_RX_MAX - tcp_rx_len;
            int take = dlen < room ? dlen : room;
            for (int i = 0; i < take; i++)
                tcp_rx[tcp_rx_len + i] = seg[hlen + i];
            tcp_rx_len += take;
            tcp_rcv_nxt += (u32)dlen;
            tcp_send_seg(0x10, 0, 0);
        } else if (dlen > 0) {
            tcp_send_seg(0x10, 0, 0);   /* dup ACK */
        }
        if (flags & 0x01) {             /* FIN */
            if (seq + (u32)dlen == tcp_rcv_nxt) tcp_rcv_nxt++;
            tcp_got_fin = 1;
            tcp_send_seg(0x10, 0, 0);
        }
    }
}
static int tcp_connect(const u8 ip[4], u16 port) {
    for (int i = 0; i < 4; i++) tcp_rip[i] = ip[i];
    tcp_rport = port;
    tcp_lport = tcp_port_counter++;
    tcp_rx_len = 0; tcp_rx_pos = 0; tcp_got_fin = 0; tcp_got_rst = 0;
    tcp_snd_nxt = 0x41524F00u + (u32)drivers_net_ms();
    tcp_snd_una = tcp_snd_nxt;
    tcp_rcv_nxt = 0;
    tcp_state = 1;
    for (int tries = 0; tries < 3 && tcp_state == 1; tries++) {
        tcp_snd_nxt = tcp_snd_una;
        if (!tcp_send_seg(0x02, 0, 0)) { tcp_state = 0; return 0; }
        tcp_snd_nxt = tcp_snd_una + 1;
        u64 t0 = drivers_net_ms();
        while (tcp_state == 1 && !tcp_got_rst &&
               drivers_net_ms() - t0 < 2500)
            poll_once();
    }
    if (tcp_state != 2) { tcp_state = 0; return 0; }
    char ipb[24]; ip_str(ipb, 24, ip);
    char ev[96]; scpy(ev, "net: TCP polaczenie do ", 96);
    scat(ev, ipb, 96); scat(ev, ":", 96);
    char nb[12]; num_str(nb, port); scat(ev, nb, 96);
    security_event(ev);
    return 1;
}
static int tcp_send_all(const u8 *data, int len) {
    int sent = 0;
    while (sent < len && tcp_state == 2 && !tcp_got_rst) {
        int chunk = len - sent > 1024 ? 1024 : len - sent;
        u32 before = tcp_snd_nxt;
        if (!tcp_send_seg(0x18, data + sent, chunk)) return 0;
        tcp_snd_nxt += (u32)chunk;
        u64 t0 = drivers_net_ms();
        while (tcp_snd_una < tcp_snd_nxt &&
               drivers_net_ms() - t0 < 2500)
            poll_once();
        if (tcp_snd_una < tcp_snd_nxt) {
            /* retransmisja raz */
            tcp_snd_nxt = before;
            if (!tcp_send_seg(0x18, data + sent, chunk)) return 0;
            tcp_snd_nxt += (u32)chunk;
            t0 = drivers_net_ms();
            while (tcp_snd_una < tcp_snd_nxt &&
                   drivers_net_ms() - t0 < 2500)
                poll_once();
            if (tcp_snd_una < tcp_snd_nxt) return 0;
        }
        sent += chunk;
    }
    return sent == len;
}
static void tcp_close(void) {
    if (tcp_state == 2) {
        tcp_send_seg(0x11, 0, 0);       /* FIN+ACK */
        tcp_snd_nxt++;
        u64 t0 = drivers_net_ms();
        while (!tcp_got_fin && drivers_net_ms() - t0 < 800)
            poll_once();
    }
    tcp_state = 0;
}

/* ---------- strumien TCP (API dla TLS/tornet) ---------- */
static void seed_tls_entropy(void) {
    u8 seed[24];
    u64 ms = drivers_net_ms();
    for (int i = 0; i < 8; i++) seed[i] = (u8)(ms >> (8 * i));
    for (int i = 0; i < 6; i++) seed[8 + i] = my_mac[i];
    for (int i = 0; i < 4; i++) seed[14 + i] = my_ip[i];
    unsigned long long rx, tx;
    drivers_net_stats(&rx, &tx);
    for (int i = 0; i < 6; i++) seed[18 + i] = (u8)(rx >> (8 * i));
    tls_seed_entropy(seed, 24);
}
int netstack_tcp_open(const char *host, int port) {
    u8 ip[4];
    if (!dns_resolve(host, ip)) return 0;
    seed_tls_entropy();
    return tcp_connect(ip, (u16)port);
}
int netstack_tcp_send(const u8 *data, int len) {
    return tcp_send_all(data, len);
}
int netstack_tcp_recv(u8 *data, int max, int timeout_ms) {
    u64 t0 = drivers_net_ms();
    for (;;) {
        int avail = tcp_rx_len - tcp_rx_pos;
        if (avail > 0) {
            int take = avail < max ? avail : max;
            for (int i = 0; i < take; i++)
                data[i] = tcp_rx[tcp_rx_pos + i];
            tcp_rx_pos += take;
            if (tcp_rx_pos == tcp_rx_len) {
                tcp_rx_pos = 0; tcp_rx_len = 0;
            } else if (tcp_rx_pos > TCP_RX_MAX / 2) {
                int rest = tcp_rx_len - tcp_rx_pos;
                for (int i = 0; i < rest; i++)
                    tcp_rx[i] = tcp_rx[tcp_rx_pos + i];
                tcp_rx_len = rest; tcp_rx_pos = 0;
            }
            return take;
        }
        if (tcp_got_fin || tcp_got_rst || tcp_state == 0) return 0;
        if (drivers_net_ms() - t0 >= (u64)timeout_ms) return 0;
        poll_once();
    }
}
void netstack_tcp_close(void) { tcp_close(); }
static int io_send_cb(void *ctx, const u8 *data, int len) {
    (void)ctx; return netstack_tcp_send(data, len);
}
static int io_recv_cb(void *ctx, u8 *data, int max, int timeout_ms) {
    (void)ctx; return netstack_tcp_recv(data, max, timeout_ms);
}

/* ---------- HTTP ---------- */
int netstack_https_get(const char *url, char *out, int max,
                       int *status);
static int netstack_http_request_depth(const char *url,
                                       const char *method,
                                       const char *body,
                                       const char *auth_header,
                                       char *out, int max,
                                       int *status, int depth) {
    if (status) *status = 0;
    if (!starts(url, "http://")) return -1;
    const char *p = url + 7;
    char host[64]; int hi = 0;
    while (*p && *p != '/' && *p != ':' && hi < 63) host[hi++] = *p++;
    host[hi] = 0;
    int port = 80;
    if (*p == ':') {
        p++; port = 0;
        while (*p >= '0' && *p <= '9') port = port * 10 + (*p++ - '0');
        if (!port) port = 80;
    }
    const char *path = *p ? p : "/";
    u8 ip[4];
    if (!dns_resolve(host, ip)) return -1;
    if (!tcp_connect(ip, (u16)port)) return -1;
    static char req[4096];
    req[0] = 0;
    scat(req, method, 4096); scat(req, " ", 4096);
    scat(req, path, 4096);
    scat(req, " HTTP/1.0\r\nHost: ", 4096); scat(req, host, 4096);
    scat(req, "\r\nUser-Agent: ArmaniOS-ROBIN/" KERNEL_VERSION
              "\r\nAccept-Encoding: gzip\r\nConnection: close\r\n", 4096);
    if (auth_header && auth_header[0]) {
        scat(req, auth_header, 4096); scat(req, "\r\n", 4096);
    }
    if (body) {
        char nb[16]; int v = slen(body), tn = 0;
        char rev[16]; int rn = 0;
        if (!v) rev[rn++] = '0';
        while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
        while (rn) nb[tn++] = rev[--rn];
        nb[tn] = 0;
        scat(req, "Content-Type: application/json\r\n"
                  "Content-Length: ", 4096);
        scat(req, nb, 4096); scat(req, "\r\n", 4096);
    }
    scat(req, "\r\n", 4096);
    if (body) scat(req, body, 4096);
    if (!tcp_send_all((const u8 *)req, slen(req))) {
        tcp_close(); return -1;
    }
    u64 t0 = drivers_net_ms();
    int last_len = 0;
    while (!tcp_got_fin && !tcp_got_rst &&
           drivers_net_ms() - t0 < 6000) {
        if (!poll_once() && tcp_rx_len > 0 &&
            drivers_net_ms() - t0 > 2500 &&
            tcp_rx_len == last_len)
            break;
        if (tcp_rx_len != last_len) {
            last_len = tcp_rx_len;
            t0 = drivers_net_ms();
        }
    }
    tcp_close();
    if (tcp_rx_len <= 0) return -1;
    /* status z linii "HTTP/1.x NNN" */
    if (status && tcp_rx_len > 12 && starts((const char *)tcp_rx, "HTTP/")) {
        int s = 0;
        for (int i = 9; i < 12 && tcp_rx[i] >= '0' && tcp_rx[i] <= '9'; i++)
            s = s * 10 + (tcp_rx[i] - '0');
        *status = s;
    }
    /* Przekierowania HTTP (np. http.kali.org -> mirror):
       GET podazamy za Location, max 3 skoki, tez na HTTPS. */
    if (status && depth < 3 && method[0] == 'G' &&
        (*status == 301 || *status == 302 || *status == 303 ||
         *status == 307 || *status == 308)) {
        static char loc[256];
        loc[0] = 0;
        for (int i = 0; i + 9 < tcp_rx_len; i++) {
            const char *h = (const char *)tcp_rx + i;
            if ((i == 0 || h[-1] == '\n') &&
                (starts(h, "Location:") || starts(h, "location:"))) {
                const char *v = h + 9;
                while (*v == ' ') v++;
                int o = 0;
                while (v[o] && v[o] != '\r' && v[o] != '\n' &&
                       o < 255) {
                    loc[o] = v[o]; o++;
                }
                loc[o] = 0;
                break;
            }
        }
        if (starts(loc, "https://"))
            return netstack_https_get(loc, out, max, status);
        if (starts(loc, "http://"))
            return netstack_http_request_depth(loc, method, body,
                                               auth_header, out, max,
                                               status, depth + 1);
    }
    int body_off = 0;
    for (int i = 0; i + 3 < tcp_rx_len; i++)
        if (tcp_rx[i] == '\r' && tcp_rx[i + 1] == '\n' &&
            tcp_rx[i + 2] == '\r' && tcp_rx[i + 3] == '\n') {
            body_off = i + 4; break;
        }
    int blen = tcp_rx_len - body_off;
    /* chunked + gzip (Content-Encoding) jak w HTTPS */
    int chunked = 0, gz = 0;
    for (int i = 0; i + 7 < body_off; i++) {
        const char *words[2] = { "chunked", "gzip" };
        for (int k = 0; k < 2; k++) {
            int ok = 1;
            for (int j = 0; words[k][j]; j++) {
                char c = (char)tcp_rx[i + j];
                if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                if (c != words[k][j]) ok = 0;
            }
            if (ok && k == 0) chunked = 1;
            if (ok && k == 1) gz = 1;
        }
    }
    if (blen >= max) blen = max - 1;
    for (int i = 0; i < blen; i++) out[i] = (char)tcp_rx[body_off + i];
    out[blen] = 0;
    if (chunked) {
        int r = 0, w = 0;
        while (r < blen) {
            int size = 0, digits = 0;
            while (r < blen && out[r] != '\r' && out[r] != '\n') {
                char c = out[r++]; int v = -1;
                if (c >= '0' && c <= '9') v = c - '0';
                else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                else if (c == ';') {
                    while (r < blen && out[r] != '\r' &&
                           out[r] != '\n') r++;
                    break;
                }
                if (v >= 0) { size = size * 16 + v; digits++; }
            }
            while (r < blen && (out[r] == '\r' || out[r] == '\n')) r++;
            if (!digits || !size) break;
            if (size > blen - r) size = blen - r;
            for (int i = 0; i < size; i++) out[w++] = out[r++];
            while (r < blen && (out[r] == '\r' || out[r] == '\n')) r++;
        }
        blen = w; out[blen] = 0;
    }
    if (gz && blen > 18) {
        static unsigned char plain[32768];
        int pn = lib_gzip_decompress((const unsigned char *)out,
                                     blen, plain,
                                     (int)sizeof(plain));
        if (pn >= 0) {
            if (pn >= max) pn = max - 1;
            for (int i = 0; i < pn; i++) out[i] = (char)plain[i];
            blen = pn; out[blen] = 0;
        }
    }
    char ev[96]; scpy(ev, "net: HTTP ", 96); scat(ev, method, 96);
    scat(ev, " ", 96); scat(ev, host, 96);
    security_event(ev);
    return blen;
}

int netstack_http_get(const char *url, char *out, int max, int *status) {
    return netstack_http_request_depth(url, "GET", 0, 0, out, max,
                                       status, 0);
}
int netstack_http_post(const char *url, const char *body,
                       const char *auth_header,
                       char *out, int max, int *status) {
    return netstack_http_request_depth(url, "POST", body, auth_header,
                                       out, max, status, 0);
}

/* ---------- HTTPS (TLS 1.3, tls.c) ---------- */
static int netstack_https_request(const char *url, const char *method,
                                  const char *body,
                                  const char *auth_header,
                                  char *out, int max, int *status) {
    if (status) *status = 0;
    if (!starts(url, "https://")) return -1;
    const char *p = url + 8;
    char host[96]; int hi = 0;
    while (*p && *p != '/' && *p != ':' && hi < 95) host[hi++] = *p++;
    host[hi] = 0;
    int port = 443;
    if (*p == ':') {
        p++; port = 0;
        while (*p >= '0' && *p <= '9') port = port * 10 + (*p++ - '0');
        if (!port) port = 443;
    }
    const char *path = *p ? p : "/";
    if (tornet_is_onion(host) == 1) {
        kputs("https: adres .onion wymaga transportu Tor "
              "(tornet curl / brave w trybie tor)\n");
        return -1;
    }
    if (!netstack_tcp_open(host, port)) return -1;
    struct tls_io io;
    io.ctx = 0; io.send = io_send_cb; io.recv = io_recv_cb;
    int n = method[0] == 'P'
        ? tls_https_post(&io, host, port, path, body, auth_header,
                         out, max, status, 0)
        : tls_https_get_auth(&io, host, port, path, auth_header,
                             out, max, status, 0);
    netstack_tcp_close();
    return n;
}
int netstack_https_get(const char *url, char *out, int max,
                       int *status) {
    return netstack_https_request(url, "GET", 0, 0, out, max, status);
}
int netstack_https_get_auth(const char *url, char *out, int max,
                            const char *auth_header, int *status) {
    return netstack_https_request(url, "GET", 0, auth_header,
                                  out, max, status);
}
int netstack_https_post(const char *url, const char *body,
                        const char *auth_header,
                        char *out, int max, int *status) {
    return netstack_https_request(url, "POST", body, auth_header,
                                  out, max, status);
}

/* ---------- NTP ---------- */
unsigned netstack_ntp(const char *server) {
    u8 ip[4];
    if (!dns_resolve(server, ip)) return 0;
    u8 pkt[48];
    for (int i = 0; i < 48; i++) pkt[i] = 0;
    pkt[0] = 0x1B;                      /* LI=0, VN=3, mode=3 */
    udp_inbox_len = 0; udp_inbox_port = 0;
    if (!send_udp(ip, 123, 123, pkt, 48)) return 0;
    u64 t0 = drivers_net_ms();
    while (drivers_net_ms() - t0 < 3000) {
        if (!poll_once()) continue;
        if (udp_inbox_port == 123 && udp_inbox_len >= 48) {
            u32 secs = rd32(udp_inbox + 40);    /* transmit timestamp */
            if (secs > 2208988800u) return secs - 2208988800u;
            return 0;
        }
    }
    return 0;
}

/* ---------- IPv6: link-local, SLAAC, NDP, ICMPv6 ---------- */
static u8 my_ip6_ll[16];        /* fe80::/64 z EUI-64 (MAC) */
static u8 my_ip6_global[16];    /* SLAAC z RA albo statyczny */
static int have_ip6_global, ip6_prefix_len = 64;
static u8 my_gw6[16];
static int have_gw6, ra_received;
static u8 dns6_addr[16];
static int have_dns6;
static u8 icmp6_reply_seq[256];

static int ip6_eq(const u8 a[16], const u8 b[16]) {
    for (int i = 0; i < 16; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static int ip6_is_zero(const u8 a[16]) {
    for (int i = 0; i < 16; i++) if (a[i]) return 0;
    return 1;
}
static void ip6_str(char *dst, int max, const u8 ip[16]) {
    /* kompresja najdluzszego ciagu zerowych grup (::) */
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8; ) {
        if (ip[2*i] == 0 && ip[2*i+1] == 0) {
            int j = i;
            while (j < 8 && ip[2*j] == 0 && ip[2*j+1] == 0) j++;
            if (j - i > best_len) { best_len = j - i; best_start = i; }
            i = j;
        } else i++;
    }
    if (best_len < 2) best_start = -1;
    dst[0] = 0;
    const char *hex = "0123456789abcdef";
    for (int i = 0; i < 8; ) {
        if (i == best_start) {
            scat(dst, "::", max);
            i += best_len;
            if (i >= 8) break;
            continue;
        }
        if (dst[0] && dst[slen(dst) - 1] != ':') scat(dst, ":", max);
        unsigned v = ((unsigned)ip[2*i] << 8) | ip[2*i+1];
        char grp[8]; int gi = 0;
        if (!v) grp[gi++] = '0';
        else {
            char tmp[8]; int tn = 0;
            while (v) { tmp[tn++] = hex[v & 15]; v >>= 4; }
            while (tn) grp[gi++] = tmp[--tn];
        }
        grp[gi] = 0;
        scat(dst, grp, max);
        i++;
    }
    if (!dst[0]) scpy(dst, "::", max);
}
static int parse_ip6(const char *s, u8 ip[16]) {
    for (int i = 0; i < 16; i++) ip[i] = 0;
    int groups[8]; int ng = 0, double_colon = -1;
    const char *p = s;
    if (p[0] == ':' && p[1] == ':') { double_colon = 0; p += 2; }
    else if (p[0] == ':') return 0;
    while (*p) {
        if (ng >= 8) return 0;
        unsigned v = 0; int digits = 0;
        while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
               (*p >= 'A' && *p <= 'F')) {
            int d = *p <= '9' ? *p - '0'
                    : (*p <= 'F' ? *p - 'A' + 10 : *p - 'a' + 10);
            v = v * 16 + (unsigned)d;
            if (v > 0xFFFF) return 0;
            p++; digits++;
        }
        if (!digits) return 0;
        groups[ng++] = (int)v;
        if (*p == ':') {
            if (p[1] == ':') {
                if (double_colon >= 0) return 0;
                double_colon = ng;
                p += 2;
                if (!*p) break;
            } else p++;
            if (!*p) return 0;
        } else if (*p) return 0;
    }
    if (double_colon < 0 && ng != 8) return 0;
    if (double_colon >= 0 && ng > 7) return 0;
    int zeros = 8 - ng;
    int out = 0;
    for (int i = 0; i < ng; i++) {
        if (i == double_colon)
            for (int z = 0; z < zeros; z++) {
                ip[2*out] = 0; ip[2*out+1] = 0; out++;
            }
        ip[2*out] = (u8)(groups[i] >> 8);
        ip[2*out+1] = (u8)groups[i];
        out++;
    }
    if (double_colon == ng)
        for (int z = 0; z < zeros; z++) {
            ip[2*out] = 0; ip[2*out+1] = 0; out++;
        }
    return out == 8;
}
static void ip6_iid(u8 iid[8]) {        /* EUI-64 z MAC */
    iid[0] = (u8)(my_mac[0] ^ 0x02); iid[1] = my_mac[1];
    iid[2] = my_mac[2]; iid[3] = 0xFF; iid[4] = 0xFE;
    iid[5] = my_mac[3]; iid[6] = my_mac[4]; iid[7] = my_mac[5];
}
static int ip6_is_mine(const u8 ip[16]) {
    if (ip6_eq(ip, my_ip6_ll)) return 1;
    if (have_ip6_global && ip6_eq(ip, my_ip6_global)) return 1;
    return 0;
}
static void ip6_solicited(const u8 ip[16], u8 out[16]) {
    for (int i = 0; i < 16; i++) out[i] = 0;
    out[0] = 0xFF; out[1] = 0x02; out[11] = 0x01; out[12] = 0xFF;
    out[13] = ip[13]; out[14] = ip[14]; out[15] = ip[15];
}
static void ip6_mcast_mac(const u8 ip[16], u8 mac[6]) {
    mac[0] = 0x33; mac[1] = 0x33;
    mac[2] = ip[12]; mac[3] = ip[13]; mac[4] = ip[14]; mac[5] = ip[15];
}

/* cache NDP (odpowiednik ARP dla IPv6) */
struct nd_entry { u8 ip[16]; u8 mac[6]; int valid; };
static struct nd_entry nd_cache[8];
static void nd_learn(const u8 ip[16], const u8 mac[6]) {
    if (ip6_is_zero(ip)) return;
    for (int i = 0; i < 8; i++)
        if (nd_cache[i].valid && ip6_eq(nd_cache[i].ip, ip)) {
            for (int b = 0; b < 6; b++) nd_cache[i].mac[b] = mac[b];
            return;
        }
    for (int i = 0; i < 8; i++)
        if (!nd_cache[i].valid) {
            nd_cache[i].valid = 1;
            for (int b = 0; b < 16; b++) nd_cache[i].ip[b] = ip[b];
            for (int b = 0; b < 6; b++) nd_cache[i].mac[b] = mac[b];
            return;
        }
}
static int nd_lookup(const u8 ip[16], u8 mac[6]) {
    for (int i = 0; i < 8; i++)
        if (nd_cache[i].valid && ip6_eq(nd_cache[i].ip, ip)) {
            for (int b = 0; b < 6; b++) mac[b] = nd_cache[i].mac[b];
            return 1;
        }
    return 0;
}
static u16 csum6(const u8 src[16], const u8 dst[16], u8 next_header,
                 const u8 *data, int len) {
    u32 sum = 0;
    for (int i = 0; i < 16; i += 2) {
        sum += (u32)((src[i] << 8) | src[i+1]);
        sum += (u32)((dst[i] << 8) | dst[i+1]);
    }
    sum += (u32)len + next_header;
    /* csum() doklada dane i neguje; pseudo-naglowek jako suma
       poczatkowa wymaga zlozenia - robimy to recznie: */
    const u8 *p = data;
    int l = len;
    while (l > 1) { sum += rd16(p); p += 2; l -= 2; }
    if (l) sum += (u32)p[0] << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (u16)~sum;
}
static int send_ip6_raw(const u8 src[16], const u8 dst[16],
                        u8 next_header, const u8 *payload, int len,
                        const u8 dst_mac[6], int hop_limit) {
    static u8 pkt[1600];
    if (len + 40 > (int)sizeof(pkt)) return 0;
    pkt[0] = 0x60; pkt[1] = 0; pkt[2] = 0; pkt[3] = 0;
    wr16(pkt + 4, (u16)len);
    pkt[6] = next_header;
    pkt[7] = (u8)hop_limit;
    for (int i = 0; i < 16; i++) { pkt[8+i] = src[i]; pkt[24+i] = dst[i]; }
    for (int i = 0; i < len; i++) pkt[40 + i] = payload[i];
    return send_eth(dst_mac, 0x86DD, pkt, 40 + len);
}
static int nd_resolve(const u8 ip[16], u8 mac[6]);
static int send_ip6(const u8 dst[16], u8 next_header,
                    const u8 *payload, int len) {
    u8 mac[6];
    const u8 *src = my_ip6_ll;
    if (dst[0] == 0xFF) {                       /* multicast */
        ip6_mcast_mac(dst, mac);
    } else {
        int on_link = (dst[0] == 0xFE && (dst[1] & 0xC0) == 0x80);
        if (!on_link && have_ip6_global) {
            on_link = 1;
            int bytes = ip6_prefix_len / 8;
            for (int i = 0; i < bytes && i < 16; i++)
                if (dst[i] != my_ip6_global[i]) on_link = 0;
            if (on_link) src = my_ip6_global;
        }
        const u8 *next_hop = dst;
        if (!on_link) {
            if (!have_gw6) return 0;
            next_hop = my_gw6;
            if (have_ip6_global) src = my_ip6_global;
        }
        if (!nd_resolve(next_hop, mac)) return 0;
    }
    /* ICMPv6: suma kontrolna z pseudo-naglowkiem */
    static u8 buf[1500];
    if (len > (int)sizeof(buf)) return 0;
    for (int i = 0; i < len; i++) buf[i] = payload[i];
    if (next_header == 58 && len >= 4) {
        buf[2] = 0; buf[3] = 0;
        wr16(buf + 2, csum6(src, dst, 58, buf, len));
    }
    int hop = (next_header == 58 && len >= 1 &&
               buf[0] >= 133 && buf[0] <= 136) ? 255 : 64;
    return send_ip6_raw(src, dst, next_header, buf, len, mac, hop);
}
static void nd_send_ns(const u8 target[16], const u8 dst[16],
                       const u8 src[16]) {
    u8 msg[32];
    for (int i = 0; i < 32; i++) msg[i] = 0;
    msg[0] = 135;                               /* Neighbor Solicitation */
    for (int i = 0; i < 16; i++) msg[8 + i] = target[i];
    msg[24] = 1; msg[25] = 1;                   /* source link-layer */
    for (int i = 0; i < 6; i++) msg[26 + i] = my_mac[i];
    u8 mac[6];
    if (dst[0] == 0xFF) ip6_mcast_mac(dst, mac);
    else if (!nd_lookup(dst, mac)) ip6_mcast_mac(dst, mac);
    wr16(msg + 2, csum6(src, dst, 58, msg, 32));
    send_ip6_raw(src, dst, 58, msg, 32, mac, 255);
}
static int nd_resolve(const u8 ip[16], u8 mac[6]) {
    if (nd_lookup(ip, mac)) return 1;
    u8 sol[16];
    ip6_solicited(ip, sol);
    for (int tries = 0; tries < 3; tries++) {
        nd_send_ns(ip, sol, my_ip6_ll);
        u64 t0 = drivers_net_ms();
        while (drivers_net_ms() - t0 < 700) {
            poll_once();
            if (nd_lookup(ip, mac)) return 1;
        }
    }
    return 0;
}
static void ipv6_send_rs(void) {
    /* Router Solicitation do ff02::2 (wszystkie routery) */
    u8 msg[16];
    for (int i = 0; i < 16; i++) msg[i] = 0;
    msg[0] = 133;
    msg[8] = 1; msg[9] = 1;
    for (int i = 0; i < 6; i++) msg[10 + i] = my_mac[i];
    u8 dst[16];
    for (int i = 0; i < 16; i++) dst[i] = 0;
    dst[0] = 0xFF; dst[1] = 0x02; dst[15] = 2;
    u8 mac[6]; ip6_mcast_mac(dst, mac);
    wr16(msg + 2, csum6(my_ip6_ll, dst, 58, msg, 16));
    send_ip6_raw(my_ip6_ll, dst, 58, msg, 16, mac, 255);
}
static void ipv6_init(void) {
    for (int i = 0; i < 16; i++) my_ip6_ll[i] = 0;
    my_ip6_ll[0] = 0xFE; my_ip6_ll[1] = 0x80;
    ip6_iid(my_ip6_ll + 8);
    /* DAD: NS z adresu :: o nasz link-local (wykrycie duplikatu) */
    u8 zero[16], sol[16];
    for (int i = 0; i < 16; i++) zero[i] = 0;
    ip6_solicited(my_ip6_ll, sol);
    nd_send_ns(my_ip6_ll, sol, zero);
    ipv6_send_rs();
}
static void process_frame6(const u8 *f, int len) {
    if (len < 14 + 40) { fw_dropped++; return; }
    const u8 *ip = f + 14;
    if ((ip[0] >> 4) != 6) { fw_dropped++; return; }
    int plen = rd16(ip + 4);
    if (plen > len - 54) plen = len - 54;
    const u8 *src = ip + 8, *dst = ip + 24;
    const u8 *pay = ip + 40;
    int to_me = ip6_is_mine(dst);
    int mcast = dst[0] == 0xFF;
    if (!to_me && !mcast) { fw_dropped++; return; }  /* firewall */
    if (ip[6] != 58 || plen < 4) { fw_dropped++; return; }
    int type = pay[0];
    if (type == 129 && plen >= 8) {             /* echo reply */
        icmp6_reply_seq[pay[7]] = 1;
        fw_accepted++;
        return;
    }
    if (type == 128 && plen >= 8 && to_me) {    /* echo request */
        static u8 rep[1500];
        int rl = plen > 1500 ? 1500 : plen;
        for (int i = 0; i < rl; i++) rep[i] = pay[i];
        rep[0] = 129;
        send_ip6(src, 58, rep, rl);
        fw_accepted++;
        return;
    }
    /* NDP/RA tylko z hop limit 255 (RFC 4861) */
    if (ip[7] != 255) { fw_dropped++; return; }
    if (type == 134 && plen >= 16) {            /* Router Advertisement */
        nd_learn(src, f + 6);
        for (int i = 0; i < 16; i++) my_gw6[i] = src[i];
        have_gw6 = 1;
        ra_received = 1;
        fw_accepted++;
        int off = 16;
        while (off + 2 <= plen) {
            int otype = pay[off];
            int olen = pay[off + 1] * 8;
            if (olen < 8 || off + olen > plen) break;
            if (otype == 3 && olen >= 32) {     /* prefix info */
                int plen_bits = pay[off + 2];
                int flags = pay[off + 3];
                u32 valid = rd32(pay + off + 4);
                if ((flags & 0x40) && plen_bits == 64 && valid > 0) {
                    /* SLAAC: prefiks + EUI-64 */
                    for (int i = 0; i < 8; i++)
                        my_ip6_global[i] = pay[off + 16 + i];
                    ip6_iid(my_ip6_global + 8);
                    have_ip6_global = 1;
                    ip6_prefix_len = 64;
                    char ab[48], gb[48];
                    ip6_str(ab, 48, my_ip6_global);
                    ip6_str(gb, 48, my_gw6);
                    kputs("ipv6: SLAAC adres "); kputs(ab);
                    kputs("/64, router "); kputs(gb); kputs("\n");
                    security_event("net: IPv6 SLAAC z RA");
                }
            } else if (otype == 25 && olen >= 24) {  /* RDNSS */
                for (int i = 0; i < 16; i++)
                    dns6_addr[i] = pay[off + 8 + i];
                have_dns6 = 1;
            }
            off += olen;
        }
        return;
    }
    if (type == 135 && plen >= 24) {            /* Neighbor Solicitation */
        const u8 *target = pay + 8;
        if (!ip6_is_zero(src)) nd_learn(src, f + 6);
        if (ip6_is_mine(target)) {
            u8 na[32];
            for (int i = 0; i < 32; i++) na[i] = 0;
            na[0] = 136;                        /* Neighbor Advertisement */
            na[4] = 0x60;                       /* Solicited + Override */
            for (int i = 0; i < 16; i++) na[8 + i] = target[i];
            na[24] = 2; na[25] = 1;             /* target link-layer */
            for (int i = 0; i < 6; i++) na[26 + i] = my_mac[i];
            u8 dst6[16];
            const u8 *reply_dst = src;
            if (ip6_is_zero(src)) {             /* DAD: do ff02::1 */
                for (int i = 0; i < 16; i++) dst6[i] = 0;
                dst6[0] = 0xFF; dst6[1] = 0x02; dst6[15] = 1;
                reply_dst = dst6;
            }
            u8 mac[6];
            for (int i = 0; i < 6; i++) mac[i] = f[6 + i];
            if (reply_dst[0] == 0xFF) ip6_mcast_mac(reply_dst, mac);
            wr16(na + 2, csum6(target, reply_dst, 58, na, 32));
            send_ip6_raw(target, reply_dst, 58, na, 32, mac, 255);
            fw_accepted++;
        }
        return;
    }
    if (type == 136 && plen >= 24) {            /* Neighbor Advertisement */
        const u8 *target = pay + 8;
        const u8 *mac = f + 6;
        if (plen >= 32 && pay[24] == 2) mac = pay + 26;
        nd_learn(target, mac);
        fw_accepted++;
        return;
    }
    fw_dropped++;
}
void netstack_ip6_ll_str(char *dst, int max) {
    if (!stack_ready) { scpy(dst, "brak karty", max); return; }
    ip6_str(dst, max, my_ip6_ll);
}
void netstack_ip6_global_str(char *dst, int max) {
    if (!have_ip6_global) {
        scpy(dst, "brak (brak RA/SLAAC)", max);
        return;
    }
    ip6_str(dst, max, my_ip6_global);
    scat(dst, "/64", max);
}
static int dns_resolve6(const char *name, u8 ip[16]);
static int cmd_ping6(const char *host, int count) {
    if (!stack_init()) {
        kputs("ping6: brak karty sieciowej\n");
        return 0;
    }
    u8 ip[16];
    if (!parse_ip6(host, ip) && !dns_resolve6(host, ip)) {
        kputs("ping6: nie moge rozwiazac "); kputs(host);
        kputs(" (adres IPv6 albo AAAA)\n");
        return 0;
    }
    char ipb[48]; ip6_str(ipb, 48, ip);
    kputs("PING6 "); kputs(host); kputs(" ("); kputs(ipb);
    kputs(") 56 bajtow danych\n");
    /* loopback i wlasny adres: odpowiedz lokalna */
    u8 loop[16];
    for (int i = 0; i < 16; i++) loop[i] = 0;
    loop[15] = 1;
    int local = ip6_eq(ip, loop) || ip6_is_mine(ip);
    int got = 0;
    for (int seq = 1; seq <= count; seq++) {
        u64 t0 = drivers_net_ms();
        int ok = 0;
        if (local) {
            ok = 1;
        } else {
            u8 pkt[64];
            pkt[0] = 128; pkt[1] = 0; wr16(pkt + 2, 0);
            wr16(pkt + 4, 0x4152); wr16(pkt + 6, (u16)seq);
            for (int i = 8; i < 64; i++) pkt[i] = (u8)i;
            icmp6_reply_seq[seq & 0xFF] = 0;
            if (!send_ip6(ip, 58, pkt, 64)) {
                kputs("ping6: brak trasy/NDP do "); kputs(ipb);
                kputs(" (globalny wymaga RA/bramy, link-local "
                      "wymaga sasiada)\n");
                break;
            }
            while (drivers_net_ms() - t0 < 2000) {
                poll_once();
                if (icmp6_reply_seq[seq & 0xFF]) { ok = 1; break; }
            }
        }
        if (ok) {
            got++;
            kputs("64 bajty z "); kputs(ipb);
            kputs(": icmp6_seq="); kputnum((u64)seq);
            kputs(" czas="); kputnum(drivers_net_ms() - t0);
            kputs(" ms");
            if (local) kputs(" (lokalnie)");
            kputs("\n");
        } else {
            kputs("ping6: timeout icmp6_seq="); kputnum((u64)seq);
            kputs("\n");
        }
    }
    kputs("--- "); kputs(host); kputs(" ping6: wyslano ");
    kputnum((u64)count); kputs(", odebrano "); kputnum((u64)got);
    kputs(" ---\n");
    return got > 0;
}
static void cmd_ipv6(const char *args) {
    if (!stack_init()) {
        kputs("ipv6: brak karty sieciowej\n");
        return;
    }
    if (streq(args, "rs") || streq(args, "slaac")) {
        ipv6_send_rs();
        kputs("ipv6: wyslano Router Solicitation do ff02::2, "
              "czekam na RA...\n");
        u64 t0 = drivers_net_ms();
        while (drivers_net_ms() - t0 < 2000 && !have_ip6_global)
            poll_once();
        if (!have_ip6_global)
            kputs("ipv6: brak RA (router/SLAAC niedostepny w tej "
                  "sieci; link-local dziala)\n");
        cmd_ipv6("status");
        return;
    }
    if (args[0] && !streq(args, "status") && !streq(args, "addr")) {
        kputs("uzycie: ipv6 [status|rs]\n");
        return;
    }
    char ll[48], gl[64];
    netstack_ip6_ll_str(ll, 48);
    netstack_ip6_global_str(gl, 64);
    kputs("IPv6 eth0:\n");
    kputs("  inet6 "); kputs(ll);
    kputs("/64 scope link (EUI-64 z MAC, DAD wyslany)\n");
    kputs("  inet6 "); kputs(gl);
    kputs(have_ip6_global ? " scope global (SLAAC)\n"
                          : " scope global\n");
    if (have_gw6) {
        char gb[48]; ip6_str(gb, 48, my_gw6);
        kputs("  router domyslny: "); kputs(gb);
        kputs(ra_received ? " (z RA)\n" : "\n");
    } else kputs("  router domyslny: brak (brak RA)\n");
    if (have_dns6) {
        char db[48]; ip6_str(db, 48, dns6_addr);
        kputs("  DNS (RDNSS z RA): "); kputs(db); kputs("\n");
    }
    kputs("  NDP: NS/NA + cache sasiadow (ip -6 neigh), "
          "ICMPv6 echo: ping6\n");
    kputs("  ograniczenie: TCP/HTTP/TLS/Tor po IPv4; IPv6 = "
          "adresy/NDP/ICMPv6/DNS AAAA\n");
}

/* ---------- komendy ---------- */
static const char *arg_after(const char *line, const char *cmd) {
    const char *p = line + slen(cmd);
    while (*p == ' ') p++;
    return p;
}
static void print_mac(void) {
    struct net_info net; drivers_net_info(&net);
    const char *hex = "0123456789abcdef";
    for (int i = 0; i < 6; i++) {
        char b[4] = {hex[net.mac[i] >> 4], hex[net.mac[i] & 15],
                     i < 5 ? ':' : 0, 0};
        kputs(b);
    }
}
static void cmd_ip(const char *args) {
    struct net_info net; drivers_net_info(&net);
    if (starts(args, "-6")) {
        const char *a = args + 2;
        while (*a == ' ') a++;
        if (!*a || streq(a, "addr") || streq(a, "a")) {
            cmd_ipv6("status");
            return;
        }
        if (streq(a, "route") || streq(a, "r")) {
            stack_init();
            if (have_gw6) {
                char gb[48]; ip6_str(gb, 48, my_gw6);
                kputs("default via "); kputs(gb);
                kputs(" dev eth0 proto ra\n");
            } else kputs("ip -6 route: brak routera (brak RA)\n");
            char ll[48]; netstack_ip6_ll_str(ll, 48);
            kputs("fe80::/64 dev eth0 proto kernel scope link\n");
            if (have_ip6_global) {
                char gl[64]; netstack_ip6_global_str(gl, 64);
                kputs(gl); kputs(" dev eth0 proto slaac\n");
            }
            return;
        }
        if (streq(a, "neigh") || streq(a, "neighbour")) {
            int any = 0;
            const char *hex = "0123456789abcdef";
            for (int i = 0; i < 8; i++) if (nd_cache[i].valid) {
                char ib[48]; ip6_str(ib, 48, nd_cache[i].ip);
                kputs(ib); kputs(" dev eth0 lladdr ");
                for (int b = 0; b < 6; b++) {
                    char t[4] = {hex[nd_cache[i].mac[b] >> 4],
                                 hex[nd_cache[i].mac[b] & 15],
                                 b < 5 ? ':' : 0, 0};
                    kputs(t);
                }
                kputs(" REACHABLE\n");
                any = 1;
            }
            if (!any) kputs("ip -6 neigh: pusta tablica NDP\n");
            return;
        }
        if (starts(a, "addr add ")) {
            const char *p = a + 9;
            char ab[64]; int n = 0;
            while (p[n] && p[n] != '/' && p[n] != ' ' && n < 63) {
                ab[n] = p[n]; n++;
            }
            ab[n] = 0;
            u8 ip6[16];
            if (!parse_ip6(ab, ip6) || !stack_init()) {
                kputs("ip -6 addr add: zly adres IPv6\n");
                return;
            }
            for (int i = 0; i < 16; i++) my_ip6_global[i] = ip6[i];
            have_ip6_global = 1;
            ip6_prefix_len = 64;
            char gb[64]; netstack_ip6_global_str(gb, 64);
            kputs("ip: adres IPv6 statyczny "); kputs(gb);
            kputs(" ustawiony na eth0\n");
            security_event("net: ustawiono adres IPv6 statycznie");
            return;
        }
        kputs("uzycie: ip -6 [addr|route|neigh|addr add <adres>/64]\n");
        return;
    }
    if (!args[0] || streq(args, "addr") || streq(args, "a") ||
        streq(args, "address")) {
        stack_init();
        kputs("1: lo: <LOOPBACK,UP> mtu 65536\n");
        kputs("    inet 127.0.0.1/8 scope host lo\n");
        kputs("    inet6 ::1/128 scope host lo\n");
        kputs("2: eth0: <BROADCAST,MULTICAST");
        kputs(admin_up && net.link ? ",UP,LOWER_UP" : "");
        kputs("> mtu 1500\n");
        kputs("    link/ether "); print_mac();
        kputs(" ("); kputs(net.name); kputs(")\n");
        if (have_ip) {
            char ab[24]; netstack_addr_str(ab, 24);
            kputs("    inet "); kputs(ab);
            kputs(" scope global eth0 (DHCP)\n");
        } else kputs("    inet: brak (dhclient)\n");
        if (stack_ready) {
            char ll[48], gl[64];
            netstack_ip6_ll_str(ll, 48);
            netstack_ip6_global_str(gl, 64);
            kputs("    inet6 "); kputs(ll);
            kputs("/64 scope link eth0\n");
            kputs("    inet6 "); kputs(gl);
            kputs(have_ip6_global ? " scope global eth0 (SLAAC)\n"
                                  : " scope global eth0\n");
        }
        return;
    }
    if (starts(args, "addr add ")) {
        /* ip addr add 10.0.2.15/24 [10.0.2.2] - adres statyczny */
        const char *a = args + 9;
        char ipb[24]; int n = 0;
        while (a[n] && a[n] != '/' && a[n] != ' ' && n < 23) {
            ipb[n] = a[n]; n++;
        }
        ipb[n] = 0;
        u8 ip[4];
        if (!parse_ip(ipb, ip) || !stack_init()) {
            kputs("ip addr add: zly adres lub brak karty\n"); return;
        }
        int prefix = 24;
        if (a[n] == '/') {
            prefix = 0; n++;
            while (a[n] >= '0' && a[n] <= '9')
                prefix = prefix * 10 + (a[n++] - '0');
        }
        for (int i = 0; i < 4; i++) {
            my_ip[i] = ip[i];
            int bits = prefix - i * 8;
            my_mask[i] = bits >= 8 ? 255 : bits <= 0 ? 0
                         : (u8)(256 - (1 << (8 - bits)));
            my_gw[i] = ip[i] & my_mask[i];
        }
        my_gw[3] |= 2;
        while (a[n] == ' ') n++;
        if (a[n]) { u8 gw[4]; if (parse_ip(a + n, gw))
            for (int i = 0; i < 4; i++) my_gw[i] = gw[i]; }
        if (!my_dns[0]) { my_dns[0] = my_gw[0]; my_dns[1] = my_gw[1];
                          my_dns[2] = my_gw[2]; my_dns[3] = 3; }
        have_ip = 1;
        char ab[24]; netstack_addr_str(ab, 24);
        kputs("ip: adres statyczny "); kputs(ab);
        kputs(" ustawiony na eth0\n");
        security_event("net: ustawiono adres IP statycznie");
        return;
    }
    if (streq(args, "route") || streq(args, "r")) {
        if (!have_ip) { kputs("ip route: brak adresu (dhclient)\n"); return; }
        char gb[24]; netstack_gw_str(gb, 24);
        kputs("default via "); kputs(gb); kputs(" dev eth0 proto dhcp\n");
        char ab[24]; netstack_addr_str(ab, 24);
        kputs(ab); kputs(" dev eth0 proto kernel scope link\n");
        return;
    }
    if (streq(args, "link")) {
        kputs("2: eth0: "); kputs(net.name);
        kputs(admin_up ? " admin UP" : " admin DOWN");
        kputs(net.link ? " link UP\n" : " link DOWN\n");
        return;
    }
    if (streq(args, "neigh") || streq(args, "neighbour")) {
        int any = 0;
        for (int i = 0; i < 8; i++) if (arp_cache[i].valid) {
            char ib[24]; ip_str(ib, 24, arp_cache[i].ip);
            kputs(ib); kputs(" dev eth0 lladdr ");
            const char *hex = "0123456789abcdef";
            for (int b = 0; b < 6; b++) {
                char t[4] = {hex[arp_cache[i].mac[b] >> 4],
                             hex[arp_cache[i].mac[b] & 15],
                             b < 5 ? ':' : 0, 0};
                kputs(t);
            }
            kputs(" REACHABLE\n");
            any = 1;
        }
        if (!any) kputs("ip neigh: pusta tablica ARP "
                        "(IPv6: ip -6 neigh)\n");
        return;
    }
    kputs("uzycie: ip [-6] [addr|route|link|neigh]\n");
}
static int cmd_curl(const char *url, int headers_only, int wget_mode) {
    int via_tor = 0;
    if (starts(url, "--tor ")) { via_tor = 1; url += 6; }
    if (!starts(url, "http://") && !starts(url, "https://")) {
        kputs("uzycie: "); kputs(wget_mode ? "wget" : "curl");
        kputs(" [--tor] http://|https://host[:port]/sciezka\n");
        return 1;
    }
    static char body[8192];
    int status = 0;
    int https = starts(url, "https://");
    int n = via_tor
        ? (https ? tornet_https_get(url, body, (int)sizeof(body),
                                    &status)
                 : tornet_http_get(url, body, (int)sizeof(body),
                                   &status))
        : (https ? netstack_https_get(url, body, (int)sizeof(body),
                                      &status)
                 : netstack_http_get(url, body, (int)sizeof(body),
                                     &status));
    if (n < 0) {
        kputs(wget_mode ? "wget" : "curl");
        kputs(": nie udalo sie pobrac "); kputs(url);
        kputs(via_tor ? " (Tor SOCKS5/timeout)\n"
                      : " (DNS/TCP/TLS/timeout)\n");
        return 1;
    }
    kputs("HTTP "); kputnum((u64)status);
    kputs(via_tor ? " przez Tor" : https ? " przez TLS 1.3" : "");
    kputs(", cialo "); kputnum((u64)n); kputs(" bajtow\n");
    if (!headers_only) {
        kputs(body);
        if (n && body[n - 1] != '\n') kputs("\n");
    }
    if (wget_mode)
        kputs("wget: pobrano do RAM (zapis na JRK: zapisz recznie)\n");
    return 1;
}
static void cmd_netstat(void) {
    unsigned long long rx, tx;
    drivers_net_stats(&rx, &tx);
    kputs("Aktywne polaczenia (stack TCP/IP ROBIN):\n");
    if (tcp_state) {
        char ib[24]; ip_str(ib, 24, tcp_rip);
        kputs("tcp  eth0:"); kputnum(tcp_lport);
        kputs(" -> "); kputs(ib); kputs(":");
        kputnum(tcp_rport);
        kputs(tcp_state == 2 ? " ESTABLISHED\n" : " SYN_SENT\n");
    } else kputs("(brak aktywnych polaczen TCP)\n");
    kputs("eth0 RX pakietow: "); kputnum(rx);
    kputs(" TX pakietow: "); kputnum(tx); kputs("\n");
    { char dbg[128]; drivers_net_debug(dbg, 128);
      kputs("sterownik: "); kputs(dbg); kputs("\n"); }
    kputs("firewall: przyjete "); kputnum(fw_accepted);
    kputs(", odrzucone (niesolicited) "); kputnum(fw_dropped);
    kputs("\n");
}
static void cmd_firewall(void) {
    kputs("firewall ArmaniOS (domyslny):\n");
    kputs("  INPUT: DROP (tylko odpowiedzi ICMP/UDP/TCP + NDP/RA IPv6)\n");
    kputs("  OUTPUT: ACCEPT (polaczenia audytowane w security log)\n");
    kputs("  FORWARD: DROP\n");
    kputs("  przyjete: "); kputnum(fw_accepted);
    kputs(" odrzucone: "); kputnum(fw_dropped); kputs("\n");
}

int netstack_handle(const char *line) {
    if (streq(line, "ip")) { cmd_ip(""); return 1; }
    if (starts(line, "ip ")) { cmd_ip(arg_after(line, "ip")); return 1; }
    if (streq(line, "dhclient") || streq(line, "udhcpc")) {
        netstack_dhcp(); return 1;
    }
    if (starts(line, "ping ") || streq(line, "ping")) {
        const char *a = arg_after(line, "ping");
        int count = 4;
        if (starts(a, "-c ")) {
            a += 3; count = 0;
            while (*a >= '0' && *a <= '9') count = count * 10 + (*a++ - '0');
            while (*a == ' ') a++;
            if (count < 1 || count > 20) count = 4;
        }
        if (!*a) { kputs("uzycie: ping [-c n] <host>\n"); return 1; }
        char host[64]; scpy(host, a, 64);
        for (int i = 0; host[i]; i++) if (host[i] == ' ') host[i] = 0;
        cmd_ping(host, count);
        return 1;
    }
    if (starts(line, "ping6 ") || streq(line, "ping6")) {
        const char *a = arg_after(line, "ping6");
        int count = 4;
        if (starts(a, "-c ")) {
            a += 3; count = 0;
            while (*a >= '0' && *a <= '9')
                count = count * 10 + (*a++ - '0');
            while (*a == ' ') a++;
            if (count < 1 || count > 20) count = 4;
        }
        if (!*a) { kputs("uzycie: ping6 [-c n] <adres|host>\n"); return 1; }
        char host[96]; scpy(host, a, 96);
        for (int i = 0; host[i]; i++) if (host[i] == ' ') host[i] = 0;
        cmd_ping6(host, count);
        return 1;
    }
    if (streq(line, "ipv6") || starts(line, "ipv6 ")) {
        cmd_ipv6(arg_after(line, "ipv6"));
        return 1;
    }
    if (streq(line, "cacerts") || starts(line, "cacerts ") ||
        streq(line, "ca-store") || starts(line, "ca-store ")) {
        const char *a = arg_after(line, starts(line, "ca-store")
                                        ? "ca-store" : "cacerts");
        if (streq(a, "selftest")) {
            kputs(x509_selftest()
                  ? "cacerts selftest: BLEDY\n"
                  : "cacerts selftest: OK (SHA-384, ECDSA P-256, "
                    "magazyn CA)\n");
            return 1;
        }
        if (streq(a, "count") || !*a) {
            kputs("magazyn CA: "); 
            char nb[16]; int v = x509_ca_count(), tn = 0;
            char rev[16]; int rn = 0;
            if (!v) rev[rn++] = '0';
            while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
            while (rn) nb[tn++] = rev[--rn];
            nb[tn] = 0; kputs(nb);
            kputs(" rootow CA (bundle Mozilla, kernel/ca_store.h); "
                  "lista: cacerts list\n");
            kputs("weryfikacja TLS: lancuch podpisow RSA/ECDSA, "
                  "SAN hosta, waznosc; bez CRL/OCSP i "
                  "CertificateVerify\n");
            return 1;
        }
        if (streq(a, "list")) {
            for (int i = 0; i < x509_ca_count(); i++) {
                kputs("  "); kputs(x509_ca_name(i)); kputs("\n");
            }
            return 1;
        }
        kputs("uzycie: cacerts [count|list|selftest]\n");
        return 1;
    }
    if (streq(line, "tls") || starts(line, "tls ")) {
        const char *a = arg_after(line, "tls");
        if (streq(a, "selftest")) { tls_selftest(); return 1; }
        if (!*a) {
            kputs("uzycie: tls <host>[:port] | tls selftest\n");
            kputs("TLS 1.3 klient: X25519 + ChaCha20-Poly1305, "
                  "lancuch certyfikatu weryfikowany przeciw "
                  "magazynowi CA (cacerts list)\n");
            return 1;
        }
        char host[96]; scpy(host, a, 96);
        int port = 443;
        for (int i = 0; host[i]; i++) {
            if (host[i] == ' ') host[i] = 0;
            if (host[i] == ':') {
                host[i] = 0; port = 0;
                for (int j = i + 1; host[j] >= '0' && host[j] <= '9'; j++)
                    port = port * 10 + (host[j] - '0');
                if (!port) port = 443;
                break;
            }
        }
        if (!netstack_tcp_open(host, port)) {
            kputs("tls: nie moge polaczyc TCP do "); kputs(host);
            kputs("\n");
            return 1;
        }
        struct tls_io io;
        io.ctx = 0; io.send = io_send_cb; io.recv = io_recv_cb;
        if (!tls_handshake_probe(&io, host, 0))
            kputs("tls: handshake nieudany (serwer moze wymagac "
                  "TLS 1.2/AES/P-256 - nieobslugiwane)\n");
        netstack_tcp_close();
        return 1;
    }
    if (starts(line, "nslookup ") || starts(line, "host ") ||
        starts(line, "dig ")) {
        const char *a = line;
        while (*a && *a != ' ') a++;
        while (*a == ' ') a++;
        char host[64]; scpy(host, a, 64);
        for (int i = 0; host[i]; i++) if (host[i] == ' ') host[i] = 0;
        u8 ip[4];
        if (dns_resolve(host, ip)) {
            char ib[24], db[24];
            ip_str(ib, 24, ip); netstack_dns_str(db, 24);
            kputs("Server: "); kputs(db); kputs("\n");
            kputs("Name: "); kputs(host); kputs("\n");
            kputs("Address: "); kputs(ib); kputs("\n");
        } else {
            kputs("nslookup: nie znaleziono "); kputs(host);
            kputs(" (DNS timeout/NXDOMAIN)\n");
        }
        return 1;
    }
    if (starts(line, "curl ") || streq(line, "curl")) {
        const char *a = arg_after(line, "curl");
        int head = 0;
        if (starts(a, "-I ")) { head = 1; a += 3; }
        return cmd_curl(a, head, 0);
    }
    if (starts(line, "wget ") || streq(line, "wget"))
        return cmd_curl(arg_after(line, "wget"), 0, 1);
    if (streq(line, "netstat") || streq(line, "ss")) {
        cmd_netstat(); return 1;
    }
    if (streq(line, "firewall") || starts(line, "firewall ") ||
        streq(line, "iptables") || starts(line, "iptables ")) {
        cmd_firewall(); return 1;
    }
    return 0;
}
