#ifndef NETSTACK_H
#define NETSTACK_H

/* Stack TCP/IP ArmaniOS (kernel ROBIN 3.8): Ethernet, ARP,
   IPv4, ICMP, UDP, DHCP, DNS A/AAAA, TCP (klient), HTTP GET/POST,
   HTTPS GET/POST (TLS 1.3, tls.c), IPv6 (link-local EUI-64,
   SLAAC z RA, NDP, ICMPv6). Tor: biblioteka tornet (SOCKS5
   do demona Tor, .onion v3). Warstwa ramkowa: e1000 (x86_64)
   / virtio-net mmio (ARM) z kernel/drivers.c. Firewall
   domyslny: ruch przychodzacy tylko jako odpowiedz na nasze
   polaczenia (+NDP/RA), reszta odrzucana i liczona,
   polaczenia audytowane w security log. */

void kputs(const char *s);

/* Komendy: ip [-6], ping, ping6, ipv6, nslookup/host/dig,
   curl [--tor], wget, tls, dhclient, netstat/ss,
   firewall/iptables. Zwraca 1, jesli obsluzono. */
int netstack_handle(const char *line);

/* Konfiguracja interfejsu (dla ifconfig/net/ntp/Brave). */
int netstack_configured(void);          /* mamy adres IP z DHCP */
int netstack_admin_up(void);
void netstack_set_admin(int up);
void netstack_addr_str(char *dst, int max);   /* "10.0.2.15/24" */
void netstack_gw_str(char *dst, int max);
void netstack_dns_str(char *dst, int max);
void netstack_ip6_ll_str(char *dst, int max);     /* fe80::... */
void netstack_ip6_global_str(char *dst, int max); /* SLAAC/brak */
int netstack_dhcp(void);
int netstack_set_dns(const char *ip); /* reczny DNS */
int netstack_ensure(void);              /* DHCP jesli trzeba */

/* HTTP/HTTPS GET (http://|https://host[:port]/sciezka): cialo
   odpowiedzi do out (NUL-terminated), status HTTP do *status.
   Zwraca dlugosc ciala albo -1. Uzywane przez curl/wget/Brave.
   HTTPS: TLS 1.3, lancuch certyfikatu weryfikowany
   przeciw magazynowi CA (x509.c, bez CRL/OCSP). */
int netstack_http_get(const char *url, char *out, int max, int *status);
int netstack_http_post(const char *url, const char *body,
                       const char *auth_header,
                       char *out, int max, int *status);
int netstack_https_get(const char *url, char *out, int max, int *status);
/* HTTPS GET z naglowkiem Authorization (np. Bearer, gcloud). */
int netstack_https_get_auth(const char *url, char *out, int max,
                            const char *auth_header, int *status);
int netstack_https_post(const char *url, const char *body,
                        const char *auth_header,
                        char *out, int max, int *status);

/* Strumien TCP (jedno polaczenie naraz) dla TLS i tornet:
   open = DNS + connect, recv = bajty/0 (timeout/zamkniete). */
int netstack_tcp_open(const char *host, int port);
int netstack_tcp_send(const unsigned char *data, int len);
int netstack_tcp_recv(unsigned char *data, int max, int timeout_ms);
void netstack_tcp_close(void);

/* NTP (UDP/123): sekundy epoch z serwera albo 0. */
unsigned netstack_ntp(const char *server);

#endif
