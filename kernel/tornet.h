#ifndef TORNET_H
#define TORNET_H

/* Biblioteka tornet ArmaniOS (kernel ROBIN 4.1): transport
   Tor dla programow i agentow AI.
   - rozpoznawanie i walidacja adresow .onion v3 (56 znakow
     base32, wersja 3, suma kontrolna SHA3-256),
   - klient SOCKS5 do lokalnego daemona Tor w systemie
     (127.0.0.1:9050, kernel/tordaemon.c: sudo tor start);
     zewnetrzne proxy opcjonalnie przez tornet proxy,
   - CONNECT z nazwa domeny, wiec DNS i .onion rozwiazuje
     Tor, nie lokalny DNS,
   - HTTP i HTTPS (TLS 1.3 z tls.c) przez tunel SOCKS,
   - API C dla programow/agentow + komendy tornet/tor.
   UCZCIWE OGRANICZENIA: kernel nie implementuje komorek
   Tor (ntor/CREATE2/EXTEND2), wiec prawdziwy obwod do
   sieci Tor idzie przez upstream SOCKS5 lokalnego daemona;
   bez upstream CONNECT jest odrzucane (tordaemon.h).
   Agenci: uprawnienie siec; zmiana proxy: sudo + audyt. */

void kputs(const char *s);

/* 1 = poprawny .onion v3, 0 = zwykla nazwa, -1 = wyglada na
   .onion, ale niepoprawny (dlugosc/znaki/wersja/suma). */
int tornet_is_onion(const char *host);

/* Konfiguracja proxy SOCKS5 demona Tor. */
int tornet_set_proxy(const char *host, int port);
void tornet_proxy_str(char *dst, int max);
int tornet_proxy_reachable(void);   /* TCP + powitanie SOCKS5 */

/* HTTP/HTTPS GET przez Tor (SOCKS5). URL http:// albo
   https://, host moze byc .onion. Zwraca dlugosc ciala/-1. */
int tornet_http_get(const char *url, char *out, int max,
                    int *status);
int tornet_https_get(const char *url, char *out, int max,
                     int *status);

/* Komendy: tornet status|proxy|check|curl|lib|selftest,
   tor status|circuit|check. Zwraca 1, jesli obsluzono. */
int tornet_handle(const char *line);

/* Walidacja .onion na wektorze testowym. Zwraca liczbe bledow. */
int tornet_selftest(void);

#endif
