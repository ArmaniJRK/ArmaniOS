#ifndef TORDAEMON_H
#define TORDAEMON_H

/* Daemon Tor ArmaniOS (kernel ROBIN 4.1): usluga Tor
   w systemie, bez potrzeby zewnetrznego demona dla
   programow: tornet/Brave/curl --tor lacza sie z lokalnym
   endpointem SOCKS5 127.0.0.1:9050 obslugiwanym w kernelu
   (stack TCP/IP jest klientem, wiec SOCKS lokalny dziala
   w procesie kernela, nie jako nasluchujacy socket TCP).
   Daemon: start/stop/restart/status, bootstrap, katalog
   przekaznikow (seed startowy + odswiezanie z konsensusu
   przez HTTP), wybor obwodu guard->middle->exit z wyklu-
   czeniem tej samej /16 i rodziny, log, statystyki.
   UCZCIWE OGRANICZENIA: kernel nie implementuje protokolu
   komorek Tor (ntor, CREATE2/EXTEND2, relay AES-CTR,
   weryfikacja konsensusu podpisami authorities), wiec
   prawdziwy obwod do sieci Tor wymaga transportu upstream
   SOCKS5 (domyslnie host QEMU 10.0.2.2:9050, konfigurowalny,
   mozna wylaczyc: tor upstream none). Bez upstream daemon
   NIE laczy sie bezposrednio i nie udaje anonimowosci -
   CONNECT jest odrzucane z komunikatem. Stan w RAM.
   Start/stop/upstream: tylko czlowiek z sudo; agenci AI:
   status/circuit/catalog/curl z uprawnieniem siec + audyt. */

void kputs(const char *s);

int tordaemon_running(void);
int tordaemon_bootstrap_percent(void);

/* Lokalny SOCKS5 daemona: ustanawia tunel TCP do host:port
   (strumien netstack gotowy do HTTP/TLS). 1 = OK. */
int tordaemon_connect(const char *host, int port);

/* Klient SOCKS5 do zewnetrznego proxy (tornet proxy). */
int tor_socks5_connect(const char *proxy_host, int proxy_port,
                       const char *host, int port);

/* Komendy: tor start|stop|restart|status|bootstrap|
   catalog [refresh <url>]|circuit [new]|log|config|
   upstream [<host> <port>|none]|socks|selftest,
   alias tordaemon. Zwraca 1, jesli obsluzono; tor
   check/curl/lib/proxy obsluguje dalej tornet. */
int tordaemon_handle(const char *line);

int tordaemon_selftest(void);

#endif
