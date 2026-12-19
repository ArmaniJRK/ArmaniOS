#ifndef AGENTS_H
#define AGENTS_H

/* Srodowisko VM/sandbox + agenci AI jako administratorzy ArmaniOS.
   Wszystkie rodzaje agentow przez jeden interfejs i model uprawnien:
   - local   : wbudowany agent regulowy (w kernelu),
   - serial  : zewnetrzny agent AI przez konsole szeregowa
               (protokol tekstowy/JSON "@agent ..."), domyslnie
               wylaczony - czlowiek wlacza: agents enable serial,
   - network : agent sieciowy (interfejs zarezerwowany, brak sieci),
   - script  : skrypty administracyjne w RAM.
   Role: agent-admin / agent-operator / agent-obserwator, lista
   dozwolonych komend per rola, log audytu, czlowiek moze odwolac
   agenta (agents revoke). Agent nie omija reguly newest-wins
   sterownikow i nie wykona halt/reboot bez roli admin. */

void kputs(const char *s);

/* Wykonanie komendy shella (kernel.c). Zwraca 1, jesli rozpoznana. */
int shell_execute(const char *line);

/* Inicjalizacja: wykrycie srodowiska, rejestr agentow, log startowy. */
void agents_init(void);

/* Komendy: vm, sandbox, agents ..., agent ..., protokol "@agent ...".
   Zwraca 1, jesli linia byla jedna z nich. */
int agents_handle(const char *line);

/* Komenda czlowieka w shellu: resetuje licznik rate-limit @agent. */
void agents_human_tick(void);

/* Linie okna aplikacji GUI "Agenci AI" (desktop.c rysuje je na
   pulpicie tekstowym i framebufferze). Zwraca liczbe linii. */
int agents_gui_lines(char lines[][72], int max_lines);

/* Ustaw filtr GUI (wszyscy|wbudowani|dodani|wlaczeni|wylaczeni).
   Zwraca 1, jesli filtr poprawny. */
int agents_gui_set_filter(const char *name);

/* Szachy/samonauka (chess.c): lista agentow, stan i uprawnienie
   odczyt do gry agent-agent oraz wpis do logu audytu. */
int agents_chess_list(char names[][24], int max);
int agents_chess_info(const char *name, int *enabled, int *can_read);
void agents_chess_audit(const char *name, const char *result);

#endif
