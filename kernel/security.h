#ifndef SECURITY_H
#define SECURITY_H

/* Natywne zabezpieczenia ArmaniOS + flaga automatycznej aktualizacji.
   - auto-update domyslnie wlaczona; zrodlo to wbudowany manifest
     wersji (kernel nie ma sieci - raportujemy to wprost, bez
     udawania pobierania). Aktualizacja tylko na nowsza wersje,
     starsza/rowna odrzucana z logiem (newest-wins, bez dublowania).
   - stack canary (-fstack-protector-strong), W^X/NX na x86_64
     (wlasne tablice stron), walidacja komend agentow, rate-limit
     protokolu @agent, integralnosc sterownikow/pakietow (sumy
     kontrolne), tryb lockdown, audyt zdarzen bezpieczenstwa.
   - ASLR/KASLR: brak (staly adres ladowania) - raportowane wprost
     w "security status", tak samo MMU/W^X na ARM/ARM64. */

void kputs(const char *s);

/* Inicjalizacja po drivers_init/agents_init: W^X (x86_64),
   audyt startowy, sprawdzenie aktualizacji jesli auto-update on. */
void security_init(void);

/* Wolane raz na komende czlowieka: okresowe sprawdzenie
   aktualizacji (co 25 komend), jesli flaga auto-update wlaczona. */
void security_tick(void);

/* Komendy: security [status|log|lockdown on|off|auto-update on|off],
   update [status|check|apply <nazwa> <wersja>|auto on|off].
   Zwraca 1, jesli linia byla jedna z nich. */
int security_handle(const char *line);

/* Tryb lockdown: blokuje getit install/remove i agents enable. */
int security_lockdown_active(void);

/* Wpis do audytu zdarzen bezpieczenstwa (security log). */
void security_event(const char *msg);

/* Wypisz audyt (cat /var/log/audit.log w vfs.c). */
void security_print_log(void);

#endif
