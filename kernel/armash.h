#ifndef ARMASH_H
#define ARMASH_H
/* armash - domyslny shell ArmaniOS (/bin/armash), wzorowany na
   bash: zmienne i export, aliasy, historia (history + strzalki),
   potoki | i przekierowania > >> < (przez przechwytywanie wyjscia
   kernela i pliki JRK), skrypty .sh (armash plik.sh, source),
   builtiny cd/pwd/echo/export/alias/history/exit/env/grep/wc/head.
   Komendy systemu deleguje do shell_execute_raw (kernel.c), wiec
   wszystkie dotychczasowe komendy dzialaja w armash bez zmian. */

void kputs(const char *s);
int shell_execute_raw(const char *line);

/* Przechwytywanie wyjscia kputs (kernel.c): potoki/przekierowania.
   Po kputs_capture_start wyjscie trafia do bufora zamiast na
   serial; kputs_capture_end przywraca serial. */
void kputs_capture_start(char *buf, int max);
void kputs_capture_end(void);

/* Wykonaj linie jak armash (rozszerzanie $VAR, aliasy, potoki,
   przekierowania, builtiny; reszta -> shell_execute_raw).
   Zwraca 1, jesli komenda rozpoznana. */
int armash_exec(const char *line);

/* Historia komend (strzalki gora/dol w petli shella). */
void armash_history_add(const char *line);
int armash_history_count(void);
const char *armash_history_get(int idx);   /* 0 = najstarsza */

#endif
