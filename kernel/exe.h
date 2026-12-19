#ifndef EXE_H
#define EXE_H
/* Wsparcie plikow .exe (PE/COFF) jako instalatorow w JRK.
   Uczciwie: to nie jest Wine - prawdziwe binaria Windows nie
   dzialaja bez warstwy zgodnosci. Instalowane sa tylko
   instalatory z payloadem ArmaniOS (przyklad: przyklad-exe). */
void kputs(const char *s);
int exe_handle(const char *line);
#endif
