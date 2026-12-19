#ifndef CYTHON_H
#define CYTHON_H

/* Cython (kernel ROBIN 6.0): program tlumaczenia C na Python.
   Glowna nazwa komendy: cython; alias: c2py (stara nazwa).
   Tlumaczy podzbior C (funkcje, deklaracje, if/else, for,
   while, switch/case, printf/puts, tablice, operatory
   logiczne) na kod Pythona. Zrodlo z JRK (/mnt/jrk/plik.c),
   wynik na ekran albo do pliku .py na JRK (-o). Wbudowany
   przyklad (cython sample) i autotest (cython test).
   Agent: odczyt/tlumaczenie z uprawnieniem odczyt, zapis
   pliku wynikowego (-o) wymaga uprawnienia kod. */

void kputs(const char *s);

/* Komendy: cython [plik.c [-o plik.py]|sample|test|status]
   (alias c2py przyjmuje te same argumenty).
   Zwraca 1, jesli linia byla jedna z nich. */
int cython_handle(const char *line);

#endif
