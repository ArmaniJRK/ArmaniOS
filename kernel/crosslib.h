#ifndef CROSSLIB_H
#define CROSSLIB_H

/* Biblioteki cross-jezykowe ArmaniOS (kernel ROBIN 7.1).
   Jedno kanoniczne ABI bibliotek systemowych (libcrypto, libz,
   libjson, libxml, libsqlite, CSPRNG kernela) dostepne z kazdego
   jezyka systemu tym samym zestawem funkcji i tym samym wynikiem:

     C:          crosslib_call("sha256", "abc", 0, out, sizeof(out))
     Python:     armanios.sha256("abc") / armanios.crosslib("sha256","abc")
     Rust:       armanios::sha256("abc")
     Kotlin:     ArmaniOS.sha256("abc")
     Ruby:       ArmaniOS.sha256("abc")
     JavaScript: armanios.sha256("abc")
     Java:       ArmaniOS.sha256("abc")
     Node.js:    require("armanios").sha256("abc")
     HTML:       {{crosslib:sha256:abc}} (podstawiane przy renderze)

   Uczciwie o mechanice: jezyki userspace to podzbiory ArmaniOS
   wykonywane silnikiem Brave w ring 3, wiec wywolanie crosslib
   z literalem stringa jest rozwiazywane przez most FFI kernela
   przy transpilacji (kernel/languages.c) i wstawiane jako
   literal wyniku; czysta logika programu dalej dziala w ring 3.
   Python i C wolaja to samo ABI bezposrednio w kernelu.
   To nie jest dynamiczne linkowanie .so/.dll ani pelne upstream
   runtime jezykow. */

void kputs(const char *s);

struct crosslib_fn {
    const char *name;     /* np. "sha256" */
    const char *args;     /* opis argumentow, np. "<tekst>" */
    const char *desc;     /* opis po polsku (ASCII) */
    const char *lib;      /* biblioteka zrodlowa z rejestru libs */
};
int crosslib_count(void);
const struct crosslib_fn *crosslib_get(int i);
const struct crosslib_fn *crosslib_find(const char *name);

/* Kanoniczne wywolanie ABI: wynik tekstowy do out (z NUL),
   zwraca dlugosc wyniku albo -1 (nieznana funkcja / blad /
   brak miejsca). arg2 moze byc 0 dla funkcji jednoargumentowych. */
int crosslib_call(const char *fn, const char *arg1, const char *arg2,
                  char *out, int max);

/* Most FFI dla jezykow userspace: znajdz wywolania
   armanios::fn("...") / ArmaniOS.fn("...") / armanios.fn("...")
   w kodzie zrodlowym i zastap je literalem wyniku z ABI.
   Zwraca liczbe podstawien. Wywolania z argumentem nieliteralnym
   zostaja bez zmian (uczciwie: most obsluguje literaly). */
int crosslib_bridge_source(char *src, int cap);

/* Podstaw {{crosslib:fn:arg}} w dokumencie HTML. Zwraca liczbe. */
int crosslib_bridge_html(char *src, int cap);

/* Selftest ABI: kazda funkcja na wektorze testowym. 1 = PASS. */
int crosslib_selftest(void);

/* Komendy: crosslib/xlib [list|langs|show <fn>|call <fn> [arg...]|
   bindings <jezyk>|test]. Zwraca 1, jesli linia byla jedna z nich. */
int crosslib_handle(const char *line);

#endif
