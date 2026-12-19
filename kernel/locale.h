#ifndef LOCALE_H
#define LOCALE_H
/* Jezyk systemu i uklad klawiatury (ROBIN 4.8).
   Jezyki do wyboru: polski (pl, domyslny) i angielski (en) -
   w ustawieniach (GUI Ustawienia, komendy language/jezyk) oraz
   przy instalacji (instalator: krok jezyka i ukladu).
   Rodzaje ukladu klawiatury sa takie same dla obu jezykow:
   kazdy jezyk moze uzywac kazdego ukladu z listy
   pl / pl-qwertz / en-us / en-gb (komendy keyboard/klawiatura).
   Wybor zyje w RAM (live), zmiana systemowa przez sudo,
   agenci tylko odczyt; pasek zadan pokazuje uklad [PL]/[EN-US].
   Uklad dziala w sterowniku PS/2 (input.c): pl-qwertz zamienia
   Y/Z, en-gb ma brytyjskie symbole; pl (programisty) i en-us
   maja baze QWERTY, polskie znaki AltGr nie mieszcza sie
   w konsoli ASCII shella i sa raportowane wprost. */
void kputs(const char *s);

int locale_language_count(void);            /* 2: pl, en */
const char *locale_language_code_at(int i); /* "pl" / "en" */
const char *locale_language_name_at(int i); /* "Polski" / "English" */
const char *locale_language_code(void);     /* wybrany */
const char *locale_language_name(void);
const char *locale_language_locale(void);   /* pl_PL.UTF-8 / en_US.UTF-8 */
int locale_language_set(const char *code);  /* pl|en|polski|english */

int locale_keyboard_count(void);            /* 4 uklady */
const char *locale_keyboard_code_at(int i); /* pl/pl-qwertz/en-us/en-gb */
const char *locale_keyboard_name_at(int i);
const char *locale_keyboard_code(void);     /* wybrany */
const char *locale_keyboard_name(void);
const char *locale_keyboard_short(void);    /* PL / PL-QWERTZ / EN-US */
int locale_keyboard_set(const char *code);  /* aliasy: us, gb, qwertz... */

#endif
