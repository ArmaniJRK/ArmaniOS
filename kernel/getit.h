#ifndef GETIT_H
#define GETIT_H

/* getit - natywny menedzer pakietow ArmaniOS, wzorowany na APT.
   Zrodla sieciowe APT wpiete (6.3): update pobiera indeksy
   InRelease/Packages przez HTTP/HTTPS, cache na JRK.
   Pakiety wbudowane aktywuja sie w RAM, baza zainstalowanych
   znika po reboot; zawartosci .deb ze zdalnego repo system
   nie pobiera (skompresowane, obca architektura). */

/* Wypisywanie na konsole, implementowane w kernel.c. */
void kputs(const char *s);

/* Obsluga komendy "getit ...". Zwraca 1, jesli linia byla komenda getit. */
int getit_handle(const char *line);

/* Proba wykonania komendy z zainstalowanego pakietu.
   Zwraca 1, jesli komenda nalezy do zainstalowanego pakietu. */
int getit_try_command(const char *line);

/* Wersja pakietu w repo (major<<16|minor), 0 = brak pakietu. */
unsigned getit_package_version(const char *name);

/* Integralność repo: sumy kontrolne pakietów. */
void getit_integrity(int *ok, int *total);

/* Rejestr /usr/bin: czy komenda nalezy do zainstalowanego pakietu
   oraz iteracja po komendach zainstalowanych pakietow (zwraca liczbe). */
int getit_is_installed_command(const char *name);
int getit_each_installed_command(void (*cb)(const char *name));

/* Licznik komend sesji (dla pakietu czas). */
void getit_tick(void);

/* Zrodla instalacji getit (jak /etc/apt/sources.list): wbudowane
   repo, zrodla apt (Kali, dodawane sources add) pobierane przy
   update oraz strony producentow sterownikow 3rd party. */
int getit_add_source(const char *name, const char *url);
void getit_print_sources(void);
/* Katalog producentow sterownikow 3rd party (instalator). */
/* Katalog pakietow dla GUI Programy (sklep): status i aktualizacje
   newest-wins (zainstalowana wersja -> dostepna nowsza). */
int getit_ensure_package(const char *name);
int getit_package_installed(const char *name);
int getit_package_exists(const char *name);
int getit_pkg_count(void);
const char *getit_pkg_name(int i);
const char *getit_pkg_desc(int i);
const char *getit_pkg_installed_version(int i);
const char *getit_pkg_update_version(int i);
int getit_pkg_installed(int i);
int getit_pkg_upgraded(int i);
int getit_thirdparty_count(void);
const char *getit_thirdparty_id(int i);
const char *getit_thirdparty_name(int i);
const char *getit_thirdparty_url(int i);

#endif
