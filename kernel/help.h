/* ArmaniOS: pomoc -help/--help/help i strony man.
   Zasada: kazdy program ma opcje -help oraz strone man
   (/usr/share/man/man1/<program>.1). Nowy program wymaga wpisu
   w rejestrze kernel/help.c - sprawdza tools/check_help.py. */
#ifndef ARMANIOS_HELP_H
#define ARMANIOS_HELP_H

/* Obsluga "<program> -help|--help|help", "help <program>",
   "man [program]". Zwraca 1 = obsluzone. */
int help_handle(const char *line);
int help_is_program(const char *name);
int help_print_short(const char *name);
int help_print_man(const char *name);
int help_count(void);
int help_each(void (*cb)(const char *name));

#endif
