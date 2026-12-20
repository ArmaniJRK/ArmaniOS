#ifndef APPCLASS_H
#define APPCLASS_H
/* Klasyfikacja aplikacji kernel/userspace (ROBIN 6.8).
   Zasada: w kernelu tylko sprzet, sterowniki, pamiec, FS,
   stack sieci, bezpieczenstwo i uslugi uprzywilejowane.
   Aplikacje, gry, edytory, multimedia, klienci i runtime
   jezykow sa userspace (ring 3 x86_64, fallback ARM/ARM64).
   GUI hybrydowe: compositor/framebuffer w kernelu, logika
   aplikacji w userspace, operacje uprzywilejowane przez
   bramke sudo/uprawnien/audytu. */
void kputs(const char *s);
int appclass_handle(const char *line);
/* Klasyfikacja podczas instalacji getit/.deb/.exe/pip i
   instalatora systemu. Wypisuje klase, zapisuje rejestr RAM
   i manifest JRK /mnt/jrk/appclass.txt (gdy zamontowany),
   audytuje. Zwraca: 0 kernel, 1 userspace, 2 hybryda/usluga. */
int appclass_install_event(const char *source, const char *name,
                           const char *desc, const char *payload);
const char *appclass_class_name(int cls);
int appclass_lookup(const char *name, const char **reason);
#endif
