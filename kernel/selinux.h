#ifndef SELINUX_H
#define SELINUX_H

/* SELinux MAC dla ArmaniOS (ROBIN 6.4).
   Natywny silnik polityki targeted zgodny z interfejsem
   SELinux userspace 3.12 (sestatus/getenforce/setenforce,
   chcon/restorecon, getsebool/setsebool, semanage, ausearch,
   konteksty user:role:type:level, AVC audit). To nie jest port
   kodu Linux/libselinux: ArmaniOS ma wlasny kernel i JRK, wiec
   polityka jest egzekwowana w dyspozytorze komend shella i w
   dostepie do plikow JRK. Tryby enforcing/permissive/disabled,
   booleany i etykiety plikow sa trwale na JRK po instalacji
   (system.cfg przez persist.c), w live zyja w RAM. */

void kputs(const char *s);

/* Boot: polityka targeted, domyslnie enforcing. Wolane po
   users_init/security_init, przed persist_boot. */
void selinux_init(void);

/* Komendy SELinux oraz ls -Z / id -Z / ps -Z.
   Zwraca 1, jesli linia byla jedna z nich. */
int selinux_handle(const char *line);

/* Bramka MAC dla komendy shella (kernel.c, po users_authorize).
   1 = wolno wykonac, 0 = odmowa AVC w enforcing (komunikat i
   audyt juz wypisane). W permissive odmowa jest logowana, ale
   komenda przechodzi; w disabled bramka jest wylaczona. */
int selinux_check_command(const char *line);

/* Bramka MAC dla pliku JRK (fs.c): perm read/write/create/
   unlink/setattr/execute/search. */
int selinux_file_check(const char *path, const char *perm);

/* Kontekst biezacego podmiotu (czlowiek/root/agent) do buf. */
void selinux_current_context(char *buf, int max);
/* Kontekst obiektu dla sciezki (etykieta chcon albo
   file_contexts) do buf. */
void selinux_path_context(const char *path, char *buf, int max);
const char *selinux_mode_name(void);       /* Enforcing/... */
const char *selinux_config_mode_name(void);
int selinux_enforcing(void);

/* Wewnetrzne operacje kernela (persist system.cfg/agenci.cfg):
   podmiot kernel_t, bez odmow MAC dla wlasnej konfiguracji. */
void selinux_internal_set(int on);

/* Wirtualne pliki /etc/selinux i /sys/fs/selinux (vfs.c).
   Zwraca 1, jesli sciezka obsluzona. */
int selinux_cat_file(const char *path);

/* Trwalosc (persist.c): tryb, booleany, etykiety plikow. */
int selinux_import_mode(const char *mode);
int selinux_boolean_count(void);
int selinux_boolean_get(int i, char *name, int nmax, int *on);
int selinux_boolean_import(const char *name, int on);
int selinux_label_count(void);
int selinux_label_get(int i, char *path, int pmax,
                      char *context, int cmax, int *recursive);
int selinux_label_import(const char *path, const char *context,
                         int recursive);

#endif
