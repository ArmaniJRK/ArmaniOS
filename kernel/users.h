#ifndef USERS_H
#define USERS_H

/* Uzytkownicy, superuser (su/sudo) i domyslna sciezka programow.
   - konta czlowieka: root (uid 0) i armani (uid 1000); shell
     startuje jako armani, zeby sudo mialo sens,
   - konta agentow (8.3): alias agent-<nazwa>, uid 2000+, typ
     agent (nie czlowiek), bez hasla/sudo i bez logowania
     interaktywnego; granica jest jawna w id/users/agents user,
   - /bin i /usr/bin to rejestr programow w RAM (kernel nie ma
     filesystemu dyskowego): /bin = programy systemowe kernela,
     /usr/bin = komendy zainstalowanych pakietow getit,
   - PATH domyslnie /bin:/usr/bin, komendy shella rozwiazywane
     przez PATH (which/ls/echo $PATH, wywolanie /bin/<program>),
   - hasla trzymane tylko jako hash w RAM (znikaja po reboot),
     hasla domyslne tymczasowe opisane w README, zmiana: passwd,
   - komendy admin (halt/reboot, security lockdown/auto-update,
     update apply/auto, agents enable/disable/revoke,
     getit install/remove) wymagaja root albo sudo; agent AI
     z rola agent-admin (wlaczony przez czlowieka/root) dziala
     jak sudo. Kazde su/sudo i odmowa trafiaja do security log. */

void kputs(const char *s);
int shell_execute(const char *line);

/* Inicjalizacja kont, PATH i rejestru programow (log startowy). */
void users_init(void);

/* Komendy: which, echo $PATH/$USER/$HOME, export PATH=...,
   whoami, id, su, sudo, passwd. Zwraca 1, jesli obsluzona.
   ls/cd/pwd/tree/cat obsluguje vfs.c (drzewo folderow). */
int users_handle(const char *line);

/* Bramka uprawnien wolana centralnie w shell_execute:
   1 = wolno wykonac, 0 = odmowa (komunikat + audyt juz wypisane). */
int users_authorize(const char *line);

/* Kontekst agenta AI: agents.c ustawia przed shell_execute.
   is_admin = rola agent-admin (dziala jak sudo), enabled =
   agent wlaczony przez czlowieka/root. 0/0 = czlowiek w shellu. */
void users_agent_context(int is_admin, int enabled);

/* Prompt shella: "armani@armanios> " albo "root@armanios# ". */
void users_prompt(void);
const char *users_current_name(void);
/* Rejestr /bin dla vfs.c: czy program systemowy + iteracja. */
int users_in_bin(const char *name);
int users_each_bin(void (*cb)(const char *name));
int users_is_root(void);
/* SSH: weryfikacja hasla konta, istnienie konta, przelaczenie
   biezacego uzytkownika na czas sesji zdalnej (ssh.c). */
int users_exists(const char *name);
int users_verify_password(const char *name, const char *pass);
void users_set_current(const char *name);
int users_agent_active(void);
/* Konta dynamiczne + trwalosc (5.4): eksport/import kont
   (nazwa/uid/sudo/hash hasla) dla persist.c, useradd/userdel. */
int users_count(void);
int users_get(int i, char *name, int max, int *uid, int *sudo,
              unsigned long long *hash);
int users_import(const char *name, int uid, int sudo,
                 unsigned long long hash);
int users_ensure(const char *name, const char *password, int sudo);
int users_current_uid(void);
/* Konta agentow (8.3): alias agent-<nazwa>, uid 2000+, typ agent,
   haslo zablokowane, bez sudo. Tworzy agents_init/agents add. */
int users_ensure_agent(const char *agent_name, int uid);
int users_is_agent_account(const char *name);
int users_agent_uid(const char *agent_name);

#endif
