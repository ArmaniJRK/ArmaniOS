#ifndef SSH_H
#define SSH_H

/* SSH ArmaniOS (kernel 1.2): klient ssh, serwer sshd, ssh-keygen.
   Uczciwy zakres: kernel nie ma stacku TCP/IP, wiec prawdziwe
   polaczenie sieciowe jest niedostepne. Sesja dziala lokalnie
   przez transport loopback/serial w kernelu (ssh localhost
   end-to-end: handshake, fingerprint klucza hosta, auth haslem
   albo kluczem z authorized_keys, komenda zdalna w shellu
   ArmaniOS z uprawnieniami konta, audyt w security log).
   To NIE jest OpenSSH ani kryptografia produkcyjna: szyfrowanie
   transportu to zalazek (strumien XOR z kluczem sesji), klucze
   hosta/uzytkownika generowane w RAM i znikaja po reboot.
   sshd domyslnie wylaczony; wlaczenie wymaga root/sudo, a agent
   AI tylko z uprawnieniem security. */

void kputs(const char *s);
int shell_execute(const char *line);

/* Log startowy: sshd wylaczony, fingerprint klucza hosta (RAM). */
void ssh_init(void);

/* Komendy: ssh [user@]host [komenda], sshd status|start|stop,
   ssh-keygen, ssh-copy-id. Zwraca 1, jesli obsluzona. */
int ssh_handle(const char *line);

/* Pliki wirtualne dla vfs.c: /etc/ssh/sshd_config,
   ~/.ssh/authorized_keys i klucze publiczne. 1 = wypisane. */
int ssh_cat_file(const char *path);

#endif
