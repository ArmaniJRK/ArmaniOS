#ifndef PERSIST_H
#define PERSIST_H
/* Trwalosc po instalacji (ROBIN 5.4).
   Zainstalowany system ma partycje JRK (typ MBR 0x4A) za obrazem
   live. Przy boot kernel wczytuje ja z dysku master do ramdysku
   JRK, montuje /mnt/jrk i stosuje konfiguracje z plikow JRK:
     /mnt/jrk/system.cfg  - konta+hashe hasel, biezace konto,
                            jezyk, klawiatura, strefa czasowa,
                            tapeta, glosnosc/mute, dzwiek startowy,
                            SELinux (tryb/booleany/etykiety chcon)
     /mnt/jrk/agenci.cfg  - agenci (nazwa/rodzaj/rola/wlaczenie/
                            uprawnienia), klucze SSH Ed25519 kazdego
                            agenta (publiczny jawny, seed prywatny
                            zawiniety kluczem crypto) + wybrany
                            dostawca/model (klucze API NIGDY na dysk)
   Kazdy zapis JRK jest write-through na dysk (tylko zmienione
   sektory), wiec zmiany przezywaja reboot. W wersji live bez
   partycji JRK na dysku master stan zyje w RAM jak dotad.
   Pliki konfiguracji sa szyfrowane jak caly JRK (ChaCha20);
   weryfikator klucza crypto siedzi w superbloku JRK, wiec po
   zmianie hasla crypto system startuje zablokowany do unlock. */
void kputs(const char *s);

/* Boot: wczytaj zainstalowany JRK (jesli jest) i zastosuj
   konfiguracje. Wolane po users/agents/crypto_init. */
void persist_boot(void);
/* Zapisz biezacy stan do system.cfg/agenci.cfg (no-op w live
   bez zamontowanego JRK i podczas wczytywania). Zwraca 1=OK. */
int persist_save(void);
/* Wczytaj konfiguracje z zamontowanego JRK. Zwraca 1=OK. */
int persist_load(void);
/* 1, gdy JRK jest na dysku (zainstalowany), 0 = tylko RAM. */
int persist_installed(void);
/* Komendy: persist|trwalosc [status|save|load|sync]. */
int persist_handle(const char *line);
/* Instalator: konto uzytkownika z haslem + snapshot ustawien
   i agentow do swiezego JRK przygotowanego do eksportu. */
int persist_prepare_install(const char *user, const char *password);
#endif
