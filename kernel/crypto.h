#ifndef CRYPTO_H
#define CRYPTO_H
/* Szyfrowanie systemu domyslnie + audyt wlasnych hasel.
   - ChaCha20 w kernelu: dane plikow JRK szyfrowane na nosniku
     RAM (w spoczynku), klucz z hasla (domyslnie haslo konta
     armani, zmiana: crypto passwd), crypto lock kasuje klucz
     z pamieci i blokuje odczyt/zapis JRK, unlock haslem wraca.
   - hashcat/john: TYLKO audyt wlasnych hasel/hashy i obrona:
     identyfikacja typu hasha, ocena sily wlasnego hasla, test
     wlasnego hasha mala lista slabych hasel, benchmark.
     Bez lamania cudzych hasel. Agenci: uprawnienie security.
   Ograniczenia: brak TPM/secure boot, klucz zyje w RAM po
   odblokowaniu, metadane JRK (nazwy) nieszyfrowane. */
void kputs(const char *s);
void crypto_init(void);
int crypto_handle(const char *line);
int crypto_locked(void);
/* Szyfruj/deszyfruj w miejscu (ChaCha20, nonce z seed).
   Zwraca 0, gdy system zablokowany (brak klucza). */
int crypto_crypt(unsigned char *data, int len, unsigned seed);
/* Trwalosc: porownaj weryfikator z superbloku JRK z biezacym
   kluczem; przy niezgodnosci zablokuj (unlock haslem crypto).
   Zwraca 1, gdy klucz pasuje / brak weryfikatora. */
int crypto_check_persisted_verifier(void);
void crypto_export_verifier(unsigned char out[32]);
#endif
