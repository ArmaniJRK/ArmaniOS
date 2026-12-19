#ifndef ED25519_H
#define ED25519_H

/* Ed25519 (RFC 8032) dla kluczy SSH agentow ArmaniOS.
   Prawdziwa para kluczy: 32-bajtowy seed prywatny -> klucz
   publiczny ssh-ed25519, podpis i weryfikacja. Implementacja
   wlasna kernela (SHA-512 + arytmetyka pola 2^255-19 na
   limb 16-bit, wspolrzedne rozszerzone Edwardsa), bez
   zewnetrznych bibliotek. Uczciwe ograniczenia: operacje nie
   sa stale czasowo (brak ochrony przed kanalami bocznymi),
   entropia seeda zalezy od zrodla w agents.c (brak gwarancji
   sprzetowego RNG), a transport SSH na drucie nadal nie jest
   zgodny z OpenSSH - klucze sa w formacie OpenSSH, sesja
   loopback w ssh.c to osobny zalazek protokolu. */

void ed25519_public_key(const unsigned char seed[32],
                        unsigned char public_key[32]);
/* Podpis 64 B wiadomosci msg[0..len). len <= 256. */
void ed25519_sign(const unsigned char seed[32],
                  const unsigned char *msg, int len,
                  unsigned char signature[64]);
/* 1 = podpis poprawny dla klucza publicznego i wiadomosci. */
int ed25519_verify(const unsigned char public_key[32],
                   const unsigned char *msg, int len,
                   const unsigned char signature[64]);
/* Wektor testowy RFC 8032 (pusta wiadomosc) + odrzucenie
   podmienionego podpisu. Zwraca liczbe bledow (0 = OK). */
int ed25519_selftest(void);

#endif
