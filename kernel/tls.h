#ifndef TLS_H
#define TLS_H

/* Klient TLS 1.3 ArmaniOS (kernel ROBIN 3.8): prawdziwy
   handshake (X25519 + TLS_CHACHA20_POLY1305_SHA256, HKDF,
   weryfikacja Finished serwera), HTTPS GET przez dowolny
   transport bajtowy (bezposredni TCP stacku albo SOCKS5
   tornet). UCZCIWE OGRANICZENIA: brak magazynu CA, wiec
   lancuch certyfikatu i podpis CertificateVerify NIE sa
   weryfikowane (raportujemy CN/SAN i odcisk SHA-256 liscia,
   verified=0); tylko TLS 1.3 + ChaCha20-Poly1305 + X25519
   (serwer wymagajacy TLS 1.2/AES/P-256 odrzuci handshake);
   entropia z czasu/MAC (brak sprzetowego RNG w kernelu). */

void kputs(const char *s);

struct tls_io {
    void *ctx;
    /* wyslij len bajtow; zwraca 1 = ok */
    int (*send)(void *ctx, const unsigned char *data, int len);
    /* odbierz do max bajtow; >0 = bajty, 0 = zamkniete/timeout */
    int (*recv)(void *ctx, unsigned char *data, int max,
                int timeout_ms);
};

struct tls_info {
    char version[16];        /* "TLS 1.3" */
    char cipher[40];         /* TLS_CHACHA20_POLY1305_SHA256 */
    char cert_cn[64];        /* CN liscia (jesli jest) */
    char cert_san[96];       /* pierwszy dNSName z SAN */
    char fingerprint[65];    /* SHA-256 DER liscia, hex */
    int cert_len;            /* rozmiar certyfikatu liscia */
    int verified;            /* zawsze 0: brak magazynu CA */
};

/* Ziarno entropii (czas, MAC, licznik) - wolane przed uzyciem. */
void tls_seed_entropy(const unsigned char *data, int len);

/* HTTPS GET po gotowym transporcie (TCP juz polaczony do
   host:port albo tunel SOCKS). host = SNI/Host. Cialo do out,
   status HTTP do *status, szczegoly TLS do *info (moze byc 0).
   Zwraca dlugosc ciala albo -1 (blad handshake/transportu). */
int tls_https_get(struct tls_io *io, const char *host, int port,
                  const char *path, char *out, int max,
                  int *status, struct tls_info *info);

/* Sam sam handshake + raport (komenda tls), bez HTTP. */
int tls_handshake_probe(struct tls_io *io, const char *host,
                        struct tls_info *info);

/* Wektory testowe RFC 7748/8439/6234. Zwraca liczbe bledow. */
int tls_selftest(void);

#endif
