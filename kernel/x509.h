#ifndef X509_H
#define X509_H
/* Weryfikacja certyfikatow X.509 dla TLS (ROBIN 5.4).
   Magazyn rootow CA: kernel/ca_store.h (generowany
   tools/make_ca_store.py z bundle Mozilla, 32 rooty).
   Weryfikowane: lancuch podpisow do roota z magazynu
   (RSA PKCS#1 v1.5 SHA-256/384/512, ECDSA P-256/P-384
   SHA-256/384/512), waznosc czasowa, nazwa hosta w SAN
   (wildcard jednopoziomowy), BasicConstraints CA dla
   posrednikow. NIE weryfikowane: odwolania (CRL/OCSP brak),
   CertificateVerify TLS (podpis handshake), polityka EV,
   RSASSA-PSS i Ed25519 w lancuchu (raportowane jako
   nieobslugiwane, verified=0). */
void kputs(const char *s);

struct x509_result {
    int verified;
    int chain_len;        /* certyfikaty od liscia do roota */
    char root_name[64];
    char reason[96];
};
/* certs[0] = lisc, dalej posrednicy w dowolnej kolejnosci.
   epoch = biezacy czas UTC (0 = nie sprawdzaj waznosci). */
int x509_verify_chain(const unsigned char *certs[], const int lens[],
                      int n, const char *host, unsigned epoch,
                      struct x509_result *out);
int x509_ca_count(void);
const char *x509_ca_name(int i);
/* Selftest: SHA-384, Montgomery, ECDSA P-256 (RFC 6979). */
int x509_selftest(void);
#endif
