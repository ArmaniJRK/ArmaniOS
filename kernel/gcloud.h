#ifndef GCLOUD_H
#define GCLOUD_H

/* Google Cloud CLI w ArmaniOS (kernel ROBIN 7.4).
   Komendy gcloud/gsutil/bq (klasyfikacja: userspace, pakiet
   getit google-cloud-cli). Konfiguracja (project/account/
   region/zone) w RAM i na JRK (/mnt/jrk/gcloud.cfg).
   Uwierzytelnienie: token dostepu OAuth2 podaje uzytkownik
   (gcloud auth set-access-token <token>, np. z
   "gcloud auth print-access-token" na innym komputerze);
   token zyje tylko w RAM, jest maskowany w raportach i nigdy
   nie trafia na dysk ani do audytu. Z tokenem komendy list
   wolaja prawdziwe Google API przez HTTPS (TLS 1.3, magazyn
   CA) z naglowkiem Authorization: Bearer.
   Uczciwie: to nie jest pelny upstream Google Cloud SDK
   (Python) - brak interaktywnego logowania OAuth w
   przegladarce, komponentow binarnych i wiekszosci grup
   komend; zaimplementowane sa config/auth/projects/compute/
   storage/iam/services/components oraz gsutil/bq ls.
   7.4: klucze SSH agentow do cloud - gcloud compute
   ssh-keys list|status|upload [agent|all] (alias compute
   os-login ssh-keys add) laduje klucze PUBLICZNE Ed25519
   wszystkich agentow do Google Cloud OS Login API
   (POST oslogin.googleapis.com/v1/users/<konto>:
   importSshPublicKey?projectId=<projekt>, Bearer token).
   Konto z config account, projekt z config project; bez
   konta/projektu/tokena komenda przygotowuje klucze i mowi
   wprost, czego brakuje (nie udaje wysylki). Klucze
   prywatne (seedy) nigdy nie wychodza z ArmaniOS; stan
   udanej wysylki (nazwa/odcisk/projekt/konto) na JRK
   /mnt/jrk/gcloud-ssh.cfg, audyt przez security_event,
   agent upload wymaga uprawnienia security. */

void kputs(const char *s);

/* Selftest: konfiguracja, budowanie URL API, maskowanie
   tokena. 1 = PASS (bez sieci). */
int gcloud_selftest(void);

/* Komendy gcloud/gsutil/bq. Zwraca 1, jesli linia byla
   jedna z nich. */
int gcloud_handle(const char *line);

#endif
