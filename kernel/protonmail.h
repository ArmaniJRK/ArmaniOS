#ifndef PROTONMAIL_H
#define PROTONMAIL_H
/* Proton Mail GUI (kernel ROBIN 4.0): ikona na pulpicie, okno
   poczty ze skrzynka/folderami, lista wiadomosci, czytanie,
   pisanie (szkice/wyslane lokalnie), logowanie lokalnej sesji.
   UCZCIWIE: prawdziwe konto Proton wymaga HTTPS + API Proton
   (SRP, klucze OpenPGP) - tego kernel nie ma; sesja i skrzynka
   zyja tylko w RAM, hasel nie przyjmujemy ani nie zapisujemy,
   wiadomosci NIE sa wysylane do Proton ani szyfrowane E2E
   (status szyfrowania raportowany wprost). */
void kputs(const char *s);
int protonmail_handle(const char *line);
int protonmail_gui_lines(char lines[][72], int max_lines);
#endif
