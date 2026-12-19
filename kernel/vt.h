#ifndef VT_H
#define VT_H

/* VirusTotal CLI ArmaniOS (kernel ROBIN 3.9): programy
   terminalowe vt i virustotal-cli (bez ikony pulpitu).
   Domyslnie analiza LOKALNA offline probki z JRK/RAM:
   SHA-256/SHA-1/MD5, rozmiar, typ (PE/ELF/skrypt/obraz),
   entropia, sygnatury i slowa kluczowe, heurystyka.
   Klucz API tylko w RAM (vt apikey, bez echa, nie logowany,
   znika po reboot). Probki NIE sa wysylane bez wyraznej
   zgody czlowieka (vt upload <plik> POTWIERDZAM); stack
   sieciowy ma tylko HTTP/HTTPS GET bez naglowkow i bez
   POST/multipart, wiec zapytanie/wysylka do VirusTotal API
   uczciwie raportuje brak mozliwosci zamiast udawac.
   Agenci AI: analiza tylko z uprawnieniem security
   (agents.c cmd_perm), odmowy audytowane; ustawianie
   klucza API i upload: tylko czlowiek. */

void kputs(const char *s);

/* Komendy: vt|virustotal-cli [file <plik>|hash <hash>|report|
   sample|apikey|upload <plik> [POTWIERDZAM]|status].
   Zwraca 1, jesli linia byla jedna z nich. */
int vt_handle(const char *line);

#endif
