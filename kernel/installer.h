#ifndef INSTALLER_H
#define INSTALLER_H
/* Instalator graficzny ArmaniOS w systemie live: ikona
   "Zainstaluj ArmaniOS" na pulpicie, kreator jak w instalatorach
   Linux (jezyk, dysk docelowy, partycjonowanie JRK+ESP,
   uzytkownik/haslo, podsumowanie, pasek postepu, reboot).
   Instalacja prawdziwa: kopiuje obraz live (MBR/HOOD stage2/
   kernel/ESP) sektor po sektorze ATA PIO na drugi dysk i doklada
   partycje JRK, wiec zainstalowany dysk bootuje BIOS i UEFI.
   Operacja destrukcyjna tylko na wybrany dysk, potwierdzenie
   slowem INSTALUJ, wymaga root/sudo; agent AI tylko z
   uprawnieniem security i potwierdzeniem czlowieka. */
void kputs(const char *s);
int installer_handle(const char *line);
int installer_gui_lines(char lines[][72], int max_lines);
#endif
