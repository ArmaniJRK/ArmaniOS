#ifndef RUFUS_H
#define RUFUS_H
/* Rufus / ArmaniRufus (ROBIN 4.9): program podobny do Rufusa do
   tworzenia bootowalnego nosnika USB. GUI z ikona na pulpicie:
   wybor obrazu ISO/img (wbudowany ArmaniOS Live albo plik JRK),
   urzadzenie docelowe (pendrive /dev/sdb), schemat partycji
   MBR/GPT, system docelowy BIOS/UEFI (albo BIOS+UEFI), system
   plikow, etykieta, rozmiar klastra, szybkie formatowanie,
   sprawdzanie blednych blokow i przycisk START.
   Zapis jest prawdziwy: sektory obrazu kopiowane ATA PIO na cel
   (jak instalator), dla GPT budowana jest prawdziwa tablica GPT
   (protective MBR, naglowek EFI PART z CRC32, wpisy ESP,
   kopia zapasowa na koncu dysku), a po zapisie weryfikacja
   odczytu zwrotnego (CRC32 zrodlo vs cel). Operacja kasuje
   CALA zawartosc pendrive'a: wymaga sudo i potwierdzenia
   slowem ZAPISZ, agent AI nie zapisuje bez czlowieka.
   UCZCIWIE: enumeracja urzadzen USB hosta nie jest jeszcze
   zaimplementowana, wiec w QEMU cel to drugi dysk ATA /dev/sdb
   (jak pendrive w instalatorze); na ARM/ARM64 zapis dysku
   niedostepny (virtio-blk bez kolejek) i raportowany wprost.
   Obce obrazy ISO9660 nie sa rozpakowywane (tryb ISO kopiuje
   obraz live z tablica partycji, tryb DD zapisuje surowo). */
void kputs(const char *s);
int rufus_handle(const char *line);
int rufus_gui_lines(char lines[][72], int max_lines);
int rufus_progress(void);   /* 0..100, pasek w GUI */
int rufus_done(void);       /* 1 po udanym zapisie */
#endif
