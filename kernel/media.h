#ifndef MEDIA_H
#define MEDIA_H
/* Multimedia ArmaniOS (kernel ROBIN 6.9): GIMP (edytor grafiki
   GUI), VLC (odtwarzacz wideo GUI), GOM Audio (odtwarzacz audio
   GUI) i rejestr kodekow 'codecs'.
   UCZCIWIE: to nie sa porty prawdziwego GIMP/VLC/GOM. GIMP ma
   prawdziwe plotno w RAM (narzedzia, warstwy, filtry, eksport
   PPM/BMP na JRK, odczyt PPM), ale bez XCF i wtyczek. VLC/GOM
   rozpoznaja kontenery i kodeki po naglowku/rozszerzeniu i
   prowadza playlisty 32 pozycji (repeat/shuffle, M3U na JRK) z osia czasu; rejestr ma 75 kodekow (29 wideo, 35 audio, 11 obraz); dekoderow H.264/
   H.265/MP3/FLAC kernel NIE ma (rejestr kodekow mowi to wprost
   przy kazdym kodeku), wiec odtwarzanie skompresowanych plikow
   to raport + os czasu, nie dekodowanie klatek/probek. */
void kputs(const char *s);
int media_handle(const char *line);
int gimp_gui_lines(char lines[][72], int max_lines);
int vlc_gui_lines(char lines[][72], int max_lines);
int gom_gui_lines(char lines[][72], int max_lines);
/* Plotno GIMP dla pulpitu framebuffer (kolor 0xRRGGBB, warstwy
   zlozone; przezroczystosc warstwy gornej juz uwzgledniona). */
int gimp_canvas_w(void);
int gimp_canvas_h(void);
unsigned gimp_canvas_pixel(int x, int y);
/* Stan odtwarzaczy dla pulpitu: 0=stop 1=play 2=pauza,
   pozycja/czas w sekundach, glosnosc 0..100. */
void media_player_state(int which, int *state, int *pos, int *dur,
                        int *volume);
#endif
