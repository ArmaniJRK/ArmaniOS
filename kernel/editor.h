#ifndef EDITOR_H
#define EDITOR_H
/* Edytory tekstu ArmaniOS: nano (styl GNU nano) i msedit
   (styl Microsoft Edit). Edycja plikow JRK (zapis) i plikow
   wirtualnych VFS (tylko odczyt). Ekran tekstowy ANSI na
   serialu + okno GUI na pulpicie (ostatni otwarty plik). */
int editor_handle(const char *line);
/* Linie okna GUI: which 15=nano, 16=msedit. */
int editor_gui_lines(int which, char lines[][72], int max_lines);
#endif
