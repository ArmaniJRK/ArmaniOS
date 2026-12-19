#ifndef TOOLS_H
#define TOOLS_H
/* Narzedzia audytu sieci (aircrack-ng/ettercap/wifite w wersji
   obronnej), Midnight Commander i menedzer archiwow.
   Granica: tylko audyt wlasnej sieci, bez lamania hasel cudzych
   sieci, bez deauth/MITM/przechwytywania cudzego ruchu. */
void kputs(const char *s);
int tools_handle(const char *line);
int mc_gui_lines(char lines[][72], int max_lines);
int archive_gui_lines(char lines[][72], int max_lines);
#endif
