#ifndef DESKTOP_H
#define DESKTOP_H

/* Lekki pulpit ArmaniOS wzorowany na LXDE/Openbox (panel + okna,
   bez compositora): pasek zadan, ikony, monitor zasobow po prawej
   (default), okno terminala jak panel terminala w Atomie.
   Tryb tekstowy na serialu (wszystkie architektury) + framebuffer
   Bochs VBE na x86_64. Narzedzia sieciowe: ifconfig/iwconfig/
   nmap/net - uczciwie bez stacku TCP/IP. */

void kputs(const char *s);
int shell_execute(const char *line);

/* Historia komend terminala (wywolywane z petli shella). */
void desktop_history_add(const char *line);
int desktop_command_count(void);

/* Komendy: desktop/gui, monitor/top, ifconfig, iwconfig, nmap, net.
   Zwraca 1, jesli linia byla jedna z nich. */
int desktop_handle(const char *line);
int desktop_gui_handle(const char *line);
/* Ekran ladowania z logo ArmaniOS (start kernela, komenda logo). */
void desktop_boot_splash(void);
void desktop_open_app(int which);
/* Mysz PS/2: klik ikon/przyciskow okien + odswiezenie kursora
   na framebufferze (x86_64; na ARM/ARM64 no-op). */
void desktop_mouse_click(int x, int y);
void desktop_mouse_moved(void);
/* Tapeta pulpitu (trwalosc: persist.c). */
int desktop_wallpaper_on(void);
void desktop_wallpaper_set(int on);

#endif
