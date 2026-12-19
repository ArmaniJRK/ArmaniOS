#ifndef WIN32_H
#define WIN32_H
/* Minimalna warstwa zgodnosci Win32/DOS (kernel 2.8).
   Loader PE mapuje sekcje do RAM, rozwiazuje importy
   kernel32/user32/msvcrt do stubow i wykonuje maly podzbior
   kodu x86-64 (emulator, dziala tez na ARM). DOS: programy
   .com i MZ .exe, podzbior 8086 + INT 21h.
   UCZCIWIE: to nie jest Wine ani DOSBox - zakres minimalny,
   programy konsolowe z podstawowymi importami. */
void kputs(const char *s);
int win32_handle(const char *line);
#endif
