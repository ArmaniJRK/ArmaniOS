#ifndef AIAPPS_H
#define AIAPPS_H
/* Aplikacje GUI dostawcow AI (kernel ROBIN 3.6): Google Gemini,
   Grok, Muse i ChatGPT - ikony na pulpicie, okna czatu, formularze
   logowania na istniejace konto / przez Google / rejestracji
   nowego konta. UCZCIWIE: kernel nie ma stacku TCP/IP, wiec
   prawdziwe logowanie u dostawcy i odpowiedzi modelu sa
   niedostepne - aplikacje tworza tylko lokalna sesje w RAM,
   hasel nie przyjmują ani nie zapisuja, klucze API zyja wylacznie
   w RAM (agents apikey). Pendrive USB: wykrywanie kontrolera i
   celu mass-storage, montowanie /mnt/usb (RAM), instalacja
   systemu na pendrive przez instalator (sudo + INSTALUJ). */
void kputs(const char *s);
int aiapps_handle(const char *line);
int aiapp_gui_lines(int which, char lines[][72], int max_lines);
#endif
