#ifndef BROWSER_H
#define BROWSER_H

/* Silnik przegladarki ArmaniOS (ROBIN 6.7): HTML/CSS/JavaScript.
   Na x86_64 dokument renderuje osobny proces userspace ring 3
   (user/browser_runtime.c, statyczny ELF64 osadzony w kernelu,
   syscall read=0/write=1/exit=60); na ARM/ARM64 ten sam silnik
   (kernel/browser_engine.c) dziala w kernelu jako jawny fallback.
   Brave (fs.c) pokazuje wyrenderowane linie ze stylem zamiast
   surowego ciala strony; komendy browser/silnik i brave
   engine|dom|links|click|button|console|js obsluguja interakcje. */

void kputs(const char *s);

/* Komendy terminala: browser/silnik status|test|render <plik.html>|
   dom|links|buttons|console. Zwraca 1, jesli linia byla jedna z nich. */
int browser_handle(const char *line);

/* Renderuj dokument i zapamietaj zrodlo (klik przycisku / brave js
   renderuja ponownie z opcjami). click_button -1 = brak.
   Zwraca 1 przy sukcesie. */
int browser_render_document(const char *url, const char *html, int html_len,
                            int click_button, const char *extra_js);
int browser_click_button(int index);       /* ponowny render z onclick */
int browser_run_js(const char *code);      /* ponowny render z extra JS */
void browser_clear_document(void);         /* strony brave:// bez DOM */

const char *browser_mode(void);            /* "ring 3 ELF" / fallback */
const char *browser_doc_title(void);
int browser_has_document(void);
int browser_line_count(void);
/* Linia renderu i: tekst + kolory 0xRRGGBB, bold, align 0/1/2, size 0-3. */
int browser_styled_line(int i, char *text, int max,
                        unsigned *fg, unsigned *bg,
                        int *bold, int *align, int *size);
int browser_link_count(void);
const char *browser_link_href(int i);
const char *browser_link_label(int i);
int browser_button_count(void);
const char *browser_button_label(int i);
int browser_console_count(void);
const char *browser_console_line(int i);
void browser_print_status(void);           /* silnik, tryb, statystyki DOM */
void browser_print_dom(void);              /* tytul, meta, linie renderu */
int browser_selftest(void);                /* test funkcjonalnosci, 1=PASS */
const char *browser_test_page_html(void);  /* brave://engine-test */

#endif
