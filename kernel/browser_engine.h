#ifndef BROWSER_ENGINE_H
#define BROWSER_ENGINE_H

/* Silnik przegladarki ArmaniOS (ROBIN 6.7): wspolny kod HTML/CSS/JS
   kompilowany do procesu userspace ring 3 (x86_64, user/browser_runtime.c)
   oraz do kernela jako fallback ARM/ARM64. Parser HTML buduje DOM,
   CSS robi kaskade selektorow i stylow inline, JavaScript wykonuje
   podzbior jezyka z dostepem do DOM przed layoutem. Wynik to protokół
   tekstowy: @title/@meta/@console/@link/@button oraz linie R ze stylem
   (kolory, pogrubienie, wyrownanie) dla GUI Brave. */

struct browser_engine_stats {
    int nodes;
    int rules;
    int scripts;
    int external_scripts;
    int links;
    int buttons;
    int console_lines;
    int errors;
    int rendered_lines;
};

struct browser_engine_options {
    int click_button;       /* -1 = brak, inaczej indeks przycisku */
    const char *extra_js;   /* dodatkowy skrypt (brave js), albo 0 */
};

/* Renderuje dokument HTML. Zwraca dlugosc protokolu w out albo -1. */
int browser_engine_render(const char *html, int html_len,
                          const struct browser_engine_options *options,
                          char *out, int out_cap,
                          struct browser_engine_stats *stats);

#endif
