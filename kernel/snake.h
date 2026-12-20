#ifndef SNAKE_H
#define SNAKE_H

/* Gra Snake wbudowana w ArmaniOS (kernel 0.9).
   Plansza tekstowa na serialu, sterowanie WASD/strzalkami,
   jeden klawisz = jeden krok weza (serial jest blokujacy, wiec
   gra jest turowa - uczciwie, bez udawania czasu rzeczywistego).
   q = wyjscie, wynik i koniec gry wypisywane na konsoli. */

void kputs(const char *s);

/* Komendy: snake (czlowiek), snake auto [agent] [max]
   (agent gra sam: BFS do jedzenia albo zachlannie, bez alokacji),
   snake test. Zwraca 1, jesli linia byla komenda gry. */
int snake_handle(const char *line);

/* Wynik gry agenta (ROBIN 7.9): deterministyczna, mala plansza,
   stale bufory - celowo jak najmniej zasobow. */
struct snake_agent_result {
    int score, len, steps, food, over;
};
int snake_agent_play(const char *name, int seed, int max_steps,
                     struct snake_agent_result *out);
int snake_agent_selftest(void);

/* Linie okna GUI Snake po grze (plansza koncowa + wynik). */
int snake_gui_lines(char lines[][72], int max_lines);

#endif
