#ifndef SNAKE_H
#define SNAKE_H

/* Gra Snake wbudowana w ArmaniOS (kernel 0.9).
   Plansza tekstowa na serialu, sterowanie WASD/strzalkami,
   jeden klawisz = jeden krok weza (serial jest blokujacy, wiec
   gra jest turowa - uczciwie, bez udawania czasu rzeczywistego).
   q = wyjscie, wynik i koniec gry wypisywane na konsoli. */

void kputs(const char *s);

/* Komenda: snake. Zwraca 1, jesli linia byla komenda gry. */
int snake_handle(const char *line);

/* Linie okna GUI Snake po grze (plansza koncowa + wynik). */
int snake_gui_lines(char lines[][72], int max_lines);

#endif
