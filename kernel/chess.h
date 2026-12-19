#ifndef CHESS_H
#define CHESS_H

/* Szachy ArmaniOS (kernel ROBIN 3.5): pelna logika gry
   (roszada, bicie w przelocie, promocja, szach/mat/pat, remis
   50 ruchow i przez powtorzenia), terminal + GUI na pulpicie,
   silnik agenta minimax alfa-beta (glebokosc 2-3) oraz prosta
   samonauka wszystkich agentow: kazdy agent ma wlasne wagi
   oceny (material, mobilnosc, bezpieczenstwo krola, centrum),
   aktualizowane po partii regula TD-podobna na podstawie wyniku.
   Uczciwie: to proste algorytmy w kernelu, nie siec neuronowa.
   Pamiec strategii: RAM + zapis na JRK, jesli zamontowany. */

void kputs(const char *s);

/* Komendy: szachy/chess [gui|nowa|plansza|ruch <e2e4>|<e2e4>|
   cofnij|vs <agent>|auto <agent1> <agent2> [max]|turniej|
   partia|nauka] oraz agents learn status|raport|reset.
   Zwraca 1, jesli linia byla jedna z nich. */
int chess_handle(const char *line);

/* Linie okna GUI "Szachy" (desktop.c rysuje je tekstowo). */
int chess_gui_lines(char lines[][72], int max_lines);

/* Plansza dla framebuffera: pieces[64] od a8 do h1, znaki figur
   PNBRQK (biale) / pnbrqk (czarne) / '.' puste pole; status
   to krotki opis partii (ruch, gracze, wynik). */
void chess_gui_board(char pieces[64], char *status, int status_max,
                     char *detail, int detail_max);

#endif
