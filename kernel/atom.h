#ifndef ATOM_H
#define ATOM_H
/* Atom - edytor/terminal GUI ArmaniOS jak na zdjeciu Armaniego:
   drzewo plikow po lewej, zakladki edytora (README.md), menu
   kontekstowe z "Open Terminal Here", panel terminala na dole.
   Framebuffer rysuje desktop.c (okno aplikacji 13), tu jest
   model stanu + odpowiednik tekstowy na serialu. */

void kputs(const char *s);

/* Komendy: atom [plik], atom terminal-here, atom open <plik>,
   atom tree. Zwraca 1, jesli obsluzona. */
int atom_handle(const char *line);

/* Linie okna GUI (tekst + framebuffer), zwraca liczbe linii. */
int atom_gui_lines(char lines[][72], int max_lines);

/* Biezacy plik w zakladce edytora i katalog terminala. */
const char *atom_current_file(void);
const char *atom_terminal_dir(void);

#endif
