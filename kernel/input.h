#ifndef INPUT_H
#define INPUT_H
/* Wejscie PS/2 (i8042) na x86_64: klawiatura i mysz w trybie
   polling (kernel nie ma jeszcze IDT/przerwan). Bajty z portu
   0x60 rozrozniane bitem AUX (0x20) statusu 0x64: klawiatura ->
   scancodes set 1 tlumaczone na znaki, mysz -> pakiety 3-bajtowe
   (ruch + przyciski). Serial/UART dziala rownolegle i dalej jest
   glowna konsola; na ARM/ARM64 (QEMU virt, brak i8042) wejscie
   jest uczciwie tylko przez serial PL011. */

void kputs(const char *s);

/* Kody specjalne zwracane przez input_poll_char (poza ASCII). */
#define KEY_UP    256
#define KEY_DOWN  257
#define KEY_LEFT  258
#define KEY_RIGHT 259
#define KEY_HOME  260
#define KEY_END   261
#define KEY_DEL   262

/* Inicjalizacja i8042 (self-test, wlacz porty, klawiatura 0xF4,
   mysz: domyslne ustawienia + raportowanie 0xF4). Zwraca bitmaske:
   1 = klawiatura gotowa, 2 = mysz gotowa. ARM: 0. */
int input_init(void);
int input_kbd_ready(void);
int input_mouse_ready(void);

/* Nieblokujaco: -1 = brak znaku, inaczej znak ASCII albo KEY_*. */
int input_poll_char(void);

/* Stan myszy: pozycja w ukladzie framebuffera 1024x768, przyciski
   (bit0 lewy, bit1 prawy, bit2 srodkowy). input_mouse_moved()
   zwraca 1 raz po kazdym ruchu (do odswiezenia kursora). */
void input_mouse_state(int *x, int *y, int *buttons);
int input_mouse_moved(void);
/* Zdarzenie klikniecia (nacisniecie lewego przycisku): 1 = bylo,
   wspolrzedne w x/y. Zdarzenie jest konsumowane. */
int input_mouse_click(int *x, int *y);
/* Liczba pakietow myszy i znakow z klawiatury od startu (dowod
   dzialania w komendzie 'input'). */
void input_counters(unsigned *kbd_chars, unsigned *mouse_packets);

/* Komenda shella: input [status]. Zwraca 1, jesli obsluzona. */
int input_handle(const char *line);

#endif
