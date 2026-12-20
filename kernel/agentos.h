#ifndef AGENTOS_H
#define AGENTOS_H

/* System ukierunkowany na zarzadzanie przez agentow (ROBIN 8.5).
   AgentOS laczy cele, kolejke zadan, polityke autonomii oraz
   samonauke kazdego agenta we WSZYSTKICH dziedzinach systemu
   (24 dziedziny: od zdrowia, bezpieczenstwa, sieci, plikow,
   dyskow, pakietow, GUI, multimediow, przegladarki, komunikacji,
   kodowania, danych, urzadzen i LLM po szachy i Snake), a nie
   tylko w grach. Algorytmy: bandyta UCB/epsilon-greedy,
   Q-learning/TD, EMA skutecznosci i ranking Elo. Kazda komenda
   wykonana przez agenta (agent_api_run/agents exec, takze odmowa
   uprawnien i nieznana komenda) jest klasyfikowana do dziedziny
   i zasila profil agenta; szachy maja dodatkowo wlasne wagi TD
   w chess.c. Czlowiek/root zachowuje weto: zarzadzanie agentami,
   tryb, reset nauki, instalacja, zasilanie i operacje niszczace
   nie sa oddane autonomii. Kazde zadanie idzie przez
   agent_api_run, czyli uprawnienia per agent, SELinux i audyt;
   samonauka nigdy nie zmienia uprawnien. */

void kputs(const char *s);

/* Komendy: agentos/agentctl status|policy|goals|queue|plan|
   tick [force]|run [n]|mode [manual|supervised|agent-managed]|
   learn status|raport|agent <nazwa>|train [n]|lessons|
   reward <agent> <dziedzina> ok|remis|fail|reset|
   code langs|create <agent> <jezyk> [nazwa]|
   compile|run <agent> <jezyk>|
   teach <agent> <dziedzina> <notatka>|lessons|test|
   learn experience|share <agent> [dziedzina]|identity|
   optimize [n]|snake [agent|turniej] [max]|llm|
   chess [a1 a2 [max]|turniej|liga]|test.
   optimize: agenci probuja ulepszac system przy jak
   najmniejszych zasobach (eco: batch zapisow JRK, male
   bufory, tanie audyty); snake: agenci graja w Snake.
   code (8.4): agenci tworza skrypty (kod write, uprawnienie
   kod), kompilują i uruchamiaja programy we wszystkich
   jezykach (armash/Python/Cython/C/Rust/Kotlin/Ruby/
   JavaScript/Node.js/Java/HTML, uprawnienie jezyki) z
   bibliotek crosslib/libs i repozytoriow getit/pip/cargo/npm;
   kazdy krok przez agent_api_run (SELinux, audyt, samonauka).
   Blad jednego agenta uczy pozostalych: wspolny rejestr
   lekcji, Q dziedziny innych -15, ostrzezenie przed
   powtorzeniem tej samej komendy (learn lessons).
   Zwraca 1, jesli linia byla jedna z nich. */
int agentos_handle(const char *line);

/* Samonauka do wszystkiego (8.1): obserwacja wyniku dzialania
   agenta. agentos_learn_observe klasyfikuje komende do jednej
   z 24 dziedzin; result: +1 sukces, 0 remis/czesciowy, -1 blad
   albo odmowa. Komendy sterujace sama nauka/kolejka (agentos
   learn|tick|run|optimize|snake|chess) sa pomijane, zeby nie
   liczyc tego samego dzialania dwa razy - ucza je zadania
   wykonywane w srodku. */
void agentos_learn_observe(const char *agent, const char *cmd,
                           int result);
void agentos_learn_observe_domain(const char *agent,
                                  const char *domain, int result);

/* Samotest algorytmow samonauki dla libs test libagentos. */
int agentos_selftest(void);

/* Lekcje z bledow (8.4): ostrzezenie przed powtorzeniem komendy,
   ktora juz zawiodla innego agenta. Wola agents.c w agent_exec
   przed wykonaniem; nie blokuje, uczy. */
void agentos_lesson_warn(const char *agent, const char *cmd);

/* Doswiadczenie mentorow (8.5): wskazowka przed pierwsza proba
   komendy, ktora inny agent juz wykonal z sukcesem; uczy tylko
   nowicjuszy dziedziny (proby=0). Agenci sa wbudowani w kernel
   i jednoczesnie uzytkownikami agent-<nazwa> (agentos identity). */
void agentos_experience_hint(const char *agent, const char *cmd);

#endif
