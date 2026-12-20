#ifndef AGENTOS_H
#define AGENTOS_H

/* System ukierunkowany na zarzadzanie przez agentow (ROBIN 7.9).
   AgentOS laczy cele, kolejke zadan, polityke autonomii,
   samonauke kazdego agenta (bandyta UCB/epsilon-greedy,
   Q-learning/TD, EMA skutecznosci i ranking Elo) oraz szachy
   agent-agent (silnik i wagi TD z chess.c). Czlowiek/root
   zachowuje weto: zarzadzanie agentami, tryb, reset nauki,
   instalacja, zasilanie i operacje niszczace nie sa oddane
   autonomii. Kazde zadanie idzie przez agent_api_run, czyli
   uprawnienia per agent, SELinux i audyt. */

void kputs(const char *s);

/* Komendy: agentos/agentctl status|policy|goals|queue|plan|
   tick [force]|run [n]|mode [manual|supervised|agent-managed]|
   learn status|raport|agent <nazwa>|train [n]|
   reward <agent> <zadanie> ok|fail|reset|
   optimize [n]|snake [agent|turniej] [max]|
   chess [a1 a2 [max]|turniej|liga]|test.
   optimize: agenci probuja ulepszac system przy jak
   najmniejszych zasobach (eco: batch zapisow JRK, male
   bufory, tanie audyty); snake: agenci graja w Snake.
   Zwraca 1, jesli linia byla jedna z nich. */
int agentos_handle(const char *line);

/* Samotest algorytmow samonauki dla libs test libagentos. */
int agentos_selftest(void);

#endif
