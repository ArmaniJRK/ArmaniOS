#ifndef AGENTLIB_H
#define AGENTLIB_H

/* Biblioteki zarzadzania systemem dla agentow AI (kernel 2.7).
   Jedna biblioteka = jedna dziedzina zarzadzania, dostepna:
   - z Pythona: import armanios; armanios.getit("list") itd.
     (modul armanios jest tez dostepny bez importu, zeby agent
     serial mogl uzyc python -c bez srednikow),
   - z C: agent_api_run("nazwa-agenta", "getit list"),
   - z shella: agents lib / agents lib <nazwa> / agentlib.
   Kazde wywolanie idzie przez uprawnienia per agent
   (odczyt/getit/siec/dyski/power/security) i log audytu;
   zarzadzanie agentami (agents add/perm/enable/revoke/apikey)
   jest zawsze tylko dla czlowieka/root - biblioteka tego nie
   omija, takze przez komendy zagniezdzone z Pythona/armash. */

void kputs(const char *s);

struct agent_lib {
    const char *name;     /* dziedzina, np. "getit" */
    const char *perm;     /* wymagane uprawnienie agenta */
    const char *base;     /* komenda shella dziedziny */
    const char *desc;     /* opis po polsku (ASCII) */
    const char *example;  /* przyklad Python */
};

int agentlib_count(void);
const struct agent_lib *agentlib_get(int i);
const struct agent_lib *agentlib_find(const char *name);

/* Komendy: agents lib [nazwa|example <nazwa>], agents libs,
   agentlib [list|<nazwa>|example <nazwa>]. Zwraca 1, jesli
   linia byla jedna z nich. */
int agentlib_handle(const char *line);

/* ---- C API dla agentow (implementacja: agents.c) ---- */
/* Wykonaj komenda jako nazwany, wlaczony agent: kontrola
   uprawnien + audyt. Zwraca 1, jesli wykonano. */
int agent_api_run(const char *agent_name, const char *cmd);
/* Bramka komend zagniezdzonych: gdy trwa wykonanie w imieniu
   agenta (np. Python/armash uruchomiony przez agenta), kazda
   komenda shella jest sprawdzana wzgledem uprawnien tego
   agenta. Bez kontekstu agenta zwraca 1. */
int agent_api_gate(const char *cmd);
/* Nazwa agenta, w ktorego imieniu trwa wykonanie, albo "". */
const char *agent_api_current(void);

#endif
