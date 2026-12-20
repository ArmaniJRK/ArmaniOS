#ifndef AGENTS_H
#define AGENTS_H

/* Srodowisko VM/sandbox + agenci AI jako administratorzy ArmaniOS.
   Wszystkie rodzaje agentow przez jeden interfejs i model uprawnien:
   - local   : wbudowany agent regulowy (w kernelu),
   - serial  : zewnetrzny agent AI przez konsole szeregowa
               (protokol tekstowy/JSON "@agent ..."), domyslnie
               wylaczony - czlowiek wlacza: agents enable serial,
   - network : agent sieciowy (transport HTTP/HTTPS do dostawcy,
               wlaczany przez czlowieka),
   - script  : skrypty administracyjne w RAM.
   Role: agent-admin / agent-operator / agent-obserwator, lista
   dozwolonych komend per rola, log audytu, czlowiek moze odwolac
   agenta (agents revoke). Agent nie omija reguly newest-wins
   sterownikow i nie wykona halt/reboot bez roli admin. */

void kputs(const char *s);

/* Wykonanie komendy shella (kernel.c). Zwraca 1, jesli rozpoznana. */
int shell_execute(const char *line);

/* Inicjalizacja: wykrycie srodowiska, rejestr agentow, log startowy. */
void agents_init(void);

/* Komendy: vm, sandbox, agents ..., agent ..., protokol "@agent ...".
   Zwraca 1, jesli linia byla jedna z nich. */
int agents_handle(const char *line);

/* Komenda czlowieka w shellu: resetuje licznik rate-limit @agent. */
void agents_human_tick(void);

/* Linie okna aplikacji GUI "Agenci AI" (desktop.c rysuje je na
   pulpicie tekstowym i framebufferze). Zwraca liczbe linii. */
int agents_gui_lines(char lines[][72], int max_lines);

/* Ustaw filtr GUI (wszyscy|wbudowani|dodani|wlaczeni|wylaczeni).
   Zwraca 1, jesli filtr poprawny. */
int agents_gui_set_filter(const char *name);

/* Dopieszczony panel GUI Agentow (ROBIN 5.6): pola wyboru
   (filtr/rodzaj/rola/uprawnienie) sa rozwijanymi menu, a
   dodawanie/usuwanie agenta i nadawanie/odbieranie uprawnienia
   odbywa sie przyciskami +/- (klik myszy w desktop.c albo
   komendy agents gui dropdown|choose|plus|minus|perm-plus|
   perm-minus|toggle). desktop.c rysuje panel na podstawie
   tego stanu, bez zgadywania z linii tekstowych. */
enum agents_dropdown {
    AGENTS_DD_NONE = 0, AGENTS_DD_FILTER, AGENTS_DD_KIND,
    AGENTS_DD_ROLE, AGENTS_DD_PERM
};
struct agents_gui_state {
    char selected[24];
    char selected_kind[16];
    char selected_role[24];
    int selected_enabled;
    int selected_builtin;
    char filter[16];
    char new_kind[16];
    char new_role[24];
    char perm[16];
    char perm_label[48];
    int perm_on;
    int dropdown;
};
struct agents_gui_item {
    char name[24];
    char kind[16];
    char role[24];
    int enabled;
    int builtin;
    int selected;
};
void agents_gui_get_state(struct agents_gui_state *st);
int agents_gui_items(struct agents_gui_item *items, int max);
int agents_gui_dropdown_count(void);
void agents_gui_dropdown_option(int i, char *value, int vmax,
                                char *label, int lmax, int *current);

/* Szachy/samonauka (chess.c): lista agentow, stan i uprawnienie
   odczyt do gry agent-agent oraz wpis do logu audytu. */
int agents_chess_list(char names[][24], int max);
int agents_chess_info(const char *name, int *enabled, int *can_read);
void agents_chess_audit(const char *name, const char *result);
/* Klucze SSH agentow (6.2): kazdy agent ma wlasna pare
   Ed25519 (ssh-ed25519). Publiczny i odcisk SHA256 sa jawne
   (agents ssh list|show), seed prywatny zyje tylko w RAM
   albo zaszyfrowany w agenci.cfg na JRK (dodatkowe szyfrowanie
   kluczem crypto; cat konfiguracji nie pokazuje seeda).
   Regen tylko czlowiek/root (sudo agents ssh regen), audyt. */
int agents_ssh_ensure_all(void);
int agents_ssh_export_get(int i, char *name, int nmax,
                          unsigned *generation, unsigned *created,
                          unsigned char public_key[32],
                          unsigned char wrapped_seed[32]);
int agents_ssh_import(const char *name, unsigned generation,
                      unsigned created,
                      const unsigned char public_key[32],
                      const unsigned char wrapped_seed[32]);
void agents_ssh_mark_saved(void);
/* Klucz PUBLICZNY agenta i (7.4, np. wysylka do Google Cloud
   OS Login): nazwa, linia OpenSSH "ssh-ed25519 ...", odcisk
   SHA256, generacja, enabled. Zwraca 1, jesli slot i ma agenta
   z kluczem; seed prywatny nigdy nie wychodzi ta droga. */
int agents_ssh_public_get(int i, char *name, int nmax,
                          char *pubkey, int pmax,
                          char *fingerprint, int fmax,
                          unsigned *generation, int *enabled);

/* Trwalosc agentow (5.4): eksport/import rejestru agentow
   i wybranego dostawcy/modelu (bez kluczy API) dla persist.c. */
int agents_export_count(void);
int agents_export_get(int i, char *name, int nmax, char *kind, int kmax,
                      int *role, int *enabled, unsigned *perms,
                      int *builtin);
int agents_import(const char *name, const char *kind, int role,
                  int enabled, unsigned perms, int builtin);
const char *agents_provider_id_export(void);
const char *agents_provider_model_export(void);
int agents_provider_import(const char *id, const char *model);
const char *agents_provider_endpoint_export(void);
int agents_provider_endpoint_import(const char *url);

#endif
