#ifndef APP_ENGINE_H
#define APP_ENGINE_H
/* Silnik aplikacji userspace (ROBIN 6.8): czysty freestanding C,
   ten sam kod w procesie ring 3 (user/app_runtime.c) i jako
   fallback kernela ARM/ARM64. Logika aplikacji nie dotyka
   sprzetu; kernel zostawia compositor, sterowniki i uslugi
   uprzywilejowane. */
int app_engine_run(const char *app, const char *args,
                   char *out, int out_cap);
int app_engine_selftest(void);
#endif
