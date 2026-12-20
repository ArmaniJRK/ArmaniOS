#ifndef SECURITY_H
#define SECURITY_H

/* Wszystkie zabezpieczenia wbudowane w kernel ROBIN (7.1).
   Warstwy, kazda realna i raportowana w "security status":
   - kompilator: stack canary (-fstack-protector-strong, guard
     losowany z TSC/timera przy starcie w boot asm), zerowanie
     zmiennych automatycznych, -fno-delete-null-pointer-checks,
     -fwrapv, format-security; x86_64 retpoline + CET endbr64,
     ARM64 branch-protection (PAC/BTI);
   - pamiec x86_64: W^X/NX jednolite tablice stron kernela
     (kod RO+X, rodata RO+NX, dane/stos/MMIO RW+NX, supervisor),
     CR0.WP, SMEP/SMAP/UMIP, proces ring 3: osobne PML4, W^X,
     guard page pod stosem, ASLR stosu, filtr syscalli
     (allowlista read/write/exit, limity, audyt odmow),
     walidacja wskaznikow usera (SMAP-aware copy), ELF bez RWX/
     PT_INTERP/GNU_STACK X, entry tylko w segmencie X,
     zerowanie stron procesu przy zwalnianiu;
   - CPU x86_64: IBRS/STIBP/SSBD wlaczane, gdy CPU zglasza,
     IBPB przy wejsciu/wyjsciu procesu ring 3, RDRAND/RDSEED
     jako zrodlo entropii CSPRNG;
   - CSPRNG kernela: DRBG SHA-256 zasilany RDRAND/RDSEED/TSC
     (x86_64), licznikiem timera (ARM/ARM64) i czasem RTC;
     security_random_bytes() dla crosslib/SSH/agentow;
   - integralnosc: SHA-256 sekcji .text+.rodata liczony przy
     starcie i weryfikowany (security integrity), sumy
     kontrolne sterownikow i pakietow getit, newest-wins;
   - polityka: SELinux MAC targeted, konta/sudo, role i
     uprawnienia agentow AI, lockdown, audyt zdarzen,
     firewall domyslny, ChaCha20 JRK, TLS 1.3 z weryfikacja CA;
   - prymitywy: porownanie w czasie stalym, bezpieczne
     zerowanie pamieci (nieoptymalizowane przez kompilator).
   Uczciwie: KASLR brak (staly adres ladowania; ASLR dotyczy
   stosu procesu), CET shadow stack wlaczany tylko przy
   wsparciu CPU (endbr64 jest w kodzie zawsze), MMU W^X na
   ARM/ARM64 brak (raportowane wprost), auto-update sprawdza
   manifest wbudowany (zrodlo sieciowe nie wpiete). */

void kputs(const char *s);

/* Inicjalizacja: CSPRNG, mitigacje CPU, integralnosc obrazu,
   audyt startowy, sprawdzenie aktualizacji jesli auto-update. */
void security_init(void);

/* Wolane raz na komende czlowieka: okresowe sprawdzenie
   aktualizacji (co 25 komend), jesli flaga auto-update wlaczona. */
void security_tick(void);

/* Komendy: security [status|test|integrity|mitigations|
   random [bajty]|log|lockdown on|off|auto-update on|off],
   update [status|check|apply <nazwa> <wersja>|auto on|off].
   Zwraca 1, jesli linia byla jedna z nich. */
int security_handle(const char *line);

/* Tryb lockdown: blokuje getit install/remove i agents enable. */
int security_lockdown_active(void);

/* Wpis do audytu zdarzen bezpieczenstwa (security log). */
void security_event(const char *msg);

/* Wypisz audyt (cat /var/log/audit.log w vfs.c). */
void security_print_log(void);

/* ---------- CSPRNG kernela ---------- */
void security_random_bytes(unsigned char *out, int len);
unsigned long long security_random_u64(void);
const char *security_entropy_source(void);

/* ---------- prymitywy bezpieczenstwa ---------- */
void security_secure_zero(void *ptr, int len);
int security_consttime_eq(const unsigned char *a,
                          const unsigned char *b, int len);

/* ---------- mitigacje CPU / integralnosc ---------- */
void security_ibpb(void);
int security_integrity_ok(void);
int security_selftest(void);

#endif
