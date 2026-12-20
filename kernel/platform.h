#ifndef PLATFORM_H
#define PLATFORM_H

/* Rejestr platform ArmaniOS (ROBIN 7.8): kernel ROBIN oraz
   instalowalne wydanie Linux (Debian) dla amd64, arm64, armhf
   i riscv64. Jedno zrodlo prawdy dla komendy platform,
   dokumentacji i skryptu linux/build-iso.sh. */

void kputs(const char *s);

/* Komendy: platform/platforms [list|show <arch>|current|test].
   Zwraca 1, jesli linia byla jedna z nich. */
int platform_handle(const char *line);

#endif
