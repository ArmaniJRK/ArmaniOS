#ifndef BUSYBOX_H
#define BUSYBOX_H
/* BusyBox ArmaniOS: jeden program, wiele apletow w stylu
   BusyBox (ls/cat/echo/cp/mv/rm/mkdir/ps/kill/grep/sed/awk/sh).
   Applety deleguja do istniejacych komend kernela albo dzialaja
   na plikach JRK; uprawnienia jak zwykle komendy (kill: sudo). */
void kputs(const char *s);
int busybox_handle(const char *line); /* busybox ... / uname */
#endif
