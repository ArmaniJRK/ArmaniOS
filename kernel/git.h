#ifndef GIT_H
#define GIT_H

/* git w ArmaniOS, ROBIN 7.6. Lokalne repozytorium na JRK
   (/mnt/jrk/.git: HEAD, config, index, log, branches) z
   lancuchem commitow SHA-256 (hash = SHA-256 rodzica,
   wiadomosci i zawartosci indeksu). Komendy: init, status,
   add, commit -m, log, branch, checkout, config, remote,
   show, diff, test, version. Klasyfikacja: userspace,
   pakiet getit git, biblioteka libgit.
   Agent: odczyt (status/log/branch/show/diff/config list/
   remote -v) wymaga uprawnienia odczyt, zapisy (init/add/
   commit/checkout/config set/remote add) uprawnienia git;
   kazde wykonanie przez agenta idzie do audytu.
   Uczciwie: to nie jest pelny upstream git - brak protokolu
   sieciowego (clone/fetch/push obiektow pack), merge/rebase
   i formatu obiektow zgodnego z upstream; remote origin jest
   zapisywany w config, ale push/pull nie wysylaja danych.
   Do wielu repozytoriow sluzy git-repo (repo, manifest XML). */

void kputs(const char *s);

/* Selftest: hash commita i lancuch rodzicow (bez JRK/sieci).
   1 = PASS. */
int git_selftest(void);

/* Komenda git. Zwraca 1, jesli linia byla nia. */
int git_handle(const char *line);

#endif
