#ifndef GITREPO_H
#define GITREPO_H

/* git-repo (narzedzie "repo" Google) w ArmaniOS, ROBIN 7.5.
   Komendy repo i git-repo (klasyfikacja: userspace, pakiet
   getit git-repo). Zarzadzanie wieloma repozytoriami git na
   podstawie manifestu XML (jak Android repo tool):
   - repo init -u <url-manifestu> [-b galaz] [-m plik.xml]
     zapisuje konfiguracje w /mnt/jrk/.repo/config,
   - repo sync pobiera manifest.xml (gdy URL konczy sie .xml,
     przez HTTP/HTTPS), parsuje remote/default/project,
     zapisuje liste projektow w .repo/projects.txt i marker
     kazdego projektu w .repo/<projekt>.txt,
   - repo list|status|manifest|forall pokazuje projekty,
   - repo sample zapisuje przykladowy manifest offline.
   Uczciwie: to nie jest pelny upstream git-repo (Python) -
   ArmaniOS nie ma jeszcze protokolu git (clone/fetch/push
   obiektow pack), wiec sync przygotowuje strukture .repo
   i liste projektow z adresami remote/revision, ale nie
   klonuje zawartosci repozytoriow. Manifest z repozytorium
   git (np. android.googlesource.com/platform/manifest)
   trzeba podac jako bezposredni URL pliku .xml albo
   zaimportowac z JRK: repo manifest import <plik.xml>. */

void kputs(const char *s);

/* Selftest: parser manifestu XML i budowanie adresow
   remote. 1 = PASS (bez sieci). */
int gitrepo_selftest(void);

/* Komendy repo/git-repo. Zwraca 1, jesli linia byla jedna
   z nich. */
int gitrepo_handle(const char *line);

#endif
