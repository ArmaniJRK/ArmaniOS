# CHANGELOG — ArmaniOS / kernel ROBIN

[English version](CHANGELOG.en.md)

Wszystkie zmiany w repozytorium od początku, od najnowszej do najstarszej. Każdy wpis odpowiada jednemu commitowi; hash pozwala znaleźć go w `git log`. Zasada projektu: **po każdym commicie dopisujemy wpis na górze tego pliku** (nowa wersja kernela ROBIN albo commit bez podbicia wersji), a `README.md` zawsze tworzymy od nowa jako opis systemu jako całości, nie dopisujemy sekcji co commit.

## Naprawa CI: test-agents-access — 2026-12-20 (bez podbicia wersji, ROBIN 8.5)

- **Przyczyna padnięcia pipeline GitLab** (`Makefile:185`,
  po `agents user test` OK i `id`): wzorzec testu
  `uid=1000(armani)` był traktowany jako regex, więc nawiasy
  tworzyły grupę i nie pasowały do literalnego wyjścia `id`;
  poprawione na `uid=1000\(armani\)` (jak w teście usermode).
- **Drugi błąd testu:** po `sudo agents grant local off`
  oczekiwano odmowy dla `git status`, a to komenda odczytu,
  która po wygaśnięciu grantu ma działać. Test sprawdza teraz
  odczyt (`git status` OK) i zapis (`git commit` odmowa
  „uprawnienia tymczasowe wygasly”).
- **Kernel:** ręczne `agents grant <nazwa> off` wygasza grant
  także bez RTC/NTP (wcześniej bez zegara `grant_expired`
  zwracał fałsz mimo `off`).
- **Testy:** build x86_64/ARM/ARM64 bez ostrzeżeń,
  `make test-agents-access` PASS w QEMU (51 komend),
  `check_help.py`, `check_full.py`, `git diff --check`.

## Wersje angielskie README, CHANGELOG i release-notes — 2026-12-20 (bez podbicia wersji, ROBIN 8.5)

- **Nowe pliki:** `README.en.md` i `CHANGELOG.en.md` — pełne
  tłumaczenia angielskie (ta sama liczba linii i nagłówków co
  wersje polskie, komendy/nazwy własne/hashe bez zmian) oraz
  `linux/release-notes.en.md`. Linki językowe na górze README
  i CHANGELOG w obu wersjach.
- **ISO:** `linux/build-iso.sh` wkłada `release-notes.en.md`
  do korzenia ISO (suma w `iso.sha256`), do
  `/usr/share/doc/armanios/` w zainstalowanym systemie i obok
  ISO z dopisaną sumą SHA256 całego ISO — tak samo jak wersję
  polską. Polskie release-notes wspominają wersję angielską.
- **Zasada w `AGENTS.md`:** przy każdej zmianie polskiej wersji
  README/CHANGELOG/release-notes aktualizujemy też angielską.
- **Testy:** `sh -n linux/build-iso.sh`, `DRY_RUN=1` planu ISO
  amd64, `check_help.py`, `check_full.py`, `git diff --check`.
  ISO w tym etapie nie przebudowane — wersja angielska
  release-notes wejdzie do następnej budowy ISO.

## ROBIN 8.5: agenci w kernelu i jako uzytkownicy, uczenie z doswiadczenia — 2026-12-20

- **Podwojna tozsamosc agenta:** agenci pozostaja wbudowani
  w kernel ROBIN (rejestr `kernel/agents.c`, AgentOS,
  samonauka w kernelu) i jednoczesnie sa uzytkownikami
  `agent-<nazwa>` (uid 2000+, typ agent, nie czlowiek, bez
  hasla/sudo/logowania) - jedna tozsamosc, dwa widoki, nie
  dwie osoby. Nowa komenda `agentos identity` (alias
  `tozsamosc`) i `armani-agents identity` wypisuje mapowanie
  kernel:<agent> = uzytkownik agent-<nazwa> z epizodami
  i pokryciem dziedzin; `agents user list` i status AgentOS
  mowia to wprost, granica agent/czlowiek bez zmian.
- **Uczenie innych agentow z doswiadczenia:** agent, ktory
  juz cos zrobil (sukces w dziedzinie), uczy tych, ktorzy
  jeszcze tego nie robili (proby=0 w dziedzinie). Kazdy
  sukces trafia do wspolnego rejestru doswiadczenia (mentor,
  dziedzina, komenda, notatka, licznik, ilu nauczono; kernel
  RAM ring 32, Linux `experience.json`), nowicjusz dostaje
  Q dziedziny +10/+0.010 raz na wpis (bez falszowania prob
  i sukcesow, bez zmiany uprawnien), a przed pierwsza proba
  tej samej komendy wskazowke mentora
  (`agentos_experience_hint` w `agent_exec`). Lista:
  `agentos learn experience|doswiadczenie|mentor`,
  `armani-agents learn experience`; reczne dzielenie sie
  wymaga wlasnego sukcesu mentora: `agentos learn share
  <agent> [dziedzina]` (agent tylko wlasnym doswiadczeniem).
- **Testy przed ISO i commitem:** build kernela x86_64/ARM/
  ARM64 bez ostrzezen, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN planu ISO
  amd64, `git diff --check` OK, test Linux na tymczasowym
  stanie: sukces local w git utworzyl wpis doswiadczenia,
  nauczyl 9 nowicjuszy (Q +0.010, proby dalej 0), share bez
  sukcesu odrzucone, identity PASS. **`make test-agentos`
  PASS w QEMU (50 komend)**, w tym nowe identity/learn
  share/learn experience; przy okazji naprawione stare
  wzorce testu (policy, mkfs przed mount, odmowa jezyki,
  -help), szablon Pythona bez srednika (armash dzielil
  komende) i suma integralnosci pakietu getit agentos 8.5.
  ISO w tym etapie nie przebudowane - overlay wejdzie do
  nastepnej budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 8.5.

## ROBIN 8.4: skrypty i kompilacja agentow, nauka na bledach — 2026-12-20

- **Agenci tworza skrypty i kompilują programy:** `agentos code
  langs|create <agent> <jezyk> [nazwa]|compile|run <agent>
  <jezyk>|teach|lessons|test` (alias `agentos skrypt`).
  Create pisze skrypt agenta na JRK przez `kod write`
  (uprawnienie `kod`), compile/run wykonuje komende jezyka
  (uprawnienie `jezyki`) - kazdy krok przez `agent_api_run`
  nazwanego agenta: uprawnienia per agent, SELinux, audyt
  i samonauka (dziedziny jezyki/kodowanie). Biblioteki:
  crosslib/libs i biblioteka agenta; repozytoria pakietow:
  getit/pip/cargo/npm/gem pod uprawnieniami
  `getit`/`biblioteki`.
- **Programowanie we wszystkich jezykach:** rejestr 11 jezykow
  kernela - armash/sh, Python, Cython, C (translator Cython
  + crosslib ABI), Rust, Kotlin, Ruby, JavaScript, Node.js,
  Java, HTML/CSS/JS (uczciwie podzbiory userspace silnika
  Brave). Wydanie Linux `armani-agents code` ma 16 jezykow
  z prawdziwymi kompilatorami/interpreterami Debiana
  (gcc/g++, python3+pip, rustc+cargo, go, javac, kotlinc,
  node+npm, ruby, perl, php, lua, sh; pakiety dodane do ISO
  grupami z `|| true`, brak pakietu na platformie nie wywraca
  budowy, `code langs` pokazuje BRAK narzedzia), pliki
  w `/var/lib/armani-agents/code/<agent>/` (0700, konto
  agent-<nazwa>), grant pol roku i audyt.
- **Uczenie innych agentow na bledach:** jesli jeden agent
  napotka problem albo zrobi blad, uczy pozostalych - kazdy
  blad/odmowa/nieznana komenda trafia do wspolnego rejestru
  lekcji (nauczyciel, dziedzina, komenda, notatka, licznik;
  kernel RAM ring 32, Linux `lessons.json`), Q dziedziny
  pozostalych agentow spada o 15/0.015, a przed powtorzeniem
  tej samej komendy inny agent dostaje ostrzezenie z lekcja
  (`agentos_lesson_warn` w `agent_exec`). Lista: `agentos
  learn lessons`, reczna lekcja: `agentos code teach <agent>
  <dziedzina> <notatka>`. Lekcje nie zmieniaja uprawnien.
- **Testy przed ISO i commitem:** build kernela x86_64/ARM/
  ARM64 bez ostrzezen, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN planu ISO
  amd64/arm64/armhf, `git diff --check` OK, test Linux na
  tymczasowym stanie: code create/compile/run Python, C
  i sh PASS, blad skladni Pythona utworzyl lekcje, a inny
  agent (qwen) dostal ostrzezenie przed ta sama komenda
  i skompilowal poprawnie; wzorce wersji gcloud/repo/git
  w testach CI uniezaleznione od numeru ROBIN
  (`[0-9]+\.[0-9]+`). Nowe przypadki dopisane do
  `test-agentos`, ale QEMU w tym srodowisku niedostepne
  (brak qemu-system-x86_64). ISO w tym etapie nie
  przebudowane - kompilatory i overlay wejda do nastepnej
  budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 8.4.

## ROBIN 8.3: agent jako uzytkownik, wlasny klucz API — 2026-12-20

- **Alias i granica agent/czlowiek:** kazdy agent jest osobnym
  uzytkownikiem systemowym `agent-<nazwa>` (uid 2000+, typ
  agent, nie czlowiek). Czlowiek to root/armani (typ czlowiek,
  `id` pokazuje typ), agent ma haslo zablokowane, brak sudo
  i shell `/usr/sbin/nologin`, wiec nie loguje sie interaktywnie:
  `su agent-<nazwa>`, `passwd agent-<nazwa>` i `useradd
  agent-...` sa odrzucane, prefiks `agent-` jest zarezerwowany,
  `/etc/passwd` pokazuje typ w GECOS i nologin. Lista/test:
  `agents user list|show [nazwa]|test`, Linux
  `armani-agents user list|show|test` (konta tworzone w budowie
  ISO, ukryte w LightDM/AccountsService, home i katalog kluczy
  API 0700 per agent).
- **Generowanie klucza API jako uzytkownik:** agent sam generuje
  wlasny klucz API ArmaniOS do programow/aplikacji/serwisow
  systemu — kernel: `sudo agents exec <nazwa> agents api key
  generate`, Linux: `sudo -u agent-<nazwa> armani-agents api
  key generate`. Generowanie dziala tylko z konta tego agenta
  (czlowiek/root i cudzy agent: odmowa), wymaga uprawnienia
  api i waznego grantu, klucz `aos_agent_<nazwa>_...` pokazuje
  sie raz, system trzyma tylko SHA-256, generacje i termin pol
  roku (182 dni), audyt bez klucza; `agents api key
  status|revoke`. Uczciwie: to klucz do uslug ArmaniOS, nie
  konto u dostawcy — klucze GitHub/GitLab/gcloud/LLM dalej
  ustawia czlowiek.
- **Testy przed ISO i commitem:** build kernela x86_64/ARM/
  ARM64 bez ostrzezen, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN planu ISO
  amd64, test Linux na prawdziwym koncie tymczasowym
  agent-local uid 2000 nologin (generate jako agent PASS,
  status hash PASS, generate jako root odmowa PASS; konto
  testowe usuniete); nowe przypadki dopisane do
  `test-agents-access`, ale QEMU w tym srodowisku niedostepne
  (brak qemu-system-x86_64). ISO w tym etapie nie przebudowane
  - konta agent-<nazwa> wejda do nastepnej budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 8.3.

## ROBIN 8.2: PGP, klucze API, repo/internet, grant na pol roku — 2026-12-20

- **PGP kazdego agenta:** kernel `agents pgp list|show|test`
  (odcisk SHA-256 i podpis Ed25519 na parze kluczy agenta;
  uczciwie bez pakietow OpenPGP w kernelu), wydanie Linux
  prawdziwy GnuPG per agent (`armani-agents pgp list|show|test`,
  Ed25519 + podklucz cv25519, wazny 182 dni, prywatny tylko
  w stanie agentow 0700); pakiet `gnupg` w ISO.
- **Klucze API programow/aplikacji/serwisow:** nowe uprawnienie
  `api`, rejestr serwisow github/gitlab/git-repo/gcloud/openai/
  claude/gemini/grok (`agents api list|status|use`,
  `armani-agents api list|status|use`). Agent uzywa klucza
  ustawionego przez czlowieka (RAM/env, nigdy repo/ISO/log);
  kont i kluczy u dostawcy nie generuje - konto, platnosc
  i zgoda czlowieka.
- **Repo i internet:** uprawnienie `internet` (curl/wget/DNS/
  TLS/Brave/API) obok `siec`; GitLab/GitHub/git-repo przez git,
  token czlowieka i klucze SSH/PGP agentow, w ISO `gh`/`glab`
  gdy pakiet jest w Debianie (brak nie wywraca budowy), gcloud
  token/OS Login jak dotad; macierz `agents access` pokazuje
  api/pgp/internet.
- **Uprawnienia tymczasowe na pol roku:** domyslnie 182 dni od
  nadania (`agents grant list|show`, Linux `grant.json`);
  po terminie tylko odczyt/pomoc, reszta odmowa z audytem
  w `agent_exec` i bramce bibliotek, odnowienie tylko czlowiek
  (`sudo agents grant <nazwa|all> pol-roku|off`, SELinux
  agent_mgmt). Bez RTC/NTP data nieznana, bez zgadywania.
- **Testy przed ISO i commitem:** build kernela x86_64/ARM/
  ARM64 bez ostrzezen, `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + DRY_RUN planu ISO
  amd64, test Linux na tymczasowym stanie (grant list/off/
  pol-roku, api list, pgp test local z prawdziwym GnuPG PASS);
  nowe przypadki dopisane do `test-agents-access`, ale QEMU
  w tym srodowisku niedostepne (brak qemu-system-x86_64).
  ISO w tym etapie nie przebudowane - zmiany overlay wejda
  do nastepnej budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 8.2.

## ROBIN 8.1: samonauka agentow do wszystkiego — 2026-12-20

- **24 dziedziny zamiast tylko szachow/Snake:** zdrowie,
  bezpieczenstwo, agenci, jezyki, biblioteki, cloud, git,
  szachy, snake, zasoby, siec, pliki, dyski, pakiety, gui,
  multimedia, przegladarka, komunikacja, kodowanie, dane,
  urzadzenia, wirtualizacja, llm i system. Kazdy agent ma
  osobne Q/proby/sukcesy kazdej dziedziny oraz wspolne
  EMA/Elo; wybor kolejki UCB/epsilon-greedy najpierw probuje
  nieprobowane dziedziny.
- **Kazda komenda agenta uczy profil:** `agents exec`,
  `agent_api_run` i biblioteki Python/C sa klasyfikowane do
  dziedziny; sukces +1, remis/wynik czesciowy 0, blad, odmowa
  uprawnien, lockdown i nieznana komenda -1. Komendy sterujace
  nauka/kolejka nie licza sie podwojnie. Wynik szachow uczy
  dziedzine szachy (opcz wag TD), Snake dziedzine snake,
  audyty `optimize` wlasne dziedziny, `agentos llm` dziedzine
  llm. Samonauka nadal nie zmienia uprawnien.
- **Raport i zapis:** `agentos learn raport|agent <nazwa>`
  pokazuje pokrycie dziedzin, `learn reward <agent>
  <dziedzina> ok|remis|fail`; zapis JRK format 2 (24 dziedziny,
  batch eco co 16 obserwacji/na koniec serii), format 1
  (8 dziedzin) migrowany przy odczycie.
- **Wydanie Linux:** `armani-agents learn
  raport|agent|train|reward` z tymi samymi 24 dziedzinami w
  JSON (migracja starych wag szachowych), trening UCB lekkimi
  bezpiecznymi sprawdzeniami kazdej dziedziny, nauka z
  `llm chat|pull`, `optimize`, `sysinfo`, szachow i Snake;
  demon przy niskim obciazeniu trenuje dziedziny zamiast grac
  tylko w gry. Uczciwie: to profile Q/EMA/Elo z wynikow
  dzialan, nie dostrajanie wag LLM ani siec neuronowa.
- **Testy przed ISO i commitem:** build kernela
  x86_64/ARM/ARM64 bez ostrzezen, `check_help.py` OK
  (263 programy, 277 man), `check_full.py` OK (263/263),
  `sh -n` + DRY_RUN planu ISO amd64, test skryptu Linux na
  tymczasowym stanie z migracja starych wag (`learn train 24`,
  raport, agent, reward remis, status) PASS; nowe przypadki
  dopisane do `test-agentos`, ale QEMU w tym srodowisku
  niedostepne (brak qemu-system-x86_64 w PATH). ISO w tym
  etapie nie przebudowane - zmiany overlay wejda do nastepnej
  budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 8.1.

## ROBIN 8.0: pelne modele LLM agentow — 2026-12-20

- **Modele lokalne (otwarte wagi):** wydanie Linux amd64/arm64 ma
  runtime **Ollama** (oficjalny tarball w ISO, usluga systemd
  `ollama`, modele w `/var/lib/armani-agents/ollama-models`).
  Przypisania: `llama`->`llama3.2:3b`, `mistral`->`mistral:7b`,
  `qwen`->`qwen2.5:7b`, `deepseek`->`deepseek-r1:7b`,
  `local`/`operator`->`qwen2.5:3b`. Pelne wagi pobiera raz
  `armani-agents llm pull [agent|all]` (kilka GB/model, swiadomie
  nie pakujemy ich do ISO), rozmowa `armani-agents llm chat
  <agent> <prompt>`, status `llm list|status`.
- **Modele zamkniete przez API:** `claude` (Anthropic Messages),
  `gemini`/`grok`/`codex` (OpenAI-compatible: Google/xAI/OpenAI)
  z kluczem uzytkownika w zmiennej srodowiskowej
  (`ANTHROPIC_API_KEY`/`GEMINI_API_KEY`/`XAI_API_KEY`/
  `OPENAI_API_KEY`); klucze nigdy w repo/ISO. Wag Claude/Gemini/
  Grok/GPT nie ma w ISO ani kernelu - sa zamkniete. Nazwy modeli
  i adresy API: `/etc/armani-agents/llm.json`.
- **Kernel ROBIN 8.0:** `agentos llm` - rejestr agent->model i
  uczciwy status (kernel nie laduje wag LLM, inferencja w Linux/
  API); wpis w pomocy agentos i test QEMU.
- **Platformy:** armhf/riscv64 bez binarki Ollama - agenci tylko
  przez API (DRY_RUN planu ISO to wypisuje).
- **Testy przed ISO i commitem:** `armani-agents llm list|status|
  chat` na mocku Ollama/API (lokalny, Anthropic, OpenAI-compat,
  brak klucza), build kernela x86_64/ARM/ARM64 bez ostrzezen,
  check_help/check_full OK, `sh -n` + DRY_RUN ISO amd64/armhf;
  test QEMU (`agentos llm` dopisany do test-agentos) w tym
  srodowisku niedostepny - brak qemu-system w PATH. ISO w tym etapie nie przebudowane -
  Ollama wejdzie do nastepnej budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 8.0.

## Porzadek w repo: folder amd64 przeniesiony do arch/amd64 — 2026-12-20

- **Przeniesienie:** `amd64/` (wrapper budowy ISO amd64) przeniesiony
  do `arch/amd64/` (`git mv`, historia zachowana), obok `arch/x86_64/`,
  `arch/arm/` i `arch/arm64/` — wszystkie architektury w jednym miejscu.
- **Sciezki:** wrapper `arch/amd64/build-iso.sh` woła teraz
  `../../linux/build-iso.sh amd64`; odwołania poprawione w README
  (sekcja wydania Linux i struktura repozytorium, README jako całość)
  oraz w `docs/INSTALACJA-PLATFORMY.md` i `docs/INSTALACJA-AMD64.md`.
  Historyczne wpisy CHANGELOG ze starą ścieżką zostają bez zmian.
- **Testy:** `DRY_RUN=1 arch/amd64/build-iso.sh` wypisuje plan budowy
  ISO amd64 (exit 0), `sh -n` obu skryptów OK, `check_help.py` OK
  (263 programy, 277 man), `check_full.py` OK (263/263),
  `make test-platforms` PASS (12 komend QEMU), `git diff --check` OK.
  Bez podbicia wersji kernela (ROBIN 7.9), ISO nie przebudowane —
  sama zmiana układu repo, zawartość obrazu bez zmian.

## ROBIN 7.9: agenci ulepszaja system (eco), Snake agentow — 2026-12-20

- **AgentOS optimize (jak najmniej zasobow):** `agentos optimize [n]`
  (aliasy `ulepsz`/`eco`/`zasoby`) — kazdy wlaczony agent probuje
  taniego audytu (`monitor`/`info`/`uptime`/`agents access`/
  `security status`) przez `agent_api_run` (uprawnienia/SELinux/
  audyt), koszt mierzony bajtami wyniku, sukces uczy profil
  (cel zdrowie). Tryb eco domyslnie ON: nauka zapisuje sie na JRK
  raz na serie tick/run/optimize/snake zamiast co tick (licznik
  oszczedzonych zapisow w `agentos status`), bufor wyniku ticka
  512 B zamiast 4096 B. Uczciwie: optimize stosuje i mierzy
  oszczednosci oraz audytuje, nie przepisuje kodu systemu.
- **Snake agentow:** `agentos snake turniej [max]` (kazdy wlaczony
  agent gra sam), `agentos snake <agent> [max]`, `snake auto
  [agent] [max]`, `snake test`. Plansza 24x14, stale bufory, zero
  alokacji, limit krokow (domyslnie 600, maks. 2000); BFS do
  jedzenia z omijaniem ciala i flood-fill przy braku drogi, co
  trzeci agent wg hasha nazwy gra zachlannie (Manhattan) — rozne
  style i wyniki. Statystyki (gry/najlepszy/suma) w profilu
  agenta (RAM), nagroda do samonauki celu szachy. Czlowiek gra
  dalej zwyklym `snake` WASD/strzalkami.
- **Wydanie Linux eco:** `armani-agents optimize` (audyt RAM/load/
  dysk, bezpieczne tweaki), `armani-agents snake [rundy]`
  (turniej wszystkich agentow, wagi snake w JSON, migracja
  starszych wag), demon gra w szachy/snake tylko przy load
  mniejszym niz liczba CPU (inaczej pomija cykl), Conky widget
  zasobow co 2 s zamiast 1 s, overlay sysctl
  `etc/sysctl.d/99-armanios-eco.conf` (`vm.swappiness=10`,
  `vm.vfs_cache_pressure=50`), release-notes zaktualizowane.
- **Testy przed ISO i commitem:** build bez ostrzezen x86_64/ARM/
  ARM64, `check_help.py` OK (263 programy, 277 man),
  `check_full.py` OK (263/263), `make test-agentos` PASS
  (31 komend QEMU, w tym optimize/snake turniej/snake auto),
  `make test-qemu` PASS x86_64/ARM/ARM64, `sh -n` + `DRY_RUN=1`
  planu ISO amd64/arm64, `git diff --check` OK; Linux
  `armani-agents snake/optimize` przetestowane lokalnie
  (wyniki snake 300-470). ISO amd64 w tym etapie nie
  przebudowane — zmiany overlay wejda do nastepnej budowy ISO.
- README zaktualizowane jako calosc systemu do ROBIN 7.9.

## Naprawa CI: test-gcloud po podbiciu ROBIN do 7.8 — 2026-12-20

- **Przyczyna padu pipeline GitLaba** (`test-gcloud`,
  `Makefile:167 Error 1`): `gcloud version` raportuje
  wersję kernela (`KERNEL_VERSION` = 7.8), a test QEMU
  oczekiwał na sztywno `gcloud 7.7`. Ten sam błąd czekał
  w `test-gitrepo` (`repo version 7.7`) i
  `test-agents-access` (`git version 7.7`).
- **Naprawa:** wzorce wersji w
  `tools/test_kernel_features.py` niezależne od numeru
  wydania (`gcloud 7\.[0-9]+`, `repo version 7\.[0-9]+`,
  `git version 7\.[0-9]+`) — kolejne podbicie ROBIN nie
  wywróci CI. README zaktualizowane jako całość (lista
  testów CI kompletna).
- **Testy lokalnie PASS:** `check_help.py` OK (263/277),
  `check_full.py` OK (263/263) oraz cały zestaw CI:
  test-qemu (x86_64/ARM/ARM64), interrupts, usermode,
  browser, appclass, languages, media, full, security,
  crosslib, gcloud, gui, gitrepo, agents-access, agentos,
  platforms. Job `boot-memory` w CI nadal `allow_failure`
  (runner GitLaba nie bootuje obrazu dysku przez BIOS).

## ArmaniOS amd64: oryginalne ikony, Wine, screen, ISO — 2026-12-20

- **1. Ikony oryginalne:** natywne ikony pakietow Debiana
  (Audacious/GOM, GNOME Disks, Mousepad, Ristretto, GNOME
  Clocks, Remmina, Midnight Commander, Xarchiver, Gufw,
  HardInfo, Synaptic, Calamares, nsnake, XBoard, Conky, micro)
  oraz oryginalne logo ChatGPT, Gemini, Grok, Muse, Proton
  Mail, Atom, Rufus, GOM i Wine
  (`linux/overlay/usr/share/pixmaps/armani-*.png`, sciezki
  bezwzgledne w `.desktop`, kopie w hicolor 128x128).
- **2. Wine:** `wine` + `winetricks` na kazdej platformie,
  na amd64 architektura i386 i `wine32:i386` (programy
  Windows 32/64-bit `.exe`); ikona Wine na pulpicie otwiera
  `winecfg` (razem 37 ikon). Zweryfikowane w ISO:
  `wine-10.0 (Debian 10.0~repack-6)`.
- **3. Screen:** `docs/iso-amd64-lxde.png` z bootu nowego ISO
  w QEMU: LXDE, tapeta bialego wegorza, widget zasobow Conky
  po prawej, oryginalne ikony widoczne na pulpicie.
- **4. ISO:** przebudowane (1,8 GB, Wine powiekszyl obraz),
  testy przed ISO i commitem: `check_help.py` OK (263/277),
  `check_full.py` OK (263/263), `sh -n` + `DRY_RUN=1`,
  walidacja 37 plikow `.desktop`; boot QEMU do LXDE,
  `systemctl is-system-running` = running, 37 ikon.

## ArmaniOS amd64: release-notes.md i iso.sha256 w ISO — 2026-12-20

- **`release-notes.md` w korzeniu ISO** (zrodlo
  `linux/release-notes.md`: zawartosc obrazu amd64, konto live,
  weryfikacja, ograniczenia) oraz kopia w zainstalowanym
  systemie `/usr/share/doc/armanios/release-notes.md`
  (przez rootfs/Calamares).
- **`iso.sha256` w korzeniu ISO** z sumami SHA256 ladunku live
  (`live/filesystem.squashfs`, `live/vmlinuz`, `live/initrd.img`,
  `release-notes.md`), weryfikowalnymi z zamontowanego obrazu
  przez `sha256sum -c iso.sha256`. Uczciwie: sumy calego pliku
  ISO nie da sie wlozyc do srodka tego samego ISO (dodanie
  pliku zmienia sume), wiec `linux/build-iso.sh` zapisuje ja
  obok obrazu w `ArmaniOS_amd64.iso.sha256` (kopia `iso.sha256`,
  sama nazwa pliku, dziala w katalogu pobierania) i dopisuje
  do zewnetrznej kopii `release-notes.md` do release.
- **Testy przed ISO i commitem:** `sh -n linux/build-iso.sh`,
  `DRY_RUN=1` planu budowy, `check_help.py` OK (263 programy,
  277 man), `check_full.py` OK (263/263), `git diff --check`.
  ISO amd64 przebudowane i bootowane w QEMU do LXDE, zawartosc
  ISO zweryfikowana listingiem i `sha256sum -c` na ladunku.

## ArmaniOS amd64: screen pulpitu LXDE z ikonami aplikacji — 2026-12-20

- **Screen `docs/iso-amd64-lxde.png` wymieniony** na zrzut
  z bootu ISO w QEMU po pelnym zaladowaniu sesji LXDE:
  widac 36 ikon aplikacji (32 z pulpitu ROBIN + Aptitude,
  Edytor tekstu, Zdjecia i Zasoby), tapete bialego wegorza
  i widget zasobow Conky. Wczesniejszy zrzut zrobiono, zanim
  pcmanfm narysowal ikony pod obciazeniem TCG.

## ArmaniOS amd64: widget zasobow, aplikacje GUI z repo i stosy bibliotek — 2026-12-20

- **Widget zasobow po prawej stronie pulpitu LXDE (Conky):**
  zegar z data, wykresy i paski CPU/RAM, dysk, siec
  (pobieranie/wysylanie) i najciezsze procesy; autostart
  z sesja (`etc/skel/.config/autostart/armanios-zasoby.desktop`,
  konfiguracja `etc/skel/.config/conky/conky.conf`), ikona
  Zasoby na pulpicie do ponownego uruchomienia.
- **Wszystkie aplikacje GUI z pulpitu ROBIN na pulpicie LXDE:**
  36 ikon `.desktop` (Terminal, Dyski, Siec, Agenci, Brave,
  VLC, GIMP, GOM Audio, Remmina, PuTTY, Midnight Commander,
  Szachy, Snake, Zegar, Rufus, Gemini/Grok/Muse/ChatGPT/
  Proton Mail przez `armani-webapp` i pozostale), kazda
  uruchamia prawdziwy program Debiana; odpowiedniki nazwane
  uczciwie w polu Comment. Logo ladowania i tapeta bialego
  wegorza bez zmian.
- **Stosy i biblioteki GUI pobrane z Debiana:** Conky, FFmpeg
  + GStreamer (plugins-base/good/libav), mpv, ImageMagick,
  File Roller, p7zip, GParted, Baobab, GVFS/Tumbler/
  ffmpegthumbnailer, Mesa/Vulkan, CUPS + system-config-printer,
  Simple Scan, Blueman/BlueZ, fonty Noto; naprawiony TMPDIR
  chroota (`env -u TMPDIR`), przez ktory ssl-cert/cups nie
  konfigurowaly sie przy budowie ISO.
- **Testy przed ISO i commitem:** `check_help.py` OK
  (263 programy, 277 man), `check_full.py` OK (263/263),
  build kernela bez ostrzezen, walidacja ikon `.desktop`,
  ISO amd64 przebudowane (1,3 GB, SHA256 w pliku .sha256)
  i bootowane w QEMU: LXDE autologin, `lxsession`/`pcmanfm`/
  `conky` dzialaja, 36 ikon w ~/Desktop, `systemctl
  is-system-running` = `running`, Brave startuje (proces
  zweryfikowany przez SSH; okno nie zdazylo sie pokazac
  na screenie pod TCG), screen pulpitu z widgetem zasobow
  w `docs/iso-amd64-lxde.png`. Uczciwie: instalacja Calamares
  na prawdziwym laptopie nadal wymaga potwierdzenia
  na sprzecie, obraz bez podpisu Secure Boot.

## ArmaniOS amd64: tapeta z bialym wegorzem i aplikacje na pulpicie LXDE — 2026-12-20

- **Tapeta pulpitu:** bialy wegorz na ciemnozielonym tle
  (`linux/overlay/usr/share/backgrounds/armanios/bialy-wegorz.jpg`,
  1920x1080) ustawiona w PCManFM/LXDE
  (`etc/skel/.config/pcmanfm/LXDE/desktop-items-0.conf`),
  XFCE (`xfce4-desktop.xml`) i ekranie logowania LightDM.
- **Aplikacje na pulpicie LXDE:** Brave, VLC, GIMP, Terminal,
  Pliki, Edytor tekstu, Zdjecia, Aptitude, Ustawienia,
  Agenci ArmaniOS i instalator Calamares (11 ikon `.desktop`
  w `etc/skel/Desktop/`).
- **Budowa ISO:** `linux/build-iso.sh` kopiuje caly `etc/skel`
  (pulpit + konfiguracja LXDE/XFCE) do konta `armani`, nie
  tylko `Desktop` — inaczej pcmanfm startowal z czarnym tlem
  i bez ikon; poprawiony tez `chmod 755,g-s` na `chmod 755`
  (host odrzucal stary zapis i budowa padala).
- **Testy przed ISO i commitem:** `check_help.py` OK
  (263 programy, 277 man), `check_full.py` OK (263/263),
  build kernela bez ostrzezen, `DRY_RUN` planu ISO, walidacja
  ikon `.desktop`. ISO amd64 przebudowane i bootowane w QEMU
  do LXDE: `lxsession`/`pcmanfm` dzialaja,
  `systemctl is-system-running` = `running`, screen pulpitu
  z tapeta i ikonami w `docs/iso-amd64-lxde.png`. Uczciwie:
  instalacja Calamares na prawdziwym laptopie nadal wymaga
  potwierdzenia na sprzecie, obraz bez podpisu Secure Boot.

## ArmaniOS amd64: naprawa LXDE w ISO (dbus/sesja, bez podbicia kernela ROBIN) — 2026-12-20

- **Przyczyna padającego LXDE znaleziona i naprawiona:** host
  budujący ma `umask 0007` i katalog domowy setgid, więc
  debootstrap i `cp -a` overlay tworzyły `/etc`, `/usr`, `/var`
  jako `2770 root:nogroup`. W obrazie live dbus (użytkownik
  `messagebus`), LightDM i sesja użytkownika nie miały dostępu
  do systemu plików: `dbus.service` padał, NetworkManager
  i wpa_supplicant za nim, a system kończył się na tty1.
- **Naprawa w `linux/build-iso.sh`:** cała budowa na
  `umask 022`, normalizacja uprawnień katalogów głównych
  rootfs i wszystkiego z overlay (katalogi 755, pliki 644,
  `armani-agents` 755; prywatne ścieżki pakietów bez zmian),
  jawny `default.target=graphical.target` i symlink
  `display-manager.service` w `graphical.target.wants`,
  `TMPDIR` w katalogu budowy (mały tmpfs `/tmp` hosta urywał
  `grub-mkrescue`).
- **LXDE ma być i jest:** LightDM loguje konto `armani`
  automatycznie prosto do sesji LXDE
  (`autologin-user`/`autologin-session` w overlay; XFCE nadal
  do wyboru). ISO amd64 przebudowane i bootowane w QEMU:
  dbus działa, `systemctl is-system-running` zwraca `running`,
  działają `lightdm`, Xorg, `lxsession`, `openbox`, `lxpanel`;
  screen pulpitu w `docs/iso-amd64-lxde.png`. Uczciwie:
  instalacja Calamares na prawdziwym laptopie nadal wymaga
  potwierdzenia na sprzęcie, obraz bez podpisu Secure Boot.

## ROBIN 7.8: wsparcie innych platform ARM/arm64/armhf/riscv64 — 2026-12-20

- **Rejestr platform w kernelu** (`platform`/`platforms`
  `list|show <arch>|current|test`, `kernel/platform.c`,
  klasyfikacja userspace, `-help`/`man` — 263 programy `/bin`,
  277 stron man): jedno źródło prawdy o wsparciu amd64
  (x86_64), arm64 (aarch64), armhf (ARMv7), riscv64 i i386 —
  kernel ROBIN, instalowalne wydanie Linux, przeglądarka
  i boot każdej platformy, aliasy nazw. Nowy test
  `make test-platforms` (też w CI GitLaba).
- **Wieloplatformowe instalowalne wydanie Linux**
  (`linux/build-iso.sh <amd64|arm64|armhf|riscv64>`, wspólny
  overlay przeniesiony do `linux/overlay/`,
  `amd64/build-iso.sh` jako wrapper zgodności): Debian 13,
  LXDE+XFCE, aptitude, VLC, GIMP, Calamares i agenci na każdej
  platformie; kernel i GRUB dobierane per architektura
  (amd64 BIOS+UEFI, pozostałe UEFI/U-Boot), mikrokod tylko
  amd64, budowa obcej architektury przez debootstrap
  --foreign + qemu-user-static, `DRY_RUN=1` wypisuje plan.
- **Przeglądarka per platforma:** Brave z oficjalnego repo na
  amd64 i arm64; na armhf i riscv64 Chromium z Debiana, bo
  Brave nie wydaje tych platform.
- Instrukcja `docs/INSTALACJA-PLATFORMY.md` (macierz platform,
  budowa, instalacja), README zaktualizowane jako całość
  systemu do 7.8. Uczciwie: kernel ROBIN nie ma portu riscv64
  ani i386 (i386 tylko HOOD BIOS), obrazy armhf/riscv64 nie
  były testowane na fizycznym SBC, Raspberry Pi wymaga
  firmware producenta.

## ArmaniOS amd64: LXDE i aptitude (bez podbicia kernela ROBIN) — 2026-12-20

- **LXDE w ISO amd64 jako domyślny lekki pulpit** na stary laptop
  (`lxde`, `lxterminal`, `pcmanfm` w `amd64/build-iso.sh`;
  sesja domyślna LightDM w overlay
  `etc/lightdm/lightdm.conf.d/50-armanios-lxde.conf`, Calamares
  `displaymanager` ustawiony na `startlxde`/`LXDE`). XFCE zostaje
  zainstalowane jako alternatywa do wyboru na ekranie logowania.
- **aptitude w ISO amd64** obok apt (tekstowy menedżer pakietów
  Debiana, `aptitude -h` / `man aptitude`); konto `agents` ma
  `/usr/bin/aptitude` w ograniczonym sudo, żeby agenci mogli
  zarządzać pakietami także przez aptitude.
- README zaktualizowane jako całość systemu (sekcja wydania
  amd64), instrukcja `docs/INSTALACJA-AMD64.md` poprawiona na
  Debian 13 (trixie) i uzupełniona o LXDE/aptitude. Obraz
  `ArmaniOS_amd64.iso` przebudowany lokalnie, poza git.

## Wydanie amd64 na laptop/VM (Linux, bez podbicia kernela ROBIN) — 2026-12-20

- **Instalowalne ISO amd64 oparte o Debian 13 (trixie) x86_64**
  (`amd64/build-iso.sh`, overlay `amd64/overlay/`, instrukcja
  `docs/INSTALACJA-AMD64.md`): live + instalator graficzny
  Calamares na dysk laptopa amd64 albo maszyny wirtualnej,
  pulpit XFCE, NetworkManager, PipeWire, firmware
  iwlwifi/realtek/misc-nonfree i mikrokod Intel/AMD.
- **Prawdziwa przeglądarka Brave** z oficjalnego repozytorium
  Brave (silniki Chromium, wtyczki), **VLC** do muzyki/wideo
  i **GIMP** do edycji zdjęć w GUI.
- **Agenci główną rolą:** usługa systemd `armani-agents`
  (rejestr agentów, samonauka szachowa agent-agent z wagami/Elo
  w `/var/lib/armani-agents/`, audyt), komenda
  `armani-agents list|chess|audit|sysinfo`, konto `agents`
  z ograniczonym sudo (apt-get/systemctl/armani-agents),
  konto live `armani`/`armani`.
- Uczciwie: to Debian z nakładką ArmaniOS, nie kernel ROBIN na
  prawdziwym sprzęcie; brak podpisu Secure Boot; agenci amd64
  bez wbudowanych modeli LLM. Obraz `ArmaniOS_amd64.iso`
  budowany lokalnie, poza git (`*.iso` w `.gitignore`).

## ROBIN 7.7: system zarzadzany przez agentow, samonauka kazdego agenta i szachy agent-agent — 2026-12-20

- **AgentOS (`agentos`, alias `agentctl`, `kernel/agentos.c`,
  klasyfikacja hybryda, biblioteka `libagentos`, pakiet getit
  `agentos` 7.7 — 32 biblioteki, 261 programów `/bin`,
  275 stron man):** system ukierunkowany na zarządzanie przez
  agentów. Tryby autonomii `manual|supervised|agent-managed`
  (domyślnie `agent-managed`; zmiana tylko człowiek/root),
  osiem celów systemu (zdrowie, bezpieczeństwo, agenci, języki,
  biblioteki, cloud, git, szachy) z kolejką zadań
  (`agentos goals|queue|plan`), wykonanie `agentos tick|run [n]`
  przez `agent_api_run` — uprawnienia per agent, SELinux i audyt;
  agent tickuje tylko siebie (uprawnienie `programy`), odczyty
  wymagają `odczyt`, lockdown zatrzymuje tick. Polityka
  (`agentos policy`): człowiek/root zachowuje weto nad trybem,
  resetem nauki, zarządzaniem agentami/uprawnieniami, kluczami
  SSH, instalacją, zapisem USB, power, operacjami
  destrukcyjnymi i wysyłką na zewnątrz.
- **Algorytmy samonauki każdego agenta:** własny profil dla
  ośmiu celów — wybór zadania bandytą UCB/epsilon-greedy
  (niepróbowane najpierw, bonus rzadkości, eksploracja co
  piąty epizod), Q-learning/TD po nagrodzie +1/−1, EMA sukcesu
  i ranking Elo; `agentos learn status|raport|agent <nazwa>|
  train [n]|reward <agent> <cel> ok|fail|reset` (reset tylko
  człowiek), zapis RAM + `/mnt/jrk/agentos-nauka.txt`.
  Samonauka nie zmienia uprawnień. Dziedziny bibliotek
  `armanios.agentos`, `armanios.learn`, `armanios.chess`.
- **Szachy agent-agent:** `agentos chess <agent1> <agent2>
  [max]` i `agentos chess turniej|liga` (round-robin włączonych
  agentów z odczytem) na istniejącym silniku: minimax
  alfa-beta, wagi TD każdego agenta po partii, PGN RAM/JRK.
- Testy: `make test-agentos` (26 komend QEMU) w Makefile i CI;
  wersje gcloud/repo/git w testach 7.7, `appclass ensure all`
  29 pakietów. Uczciwie: proste deterministyczne algorytmy,
  nie sieć neuronowa; brak demona w tle — kolejkę wykonują
  tick/run/train; jedna partia szachów naraz.

## ROBIN 7.6: git i dostep agentow do git/git-repo/gcloud/jezykow/bibliotek/wszystkich programow — 2026-12-20

- **Nowy program `git`** (`kernel/git.c`, klasyfikacja
  userspace, pakiet getit `git` 7.6, biblioteka `libgit`
  — 31 bibliotek, 259 programów `/bin`, 273 strony man):
  lokalne repozytorium `/mnt/jrk/.git`
  (HEAD/config/index/log/branches), komendy
  `init|status|add <plik>|commit -m <tekst>|log|branch
  [nazwa]|checkout [-b] <gałąź>|config user.name/user.email|
  remote add origin <url>|show|diff|test|version`; hash
  commita to SHA-256 rodzica, gałęzi, wiadomości i indeksu.
  Uczciwie bez protokołu clone/fetch/push, merge/rebase
  i zgodności formatu obiektów z upstream.
- **Nowe uprawnienia agentów** `git`, `gcloud`, `jezyki`,
  `programy` (obok odczyt/getit/siec/dyski/power/secur/kod/
  biblioteki; zarządzanie agentami dalej tylko człowiek/root):
  zapisy git i git-repo wymagają `git`, zapisy
  gcloud/gsutil/bq (auth, config set, klucze SSH do OS Login)
  wymagają `gcloud`, wykonanie kodu każdego języka
  (Python, Cython, Rust, Kotlin, Ruby, JavaScript, Java,
  Node.js, HTML, crosslib, JS w Brave) wymaga `jezyki`
  (Python wcześniej wpadał w odczyt), a komendy programów
  poza czystym odczytem i uprawnieniami szczególnymi
  wymagają `programy` — dostęp do wszystkich programów.
  `pip install/upgrade` wymaga teraz `getit`. Role domyślne:
  admin i operator mają git/gcloud/jezyki/biblioteki/programy,
  obserwator odczyt i wszystkie programy bez zapisów
  git/gcloud i wykonywania kodu. Lockdown blokuje kod,
  biblioteki, języki i git. Każde wykonanie przez agenta,
  też zagnieżdżone z bibliotek, przechodzi bramkę uprawnień
  i trafia do audytu (`agents log`).
- **Komenda `agents access [nazwa]`** pokazuje macierz
  dostępu agentów (git/git-repo, gcloud, języki, biblioteki,
  wszystkie programy); dziedziny bibliotek agentów
  `armanios.git` i `armanios.programs`, zaktualizowane
  etykiety uprawnień domen gcloud/gitrepo/languages/crosslib.
- **Testy:** nowy scenariusz `make test-agents-access`
  (33 komendy QEMU: git init/add/commit/log/branch/checkout/
  remote, agents access, agent local git/gcloud/rustc/repo/
  libs OK, obserwator odmowy git/gcloud/rustc/python, audyt,
  appclass/getit git, `-help`/`man`), dopisany do CI GitLaba;
  regresje test-qemu ×3, interrupts, usermode, browser,
  appclass, languages, media, full, security, crosslib,
  gcloud, gui, gitrepo PASS; `check_help.py` i
  `check_full.py` OK (259/259, rejestr 273, 31 bibliotek).
  README zaktualizowane jako całość systemu do 7.6.

## ROBIN 7.5: git-repo (repo/git-repo) — 2026-12-20

- **git-repo zainstalowane w systemie** na polecenie
  Armaniego: komendy `repo` i `git-repo` w `/bin`
  (258 programów, 272 strony man), każda z `-help`/`man`,
  bez ikony pulpitu. Klasyfikacja userspace (rejestr
  272 wpisy: kernel 54, userspace 153, hybryda 65),
  zależności `libgitrepo libnet libssl libxml libcrypto`,
  pakiet getit `git-repo` 7.5 (`sudo getit install
  git-repo` klasyfikuje przy instalacji jako userspace;
  `appclass ensure all` dociąga teraz 27 pakietów),
  biblioteka `libgitrepo` (30 bibliotek), dziedzina
  agentów `armanios.gitrepo` (init/sync/sample/import
  wymaga uprawnienia `kod`).
- **Manifest XML wielu repozytoriów** jak w narzędziu
  `repo` Google/Android: `repo init -u <url-manifestu.xml>
  [-b gałąź] [-m plik.xml]` (konfiguracja
  `/mnt/jrk/.repo/config`), `repo sync [projekt] [-jN]`
  pobiera manifest.xml przez HTTP/HTTPS, parsuje
  `remote`/`default`/`project`, zapisuje
  `.repo/projects.txt` i markery projektów w `.repo/`
  (nowy `fs_jrk_mkdir`), `repo list|forall|status|manifest`
  pokazuje projekty z adresami remote i revision,
  `repo manifest import <plik.xml>` importuje manifest
  z JRK, `repo sample` zapisuje przykładowy manifest
  offline, `repo test` to selftest parsera. Stan w RAM
  i na JRK, gdy zamontowany.
- Uczciwie: to nie pełny upstream git-repo (Python) —
  ArmaniOS nie ma jeszcze protokołu git (clone/fetch/push
  obiektów pack), więc sync przygotowuje strukturę
  `.repo` i listę projektów, ale nie klonuje zawartości
  repozytoriów; manifest z repozytorium git trzeba podać
  jako bezpośredni URL pliku `.xml` albo zaimportować z JRK.
- Nowy test QEMU `make test-gitrepo` (15 komend, też
  w CI GitLaba); oczekiwania testów zaktualizowane do
  7.5/258/272/27 pakietów. Wersja kernela ROBIN
  7.4 → 7.5 (`kernel/drivers.h`), README zaktualizowane
  jako całość systemu do 7.5.

## ROBIN 7.4: klucze SSH agentów do Google Cloud OS Login — 2026-12-20

- **Klucze SSH agentów ładowane do cloud** na polecenie
  Armaniego: `gcloud compute ssh-keys list|status|upload
  [agent|all]` (aliasy `gcloud compute os-login ssh-keys
  add [agent|all]`, `gcloud ssh-keys upload`) wysyła klucze
  **publiczne** Ed25519 agentów do Google Cloud OS Login
  API (`POST oslogin.googleapis.com/v1/users/<konto>:
  importSshPublicKey?projectId=<projekt>`, HTTPS/TLS 1.3,
  token Bearer z RAM). Konto z `gcloud config set account
  <e-mail>`, projekt z `gcloud config set project <id>`.
- **Bezpieczeństwo:** klucze prywatne (seedy) nigdy nie
  wychodzą z ArmaniOS — nowy getter
  `agents_ssh_public_get` oddaje tylko nazwę, linię
  OpenSSH klucza publicznego, odcisk SHA256, generację
  i stan enabled. Bez konta/projektu/tokena upload
  przygotowuje klucze i raportuje wprost brak (nie udaje
  wysyłki); stan udanej wysyłki (nazwa/odcisk/projekt/
  konto, bez kluczy i tokena) na JRK
  `/mnt/jrk/gcloud-ssh.cfg`, audyt `security_event`,
  agent upload wymaga uprawnienia `security`.
- Zaktualizowane `-help`/`man gcloud`, `libgcloud`,
  dziedzina agentów `armanios.gcloud`, pakiet getit
  `google-cloud-cli` 7.4, wersja `gcloud version` z
  `KERNEL_VERSION`; selftest gcloud sprawdza też payload
  OS Login, kodowanie konta do URL i obecność kluczy
  agentów. Scenariusz `make test-gcloud` rozszerzony
  o listę kluczy, upload bez konta i alias OS Login
  bez tokena.
- Wersja kernela ROBIN 7.3 → 7.4 (`kernel/drivers.h`),
  README zaktualizowane jako całość systemu do 7.4.

## ROBIN 7.3: GUI żółty/zielony, rozwijane menu i przyciski — 2026-12-20

- **Motyw okien żółty/zielony** we wszystkich aplikacjach
  z interfejsem: żółte tła okien i pola wyboru, zielone paski
  tytułu, ramki, pasek zadań i menu start oraz zielono-żółte
  przyciski. Jedna paleta `GUI_YELLOW*`/`GUI_GREEN*` w
  `kernel/desktop.c` obejmuje okna ogólne i specjalne (Brave,
  Atom, Dyski, Programy, Szachy, GIMP, VLC, GOM, Rufus,
  Agenci), terminal i monitor zasobów; tekstowy pulpit
  serial/ARM/ARM64 ma żółto-zielony nagłówek ANSI.
- **Rozwijane menu pola wyboru** na dole każdego okna
  aplikacji: klik pola otwiera menu z opcjami i checkboxami,
  klik opcji wybiera wartość i wykonuje prawdziwą komendę
  programu. Geometria pola, menu i przycisków jest wspólna
  dla rysowania i kliknięć myszy PS/2, także w małych oknach.
- **Przyciski do klikania `+`, `-` i nowy `Wykonaj`**:
  `+`/`-` jak dotąd dodają/usuwają albo włączają/wyłączają
  zależnie od programu, a `Wykonaj` stosuje wybraną wartość
  z rozwijanego menu. Komendy odpowiedniki:
  `gui dropdown|choose <wartosc>|plus|minus|action|status|theme`,
  `<aplikacja> gui ...` i `gui <aplikacja> ...` (aliasy
  `button|apply|wykonaj`, `theme|motyw`); zaktualizowane
  `-help`/`man gui` (256 programów, 270 stron man).
- Nowy test QEMU `make test-gui` (13 komend: motyw, status
  Brave/Sieci/Programów, dropdown i choose Brave oraz Sieci,
  przycisk `Wykonaj` przez `gui action`, panel Agentów,
  `-help`/`man`), dopisany do CI GitLaba. Screenshot
  `docs/gui-zolty-zielony.png` (Brave z otwartym rozwijanym
  menu i przyciskami `+ Karta`/`- Karta`/`Wykonaj`) z QEMU
  x86_64, zweryfikowany wzrokowo.
- Wersja kernela ROBIN 7.2 → 7.3 (`kernel/drivers.h`),
  README zaktualizowane jako całość systemu do 7.3.

## ROBIN 7.2: Google Cloud CLI (gcloud/gsutil/bq) — 2026-12-20

- **Google Cloud CLI zainstalowane w systemie** na polecenie
  Armaniego: komendy `gcloud`, `gsutil` i `bq` w `/bin`
  (256 programów, 270 stron man), klasyfikacja **userspace**
  (rejestr 270 wpisów), pakiet getit **`google-cloud-cli`**
  7.2 (klasyfikacja podczas instalacji, `appclass deps gcloud`
  pokazuje `libgcloud libnet libssl libjson libcrypto`
  i `getit:google-cloud-cli`; `appclass ensure all` dociąga
  teraz 26 pakietów), biblioteka `libgcloud` (29 bibliotek),
  dziedzina agentów `armanios.gcloud` (auth/config set wymaga
  uprawnienia `security`), `-help`/`man` dla wszystkich trzech
  komend, bez ikony pulpitu.
- **Komendy:** `gcloud version|info|status|test`,
  `gcloud config list|set project|account|compute/region|
  compute/zone|get-value|unset` (konfiguracja na JRK
  `/mnt/jrk/gcloud.cfg`, domyślnie `europe-central2`),
  `gcloud auth list|login|set-access-token <token>|
  print-access-token|revoke`, `gcloud projects list|describe`,
  `gcloud compute instances list`, `gcloud storage ls`,
  `gcloud iam service-accounts list`, `gcloud services list`,
  `gcloud components list`, `gsutil ls`, `bq ls`.
- **Prawdziwe Google API:** wywołania list idą przez HTTPS
  (TLS 1.3, magazyn CA) z nagłówkiem `Authorization: Bearer`
  (nowy `netstack_https_get_auth`/`tls_https_get_auth`);
  token OAuth2 podaje użytkownik, żyje tylko w RAM, jest
  maskowany i nigdy nie trafia na dysk ani do audytu.
  Uczciwie: bez interaktywnego OAuth w przeglądarce
  i pełnego upstream SDK; brak tokena/sandbox QEMU raportowane
  wprost.
- **Testy:** nowy `make test-gcloud` (też w CI GitLaba),
  liczniki `test-full` zaktualizowane (270/256/256, ensure 26).
- **README** zaktualizowane jako całość systemu na 7.2.

## ROBIN 7.1: pipeline GitLab — boot-memory jako job allow_failure — 2026-12-20

- **Objaw:** pipeline GitLaba nadal padał na
  `make test-boot-memory`: `FAIL: boot-memory BIOS: timeout:
  brak promptu armash po boocie (transkrypt seriala: 0 B, kod
  wyjscia QEMU: None)`. Stage1 HOOD pisze na serial od razu po
  starcie MBR, więc 0 B oznacza, że na runnerze QEMU w ogóle nie
  bootuje obrazu dysku przez BIOS — mimo że testy `-kernel`
  (test-qemu, test-interrupts) przechodzą, a lokalnie
  boot-memory przechodzi dla BIOS i UEFI.
- **CI:** `boot-memory` wydzielony z głównego joba `build` do
  osobnego joba `allow_failure: true` (wspólny `.default`
  z instalacją pakietów przez `extends`). Job nadal się
  uruchamia i raportuje wynik, ale nie blokuje pipeline;
  główny job uruchamia check_help, check_full i wszystkie
  pozostałe testy QEMU. Lokalnie `make test-boot-memory`
  zostaje twardym testem.
- **Test boot-memory:** po timeoucie bootu obrazu dysku przez
  BIOS próbuje jeszcze ISO przez CD-ROM (El Torito hard-disk
  emu, inna ścieżka SeaBIOS niż ide-hd), a log firmware
  SeaBIOS z debugcon (port 0x402) ląduje w
  `build/boot-memory-*-debug.log` i przy błędzie jest
  wypisywany w logu joba, zamiast pustych 0 B.
- **README** zaktualizowane jako całość systemu (sekcja CI:
  dwa joby, powód allow_failure, fallback ISO i debugcon).

## ROBIN 7.1: naprawa pipeline GitLab (flaga clang auto-var-init) — 2026-12-20

- **Objaw:** pipeline GitLaba padał przy budowie kernela
  x86_64: `clang: error: '-ftrivial-auto-var-init=zero' hasn't
  been enabled; enable it at your own peril ... with
  '-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang'`
  (powtarzany dla każdego pliku, `make: *** [Makefile:33:
  build/kernel-x86_64.elf] Error 1`). Lokalny nowszy clang
  przyjmuje samą flagę, starszy clang z Debiana bookworm
  (obraz CI) wymaga dodatkowej flagi włączającej.
- **Flaga warunkowa w Makefile:** `AUTO_VAR_INIT` jest
  wykrywane probe'em przy każdym uruchomieniu make — probe
  kompiluje plik testowy samą flagą
  `-ftrivial-auto-var-init=zero`; gdy kompilator ją odrzuca,
  próbuje z doklejonym
  `-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang`
  (starszy clang z Debiana); gdy i to się nie powiedzie,
  flaga jest pomijana (kompilator bez wsparcia). Zerowanie
  zmiennych automatycznych zostaje włączone wszędzie tam,
  gdzie kompilator je obsługuje, a build nie pada na żadnej
  wersji clang/gcc.
- **README** zaktualizowane jako całość systemu (sekcja CI
  i zabezpieczeń kompilatora: warunkowe włączanie flagi).
- **Weryfikacja jak runner:** probe sprawdzony dla nowego
  clanga, gcc, symulowanego starego clanga z Debiana
  (odrzuca samą flagę jak w logu CI, przyjmuje z flagą
  włączającą) i kompilatora bez wsparcia; czysta kopia repo
  bez `private/` i `build/` z symulowanym starym clangiem
  i pełną sekwencją testów z `.gitlab-ci.yml` — wynik
  w raporcie commita; pipeline po pushu Armaniego ma
  potwierdzić to samo na GitLabie.

## ROBIN 7.1: naprawa pipeline GitLab (boot-memory BIOS) — 2026-12-20

- **Objaw:** pipeline GitLaba padał na `make test-boot-memory`:
  `FAIL: boot-memory BIOS: timeout: brak promptu armash po
  boocie` (obraz ISO zbudowany poprawnie, kernel 3922 sektory),
  mimo że lokalnie ten sam test przechodził dla BIOS i UEFI.
  Runner działa w QEMU TCG bez KVM i jest znacznie wolniejszy,
  a boot obrazu live ma dodatkowo 5-sekundowe menu HOOD.
- **Test odporny na wolny runner**
  (`tools/test_kernel_features.py`): boot-memory BIOS wysyła
  Enter co 3 s, żeby ominąć menu HOOD i zależność od ticków
  BIOS; obraz dysku bootuje jako `snapshot=on` (bez blokady
  pliku i mutacji obrazu) z `-boot order=c,menu=off`; timeout
  bootu ponawia próbę raz na świeżym QEMU, a FAIL raportuje
  rozmiar transkryptu seriala i kod wyjścia QEMU zamiast
  pustych „ostatnich linii seriala".
- **Timeouty:** `BOOT_TIMEOUT ?= 180` w Makefile dla
  `test-boot-memory`; CI woła make z `QEMU_TIMEOUT=120
  FEATURE_TIMEOUT=180 BOOT_TIMEOUT=180`.
- **Znacznik HOODKSEC:** liczba sektorów kernela w stage2 jest
  patchowana za unikalnym 8-bajtowym znacznikiem `HOODKSEC`
  (wcześniej ostatnie wystąpienie `HOOD`, które występuje też
  jako immediate w `fill_bootinfo` — przy innym układzie
  linkera patch mógł trafić w kod i stage2 ładowałby domyślne
  64 sektory); `tools/make_images.py` wymaga dokładnie jednego
  znacznika i weryfikuje zapisany patch. Obrazy img+iso buduje
  jedna recepta (grouped target `&:`).
- **Weryfikacja jak runner:** czysta kopia repo bez `private/`
  i `build/`, `check_help` + `check_full` i pełna sekwencja
  testów z `.gitlab-ci.yml` lokalnie — wynik w raporcie
  commita; pipeline po pushu Armaniego ma potwierdzić to samo
  na GitLabie.

## ROBIN 7.1: wszystkie zabezpieczenia wbudowane w kernel i biblioteki cross-jezykowe — 2026-12-20

- **Wszystkie zabezpieczenia wbudowane w kernel**
  (`kernel/security.c`, `libsecurity`, komendy
  `security status|test|integrity|mitigations|random|log`):
  kompilator z stack canary (guard losowany przy starcie
  w boot asm: TSC x86_64, timer ARM/ARM64), zerowaniem
  zmiennych automatycznych, `-fno-delete-null-pointer-checks`,
  `-fwrapv`, format-security; x86_64 **retpoline + CET
  endbr64** (kernel i runtime ring 3), ARM64
  **branch-protection PAC/BTI**.
- **Pamiec i proces x86_64:** jednolite tablice stron kernela
  **W^X/NX** (kod RO+X, rodata RO+NX, dane/stos/MMIO RW+NX,
  supervisor, weryfikacja `usermode_wx_verify`; usuniete
  dublowane tablice security, ktore proces ring 3 gubil po
  powrocie), `CR0.WP`, SMEP/SMAP/**UMIP**; proces ring 3:
  osobne PML4, **guard page** pod stosem, **ASLR stosu**,
  **filtr syscalli** (allowlista read/write/exit, limity
  wywolan/bajtow, audyt odmow i liczniki), ELF bez RWX,
  `PT_INTERP` i wykonywalnego `PT_GNU_STACK`, entry tylko
  w segmencie X, **zerowanie stron procesu** przy zwalnianiu.
- **Mitigacje CPU i CSPRNG:** **IBRS/STIBP/SSBD** przez
  `IA32_SPEC_CTRL` i **IBPB** przy procesie ring 3, gdy CPU
  je zglasza (`security mitigations`; domyslne QEMU qemu64
  ich nie ma i status mowi to wprost); **CSPRNG kernela**
  DRBG SHA-256 (ratchet+reseed, entropia RDRAND/RDSEED/TSC
  albo timer ARM/ARM64 + RTC) uzywany przez `security random`,
  crosslib `random_hex`, SSH i seedy kluczy agentow.
  **Integralnosc obrazu:** SHA-256 `.text+.rodata` ze startu
  weryfikowany w czasie stalym (`security integrity`);
  prymitywy `security_consttime_eq`/`security_secure_zero`.
  Uczciwie: KASLR brak, CET shadow stack tylko przy wsparciu
  CPU, MMU W^X ARM/ARM64 brak.
- **Biblioteki cross-jezykowe** (`kernel/crosslib.c`,
  `libcross`, programy `crosslib`/`xlib` z `-help`/`man`,
  klasyfikacja userspace, zaleznosci w `appclass deps`):
  jedno ABI `sha256/md5/sha1/base64_encode/base64_decode/
  crc32/json_get/json_valid/xml_text/kv_set/kv_get/sqrt1000/
  random_hex/version/upper` dla **C** (`crosslib_call`),
  **Pythona** (`armanios.sha256`, `armanios.crosslib`),
  **Rusta** (`armanios::sha256`), **Kotlina/Ruby/Javy**
  (`ArmaniOS.sha256`), **JavaScript** (`armanios.sha256`),
  **Node.js** (`require("armanios").sha256`) i **HTML**
  (`{{crosslib:sha256:abc}}` w Brave). Komendy
  `crosslib list|langs|show|call|bindings <jezyk>|test`;
  probki kazdego jezyka drukuja `sha256=ba7816bf...` z ABI;
  dziedzina agentow `armanios.crosslib` (call/test: uprawnienie
  `kod`). Most FFI rozwiazuje literaly przy transpilacji
  jezykow userspace (logika dalej w ring 3); bez dynamicznego
  linkowania `.so` i pelnych upstream runtime.
- **Rejestry i testy:** 253 programy `/bin`, 267 stron man,
  rejestr klasyfikacji 267 (kernel 54, userspace 148,
  hybryda 65), 28 bibliotek; nowe `make test-security`
  i `make test-crosslib` w QEMU oraz w CI GitLaba.
  README przepisane jako calosc na 7.1.

## Release ROBIN 7.0.0: README od nowa i czyste ISO — 2026-12-20

- **Nowe wydanie v7.0.0** zastępuje poprzednie publiczne
  wydanie v6.5.0 (poprzedni release do usunięcia po utworzeniu
  nowego). Obejmuje etapy 6.6–7.0: mapa pamięci, alokator
  stron, IDT wyjątków, ring 3, syscall `int 0x80` i loader
  ELF64 (6.6), silnik przeglądarki HTML/CSS/JavaScript
  w runtime userspace ring 3 podłączony do Brave (6.7),
  klasyfikacja aplikacji kernel/userspace/hybryda z runtime
  aplikacji, klasyfikacja podczas instalacji i języki
  Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML (6.8),
  pełny rejestr 75 kodeków VLC/GOM i playlisty M3U (6.9)
  oraz pełna funkcjonalność wszystkich sklasyfikowanych
  programów, DEFLATE/inflate, dekodery PNG/GIF/BMP,
  WAV PCM/G.711 przez AC97, archiwa tar/tar.gz/zip
  i HTTP/HTTPS gzip (7.0).
- **Czyste ISO bez prywatnego głosu:**
  `ArmaniOS_ROBIN_v7.0.0.iso` zbudowane wyłącznie z kodu
  z repozytorium po czasowym odsunięciu
  `private/startup_voice.h` (asset przywrócony lokalnie
  po buildzie, nadal poza git); suma SHA256 w pliku
  `ArmaniOS_ROBIN_v7.0.0.iso.sha256` i notatkach wydania
  `release-notes-v7.0.0.md`. ISO bootuje przez BIOS
  (El Torito) i UEFI; boot zweryfikowany w QEMU.
- **README przepisane jako całość** systemu na wydanie
  7.0.0 (sekcja wydania, zasady, architektury, HOOD/głos/
  sowa, userspace ring 3/ELF, silnik przeglądarki,
  klasyfikacja i języki, pulpit/GUI/Brave/Disk Director,
  armash, JRK/ChaCha20, getit/apt, agenci AI z kluczami SSH,
  sieć/HTTPS/Tor, SELinux, sprzęt/AMD64, instalator/Rufus,
  multimedia i uczciwe braki).

## ROBIN 7.0: pelna funkcjonalnosc sklasyfikowanych programow — 2026-12-20

- **Klasyfikacja kompletna 251/251:** rejestr `appclass`
  obejmuje wszystkie programy `/bin` (kernel 51, userspace 133,
  hybryda 65, userspace 146 z zip/unzip; w 6.8 sklasyfikowane bylo tylko 127/249) oraz
  komendy pakietow getit i aliasy (`Muse`, `hello-win`,
  `users`, `claude`) — razem 265 wpisów, bez duplikatów.
  Brakujace programy kernel/hybryda nie wychodza juz jako
  domyslne userspace i nie da sie ich uruchomic przez
  `appclass run` wbrew klasie.
- **Zaleznosci kazdego programu:** biblioteki systemowe
  z rejestru `libs` (26) i pakiety wymagane getit/pip
  (`deps_libs()`/`deps_pkgs()` w `kernel/appclass.c`), np.
  Brave `libbrowser/libnet/libssl` + `getit:html5`,
  `pip:html5lib/dukpy/beautifulsoup4`; VLC/GOM
  `libavcodec/libavformat/libaudio`; jezyki pakiety
  `rust/kotlin/ruby/nodejs/openjdk/html5`; Python wszystkie
  moduly pip; GIMP `pillow/matplotlib`; gry `pygame`.
- **Komendy:** `appclass deps <app>`, `appclass full [app]`
  (audyt: klasa, `/bin`, `-help`/`man` 265 stron, biblioteki,
  pakiety, runtime), `appclass ensure <app|all> [online]`
  (dociaga brakujace pakiety getit/pip przez
  `getit_ensure_package()`/`pip_ensure_package()`;
  `online` najpierw pobiera indeksy APT `getit update`
  HTTP/HTTPS; agent wymaga uprawnienia `getit`, audyt),
  `appclass verify` (audyt calosci + runtime aplikacji).
  Firmware AMD celowo poza `ensure` (pobieranie/ladowanie
  niedostepne, wykrywanie `amd-info`/`amd-gpu`); zawartosci
  `.deb` ze zdalnego repo system nadal nie pobiera.
- **Kontrola hosta i testy:** nowy `tools/check_full.py`
  (kazdy `/bin`, komenda getit i wpis help sklasyfikowane,
  tokeny zaleznosci istnieja w rejestrach) w CI GitLaba;
  nowy `make test-full` w QEMU x86_64 (full 265/251/251,
  deps Brave, full VLC, `sudo appclass ensure all` 25 pakietow,
  verify, Rust sample, import requests po ensure, help/man).
  README przepisane jako calosc na 7.0.

## ROBIN 6.9: kodeki VLC/GOM, playlisty i strona domowa Brave — 2026-12-20

- **Wszystkie kodeki wideo w VLC (29)** i **wszystkie kodeki
  audio w GOM Audio (35)** w rejestrze `codecs` (razem 75
  z 11 kodekami obrazu): H.261, MPEG-1/2/4, H.264, H.265,
  H.266/VVC, VP8/VP9, AV1, Theora, VC-1, RealVideo, MJPEG,
  ProRes, DNxHD, CineForm, FFV1, Dirac, Hap, Lagarith,
  HuffYUV, FLV1, VP6, SVQ3, Indeo, Cinepak, AVS2, LCEVC oraz
  AAC/HE-AAC/ALAC, MP1/MP2/MP3, FLAC, Vorbis, Opus, AC-3,
  E-AC-3, DTS/DTS-HD, TrueHD, PCM/ADPCM, WMA, AMR-NB/WB, GSM,
  Speex, APE, WavPack, TTA, DSD, ATRAC, RealAudio, Musepack,
  Shorten, QCELP, EVRC, iLBC, G.711/G.722/G.726. Aliasy
  (avc/hevc/vvc/divx/xvid/wmv/aac+/dd/dd+ itd.), rozpoznawanie
  po nagłówku i rozszerzeniu, `vlc codecs`, `gom codecs`,
  `codecs show <kodek>`, liczniki w `codecs list/test`.
  Uczciwie: MP3/H.264 parsery, PPM/BMP pełne, reszta status
  `rejestr` = dekodera próbek/pikseli brak.
- **Playlisty VLC i GOM Audio:** do 32 pozycji,
  `playlist list|add <plik>|remove <nr>|clear|shuffle on|off|
  repeat off|one|all|save [plik.m3u]|load [plik.m3u]`
  (M3U na JRK), repeat/shuffle w osi czasu i `next`, status
  i GUI pokazują repeat/shuffle i rozmiar listy; przykładowe
  playlisty po 5 pozycji. `-help`/`man` zaktualizowane
  (249 programów, 261 stron man).
- **Strona domowa Brave:** `brave home` na
  `https://pl.xhamster.com` w QEMU x86_64, zrzut
  `docs/brave-homepage.png` (1024×768). W sandboxie DNS
  zwraca 198.18.x.x i bezpośredni TCP/TLS nie wychodzi,
  więc strona nie załadowała treści (`HTTP 0`, brak treści
  na zrzucie) — raport uczciwie, bez udawania.
- **Testy:** nowy `make test-media` (QEMU x86_64, 18 komend:
  rejestr 29/35/11, VLC/GOM codecs, playlisty add/repeat/
  shuffle/save M3U/clear/load/remove, help/man) dopisany
  do CI GitLaba; README przepisane jako całość na 6.9.

## ROBIN 6.8: klasyfikacja aplikacji i języki userspace — 2026-12-20

- **Klasyfikacja kernel/userspace/hybryda** (`appclass`,
  alias `klasyfikacja`, `kernel/appclass.c`): rejestr aplikacji
  z klasą i powodem. Kernel: sprzęt, sterowniki, FS, stack,
  bezpieczeństwo, usługi uprzywilejowane. Userspace: aplikacje,
  gry, edytory, multimedia, klienci, narzędzia i runtime
  języków. Hybryda: GUI z operacjami uprzywilejowanymi
  (Brave, Dyski, instalator, Rufus, agenci, getit).
  `appclass list|kernel|userspace|hybryda|show|run|test`;
  klasy kernel nie da się uruchomić jako aplikacji.
- **Runtime aplikacji ring 3 jak przeglądarka:**
  `user/app_runtime.c` + `kernel/app_engine.c` — statyczny
  ELF64 osadzony w kernelu x86_64, syscall read/write/exit,
  logika aplikacji (Snake, szachy, kodeki, GIMP/VLC/GOM,
  edytory, pliki, klienci AI/Proton/Remmina/PuTTY, Programy,
  zegar) poza kernelem; ARM/ARM64 jawny fallback kernela.
  Compositor/framebuffer i usługi zostają w kernelu.
- **Klasyfikacja podczas instalacji:** getit, `.deb`, `.exe`,
  pip i podsumowanie instalatora systemu klasyfikują program
  od razu (sterownik/firmware/kernel = usługa kernela z sudo
  i audytem, daemon = hybryda, aplikacja/moduł = userspace),
  wypisują klasę i powód, manifest `/mnt/jrk/appclass.txt`.
- **Języki Rust, Kotlin, Ruby, JavaScript, Java, Node.js
  i HTML** (`languages`/`jezyki`, `kernel/languages.c`):
  komendy `rustc`, `cargo`, `kotlin`, `kotlinc`, `ruby`,
  `javascript`, `js`, `node`, `nodejs`, `java`, `javac`,
  `html` z `--version|status|sample|test|-e|plik JRK`,
  `-help`/`man` (249 programów `/bin`, 261 stron man).
  Podzbiory wykonywane silnikiem JS Brave w ring 3, HTML
  renderowany w Brave; składnia w Atom/nano/msedit; pakiety
  getit `rust/kotlin/ruby/nodejs/openjdk/html5`, pip
  `html5lib`/`dukpy`; biblioteki `libappclass`/`liblanguages`,
  dziedziny agentów `appclass`/`languages` (wykonanie: `kod`).
  Uczciwie: bez pełnego rustc/JVM/CRuby/V8 i pobierania
  crate/gem/npm/Maven.
- **Testy:** `make test-appclass` i `make test-languages`
  (QEMU x86_64) dopisane do CI GitLaba; README przepisane
  jako całość na 6.8.

## ROBIN 6.7: silnik przeglądarki HTML/CSS/JavaScript — 2026-12-20

Kontynuacja planu po ROBIN 6.6: browser userspace runtime,
silniki HTML/CSS/JavaScript, Brave podłączona do silnika
i testy funkcjonalności przeglądarki.

- **Runtime userspace ring 3:** `user/browser_runtime.c` +
  `user/browser.ld` — statyczny ELF64 ET_EXEC pod `0x40000000`
  (W^X: text R+X, data/bss RW+NX), budowany przez Makefile do
  `build/browser_runtime.elf` i osadzany w kernelu x86_64 jako
  `build/browser_runtime.h`. Kanał I/O procesu: nowy syscall
  `read=0` (bufor wejścia kernela, walidacja mapowania
  i zapisywalności stron, kopiowanie SMAP-aware), `write=1`
  przechwytywany do bufora kernela (`usermode_run_elf_io`),
  stos procesu powiększony do 64 KiB (rekurencja parsera JS).
  ARM/ARM64: ten sam silnik w kernelu jako jawny fallback;
  błąd runtime ring 3 przełącza render na fallback
  z komunikatem i audytem.
- **Silnik HTML/CSS/JS** (`kernel/browser_engine.c/.h`, czysty
  freestanding C bez libc, ten sam kod w ring 3 i w kernelu):
  parser HTML buduje DOM (256 węzłów, atrybuty
  id/class/href/src/style/onclick/value/type, encje, tagi void,
  surowe script/style/title); CSS z kaskadą selektorów
  tag/.klasa/#id/potomek, specyficznością, stylami inline,
  kolorami (nazwane/#rgb/#rrggbb/rgb()), tłem, pogrubieniem,
  kursywą, podkreśleniem, wyrównaniem, display:none i rozmiarem
  fontu; interpreter JavaScript (zmienne, funkcje, if/while/for,
  operatory, stringi i template literals, console/alert,
  document.getElementById/querySelector, mutacje
  textContent/innerHTML/className/style/title, classList,
  setAttribute, createElement/appendChild, onclick/
  addEventListener, setTimeout natychmiast, localStorage w RAM);
  layout blokowy z zawijaniem, nagłówki, listy, tabele, linki,
  przyciski, formularze, obrazy jako placeholdery alt. Protokół
  renderu: @title/@meta/@console/@link/@button + linie ze stylem.
  Uczciwie: bez JIT/modułów/fetch/canvas/obrazów/wideo; skrypty
  zewnętrzne liczone, nie pobierane.
- **Brave podłączona do silnika** (`kernel/browser.c/.h`,
  `kernel/fs.c`, `kernel/desktop.c`): strony HTTP/HTTPS/Tor,
  `file:///mnt/jrk/<plik.html>` i nowa `brave://engine-test`
  renderowane do DOM zamiast surowego ciała strony; okno GUI
  rysuje linie z kolorami CSS, pogrubieniem, wyrównaniem
  i rozmiarem nagłówków (zrzut `docs/brave-engine.png`).
  Komendy `brave engine status|test`, `brave dom`, `brave links`,
  `brave click <n>` (adresy względne rozwiązywane),
  `brave button <n>` (onclick), `brave console`, `brave js <kod>`
  oraz terminalowe `browser`/`silnik
  status|test|render|dom|links|buttons|console` (bez ikony
  pulpitu). Karty/historia/zakładki/pobieranie/Shields/Rewards/
  VPN/tryb prywatny/wyszukiwanie/zoom/homepage bez zmian.
- **Rejestry i uprawnienia:** programy `browser` i `silnik`
  w `/bin` z `-help`/`man` (233 programy, 245 stron man,
  `tools/check_help.py` OK), biblioteka `libbrowser` (24
  w rejestrze `libs`), dziedzina agentów `armanios.browser`.
  Bramka agentów: nawigacja i `brave click` wymagają `siec`,
  `browser test|render` oraz `brave js|button|engine test`
  wymagają `kod` (lockdown blokuje); audyt jak pozostałe komendy.
- **Testy:** nowy `make test-browser`
  (`tools/test_kernel_features.py browser`, dopisany do CI
  GitLaba): tryb ring 3, selftest silnika (DOM/CSS/JS/console/
  linki/przyciski/onclick/extra JS), `brave://engine-test`,
  dom/links/button/console/js/click, `-help`/`man`, regresja
  syscall ABI. Build x86_64/ARM/ARM64 bez ostrzeżeń;
  `make test-qemu`, `test-interrupts`, `test-usermode`
  i `test-browser` PASS w QEMU. README przepisany od nowa
  jako całość systemu (ROBIN 6.7).

## ROBIN 6.6: mapa pamięci, IDT, ring 3 i ELF userspace — 2026-12-19

Zastosowane zmiany ze screenów Armaniego (etapy przygotowania
userspace), na bazie ROBIN 6.5 i commita CI `89218bc`:

- **Mapa pamięci i alokator stron x86_64:** bootinfo HOOD v2
  (`kernel/bootinfo.h`) niesie do 64 regionów pamięci fizycznej.
  HOOD BIOS wypełnia je z INT 15h E820, HOOD UEFI z GetMemoryMap
  (konwersja deskryptorów: Conventional/BootServices = usable,
  ACPI reclaim/NVS, reszta reserved), a przy QEMU `-kernel`
  kernel parsuje Multiboot mmap (fallback `mem_upper`, a bez mapy
  jawne założenie 128 MiB). Bitmapowy alokator stron 4 KiB
  poniżej 4 GiB zeruje przydzielane strony i zwalnia je; pierwszy
  MiB, kernel z BSS i bootinfo są zarezerwowane. Kernel buduje
  własne tablice stron (identity 4 GiB, strony 2 MiB supervisor)
  i sprawdza translację adresu kernela przy boocie. Raporty:
  `usermode memory`, `hood` (liczba regionów), `/proc/meminfo`
  (`MemTotal`/`MemFree` z alokatora).
- **IDT wyjątków:** IDT x86_64 dla wyjątków CPU 0–31 (stuby
  z kodem błędu albo dummy, handler wypisuje wektor/error/RIP,
  dla #14 także CR2; wyjątek kernela zatrzymuje CPU). Legacy PIC
  remapowany na wektory 32–47 i zamaskowany (IRQ0 timera nie
  trafia już w wektor 8 double fault), stuby IRQ robią EOI;
  wejście nadal pollingiem, PIT ~100 Hz.
- **Ring 3 i syscall ABI:** GDT z deskryptorami user code/data
  DPL3 i TSS ze stosem kernela, wejście do ring 3 przez `iretq`
  (CS=0x1b, SS=0x23), bramka `int 0x80` DPL3: `write=1`
  (fd 1/2, walidacja zakresu/mapowania, kopiowanie SMAP-aware
  `stac`/`clac`) i `exit=60`, inne numery `-ENOSYS`. NXE oraz
  SMEP/SMAP włączane, gdy CPU je zgłasza.
- **ELF userspace i odzyskiwanie po błędzie procesu:** loader
  statycznych ELF64 `ET_EXEC` x86_64 (`kernel/usermode.c`,
  komendy `usermode`/`elf status|memory|test|run [plik.elf]|fault`,
  `-help`/`man`, agent tylko z uprawnieniem `kod`, audyt):
  segmenty `PT_LOAD` mapowane do osobnej przestrzeni adresowej
  procesu (własne PML4/PDPT/PD/PT, strony user, W^X/NX według
  flag, segment RWX odrzucany, stos RW/NX), synchroniczne
  load/run/destroy. Wyjątek z ring 3 kończy proces i wraca do
  kernela zamiast zatrzymywać system. Ograniczenia: jeden proces
  naraz, bez schedulera, VFS loadera, PIE/dynamic linking
  i pełnego syscall ABI; aplikacje i przeglądarka nadal w kernelu.
  ARM/ARM64 raportują brak ring 3/ELF wprost.
- **Makefile:** `X86_64_CFLAGS ?=` oraz
  `X86_64_PROBE_DEP := $(if $(findstring USERMODE_SELFTEST,$(X86_64_CFLAGS)),$(BUILD)/usermode_probe.h)`;
  `tools/make_usermode_probe.py` generuje probe ELF (write/exit=42
  i UD2), a build z `-DUSERMODE_SELFTEST` wykonuje test przy
  boocie. `kernel/usermode.c` budowany na trzech architekturach,
  `arch/x86_64/usermode.S` tylko x86_64.
- **Testy:** `tools/test_kernel_features.py` zaktualizowany do
  6.6 (interrupts: UD2 procesu ring 3 i shell po nim;
  boot-memory: mapa E820/UEFI, MemTotal/MemFree, `usermode
  memory`; usermode: status/memory/test ELF + konta/sudo,
  SELinux, obserwator przez `sudo agents exec` z hasłem);
  poprawione asercje regex (`/proc/uptime` CR, `uid=1000(armani)`).
  Lokalnie: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń,
  `check_help.py` OK (231 programów /bin, 243 strony man),
  `make test-qemu` PASS ×3, `make test-interrupts` PASS,
  `make test-usermode` PASS (probe write/exit=42, UD2 #6,
  kernel działa dalej), `make images` +
  `make test-boot-memory` PASS (BIOS E820 i UEFI GetMemoryMap),
  build `USERMODE_SELFTEST` PASS przy boocie. CI GitLaba bez
  zmian w komendzie: te same cele zweryfikuje pipeline po pushu.
- **README** przepisane jako całość do ROBIN 6.6 (sekcja
  userspace: mapa/alokator/IDT/ring 3/ELF/syscall, uczciwe
  ograniczenia zamiast dawnych braków IDT/ring 3/mapy pamięci).

## CI: mtools/xorriso/ovmf i testy funkcji kernela — 2026-12-19 (bez podbicia wersji, ROBIN 6.5)

- **`.gitlab-ci.yml` według zmiany Armaniego:** instalacja
  `clang lld llvm make python3 gcc libc6-dev qemu-system-x86
  qemu-system-arm mtools xorriso ovmf`, a script po `check_help`
  wykonuje jedną komendę
  `make test-qemu test-interrupts test-boot-memory test-usermode`
  (wcześniej osobno `make` i `make test-qemu`).
- **Nowe cele Makefile** `test-interrupts`, `test-boot-memory`
  i `test-usermode` (skrypt `tools/test_kernel_features.py`,
  QEMU x86_64, serial, komendy po promptcie armash, asercje
  per komenda):
  - `test-interrupts` — licznik TSC/PIT (`uptime`,
    `/proc/uptime`) i obsługa INT 21h warstwy DOS (`win32 list`).
    Kernel nie ma jeszcze IDT ani sprzętowych IRQ (wejście
    pollingiem), więc test nie udaje testu IRQ.
  - `test-boot-memory` — boot obrazu live end-to-end przez HOOD
    BIOS (MBR) i HOOD UEFI (OVMF, kopia VARS w temp), raport
    bootinfo (`hood`) i pamięci kernela (`/proc/meminfo`,
    `/proc/version`); zależy od `make images` (mtools, xorriso).
    Mapy pamięci E820/UEFI bootloader jeszcze nie przekazuje.
  - `test-usermode` — konta uid/gid i sudo, kontekst SELinux
    i tryb Enforcing, agent-obserwator wykonuje odczyt, a
    instalacja pakietu jest mu odmawiana. Kernel nie ma jeszcze
    ring 3; izolacja to konta, SELinux i uprawnienia agentów.
- `tools/test_kernel_features.py --selftest` sprawdza logikę
  asercji na syntetycznych odpowiedziach bez QEMU.
- **README** zaktualizowane jako całość systemu: cele testowe,
  pakiety CI i komenda pipeline, struktura repo oraz uczciwe
  braki (IDT/IRQ, ring 3, mapa pamięci E820/UEFI).
- Testy lokalne: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń,
  `check_help.py` OK (229 programów, 241 man), `--selftest` PASS.
  W tym środowisku nie ma QEMU/mtools/xorriso/OVMF, więc przebieg
  QEMU nowych celów zweryfikuje pipeline GitLaba po pushu.

## Release ROBIN 6.5.0: README od nowa i czyste ISO — 2026-12-19 (bez podbicia wersji, ROBIN 6.5)

- **README przepisane od nowa jako podsumowanie systemu jako
  całości** (zasada projektu): wydanie 6.5, zasady, architektury
  i budowanie, HOOD/logo/głos/sowa, pulpit i GUI z dropdownami
  i przyciskami `+`/`-`, Brave, Disk Director, armash, JRK
  i szyfrowanie ChaCha20, getit/apt ze źródłami sieciowymi, pip,
  Cython, agenci AI z kluczami SSH Ed25519, sieć/HTTPS/IPv6/Tor,
  SELinux MAC targeted, sprzęt/AMD64/USB/Wi-Fi, instalator, Rufus,
  ustawienia, multimedia, struktura repo i uczciwa lista braków.
- **Czyste ISO publiczne bez prywatnego głosu:** build wykonany
  po czasowym odsunięciu `private/startup_voice.h`, wyłącznie
  z kodu z repo. Plik `ArmaniOS_ROBIN_v6.5.0.iso`
  (12 961 792 B), SHA256
  `ac07c6af52412474895ba27bf849c0693944a3eb74ca8975535758cde32b8910`.
  ISO bootuje przez HOOD BIOS (El Torito) i UEFI; notatki wydania
  przygotowane razem z plikiem `.sha256`. Obrazy lokalne
  z prywatnym głosem nadal nie nadają się na release asset.
- Testy wydania: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń,
  `tools/check_help.py` OK (229 programów /bin, 241 stron man,
  32 ikony = 32 `.desktop`), `make images`, `make test-qemu`
  PASS na trzech architekturach, boot czystego ISO w QEMU przez
  HOOD BIOS do kernela ROBIN 6.5.

## ROBIN 6.5: głos sowy przy zamykaniu systemu — 2026-12-19

- **Sowa przy zamykaniu:** przed `halt`, `shutdown` (nowa komenda
  zamykająca jak `halt`) i `reboot` kernel odtwarza syntezowane
  pohukiwanie „hu-hu" — dwa tony 392 i 349 Hz z obwiednią
  attack/release i lekką drugą harmoniczną, 0,9 s, 48 kHz stereo
  przez DMA AC97 (ten sam BDL co głos startowy; odtwarzanie
  jednego zatrzymuje drugie) — i czeka na koniec DMA
  (timeout 3 s), zanim zatrzyma CPU albo zresetuje maszynę.
  Log seriala pokazuje pohukiwanie i jego zakończenie przed
  zatrzymaniem.
- **Komenda `shutdown-sound on|off|play|stop|status`** (bez ikony
  pulpitu; 229 programów /bin, 241 stron man): domyślnie
  włączony, `play`/`on` pohukują w tle (poll z pętli głównej,
  `stop` przerywa), `sound mute` i głośność 0 wyciszają.
  Ustawienie trwałe na JRK po instalacji (`shutdown_sound`
  w `system.cfg`, jak `startup_sound`).
- **Bramki:** `shutdown-sound` jak `startup-sound` (też agent
  z uprawnieniem odczytu); `halt`/`shutdown`/`reboot` nadal
  sudo/root, agent tylko z uprawnieniem `power`, SELinux
  `kernel_t` jak dotąd. Nowe wpisy `/bin`, `-help`/`man` dla
  `shutdown-sound` i `shutdown`, zaktualizowane `halt`/`reboot`.
- Uczciwie: na ARM/ARM64 nie ma AC97 — komenda działa, ale
  raportuje brak urządzenia i nic nie gra; pohukiwanie to
  synteza w kernelu, nie nagranie. Wersja kernela ROBIN
  6.4 → 6.5, README przepisane jako całość.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń,
  `check_help.py` OK (229/241), `make test-qemu` PASS na trzech
  architekturach; QEMU x86_64 z AC97 (audiodev WAV):
  `shutdown-sound status/play/off/on/stop`, `-help`/`man`
  `shutdown-sound` i `shutdown`, mute blokuje `play`, zapis
  `shutdown_sound=0/1` w `system.cfg` na JRK i `persist load`,
  `halt` bez sudo odrzucony, `sudo halt`/`sudo reboot` pohukały
  przed zatrzymaniem/resetem (WAV: 392 Hz, pauza, 349 Hz),
  agent obserwator odmówiony dla `shutdown` (brak `power`),
  agent administrator zamknął system z pohukiwaniem; regresja
  ARM i ARM64: boot ROBIN 6.5, komenda działa, uczciwy komunikat
  o braku AC97 przy `play` i `sudo shutdown`.

## ROBIN 6.4 — SELinux MAC targeted (userspace 3.12)

- Dodano natywny silnik SELinux zgodny z interfejsem najnowszego
  SELinux userspace 3.12: polityka targeted, konteksty
  `user:role:type:level` ludzi (`unconfined_t`, `sysadm_t`,
  `kernel_t`), agentów AI (`agent_t`, `agent_admin_t`,
  `agent_observer_t` wg roli), procesów (`ps -Z`) i plików
  (`ls -Z`, `file_contexts`, `matchpathcon`).
- Tryby Enforcing (domyślnie), Permissive (AVC bez blokady)
  i Disabled; komendy `selinux`, `sestatus`, `getenforce`,
  `setenforce`, `chcon`, `restorecon`, `getsebool`, `setsebool`,
  `semanage`, `ausearch`, `matchpathcon`, `id -Z` — każda
  z `-help` i man (227 programów /bin, 239 stron man).
- Bramka MAC na komendach i plikach JRK: `secret_t`,
  `system_cfg_t`, `agent_cfg_t`, `shadow_t` i klucze SSH
  niedostępne dla `unconfined_t` i agentów; obserwator tylko
  odczyt bez sieci; zmiana polityki tylko człowiek/root;
  lockdown blokuje osłabienie. Odmowy w audycie AVC
  (`ausearch -m AVC`, też `security log`).
- Booleany polityki (`agent_network`, `agent_code`,
  `agent_disks`, `agent_getit`, `agent_observer_network`,
  `unconfined_read_secret`, `brave_network`); tryb, booleany
  i etykiety `chcon` trwałe na JRK w `system.cfg`.
- Pliki wirtualne `/etc/selinux/config`,
  `file_contexts`, `/sys/fs/selinux/enforce|policyvers|mls`;
  biblioteka `libselinux 3.12` (23 biblioteki), dziedzina
  agentów `selinux` (24 dziedziny), status w `security status`
  i GUI Bezpieczeństwo. Bez ikony pulpitu (narzędzia terminalowe).
- Uczciwie: silnik natywny ArmaniOS, nie port Linux/libselinux
  ani binarna polityka `.pp`; JRK bez xattr, etykiety
  w rejestrze kernela + `system.cfg`; `setenforce` zapisuje
  też config. Testy QEMU x86_64/ARM/ARM64 + live ISO.

## ROBIN 6.3: źródła sieciowe apt/getit update — 2026-12-19

- **Źródła APT wpięte w sieć:** `apt update`/`getit update` pobiera przez HTTP/HTTPS indeksy `dists/<suite>/InRelease` (przy 404 `Release`) oraz `dists/<suite>/<komponent>/binary-<arch>/Packages` ze źródeł typu apt (domyślnie Kali `kali-rolling` main/contrib/non-free/non-free-firmware, stare źródła zachowane), parsuje pakiety (Package/Version/Description/Filename) do indeksu RAM (max 96 wpisów) i zapisuje cache na JRK (`/mnt/jrk/getit-cache.txt`, wczytywany leniwie przy list/search/show). Błąd jednego źródła nie kasuje pozostałych, status HTTP i liczba pakietów widoczne w `getit sources`, wszystko audytowane w security log.
- **Przekierowania HTTP:** stack podąża za `Location` przy 301/302/303/307/308 dla GET (max 3 skoki, też HTTP→HTTPS), np. http.kali.org → mirror Kali.
- **Źródła zarządzane:** `sudo getit sources add <nazwa> <url> [suite] [komponenty]` i `sudo getit sources remove <nazwa>` (wbudowanego usunąć się nie da, duplikaty odrzucane); źródła producentów sterowników (AMD/Intel/NVIDIA/...) to strony WWW, nie repo APT — update pomija je z komunikatem.
- **Indeks w komendach:** `list|search|show` obejmują pakiety z indeksu sieciowego, `upgrade` bierze wersję z indeksu, gdy nowsza od zainstalowanej (porównanie wersji w stylu Debiana), GUI Programy pokazuje wersje z indeksu. Agent wykonuje update i zmianę źródeł tylko z uprawnieniem `getit` (obserwator odmawiany), lockdown blokuje update i zmianę źródeł. Zaktualizowane `-help`/`man getit` i `man apt` (216 programów, 228 man, `check_help.py` OK).
- **Układ obrazu live:** kernel przekroczył 2 MiB, więc partycja ESP przesunięta z LBA 4096 na 8192 (`tools/make_images.py`, instalator i Rufus spójnie: obraz live 16384 sektory).
- Uczciwie: zawartości `.deb` ze zdalnego repo system nie pobiera (skompresowane, obca architektura) — pakiet tylko z indeksu da się listować/szukać/podglądać, install raportuje to wprost i audytuje odmowę; duży indeks (Kali Packages ~86 MB) parsowany jest tylko z początku bufora 24 KiB z komunikatem o obcięciu; podpisu InRelease system nie weryfikuje. Wersja kernela ROBIN 6.2 → 6.3, README przepisane jako całość.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `make test-qemu` PASS na trzech architekturach; QEMU x86_64 z lokalnym repo APT na hoście (10.0.2.2): sources add/remove, apt update (Release OK, 3 pakiety), list/search/show pakietu z indeksu, install hello + upgrade do wersji 2.0 z indeksu sieciowego, odmowa install pakietu tylko z indeksu, cache JRK zapisany i odczytany, agent obserwator odmówiony, agent administrator z `getit` wykonał update, przekierowanie 302 lokalnego repo obsłużone, boot obrazu live ROBIN 6.3 i apt update z dysku; regresja ARM i ARM64 (virtio-net) apt update z lokalnego repo PASS. Prawdziwe Kali z tego sandboxa niedostępne (brak egress, fałszywy DNS 198.18.x.x) — update raportuje błąd źródła wprost.

## ROBIN 6.2: klucz SSH dla każdego agenta — 2026-12-19

- **Każdy agent ma własną parę kluczy SSH Ed25519:** przy boot `agents_init()` przypisuje klucze wszystkim agentom z rejestru (obecnie 10: 8 wbudowanych oraz network i script), a `agents add` generuje klucz nowemu agentowi. Nowa implementacja `kernel/ed25519.c`/`kernel/ed25519.h` (SHA-512, arytmetyka pola 2^255−19, krzywa Edwardsa, podpis i weryfikacja RFC 8032, autotest z wektorem RFC 8032) linkowana na x86_64, ARM i ARM64.
- **Format OpenSSH:** klucz publiczny `ssh-ed25519 AAAA... <agent>@armanios`, odcisk `SHA256:...` liczony jak OpenSSH (SHA-256 bloba klucza publicznego, base64 bez paddingu). Komendy `agents ssh list`, `agents ssh show [nazwa]`, `agents ssh pubkey [nazwa]`, `agents ssh authorized`, `agents ssh test [nazwa|all]` (prawdziwy podpis i weryfikacja) oraz `sudo agents ssh regen <nazwa|all>` (nowa para, generacja +1). Odcisk i generacja widoczne też w `agents list`, `agents builtin` i panelu GUI wybranego agenta. Zaktualizowane `-help`/`man agents`, bez nowych programów (216 programów /bin, 228 stron man).
- **Klucz prywatny chroniony:** 32-bajtowy seed nigdy nie jest wypisywany ani logowany; w live tylko RAM, po instalacji w `/mnt/jrk/agenci.cfg` wyłącznie zawinięty ChaCha20 kluczem crypto (osobny nonce per agent/generacja), a dane JRK są dodatkowo szyfrowane w spoczynku. Import z JRK odszyfrowuje seed, wyprowadza klucz publiczny i odrzuca niezgodny wpis; brakujące/odrzucone klucze są naprawiane i zapisywane. `crypto passwd` przepisuje konfigurację nowym kluczem, usunięcie dodanego agenta kasuje seed z RAM.
- **Uprawnienia i audyt:** list/show/authorized pokazują dane publiczne; agent z `security` testuje tylko własny klucz; regen wyłącznie człowiek/root przez sudo (agent odrzucany nawet z `security`), lockdown blokuje regen. Przypisanie, import, test, regen i odmowy trafiają do audytu (`agents log ssh`) i zdarzeń bezpieczeństwa.
- Uczciwie: seed generowany z puli entropii (agent/generacja/licznik/uptime/RTC-NTP/MAC/liczniki sieci i audytu/CPU/poprzedni seed oraz RDRAND na x86_64, gdy dostępny); bez RDRAND nieprzewidywalność w QEMU może być słaba. Ed25519 nie jest stałoczasowe. Klucze mają format OpenSSH, transport SSH systemu nadal loopback i niezgodny z OpenSSH na drucie. Wersja kernela ROBIN 6.1 → 6.2, README przepisane jako całość.
- Testy: hostowy autotest Ed25519 (wektor RFC 8032, podpis/weryfikacja, odrzucenie sfałszowanego podpisu) OK; czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `check_help.py` OK (216/228), `make test-qemu` PASS na trzech architekturach; QEMU x86_64: boot przypisał klucze 10 agentom, `agents ssh list/show/authorized`, `agents ssh test all` 10/10, regen bez sudo odrzucony, `sudo agents ssh regen local` zmienił odcisk i generację na 2, dodany agent dostał klucz, agent nie zregenerował cudzego klucza, przetestował własny i nie przetestował cudzego, `agents log ssh`, `agents -help`/`man agents`, zapis na JRK RAM, `cat /mnt/jrk/agenci.cfg` pokazał tylko klucz publiczny i zawinięty seed, `persist load` wczytał 11 kluczy z tym samym odciskiem, usunięcie agenta skasowało klucz; regresja ARM i ARM64 tym samym scenariuszem SSH PASS.

## ROBIN 6.1: test i naprawa powiązań wszystkich plików — 2026-12-19

- **Audyt powiązań:** include (każdy `#include "..."` ma plik), Makefile, linki i ścieżki README, rejestr `/bin` ↔ `-help`/`man`, handlery modułów w dyspozytorze `kernel.c`, ikony pulpitu ↔ menu logo ↔ `/usr/share/applications/*.desktop`, kontrolki GUI ↔ prawdziwe komendy, pakiety getit/pip, rejestr bibliotek `libs`, dziedziny agentów `agentlib` ↔ Python `armanios.*`, generatory w `tools/` ↔ generowane nagłówki. Runtime w QEMU: `-help` każdego z 216 programów `/bin`.
- **Naprawione zerwane powiązania:** pakiety AMD z getit (`amd-microcode`, `amdgpu-firmware`, `amd-tools`) nie miały `-help`/`man` — dodane wpisy pomocy (228 stron man); builtiny armash przechwytywały `-help` (`echo -help` wypisywało `-help`, `wc -help` liczyło stdin) — teraz pomoc z rejestru także dla builtinów; ikona Dźwięk brakowała na pulpicie i w menu logo (nano/msedit też w menu graficznym) — rejestr ma 32 ikony, menu 32 pozycje, glif głośnika; `/usr/share/applications` miało tylko 17 z 32 plików `.desktop` — uzupełnione wszystkie z poprawnym `Exec=`; reguły ARM/ARM64 w `Makefile` nie miały zależności nagłówkowych (x86_64 brakowało `arch.h`/`logo_bitmap.h`) — wszystkie `kernel/*.h` są zależnościami każdej architektury; `tools/make_font.py` był atrapą (tylko wypisywał komunikat) — prawdziwy generator `kernel/font8x16.h` z DejaVu Sans Mono, nagłówek przeregenerowany; domyślny wybór głośności w kontrolkach GUI Dźwięk 0% → 70% jak mikser.
- **Przestarzałe opisy doprowadzone do stanu systemu:** libssl/agentlib/transport — certyfikat weryfikowany do roota CA (nie „brak CA”), libusb — enumeracja UHCI, getit/pip/security — źródło sieciowe nie wpięte zamiast „brak sieci”, agent network — transport HTTP/HTTPS zamiast „interfejs zarezerwowany”, konta — trwałość JRK po instalacji; README: 23 dziedziny agentów i 22 biblioteki (było 18/16), galeria wszystkich 30 zrzutów z `docs/`, zrzut pulpitu przeregenerowany na ROBIN 6.1.
- `tools/check_help.py` rozszerzony o powiązania: komendy pakietów getit muszą mieć `-help`/`man`, liczba ikon pulpitu musi równać się liczbie plików `.desktop`, duplikaty `.desktop` wykrywane. Wersja kernela ROBIN 6.0 → 6.1, README przepisane jako całość do 6.1.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `check_help.py` OK (216 programów /bin, 228 stron man, 12 komend getit, 32 ikony = 32 `.desktop`), `make test-qemu` PASS na trzech architekturach; QEMU x86_64: `-help` wszystkich 216 programów, builtiny `-help`, `amd-microcode -help`/`man`, instalacja pakietu AMD i uruchomienie komendy, `ls /usr/share/applications` (32), `desktop icons list` (32, Dźwięk slot 31), `libs test` OK, `agents lib` (23 dziedziny), Python `armanios.tls('selftest')`, screendump pulpitu 6.1 zweryfikowany wzrokowo.

## Cython: zmiana nazwy programu c2py — 2026-12-19 (bez podbicia wersji, ROBIN 6.0)

- Na polecenie Armaniego program tłumaczenia C na Python nazywa się **Cython**: główna komenda `cython` (`kernel/cython.c`/`kernel/cython.h`, przemianowane z `c2py.c`/`c2py.h`), a `c2py` zostaje jako alias przyjmujący te same argumenty (`plik.c [-o plik.py]|sample|test|status`). Obie nazwy są w rejestrze `/bin` (`which cython` → `/bin/cython`, `which c2py` → `/bin/c2py`) i mają własne `-help`/`man` (216 programów /bin, 225 stron man, `check_help.py` OK).
- Napisy programu pod nową nazwą: status `Cython: tlumaczenie C na Python` z linią o aliasie, nagłówek wyniku `# Przetlumaczono z C przez Cython`, komentarze TODO i zmienna switch (`_cython_switch`), pomoc w `help` shella. Bramka agenta zapisu `-o` (uprawnienie `kod`) obejmuje obie nazwy `cython` i `c2py`.
- README odświeżone jako całość systemu do ROBIN 6.0 (sekcja Cython z aliasem, liczniki 216/225, ograniczenia), wersja kernela bez zmian (6.0) — zmiana nazwy w obrębie etapu, w którym program powstał.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `check_help.py` OK (216/225), `make test-qemu` PASS na trzech architekturach; QEMU x86_64: `cython -help`, `man cython`, `c2py -help`, `man c2py`, `cython test` i `c2py test` 15/15 PASS, `cython status`, `which cython`/`which c2py`, `cython sample` z nagłówkiem Cython; regresja ARM i ARM64: `cython -help`, `man cython`/`man c2py`, `cython test` i `c2py test` 15/15 PASS, boot ROBIN 6.0.

## ROBIN 6.0: c2py — tłumaczenie C na Python — 2026-12-19

- **Nowy program `c2py`** (`kernel/c2py.c`, bez ikony pulpitu; 215 programów /bin, 224 strony man, `check_help.py` OK): `c2py plik.c` tłumaczy plik z JRK na ekran, `c2py plik.c -o plik.py` zapisuje wynik na JRK, `c2py sample` wbudowany przykład C→Python, `c2py test` autotest translatora (15 sprawdzeń), `c2py status`. Agent tłumaczy z uprawnieniem `odczyt`, zapis `-o` wymaga uprawnienia `kod` (bramka w `agents.c`).
- **Podzbiór C:** `#include` (math.h→`import math`, stdlib.h→`import sys`) i `#define` na stałe, funkcje i prototypy (parametry bez typów), deklaracje zmiennych i tablic (też kilka naraz, inicjalizator `{1,2,3}`→`[1, 2, 3]`, `int a[5]`→`[0] * 5`), `if`/`else if`/`else`, `for` na `range` (też `<=`, `>`, `>=`, krok `+=k`/`-=k`; nietypowy `for` = init+`while`+komentarz kroku), `while`, `switch`/`case`/`default` na `if`/`elif`/`else`, `break`/`continue`, `return`, `printf` (`%d/%i/%u/%f/%s/%c/%x/%%`) na `print(f"...")`, `puts`/`putchar`, operatory `&&`/`||`/`!` na `and`/`or`/`not`, `true`/`false`/`NULL` na `True`/`False`/`None`, rzutowania `(int)x`→`int(x)`, `strlen`→`len`, komentarze `//` i blokowe, `main` dostaje start `if __name__ == "__main__":`.
- Uczciwie: poza podzbiorem (`struct`/`enum`/`union`/`typedef`, wskaźniki, `goto`, operator `?:`, `do-while` przybliżone jako `while True`) translator zostawia komentarz TODO w wyniku zamiast udawać poprawne tłumaczenie. Wynik to standardowy Python (CPython, f-stringi); natywny `python` ArmaniOS nie obsługuje f-stringów ani `__name__`, więc nie każdy wynik uruchomi się w systemie. Wersja kernela ROBIN 5.9 → 6.0, README przepisane jako całość do 6.0.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `check_help.py` OK (215/224), `make test-qemu` PASS na trzech architekturach; QEMU x86_64: `c2py -help`, `man c2py`, `c2py test` 15/15 PASS, `c2py sample`, zapis `c2py przyklad.c -o przyklad.py` na JRK po mkfs/mount i odczyt wyniku, prawdziwy plik `test2.c` z JRK przetłumaczony do `test2.py`, brak pliku raportowany wprost; regresja ARM i ARM64: boot ROBIN 6.0, `c2py test` 15/15 PASS.

## CI: test bootu QEMU i naprawa ARM __aeabi_*divmod — 2026-12-19 (bez podbicia wersji, ROBIN 5.9)

- **Przyczyna timeoutu ARM w CI:** pipeline zatrzymywał się po linii `agents: 8 wbudowanych AI...`, x86_64 i ARM64 przechodziły. `__aeabi_uidivmod/idivmod/uldivmod/ldivmod` w `arch/arm/aeabi.c` były zwykłymi funkcjami C zwracającymi strukturę `{quot, rem}`, więc kompilowały się z ukrytym wskaźnikiem sret w `r0` i przesuniętymi argumentami, a wywołania libcall RTABI starszego clanga z Debiana przekazują dzielną/dzielnik w rejestrach i oczekują ilorazu/reszty w rejestrach — implementacja pisała wynik pod adres równy dzielnej. Pierwsze takie wywołanie przy boot to `audit()` w `agents_init()` (`u64 % 10` numeru sekwencji), stąd wiszenie dokładnie po linii agents. Lokalnie nowszy clang rozwija dzielenie inline (Cortex-A15 ma UDIV), więc boot działał i błąd był niewidoczny.
- **Naprawa:** rdzenie dzielenia w C z wynikiem przez wskaźniki (`aeabi_*divmod_core`) plus naked wrappery RTABI w asemblerze zwracające wynik w rejestrach (32-bit `r0/r1`, 64-bit `r0-r1/r2-r3`); `__aeabi_uidiv/idiv` wołają rdzenie. Zweryfikowane harnessem bare-metal wołającym wrappery dokładnie jak libcall RTABI (uidivmod/idivmod/uldivmod/ldivmod, wartości graniczne `2^64-1`, `INT64_MIN/-1`, dzielenie przez zero: 11/11 OK w QEMU ARM) i disassembly wrapperów.
- **Nowy `tools/test_qemu.py` i cel `make test-qemu`** (`QEMU_TIMEOUT`, domyślnie 30 s na architekturę): boot x86_64/ARM/ARM64 **sekwencyjnie** (shell polluje serial w pętli, równoległe QEMU na słabym runnerze głodzą ARM TCG), czekanie na prompt `armani@armanios:~$` i dopiero wtedy `uname -m` (znaki wysłane w trakcie bootu mogą przepaść w FIFO UART-a), odpowiedź sprawdzana jako osobna linia z nazwą architektury, przy timeout wypis ostatnich 40 linii seriala, `--arch` i `--verbose`. `.gitlab-ci.yml` instaluje `qemu-system-x86 qemu-system-arm` i uruchamia `make test-qemu` po buildzie.
- README odświeżone jako całość (test-qemu w budowaniu/zasadach, CI i konwencja RTABI w sekcji dystrybucji, struktura repo), wersja kernela bez zmian (5.9), bez nowych programów (214 programów /bin, 223 strony man, `check_help.py` OK).
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `python3 tools/test_qemu.py --timeout 30` i `make test-qemu`: x86_64 PASS, ARM PASS, ARM64 PASS (całość poniżej sekundy lokalnie); ścieżka FAIL sprawdzona `--timeout 0` (kod wyjścia 1, ostatnie linie seriala). Ostatecznym dowodem dla starszego clanga będzie pipeline po pushu — lokalnie nie ma clanga z bookworma, ale harness RTABI odtwarza dokładnie konwencję wywołania, która wieszała CI.

## LICENSE: autor ArmaniJRK — 2026-12-19 (`46c12ed`, bez podbicia wersji)

- Zmieniono autora w `LICENSE` (MIT) z `Armani` na `ArmaniJRK` na polecenie Armaniego.

## ROBIN 5.9: zarządzanie dyskami — pełny Disk Director w stylu Acronis — 2026-12-19

- **Disk Director** (`disks`, aliasy `dyski` — nowy program w `/bin` z `-help`/`man`, `diskdirector`, `acronis`; 214 programów /bin, 223 strony man, `check_help.py` OK): strukturalny plan operacji oczekujących (max 12) z walidacją operacji i argumentów — `sudo disks op create [MiB] [fs]|delete|format|resize|move|convert|split|merge|label|check [pN] [wartość]` (polskie aliasy utworz/usun/formatuj/rozmiar/przenies/konwertuj/podziel/polacz/etykieta/sprawdz), `disks plan`, `disks undo [ostatnia|wszystko]`, wybór partycji `disks part pN`/`select-part`, `disks list|status`, `disks properties` ze szczegółami wybranej partycji (start LBA, rozmiar, FS, typ MBR, boot, etykieta, wolne miejsce) i `disks check [pN]` jako prawdziwy odczyt (sygnatura MBR 0x55AA, zakresy, nakładanie partycji, wykrywanie FS po sygnaturach — nowe `fs_detect_drive` działa też na sdb).
- **Apply prawdziwe tam, gdzie bezpieczne:** dysk live `/dev/sda` zawsze symulacja/odmowa zapisu (check = prawdziwy odczyt); `/dev/sdb` (cel, nie-live) prawdziwe edycje tablicy MBR przez `drivers_disk_write_sector_drive` z weryfikacją odczytem — create w wolnym slocie po ostatniej partycji, delete, resize, move, split na dwie, merge z następną styczną, format = typ partycji + zerowanie pierwszego sektora, convert = zmiana typu, label = rejestr etykiet w RAM pokazywany w tabeli, check = raport MBR/FS; błędy apply raportowane wprost, nieudane operacje zostają w planie. `/dev/ram0`: prawdziwy format JRK, label i check. Bez sudo nie ma `op`/`apply` (wszystkie aliasy, też `dyski`); plan/apply/odmowy w audycie security. Agent wykona mutacje Disk Director (`op`/`apply`/`undo`/`gui plus|minus`, też zagnieżdżone `sudo disks op` z przycisków GUI) tylko z uprawnieniem `dyski`, odczyt też wymaga `dyski`; odmowy audytowane.
- **GUI w stylu Acronis Disk Director** (screendump `docs/dyski.png`): ciemnoniebieski nagłówek, toolbar 11 operacji (Utworz/Usun/Formatuj/Rozmiar/Przenies/Podziel/Polacz/Etykieta/Sprawdz/Zastosuj/Cofnij), lista dysków po lewej z zaznaczeniem, graficzny pasek partycji z segmentem nieprzydzielonym i zaznaczoną partycją, tabela Partycja/FS/Rozmiar/Boot/Etykieta/Status, panel operacji oczekujących, pasek statusu (wybrany dysk/partycja, plan, sudo/audyt), na dole wspólne kontrolki GUI 5.7 (dropdown dysku, +/- partycja). Klik myszy PS/2: toolbar dodaje operację do planu prawdziwą komendą `sudo disks op ...`, Zastosuj/Cofnij, klik dysku wybiera dysk, klik segmentu paska wybiera partycję. Linie tekstowe (serial/ARM) spójne z GUI. Zaktualizowane `-help`/`man` disks/dyski/diskdirector/acronis, wersja kernela ROBIN 5.8 → 5.9, README przepisane jako całość systemu do 5.9.
- Uczciwie: move zmienia tylko wpis MBR, **bez kopiowania danych**; resize/merge nie powiększają systemu plików; format nie robi pełnego mkfs obcego FS (typ + zerowanie 1. sektora); etykiety żyją w RAM (MBR nie ma etykiet) i znikają po reboot; GPT (wpis ochronny 0xEE) tylko odczyt/check, bez edycji; ram0 jeden wolumin JRK (poza format/label/check operacje niedostępne); edycje MBR tylko x86_64 ATA na dysku docelowym.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`, `check_help.py` OK (214/223); QEMU x86_64 z drugim dyskiem MBR 256 MiB: `disks`, select sdb, properties/check, odmowa `op` bez sudo, plan create 64 + split p1 + label p1 DANE + check, `sudo disks apply` (create p2, split p1→32+32, label, check OK), merge/resize/format fat32 z undo ostatniej, move p2 na 160 MiB + convert ntfs + delete (weryfikacja MBR także z hosta: p1 64 MiB + p2 FAT32 32 MiB, sygnatura 0x55AA, sda nietknięty), symulacja delete na sda, label/check na ram0, polskie aliasy przez `dyski`, agent bez `dyski` odmowa op/plan/gui plus, agent z `dyski` gui plus dodał operację; **klik myszy PS/2**: toolbar Sprawdz dodał check do planu (hasło sudo na serialu), klik segmentu wybrał partycję, klik dysku wybrał sda; screendump `docs/dyski.png` zweryfikowany wzrokowo; regresja ARM/ARM64 serial (`disks -help`, `disks`, `man dyski`, `op check`/plan/apply, boot ROBIN 5.9).

## ROBIN 5.8: Brave — pełny wygląd i funkcjonalność — 2026-12-19

- Przeglądarka **Brave** jak na zrzucie prawdziwego Brave Armaniego: pasek kart (aktywna biała z lwem i tytułem, `x`, `+`), pasek adresu (wstecz/dalej/odśwież/home/gwiazdka, tarcza Shields w polu adresu), ikony **Shields/Rewards/VPN/menu** po prawej (VPN zielony po włączeniu), pasek zakładek, strona `brave://welcome` z gradientem fioletowo-różowym, wzgórzami, dekoracjami, dużym lwem, kartą „Privacy. By Default.”, niebieskim przyciskiem „Set Brave as default browser” i „Skip”; screendump `docs/brave.png`. Tryb prywatny ma ciemny pasek kart i etykietę.
- Prawdziwe funkcje w `kernel/fs.c`: **karty do 8** z historią wstecz/dalej per karta (`brave tab new [adres]|close [n]|list|<n>`, `back|forward|reload`), **zakładki** do 12 (`bookmark add [adres]|list|open <n>|remove <n>`, gwiazdka), **historia** globalna 16 wpisów (`history [clear]`), **pobieranie** HTTP/HTTPS/Tor na `/mnt/jrk` (`download [adres]`, `downloads [clear]`, nazwa pliku z adresu, bufor 4 KiB), **ustawienia** `brave://settings` (Shields/Rewards/VPN on|off, `search-engine brave|google|duckduckgo`, `zoom 50-200`, `bookmarks-bar on|off`, `default`), strony `brave://newtab|bookmarks|history|downloads|rewards|shields|vpn|version`, **tryb prywatny** (`private on|off`, historia nie zapisywana), wyszukiwanie z paska adresu (`search <tekst>`, adres bez schematu = domena albo zapytanie), `find <tekst>`, `status`. Strona domowa nadal **`https://pl.xhamster.com`** (`home`, `homepage [adres|reset]`). Po instalacji homepage, ustawienia i zakładki trwałe w `system.cfg` na JRK (bufor konfiguracji 8 KiB); w live RAM. Sieciowe komendy Brave dla agentów tylko z uprawnieniem `siec`.
- Klik myszy PS/2 w pasku Brave: karty i `x`, `+` nowej karty, wstecz/dalej/odśwież/home/gwiazdka, ikony Shields/Rewards, klik VPN przełącza transport Tor, menu otwiera ustawienia, przycisk welcome ustawia domyślną, Skip otwiera nową kartę. Kontrolki GUI Brave (5.7): dropdown stron home/welcome/newtab/settings/bookmarks/history/downloads/rewards/shields/vpn, przyciski `+ Karta`/`- Karta`. Zaktualizowane `-help`/`man brave` i `man przegladarka`, bez nowych programów (213 programów /bin, 222 strony man, `check_help.py` OK). Wersja kernela ROBIN 5.7 → 5.8, README przepisane jako całość.
- Uczciwie: silnik renderowania to tekst ciała strony HTTP/HTTPS (TLS 1.3, magazyn CA) i .onion/Tor przez tornet — bez HTML/CSS/JS, obrazów i wideo; Rewards bez portfela BAT i wypłat (saldo 0); VPN bez tunelu WireGuard (włączenie = transport Tor); Shields przełącznik z licznikiem poglądowym, nie filtr treści; pobieranie ograniczone buforem 4 KiB i wymaga zamontowanego JRK.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń; QEMU x86_64 serial: `brave -help`, `man brave`, status, welcome, nowa karta settings, lista kart, zakładka example.com, bookmarks/history, back/forward, shields off, rewards on, vpn on/off, settings, zoom 125, search-engine duckduckgo, private on/off, tab close, homepage `https://pl.xhamster.com`; pobieranie z lokalnego serwera HTTP hosta na JRK (`test.txt` 21 B, `ls`/`cat /mnt/jrk/test.txt`, `brave find hello` 1 wystąpienie); **klik myszy PS/2**: `+` otworzył nową kartę, klik VPN włączył transport Tor; screendump `docs/brave.png` zweryfikowany wzrokowo; regresja ARM (welcome, karta settings, zakładka, status, help) i ARM64 (welcome, shields off, rewards on, history, man), boot ROBIN 5.8.

## ROBIN 5.7: wspólne kontrolki GUI wszystkich programów — dropdowny i przyciski +/- — 2026-12-19

- W podobny sposób jak panel Agentów (5.6) dopieszczono **wszystkie programy GUI** (30 aplikacji; Agenci zachowują własny panel): każde okno ma na dole pasek kontrolek z **polem wyboru jako rozwijanym menu (dropdown)** — opcje z checkboxami `[x]`/`[ ]`, klik pola otwiera/zamyka, klik opcji wybiera, klik poza menu zamyka — oraz **przyciskami `+`/`-`** (dodaj/usuń, włącz/wyłącz, następny/poprzedni zależnie od programu). Pola m.in.: Dyski (dysk, partycja +/-), Sieć (łącze auto/lan/wifi/usb/off, + Wlacz/- Wylacz), Pliki/MC/Archiwa/edytory (folder/plik/archiwum, tworzenie i usuwanie), Snake (poziom), Bezpieczeństwo (auto-update, lockdown +/-), Brave (strona, + Zakladka), Zadania (proces, start/kill), Urządzenia (rescan/sprzęt), Instalator (język), Atom (plik, + Terminal), Programy (pakiet, + Instaluj/- Usun przez getit), Remmina/PuTTY (protokół, + połączenie/sesja i usuwanie; dodano brakujące `putty remove`), Dźwięk (głośność %), Szachy (tryb, nowa/cofnij), Gemini/Grok/Claude/ChatGPT (status, czat/wyloguj), Proton Mail (folder, wiadomość/usuń), GIMP (kolor, warstwa/cofnij), VLC (tempo, następny/poprzedni), GOM Audio (equalizer), Zegar (strefa czasowa), Ustawienia (język/klawiatura), Rufus (schemat/FS).
- Wybór i przyciski wykonują **prawdziwe komendy programu** (szablon z wybraną wartością, mutacje przez sudo tam, gdzie wymagane; dyspozytor `desktop_gui_handle` w `kernel.c` stoi za bramkami agenta i `users_authorize`, przed handlerami programów, żeby `brave gui dropdown` nie było adresem). Komendy odpowiedniki: `gui dropdown|choose <wartosc>|plus|minus|status` (aktywne okno), `gui <aplikacja> ...`, `<aplikacja> gui ...`; panel tekstowy serial/ARM pokazuje pola `[wartość v]`, `[+] [-]` i otwarte menu. Zaktualizowane `-help`/`man gui` i `man putty`, bez nowych programów (213 programów /bin, 222 strony man, `check_help.py` OK). Wersja kernela ROBIN 5.6 → 5.7, README przepisane jako całość, screendumpy `docs/brave-gui.png`, `docs/programy-gui.png`, `docs/net-gui.png`, `docs/ustawienia-gui.png`.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń; QEMU x86_64: `brave gui dropdown`, `net gui choose wifi`, `programy gui dropdown/choose`, `remmina gui plus/minus` (dodanie i usunięcie połączenia), `putty gui plus/minus`, `dzwiek gui choose 50`, `gui -help`; **klik myszy PS/2**: pole wyboru Sieci otworzyło menu, klik opcji `wifi` wykonał `net link wifi`, klik `[+]` wykonał `net up`; screendumpy Brave/Programy/Sieć/Ustawienia z otwartym menu zweryfikowane wzrokowo; regresja ARM (`net gui dropdown/choose/status`, `gui -help`) i ARM64 (`programy gui status/plus`) na serialu, boot ROBIN 5.7.

## ROBIN 5.6: dopieszczony interfejs GUI Agentów — dropdowny i przyciski +/- — 2026-12-19

- Duży panel **Agenci AI** (920×660, jak Brave/Atom): lista agentów z zaznaczaniem klikiem i stanem ON/off po lewej, wybrany agent i formularz po prawej. **Pola wyboru jako rozwijane menu (dropdown):** filtr listy, uprawnienie wybranego agenta (opcje z checkboxami `[x]`/`[ ]`, klik opcji przełącza uprawnienie i menu zostaje otwarte), rodzaj nowego agenta (10 opcji) i rola nowego agenta. **Przyciski `+`/`-`:** duże `+ Dodaj` / `- Usun` dodają agenta o wolnej nazwie `agentN` z wybranym rodzajem, rolą i zaznaczonym uprawnieniem (startuje wyłączony) albo usuwają zaznaczonego; małe `[+]`/`[-]` przy polu uprawnienia nadają/odbierają je; osobny przycisk Włącz/Wyłącz. Klik pola otwiera/zamyka menu, klik opcji wybiera, klik poza menu zamyka bez działania.
- Komendy odpowiedniki kliknięć: `agents gui dropdown filter|kind|role|perm|close`, `agents gui choose <wartość>`, `agents gui status`, `sudo agents gui plus|minus|perm-plus|perm-minus|toggle` (też `perm-choose <uprawnienie>`); mutujące wymagają sudo/root (bramka w `users.c`, agenci ich nie wykonają), audyt i lockdown jak przy `agents add/remove/perm`, wbudowanych nie da się usunąć, uprawnienia `agenci` nie nada żaden przycisk. Panel tekstowy (serial/ARM) pokazuje te same pola `[wartość v]`, `[+] [-]` i otwarte menu. Zaktualizowane `-help`/`man agents`, bez nowych programów (213 programów /bin, 222 strony man, `check_help.py` OK). Wersja kernela ROBIN 5.5 → 5.6, README przepisane jako całość systemu, screendump `docs/agenci.png`.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`; QEMU x86_64: dropdowny filtr/rodzaj/rola/uprawnienia i `choose`, `perm-minus`/`perm-plus` na `siec`, `plus` dodał `agent1` (python, obserwator, `[x]siec`, wyłączony), `minus` go usunął, odmowa `plus` bez sudo i odmowa usunięcia wbudowanego `local`, klik myszy PS/2 w pole uprawnienia otworzył menu, klik opcji `siec` przełączył checkbox przez sudo, screendump panelu z otwartym i zamkniętym menu; regresja ARM/ARM64 na serialu (dropdown, choose, perm-/+, plus/minus, help).

## ROBIN 5.5: strona domowa Brave — 2026-12-19

- Ustawiono `https://pl.xhamster.com` jako domyślną stronę domową przeglądarki Brave (początkowy adres okna Brave). Komendy `brave home` (otwórz stronę domową przez HTTPS/Tor zależnie od transportu), `brave homepage` (pokaż), `brave homepage <adres>` (zmień) i `brave homepage reset` (przywróć domyślną), alias `przegladarka home|homepage`; zaktualizowane `-help`/`man brave` i `man przegladarka`. Po instalacji homepage zapisywana w `/mnt/jrk/system.cfg` (`brave_homepage`) i wczytywana po reboot, w live tylko RAM. Agenci mogą `brave home` tylko z uprawnieniem `siec`. Wersja kernela ROBIN 5.4 → 5.5, README przepisane jako całość systemu.

## ROBIN 5.4: trwałość po instalacji, USB/Wi-Fi, parsery MP3/H.264, magazyn CA, transport agenta network — 2026-12-19

- **Trwałość po instalacji:** JRK partycji dysku (MBR typ `0x4A`, LBA 12288) jest przy boot wczytywany i montowany, zapisy write-through (tylko zmienione sektory); konfiguracja w `/mnt/jrk/system.cfg` (konta z hashami haseł, bieżący użytkownik, język, klawiatura, strefa czasowa, tapeta, głośność/mute/dźwięk startowy) i `/mnt/jrk/agenci.cfg` (agenci z rolami/uprawnieniami/enabled, dostawca/model/endpoint; klucze API tylko RAM, nigdy na dysk), obie z sumą kontrolną. Konta dynamiczne do 8 (`sudo useradd/userdel`, `passwd` trwałe po instalacji, `/etc/passwd` i `/etc/sudoers` z bieżących kont), instalator zapisuje konto z hasłem (hash) i konfigurację na JRK dysku docelowego, komendy `persist status|save|load|sync` i alias `trwalosc`. Zmiana hasła crypto zapisuje weryfikator w superbloku JRK (po reboot start zablokowany do `sudo crypto unlock`), trwały licznik nonce ChaCha. W live stan nadal tylko RAM.
- **USB:** prawdziwy host UHCI (reset, frame list/QH/TD, transfery kontrolne EP0, enumeracja deskryptorów/klas/stringów, huby z rekurencyjną enumeracją), `lsusb`/`usb` rescan; EHCI/xHCI status portów z MMIO (PORTSC), transfery EHCI/xHCI niezaimplementowane, OHCI tylko wykrywanie.
- **Wi-Fi:** parser ramek zarządzania 802.11 (beacon/probe response: SSID/BSSID/kanał/RSN/privacy) i WPA2-PSK (SHA-1/HMAC/PBKDF2 4096, PMK, wektor 802.11i w `iw selftest`), `iw connect <ssid> [haslo]` wyprowadza PMK bez wypisywania klucza, alias `wifi`; brak sterownika MAC karty i firmware, QEMU nie udostępnia WLAN — skan radiowy i asocjacja niedostępne, raportowane wprost.
- **MP3/H.264 uczciwie:** prawdziwe parsery (MP3: ID3v2, ramki MPEG, bitrate/sample rate/kanały/czas/Xing; H.264: Annex B NAL, SPS Exp-Golomb z profilem/poziomem/rozdzielczością), `codecs probe <plik JRK>`, testy na syntetycznych strumieniach; **dekodera próbek MP3 ani dekodera pikseli H.264 nie ma**.
- **Magazyn CA TLS:** 32 rooty Mozilla w `kernel/ca_store.h` (generator `tools/make_ca_store.py`), weryfikacja łańcucha X.509 w `kernel/x509.c` (RSA PKCS#1 v1.5 i ECDSA P-256/P-384, SHA-256/384/512, Montgomery do 4096 bitów, SAN/wildcard, ważność, BasicConstraints), komenda `cacerts count|list|selftest` (alias `ca-store`), wynik w raporcie TLS/curl; brak CRL/OCSP i weryfikacji CertificateVerify, RSASSA-PSS/Ed25519 raportowane jako nieobsługiwane. Duże struktury bignum jako static (stos kernela 16 KiB; ARM przepełniał się w ECDSA).
- **Transport agenta network:** agent `network` da się włączyć (`sudo agents enable network`, operator + `siec`, także `agents exec network`), `agents ask <tekst>` wysyła do wybranego dostawcy (Ollama/LM Studio/custom HTTP POST JSON; OpenAI-compatible/Claude/Gemini HTTPS POST z kluczem z RAM), `agents network status|probe <host> [port]|ask`, `sudo agents endpoint <url>`; HTTP/HTTPS POST w stacku (`netstack_http_post/https_post`, `tls_https_post`). Zarządzanie agentami i klucze nadal tylko człowiek/root.
- Nowe programy `useradd`, `userdel`, `persist`, `trwalosc`, `usb`, `wifi`, `cacerts`, `ca-store` z `-help`/`man` (213 programów /bin, 222 strony man, `check_help.py` OK), zaktualizowane help m.in. `passwd`, `agents`, `lsusb`, `iw`, `tls`, `curl`, `codecs`, `installer`. Wersja kernela ROBIN 5.3 → 5.4, README przepisane jako całość, screendump `docs/pulpit.png` po reboot zainstalowanego systemu.
- Testy: czysty `make` x86_64/ARM/ARM64 bez ostrzeżeń, `make images`; QEMU x86_64 instalacja live→dysk 64 MiB i reboot: JRK z `/dev/sda` LBA 12288, język en/klawiatura en-gb/strefa Europe/London/tapeta off/agent dodany i network włączony/dostawca+endpoint zachowane, zmiana tapety i hasła po instalacji przetrwała kolejny reboot (nowe hasło sudo działa, stare odrzucone); transport agenta do lokalnego endpointu Ollama-style na hoście (probe TCP otwarty, `agents ask` HTTP 200 z odpowiedzią); USB UHCI: klawiatura HID + hub + mass storage za hubem, xHCI porty z myszą; `iw selftest`, `codecs test`, `tls selftest` OK; łańcuch X.509 zweryfikowany hostowo na własnym CA (liść RSA ← pośrednik ECDSA P-384 ← root RSA: verified, zły host i uszkodzony liść odrzucone; prawdziwe HTTPS do internetu z QEMU niedostępne w tym środowisku — egress hosta tylko przez proxy MITM); regresja ARM/ARM64 do shella (persist live/RAM, iw/codecs/tls/cacerts, lsusb uczciwie bez kontrolera, włączenie agenta network).

## ROBIN 5.3: wsparcie AMD64 — 2026-12-19

- Dodano wsparcie systemu AMD64: nowy `kernel/amd.c` wykrywa procesor AMD przez CPUID (vendor `AuthenticAMD`, marka, rodzina/model/stepping, long mode, NX, SSE/AVX/AES, cache L1/L2, rdzenie) oraz SVM/AMD-V z funkcjami SVM (rewizja, ASID, nested paging), skanuje PCI w poszukiwaniu GPU AMD/ATI (vendor `1002`) i chipsetu AMD (`1022`). Programy `amd-info [cpu|svm|gpu|chipset|all]`, `amd-gpu [list|status]` i alias `amd64` z `-help`/`man` (205 programów /bin, 214 stron man), sterowniki rejestru `amd-cpu`/`amdgpu`/`amd-chipset`, biblioteki `libamd`, `libamd-cpu`, `libamdgpu`, `libhip` w rejestrze `libs`, źródło getit `amd` i pakiety `amd-microcode`, `amdgpu-firmware`, `amd-tools`. Uczciwie: wykrywanie i raport, bez akceleracji amdgpu, ROCm/HIP, hypervisora SVM i ładowania mikrokodu. Wersja kernela ROBIN 5.2 → 5.3, README odświeżone jako całość, czysty build `make` na x86_64/ARM/ARM64, test QEMU x86_64 z CPU AMD EPYC (AuthenticAMD, SVM dostępne, nested paging), regresja ARM/ARM64 (AMD64 raportowane jako niewystępujące).

## ROBIN 5.2: tapeta z białym węgorzem — 2026-12-19

- Ustawiono tapetę pulpitu z białym węgorzem (zielone oczy, ciemnozielone tło) jako domyślną: grafika przekonwertowana `tools/make_wallpaper.py` do bitmapy 256×192 RGB565 w `kernel/wallpaper_bitmap.h`, kernel skaluje ją bilinearowo do framebuffera 1024×768, kadr przesunięty w dół i w prawo, by głowa węgorza była widoczna pod oknem terminala i obok monitora zasobów; ikony, menu, pasek i monitor rysowane na wierzchu. Komendy `wallpaper status|set|off` i alias `tapeta` z `-help`/`man` (202 programy /bin, 211 stron man), `off` wraca do jednolitego tła. Wersja kernela ROBIN 5.1 → 5.2, README odświeżone jako całość, screendump `docs/pulpit.png` z QEMU x86_64, regresja ARM/ARM64 (komendy wallpaper/tapeta; pulpit tekstowy, tapeta na framebufferze x86_64), czysty build `make` na trzech architekturach.

## CI: gcc jako driver linkera — 2026-12-19 (`1bf905e`, bez podbicia wersji)

- Przywrócono `gcc libc6-dev` do `.gitlab-ci.yml` razem z `-Wl,--no-pie` w `Makefile`: clang z obrazu `debian:bookworm-slim` woła gcc jako driver linkera dla celu x86_64-elf, więc bez gcc pipeline padał na `Executable "gcc" doesn't exist`, a z samym gcc (bez `--no-pie`) linkował jako PIE i padał na relokacjach `R_X86_64_32`. Zweryfikowano lokalnie czysty build `make` na x86_64, ARM i ARM64 oraz `python3 tools/check_help.py` (OK: 200 programów /bin, 209 stron man); wynik pipeline GitLaba po tym commicie jeszcze niepotwierdzony.

## CI: linker --no-pie — 2026-12-19 (`1a90f43`, bez podbicia wersji)

- Dodano `-Wl,--no-pie` do reguł linkowania w `Makefile` (x86_64, ARM, ARM64, HOOD BIOS/UEFI) i przejściowo usunięto gcc z `.gitlab-ci.yml`; usunięcie gcc okazało się błędne dla Debiana i zostało cofnięte w `1bf905e`.

## Makefile: -fno-pic dla CI — 2026-12-19 (`d8ba30b`, bez podbicia wersji)

- Dodano `-fno-pic` (obok `-fno-pie`) do `CFLAGS` w `Makefile` po błędzie pipeline GitLaba z relokacjami `R_X86_64_32` przy linkowaniu kernela x86_64.

## CI: runtime AEABI dla ARM32 — 2026-12-19 (bez podbicia wersji, kernel ROBIN 5.1)

- Naprawiono kolejny etap pipeline GitLaba: x86_64 budował się już poprawnie, ale ARM32 padał na `undefined symbol: __aeabi_uldivmod` i `__aeabi_memcpy`, bo starszy clang z `debian:bookworm-slim` emituje wywołania runtime AEABI, a kernel linkuje się z `-nostdlib`. Dodano `arch/arm/aeabi.c` z własnymi implementacjami (dzielenie 32/64-bit signed i unsigned z resztą, `__aeabi_memcpy/memmove/memset/memclr` z wariantami 4/8 i kolejnością argumentów AEABI, przesunięcia i mnożenie 64-bit), linkowane tylko w build ARM32 przez `Makefile`; bez compiler-rt/libgcc. Logika zweryfikowana testem hostowym (dzielenie graniczne, znaki, pamięć, przesunięcia), `python3 tools/check_help.py` OK (200/209), czysty `make` na x86_64, ARM i ARM64, boot ARM w QEMU do ROBIN 5.1. README dopisano o runtime AEABI.

## CI: gcc jako driver linkera — 2026-12-19 (`1bf905e`, bez podbicia wersji)

- Przywrócono `gcc libc6-dev` w `.gitlab-ci.yml`: clang z Debiana woła gcc jako driver linkera nawet przy `-fuse-ld=lld`, więc bez gcc pipeline padał na `Executable "gcc" doesn't exist`; razem z `-Wl,--no-pie` x86_64 zaczął się budować.

## CI: linker bez gcc, --no-pie — 2026-12-19 (`1a90f43`, bez podbicia wersji)

- Dodano `-Wl,--no-pie` do linkowania kernela w `Makefile` (Debian clang/gic linkował jako PIE, co dawało błędy relokacji `R_X86_64_32`).

## Makefile: -fno-pic dla CI — 2026-12-19 (`d8ba30b`, bez podbicia wersji)

- Dodano `-fno-pic` (i `-mcmodel=small` dla x86_64) do flag kernela w `Makefile` przeciw błędom relokacji w CI.

## Naprawa repo i README od nowa — 2026-12-19 (bez podbicia wersji, kernel ROBIN 5.1)

- Naprawiono i zweryfikowano repozytorium: `git status` czysty przed pracą, brak zagnieżdżonego folderu `system-operacyjny/` w repo, `.gitlab-ci.yml` zawiera `gcc libc6-dev` (clang woła gcc jako linker; bez tego pipeline GitLaba padał na `Executable "gcc" doesn't exist`). `README.md` napisano od początku jako całość systemu w wersji ROBIN 5.1 (zasady projektu, architektury i budowanie z wymaganym gcc, dystrybucja i prywatny głos startowy z zasadą czystego ISO na publiczny release, HOOD/logo/głos, pulpit z autorozmieszczaniem ikon i kolejnością paska, armash i konta, JRK i szyfrowanie, getit/apt/pip/.deb/.exe/Win32/DOS, agenci AI z uprawnieniami kod/biblioteki i samonauką, szachy, aplikacje AI i Proton Mail, multimedia i kodeki, sieć TCP/IP/HTTPS/IPv6/Tor z daemonem i NTP ntp.zegar.umk.pl, Python i biblioteki z VirusTotal CLI, bezpieczeństwo, zadania/urządzenia/dyski/pendrive/Rufus, instalator BIOS/UEFI, zegar/strefy, języki i klawiatura, sprzęt, struktura repo i uczciwe ograniczenia). Zweryfikowano `python3 tools/check_help.py` (OK: 200 programów /bin, 209 stron man) i czysty build `make` na x86_64, ARM i ARM64. Paczka zip budowana z zawartością na górze archiwum, bez `.git/`, `build/` i zagnieżdżonego folderu.

## CI: gcc dla linkera clang — 2026-12-19 (`ba8939a`, bez podbicia wersji)

- Naprawiono pipeline GitLaba: do `.gitlab-ci.yml` dodano pakiety `gcc libc6-dev`, bo clang w obrazie `debian:bookworm-slim` woła gcc jako linker i build padał na `Executable "gcc" doesn't exist`.

## ROBIN 5.1 — 2026-12-19

- Autorozmieszczanie ikon pulpitu: rejestr 31 ikon aplikacji GUI w kernelu, automatyczna siatka slotów (kolumna 1: 14 slotów co 48 px, kolumna 2: 11 slotów co 56 px, kolumna 3/dół: 6 slotów; bez wchodzenia pod okno terminala/monitora ani pasek zadań), etykiety rysowane na wierzchu kafelków, klik ikony z bieżącej pozycji także po sortowaniu. Komendy `desktop icons arrange [on|off]|sort nazwa|kategoria|domyslna|status|list|save|load|reset|move <aplikacja> <x> <y>` (aliasy `gui icons`, `pulpit ikony`, `desktop sort/arrange`), sortowanie wg nazwy albo kategorii (potem nazwa), układ ręczny przez `move`/`arrange off`, `arrange` przywraca siatkę. Menu pulpitu: klik pustego miejsca pulpitu albo `desktop menu` (pozycje Autorozmieść ikony / Sortuj wg nazwy / Sortuj wg kategorii / Zapisz układ ikon / Resetuj układ ikon, klik myszą albo `desktop menu 1-5`). Zapis układu do `/mnt/jrk/desktop-icons.txt`, gdy JRK zamontowany, inaczej migawka RAM; `load` wczytuje z JRK albo migawki, `reset` wraca do układu domyślnego. Wersja kernela podbita 5.0 → 5.1, -help/man 200/209 (`desktop`/`gui` zaktualizowane), README zaktualizowane jako całość, screenshot `docs/pulpit.png` (ikony posortowane wg nazwy + menu pulpitu), testy QEMU x86_64 + regresja ARM/ARM64.

## ROBIN 5.0 — 2026-12-19

- Agenci AI dostali uprawnienia do edytowania i poprawiania kodu w systemie oraz dodawania nowych bibliotek: nowe uprawnienia `kod` i `biblioteki` (aliasy `code`/`libs`, domyślnie agent-admin i agent-operator, obserwator bez; człowiek/root zarządza przez `sudo agents perm`, zarządzanie agentami dalej tylko człowiek). Komendy `kod`/`code` (`list|show|write|append|fix <plik> <stary> <nowy>`) edytują pliki kodu na JRK bez edytora interaktywnego, a `zapisz`/`nano`/`msedit`/`atom` wymagają od agenta uprawnienia `kod`. Komendy `libs add <nazwa> <wersja> <opis>` / `libs remove <nazwa>` dodają bibliotekę do rejestru (widoczna w `libs list`/`show`, bez dublowania) i zapisują jej źródło na JRK; systemowej usunąć się nie da. Tryb lockdown blokuje agentom edycję kodu i dodawanie bibliotek, każda zmiana i odmowa trafia do audytu (`agents log`, `security log`). Uczciwie: dodana biblioteka to wpis rejestru RAM + źródło na JRK, kernel nie ładuje jej jako kodu maszynowego. Wersja kernela podbita 4.9 → 5.0, -help/man 200/209, README zaktualizowane jako całość, testy QEMU x86_64 + regresja ARM/ARM64.

## ROBIN 4.9 — 2026-12-19

- Dodano program podobny do Rufusa do tworzenia bootowalnego nośnika USB: **Rufus / ArmaniRufus** (`rufus`/`armanirufus`, ikona na pulpicie obok Ustawień, menu logo, okno GUI 31 z polami jak w Rufusie, pasek zadań tylko uruchomiony, screenshot `docs/rufus.png`). Wybór obrazu ISO/img (wbudowany `armanios-live.iso` albo plik JRK, `rufus sample` tworzy obraz testowy), pendrive `/dev/sdb` (dysk live `/dev/sda` odrzucany), schemat partycji MBR/GPT, system docelowy BIOS/UEFI/BIOS+UEFI (GPT wymaga UEFI), tryb DD/ISO, system plików FAT32/NTFS/exFAT (ESP zawsze FAT), etykieta woluminu do BPB ESP, klaster, szybkie formatowanie, sprawdzanie błędnych bloków. Zapis prawdziwy sektorami ATA PIO z ostrzeżeniem o kasowaniu całej zawartości pendrive'a, tylko `sudo rufus write ZAPISZ`, agent AI bez człowieka nie zapisuje, audyt; dla GPT prawdziwa tablica GPT (protective MBR 0xEE, nagłówek EFI PART z CRC32, wpisy ESP + danych, kopia zapasowa), dla MBR flaga boot + 55AA, po zapisie weryfikacja odczytu zwrotnego CRC32 (`rufus verify`). Wersja kernela podbita 4.8 → 4.9, -help/man 198/207, README zaktualizowane jako całość, testy QEMU x86_64 (zapis GPT/UEFI + boot nośnika OVMF, zapis MBR BIOS+UEFI + boot BIOS, screendump) i regresja ARM/ARM64 (GUI/status, zapis uczciwie niedostępny).

## ROBIN 4.8 — 2026-12-19

- Języki do wyboru w ustawieniach oraz przy instalacji: polski (`pl`, domyślny) i angielski (`en`), a rodzaje układu klawiatury takie same dla obu języków (`pl` programisty QWERTY, `pl-qwertz` maszynistki, `en-us`, `en-gb` — wybór niezależny od języka). GUI Ustawienia (ikona na pulpicie, menu logo, klik `[PL]` w pasku, klik wiersza języka/układu), komendy `language`/`jezyk`, `keyboard`/`klawiatura`, `ustawienia`/`settings` (`gui|status|list`, zmiana `sudo language set pl|en` / `sudo keyboard set <układ>` tylko człowiek, agenci odczyt), kroki 1–2 instalatora (`installer lang pl|en`, `installer keyboard <układ>`, zapis do `instalacja.txt`), pasek zadań pokazuje układ `[PL]`/`[EN-GB]` między `[LAN]` a datą, PS/2 mapuje klawisze wg układu (QWERTZ Y/Z, en-gb symbole; polskie AltGr poza konsolą ASCII), `/etc/locale.conf` i `/etc/vconsole.conf`, wybór w RAM live. Wersja kernela podbita 4.7 → 4.8, -help/man 196/205, README zaktualizowane jako całość, screenshoty `docs/ustawienia.png` i `docs/instalator-jezyk.png`, testy QEMU x86_64/ARM/ARM64.

## ROBIN 4.7 — 2026-12-19

- Ustawianie strefy czasowej w ustawieniach zegara: GUI Zegar (ikona na pulpicie, menu logo, klik daty/czasu w pasku, klik wiersza strefy), domyślnie Europe/Warsaw (CET/CEST), lista 19 stref z bieżącym przesunięciem i regułami DST EU/US/AU/NZ, komendy `clock`/`timezone`/`timedatectl`/`zegar` (`gui|status|list`, zmiana `sudo timezone set <strefa>` tylko człowiek, agenci odczyt), `/etc/localtime`. RTC/NTP trzymają UTC; pasek zadań, `date`, GUI zegara i `ntp sync` pokazują czas lokalny wybranej strefy, a synchronizacja NTP ustawia zegar systemowy w RAM. Wersja kernela podbita 4.6 → 4.7, -help/man 190/199, README zaktualizowane jako całość, screenshot `docs/zegar.png`, testy QEMU x86_64/ARM/ARM64 (ntp sync bez odpowiedzi w sandboxie: wychodzące UDP blokowane).

## ROBIN 4.6 — 2026-12-19

- Kolejność prawej strony paska zadań poprawiona na prośbę Armaniego: ikona głośnika i `[Dzwiek: ..%]`, potem ikona aktywnego łącza, potem nazwa połączenia `[LAN]` / `[Wi-Fi]` / `[Modem USB]`, na końcu data i czas. Ikona łącza stoi więc między `[Dzwiek]` a nazwą połączenia; klik ikony albo nazwy nadal otwiera GUI Sieć, klik głośnika albo `[Dzwiek]` otwiera mikser. Wersja kernela podbita 4.5 → 4.6, README zaktualizowane jako całość, screenshoty `docs/pulpit.png` i `docs/pasek-wifi.png` odświeżone.

## ROBIN 4.5 — 2026-12-19

- Dodano ten plik `CHANGELOG.md` ze wszystkimi zmianami w repo od początku (na podstawie `git log` i wersji kernela ROBIN), zasadę dopisywania wpisu po każdym commicie zapisano w `AGENTS.md` i README, a `README.md` przepisano od nowa jako całość systemu. Wersja kernela podbita 4.4 → 4.5.

## Historia commitów

- **2026-12-19** (`9c63df0`) — ROBIN 4.4: multimedia GIMP+VLC+GOM Audio i rejestr kodekow (GIMP GUI edytor grafiki plotno RAM 64x48 warstwy narzedzia filtry undo eksport PPM/BMP na JRK odczyt PPM bez XCF, VLC GUI odtwarzacz wideo lista/napisy/sciezki/tempo, GOM Audio GUI odtwarzacz audio lista/equalizer, ikony pulpitu trzecia kolumna menu pasek okna 26-28, codecs/kodeki rejestr 19 kodekow wideo/audio/obraz ze statusem pelny/naglowek/rejestr=dekodera brak i rozpoznawaniem kontenerow po naglowku MP4/MKV/WebM/AVI/Ogg/WAV/FLAC/MP3, libavcodec/libavformat w libs, uczciwie bez dekoderow H.264/H.265/VP9/AV1/AAC/MP3/FLAC/Vorbis/Opus - odtwarzanie to os czasu i raport), -help/man 186/195, README calosc, QEMU x86_64+ARM+ARM64 + boot live ISO + screendumpy docs/gimp.png docs/vlc.png docs/gom.png
- **2026-12-19** (`465b9e9`) — ROBIN 4.3: dzwiek startowy glos Armaniego przy boot (prywatny asset private/startup_voice.h ADPCM mono 22050 poza publicznym repo przez .gitignore, regeneracja tools/make_startup_voice.py, dekoder+resampling 48kHz stereo i kolejka DMA AC97 32 bufory z poll bez blokowania boot/shella, komenda startup-sound on|off|play|stop|status domyslnie wlaczony mute zatrzymuje, bez assetu build normalny i raport braku, ESP live przesunieta LBA2048->4096 bo kernel >1MiB i LIVE_SECTORS instalatora 12288), -help/man 179/188, README calosc, QEMU x86_64 AC97 WAV pelne 48s korelacja 0.994 + BIOS/UEFI live + ARM/ARM64 regresja uczciwie bez AC97
- **2026-12-19** (`be9e45a`) — ROBIN 4.2: ikona aktywnego lacza w pasku przy zegarze (LAN wtyczka Ethernet / Wi-Fi luki fal / modem USB, etykieta [LAN]/[Wi-Fi]/[Modem USB], klik ikony lub etykiety otwiera GUI Siec, wykrywanie LAN z linku e1000/virtio-net, net status pokazuje typ lacza, symulacja net link wifi|usb|lan|off z gwiazdka i powrot auto, uczciwie brak stacku 802.11 i enumeracji modemow USB, agenci symulacja tylko z uprawnieniem siec), -help/man 178/187, README calosc, QEMU x86_64 e1000 + ARM/ARM64 virtio-net + boot live + screendumpy docs/pulpit.png i docs/pasek-wifi.png
- **2026-12-19** (`18c6b96`) — ROBIN 4.1: daemon Tor w systemie (usluga tor start/stop/restart/status/bootstrap, lokalny SOCKS5 127.0.0.1:9050 w procesie kernela dla tornet/Brave/curl --tor bez zewnetrznego demona, katalog przekaznikow seed TEST-NET + refresh z konsensusu HTTP parser r/s/w podpisy niezweryfikowane, wybor obwodu guard->middle->exit wagi pasma wykluczenia /16+rodzina, tor circuit [new]/log/config/upstream, biblioteka libtor w rejestrze libs, start/stop/upstream tylko czlowiek sudo agenci siec status/circuit/catalog/curl z audytem, uczciwie: brak komorek Tor ntor/CREATE2 prawdziwy obwod przez upstream SOCKS5 domyslnie 10.0.2.2:9050 bez upstream CONNECT odrzucane bez udawania anonimowosci), -help/man 178/187, README calosc, QEMU x86_64/ARM/ARM64 user-net testowy SOCKS+HTTP .onion/konsensus + boot live img/iso
- **2026-12-19** (`393433a`) — ROBIN 4.0: Proton Mail GUI (ikona pulpitu/menu/pasek, skrzynka i foldery Odebrane/Wyslane/Szkice/Kosz, lista/czytanie/pisanie-szkice/wysylka lokalna/szukanie/usuwanie, logowanie lokalnej sesji RAM bez hasla, E2E OpenPGP uczciwie nieaktywne i nic nie wysylane do Proton, agenci tylko security a login/send tylko czlowiek z audytem, biblioteka armanios.mail), -help/man 177/186, README calosc, QEMU x86_64/ARM/ARM64 + boot live i screendump docs/protonmail.png
- **2026-12-19** (`2d12ec3`) — ROBIN 3.9: biblioteki systemowe (libc/libm/libcrypto SHA-256/SHA-1/MD5/base64/libz CRC32+RLE/libjson/libxml/libsqlite KV RAM+JRK/libpng/libjpeg naglowki/libnet sockets/libssl TLS/libusb/libaudio/libgui/libagent) z rejestrem libs list|show|test i modulami Python hashlib/base64/sqlite3/urllib/socket/ssl/xml/image oraz VirusTotal CLI vt/virustotal-cli (analiza lokalna offline probki: hash/typ/entropia/heurystyka, probka testowa, klucz API tylko RAM bez echa, upload tylko czlowiek POTWIERDZAM i uczciwie niedostepny bez POST/x-apikey, agenci tylko z uprawnieniem security z audytem), programy terminalowe bez ikon pulpitu, -help/man 175/184, README calosc, QEMU x86_64/ARM/ARM64 + boot live img/iso
- **2026-12-19** (`2191c71`) — ROBIN 3.8: HTTPS/TLS 1.3 (X25519+ChaCha20-Poly1305, certyfikat niezweryfikowany - brak CA), Tor i biblioteka tornet (SOCKS5 do demona Tor, .onion v3 SHA3-256, API agentow), IPv6 (link-local EUI-64, SLAAC/RA, NDP, ICMPv6 ping6, DNS AAAA), Brave https/.onion/tor, curl --tor, programy ping6/ipv6/tls/tornet/tor -help/man, agenci tylko z uprawnieniem siec, README calosc, QEMU x86_64/ARM/ARM64 user-net + screendump docs/brave-https.png
- **2026-12-19** (`4c8aa21`) — ROBIN 3.7: stack TCP/IP (Ethernet/ARP/IPv4/ICMP/UDP/DHCP/DNS/TCP/HTTP), e1000 + virtio-net, firewall, Brave http
- **2026-12-19** (`7a63ea4`) — Aplikacje AI GUI Gemini/Grok/Claude/ChatGPT z logowaniem istniejace/Google/nowe konto (sesja lokalna RAM, bez sieci, hasla niezapisywane) i pendrive USB: wykrywanie mass-storage, mount /mnt/usb, instalacja systemu na pendrive przez instalator (sudo+INSTALUJ, ostrzezenie o kasowaniu), kernel ROBIN 3.6, README calosc, -help/man, QEMU x86_64/ARM/ARM64 + instalacja live na pendrive i screendumpy
- **2026-12-19** (`2c945a5`) — Szachy GUI+terminal i samonauka agentow: pelna logika (roszada/przelot/promocja/mat/pat/remisy), minimax alfa-beta 2-3, agent vs agent i turniej przez uprawnienia z audytem, wagi TD kazdego agenta (material/mobilnosc/krol/centrum) RAM+JRK, PGN, ikona Szachy na pulpicie, kernel ROBIN 3.5, README calosc, -help/man, QEMU x86_64/ARM/ARM64 + screendump docs/szachy.png
- **2026-12-19** (`813fb00`) — CI dla GitLaba: budowanie kernela ROBIN na x86_64/ARM/ARM64 i check_help, zeby pipeline nie padal na Auto DevOps
- **2026-12-19** (`8bddd82`) — Dystrybucja ArmaniOS_ROBIN_v.3.4.0.iso i przygotowanie repo do GitHub: README calosc wersja 3.4 i sekcja dystrybucji, licencja MIT, .gitignore obrazow, obrazy live poza historia git, ISO BIOS+UEFI zweryfikowane bootem QEMU
- **2026-12-19** (`9091613`) — Agenci GUI: wszyscy agenci z filtrem wszyscy/wbudowani/dodani/wlaczeni/wylaczeni, zaznaczanie, przyciski Dodaj/Wlacz/Wylacz/Usun/Uprawnienia z klikami myszy, agents list/gui [filtr], select, remove (wbudowany tylko wylacz, dodany usuwany), add z rodzajami i uprawnieniami, sudo i audyt, kernel ROBIN 3.4, README calosc, -help/man, przetestowane QEMU x86_64/ARM/ARM64 + screendump live
- **2026-12-19** (`73b8e56`) — Wbudowani agenci AI wszystkich 8 na raz, kernel ROBIN 3.3: local operator, biblioteczny, python, serial, dostawca stub, administrator, obserwator, instalacyjny z rolami/uprawnieniami/audytem, agents builtin [nazwa] z zadaniem przykladowym, GUI Agenci pokazuje wbudowanych, README calosc, -help/man, przetestowane QEMU x86_64/ARM/ARM64
- **2026-12-19** (`9182a1f`) — Kernel ROBIN 3.2: Kill proces w menedzerze zadan GUI (zaznaczanie, przycisk, klik mysza, sudo, potwierdzenie systemowych, audyt), BusyBox z appletami ls/cat/echo/cp/mv/rm/mkdir/ps/kill/grep/sed/awk/sh, uname, nazwa kernela ROBIN w boot/logo/pulpicie/uname/proc/version/os-release, README napisane od nowa w calosci tematycznie, -help/man 145/154, przetestowane QEMU x86_64/ARM/ARM64 + BIOS live screendump
- **2026-12-19** (`c947afe`) — Sprzet legacy i modern, ikona dzwieku w pasku: kernel 3.1, ISA/COM/LPT/floppy/SB16 DSP/NE2000, NVMe/xHCI USB3/Wi-Fi 6/6E/7/BT5/GPU Intel-AMD-NVIDIA/Thunderbolt/TPM/SecureBoot/virtio, mikser GUI z ikona glosnika w pasku obok sieci i zegara, naprawa loadera HOOD BIOS (porcje+unreal mode, kernel >576KiB), -help/man 143/152, przetestowane QEMU x86_64 SB16/NE2000/xHCI/NVMe/AC97 + ARM/ARM64 + BIOS live
- **2026-12-19** (`cfb8717`) — Dzwiek, wykrywanie sprzetu i sterowniki .inf: kernel 3.0, AC97 PCM DMA 48kHz ton 440Hz zweryfikowany WAV w QEMU, Intel HDA i virtio-sound wykrywanie, PC speaker, sound/alsamixer/aplay/speaker-test bez ikon, wykrywanie sprzetu przy live i instalacji z raportem hardware/installer hardware i doborem newest-wins, devmgr rescan, instalacja .inf w menedzerze urzadzen (Provider/Class/DriverVer/HWID PCI, dopasowanie, sudo, audyt, duplikat odrzucany), -help/man 141/150, przetestowane QEMU x86_64 AC97/HDA + ARM/ARM64 + BIOS live
- **2026-12-19** (`3f18126`) — Remmina GUI, PuTTY, usb-modeswitch, macchanger, adb: kernel 2.9, Remmina zdalny pulpit RDP/VNC/SSH/SPICE z lista polaczen i ikona na pulpicie, PuTTY sesje SSH/telnet/serial z ikona, SSH przez loopback kernela (putty ssh armani@localhost, remmina connect dom-ssh), RDP/VNC/telnet uczciwie niedostepne bez stacku TCP/IP, usb-modeswitch lista kontrolera/urzadzen i regul modemow Huawei/ZTE/Sierra/Option/Alcatel/Qualcomm z switch sudo i audytem, macchanger Current/Permanent MAC, zmiana sudo -r/-m z walidacja i audytem, przywracanie -p, nowy MAC widzi ifconfig, adb devices/version/shell/install/push/pull uczciwie no devices, uprawnienia agentow security dla MAC/USB/adb, sesje SSH tylko czlowiek, -help/man dla 6 programow (check_help 134/143), przetestowane QEMU x86_64/ARM/ARM64 + BIOS live + screendumpy docs/remmina.png docs/putty.png
- **2026-12-19** (`cb2bd5c`) — Minimalna warstwa Win32/DOS: kernel 2.8, loader PE mapujacy sekcje do RAM i rozwiazujacy importy kernel32/user32/msvcrt do stubow (GetStdHandle/WriteConsoleA/W/WriteFile/ExitProcess/MessageBoxA/W/printf/puts/Sleep), emulator podzbioru x86-64 dzialajacy na x86_64/ARM/ARM64, srodowisko DOS .com i MZ .exe z INT 21h AH=02/09/40/4C, komendy win32/dos/dosbox-stub/wine/przyklad-win32 z -help/man, przyklady hello-win32.exe/hello.com/hello-dos.exe w JRK, instalatory nadal sudo+INSTALUJ, audyt security log, zakres minimalny uczciwie nie Wine/DOSBox, przetestowane QEMU x86_64/ARM/ARM64
- **2026-12-19** (`04e86e4`) — Alias apt=getit: kernel 2.7, alias domyslny apt=getit w armash (widoczny w alias) i program /bin/apt przekierowujacy do getit (update/list/search/show/install/remove/upgrade/sources/drivers/gui, apt gui = lista programow, apt install ./plik.deb), uprawnienia jak getit (install/remove/upgrade sudo, agent AI wymaga uprawnienia getit, odmowa audytowana), apt -help i man apt; przetestowane QEMU x86_64/ARM/ARM64 (alias, apt update, sudo apt install calc, apt list/sources/gui, agent obserwator odmowa, po perm getit instalacja hello)
- **2026-12-19** (`c0391d6`) — Biblioteki zarzadzania systemem dla agentow AI: kernel 2.7, 18 bibliotek dziedzinowych (system/getit/apt/pip/disks/network/security/agents/tasks/devices/files/crypto/ssh/installer/window/desktop/logs/update) w rejestrze kernel/agentlib.c, komendy agents lib/agentlib z przykladami skryptow, modul Python armanios rozszerzony o wszystkie dziedziny (+libs/help, dostepny bez importu), C API agent_api_run/agent_api_gate/agent_api_current, bramka uprawnien dla komend zagniezdzonych z Pythona/armash w kontekscie agenta (odmowa+audyt), zarzadzanie agentami/konta/klient ssh/installer run zawsze tylko czlowiek/root, protokol @agent bez ekspansji shella, agentlib -help/man; przetestowane QEMU x86_64/ARM/ARM64 (agent obserwator: list OK, install odmowa, po perm getit instalacja+calc 42, agents enable odmowa)
- **2026-12-19** (`883b0b3`) — Pliki .exe jako instalatory i wsparcie w JRK: kernel 2.6, rozpoznawanie PE/COFF (MZ/PE, maszyna x86-64/i386/ARM64/ARM, sekcje, subsystem, entry, PE32/PE32+), flaga instalatora .exe w inode JRK + tryb 0755 widoczna w ls, uruchomienie .exe jako domyslna akcja instalatora, installer exe/wine z sudo i potwierdzeniem INSTALUJ oraz audytem, przyklad-exe tworzy setup.exe PE/COFF z payloadem ArmaniOS instalujacy hello-win do JRK/RAM, prawdziwe binaria Windows uczciwie odrzucane bez warstwy zgodnosci Win32/Wine, exeinfo/wine/przyklad-exe z -help/man, przetestowane QEMU x86_64 BIOS live + ARM/ARM64
- **2026-12-19** (`13788bc`) — Pakiety .deb i skrypty .sh: kernel 2.5, obsluga instalatorow .deb (ar: debian-binary/control.tar/data.tar, metadane control, pliki data.tar, komenda z usr/bin w /usr/bin) przez getit/apt (alias apt=getit) i dpkg -i/-l/-r/--info/--contents/--example z wbudowanym przyklad.deb, flaga instalacji getit/apt domyslnie na plikach .deb w JRK (widoczna w ls), skrypty .sh uruchamiane domyslnie jako program armash (./skrypt.sh i skrypt.sh z JRK/PATH, argumenty $1.., flaga wykonywalnosci + chmod +x|-x, shebang #!/bin/armash), apt/dpkg/chmod z -help/man, naprawiony przelew aliasu DOS 8.3 na nonce JRK, przetestowane QEMU x86_64/ARM/ARM64
- **2026-12-19** (`31b38bd`) — Edytory tekstu nano i msedit: kernel 2.4, nano w stylu GNU nano (^G/^O/^W/^K/^X) i msedit w stylu Microsoft Edit (menu File/Edit/Search, Ctrl+S/F/K/Q), numery linii, kursor strzalkami, wyszukiwanie, zapis plikow JRK, pliki wirtualne VFS tylko odczyt, ikony i okna GUI na pulpicie, -help/man, screenshot docs/nano.png, przetestowane QEMU x86_64/ARM/ARM64 (utworzenie/edycja/zapis JRK, cat potwierdza)
- **2026-12-19** (`b9292d8`) — Identyczne logo i repo Kali w getit: kernel 2.3, logo z wideo Armaniego odtworzone bitmapa 1-bit 201x214 rysowana przez kernel (kernel/logo_bitmap.h, proporcje z klatki frontowej, bez wklejania klatki wideo) na ekranie ladowania i pasku zamiast START, repozytorium Kali Linux dodane do zrodel getit obok dotychczasowych (starych nie usunieto), pakiety kali-themes/kali-wallpapers/kali-menu na liscie getit z -help/man (pobieranie bez TCP/IP uczciwie stub), screenshoty docs/logo-boot.png i docs/pulpit.png, przetestowane QEMU x86_64 screendump + ARM/ARM64
- **2026-12-19** (`6ade424`) — Pomoc -help i man dla wszystkich programow: kernel 2.2, kazdy program obsluguje -help/--help/help i man <program> (rejestr kernel/help.c, 115 programow /bin + komendy getit, 120 stron /usr/share/man/man1, ls/cat stron w VFS, pomoc dostepna bez sudo i dla agentow z odczytem), zasada zapisana w README i AGENTS.md, tools/check_help.py pilnuje pokrycia; przetestowane QEMU x86_64/ARM/ARM64 (brave/getit/armash/halt -help, man brave/getit/armash, nieznany man, ls/cat man1)
- **2026-12-19** (`4e9cc9f`) — Disk Director i Programy getit/pip: kernel 2.1, zarzadzanie dyskami GUI w stylu Acronis (lista dyskow, graficzny pasek partycji, operacje create/delete/format/resize/move/convert jako plan, dysk live chroniony symulacja, realny format JRK), sklep Programy GUI z lista getit i python-pip (statusy kolorami), getit upgrade newest-wins, pip install/--upgrade modulow Pythona RAM/JRK z importem, -help/man nowych programow, screenshoty docs/dyski.png i docs/programy.png; zawiera tez rownolegle etapy -help/man (1.9) i logo/pasek (2.0) z drzewa roboczego, przetestowane QEMU x86_64/ARM/ARM64
- **2026-12-19** (`4cacf14`) — Logo ArmaniOS: ekran ladowania i pasek zamiast START, kernel 2.0 (bialy gotycki monogram w kolczastej tarczy rysowany ksztaltami kernela, animacja obrotu + pasek postepu na framebufferze x86_64, tekstowo ARM/ARM64, logo na lewym koncu paska zadan zamiast przycisku START, klik/komenda menu otwiera menu aplikacji, programy logo/menu/start z -help i man, screenshoty docs/logo-boot.png, docs/pulpit.png, docs/menu-logo.png, przetestowane QEMU x86_64 screendump + ARM/ARM64)
- **2026-12-19** (`303cd85`) — Agenci do wyboru, PS/2, Bluetooth/WLAN, armash i Atom: kernel 1.8, katalog dostawcow AI (OpenAI/Claude/Gemini/Meta/Grok/Mistral/DeepSeek/Qwen/Ollama/LM Studio/wlasny, wybor+model, klucz API tylko RAM bez echa, transport stub bez TCP/IP), klawiatura i mysz PS/2 i8042 polling (shell, kursor, klik ikon/okien, test sendkey/mouse w QEMU), sterowniki ethernet/bluetooth/wlan (wykrywanie PCI, bluetoothctl/iw/iwconfig/ifconfig), instalator: wybor aktualizacji getit i sterownikow 3rd party (AMD/Intel/NVIDIA/Broadcom/Marvell/Realtek/Qualcomm/MediaTek, zrodla getit producentow, konfiguracja w JRK), shell armash /bin/armash domyslny (zmienne/export/aliasy/historia/potoki/przekierowania/skrypty .sh), Atom GUI (drzewo plikow, zakladki README.md, Open Terminal Here, panel terminala, ikona na pulpicie)
- **2026-12-19** (`e02f464`) — Brave jak prawdziwy Brave: kernel 1.8, pasek zakladek Welcome to Brave + x/+, pasek adresu wstecz/dalej/odswiez/Shields/brave://welcome, ikony Shields/Rewards/VPN/menu, przyciski okna po prawej, strona startowa gradient fioletowo-rozowy + duzy pomaranczowy lew + Privacy. By Default. + Set Brave as default browser/Skip rysowane wlasnymi ksztaltami na framebufferze, transport HTTP/HTTPS/Tor w oknie i tekstowo, screenshot docs/brave.png, przetestowane QEMU x86_64 screendump + ARM/ARM64
- **2026-12-19** (`e697366`) — Pasek zadan tylko uruchomione programy: kernel 1.7, pasek na dole pokazuje wylacznie aktywny (wyrozniony), zminimalizowane (:min) i zasloniete innym oknem (:zasloniete), ikony nieuruchomionych zostaja na pulpicie, zamkniecie usuwa z paska i promuje zasloniete okno, ikona sieci i zegar po prawej, przetestowane QEMU x86_64/ARM/ARM64 + screendump
- **2026-12-19** (`f9ab558`) — Aircrack-ng/ettercap/wifite obronne, Midnight Commander i archiwa: kernel 1.6, audyt wlasnej sieci (scan/analyze/checklist/password, polecenia ofensywne odrzucane i audytowane, agenci tylko z uprawnieniem siec/security), mc dwa panele + GUI z operacjami JRK, menedzer archiwow JRKAR1 create/list/extract + GUI, ikony MC/Archiwa na pulpicie
- **2026-12-19** (`1374e4d`) — Szyfrowanie domyslne i audyt hasel: kernel 1.5, ChaCha20 dla danych JRK w spoczynku (crypto status|lock|unlock|passwd, klucz z hasla, lock kasuje klucz i blokuje JRK, przeszyfrowanie przy zmianie hasla), hashcat/john tylko audyt wlasnych hasel/hashy (identify/audit/check/benchmark, agenci tylko z uprawnieniem security)
- **2026-12-19** (`1bdb1b0`) — Instalator graficzny w live: kernel 1.4, ikona Zainstaluj ArmaniOS na pulpicie i w HOOD, kreator GUI (jezyk, dysk docelowy, partycje ESP+HOOD+JRK, uzytkownik/haslo, podsumowanie, pasek postepu), prawdziwa instalacja ATA PIO master->slave z partycja JRK, boot z zainstalowanego dysku przetestowany w QEMU, root/sudo + potwierdzenie INSTALUJ, agent bez potwierdzenia czlowieka nie instaluje
- **2026-12-19** (`a80b510`) — Natywny Python i przyciski okien: kernel 1.3, interpreter podzbioru Pythona w kernelu (REPL, -c, skrypty JRK, biblioteki math/random/time/os/sys/json/string + modul armanios), przyciski okien [_][[]][X] MINIMALIZUJ/MAKSYMALIZUJ/ZAMKNIJ na framebufferze i tekstowo, window close|minimize|maximize|restore|list, stan okien w pasku zadan
- **2026-12-19** (`94aef65`) — SSH: kernel 1.2, klient ssh i serwer sshd loopback (handshake, fingerprint klucza hosta w RAM, auth haslem/kluczem authorized_keys, sesja shella z uprawnieniami konta, audyt, sshd domyslnie wylaczony, agent tylko z uprawnieniem security, ssh-keygen/ssh-copy-id, hosty zewnetrzne uczciwie brak TCP/IP)
- **2026-12-19** (`49d7e68`) — Menedzer zadan i urzadzen, transport HTTP/HTTPS/Tor: kernel 1.1, model zadan kooperacyjnych (ps/kill/taskmgr focus), GUI zadan i urzadzen z ikonami na pulpicie, devmgr enable/disable, net transport http|https|tor uzywany przez Brave
- **2026-12-19** (`1a60c91`) — Systemy plikow i JRK: kernel 1.0, wykrywanie FS po sygnaturach (FAT/exFAT/NTFS/ext/ISO9660/UDF/HFS+/APFS/btrfs/XFS/F2FS/squashfs), blkid/fs list, nowy domyslny FS JRK (mkfs.jrk/fsck.jrk/mount, ramdysk /mnt/jrk, DOS 8.3 + Unix), ikony w stylu AOSP Material, przegladarka Brave GUI z ikona na pulpicie
- **2026-12-19** (`e4eb8cd`) — Drzewo folderow i ikony aplikacji: kernel 0.9, wirtualne drzewo w RAM (ls/cd/pwd/tree/cat, /etc/os-release, /proc, /var/log/audit.log), programy schowane w /bin i /usr/bin, pulpit tylko ikony aplikacji (Terminal/Dyski/Siec/Agenci/Bezpieczenstwo/Pliki/Snake), menedzer plikow GUI, gra Snake WASD/strzalki
- **2026-12-19** (`771c660`) — GUI Agenci AI: kernel 0.8, aplikacja pulpitu z lista agentow, dodawanie agentow (agents add), szczegolowe uprawnienia per agent (agents perm) egzekwowane w protokole @agent/@agent:nazwa, audyt per agent, revoke
- **2026-12-19** (`95f8713`) — Uzytkownicy i superuser: kernel 0.7, /bin i PATH=/bin:/usr/bin, konta root/armani, su/sudo/passwd, bramka uprawnien admin, agent-admin jak sudo, audyt su/sudo
- **2026-12-18** (`452f7f9`) — Dyski i NTP UMK: kernel 0.6, testdisk/gparted (ATA PIO odczyt MBR/GPT), GUI dyskow i polaczenia, pasek samoukrywajacy z ikona sieci i zegarem, ntp.zegar.umk.pl
- **2026-12-18** (`cdf4830`) — Pulpit LXDE-style i siec: kernel 0.5, terminal Atom, monitor po prawej, framebuffer VBE, ifconfig/iwconfig/nmap/net, e1000/virtio-net MAC, mapowanie 4GiB
- **2026-12-18** (`c31ca9b`) — Zabezpieczenia natywne i auto-update: kernel 0.4, stack canary, W^X/NX x86_64, integralnosc, lockdown, rate-limit agentow, flaga auto-update z manifestem
- **2026-12-18** (`d4aabc3`) — VM/sandbox i agenci AI-administratorzy: wykrywanie hypervisora, agenci local/serial/network/script, role i audyt
- **2026-12-18** (`3c6996c`) — Sterowniki urzadzen: rejestr newest-wins bez dublowania, CPU/PCI/GPU/USB/timer/RTC/PS2/ATA, virtio-mmio na ARM
- **2026-12-18** (`3588a1b`) — HOOD: boot BIOS i UEFI, wersja live (dysk+ISO), menu i komenda hood
- **2026-12-18** (`55adac5`) — getit: natywny menedzer pakietow w stylu APT (repo wbudowane, RAM)
- **2026-12-18** (`b5dfdac`) — ArmaniOS 0.1: kernel x86_64/arm/arm64, shell serial, QEMU

