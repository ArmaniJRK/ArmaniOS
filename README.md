# ArmaniOS — kernel ROBIN

ArmaniOS to system operacyjny budowany od zera: jeden kernel
bare-metal w C o nazwie **ROBIN** (aktualna wersja: **5.1**),
pulpit graficzny rysowany przez kernel, shell **armash**,
menedżer pakietów **getit** (alias `apt`), własny system
plików **JRK**, agenci AI jako administratorzy systemu oraz
zestaw programów i aplikacji GUI znanych z Linuksa i Windows.
System działa w wersji live (z RAM) i da się zainstalować
graficznym instalatorem na dysk.

Zasady projektu:

- **jeden kernel ROBIN, aktualizowany w miejscu** — wersja
  rośnie o 0.1 na etap, nigdy nie ma dwóch kerneli naraz;
- **newest-wins, bez dublowania** — jedno urządzenie ma jeden
  aktywny sterownik, pakiet ma jedną wersję; starsza lub równa
  wersja jest odrzucana jako duplikat;
- **każdy program ma `-help` i stronę `man`** (zasada w
  `AGENTS.md`, sprawdza `tools/check_help.py`);
- **uczciwie o ograniczeniach** — czego nie ma, system
  mówi wprost, zamiast udawać;
- **`CHANGELOG.md` po każdym commicie** — wpis na górze
  pliku dla każdego commita, od początku repo;
- **`README.md` zawsze od nowa jako całość** — opisuje
  system tematycznie w całości, nie dopisujemy sekcji
  co commit;
- testowane w QEMU na trzech architekturach przed commitem,
  commity lokalne, nic nie jest pushowane bez polecenia.

## Architektury i uruchamianie

| Architektura | Maszyna QEMU | Uwagi |
|---|---|---|
| x86_64 | Multiboot / HOOD BIOS / HOOD UEFI | framebuffer, PS/2, ATA, PCI |
| ARM (32-bit) | `virt`, Cortex-A15, PL011 | pulpit tekstowy, virtio |
| ARM64 | `virt`, Cortex-A57, PL011 | pulpit tekstowy, virtio |

Budowanie (clang + ld.lld, cross-compile):

```sh
make            # kernel x86_64 + ARM + ARM64
make images     # obrazy live: armanios-live.img i .iso
                # (wymaga mtools i xorriso)
```

Uruchamianie (konsola szeregowa w terminalu, wyjście Ctrl+A x):

```sh
make run-x86_64     # kernel wprost (-kernel)
make run-arm
make run-arm64
make run-bios       # obraz live przez HOOD BIOS
make run-uefi       # obraz live przez HOOD UEFI (OVMF)
make run-live       # ISO live (El Torito BIOS)
make run-live-uefi  # ISO live (El Torito UEFI)
```

Ten sam obraz `armanios-live.img` bootuje przez BIOS i UEFI
(ma partycję ESP), ISO obsługuje El Torito BIOS + UEFI.
Wersja live działa z RAM: stan systemu (konta, pakiety,
pliki JRK, ustawienia) znika po reboot, dopóki system nie
zostanie zainstalowany na dysk.


## Dystrybucja i repozytorium

Pierwsza dystrybucja systemu to bootowalne ISO live
**ArmaniOS_ROBIN_v.3.4.0.iso** (BIOS El Torito + UEFI, kernel
ROBIN 3.4; obecny kernel to 5.1, obrazy live przebudowuje
`make images`). Po uruchomieniu z ISO system działa w wersji live
z RAM, a graficzny instalator pozwala zainstalować go na dysk.
Sumę kontrolną SHA256 dystrybucji podaje wydawca razem z plikiem
ISO; przed użyciem warto ją porównać.

Repozytorium kodu jest przygotowane do publikacji na GitHub:
kod źródłowy, README, licencja MIT i `.gitignore` są w repo,
a obrazy dysków/ISO są artefaktami wydania (nie trafiają do
historii git). Zbudowanie dystrybucji ze źródeł: `make images`.

## Start systemu: HOOD i logo

**HOOD** to program startowy w stylu GRUB (BIOS i UEFI):
menu z wpisami ArmaniOS Live, informacje o dyskach i
wyłączenie, strzałki/cyfry + Enter, `e` edytuje argumenty
wpisu, timeout 5 s startuje Live. W shellu: `hood`,
`hood list`, `hood entries`. HOOD przekazuje kernelowi
informacje o firmware i dyskach (bootinfo).

Po starcie kernela ROBIN pokazuje się **ekran ładowania
z logo** ArmaniOS (biały gotycki monogram w tarczy z kolcami
na czarnym tle, odtworzony rysunkiem kernela z wideo
Armaniego), nazwą kernela i paskiem postępu etapów
(sterowniki, agenci, zabezpieczenia, konta, pulpit).
Ponownie: komenda `logo`. To samo logo jest na pasku zadań
**zamiast przycisku START** — klik albo komenda `menu`
(alias `start`) otwiera menu aplikacji.

Przy starcie kernela odtwarza się też **dźwięk startowy:
głos Armaniego** (domyślnie włączony, `startup-sound off`
wyłącza; szczegóły i prywatność assetu w sekcji „Sprzęt
i sterowniki”).

`uname -a` pokazuje kernel: `ROBIN 5.1 ArmaniOS x86_64`;
`uname -s` samą nazwę (`ROBIN`), `-r` wersję, `-m`
architekturę. Nazwa kernela jest też w `/proc/version`
i `/etc/os-release` (`KERNEL="ROBIN 5.1"`).

## Pulpit i aplikacje GUI

Pulpit w stylu LXDE/Openbox, rysowany przez kernel
(framebuffer Bochs VBE 1024×768×32 na x86_64, tekstowo
ANSI na serialu i ARM/ARM64). Ikony w stylu Android AOSP
Material. Na pulpicie są **tylko ikony aplikacji** —
programy są schowane w drzewie folderów (`/bin`, `/usr/bin`).

Aplikacje pulpitu: Terminal, Zarządzanie dyskami,
Zarządzanie siecią, Agenci AI, Bezpieczeństwo, Pliki,
Snake, Szachy, Brave, Zadania, Urządzenia, Zainstaluj ArmaniOS,
Midnight Commander, Archiwa, Atom, Programy, nano, msedit, Zegar, Ustawienia,
Remmina, PuTTY, Gemini, Grok, Muse, ChatGPT, Proton Mail,
GIMP, VLC, GOM Audio, Rufus oraz mikser
dźwięku (ikona w pasku).

- **Autorozmieszczanie ikon pulpitu**: 31 ikon aplikacji
  z rejestru kernela układa się automatycznie w siatce
  slotów (kolumna 1: 14 slotów co 48 px, kolumna 2:
  11 slotów co 56 px, kolumna 3/dół: 6 slotów; sloty nie
  wchodzą pod okno terminala/monitora ani pasek zadań).
  Komendy `desktop icons arrange [on|off]`,
  `desktop icons sort nazwa|kategoria|domyslna`,
  `desktop icons status|list`, `desktop icons save|load|reset`
  i `desktop icons move <aplikacja> <x> <y>` (układ ręczny;
  `arrange` przywraca siatkę). Klik ikony otwiera aplikację
  z bieżącej pozycji, także po sortowaniu. **Menu pulpitu**
  (klik pustego miejsca pulpitu albo `desktop menu`):
  Autorozmieść ikony / Sortuj wg nazwy / Sortuj wg
  kategorii / Zapisz układ ikon / Resetuj układ ikon.
  Zapis układu: `/mnt/jrk/desktop-icons.txt`, gdy JRK jest
  zamontowany; bez JRK migawka w RAM (live, znika po reboot).
- **Monitor zasobów po prawej stronie pulpitu** (domyślnie):
  CPU, architektura i kernel ROBIN, RAM kernela, uptime,
  komendy sesji, sterowniki, sieć, aktywne zadania.
- **Pasek zadań na dole, samoukrywający** (`taskbar
  show|hide|auto on|auto off`): po lewej logo zamiast START,
  dalej **tylko aktualnie uruchomione programy**
  (aktywny wyróżniony, zminimalizowany `:min`, zasłonięty
  innym oknem `:zasloniete`), po prawej w kolejności:
  ikona głośnika i `[Dzwiek: ..%]`, ikona aktywnego łącza
  internetowego, etykieta `[LAN]` / `[Wi-Fi]` /
  `[Modem USB]` (albo `[Siec: brak/DOWN]`), układ
  klawiatury `[PL]` / `[EN-US]`, data i godzina
  z RTC. Klik układu otwiera Ustawienia (język i klawiatura). Ikona łącza stoi więc między `[Dzwiek]` a nazwą
  połączenia i zmienia się zależnie od połączenia, które
  faktycznie działa: wtyczka
  Ethernet dla LAN, łuki fal dla Wi-Fi, modem z wtykiem USB
  dla modemu USB; klik ikony albo etykiety otwiera GUI Sieć.
- **Okna** mają po prawej stronie paska tytułu przyciski
  `[ _ ]` MINIMALIZUJ do paska, `[ [] ]` MAKSYMALIZUJ
  i `[ X ]` ZAMKNIJ; komendy `window
  close|minimize|maximize|restore|list`, klik myszą PS/2.
- **Klawiatura i myszka PS/2** (x86_64): shell także
  z klawiatury (Shift/CapsLock/strzałki historii), kursor
  na framebufferze, klik ikon, przycisków okien i elementów
  aplikacji. Status: `input status`. ARM/ARM64: serial.

## Shell armash, użytkownicy i ścieżka programów

**armash** (`/bin/armash`) to domyślny shell na wzór bash:
prompt `armani@armanios:~$`, zmienne i `export`, aliasy
(w tym domyślny **`apt=getit`**), historia ze strzałkami,
potoki `|`, przekierowania `> >> <` (pliki JRK), `;`,
`&&`, `||`, skrypty `.sh`, builtiny `cd/pwd/echo/export/
alias/history/exit/grep/wc/head/tail`. `echo $SHELL`
pokazuje `/bin/armash`.

- Konta: **root** (uid 0) i **armani** (uid 1000); shell
  startuje jako armani. Hasła domyślne tymczasowe:
  armani → `armani`, root → `root` (zmiana: `passwd`;
  hashe tylko w RAM, po reboot wracają domyślne).
- `whoami`, `id`, `su [root|armani]`, `sudo <komenda>`,
  `sudo -l`. Komendy admin (halt/reboot, lockdown,
  auto-update, update apply, zarządzanie agentami, getit
  install/remove, kill, sshd start/stop, instalator itd.)
  wymagają root albo sudo; odmowa z podpowiedzią i audytem.
- **PATH=/bin:/usr/bin** domyślnie: `/bin` to programy
  systemowe kernela (198 programów), `/usr/bin` komendy
  zainstalowanych pakietów getit. `ls /bin`, `which <prog>`,
  `echo $PATH`, wywołanie pełną ścieżką `/bin/<program>`
  działa; program spoza PATH nie uruchomi się (builtiny
  help/echo/export działają zawsze, jak w bash).
- **BusyBox**: jeden program `busybox` z appletami
  `ls cat echo cp mv rm mkdir ps kill grep sed awk sh`;
  `busybox --list` pokazuje applety, `busybox <aplet> ...`
  je uruchamia (cp/mv/grep/sed/awk na plikach JRK, sh to
  armash, kill wymaga sudo jak zwykłe kill).

## Drzewo folderów i systemy plików

Domyślne drzewo folderów w RAM: `/`, `/bin`, `/usr/bin`,
`/usr/share/applications`, `/usr/share/man/man1`, `/etc`,
`/home/armani`, `/root` (wymaga root/sudo), `/var/log`,
`/proc`, `/dev`, `/opt`, `/mnt/jrk`. Komendy `ls`, `cd`
(`~`, `.`, `..`), `pwd`, `tree`, `cat`. Pliki wirtualne
mają prawdziwą zawartość z kernela: `/etc/os-release`,
`/etc/passwd`, `/etc/sudoers`, `/etc/ntp.conf`,
`/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`,
`/proc/version`, `/var/log/audit.log` (prawdziwy audyt).
Aplikacja **Pliki** to menedżer plików GUI z drzewem.

**Wykrywanie znanych systemów plików** po sygnaturach
z prawdziwych sektorów dysku: FAT12/16/32, exFAT, NTFS,
ext2/3/4, ISO9660, UDF, HFS+, APFS, btrfs, XFS, F2FS,
squashfs, JRK, ramfs/tmpfs (`blkid`, `fs list`,
`fs detect`; `testdisk`/`gparted`/`disks` pokazują FS
każdej partycji). Obce FS: wykrywanie i metadane, bez
udawania odczytu/zapisu plików.

**JRK** to nowy, domyślny system plików ArmaniOS,
kompatybilny z DOS i Linux/Unix:

- format on-disk: blok 512 B, superblock z magic `JRK1`
  i sumą kontrolną, bitmapa, 64 inode po 64 B (mode Unix,
  uid/gid, mtime, atrybuty DOS, długa nazwa + alias 8.3),
  dane od bloku 10; ramdysk 256 KiB montowany `/mnt/jrk`;
- komendy: `sudo mkfs.jrk`, `sudo mount /dev/ram0 /mnt/jrk`,
  `zapisz`, `touch`, `mkdir`, `ls`, `cat`, `rm`, `chmod`,
  `fsck.jrk`, `umount`; remount zachowuje pliki w RAM;
- flagi plików w inode: `.deb` dostaje domyślnie flagę
  instalacji przez getit/apt, `.sh` flagę wykonywalności
  armash, `.exe` flagę instalatora Windows — widoczne w `ls`;
- dane plików JRK są **szyfrowane domyślnie** (ChaCha20,
  patrz Bezpieczeństwo); jeden poziom katalogów, RAM znika
  po reboot, brak zapisu na dysk fizyczny poza instalatorem.

## Pakiety: getit, apt, .deb, .sh, .exe, Win32/DOS

**getit** to natywny menedżer pakietów w stylu APT
(alias **`apt=getit`** działa w armash i jako `/bin/apt`):
`getit update|list|search|show|install|remove|upgrade|
sources|drivers|gui`. Repozytorium wbudowane w kernel
(hello, calc, czas, notatnik, los, monitor i pakiety
Kali), zależności instalują się automatycznie, remove jest
blokowany przez zależność, upgrade działa newest-wins.
Instalacja/usuwanie wymaga sudo. Źródła (`getit sources`):
wbudowane ArmaniOS, **repozytorium Kali Linux**
(`http://http.kali.org/kali kali-rolling ...`) oraz źródła
sterowników 3rd party producentów — starych źródeł się nie
usuwa. Pobieranie pakietów z sieci nie jest jeszcze podłączone
do stacku TCP/IP: źródła i pakiety są indeksem w kernelu,
instalacja aktywuje program w RAM (`/usr/bin`).

**Programy (sklep) GUI** (`programy`, `getit gui`, ikona na
pulpicie): lista programów do instalacji/aktualizacji
w dwóch kolumnach — getit i python-pip — ze statusami
i wersjami; `programy updates` pokazuje tylko aktualizacje.

- **Pliki `.deb`** jako instalatory: rozpoznawanie formatu
  ar (`debian-binary` + `control.tar` + `data.tar`),
  metadane Package/Version/Architecture, `sudo getit
  install plik.deb`, `sudo apt install ./plik.deb`,
  `sudo dpkg -i|-l|-r`, `dpkg --info|--contents|--example`.
  Obsługiwane nieskompresowane człony tar; `.gz/.xz/.zst`
  są rozpoznawane i uczciwie odrzucane (brak dekompresora),
  więc typowy pakiet z Debiana/Kali się nie zainstaluje.
  Payload to skrypt armash, nie natywny ELF.
- **Pliki `.sh`** uruchamiają się domyślnie jako program
  w shellu: `./skrypt.sh`, `skrypt.sh`, argumenty `$1..$9`,
  shebang `#!/bin/armash`, flaga wykonywalności (`chmod +x`).
- **Pliki `.exe`** jako instalatory ze wsparciem w JRK:
  rozpoznawanie PE/COFF (`exeinfo`), domyślna akcja
  instalatora, `sudo installer exe setup.exe INSTALUJ`
  (alias `sudo wine ... INSTALUJ`) z potwierdzeniem i
  audytem; przykładowy instalator tworzy `przyklad-exe`.
- **Minimalna warstwa Win32/DOS**: loader PE mapuje sekcje
  i rozwiązuje importy do stubów kernel32 (`GetStdHandle`,
  `WriteConsoleA/W`, `WriteFile`, `ExitProcess`,
  `GetLastError`, `Sleep`, `SetConsoleTitleA`), user32
  (`MessageBoxA/W`) i msvcrt (`printf`/`puts`); wykonanie
  emulatorem podzbioru x86-64 działa tak samo na ARM.
  DOS: programy `.com` i MZ `.exe`, INT 21h AH=02/09/40/4C
  (`dos hello.com`). Komendy `win32`, `win32 imports`,
  `win32 list`, `przyklad-win32`. Zakres minimalny — to
  nie jest Wine ani DOSBox; nieobsługiwany import lub
  instrukcja jest raportowana wprost.

## Agenci AI jako administratorzy

Docelowo administratorem systemu mają być agenci AI.
Wszystkie rodzaje agentów działają przez jeden interfejs,
z rolami i szczegółowymi uprawnieniami, a zarządzanie
agentami jest zawsze tylko dla człowieka/root.

- **Wbudowani agenci AI — wszystkich osiem na raz**
  (`agents builtin`, zadanie przykładowe:
  `agents builtin <nazwa>`): **local** (operator regułowy
  w kernelu), **biblioteczny** (biblioteki armanios/agentlib,
  operator + getit), **python** (skryptowy Python z modułem
  armanios, operator + getit), **serial** (zewnętrzny AI
  przez konsolę szeregową, protokół `@agent <komenda>` albo
  `@agent:<nazwa> <komenda>`, odpowiedzi
  `@agent-ok`/`@agent-denied`, domyślnie wyłączony — włącza
  człowiek), **dostawca** (wybrany dostawca AI, obserwator;
  prawdziwe wywołanie API dostawcy to nadal uczciwy stub),
  **administrator** (agent-admin, pełne uprawnienia poza
  zarządzaniem agentami), **obserwator** (tylko odczyt
  statusu i logów), **instalacyjny** (pomaga w instalatorze,
  instalacja zawsze wymaga potwierdzenia człowieka).
  Do tego **network** (interfejs sieciowy agentów;
  komendy sieciowe tylko z uprawnieniem `siec`) i
  **script** (skrypty w RAM). Każdy
  wbudowany działa przez swoje uprawnienia i audyt.
  Komendy sieciowe (`ping`, `ping6`, `curl`, `wget`,
  `tls`, `tornet`, `nslookup`, `dhclient`) agenci
  wykonują tylko z uprawnieniem `siec`.
- **Dostawcy do wyboru** (`agents providers`): OpenAI,
  Anthropic Claude, Google Gemini, Meta AI, xAI Grok,
  Mistral, DeepSeek, Qwen, Ollama lokalny, LM Studio,
  własny endpoint. `sudo agents provider <nazwa> [model]`,
  `sudo agents apikey <dostawca>` (klucz tylko w RAM, bez
  echa, nie logowany), `agents ask`. Prawdziwe wywołanie
  API dostawcy jest niedostępne i mówi to wprost (stack
  HTTPS istnieje, ale klient API dostawców nie jest
  podłączony).
- **Aplikacja GUI „Agenci AI”** (ikona na pulpicie):
  wyświetla **wszystkich agentów** (wbudowanych, dodanych,
  dostawcę, serial, network i script) ze stanem, rolą i
  uprawnieniami, z filtrem wszyscy/wbudowani/dodani/
  włączeni/wyłączeni (przyciski w oknie, klik myszą
  zaznacza agenta). Przyciski **[ Dodaj ] [ Włącz ]
  [ Wyłącz ] [ Usuń ] [ Uprawnienia ]** działają na
  zaznaczonym agencie; zmiany wymagają sudo, odmowy i
  operacje trafiają do audytu. Wbudowanego agenta nie da
  się usunąć — tylko wyłączyć; dodanego można usunąć.
  Komendy: `agents gui [filtr]`, `agents list [filtr]`,
  `agents select <nazwa>`,
  `sudo agents add <nazwa> <rodzaj> <rola> [uprawnienia]`
  (rodzaje: local/serial/network/script/library/python/
  provider/admin/observer/installer, uprawnienia np.
  `getit,siec`), `sudo agents enable|disable|remove
  <nazwa>`, `agents builtin|revoke|log [nazwa]|exec
  <nazwa> <komenda>`.
- **Role i uprawnienia**: `agent-admin`, `agent-operator`,
  `agent-obserwator` ustawiają zestaw startowy, potem każde
  uprawnienie przełącza się osobno (`agents perm <nazwa>
  <odczyt|getit|siec|dyski|power|security|kod|biblioteki> on|off`).
  Uprawnienie `agenci` (zarządzanie agentami) jest na stałe
  zablokowane dla agentów. Komenda spoza uprawnień to
  `@agent-denied` z audytem; przyznane uprawnienie działa
  jak sudo dla tej jednej komendy. Agent-admin działa jak
  sudo, obserwator/operator nie mają praw root. `su`,
  `sudo`, `passwd`, klient ssh i instalator są tylko dla
  człowieka. Limit: maks. 8 komend `@agent` z rzędu bez
  komendy człowieka; walidacja odrzuca metaznaki.
- **Edytowanie kodu i dodawanie bibliotek przez agentów**
  (ROBIN 5.0): nowe uprawnienia `kod` i `biblioteki`
  (aliasy `code`/`libs`) mają domyślnie agent-admin
  i agent-operator, obserwator nie; człowiek/root zarządza
  nimi jak innymi (`sudo agents perm <nazwa> kod|biblioteki
  on|off`), a tryb lockdown blokuje agentom edycję kodu
  i dodawanie bibliotek. Komendy `kod`/`code`
  (`list|show|write|append|fix <plik> <stary> <nowy>`,
  aliasy pokaz/edytuj/dopisz/popraw) edytują i poprawiają
  pliki kodu na JRK (`/mnt/jrk`) bez edytora
  interaktywnego; `zapisz`/`nano`/`msedit`/`atom` też
  wymagają od agenta uprawnienia `kod`. Komendy
  `libs add <nazwa> <wersja> <opis>` / `libs remove <nazwa>`
  dodają nową bibliotekę do rejestru (widoczna w
  `libs list`/`libs show`, bez dublowania — newest-wins)
  i zapisują jej źródło na JRK (`/mnt/jrk/<nazwa>.c`);
  biblioteki systemowej usunąć się nie da. Każda zmiana
  kodu i rejestru trafia do audytu (`agents log`,
  `security log`). Uczciwie: dodana biblioteka to wpis
  rejestru + źródło na JRK w RAM/JRK — kernel nie ładuje
  jej jako kodu maszynowego, a pliki kodu żyją na JRK
  (live: znikają po reboot).
- **Biblioteki zarządzania systemem dla agentów**: 18
  bibliotek dziedzinowych (system, getit, apt, pip, disks,
  network, security, agents, tasks, devices, files, crypto,
  ssh, installer, window, desktop, logs, update) —
  `agents lib`, `agents lib <nazwa>`,
  `agents lib example <nazwa>`, program `agentlib`, moduł
  Pythona `armanios` i C API (`agent_api_run`). Każde
  wywołanie, także zagnieżdżone z Pythona/armash, przechodzi
  przez uprawnienia agenta i audyt.
- Środowisko: `vm` wykrywa hypervisora (KVM/QEMU, VMware,
  VirtualBox, Hyper-V, Xen, bhyve) i wirtualizację
  zagnieżdżoną, `sandbox` raportuje ograniczenia live/RAM.

## Szachy i samonauka agentów

Szachy (`szachy`, alias `chess`) mają pełną logikę gry:
ruchy legalne z roszadą, biciem w przelocie i promocją,
szach/mat/pat oraz remisy (reguła 50 ruchów, trzykrotne
powtórzenie pozycji, za mało materiału na mata).

- **Terminal**: `szachy` gra interaktywnie (ruch `e2e4` albo
  prosta notacja `e4`/`Sf3`/`O-O`, `plansza`, `cofnij`,
  `nowa`, `q`); te same ruchy działają z shella:
  `szachy ruch e2e4`, `szachy e4`. Ruch nielegalny jest
  odrzucany bez zmiany planszy.
- **GUI**: `szachy gui` i ikona **Szachy** na pulpicie
  otwierają okno z planszą i figurami (framebuffer x86_64,
  tekstowo na ARM/ARM64), z przyciskami okien i wpisem
  w pasku zadań tylko dla uruchomionego programu.
- **Człowiek vs agent**: `szachy vs <agent>` (Ty białe) albo
  `szachy vs <agent> czarne`; agent odpowiada silnikiem
  minimax alfa-beta o głębokości 3.
- **Agent vs agent**: `szachy auto <agent1> <agent2> [max]`
  gra partię do końca (mat/pat/remis/limit półruchów,
  głębokość 2), a `szachy turniej` rozgrywa turniej każdy
  z każdym wśród włączonych agentów i pokazuje tabelę.
  Gra człowieka jest wolna; agenci grają przez swoje
  uprawnienia (agent włączony + uprawnienie `odczyt`),
  a start i koniec partii trafiają do audytu (`agents log`).
- **Zapis partii**: `szachy partia` pokazuje PGN ostatniej
  partii; zapis jest w RAM i na JRK
  (`/mnt/jrk/partia.pgn`), jeśli JRK jest zamontowany.
- **Samonauka wszystkich agentów**: każdy agent (także
  dodany i wyłączony) ma własny profil z wagami oceny
  pozycji — materiał, mobilność, bezpieczeństwo króla
  i centrum — lekko różnymi na starcie. Po każdej partii
  wagi aktualizuje prosta reguła TD-podobna: błąd wyniku
  względem przewidywania z materiału pomnożony przez
  średnie cechy partii, z ograniczeniami wag. To proste
  algorytmy w kernelu, **nie sieć neuronowa**; losowość
  przy ruchach o zbliżonej ocenie i kara za powtarzanie
  pozycji zapobiegają kręceniu się w kółko. Raport:
  `szachy nauka` albo `agents learn status|raport`
  (wagi, partie, wygrane/remisy/przegrane, ostatnia zmiana
  wag), reset: `agents learn reset` (tylko człowiek).
  Pamięć strategii żyje w RAM i zapisuje się na JRK
  (`/mnt/jrk/szachy-nauka.txt`), jeśli zamontowany;
  wczytuje się przy pierwszym użyciu, o ile RAM nie ma
  nowszej nauki.

## Bezpieczeństwo i aktualizacje

Zabezpieczenia wbudowane natywnie w kernel ROBIN
(`security status`, audyt `security log`):

- **flaga automatycznej aktualizacji domyślnie włączona**
  (`security auto-update on|off|status`, `update
  status|check|apply <nazwa> <wersja>`): sprawdza kernel,
  sterowniki i pakiety względem manifestu, newest-wins
  odrzuca starsze/równe wersje; bez sieci nie udaje
  pobierania;
- stack canary (`-fstack-protector-strong`, guard stały —
  brak entropii startowej), W^X/NX i SMEP/SMAP na x86_64
  (ARM/ARM64: MMU wyłączone, status mówi to wprost),
  brak ASLR/KASLR;
- limit linii shella 127 znaków (dłuższa odrzucana w całości
  i audytowana), walidacja komend agenta, rate limit;
- integralność: sumy kontrolne sterowników i pakietów,
  rejestracja z błędną sumą odrzucana;
- **lockdown** (`security lockdown on`): blokuje getit
  install/remove, agents enable i update apply;
- **szyfrowanie systemu domyślnie**: dane JRK szyfrowane
  ChaCha20 w spoczynku, klucz z hasła (KDF SHA-256 z solą),
  `crypto status|lock|unlock <hasło>|passwd <nowe>`
  (lock kasuje klucz z pamięci i blokuje JRK, passwd
  przeszyfrowuje dane). Brak TPM/secure boot, metadane JRK
  nieszyfrowane, klucz po odblokowaniu żyje w RAM;
- **hashcat i John the Ripper** tylko do audytu własnych
  haseł/hashy: `hashcat|john audit|check|identify|benchmark`,
  rozpoznawanie typów hashy, test własnego hasha małą listą
  słabych haseł; agenci tylko z uprawnieniem `security`.
  Bez łamania cudzych haseł.

## Aplikacje AI: Gemini, Grok, Muse, ChatGPT

Cztery aplikacje GUI z ikonami na pulpicie i oknami czatu:
**Google Gemini** (`gemini`), **Grok** (`grok`), **Muse**
(`Muse`) i **ChatGPT** (`chatgpt`). Każda ma w GUI opcje:
**zaloguj na istniejące konto** (`<app> login <email>`),
**zaloguj przez Google** (`<app> login-google <email>`),
**utwórz nowe konto** (`<app> register <email>`), wylogowanie
(`logout`), status i czat (`chat <tekst>`). Uczciwie: stack
TCP/IP jest, ale logowanie u dostawcy i odpowiedzi modelu
nie są podłączone (klient HTTPS/TLS istnieje, ale
logowanie i API tych aplikacji nie) — formularze GUI tworzą
tylko lokalną sesję w RAM, hasła nie są przyjmowane ani
zapisywane, a klucze API żyją wyłącznie w RAM
(`agents apikey`). Czat bez zalogowania jest odrzucany,
po zalogowaniu wiadomość nie jest wysyłana do dostawcy
i aplikacja mówi to wprost.

## Proton Mail (poczta GUI)

Aplikacja pocztowa **Proton Mail** (`protonmail`, alias
`proton`) z fioletową ikoną koperty na pulpicie, w menu spod
logo i w pasku zadań (tylko gdy uruchomiona). Okno GUI
pokazuje konto, foldery **Odebrane / Wysłane / Szkice /
Kosz** z liczbą wiadomości i nowych, listę wiadomości
wybranego folderu oraz przyciski-komendy: **[Zaloguj]**
(`protonmail login <email>`), **[Nowa]**
(`protonmail compose <adres> <temat> :: <treść>` — szkic),
wysyłka lokalna (`protonmail send <adres> <temat> :: <treść>`),
czytanie (`read <nr>`), zmiana folderu
(`folder odebrane|wyslane|szkice|kosz`), usuwanie do kosza
i na stałe (`delete <nr>`), szukanie (`search <tekst>`),
status i wylogowanie. Skrzynka startuje z lokalnymi
wiadomościami powitalnymi; wszystko żyje tylko w RAM
i znika po reboot. Uczciwie: prawdziwe logowanie do
Proton (SRP, API HTTPS, klucze OpenPGP) i **szyfrowanie
E2E nie są podłączone** — `protonmail status` i okno GUI
raportują `E2E OpenPGP: NIEAKTYWNE`, hasła nie są
przyjmowane ani zapisywane, a wiadomość z `send` trafia
tylko do lokalnego folderu Wysłane i **nie jest wysyłana
do Proton**. Agenci AI mogą czytać skrzynkę tylko
z uprawnieniem `security` (biblioteka `armanios.mail`);
logowanie, wylogowanie i wysyłka są tylko dla człowieka,
każda operacja jest audytowana.

## Multimedia: GIMP, VLC, GOM Audio i kodeki

Trzy aplikacje GUI z ikonami na pulpicie (trzecia kolumna),
w menu spod logo i w pasku zadań tylko gdy uruchomione;
okna rysuje kernel na framebufferze, komendy działają też
w terminalu i na ARM/ARM64 (pulpit tekstowy). Zrzuty:
`docs/gimp.png`, `docs/vlc.png`, `docs/gom.png`.

- **GIMP** (`gimp`) — edytor grafiki: prawdziwe płótno
  w RAM do 64×48, dwie warstwy (tło + górna z przezroczystością,
  `layer 0|1|merge`), narzędzia `fill`, `pixel`, `line`,
  `rect`, `circle`, kolory nazwane i `rrggbb`, rozmiar pędzla,
  filtry `filter invert|gray|blur`, `undo` (jeden krok),
  `demo` (przykładowy obrazek), eksport **PPM (P6) i BMP
  24-bit na JRK** (`gimp save /mnt/jrk/obraz.ppm`) i odczyt
  PPM P6/P3 (`gimp open`). Uczciwie: to nie jest port GIMP —
  bez formatu XCF, wtyczek i zaznaczeń; PNG/JPEG tylko
  nagłówek i wymiary (libpng/libjpeg).
- **VLC** (`vlc`) — odtwarzacz wideo: lista odtwarzania
  (`sample`, `open <plik JRK>` z rozpoznaniem kontenera
  i kodeka po nagłówku), `play|pause|stop|next|prev`,
  `seek <s|+s|-s>`, `volume`, `rate` (tempo), `subtitles
  <n|off>`, `audio-track <n>`, pasek postępu i stożek
  w oknie GUI. Uczciwie: dekoderów wideo (H.264/H.265/VP9/
  AV1) kernel nie ma — odtwarzanie to oś czasu i raport
  kodeka, bez klatek; system mówi to przy każdym `play`.
- **GOM Audio** (`gom`, aliasy `gom-audio`, `gomaudio`) —
  odtwarzacz audio: lista odtwarzania, `play|pause|stop|
  next|prev|seek|volume|rate`, equalizer `eq
  flat|rock|pop|jazz|klasyczna|bas|wokal`, słupki
  equalizera w oknie GUI. Uczciwie: dekoderów MP3/FLAC/
  Vorbis/Opus/AAC brak — nagłówek rozpoznawany, odtwarzanie
  to oś czasu i raport; prawdziwy dźwięk to ton testowy
  AC97 (`aplay test`) i głos startowy.
- **Rejestr kodeków** (`codecs`, alias `kodeki`): `codecs
  list [wideo|audio|obraz]`, `codecs show <kodek>`,
  `codecs detect <plik JRK>`, `codecs test` (rozpoznawanie
  nagłówków). Wideo: H.264, H.265/HEVC, VP9, AV1, MPEG-4,
  Theora; audio: AAC, MP3, FLAC, Vorbis, Opus, AC-3, PCM;
  obraz: PNG, JPEG, BMP, PPM, GIF, XCF. Status każdego
  kodeka jest jawny: `pelny` (PPM/BMP — zapis/odczyt),
  `naglowek` (MP3/FLAC/PCM/PNG/JPEG/GIF — format i metadane)
  albo `rejestr` (kodek znany, **dekodera brak**). Biblioteki:
  `libavcodec` i `libavformat` w rejestrze `libs`.

## Sieć i narzędzia sieciowe

ArmaniOS ma własny **stack TCP/IP w kernelu ROBIN**
(`kernel/netstack.c`, synchroniczny polling, jedno
połączenie TCP naraz): Ethernet (e1000 na x86_64,
virtio-net mmio na ARM/ARM64), ARP, IPv4, ICMP, UDP,
DHCP, DNS A/AAAA (z fallbackiem DNS-over-TCP), TCP klient,
HTTP GET oraz **HTTPS (TLS 1.3)** i **IPv6**. Firewall
domyślny: INPUT DROP poza odpowiedziami na nasze
zapytania/połączenia (plus NDP/RA IPv6), OUTPUT ACCEPT,
każde połączenie audytowane w `security log`
(`firewall`/`iptables` pokazuje reguły i liczniki).

- **IPv4**: `dhclient`/`udhcpc` (adres, maska, brama, DNS
  z DHCP; w QEMU user-net zwykle 10.0.2.15/24, brama
  10.0.2.2, DNS 10.0.2.3), `ip addr|route|link|neigh`,
  `ip addr add <adres>/<prefiks> [brama]` (statyczny),
  `ping [-c n] <host>`, `nslookup|host|dig <nazwa>`,
  `netstat`/`ss`, `ifconfig`, `net status|list|up|down|dhcp`
  (alias `nmcli`), GUI Sieć pokazuje kartę, adresy
  i transport. **Aktywne łącze i ikona w pasku**: `net
  status` pokazuje typ działającego połączenia (LAN eth0 /
  Wi-Fi wlan0 / modem USB usb0 albo brak), a ikona przy
  zegarze i etykieta `[LAN]`/`[Wi-Fi]`/`[Modem USB]`
  zmieniają się za nim; klik otwiera GUI Sieć. LAN jest
  wykrywane z linku e1000/virtio-net. Kernel nie ma stacku
  802.11 ani enumeracji modemów USB, więc wykryta karta
  Wi-Fi ani kontroler USB nie stają się aktywne same —
  do testów ikony służy jawna symulacja `net link
  wifi|usb|lan|off` (etykieta z `*`, np. `[Wi-Fi*]`),
  a `net link auto` wraca do wykrywania; agenci zmieniają
  symulację tylko z uprawnieniem `siec`.
- **IPv6**: adres **link-local** `fe80::/64` z EUI-64
  (MAC) z DAD, **SLAAC** z Router Advertisement (prefiks
  /64 + EUI-64, router domyślny, DNS z RDNSS; w QEMU
  user-net: globalny `fec0::…/64`, router `fe80::2`),
  **NDP** (Neighbor Solicitation/Advertisement, cache
  sąsiadów), **ICMPv6** echo. Komendy: `ipv6 [status|rs]`
  (`rs` wysyła Router Solicitation i czeka na RA),
  `ip -6 addr|route|neigh`, `ip -6 addr add <adres>/64`,
  `ping6 [-c n] <adres|host>` (adres, `::1`, link-local
  albo nazwa przez DNS AAAA). Ograniczenie: TCP/HTTP/TLS/
  Tor działają po IPv4; IPv6 obejmuje adresy, SLAAC, NDP,
  ICMPv6 i DNS AAAA (bez TCP po IPv6 i DHCPv6).
- **HTTP/HTTPS**: `curl [-I] [--tor] <http://|https://…>`,
  `wget [--tor] <url>` pobierają ciało do RAM. HTTPS to
  prawdziwy **klient TLS 1.3 w kernelu** (`kernel/tls.c`):
  X25519 + `TLS_CHACHA20_POLY1305_SHA256`, HKDF,
  weryfikacja Finished serwera (HMAC), SNI, raport
  certyfikatu liścia (CN, SAN, odcisk SHA-256) i ostrzeżenie
  wprost: **certyfikat jest NIEZWERYFIKOWANY** — kernel nie
  ma magazynu CA, więc szyfrowanie działa, ale tożsamość
  serwera nie jest potwierdzona (jak `curl -k`). Tylko
  TLS 1.3 + ChaCha20-Poly1305 + X25519: serwer wymagający
  TLS 1.2/AES/P-256 odrzuci handshake i system to raportuje.
  Entropia kluczy: czas + MAC + liczniki (brak sprzętowego
  RNG w kernelu). `tls <host>[:port]` robi sam handshake
  z raportem, `tls selftest` sprawdza wektory RFC 7748
  (X25519) i RFC 8439 (ChaCha20-Poly1305).
- **Daemon Tor i biblioteka tornet** (`kernel/tordaemon.c/.h`,
  `kernel/tornet.c/.h`): usługa Tor **w systemie** — programy
  nie potrzebują zewnętrznego demona. `sudo tor start|stop|
  restart` (tylko człowiek, audyt), `tor status|bootstrap|
  catalog|circuit [new]|log|config|socks|selftest`, alias
  `tordaemon`. Lokalny endpoint **SOCKS5 127.0.0.1:9050**
  obsługiwany w procesie kernela (stack TCP/IP jest klientem,
  bez nasłuchującego socketa); tornet, Brave (transport tor
  i adresy `.onion`) oraz `curl --tor` używają go
  automatycznie. Bootstrap 0→100% (konfiguracja, katalog,
  sieć DHCP, wybór obwodu, transport), **katalog
  przekaźników**: seed startowy z adresami dokumentacyjnymi
  TEST-NET (nie prawdziwe relay'e, oznaczone wprost) albo
  odświeżenie z konsensusu `tor catalog refresh
  <http://host/tor/status-vote/current/consensus>` (parser
  linii `r/s/w`, pierwsze 32 KiB, podpisy authorities
  **niezweryfikowane** — brak magazynu kluczy). **Obwód**
  guard→middle→exit wybierany z katalogu z wagami pasma
  i wykluczeniem tej samej /16 oraz rodziny. Biblioteka
  tornet: walidacja **.onion v3** (56 znaków base32, wersja 3,
  suma SHA3-256), CONNECT po nazwie domeny (DNS i `.onion`
  rozwiązuje Tor, nie lokalny DNS), HTTP i HTTPS (TLS 1.3)
  przez tunel: `tornet status|circuit|check <host>|curl
  <url>|lib|selftest`, zewnętrzne proxy nadal możliwe przez
  `sudo tornet proxy <host> <port>`. API C:
  `tordaemon_connect()`, `tor_socks5_connect()`,
  `tornet_is_onion()`, `tornet_http_get()`,
  `tornet_https_get()`; agenci: `armanios.tornet(...)` tylko
  z uprawnieniem `siec` (status/circuit/catalog/curl),
  start/stop/upstream tylko człowiek z sudo. Uczciwie:
  **kernel nie implementuje protokołu komórek Tor** (ntor,
  CREATE2/EXTEND2, relay AES-CTR, weryfikacja konsensusu),
  więc transport do prawdziwej sieci Tor idzie przez
  **upstream SOCKS5** daemona (domyślnie host QEMU
  `10.0.2.2:9050`; zmiana `sudo tor upstream <host> <port>`,
  wyłączenie `sudo tor upstream none`). Bez upstream daemon
  **nie łączy się bezpośrednio i nie udaje anonimowości** —
  CONNECT jest odrzucane z komunikatem.
- **transport HTTP/HTTPS/Tor**: `net transport
  http|https|tor|status`, domyślnie HTTPS, zmiana wymaga
  sudo; używa go Brave (https bezpośrednio przez TLS,
  tor/.onion przez tornet) i aplikacja Sieć.
- **NTP: serwer UMK w Toruniu** — `ntp.zegar.umk.pl`
  (zegar.umk.pl), Uniwersytet Mikołaja Kopernika, stratum 1,
  Polski Optyczny Zegar Atomowy. `net ntp`, `ntp
  status|sync` (UDP/123 na stacku): synchronizacja ustawia
  zegar systemowy w RAM czasem UTC z serwera i pokazuje go
  od razu w wybranej strefie lokalnej.
- **Ustawienia zegara i strefa czasowa** (GUI **Zegar**:
  ikona na pulpicie, menu logo, klik daty/czasu w pasku;
  screenshot `docs/zegar.png`): domyślnie
  **Europe/Warsaw** (CET/CEST). RTC (CMOS/PL031) i NTP
  trzymają **UTC**, a pasek zadań, `date`, GUI zegara
  i `ntp sync` pokazują czas lokalny wybranej strefy.
  Lista 19 stref z bieżącym przesunięciem i skrótem
  (m.in. Europe/London, Europe/Kyiv, UTC, Asia/Tokyo,
  Australia/Sydney, Pacific/Auckland, America/New_York,
  America/Los_Angeles) z regułami czasu letniego DST
  EU/US/AU/NZ. Komendy: `clock gui|status|list`,
  `timezone status|list`, `timedatectl status|
  list-timezones`, alias `zegar`; zmiana systemowa tylko
  człowiek z sudo: `sudo timezone set <strefa>` (albo klik
  wiersza strefy w GUI), agenci mają tylko odczyt.
  Wybrana strefa jest w `/etc/localtime` i żyje w RAM
  wersji live (po reboot wraca Europe/Warsaw).
- **Język i układ klawiatury** (GUI **Ustawienia**: ikona
  na pulpicie, menu logo, klik `[PL]` w pasku; screenshoty
  `docs/ustawienia.png`, `docs/instalator-jezyk.png`):
  języki do wyboru **polski** (`pl`, domyślny, `pl_PL.UTF-8`)
  i **angielski** (`en`, `en_US.UTF-8`) — w ustawieniach
  oraz przy instalacji (kroki 1–2 instalatora). Rodzaje
  układu klawiatury są **takie same dla obu języków**:
  `pl` (polski programisty, QWERTY), `pl-qwertz` (polski
  maszynistki, QWERTZ), `en-us` (English US) i `en-gb`
  (English UK) można wybrać niezależnie od języka.
  Komendy: `language|jezyk gui|status|list`,
  `keyboard|klawiatura gui|status|list`, `ustawienia gui`,
  alias `settings`; zmiana systemowa tylko człowiek z sudo
  (`sudo language set pl|en`, `sudo keyboard set <układ>`,
  albo klik wiersza w GUI), agenci mają tylko odczyt.
  Pasek zadań pokazuje układ (`[PL]`, `[EN-GB]`), sterownik
  PS/2 mapuje klawisze wg układu (QWERTZ zamienia Y/Z,
  en-gb ma brytyjskie symbole; polskie znaki AltGr układu
  `pl` nie mieszczą się w konsoli ASCII shella). Wybór jest
  w `/etc/locale.conf` i `/etc/vconsole.conf`, żyje w RAM
  wersji live (po reboot wraca pl + układ pl), a instalator
  zapisuje go do `instalacja.txt` na JRK.
- **Remmina GUI** (zdalny pulpit RDP/VNC/SSH/SPICE, lista
  połączeń, ikona na pulpicie) i **PuTTY** (sesje
  SSH/telnet/serial, ikona na pulpicie): SSH działa przez
  transport loopback kernela, RDP/VNC/telnet uczciwie
  niedostępne (brak klientów tych protokołów).
- terminalowo, **bez ikon na pulpicie**: `usb-modeswitch`
  (reguły modemów Huawei/ZTE/Sierra/Option/Alcatel/
  Qualcomm, switch sudo z audytem), `macchanger`
  (Current/Permanent MAC, zmiana sudo `-r/-m`, przywracanie
  `-p`, nowy MAC widzi ifconfig), `adb`
  (devices/shell/install/push/pull, bez urządzenia
  uczciwie `no devices/emulators found`);
- **audyt własnej sieci (obrona)**: `aircrack-ng`,
  `ettercap`, `wifite` w wersjach obronnych —
  `scan|analyze|checklist|password <własne-hasło>`, raport
  interfejsów, analiza własnego pliku przechwyceń,
  checklista WPA3/WPA2. Polecenia ofensywne (crack, deauth,
  mitm) są odrzucane i audytowane; agenci tylko
  z uprawnieniem `siec` (hasło/checklista: `security`).
  Bez łamania cudzych haseł i przechwytywania cudzego ruchu.
- Agenci AI używają sieci tylko z uprawnieniem `siec`
  (`ping`, `ping6`, `curl`, `wget`, `tls`, `tornet`,
  `ipv6`, Brave z adresem sieciowym); odmowy i połączenia
  trafiają do audytu (`agents log`, `security log`).

## SSH

Klient `ssh`, serwer `sshd`, `ssh-keygen`, `ssh-copy-id`
w `/bin`; konfiguracja `/etc/ssh/sshd_config`, klucze hosta
i użytkownika (`~/.ssh`) w RAM. Serwer domyślnie wyłączony,
start/stop wymaga sudo (agent tylko z uprawnieniem
`security`), lockdown blokuje start. Sesja loopback
end-to-end: `ssh armani@localhost [komenda]` — handshake,
fingerprint klucza hosta, auth hasłem konta (maks. 3 próby)
albo kluczem z `authorized_keys`, shell z uprawnieniami
konta (admin dalej wymaga sudo), audyt logowań w
`security log`. Hosty zewnętrzne: `Network is unreachable`
(stack TCP/IP jest, ale protokołu SSH na drucie jeszcze
nie ma). To nie jest OpenSSH na drucie:
transport loopback/serial, szyfrowanie transportu jest
zalążkiem, klucze znikają po reboot.

## Python i pip

Natywny Python jako język skryptowy systemu: interpreter
podzbioru Pythona wbudowany w kernel (kernel jest w C,
cały system nie jest zbudowany w Pythonie i README mówi
to wprost). `python` REPL, `python -c "kod"`,
`python plik.py` (JRK lub wbudowane przykłady). Składnia:
zmienne, `print`, `if/elif/else`, `while`, `for`,
`def/return`, listy, słowniki, importy. Biblioteki:
`math`, `random`, `time`, `os`, `sys`, `json`, `string`,
`hashlib`, `base64`, `sqlite3`, `urllib`, `socket`, `ssl`,
`xml`, `image` (na bibliotekach systemowych, sekcja niżej)
oraz moduł `armanios` do zarządzania systemem (te same
uprawnienia co shell/agent). Liczby zmiennoprzecinkowe
w stałym przecinku. Brak klas, wyjątków, generatorów
i większości stdlib — to nie jest CPython.

**python-pip** (`pip list|install [--upgrade]|uninstall|
show|search`): requests, numpy, pandas, flask, pygame,
pillow, matplotlib, beautifulsoup4, cryptography, pyserial.
Instalacja aktywuje moduł w RAM i zapisuje `.py` na JRK;
import w natywnym Pythonie działa. Moduły zastępcze dla
podzbioru Pythona, nie pełne biblioteki; lista także
w GUI Programy.

## Biblioteki systemowe i VirusTotal CLI

Brakujące potrzebne biblioteki są w kernelu jako rejestr
z realnymi minimalnymi implementacjami (`kernel/libs.c`,
API `lib_*` w `kernel/libs.h`) — żadna nie udaje pełnego
odpowiednika z Linuksa, zakres każdej pokazuje
`libs show <nazwa>`, `libs add|remove` dodaje/usuwa
biblioteki agentów (uprawnienie `biblioteki`, lockdown
blokuje, audyt), a `libs test [nazwa]` uruchamia testy
z wektorami znanymi (np. SHA-256/MD5 dla „abc", CRC32 dla
„123456789"). Komenda `libs list` pokazuje rejestr:

- **libc** 1.0 — string/stdlib/stdio-lite (`lib_strlen`,
  `strcpy`, `strstr`, `memcpy`, `atoi`, `itoa`,
  `lib_snprintf` tylko `%s %d %u %x %c %%`; bez malloc
  i plików stdio — pliki przez JRK);
- **libm** 1.0 — matematyka stałopozycyjna x1000 bez FPU
  (sqrt, sin, cos, pow całkowite; Python: `math`);
- **libcrypto** 1.0 — SHA-256, SHA-1, MD5, base64, hex
  (Python: `hashlib`, `base64`; komendy `sha256sum`,
  `md5sum` dla pliku JRK albo `-s tekst`; MD5/SHA-1 tylko
  do identyfikacji, szyfrowanie plików to ChaCha20,
  transport to libssl);
- **libz** 1.0 — CRC32 IEEE + kompresja RLE ArmaniOS
  (to **nie** jest zlib/DEFLATE, nie czyta `.gz`/`.zip`);
- **libjson** 1.0 — parser JSON z pełną walidacją, odczyt
  kluczy najwyższego poziomu i generator z escapowaniem
  (Python: `json`);
- **libxml** 1.0 — parser podstawowy: element główny,
  tekst tagu, liczenie tagów, walidacja zagnieżdżenia
  (Python: `xml`; bez atrybutów/DTD/namespace);
- **libsqlite** 1.0 — mała baza klucz-wartość w RAM
  z zapisem na JRK (`/mnt/jrk/libsqlite.db`, format
  `klucz=wartość`; Python: `sqlite3.set/get/delete/count/
  save/load`). To **nie** jest SQLite: jedna tabela
  (64 wiersze), bez JOIN, indeksów i transakcji;
- **libpng** / **libjpeg** 1.0 — rozpoznanie formatu
  i wymiary z nagłówków PNG (IHDR), JPEG (SOF), GIF, BMP
  (Python: `image.info('test.png')` → `PNG 320x200`;
  bez dekodowania pikseli);
- **libnet** 1.0 — HTTP GET i gniazda TCP na stacku
  TCP/IP (Python: `socket`, `urllib`; jedno połączenie
  TCP naraz, klient, bez serwera);
- **libssl** 1.0 — HTTPS GET na kliencie TLS 1.3
  (Python: `ssl`; certyfikat **niezweryfikowany** — brak
  magazynu CA, tylko GET bez nagłówków);
- **libtor** 1.0 — daemon Tor i tornet: lokalny SOCKS5
  127.0.0.1:9050, katalog przekaźników, obwód
  guard/middle/exit, .onion v3 (`tordaemon_connect`,
  `tornet_http_get`; komendy `tor`/`tornet`; ograniczenia
  komórek Tor i upstream jak wyżej);
- **libusb** 1.0 — wykrywanie kontrolera USB na
  sterownikach kernela (transfery mass-storage przez
  `pendrive`, bez ogólnych transferów bulk/control);
- **libaudio** 1.0 — karta AC97/HDA/PC speaker, głośność
  i wyciszenie (odtwarzanie tonów: `aplay`);
- **libavcodec** / **libavformat** 1.0 — kodeki i kontenery
  multimedialne: rejestr kodeków ze statusem każdego
  i rozpoznawanie kontenerów po nagłówku (komendy `codecs`,
  `vlc`, `gom`, `gimp`; szczegóły: sekcja „Multimedia:
  GIMP, VLC, GOM Audio i kodeki");
- **libgui** 1.0 — informacja o framebufferze i otwarcie
  pulpitu GUI (okna/ikony rysuje `desktop.c`, bez własnego
  toolkitu widgetów);
- **libagent** 1.0 — rozszerzenie bibliotek agentów:
  `armanios.libs()` listuje biblioteki systemowe,
  `armanios.libs('list')` i `armanios.vt('file ...')` idą
  przez uprawnienia per agent i audyt; zarządzanie
  agentami dalej tylko człowiek/root.

**VirusTotal CLI** (`vt`, alias `virustotal-cli`, programy
terminalowe bez ikony pulpitu): analiza próbki **lokalnie
i offline** — rozmiar, typ (PE/ELF/skrypt/obraz/PDF/ZIP/
tekst/binaria), SHA-256/SHA-1/MD5, CRC32, entropia,
sygnatury i podejrzane słowa kluczowe oraz heurystyka
0–100 z werdyktem. Komendy: `vt file <plik JRK>`,
`vt hash <md5|sha1|sha256>` (rozpoznaje hashe znane
lokalnie), `vt report` (ostatni raport z RAM),
`vt sample` (wbudowana nieszkodliwa próbka testowa
`probka-test.txt`, zapisywana na JRK po zamontowaniu;
z celowymi podejrzanymi słowami, to nie jest malware),
`vt status`. Klucz API ustawia tylko człowiek komendą
`vt apikey` — wpisywany bez echa, trzymany tylko w RAM,
nie logowany, znika po reboot. Próbki **nie są wysyłane**
bez wyraźnej zgody człowieka (`vt upload <plik>
POTWIERDZAM`); stack sieciowy ma tylko HTTP/HTTPS GET
bez nagłówka `x-apikey` i bez POST/multipart, więc
zapytanie i wysyłka do VirusTotal API są uczciwie
raportowane jako niedostępne zamiast udawane. Agenci AI
mogą analizować próbki tylko z uprawnieniem `security`
(przykładowy agent administrator analizuje próbkę
w `agents builtin administrator`, obserwator dostaje
odmowę) — odmowy i wykonania trafiają do audytu
(`agents log`); ustawianie klucza i upload są zawsze
tylko dla człowieka.

## Zadania, urządzenia i dyski

- **Menedżer zadań (procesów) GUI** (ikona Zadania,
  `taskmgr`): model kooperacyjny — zadania systemowe
  (kernel, shell, pulpit, monitor, agenci, getit, sieć,
  brave, snake) z PID, stanem running/sleeping/stopped
  i priorytetem, nie osobne wątki. W oknie wyraźna opcja
  **[ Kill proces ]** obok [ Przelacz ] i [ Uruchom ]:
  klik wiersza zaznacza proces (`taskmgr select
  <pid|nazwa>`, znacznik `>`), klik przycisku albo
  `taskmgr kill <pid|nazwa>` kończy zaznaczony/wskazany
  proces. Kill wymaga sudo, kernel i shell są krytyczne
  i nie da się ich zakończyć, zadanie systemowe wymaga
  potwierdzenia `taskmgr kill <nazwa> POTWIERDZAM`;
  każde zakończenie i odmowa trafiają do audytu.
  `ps` listuje zadania, `kill <pid|nazwa>` kończy,
  `taskmgr focus` przełącza na proces i wynosi okno
  aplikacji na wierzch, `taskmgr start` uruchamia ponownie.
- **Menedżer urządzeń GUI** (ikona Urządzenia, `devmgr`):
  urządzenia ze sterowników z klasą, wersją sterownika
  newest-wins, stanem i szczegółami;
  `sudo devmgr disable|enable <nazwa>` (krytyczne odmawiają),
  `sudo devmgr rescan` wykrywa sprzęt ponownie,
  `devmgr hardware` raportuje wykryty sprzęt.
- **Instalacja sterownika plikiem `.inf`** w menedżerze
  urządzeń: `devmgr example-inf` tworzy przykład,
  `sudo devmgr inf przyklad.inf` parsuje Provider/Class/
  DriverVer i HWID `PCI\VEN_xxxx&DEV_yyyy`, dopasowuje do
  wykrytego PCI i rejestruje sterownik newest-wins
  (MEDIA→sound, NET→ethernet, DISPLAY→gpu, USB→usb itd.).
  Wymaga sudo, audyt, agent wymaga uprawnienia `security`.
  To wpis w rejestrze RAM, nie ładowanie kodu Windows `.sys`.
- **Zarządzanie dyskami GUI w stylu Acronis Disk Director**
  (`disks`, aliasy `diskdirector`/`acronis`): lista dysków,
  graficzny pasek partycji z kolorami z prawdziwej tablicy
  MBR, tabela partycji, menu operacji Copy/Move/Resize/
  Change Label/Format/Delete/Split/Merge/Wipe/Check/
  Defragment/Explore/Properties i Advanced (Convert, Hide,
  Set Active), plan operacji oczekujących z zastosowaniem
  i cofaniem (`disks select|properties`,
  `sudo disks op ...`, `sudo disks apply`, `disks undo`).
  Realny jest format JRK na ramdysku; operacje na dysku
  live i celu to bezpieczny plan bez zapisu, dysk live
  jest chroniony. `testdisk` i `gparted` czytają prawdziwe
  sektory ATA PIO (MBR, GPT, ISO9660), tylko odczyt;
  format/usuwanie to symulacja z odmową.

## Instalator graficzny (live → dysk)

Ikona **Zainstaluj ArmaniOS** na pulpicie i podpowiedź
w menu HOOD. Kreator GUI jak w instalatorach Linux:
język polski/angielski i układ klawiatury (te same układy
`pl`/`pl-qwertz`/`en-us`/`en-gb` dla obu języków; komendy
`installer lang pl|en`, `installer keyboard <układ>`),
dysk docelowy z listy wykrytych (dysk live
odrzucany jako cel), partycjonowanie ESP 4 MiB (UEFI) +
HOOD/kernel (BIOS) + JRK jako domyślny FS, użytkownik
i hasło, **aktualizowanie getit podczas instalacji**
(domyślnie TAK), **instalacja sterowników 3rd party**
(AMD, Intel, NVIDIA, Broadcom, Marvell, Realtek,
Qualcomm/Atheros, MediaTek — oficjalne źródła producentów
wpisywane jako źródła getit), wykryty sprzęt i dobrane
sterowniki, podsumowanie, pasek postępu, zakończenie
z opcją reboot. Instalacja jest prawdziwa: zapis sektorów
ATA PIO na drugi dysk (master→slave), weryfikacja MBR
i magic JRK, po instalacji system bootuje z tego dysku
(BIOS HOOD + UEFI ESP). Start tylko `sudo installer run
INSTALUJ` (sudo + potwierdzenie słowem), agent AI nie
instaluje bez potwierdzenia człowieka, audyt. ARM/ARM64:
kreator tekstowy, instalacja raportuje brak dysku ATA.
Hasło instalatora nie jest jeszcze zapisywane do kont
zainstalowanego systemu.

**Pendrive USB**: `pendrive list|status` wykrywa kontroler
USB i cel mass-storage `/dev/sdb`, `pendrive mount|umount`
montuje go w `/mnt/usb` (widok RAM), a instalacja systemu
na pendrive działa przez instalator: `installer pendrive`
wybiera pendrive jako cel (krok w GUI instalatora),
`sudo pendrive install INSTALUJ` albo
`sudo installer run INSTALUJ` zapisuje system sektorami
ATA PIO z weryfikacją MBR/JRK. Instalacja wymaga sudo
i potwierdzenia słowem INSTALUJ, ostrzega o kasowaniu
całej zawartości pendrive'a i jest audytowana; agent AI
nie instaluje bez potwierdzenia człowieka. Uczciwie:
enumeracja urządzeń USB hosta nie jest jeszcze
zaimplementowana — w QEMU cel pendrive to drugi dysk ATA
`/dev/sdb`, raportowany wprost.

**Rufus (ArmaniRufus)** — program podobny do Rufusa do
tworzenia bootowalnego nośnika USB (ikona **Rufus** na
pulpicie, menu logo, okno GUI z polami jak w Rufusie,
screenshot `docs/rufus.png`; komendy `rufus`/`armanirufus`):
wybór obrazu (`rufus image armanios-live.iso` — wbudowany
ArmaniOS Live, albo plik JRK; `rufus sample` tworzy obraz
testowy), urządzenie docelowe pendrive `/dev/sdb`
(`rufus device /dev/sdb`; dysk live `/dev/sda` odrzucany),
schemat partycji **MBR albo GPT** (`rufus scheme mbr|gpt`),
system docelowy **BIOS, UEFI albo BIOS+UEFI**
(`rufus firmware bios|uefi|bios+uefi`; GPT wymaga UEFI,
jak w Rufusie), tryb zapisu DD/ISO (`rufus mode dd|iso`),
system plików FAT32/NTFS/exFAT (`rufus fs ...`; partycja
ESP zawsze FAT — wymóg UEFI), etykieta woluminu
(`rufus label <nazwa>`, zapisywana do BPB partycji ESP),
rozmiar klastra, szybkie formatowanie i sprawdzanie
błędnych bloków (`rufus cluster/quick/badblocks`).
Zapis jest prawdziwy: sektory obrazu kopiowane ATA PIO na
pendrive, dla GPT budowana jest prawdziwa tablica GPT
(protective MBR, nagłówek EFI PART z CRC32, wpisy partycji
ESP i danych, kopia zapasowa na końcu dysku), dla MBR
flaga boot i sygnatura 55AA, a po zapisie weryfikacja
odczytu zwrotnego CRC32 źródło–cel (`rufus verify`).
Start tylko `sudo rufus write ZAPISZ` (sudo + potwierdzenie
słowem, ostrzeżenie o kasowaniu całej zawartości
pendrive'a, audyt); agent AI nie zapisuje nośnika bez
człowieka. Zweryfikowane w QEMU: zapis GPT/UEFI i boot
nośnika przez OVMF, zapis MBR BIOS+UEFI i boot przez BIOS.
Uczciwie: w QEMU cel to drugi dysk ATA `/dev/sdb`
(enumeracja USB hosta niezaimplementowana), obce obrazy
ISO9660 nie są rozpakowywane (tryb ISO kopiuje obraz live
z tablicą partycji, DD zapisuje surowo), a na ARM/ARM64
zapis dysku jest niedostępny i raportowany wprost.

## Sprzęt i sterowniki

Cały sprzęt jest **wykrywany podczas ładowania systemu
live i podczas instalacji**, a sterowniki dobierane
automatycznie newest-wins (raport `hardware`/`sprzet`/`lshw`,
krok sprzętu w instalatorze, `sudo devmgr rescan`).
Rejestr sterowników: `lsmod`, `lscpu`, `lspci`, `lsusb`,
`dmesg`, `date` (RTC), `uptime`. Rejestracja nowszej wersji
zastępuje starą, starsza/równa jest odrzucana jako duplikat.

- **Dźwięk**: AC97 (prawdziwe PCM-out DMA 48 kHz, ton
  440 Hz, mikser), Intel HDA (wykrywanie, ton przez
  PC speaker), virtio-sound na ARM, PC speaker (PIT).
  Komendy bez ikon: `sound status|test|volume|mute|unmute`,
  `alsamixer`, `aplay`, `speaker-test`. **Ikona sterowania
  dźwiękiem w pasku** obok połączenia internetowego oraz
  daty i godziny; klik albo `mikser` otwiera okno miksera.
- **Dźwięk startowy — głos Armaniego**: przy uruchamianiu
  systemu odtwarza się notatka głosowa Armaniego (48 s,
  domyślnie włączona, przez AC97 DMA w tle — boot i shell
  nie blokują się). Sterowanie:
  `startup-sound on|off|play|stop|status` (bez ikony
  pulpitu, `-help`/`man` jak każdy program); wycisza też
  `sound mute`. Asset jest **prywatny**: wygenerowany
  `private/startup_voice.h` (IMA ADPCM mono 22050 Hz,
  dekodowany i resamplowany do 48 kHz stereo w kernelu)
  leży w katalogu `private/` objętym `.gitignore`, więc
  **nie trafia do publicznego repo**; regeneracja z pliku
  audio: `python3 tools/make_startup_voice.py <plik>`
  (wymaga ffmpeg). Bez assetu system buduje się normalnie
  i raportuje jego brak. Uwaga: obrazy live/ISO zbudowane
  z prywatnym assetem zawierają głos — nie publikować ich
  jako release bez decyzji Armaniego. Na ARM/ARM64 brak
  AC97, więc dźwięk startowy uczciwie nie gra.
- **Sprzęt sprzed 30 lat**: most ISA, COM1/LPT1, PS/2,
  ATA/IDE, RTC CMOS, VGA/SVGA, kontroler floppy FDC,
  Sound Blaster 16 ISA (reset DSP + wersja), NE2000
  PCI/ISA — wykrywanie i rejestr sterownika.
- **Aktualne nowinki**: NVMe, xHCI USB 3.x (obok UHCI/OHCI
  i EHCI), Wi-Fi 6/6E/7 i Bluetooth 4/5.x (znane ID po
  generacji), GPU Intel/AMD/NVIDIA, Thunderbolt/USB4,
  TPM 2.0, UEFI Secure Boot (stan uczciwie raportowany),
  virtio na ARM/ARM64. Kolejki NVMe, stacki 802.11/HCI,
  tunelowanie Thunderbolt i komendy TPM nie są jeszcze
  zaimplementowane — wykrywanie jest prawdziwe.
- **Bluetooth/WLAN/Ethernet**: wykrywanie PCI po klasach
  i vendor ID (Intel/Broadcom/Qualcomm-Atheros/Realtek/
  Marvell/MediaTek/Ralink), komendy `bluetoothctl`, `iw`,
  `iwconfig`, `ifconfig`; w QEMU zwykle brak adapterów
  i system mówi to wprost.
- GPU: framebuffer Bochs VBE bez akceleracji; USB:
  kontroler i status portów bez pełnej enumeracji
  deskryptorów; dyski ATA/virtio-blk z odczytem sektorów
  (ATA także zapis dla instalatora).

## Aplikacje i programy

- **Brave** — przeglądarka GUI jak prawdziwy Brave: pasek
  zakładek (Welcome to Brave), pasek adresu z Shields,
  Rewards, VPN i menu, strona startowa z gradientem, głową
  lwa i „Privacy. By Default.”, transport HTTP/HTTPS/Tor
  w oknie. Strony lokalne (`brave://welcome`,
  `about:armanios`, `file:///etc/os-release`) oraz
  prawdziwe pobieranie `http://` i `https://` (TLS 1.3,
  certyfikat niezweryfikowany — brak CA, okno mówi to
  wprost); adresy `.onion` i transport tor idą przez
  bibliotekę tornet (SOCKS5 do demona Tor). Treść strony
  pokazuje się jako tekst (bez silnika HTML/JS).
  Zrzut: `docs/brave-https.png`.
- **Atom** — edytor/terminal GUI jak na zdjęciu: drzewo
  plików po lewej, zakładki edytora, menu kontekstowe
  z Open Terminal Here, panel terminala armash na dole.
- **nano i msedit** — edytory tekstu (styl GNU nano
  i Microsoft Edit): numery linii, zapis Ctrl+O/Ctrl+S,
  wyjście Ctrl+X/Ctrl+Q, wyszukiwanie, zapis na JRK;
  pliki wirtualne tylko do odczytu. Ikony na pulpicie.
- **Midnight Commander** (`mc` dwa panele w terminalu,
  `mc gui` okno GUI, `mc cp|mv|rm|view` na JRK) i
  **menedżer archiwów** (`archiwum create|list|extract`,
  format JRKAR1 w JRK/RAM, alias `tar`, `archiwum gui`).
- **Snake** — grywalna plansza tekstowa 24×14, WASD/
  strzałki, `q` wyjście, wynik i koniec gry; turowa,
  bo serial jest blokujący. Agent AI nie uruchomi gry.
- **Szachy** — terminal + GUI, człowiek vs agent, agent vs
  agent i turniej, PGN oraz samonauka wag agentów
  (szczegóły: sekcja „Szachy i samonauka agentów").
- Narzędzia znane z Linuksa: `testdisk`, `gparted`,
  `nmap`, `ifconfig`, `iwconfig`, `hashcat`, `john`,
  `aircrack-ng`, `ettercap`, `wifite`, `mc`, `nano`,
  `busybox`, `ssh`, `adb`, `macchanger`, `usb-modeswitch`
  — w zakresach opisanych wyżej, z uczciwymi ograniczeniami.

## Pomoc: -help i man

Każdy program obsługuje `<program> -help`, `--help`
i `help` (opis, składnia, opcje, przykład) oraz
`man <program>` — pełną stronę manuala z
`/usr/share/man/man1/<program>.1` (`man` bez argumentu
listuje strony, `help <program>` daje krótką pomoc).
Pomoc działa także dla komend admin (`halt -help` nie
zatrzymuje systemu) i dla agentów z uprawnieniem odczyt.
Aktualnie 198 programów w `/bin` i 207 stron man;
pokrycie sprawdza `python3 tools/check_help.py`.

## Struktura repozytorium

```text
arch/       boot i warstwa architektury (x86_64, arm, arm64)
boot/       HOOD: stage1/stage2 BIOS, BOOTX64.EFI UEFI
kernel/     kernel ROBIN w C: pulpit, armash, getit, JRK,
            agenci, bezpieczeństwo, sterowniki, programy
tools/      make_images.py (obrazy live), check_help.py,
            make_font.py
docs/       screenshoty pulpitu i aplikacji
Makefile    budowanie kernela i obrazów, uruchamianie QEMU
AGENTS.md   zasady projektu (m.in. -help/man, CHANGELOG,
            README od nowa jako całość)
CHANGELOG.md wszystkie zmiany w repo od początku,
            wpis po każdym commicie
```

## Czego NIE ma (uczciwie)

- **Sieć jest minimalna**: stack synchroniczny (polling,
  jedno połączenie TCP naraz, bez serwera TCP), TCP/HTTP/
  TLS/Tor po IPv4, IPv6 bez TCP/DHCPv6; TLS 1.3 tylko
  ChaCha20-Poly1305 + X25519 i **bez weryfikacji
  certyfikatów** (brak magazynu CA, entropia z czasu/MAC);
  daemon Tor jest w systemie (lokalny SOCKS5, katalog,
  wybór obwodu), ale kernel nie implementuje komórek Tor
  (ntor/CREATE2), więc prawdziwy obwód wymaga transportu
  upstream SOCKS5; bez niego CONNECT jest odrzucane. Prawdziwe API dostawców agentów,
  logowanie aplikacji AI i Proton Mail (SRP/API/OpenPGP,
  E2E poczty), RDP/VNC, SSH na drucie
  i pobieranie pakietów getit z sieci nadal nie są
  podłączone i mówią to wprost; adresacja i cache
  ARP/NDP żyją w RAM.
- **Stan w RAM**: konta, hasła, pakiety, agenci, audyt,
  pliki JRK i ustawienia znikają po reboot wersji live.
- **Model zadań kooperacyjny**: brak schedulera i prawdziwych
  wątków/procesów; kill/focus działają na modelu zadań
  i oknach aplikacji. Brak filesystemu dyskowego poza JRK
  i instalatorem; obce FS tylko wykrywanie.
- **Podzbiory zamiast pełnych odpowiedników**: Python to
  nie CPython, SSH to nie OpenSSH na drucie, Win32/DOS to
  nie Wine/DOSBox, .deb tylko nieskompresowany, pip to
  moduły zastępcze. Każdy taki program mówi to wprost.
- **Multimedia bez dekoderów kompresji**: GIMP maluje
  i eksportuje PPM/BMP naprawdę, ale bez XCF; VLC i GOM
  Audio rozpoznają kontenery/kodeki i prowadzą oś czasu,
  lecz nie dekodują H.264/H.265/VP9/AV1 ani MP3/FLAC/
  Vorbis/Opus/AAC (status każdego kodeka: `codecs list`).
- **Biblioteki są minimalne, VirusTotal offline**:
  libsqlite to baza klucz-wartość (nie SQLite), libz to
  RLE+CRC32 (nie DEFLATE), libpng/libjpeg czytają tylko
  nagłówki, a `vt` analizuje lokalnie — zapytanie/wysyłka
  do VirusTotal API wymagałaby POST i nagłówka `x-apikey`,
  których stack jeszcze nie ma, więc próbki nie wychodzą
  z maszyny.
- **Samonauka agentów jest prosta**: wagi TD aktualizowane
  po partiach szachów, bez sieci neuronowej i bez uczenia
  poza szachami; silnik to minimax alfa-beta głębokości 2–3.
- **Testowane tylko w QEMU** (x86_64 BIOS/UEFI live, ARM
  i ARM64 virt), nie na prawdziwym sprzęcie/USB. ARM/ARM64:
  pulpit tekstowy, brak PS/2, ATA i framebuffera.
