# ArmaniOS — kernel ROBIN

ArmaniOS to system operacyjny budowany od zera: jeden kernel
bare-metal w C o nazwie **ROBIN** (aktualna wersja: **3.4**),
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
- **uczciwie o ograniczeniach** — czego nie ma (np. stacku
  TCP/IP), system mówi wprost, zamiast udawać;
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
ROBIN 3.4). Po uruchomieniu z ISO system działa w wersji live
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

`uname -a` pokazuje kernel: `ROBIN 3.4 ArmaniOS x86_64`;
`uname -s` samą nazwę (`ROBIN`), `-r` wersję, `-m`
architekturę. Nazwa kernela jest też w `/proc/version`
i `/etc/os-release` (`KERNEL="ROBIN 3.4"`).

## Pulpit i aplikacje GUI

Pulpit w stylu LXDE/Openbox, rysowany przez kernel
(framebuffer Bochs VBE 1024×768×32 na x86_64, tekstowo
ANSI na serialu i ARM/ARM64). Ikony w stylu Android AOSP
Material. Na pulpicie są **tylko ikony aplikacji** —
programy są schowane w drzewie folderów (`/bin`, `/usr/bin`).

Aplikacje pulpitu: Terminal, Zarządzanie dyskami,
Zarządzanie siecią, Agenci AI, Bezpieczeństwo, Pliki,
Snake, Brave, Zadania, Urządzenia, Zainstaluj ArmaniOS,
Midnight Commander, Archiwa, Atom, Programy, nano, msedit,
Remmina, PuTTY oraz mikser dźwięku (ikona w pasku).

- **Monitor zasobów po prawej stronie pulpitu** (domyślnie):
  CPU, architektura i kernel ROBIN, RAM kernela, uptime,
  komendy sesji, sterowniki, sieć, aktywne zadania.
- **Pasek zadań na dole, samoukrywający** (`taskbar
  show|hide|auto on|auto off`): po lewej logo zamiast START,
  dalej **tylko aktualnie uruchomione programy**
  (aktywny wyróżniony, zminimalizowany `:min`, zasłonięty
  innym oknem `:zasloniete`), po prawej ikona dźwięku,
  `[Siec: UP]`, data i godzina z RTC.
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
  systemowe kernela (145 programów), `/usr/bin` komendy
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
usuwa. Bez stacku TCP/IP pobieranie z sieci jest
niedostępne: źródła i pakiety są indeksem w kernelu,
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
  bez stacku TCP/IP prawdziwe API to uczciwy stub),
  **administrator** (agent-admin, pełne uprawnienia poza
  zarządzaniem agentami), **obserwator** (tylko odczyt
  statusu i logów), **instalacyjny** (pomaga w instalatorze,
  instalacja zawsze wymaga potwierdzenia człowieka).
  Do tego **network** (interfejs zarezerwowany, bez sieci
  nie da się włączyć) i **script** (skrypty w RAM). Każdy
  wbudowany działa przez swoje uprawnienia i audyt.
- **Dostawcy do wyboru** (`agents providers`): OpenAI,
  Anthropic Claude, Google Gemini, Meta AI, xAI Grok,
  Mistral, DeepSeek, Qwen, Ollama lokalny, LM Studio,
  własny endpoint. `sudo agents provider <nazwa> [model]`,
  `sudo agents apikey <dostawca>` (klucz tylko w RAM, bez
  echa, nie logowany), `agents ask`. Bez stacku TCP/IP
  prawdziwe wywołanie API jest niedostępne i mówi to wprost.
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
  <odczyt|getit|siec|dyski|power|security> on|off`).
  Uprawnienie `agenci` (zarządzanie agentami) jest na stałe
  zablokowane dla agentów. Komenda spoza uprawnień to
  `@agent-denied` z audytem; przyznane uprawnienie działa
  jak sudo dla tej jednej komendy. Agent-admin działa jak
  sudo, obserwator/operator nie mają praw root. `su`,
  `sudo`, `passwd`, klient ssh i instalator są tylko dla
  człowieka. Limit: maks. 8 komend `@agent` z rzędu bez
  komendy człowieka; walidacja odrzuca metaznaki.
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

## Sieć i narzędzia sieciowe

Karta sieciowa jest wykrywana i MAC odczytywany naprawdę
(e1000 na x86_64, virtio-net na ARM), ale **stacku TCP/IP
nie ma** — narzędzia mówią to wprost: brak IP, DHCP, DNS,
TX/RX i routingu. Aplikacja GUI zarządzania połączeniem
(ikona Sieć) pokazuje kartę, link, transport i NTP.

- `ifconfig` (lo + eth0, MAC, link), `iwconfig`/`iw`
  (uczciwie brak Wi-Fi w QEMU), `bluetoothctl`,
  `net status|list|up|down|dhcp` (alias `nmcli`, DHCP stub),
  `nmap <cel>` (skan usług lokalnych zamiast udawania
  skanu sieci);
- **transport HTTP/HTTPS/Tor**: `net transport
  http|https|tor|status`, domyślnie HTTPS, zmiana wymaga
  sudo; Tor to tryb prywatny z raportem obwodu
  guard/middle/exit (nieustanowiony bez stacku). Używa go
  Brave i aplikacja Sieć;
- **NTP: serwer UMK w Toruniu** — `ntp.zegar.umk.pl`
  (zegar.umk.pl), Uniwersytet Mikołaja Kopernika, stratum 1,
  Polski Optyczny Zegar Atomowy. `net ntp`, `ntp
  status|sync`, `date` pokazuje czas RTC i źródło NTP;
  synchronizacja niedostępna bez UDP/IP;
- **Remmina GUI** (zdalny pulpit RDP/VNC/SSH/SPICE, lista
  połączeń, ikona na pulpicie) i **PuTTY** (sesje
  SSH/telnet/serial, ikona na pulpicie): SSH działa przez
  transport loopback kernela, RDP/VNC/telnet uczciwie
  niedostępne bez stacku TCP/IP;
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
(brak stacku TCP/IP). To nie jest OpenSSH na drucie:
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
`math`, `random`, `time`, `os`, `sys`, `json`, `string`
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
język, dysk docelowy z listy wykrytych (dysk live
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
  `file:///etc/os-release`), https uczciwie brak sieci.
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
Aktualnie 145 programów w `/bin` i 154 strony man;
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
AGENTS.md   zasady projektu (m.in. -help/man dla programów)
```

## Czego NIE ma (uczciwie)

- **Brak stacku TCP/IP**: brak IP/DHCP/DNS/TX/RX, więc
  internet, prawdziwe API dostawców agentów, RDP/VNC,
  pobieranie pakietów i synchronizacja NTP są niedostępne;
  konfiguracje i źródła są prawdziwe, połączenia nieudawane.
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
- **Testowane tylko w QEMU** (x86_64 BIOS/UEFI live, ARM
  i ARM64 virt), nie na prawdziwym sprzęcie/USB. ARM/ARM64:
  pulpit tekstowy, brak PS/2, ATA i framebuffera.
