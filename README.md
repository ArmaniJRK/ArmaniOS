# ArmaniOS — kernel ROBIN 5.9

ArmaniOS to system operacyjny budowany od zera, określany przez
Armaniego funkcja po funkcji. Jeden kernel bare-metal w C o nazwie
**ROBIN** (aktualna wersja **5.9**) obsługuje pulpit graficzny,
shell **armash**, menedżer pakietów **getit** (alias `apt=getit`),
własny system plików **JRK**, agentów AI jako administratorów,
sieć TCP/IP z HTTPS, IPv6 i Torem oraz zestaw aplikacji GUI
i narzędzi znanych z Linuksa i Windows. System działa w wersji
live z RAM i da się zainstalować graficznym instalatorem na dysk
albo pendrive; po instalacji konta, hasła, ustawienia i agenci
są trwałe na partycji JRK dysku i wracają po reboot.

![Pulpit ArmaniOS](docs/pulpit.png)

## Zasady projektu

- **Jeden kernel ROBIN, aktualizowany w miejscu.** Wersja rośnie
  o 0.1 na etap; nigdy nie ma dwóch kerneli naraz.
- **Newest-wins, bez dublowania.** Jedno urządzenie ma jeden
  aktywny sterownik, pakiet jedną wersję; starsza lub równa
  wersja jest odrzucana jako duplikat.
- **Każdy program ma `-help` i stronę `man`.** Zasada w
  `AGENTS.md`; pilnuje jej `tools/check_help.py`
  (obecnie 214 programów w `/bin`, 223 strony man).
- **GUI odpowiada realnym komendom**, nie makietom.
- **Ikony pulpitu tylko dla aplikacji GUI.** Narzędzia terminalowe
  (usb-modeswitch, macchanger, adb, VirusTotal CLI) nie mają ikon.
- **Kontrola i zgoda.** Zarządzanie agentami, instalacja systemu,
  zapis nośnika USB i wysyłka na zewnątrz wymagają człowieka;
  agenci działają przez role, uprawnienia i audyt.
- **Uczciwie o ograniczeniach** — czego nie ma, system mówi wprost.
- **`CHANGELOG.md` po każdym commicie** — wpis na górze pliku
  dla każdego commita, od początku repo.
- **`README.md` zawsze od nowa jako całość** — tematycznie,
  bez dopisywania sekcji co commit.
- Testy w QEMU na trzech architekturach przed commitem
  (`make test-qemu`); commity lokalne, push wykonuje Armani
  z Termuxa.

## Architektury, budowanie i uruchamianie

| Architektura | Maszyna QEMU | Uwagi |
|---|---|---|
| x86_64 | Multiboot / HOOD BIOS / HOOD UEFI | framebuffer 1024×768, PS/2, ATA, PCI |
| ARM (32-bit) | `virt`, Cortex-A15, PL011 | pulpit tekstowy, virtio |
| ARM64 | `virt`, Cortex-A57, PL011 | pulpit tekstowy, virtio |

Budowanie (clang + ld.lld; na Debianie/Ubuntu m.in.
`clang lld llvm make python3 gcc libc6-dev` — gcc jest wymagany,
bo clang woła go jako linker):

```sh
make            # kernel x86_64 + ARM + ARM64
make images     # obrazy live: armanios-live.img i .iso (mtools, xorriso)
make test-qemu  # boot w QEMU x86_64/ARM/ARM64 + uname -m (timeout 30 s/arch)
python3 tools/check_help.py   # każdy program ma -help i man
```

Uruchamianie w QEMU (wyjście z konsoli szeregowej: Ctrl+A, x):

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
(partycja ESP), ISO obsługuje El Torito BIOS + UEFI. Instalator
działa więc także w maszynach wirtualnych przez BIOS i UEFI
(przetestowane w QEMU SeaBIOS i OVMF). Wersja live działa z RAM:
konta, pakiety, pliki JRK i ustawienia znikają po reboot,
dopóki system nie zostanie zainstalowany na dysk. Po instalacji
JRK jest partycją dysku (write-through), a konfiguracja
(konta z hashami haseł, język, klawiatura, strefa czasowa,
tapeta, dźwięk, agenci i dostawca AI) zapisuje się w
`/mnt/jrk/system.cfg` i `/mnt/jrk/agenci.cfg` i jest wczytywana
przy boot; klucze API agentów nigdy nie trafiają na dysk.

## Dystrybucja i repozytorium

Dystrybucją jest bootowalne ISO live z instalatorem
(`make images` buduje `armanios-live.iso`; wydania nazywane są
`ArmaniOS_ROBIN_v<wersja>.iso`, z sumą SHA256 podawaną razem
z plikiem). Obrazy dysków/ISO są artefaktami wydania i nie
trafiają do historii git (`.gitignore`: `build/`, `*.img`,
`*.iso`, `*.elf`, `*.bin`, `*.o`, `private/`).

**Prywatny głos startowy:** lokalny build może zawierać głos
Armaniego odtwarzany przy starcie (asset `private/startup_voice.h`,
poza repo). Obrazy zbudowane z tym assetem zawierają głos —
**na publiczny release idzie czyste ISO bez głosu**, zbudowane
z samego kodu z repo. Kod w repo jest bezpieczny do push:
`private/` i obrazy ignoruje git.

CI GitLaba (`.gitlab-ci.yml`) buduje kernel na trzy architektury,
uruchamia `check_help` i `make test-qemu` w obrazie
`debian:bookworm-slim` z pakietami `clang lld llvm make python3
gcc libc6-dev qemu-system-x86 qemu-system-arm`.
Starszy clang z Debiana emituje dla ARM32 wywołania runtime
`__aeabi_*` (dzielenie 64-bit, kopiowanie pamięci); kernel ma
własne implementacje w `arch/arm/aeabi.c`, linkowane tylko
w build ARM32, więc nie trzeba compiler-rt ani libgcc.
`__aeabi_*divmod` to funkcje RTABI zwracające iloraz i resztę
w rejestrach (nie strukturę przez ukryty wskaźnik sret, jak
zwykła funkcja C) — implementacja to rdzenie dzielenia w C
plus naked wrappery asemblerowe; wersja ze strukturą wieszała
ARM przy boot w CI (zapis pod adres równy dzielnej), choć
lokalnie nowszy clang rozwijał dzielenie inline i boot działał.
`tools/test_qemu.py` bootuje architektury sekwencyjnie, czeka
na prompt armash i dopiero wtedy wysyła `uname -m`; przy
timeout wypisuje ostatnie linie seriala.

## Start systemu: HOOD, logo i głos

**HOOD** to program startowy w stylu GRUB (BIOS i UEFI): menu
ArmaniOS Live / informacje o dyskach / wyłączenie, strzałki
i cyfry + Enter, `e` edytuje argumenty, timeout 5 s startuje
Live. W shellu: `hood`, `hood list`, `hood entries`.

Ekran ładowania pokazuje **logo ArmaniOS** (biały gotycki
monogram w kolczastej tarczy na czarnym tle, identyczny
z grafiką Armaniego, bitmapa 1-bit rysowana przez kernel;
statyczne), nazwę kernela i pasek postępu. Ponownie: `logo`.
To samo logo jest na pasku zadań **zamiast przycisku START** —
klik albo `menu`/`start` otwiera menu aplikacji.

Przy starcie odtwarza się **dźwięk startowy — głos Armaniego**
(cała notatka, w tle, bez blokowania boot i shella; domyślnie
włączony): `startup-sound on|off|play|stop|status`; `sound mute`
też wycisza. Asset prywatny (patrz wyżej); bez niego system
buduje się normalnie i raportuje brak. Regeneracja:
`python3 tools/make_startup_voice.py <plik-audio>`.

`uname -a` pokazuje `ROBIN 5.9 ArmaniOS x86_64`; nazwa kernela
jest też w `/proc/version` i `/etc/os-release`
(`KERNEL="ROBIN 5.9"`).

## Pulpit i aplikacje GUI

Pulpit w stylu LXDE/Openbox, rysowany przez kernel (framebuffer
Bochs VBE 1024×768×32 na x86_64, tekstowo ANSI na serialu
i ARM/ARM64), ikony w stylu AOSP Material. Na pulpicie **tylko
ikony aplikacji**; programy są schowane w `/bin` i `/usr/bin`.

Aplikacje: Terminal, Dyski (Disk Director), Sieć, Agenci AI,
Bezpieczeństwo, Pliki, Snake, Szachy, Brave, Zadania, Urządzenia,
Zainstaluj ArmaniOS, Midnight Commander, Archiwa, Atom, Programy,
nano, msedit, Zegar, Ustawienia, Remmina, PuTTY, Gemini, Grok,
Muse, ChatGPT, Proton Mail, GIMP, VLC, GOM Audio, Rufus oraz
mikser dźwięku (ikona w pasku).

- **Tapeta pulpitu:** biały węgorz z zielonymi oczami na
  ciemnozielonym tle, domyślnie włączona; bitmapa 256×192 RGB565
  (`kernel/wallpaper_bitmap.h`, generowana
  `tools/make_wallpaper.py`) skalowana bilinearowo do 1024×768,
  kadr przesunięty tak, by głowa była widoczna pod terminalem.
  Komendy `wallpaper status|set|off` (alias `tapeta`); `off`
  wraca do jednolitego tła; po instalacji wybór jest trwały. Na ARM/ARM64 pulpit tekstowy,
  komendy działają, tapeta rysowana na framebufferze x86_64.
- **Autorozmieszczanie ikon:** 31 ikon z rejestru kernela
  w siatce slotów (kolumna 1: 14 co 48 px, kolumna 2: 11 co 56 px,
  kolumna 3/dół: 6; bez wchodzenia pod terminal/monitor/pasek).
  Komendy `desktop icons arrange [on|off]`,
  `desktop icons sort nazwa|kategoria|domyslna`,
  `desktop icons status|list|save|load|reset`,
  `desktop icons move <aplikacja> <x> <y>`. **Menu pulpitu**
  (klik pustego miejsca albo `desktop menu`): Autorozmieść /
  Sortuj wg nazwy / Sortuj wg kategorii / Zapisz układ / Resetuj
  układ. Zapis: `/mnt/jrk/desktop-icons.txt` przy zamontowanym
  JRK, inaczej migawka RAM.
- **Monitor zasobów po prawej** (domyślnie): CPU, architektura
  i kernel, RAM, uptime, sterowniki, sieć, aktywne zadania.
  Lista agentów jest w aplikacji Agenci AI, nie w monitorze.
- **Pasek zadań na dole, samoukrywający** (`taskbar
  show|hide|auto on|auto off`): po lewej logo zamiast START,
  dalej **tylko uruchomione programy** (aktywny wyróżniony,
  zminimalizowany `:min`, zasłonięty `:zasloniete`), po prawej
  w kolejności: ikona głośnika i `[Dzwiek: ..%]`, **ikona
  aktywnego łącza internetowego**, etykieta `[LAN]` / `[Wi-Fi]` /
  `[Modem USB]`, układ klawiatury `[PL]` / `[EN-US]`, data
  i godzina. Ikona łącza stoi między `[Dzwiek]` a nazwą
  połączenia i zmienia się zależnie od działającego połączenia
  (wtyczka Ethernet LAN, łuki fal Wi-Fi, modem USB); klik ikony
  albo etykiety otwiera GUI Sieć, głośnika — mikser, daty —
  Zegar, układu — Ustawienia.
- **Okna:** minimalizuj/maksymalizuj/zamknij po prawej paska
  tytułu, `window close|minimize|maximize|restore|list`, mysz PS/2.
- **Klawiatura i mysz PS/2** (x86_64): shell z klawiatury,
  kursor, klik ikon i okien. Status: `input status`.
  ARM/ARM64: serial.
- **Wspólne kontrolki GUI wszystkich programów (5.7):** jak
  panel Agentów z 5.6, każde okno programu GUI ma na dole
  pasek kontrolek: **pole wyboru jako rozwijane menu
  (dropdown)** z opcjami i checkboxami `[x]`/`[ ]` oraz
  **przyciski `+`/`-`** (dodaj/usuń, włącz/wyłącz, następny/
  poprzedni — zależnie od programu). Przykłady pól: Sieć —
  łącze auto/lan/wifi/usb/off i `+ Wlacz`/`- Wylacz`; Brave —
  strona home/welcome/newtab/settings/bookmarks/history/
  downloads/rewards/shields/vpn i `+ Karta`/`- Karta`; Programy — pakiet
  i `+ Instaluj`/`- Usun` (getit); Remmina/PuTTY — protokół
  i `+ Polaczenie`/`+ Sesja` z usuwaniem; Dźwięk — głośność %;
  Zegar — strefa czasowa; Ustawienia — język/klawiatura;
  Rufus — schemat/system plików; Dyski — dysk i partycja +/-;
  GIMP — kolor, VLC — tempo, GOM — equalizer, Proton Mail —
  folder, Szachy — tryb, edytory/Pliki/MC/Archiwa — plik/folder
  z tworzeniem i usuwaniem. Wybór i przyciski wykonują
  **prawdziwe komendy programu** (mutacje przez sudo tam, gdzie
  program tego wymaga; bramki uprawnień i audyt bez zmian).
  Klik myszą: pole otwiera/zamyka menu, opcja wybiera, klik
  poza menu zamyka, przyciski `+`/`-` działają jak komendy.
  Komendy odpowiedniki: `gui dropdown|choose <wartosc>|plus|
  minus|status` dla aktywnego okna, `gui <aplikacja> ...`
  albo `<aplikacja> gui ...` dla dowolnego programu (np.
  `brave gui dropdown`, `net gui choose wifi`); panel
  tekstowy na serialu/ARM pokazuje te same pola i menu.
  Agenci AI zachowują własny, bogatszy panel z 5.6
  (filtr/uprawnienia/rodzaj/rola). Zrzuty: `docs/brave-gui.png`,
  `docs/programy-gui.png`, `docs/net-gui.png`,
  `docs/ustawienia-gui.png`.

## Shell armash, użytkownicy i programy

**armash** (`/bin/armash`), domyślny shell na wzór bash: prompt
`armani@armanios:~$`, zmienne i `export`/`env`, aliasy (w tym
`apt=getit`), historia ze strzałkami, potoki, przekierowania do
JRK, `;`/`&&`/`||`, skrypty `.sh` jako programy (`$0`–`$9`,
shebang `#!/bin/armash` albo `/bin/sh`, `chmod +x|-x`).

`PATH=/bin:/usr/bin`; `ls`, `which`, wywołanie pełną ścieżką.
Konta dynamiczne (do 8): domyślnie `root` (uid 0) i `armani`
(uid 1000); shell startuje jako armani albo jako konto
instalatora po instalacji. Hasła domyślne live `armani`/`root`;
instalator ustawia prawdziwe hasło konta (hash na JRK), zmiana
`passwd`, nowe konta `sudo useradd <nazwa> [haslo] [sudo]`,
usuwanie `sudo userdel <nazwa>` — po instalacji wszystko trwałe,
w live tylko RAM. `/etc/passwd` i `/etc/sudoers` generowane
z bieżących kont. `su`, `sudo`, `sudo -l`; komendy
administracyjne wymagają root/sudo, su/sudo i odmowy trafiają
do audytu.
BusyBox: `ls cat echo cp mv rm mkdir ps kill grep sed awk sh`.

Każdy program: `-help`/`--help`/`help`, `help <program>`,
`man <program>` (`/usr/share/man/man1`); pomoc działa bez sudo
i dla agentów z uprawnieniem odczytu.

## Drzewo folderów i systemy plików

Wirtualne drzewo w RAM: `/`, `/bin`, `/usr/bin`,
`/usr/share/applications`, `/usr/share/man/man1`, `/etc`,
`/home/armani`, `/root` (tylko root/sudo), `/var/log`, `/proc`,
`/dev`, `/opt`; `ls`, `cd`, `pwd`, `tree`, `cat`. Pliki wirtualne
m.in. `/etc/os-release`, `/etc/passwd`, `/etc/sudoers`,
`/etc/ntp.conf`, `/etc/locale.conf`, `/etc/vconsole.conf`,
`/etc/localtime`, `/proc/cpuinfo`, `/proc/meminfo`,
`/proc/uptime`, `/proc/version`, `/var/log/audit.log`.

Wykrywanie FS po sygnaturach: FAT12/16/32, exFAT, NTFS,
ext2/3/4, ISO9660, UDF, HFS+, APFS, btrfs, XFS, F2FS, squashfs,
JRK, ramfs/tmpfs (`blkid`, `fs list|detect`). Obce FS: wykrywanie
i metadane, bez odczytu/zapisu plików.

**JRK**, domyślny FS ArmaniOS (DOS + Unix): bloki 512 B,
superblok `JRK1`, bitmapa, 64 inody, tryb Unix/uid/gid/mtime,
atrybuty DOS, długie nazwy + aliasy 8.3, 256 KiB w `/mnt/jrk`.
Komendy `mkfs.jrk`, `mount`, `zapisz`, `mkdir`, `ls`, `cat`,
`rm`, `fsck.jrk`, `umount`. W live JRK jest ramdyskiem; po
instalacji kernel przy boot znajduje partycję JRK (MBR typ
`0x4A`, LBA 12288) na dysku, montuje ją i zapisuje zmiany
write-through (tylko zmienione sektory). Trwałość konfiguracji:
`persist status|save|load|sync` (alias `trwalosc`), pliki
`system.cfg`/`agenci.cfg` z sumą kontrolną. Jeden poziom
katalogów.

Dane JRK domyślnie szyfrowane w spoczynku (ChaCha20, nonce per
plik, klucz z hasła; `crypto status|lock|unlock|passwd`; lock
kasuje klucz i blokuje JRK). Po zmianie hasła crypto weryfikator
klucza zapisuje się w superbloku JRK: po reboot system startuje
zablokowany i czeka na `sudo crypto unlock <haslo>`, dopiero
potem wczytuje konta i ustawienia. Metadane nieszyfrowane, brak
TPM/secure boot.

## Pakiety: getit, apt, pip, .deb, .exe, Win32/DOS

**getit** w stylu APT, alias `apt=getit`, program `/bin/apt`:
`update|list|search|show|install|remove|upgrade|sources|drivers|
gui`, zależności, blokada usuwania przy zależnych, upgrade
newest-wins, komendy w `/usr/bin`. Źródła: wbudowane armanios,
Kali (`deb kali http://http.kali.org/kali kali-rolling main
contrib non-free non-free-firmware`; stare źródła zachowane)
i producenci sterowników AMD/Intel/NVIDIA/Broadcom/Marvell/
Realtek/Qualcomm-Atheros/MediaTek. Repozytorium wbudowane
w kernel; pobierania sieciowego jeszcze nie ma. GUI **Programy**
listuje getit i python-pip ze statusami.

**pip** dla natywnego Pythona: requests, numpy, pandas, flask,
pygame, pillow/PIL, matplotlib, beautifulsoup4/bs4, cryptography,
pyserial/serial; `install|upgrade|uninstall|show|search`, moduły
RAM/JRK, import działa.

**Instalatory .deb:** ar (`debian-binary`, `control.tar`,
`data.tar` bez kompresji; skompresowane odrzucane wprost),
`getit/apt/dpkg install`, `dpkg -l|-r|--info|--contents|--example`,
flaga instalacji w inodzie JRK widoczna w `ls`.

**Instalatory .exe:** rozpoznawanie PE/COFF, flaga w JRK,
`exeinfo`, `sudo installer exe setup.exe INSTALUJ`, przykład
instaluje `hello-win`. **Minimalna warstwa Win32/DOS:** loader PE,
stuby kernel32/user32/msvcrt, mały emulator x86-64, DOS
`.com`/MZ `.exe` (podzbiór 8086, INT 21h), przykłady
`hello-win32.exe`, `hello.com`, `hello-dos.exe`. Nie Wine ani
DOSBox: GUI, wątki, rejestr, sieć i większość API
nieobsługiwane i raportowane wprost.

## Agenci AI jako administratorzy

Agenci są docelowo administratorami, ale zarządzanie agentami
jest wyłącznie ludzkie (root). Role `agent-admin`,
`agent-operator`, `agent-obserwator`; uprawnienia per agent:
`odczyt`, `getit`, `siec`, `dyski`, `power`, `security`, `kod`,
`biblioteki`.

Protokół `@agent <komenda>`, `@agent:<nazwa> <komenda>` (też
JSON), `@agent-ok`/`@agent-denied`, walidacja metaznaków, limit
8 komend z rzędu, audyt operacji i odmów. GUI **Agenci AI**
(dopieszczony panel, zrzut `docs/agenci.png`): lista agentów
z filtrami wszyscy/wbudowani/dodani/włączeni/wyłączeni,
zaznaczanie klikiem, a **pola wyboru są rozwijanymi menu
(dropdown)** — filtr, uprawnienie wybranego agenta (opcje
z checkboxami `[x]`/`[ ]`, klik przełącza), rodzaj i rola
nowego agenta. **Przyciski `+`/`-`** dodają i usuwają agenta
(nowy dostaje wolną nazwę `agentN`, wybrany rodzaj/rolę
i zaznaczone uprawnienie, startuje wyłączony) oraz nadają
i odbierają zaznaczone uprawnienie; osobny przycisk
włącza/wyłącza wybranego agenta. Klik myszy na polu otwiera
menu, klik opcji wybiera, klik poza menu je zamyka. Komendy
odpowiedniki: `agents gui dropdown filter|kind|role|perm|close`,
`agents gui choose <wartość>`, `agents gui status`,
`sudo agents gui plus|minus|perm-plus|perm-minus|toggle`;
zmiany przez sudo z audytem, lockdown blokuje dodaj/usuń
i uprawnienia, wbudowanych nie da się usunąć (tylko wyłączyć),
uprawnienia `agenci` nie nada żaden przycisk — zarządzanie
agentami zostaje ludzkie.

**Wszyscy wbudowani naraz:** `local`, `biblioteczny`, `python`,
`serial` (domyślnie wyłączony), `dostawca`, `administrator`,
`obserwator`, `instalacyjny`; `agents builtin` z przykładami.
Dostawcy: OpenAI, Anthropic Claude, Google Gemini, Meta AI,
xAI Grok, Mistral, DeepSeek, Qwen, Ollama, LM Studio, własny
endpoint; model i endpoint trwałe po instalacji, klucz API
tylko w RAM, bez echa i bez logowania. Agent **`network` da się
włączyć** (`sudo agents enable network`, rola operator
i uprawnienie `siec`) i ma prawdziwy transport: `agents ask
<tekst>` wysyła zapytanie do wybranego dostawcy — lokalne
Ollama/LM Studio/własny endpoint po HTTP POST JSON, chmura
(OpenAI-compatible, Claude, Gemini) po HTTPS POST z kluczem
z RAM; `agents network status|probe <host> [port]|ask <tekst>`,
endpoint ustawiany `sudo agents endpoint <url>` (np.
`http://10.0.2.2:11434` dla Ollamy na hoście QEMU). Odpowiedź
wypisywana wprost (surowy JSON, podgląd do 1500 B), audyt bez
klucza i bez treści pytania. Zarządzanie agentami i klucze
nadal tylko człowiek/root.

Biblioteki agentów: 18 dziedzin (system/getit/apt/pip/disks/
network/security/agents/tasks/devices/files/crypto/ssh/installer/
window/desktop/logs/update), `agents lib`, Python `armanios.*`,
C API `agent_api_run/gate/current`; komendy zagnieżdżone
bramkowane tymi samymi uprawnieniami.

**Kod i biblioteki:** uprawnienie `kod` — edycja i poprawianie
plików kodu na JRK (`kod|code list|show|write|append|fix`;
`zapisz`/`nano`/`msedit`/`atom` też wymagają `kod`);
uprawnienie `biblioteki` — `libs add|remove` do rejestru ze
źródłem na JRK, bez dublowania, systemowej usunąć się nie da.
Domyślnie admin+operator, obserwator bez; lockdown blokuje;
audyt zapisuje zmiany i odmowy. Dodana biblioteka to wpis
rejestru RAM + źródło JRK, nie kod maszynowy.

**Samonauka:** wagi każdego agenta (materiał, mobilność, król,
centrum) aktualizowane po partiach szachów regułą TD;
`agents learn`, pamięć RAM/JRK. Proste algorytmy, nie sieć
neuronowa.

## Szachy i Snake

**Szachy** GUI i terminal: pełna logika (roszada, bicie
w przelocie, promocja, szach/mat/pat, remis 50 ruchów
i powtórzeń), ruchy `e2e4`/`e4`, nielegalne odrzucane. Człowiek
vs agent, **agent vs agent do końca** (`szachy auto a1 a2`),
turniej każdy z każdym, zapis PGN, minimax alfa-beta 2–3.
**Snake** turowy (WASD/strzałki).

## Aplikacje AI i Proton Mail

**Gemini, Grok, Muse, ChatGPT GUI:** okna czatu, zaloguj na
istniejące konto, **zaloguj przez Google**, utwórz nowe konto
w GUI, wylogowanie, status (`login`, `login-google`, `register`).
Prawdziwe logowanie i odpowiedzi modeli niepodłączone — sesja
lokalna w RAM, hasła nieprzyjmowane ani niezapisywane, klucze
API tylko w RAM.

**Proton Mail GUI:** foldery Odebrane/Wysłane/Szkice/Kosz,
lista, czytanie, szkice, wysyłka lokalna, szukanie, usuwanie,
logowanie lokalnej sesji RAM bez hasła. Prawdziwe Proton
(SRP/API/OpenPGP) i E2E niepodłączone — status `E2E OpenPGP:
NIEAKTYWNE`, `send` tylko do lokalnych Wysłanych. Agenci czytają
tylko z `security`; logowanie i wysyłka tylko człowiek.

## Multimedia: GIMP, VLC, GOM Audio i kodeki

**GIMP GUI:** płótno RAM 64×48, dwie warstwy, pędzel/linia/
prostokąt/koło/wypełnienie, kolory, filtry invert/gray/blur,
undo, eksport PPM/BMP na JRK, odczyt PPM. Bez XCF; PNG/JPEG
tylko nagłówki. **VLC GUI:** lista, rozpoznanie kontenera
i kodeka po nagłówku, play/pause/stop/next/prev, seek, głośność,
tempo, napisy, ścieżka audio. **GOM Audio GUI:** lista,
play/pause/seek/głośność/tempo, equalizer ze słupkami.

**Kodeki** `codecs`/`kodeki`: 19 kodeków (H.264, H.265, VP9, AV1,
MPEG-4, Theora, AAC, MP3, FLAC, Vorbis, Opus, AC-3, PCM, PNG,
JPEG, BMP, PPM, GIF, XCF), `list|show|detect|probe|test`, status
jawny (pełny/nagłówek/rejestr = dekodera brak). **MP3 i H.264
mają prawdziwe parsery, ale nie dekodery:** MP3 — ID3v2 i ramki
MPEG (wersja/warstwa/bitrate/sample rate/kanały/liczba ramek/
szacowany czas/Xing), H.264 — Annex B NAL i SPS Exp-Golomb
(profil/poziom/rozdzielczość z cropping/ref frames);
`codecs probe <plik JRK>` pokazuje szczegóły, `codecs test`
sprawdza parsery na syntetycznych strumieniach. Dekodera próbek
MP3 ani dekodera pikseli H.264 **nie ma** (tak samo H.265/VP9/
AV1/FLAC/Vorbis/Opus/AAC) — odtwarzanie to oś czasu i raport.
Prawdziwy dźwięk: ton AC97 i głos startowy.

## Sieć: TCP/IP, HTTPS, IPv6, Tor

Prawdziwy stack w kernelu: Ethernet, ARP, IPv4, ICMP, UDP,
**DHCP** (adres/maska/brama/DNS), **DNS** (A/UDP, fallback
DNS-over-TCP, AAAA), **TCP**, **HTTP/1.0 GET/POST**, NTP/UDP.
Sterowniki: e1000 (x86_64), virtio-net mmio (ARM/ARM64).
Komendy `ip addr|route|link|neigh`, `ping`, `ping6`,
`nslookup`/`host`/`dig`, `curl [-I] [--tor]`, `wget`,
`dhclient`/`udhcpc`, `netstat`/`ss`, `firewall`/`iptables`,
`ifconfig`, `iwconfig`, `iw`, `bluetoothctl`, `net
status|list|up|down|dhcp|dns|ntp|transport|link|gui`. GUI Sieć:
prawdziwy IP/brama/DNS, liczniki RX/TX.

**Firewall** INPUT DROP (tylko odpowiedzi na nasze ICMP/UDP/TCP
i ARP), FORWARD DROP; audyt połączeń; agenci tylko z `siec`.
Stack synchroniczny, jedno TCP naraz, brak serwera TCP.

**HTTPS:** TLS 1.3 (X25519, ChaCha20-Poly1305, SNI, GET/POST);
Brave, curl https i transport agenta network działają.
**Brave (5.8) — pełny wygląd i funkcjonalność jak na zrzucie
prawdziwego Brave:** pasek kart (aktywna biała, `x`, `+`), pasek
adresu (wstecz/dalej/odśwież/home/gwiazdka, tarcza Shields
w polu adresu), ikony **Shields/Rewards/VPN/menu** po prawej,
pasek zakładek, strona `brave://welcome` z gradientem
fioletowo-różowym, wzgórzami, lwem, kartą „Privacy. By
Default.”, niebieskim przyciskiem „Set Brave as default
browser” i „Skip” (`docs/brave.png`). Prawdziwe funkcje:
**karty** do 8 (`brave tab new [adres]|close [n]|list|<n>`,
klik karty/`+`/`x`), **historia wstecz/dalej** per karta
(`brave back|forward|reload`), **zakładki**
(`brave bookmark add [adres]|list|open <n>|remove <n>`,
gwiazdka w pasku), **historia** globalna
(`brave history [clear]`), **pobieranie** na `/mnt/jrk`
(`brave download [adres]`, `brave downloads [clear]`, bufor
4 KiB), **ustawienia** `brave://settings` (Shields/Rewards/
VPN on|off, wyszukiwarka brave/google/duckduckgo, zoom
50–200, pasek zakładek, domyślna przeglądarka), strony
`brave://newtab|bookmarks|history|downloads|rewards|shields|
vpn|version`, **tryb prywatny** (`brave private on|off`, bez
zapisu historii), wyszukiwanie z paska adresu (`brave search
<tekst>`, adres bez schematu = domena albo zapytanie),
`brave find <tekst>`, `brave status`. Klik myszą PS/2: karty,
`+`/`x`, wstecz/dalej/odśwież/home/gwiazdka, ikony Shields/
Rewards/VPN (klik VPN przełącza), menu i przycisk welcome.
Strona domowa domyślnie **`https://pl.xhamster.com`**;
`brave home` otwiera ją, `brave homepage [adres|reset]`
pokazuje/zmienia. Po instalacji homepage, ustawienia Brave
i zakładki zapisywane w `system.cfg` na JRK i wracają po
reboot; w live tylko RAM. Agenci używają sieciowych komend
Brave tylko z uprawnieniem `siec`. Uczciwie: silnik
renderowania to tekst ciała strony HTTP/HTTPS/Tor — bez
HTML/CSS/JS, obrazów i wideo; **Rewards** bez portfela BAT
i wypłat (saldo 0), **VPN** bez tunelu WireGuard (włączenie
przechodzi na transport Tor przez tornet SOCKS5), Shields to
przełącznik i licznik poglądowy, nie filtr treści.
**Magazyn CA:** 32 rooty z bundle Mozilla (`kernel/ca_store.h`,
generowany `tools/make_ca_store.py`, komenda `cacerts
count|list|selftest`, alias `ca-store`); łańcuch certyfikatu
weryfikowany w `kernel/x509.c` — podpisy RSA PKCS#1 v1.5
i ECDSA P-256/P-384 (SHA-256/384/512, Montgomery do 4096 bitów),
nazwa hosta w SAN (wildcard jednopoziomowy, fallback CN),
ważność czasowa, BasicConstraints CA pośredników; wynik
i powód raportowane przy połączeniu. Uczciwie: brak CRL/OCSP,
brak weryfikacji podpisu CertificateVerify, RSASSA-PSS
i Ed25519 w łańcuchu nieobsługiwane (raportowane, verified=0),
tylko TLS 1.3 ChaCha20.
**IPv6:** link-local EUI-64, SLAAC/RA, NDP, ICMPv6, `ping6`,
DNS AAAA; brak TCP/IPv6.

**Tor/tornet:** walidacja `.onion` v3, klient SOCKS5, HTTP/HTTPS
przez tunel, biblioteki tornet i API agentów, `curl --tor`,
Brave transport tor. **Daemon Tor:** `tor start|stop|restart|
status|bootstrap|catalog|circuit [new]|log|config|socks|selftest`
(alias `tordaemon`), lokalny SOCKS5 127.0.0.1:9050 w kernelu,
bootstrap 0→100%, katalog przekaźników (seed TEST-NET oznaczony
wprost + `tor catalog refresh <url>`, parser konsensusu), obwód
guard→middle→exit z wagami i wykluczeniami, `libtor`.
Start/stop/upstream tylko człowiek z sudo; agenci z `siec`.
Kernel nie ma protokołu komórek Tor (ntor/CREATE2/relay AES-CTR,
weryfikacja podpisów), więc transport do prawdziwej sieci idzie
przez upstream SOCKS5 (domyślnie 10.0.2.2:9050); bez upstream
CONNECT odrzucane, bez udawania anonimowości.

**NTP:** domyślnie **ntp.zegar.umk.pl** (UMK Toruń, stratum 1).
RTC/NTP w UTC; pasek, `date` i Zegar pokazują czas lokalny.

**Narzędzia defensywne:** nmap (usługi lokalne), aircrack-ng/
ettercap/wifite tylko audyt własnej sieci i haseł — ofensywne
polecenia odrzucane i audytowane. Remmina i PuTTY z ikonami GUI;
usb-modeswitch, macchanger, adb terminalowe bez ikon.
**SSH:** klient/serwer loopback (fingerprint, auth hasłem/kluczem,
`authorized_keys`, audyt); zewnętrzne hosty bez trasy, protokół
niezgodny z OpenSSH na drucie.

## Python i biblioteki systemowe

Natywny podzbiór Pythona w kernelu: REPL, `python -c`, skrypty
JRK, zmienne/print/if/while/for/def/listy/słowniki/importy,
math/random/time/os/sys/json/string i `armanios`; float
stałopozycyjny. Nie CPython; kernel w C.

`libs list|show|test|add|remove` — 16 bibliotek: libc, libm,
libcrypto (SHA-256/SHA-1/MD5/base64), libz (CRC32+RLE, nie
DEFLATE), libjson, libxml, libsqlite (KV RAM/JRK, nie SQLite),
libpng/libjpeg (nagłówki), libnet, libssl (HTTPS GET/POST,
łańcuch weryfikowany przeciw magazynowi CA), libusb, libaudio,
libgui, libagent, libtor,
libavcodec/libavformat. Python: hashlib, base64, sqlite3,
urllib, socket, ssl, xml, image.

**VirusTotal CLI** (`vt`, `virustotal-cli`, bez ikony): analiza
offline próbki (typ, hashe, CRC32, entropia, heurystyka 0–100),
klucz API tylko w RAM bez echa. Agenci tylko z `security`.
Wysyłka próbki wymaga potwierdzenia człowieka dla konkretnej
próbki i jest niedostępna (brak POST/x-apikey) — próbka nie
wychodzi z maszyny automatycznie.

## Bezpieczeństwo i aktualizacje

Auto-update domyślnie włączony, newest-wins, stack canary,
W^X/NX i SMEP/SMAP x86_64 gdzie wspierane, limit bufora shella,
walidacja i rate-limit agentów, sumy integralności, lockdown,
audyt `security log`, szyfrowanie JRK. hashcat/John tylko audyt
własnych haseł, agenci z `security`. Narzędzia defensywne:
własna sieć, hasła i urządzenia.

## Zadania, urządzenia, dyski, pendrive i Rufus

Zadania kooperacyjne (PID/stan/priorytet), `ps`, GUI Zadania
z Kill proces; kernel i shell krytyczne. Urządzenia GUI:
sterowniki newest-wins, enable/disable/rescan, instalacja `.inf`
(sudo + audyt).

**Zarządzanie dyskami — Disk Director (5.9)** (`disks`, aliasy
`dyski`, `diskdirector`, `acronis`; zrzut `docs/dyski.png`):
okno GUI w stylu Acronis Disk Director — ciemnoniebieski
nagłówek, toolbar operacji (Utwórz/Usuń/Formatuj/Rozmiar/
Przenieś/Podziel/Połącz/Etykieta/Sprawdź/Zastosuj/Cofnij),
lista dysków po lewej z zaznaczeniem, graficzny pasek partycji
z segmentem nieprzydzielonym i zaznaczoną partycją, tabela
Partycja/FS/Rozmiar/Boot/Etykieta/Status, panel operacji
oczekujących i pasek statusu (wybrany dysk/partycja, plan,
sudo/audyt). Klik myszy toolbaru dodaje operację do planu
prawdziwą komendą `sudo disks op ...`, Zastosuj/Cofnij działają
jak `sudo disks apply`/`disks undo`, klik dysku wybiera dysk,
klik segmentu paska wybiera partycję; na dole wspólne
kontrolki GUI 5.7 (dropdown dysku, `+ Partycja`/`- Partycja`).
Komendy: `disks list|status`, `disks select sda|sdb|ram0`,
`disks part pN`, `disks properties` (start, rozmiar, FS, boot,
etykieta, wolne miejsce), `disks check [pN]` (prawdziwy
odczyt: sygnatura MBR 0x55AA, zakresy, nakładanie, wykrywanie
FS po sygnaturach także na sdb), `disks plan`,
`sudo disks op <operacja> [pN] [wartość]` z operacjami
`create [MiB] [fs]`, `delete`, `format [pN] [jrk|fat32|linux|
swap|ntfs]`, `resize [pN] [MiB]`, `move [pN] [MiB]`,
`convert [pN] <fs>`, `split [pN] [MiB]`, `merge [pN]`,
`label [pN] <etykieta>`, `check [pN]` (polskie aliasy
utwórz/usuń/formatuj/rozmiar/przenieś/konwertuj/podziel/
połącz/etykieta/sprawdź — w shellu bez znaków diakrytycznych),
`sudo disks apply`, `disks undo [ostatnia|wszystko]`.
Operacje najpierw trafiają do planu oczekującego (max 12,
walidacja argumentów i partycji), dopiero apply je wykonuje;
bez sudo nie ma `op`/`apply`, plan/apply/odmowy trafiają do
audytu security, a agent wykona mutacje tylko z uprawnieniem
`dyski` (odczyt też wymaga `dyski`). Bezpieczeństwo:
**`/dev/sda` (dysk live) jest zawsze chroniony** — apply to
symulacja bez zapisu, check to prawdziwy odczyt. **`/dev/sdb`**
(dysk docelowy, nie-live): prawdziwe edycje tablicy MBR
(create w wolnym slocie po ostatniej partycji, delete, resize,
move, split na dwie, merge z następną styczną, format = typ
partycji + zerowanie pierwszego sektora, convert = zmiana
typu) zapisywane sektorem i **weryfikowane odczytem**; błędy
są raportowane wprost, nieudane operacje zostają w planie.
**`/dev/ram0`**: prawdziwy format JRK, label i check.
Uczciwie: move zmienia tylko wpis MBR, **bez kopiowania
danych**; resize/merge nie powiększają systemu plików; format
nie robi pełnego mkfs obcego FS; etykiety partycji żyją
w rejestrze RAM (MBR nie ma pola etykiety) i znikają po
reboot; GPT (wpis ochronny 0xEE) tylko odczyt/check, bez
edycji. testdisk/gparted pozostają narzędziami tylko do
odczytu.

**Pendrive:** `pendrive list|status|mount|umount` (`/mnt/usb`),
krok w instalatorze, `sudo pendrive install INSTALUJ`
z ostrzeżeniem o kasowaniu i audytem; agent bez człowieka nie
instaluje. W QEMU cel instalacji to `/dev/sdb` (ATA).

**USB:** prawdziwy host **UHCI** (USB 1.1): reset kontrolera
i portów, frame list/QH/TD, transfery kontrolne EP0, enumeracja
urządzeń (deskryptory, `SET_ADDRESS`, konfiguracja, stringi,
klasy HID/mass storage/hub/CDC/audio), obsługa hubów
(rekurencyjna enumeracja za hubem); `lsusb`/`usb` robi rescan
i wypisuje urządzenia. **EHCI/xHCI:** status portów z MMIO
(PORTSC, podłączenie/włączenie/prędkość); transfery EHCI/xHCI
niezaimplementowane. OHCI tylko wykrywanie. ARM/ARM64 (QEMU
virt) brak kontrolera raportowany wprost.

**Rufus / ArmaniRufus GUI:** bootowalny nośnik USB — obraz
ISO/img, pendrive, MBR/GPT, BIOS/UEFI/BIOS+UEFI (GPT wymaga
UEFI), DD/ISO, FAT32/NTFS/exFAT (ESP zawsze FAT), etykieta,
klaster, szybkie formatowanie, błędne bloki. Zapis ATA PIO tylko
`sudo rufus write ZAPISZ`, ostrzeżenie i audyt; prawdziwa GPT
albo MBR boot; weryfikacja CRC32 (`rufus verify`). Nośnik
bootuje w QEMU BIOS i UEFI. Obce ISO9660 nierozpakowywane.

## Instalator

Graficzny, w live (ikona Zainstaluj ArmaniOS): język, klawiatura,
dysk, partycje ESP+HOOD+JRK, użytkownik/hasło, aktualizacja
getit, sterowniki firm trzecich, sprzęt, podsumowanie, postęp,
reboot. Prawdziwa instalacja ATA PIO master→slave w QEMU, boot
z dysku przetestowany. `sudo installer run INSTALUJ`; dysk live
odrzucany; agent bez człowieka nie instaluje. Konto instalatora
z hasłem (hash), język/klawiatura/strefa/tapeta/dźwięk oraz
agenci z dostawcą zapisują się na JRK dysku docelowego
(`system.cfg`/`agenci.cfg`) i wracają po reboot; późniejsze
zmiany (passwd, useradd, ustawienia, agenci) też są trwałe.
ARM/ARM64 kreator tekstowy bez zapisu.

## Ustawienia: zegar, język, klawiatura

**Zegar GUI:** domyślnie **Europe/Warsaw** (CET/CEST), 19 stref
z DST EU/US/AU/NZ; `clock`, `timezone`, `timedatectl`, `zegar`;
zmiana `sudo timezone set <strefa>` tylko człowiek;
`/etc/localtime`; po instalacji strefa trwała, w live wraca po
reboot do Europe/Warsaw.

**Język i klawiatura:** polski (`pl`, domyślny) i angielski (`en`)
w Ustawieniach i przy instalacji; te same układy dla obu:
`pl`, `pl-qwertz`, `en-us`, `en-gb`, wybór niezależny od języka.
`language`/`jezyk`, `keyboard`/`klawiatura`,
`ustawienia`/`settings`; zmiana sudo tylko człowiek, po
instalacji trwała na JRK; pasek pokazuje układ; PS/2 mapuje wg
układu. Interfejs nie w pełni
przetłumaczony na angielski; AltGr poza konsolą ASCII.

## Sprzęt i sterowniki

Wykrywanie przy boot i instalacji, `hardware`/`sprzet`/`lshw`,
newest-wins. Legacy: ISA, COM/LPT, PS/2, ATA/IDE, RTC, VGA/SVGA,
floppy, Sound Blaster 16, NE2000. Modern: NVMe, xHCI USB 3.x
i UHCI/OHCI/EHCI, Wi-Fi 6/6E/7, Bluetooth 4/5.x, GPU
Intel/AMD/NVIDIA, Thunderbolt/USB4, TPM 2.0, Secure Boot
raportowany wprost, virtio. Wiele klas to wykrywanie/rejestr
(kolejki NVMe, Thunderbolt, TPM, Bluetooth). USB: enumeracja
UHCI z hubami działa, EHCI/xHCI status portów (patrz wyżej).
**Wi-Fi:** prawdziwy parser ramek zarządzania 802.11
(beacon/probe response: SSID/BSSID/kanał/RSN/privacy) i WPA2-PSK
(PBKDF2-HMAC-SHA1, PMK; `iw selftest` z wektorem 802.11i,
`iw connect <ssid> [haslo]` wyprowadza PMK bez wypisywania
klucza, alias `wifi`); **brak sterownika MAC konkretnej karty
i firmware producenta**, QEMU nie udostępnia karty WLAN, więc
skan radiowy i asocjacja z AP są niedostępne i raportowane
wprost — Wi-Fi/modem w pasku to jawna symulacja ikony,
prawdziwie aktywne jest LAN.

AMD64: wykrywanie procesora AMD przez CPUID (`AuthenticAMD`,
marka, rodzina/model, long mode, NX, cache, topologia) i
SVM/AMD-V z funkcjami SVM (rewizja, ASID, nested paging),
skan PCI GPU AMD/ATI (vendor `1002`) i chipsetu AMD (`1022`),
sterowniki rejestru `amd-cpu`/`amdgpu`/`amd-chipset`, programy
`amd-info [cpu|svm|gpu|chipset|all]`, `amd-gpu [list|status]`
i alias `amd64`, biblioteki `libamd`, `libamd-cpu`, `libamdgpu`,
`libhip`, źródło getit `amd` i pakiety `amd-microcode`,
`amdgpu-firmware`, `amd-tools`. Uczciwie: wykrywanie i raport —
bez akceleracji amdgpu, ROCm/HIP, hypervisora SVM i ładowania
mikrokodu; grafika przez framebuffer/VGA. Zweryfikowane w QEMU
z CPU AMD EPYC (SVM dostępne).

Dźwięk: AC97 PCM DMA (ton i głos startowy zweryfikowane WAV
w QEMU), Intel HDA i virtio-sound wykrywanie, PC speaker,
`sound`, `alsamixer`, `aplay`, `speaker-test`, mikser GUI.
Środowisko: `vm`/`sandbox`.

## Struktura repozytorium

```
arch/        boot i linker x86_64, ARM, ARM64
boot/        HOOD BIOS (stage1/stage2) i HOOD UEFI
kernel/      kernel ROBIN i podsystemy w C
tools/       check_help.py, test_qemu.py, make_images.py,
             make_font.py, make_startup_voice.py,
             make_ca_store.py, make_wallpaper.py
docs/        screenshoty systemu
private/     prywatny głos startowy (poza git)
AGENTS.md    zasady pracy nad projektem
CHANGELOG.md wszystkie zmiany, wpis po każdym commicie
README.md    ten plik, zawsze od nowa jako całość
.gitlab-ci.yml  CI: build 3 architektur + check_help + test-qemu
Makefile     make / make images / make test-qemu / make run-*
LICENSE      MIT
```

## Czego NIE ma (uczciwie)

- Tylko QEMU; brak testu na prawdziwym sprzęcie i bootu z USB.
- Stan live w RAM znika po reboot (po instalacji JRK i
  konfiguracja trwałe na dysku); JRK jeden poziom katalogów;
  obce FS tylko wykrywanie/metadane.
- Jedno TCP naraz, brak serwera TCP i TCP/IPv6; TLS tylko 1.3
  ChaCha20, łańcuch CA weryfikowany, ale bez CRL/OCSP
  i CertificateVerify, PSS/Ed25519 nieobsługiwane; Tor bez
  komórek (upstream SOCKS5); Wi-Fi bez karty/MAC (parser 802.11
  i WPA2-PSK są, asocjacji brak); Bluetooth wykrywanie; USB
  enumeracja tylko UHCI, EHCI/xHCI status portów; SSH niezgodne
  z OpenSSH; getit bez pobierania sieciowego.
- Brave bez silnika HTML/CSS/JS (tekst ciała strony), Rewards
  bez portfela BAT, VPN bez WireGuard (transport Tor).
- Aplikacje AI i Proton bez prawdziwego logowania/API/E2E
  (transport agenta network do API dostawców działa).
- Bez dekoderów wideo/audio — MP3/H.264 tylko parsery; GIMP bez
  XCF; libsqlite KV, libz RLE.
- Win32/DOS minimalny podzbiór; Python podzbiór; samonauka proste
  wagi TD; biblioteka agenta nie ładowana jako kod maszynowy.
- ARM/ARM64 pulpit tekstowy, brak live install, zapisu dysku
  i AC97. Disk Director: dysk live tylko symulacja, edycje MBR
  tylko na dysku docelowym sdb (x86_64 ATA), move bez
  kopiowania danych, etykiety w RAM, GPT tylko odczyt.
