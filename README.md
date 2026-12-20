# ArmaniOS — kernel ROBIN 7.0

ArmaniOS to system operacyjny budowany od zera według specyfikacji
Armaniego, funkcja po funkcji. Jeden bare-metalowy kernel w C o nazwie
**ROBIN** (aktualna wersja **7.0**) obsługuje trzy architektury,
pulpit graficzny, shell **armash**, menedżer pakietów **getit**
(alias `apt=getit`), własny system plików **JRK**, agentów AI jako
administratorów, sieć TCP/IP z HTTPS, IPv6 i Torem, **SELinux
MAC targeted**, **userspace ring 3 z loaderem ELF64** (x86_64)
**silnik przeglądarki HTML/CSS/JavaScript** napędzający Brave,
**klasyfikację aplikacji kernel/userspace/hybryda** z runtime
aplikacji ring 3, **języki Rust, Kotlin, Ruby, JavaScript,
Java, Node.js i HTML** w userspace, **75 kodeków
multimedialnych i playlisty VLC/GOM** oraz **pełną
funkcjonalność sklasyfikowanych programów**: wszystkie 251
programów `/bin` ma klasyfikację, zależności (biblioteki
i pakiety getit/pip), audyt `appclass full` i dociąganie
brakujących pakietów `appclass ensure` (runtime ring 3
na x86_64, fallback kernela na ARM/ARM64). Przy starcie lokalny build może odtwarzać prywatny
głos Armaniego, a przy zamykaniu systemu pohukuje syntezowana
**sowa** („hu-hu” przez AC97).

System działa jako live z RAM i da się zainstalować graficznym
instalatorem na dysk albo pendrive. Po instalacji konta, hasła,
ustawienia, agenci i ich klucze SSH są trwałe na partycji JRK dysku
i wracają po reboot.

![Pulpit ArmaniOS](docs/pulpit.png)

## Wydanie 6.5 i bieżący kernel 7.0

Publiczne wydanie to **czyste ISO bez prywatnego głosu startowego**,
zbudowane wyłącznie z kodu z repozytorium:

- plik: `ArmaniOS_ROBIN_v6.5.0.iso`
- suma SHA256 podawana jest razem z plikiem ISO w notatkach wydania
  oraz w pliku `.sha256`
- ISO bootuje przez BIOS (El Torito) i UEFI; ten sam obraz live
  działa też jako dysk bootowalny BIOS+UEFI (partycja ESP)
- prywatny asset `private/startup_voice.h` jest poza git
  (`.gitignore` obejmuje `private/`, `build/`, `*.iso`, `*.img`);
  obrazy zbudowane lokalnie z tym assetem zawierają głos i **nie**
  nadają się na publiczny release

Najważniejsze zmiany ostatnich etapów: źródła sieciowe
`apt`/`getit update` (6.3), SELinux MAC targeted zgodny
z interfejsem userspace 3.12 (6.4), głos sowy przy zamykaniu
systemu (6.5), mapa pamięci, alokator stron, IDT wyjątków,
ring 3, syscall `int 0x80` i loader ELF64 (6.6) oraz silnik
HTML/CSS/JavaScript w runtime userspace ring 3 podłączony do
Brave (6.7) oraz klasyfikacja aplikacji kernel/userspace/hybryda,
runtime aplikacji ring 3, klasyfikacja podczas instalacji
getit/.deb/.exe/pip i języki Rust/Kotlin/Ruby/JavaScript/Java/
Node.js/HTML (6.8) oraz pełny rejestr kodeków wideo/audio
VLC/GOM i playlisty M3U (6.9) oraz pełna funkcjonalność
wszystkich sklasyfikowanych programów: klasyfikacja 251/251,
zależności bibliotek/pakietów, `appclass deps|full|ensure|verify`
i kontrola `tools/check_full.py`, prawdziwy DEFLATE/inflate
(zlib/gzip) w libz, dekodery pikseli PNG/GIF/BMP w GIMP,
WAV PCM/G.711 grający przez AC97 DMA, `.deb` z `.tar.gz`,
archiwa tar/tar.gz/zip (`tar`/`zip`/`unzip`) oraz HTTP/HTTPS
gzip+chunked (7.0). Publiczne ISO 6.5.0
pozostaje ostatnim wydaniem; kernel 7.0 jest w repo.
Pełna historia: [CHANGELOG.md](CHANGELOG.md).

## Zasady projektu

- **Jeden kernel ROBIN, aktualizowany w miejscu.** Wersja rośnie
  o 0.1 na etap; nigdy nie ma dwóch kerneli naraz.
- **Newest-wins, bez dublowania.** Jedno urządzenie ma jeden aktywny
  sterownik, pakiet jedną wersję; starsza lub równa wersja jest
  odrzucana jako duplikat.
- **Każdy program ma `-help` i stronę `man`.** Pilnuje tego
  `tools/check_help.py` (obecnie 251 programów w `/bin`, 265 stron
  man; kontrola obejmuje też komendy pakietów getit oraz parę
  ikony pulpitu ↔ pliki `.desktop`).
- **GUI odpowiada realnym komendom**, nie makietom. Pola wyboru
  w programach GUI to rozwijane menu (dropdown), a dodawanie
  i usuwanie odbywa się przyciskami `+`/`-`.
- **Ikony pulpitu tylko dla aplikacji GUI.** Narzędzia terminalowe
  (usb-modeswitch, macchanger, adb, VirusTotal CLI, narzędzia
  SELinux) nie mają ikon pulpitu.
- **Kontrola i zgoda.** Zarządzanie agentami, instalacja systemu,
  zapis nośnika USB i wysyłka na zewnątrz wymagają człowieka;
  agenci działają przez role, uprawnienia, SELinux i audyt.
- **Uczciwie o ograniczeniach** — czego nie ma, system mówi wprost
  (patrz ostatnia sekcja).
- **`README.md` zawsze od nowa jako całość**, a **`CHANGELOG.md`
  po każdym commicie** — wpis na górze pliku, od początku repo.
- Testy w QEMU przed commitem: boot trzech architektur
  (`make test-qemu`) oraz funkcje kernela x86_64
  (`make test-interrupts test-boot-memory test-usermode
  test-browser test-appclass test-languages test-media test-full`);
  commity lokalne, push wykonuje Armani z Termuxa.

## Architektury, budowanie i uruchamianie

| Architektura | Maszyna QEMU | Uwagi |
|---|---|---|
| x86_64 / AMD64 | Multiboot / HOOD BIOS / HOOD UEFI | framebuffer 1024×768, PS/2, ATA, PCI, AC97 |
| ARM (32-bit) | `virt`, Cortex-A15, PL011 | pulpit tekstowy, virtio |
| ARM64 | `virt`, Cortex-A57, PL011 | pulpit tekstowy, virtio |

Minimalne wymagania (QEMU): procesor x86_64/AMD64, ARM albo ARM64,
ok. 64 MB RAM, dysk/pendrive ok. 64 MB, BIOS albo UEFI dla x86_64,
grafika 1024×768 dla pulpitu, sieć e1000 albo virtio-net.

Budowanie (clang + ld.lld; na Debianie/Ubuntu m.in.
`clang lld llvm make python3 gcc libc6-dev` — gcc jest wymagany,
bo clang woła go jako linker; obrazy live wymagają mtools
i xorriso):

```sh
make            # kernel x86_64 + ARM + ARM64
make images     # obrazy live: build/armanios-live.img i .iso
make test-qemu  # boot w QEMU x86_64/ARM/ARM64 + uname -m
make test-interrupts   # IDT, UD2 procesu ring 3, TSC/PIT, INT 21h DOS
make test-boot-memory  # boot BIOS (E820) + UEFI (GetMemoryMap) + alokator
make test-usermode     # ring 3/ELF/syscall, konta/sudo, SELinux, agenci
make test-browser      # silnik HTML/CSS/JS ring 3 + Brave engine-test
make test-media        # kodeki VLC/GOM + playlisty M3U
make test-full         # pelna funkcjonalnosc programow (appclass full/ensure)
make browser-runtime   # sam runtime przeglądarki (ELF ring 3)
make X86_64_CFLAGS=-DUSERMODE_SELFTEST   # probe ELF wbudowany w kernel
python3 tools/check_help.py   # -help/man + powiązania rejestrów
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

CI GitLaba (`.gitlab-ci.yml`, obraz `debian:bookworm-slim`)
instaluje `clang lld llvm make python3 gcc libc6-dev
qemu-system-x86 qemu-system-arm mtools xorriso ovmf`, uruchamia
`check_help`, a potem jedną komendą
`make test-qemu test-interrupts test-boot-memory test-usermode
test-browser test-appclass test-languages test-media test-full`
(boot trzech architektur, funkcje kernela x86_64, silnik
przeglądarki i boot obrazu
live przez BIOS oraz UEFI/OVMF). Starszy clang z Debiana
emituje dla ARM32 wywołania runtime `__aeabi_*`; kernel ma własne
implementacje w `arch/arm/aeabi.c` (dzielenie RTABI zwraca iloraz
i resztę w rejestrach — rdzenie w C plus naked wrappery
asemblerowe), więc nie trzeba compiler-rt ani libgcc.

## Start i zamykanie: HOOD, logo, głos i sowa

**HOOD** to program startowy w stylu GRUB (BIOS i UEFI): menu
ArmaniOS Live / informacje o dyskach / wyłączenie, strzałki i cyfry
+ Enter, `e` edytuje argumenty, timeout 5 s startuje Live.
W shellu: `hood`, `hood list`, `hood entries`.

Ekran ładowania pokazuje **logo ArmaniOS** (biały gotycki monogram
w kolczastej tarczy na czarnym tle, identyczny z grafiką Armaniego,
bitmapa 1-bit rysowana przez kernel; statyczne). To samo logo jest
na pasku zadań **zamiast przycisku START** — klik albo `menu`/`start`
otwiera menu aplikacji.

**Dźwięk startowy:** lokalny build z assetem
`private/startup_voice.h` odtwarza przy starcie głos Armaniego
(w tle, bez blokowania boot); bez assetu system buduje się normalnie
i raportuje brak. Sterowanie:
`startup-sound on|off|play|stop|status`; regeneracja:
`python3 tools/make_startup_voice.py <plik-audio>`.

**Sowa przy zamykaniu (6.5):** przed `halt`, `shutdown` i `reboot`
kernel odtwarza syntezowane pohukiwanie „hu-hu” (392 i 349 Hz,
0,9 s, 48 kHz stereo przez DMA AC97) i czeka na koniec DMA
(timeout 3 s), zanim zatrzyma CPU albo zresetuje maszynę.
Sterowanie: `shutdown-sound on|off|play|stop|status`, domyślnie
włączony; `sound mute` i głośność 0 wyciszają; ustawienie trwałe
na JRK po instalacji. Na ARM/ARM64 nie ma AC97 — komenda działa,
ale raportuje brak urządzenia i nic nie gra.

## Userspace x86_64: pamięć, IDT, ring 3 i ELF (6.6, I/O 6.7)

**Mapa pamięci i alokator stron:** HOOD przekazuje kernelowi
bootinfo v2 z mapą pamięci fizycznej — BIOS przez INT 15h E820,
UEFI przez GetMemoryMap (konwersja deskryptorów na regiony
usable/reserved/ACPI/NVS); przy QEMU `-kernel` kernel parsuje
Multiboot mmap. Na tej mapie działa bitmapowy alokator stron
4 KiB poniżej 4 GiB (pierwszy MiB, kernel z BSS i bootinfo
zarezerwowane; alokacje dla tablic/procesów poniżej 1 GiB, bo
kernel adresuje je identycznie). Raport: `usermode memory`,
`hood`, `/proc/meminfo` (`MemTotal`/`MemFree` z alokatora).

**IDT, GDT/TSS i ring 3:** IDT obsługuje wyjątki CPU 0–31
(handler wypisuje wektor, kod błędu i RIP; wyjątek kernela
zatrzymuje CPU) oraz bramkę syscall `int 0x80` DPL3. Legacy PIC
jest remapowany na wektory 32–47 (IRQ0 timera nie trafia już
w double fault) i zamaskowany — wejście nadal działa pollingiem,
stuby IRQ robią tylko EOI. GDT ma deskryptory user code/data
i TSS ze stosem kernela; wejście do ring 3 przez `iretq`,
powrót przez syscall `exit` albo wyjątek procesu.

**Loader ELF64 i syscall ABI:** `usermode run [plik.elf]`
(alias `elf`) ładuje statyczny ELF64 `ET_EXEC` x86_64 z JRK
albo wbudowany probe: segmenty `PT_LOAD` mapowane do osobnej
przestrzeni adresowej procesu (własne PML4/PDPT/PD/PT, strony
user, W^X/NX według flag segmentów, stos RW/NX 64 KiB), kernel
identycznie mapowany jako supervisor. Syscall `int 0x80`:
`read=0` (fd 0, bufor wejścia kernela, walidacja mapowania
i zapisywalności stron), `write=1` (fd 1/2, na konsolę albo
przechwytywany do bufora kernela — kanał I/O procesu z 6.7,
kopiowanie SMAP-aware przez `stac`/`clac`, gdy CPU ma SMAP)
i `exit=60`; inne numery zwracają `-ENOSYS`. Wyjątek z ring 3 (np. UD2 #6,
page fault #14) kończy proces i wraca do kernela zamiast
zatrzymywać system. `usermode test` uruchamia probe
write/exit=42 i probe UD2; wariant
`make X86_64_CFLAGS=-DUSERMODE_SELFTEST` wbudowuje probe ELF
generowane przez `tools/make_usermode_probe.py`
(`build/usermode_probe.h`, zależność `X86_64_PROBE_DEP`)
i wykonuje test przy boocie. Agent uruchamia ELF tylko
z uprawnieniem `kod`; start/koniec/wyjątek trafiają do audytu.
Ograniczenia: jeden proces naraz, bez schedulera, VFS loadera,
PIE/dynamic linking i pełnego syscall ABI; aplikacje GUI nadal
są w kernelu (wyjątek: silnik przeglądarki, niżej). ARM/ARM64
raportują brak ring 3/ELF wprost.

## Silnik przeglądarki HTML/CSS/JavaScript (6.7)

**Runtime userspace:** na x86_64 dokument renderuje osobny proces
ring 3 — statyczny ELF64 z `user/browser_runtime.c` i silnikiem
`kernel/browser_engine.c`, budowany przez Makefile
(`build/browser_runtime.elf`), osadzony w kernelu jako nagłówek
bajtowy i uruchamiany loaderem ELF64. Dokument idzie do procesu
syscallem `read=0`, a protokół renderu (`@title`/`@meta`/
`@console`/`@link`/`@button` i linie ze stylem) wraca przez
`write=1` do bufora kernela. Na ARM/ARM64 ten sam silnik działa
w kernelu jako jawny fallback (brak ring 3/ELF x86_64); tryb
raportują `browser status` i `brave engine status`, a błąd
runtime ring 3 przełącza render na fallback z komunikatem
i wpisem audytu.

**HTML:** parser buduje DOM (do 256 węzłów): tagi, atrybuty
`id`/`class`/`href`/`src`/`style`/`onclick`/`value`/`type`,
encje, komentarze, tagi void, surowe `<script>`/`<style>`/
`<title>`. **CSS:** kaskada selektorów tag/`.klasa`/`#id`/
potomek z specyficznością, style inline, kolory nazwane/`#rgb`/
`#rrggbb`/`rgb()`, tło, pogrubienie, kursywa, podkreślenie,
wyrównanie, `display:none`, rozmiar fontu. **JavaScript:**
interpreter podzbioru — zmienne, funkcje, `if`/`while`/`for`,
operatory i stringi (w tym template literals), `console.log`,
`alert`, `document.getElementById`/`querySelector`, mutacje
`textContent`/`innerHTML`/`className`/`style`/`title`,
`classList`, `setAttribute`, `createElement`/`appendChild`,
`onclick`/`addEventListener`, `setTimeout` (natychmiast),
`localStorage` w RAM procesu. **Layout:** blokowy z zawijaniem
68 znaków, nagłówki, listy, tabele, linki, przyciski, pola
formularzy, obrazy jako placeholdery z `alt`.

**Brave na silniku:** strony HTTP/HTTPS/Tor, `file:///mnt/jrk/
<plik.html>` i `brave://engine-test` są renderowane do DOM;
okno GUI rysuje linie z kolorami CSS, pogrubieniem, wyrównaniem
i rozmiarem nagłówków. Komendy: `brave engine status|test`,
`brave dom`, `brave links`, `brave click <n>` (link, adresy
względne rozwiązywane), `brave button <n>` (onclick),
`brave console`, `brave js <kod>`; terminalowo `browser`/`silnik
status|test|render <plik.html>|dom|links|buttons|console`
(bez ikony pulpitu). Agent: nawigacja i klik linku wymagają
uprawnienia `siec`, a `browser test|render`, `brave js|button|
engine test` uprawnienia `kod` (lockdown blokuje). Biblioteka
`libbrowser`, dziedzina agentów `armanios.browser`.
Uczciwie: bez JIT, modułów, `fetch`/XHR, canvas, obrazów/wideo
i pobierania zasobów zewnętrznych (skrypty zewnętrzne są liczone
w statystykach, nie pobierane); dokument do 16 KiB źródła,
skrypt inline do 1,5 KiB.

![Brave z silnikiem HTML/CSS/JS](docs/brave-engine.png)

## Klasyfikacja aplikacji, języki i pełna funkcjonalność (6.8, 7.0)

**Klasyfikacja kernel/userspace/hybryda** (`appclass`,
alias `klasyfikacja`): w kernelu zostają sprzęt, sterowniki,
pamięć, systemy plików, stack sieci, bezpieczeństwo i usługi
uprzywilejowane. Aplikacje, gry, edytory, multimedia, klienci,
narzędzia i runtime języków są **userspace** — logika działa
w procesie ring 3 (`user/app_runtime.c` + `kernel/app_engine.c`,
jak silnik przeglądarki; ARM/ARM64: jawny fallback kernela).
GUI z operacjami uprzywilejowanymi (Brave, Dyski, instalator,
Rufus, menedżer zadań, agenci, getit) to **hybryda**: compositor
i usługi w kernelu, logika aplikacji w userspace, operacje
przez sudo/uprawnienia/SELinux/audyt. Komendy:
`appclass list|kernel|userspace|hybryda|show <app>|run <app>|deps <app>|full [app]|ensure <app|all> [online]|verify|test`;
klasy kernel nie da się uruchomić jako aplikacji userspace.

**Klasyfikacja podczas instalacji:** każda instalacja getit,
`.deb`, `.exe` i pip oraz podsumowanie instalatora systemu
klasyfikuje program od razu (sterownik/firmware/kernel tylko
jako usługa kernela z sudo i audytem; daemon jako hybryda;
aplikacja/pakiet/moduł domyślnie userspace), wypisuje klasę
i powód oraz dopisuje manifest `/mnt/jrk/appclass.txt`.

**Pełna funkcjonalność programów (7.0):** rejestr klasyfikacji
obejmuje **wszystkie 251 programów `/bin`** (kernel 51,
userspace 133, hybryda 65) oraz komendy pakietów getit
i aliasy — razem 265 wpisów. Każdy program ma określone
**zależności**: biblioteki systemowe z rejestru `libs`
(26 bibliotek, np. Brave: `libbrowser libnet libssl`,
VLC/GOM: `libavcodec libavformat libaudio`, SELinux:
`libselinux`) oraz pakiety wymagane getit/pip (języki:
`rust/kotlin/ruby/nodejs/openjdk/html5`, HTML/Brave:
`html5lib/dukpy/beautifulsoup4`, Python: wszystkie moduły pip,
GIMP: `pillow/matplotlib`, gry: `pygame`, klienci AI/Proton:
`requests/cryptography`). Komendy: `appclass deps <app>`
(wymagane biblioteki i pakiety), `appclass full [app]` (audyt:
klasa, `/bin`, `-help`/`man`, biblioteki, pakiety, runtime),
`appclass ensure <app|all> [online]` (dociąga brakujące pakiety
getit/pip; `online` najpierw pobiera indeksy APT przez
`getit update` HTTP/HTTPS; agent wymaga uprawnienia `getit`)
oraz `appclass verify` (audyt całości + runtime aplikacji).
Na hoście pilnuje tego `tools/check_full.py` (też w CI):
każdy `/bin`, komenda getit i wpis help sklasyfikowane,
tokeny zależności istnieją w rejestrach. Uczciwie: biblioteki
są wbudowane w kernel, pakiety getit/pip aktywują się w RAM/JRK,
a zawartości `.deb` ze zdalnego repo system nie pobiera
(skompresowane, obca architektura) — `ensure online` pobiera
indeksy, nie binaria; firmware AMD (`amd-microcode`,
`amdgpu-firmware`) celowo poza `ensure`, wykrywanie robi
`amd-info`/`amd-gpu`.

**Języki programowania userspace** (`languages`/`jezyki`):
**Rust** (`rustc`, `cargo`, `.rs`), **Kotlin** (`kotlin`,
`kotlinc`, `.kt/.kts`), **Ruby** (`ruby`, `.rb`),
**JavaScript** (`javascript`, `js`, `.js`), **Java** (`java`,
`javac`, `.java`), **Node.js** (`node`, `nodejs`, `.js/.mjs/.cjs`)
i **HTML** (`html`, `.html/.htm`, render w Brave). Każdy ma
`--version|status|sample|test|-e <kod>|<plik z JRK>`, składnię
w edytorach Atom/nano/msedit oraz pakiety getit
(`rust`, `kotlin`, `ruby`, `nodejs`, `openjdk`, `html5`)
i pip (`html5lib`, `dukpy`). Podzbiory języków wykonuje silnik
JS Brave w ring 3; HTML/CSS/JS renderuje Brave
(`brave file:///mnt/jrk/<plik.html>`). Uczciwie: to nie pełne
rustc/JVM/CRuby/V8 i bez pobierania crate/gem/npm/Maven.

## Pulpit i aplikacje GUI

Pulpit w stylu LXDE/Openbox rysowany przez kernel (framebuffer
1024×768 na x86_64, tekstowo na serialu i ARM/ARM64), ikony
w stylu AOSP Material, tapeta z białym węgorzem na ciemnozielonym
tle (`wallpaper status|set|off`, alias `tapeta`). Na pulpicie tylko
ikony aplikacji (32 ikony = 32 pliki `.desktop`); programy są
schowane w `/bin` i `/usr/bin`. Autorozmieszczanie ikon, menu
pulpitu, monitor zasobów po prawej, samoukrywający pasek zadań
(logo zamiast START, tylko uruchomione programy, po prawej głośnik
i `[Dzwiek: ..%]`, ikona aktywnego łącza `[LAN]`/`[Wi-Fi]`/
`[Modem USB]`, układ klawiatury, data i godzina), okna
z minimalizuj/maksymalizuj/zamknij, mysz i klawiatura PS/2.

Aplikacje: Terminal, Dyski (Disk Director), Sieć, Agenci AI,
Bezpieczeństwo, Pliki, Snake, Szachy, Brave, Zadania, Urządzenia,
Zainstaluj ArmaniOS, Midnight Commander, Archiwa, Atom, Programy,
nano, msedit, Zegar, Ustawienia, Remmina, PuTTY, Gemini, Grok,
Muse, ChatGPT, Proton Mail, GIMP, VLC, GOM Audio, Rufus i Dźwięk.

Każde okno GUI ma na dole pasek kontrolek: **pole wyboru jako
rozwijane menu** z opcjami i checkboxami oraz **przyciski `+`/`-`**
(dodaj/usuń, włącz/wyłącz — zależnie od programu). Wybór i przyciski
wykonują prawdziwe komendy programu; odpowiedniki tekstowe:
`gui dropdown|choose <wartosc>|plus|minus|status`,
`<aplikacja> gui ...`. Panel Agentów AI ma bogatszy układ: lista
agentów, dropdowny filtra/uprawnień/rodzaju/roli, przyciski
`+ Dodaj` / `- Usun` oraz odcisk SSH wybranego agenta.

**Brave** ma wygląd i funkcje prawdziwego Brave: karty (do 8),
pasek adresu, Shields/Rewards/VPN, zakładki, historia, pobieranie
na JRK, ustawienia, tryb prywatny, strona `brave://welcome`
(„Privacy. By Default.”). Strona domowa domyślnie
`https://pl.xhamster.com` (`brave home`, `brave homepage
[adres|reset]`); po instalacji homepage, ustawienia i zakładki
trwałe na JRK. Strony renderuje silnik HTML/CSS/JavaScript
(6.7, sekcja wyżej): `brave brave://engine-test` pokazuje DOM,
kolory CSS i mutacje JS; Rewards bez portfela BAT, VPN bez
WireGuard (włączenie = transport Tor). Zrzut strony domowej
z QEMU: [docs/brave-homepage.png](docs/brave-homepage.png).
W środowisku testowym sandboxa DNS zwraca adresy 198.18.x.x
i bezpośrednie połączenie TCP/TLS nie wychodzi na zewnątrz,
więc Brave uczciwie pokazuje `HTTP 0` i brak treści zamiast
udawać załadowaną stronę; adres i okno Brave są na zrzucie.

**Dyski (Disk Director)** w stylu Acronis: toolbar operacji, pasek
partycji, plan operacji i Zastosuj/Cofnij. Dysk live `/dev/sda`
zawsze chroniony (symulacja), prawdziwe edycje MBR tylko na dysku
docelowym `/dev/sdb`, weryfikowane odczytem; move bez kopiowania
danych, GPT tylko odczyt.

## Shell, użytkownicy i pliki

**armash** — domyślny shell na wzór bash: prompt
`armani@armanios:~$`, zmienne, aliasy (w tym `apt=getit`), historia,
potoki, przekierowania do JRK, `;`/`&&`/`||`, skrypty `.sh` jako
programy. Konta `root` i `armani` (hasła live `root`/`armani`),
`su`/`sudo`, `passwd`, `useradd`/`userdel`; po instalacji konta
i hasła trwałe. BusyBox: `ls cat echo cp mv rm mkdir ps kill grep
sed awk sh`.

Wirtualne drzewo: `/bin`, `/usr/bin`, `/usr/share/applications`,
`/usr/share/man/man1`, `/etc`, `/home/armani`, `/root`, `/var/log`,
`/proc`, `/dev`, `/opt`. Wykrywanie systemów plików po sygnaturach
(FAT, exFAT, NTFS, ext2/3/4, ISO9660, UDF, HFS+, APFS, btrfs, XFS,
F2FS, squashfs, JRK); obce FS tylko wykrywanie i metadane.

**JRK** — domyślny system plików ArmaniOS (DOS + Unix): bloki 512 B,
superblok `JRK1`, 64 inody, tryb Unix/uid/gid/mtime, atrybuty DOS,
długie nazwy + aliasy 8.3, jeden poziom katalogów. W live ramdysk
256 KiB w `/mnt/jrk`; po instalacji partycja dysku zapisywana
write-through. Konfiguracja w `system.cfg`/`agenci.cfg`
(`persist status|save|load|sync`). Dane JRK szyfrowane w spoczynku
ChaCha20 (nonce per plik, klucz z hasła KDF SHA-256);
`crypto status|lock|unlock|passwd`.

## Pakiety i programy

**getit/apt:** `update|list|search|show|install|remove|upgrade|
sources|drivers|gui`, zależności, newest-wins. Źródła sieciowe APT
wpięte (6.3): `apt update` pobiera przez HTTP/HTTPS indeksy
`InRelease`/`Release` i `Packages` (domyślnie Kali `kali-rolling`,
stare źródła zachowane; dodawanie: `sudo getit sources add`),
parsuje do indeksu RAM (max 96 wpisów), cache na JRK. Zawartości
`.deb` ze zdalnego repo system nie pobiera — pakiet tylko z indeksu
da się listować/szukać/podglądać. GUI **Programy** listuje getit
i pip ze statusami. **pip** dla natywnego Pythona (requests, numpy,
pandas, flask, pygame, pillow, matplotlib, bs4, cryptography,
pyserial, html5lib, dukpy). Pakiety językowe getit: `rust`,
`kotlin`, `ruby`, `nodejs`, `openjdk`, `html5`. Każda instalacja
getit/.deb/.exe/pip jest od razu klasyfikowana
kernel/userspace/hybryda (manifest JRK). Instalatory `.deb`
(nieskompresowane) i `.exe` (PE/COFF),
minimalna warstwa Win32/DOS (nie Wine ani DOSBox).

**Python:** natywny podzbiór w kernelu (REPL, `python -c`, skrypty
JRK, biblioteki math/random/time/os/sys/json/string i `armanios`).
**Cython** (`cython`, alias `c2py`) tłumaczy podzbiór C na Python;
poza podzbiorem zostawia komentarz TODO. **Biblioteki:** 26 w rejestrze
`libs` (libc, libm, libcrypto, libz, libjson, libxml, libsqlite,
libpng/libjpeg, libnet, libssl, libtor, libusb, libaudio, libgui,
libavcodec/libavformat, libamd*, libselinux 3.12, libbrowser,
libappclass, liblanguages, libagent).
**VirusTotal CLI** (`vt`) analizuje próbki offline; wysyłka wymaga
zgody człowieka dla konkretnej próbki i nie odbywa się automatycznie.

## Agenci AI jako administratorzy

Agenci są docelowo administratorami, ale zarządzanie agentami jest
wyłącznie ludzkie (root). Role `agent-admin`, `agent-operator`,
`agent-obserwator`; uprawnienia per agent: `odczyt`, `getit`,
`siec`, `dyski`, `power`, `security`, `kod`, `biblioteki`. Agenci
mogą aktywnie korzystać ze wszystkich bibliotek i programów
w granicach uprawnień, SELinux i audytu. Protokół
`@agent <komenda>` / `@agent:<nazwa> <komenda>`, odpowiedzi
`@agent-ok`/`@agent-denied`, walidacja, rate-limit, audyt.

Wbudowani: `local`, `biblioteczny`, `python`, `serial` (domyślnie
wyłączony), `dostawca`, `administrator`, `obserwator`,
`instalacyjny` oraz `network` i `script`. Dostawcy: OpenAI,
Anthropic Claude, Google Gemini, Meta AI, xAI Grok, Mistral,
DeepSeek, Qwen, Ollama, LM Studio, własny endpoint; klucz API tylko
w RAM. Agent `network` ma prawdziwy transport HTTP/HTTPS POST do
dostawcy (`agents ask`, `agents network status|probe|ask`).

**Każdy agent ma własną parę kluczy SSH Ed25519** (6.2): klucz
publiczny i odcisk w formacie OpenSSH
(`agents ssh list|show|pubkey|authorized|test`,
`sudo agents ssh regen`). Seed prywatny nigdy nie jest wypisywany;
w live tylko RAM, po instalacji w `agenci.cfg` zawinięty ChaCha20.
Regeneracja tylko człowiek/sudo, lockdown blokuje.

Samonauka agentów: wagi (materiał/mobilność/król/centrum)
aktualizowane po partiach szachów regułą TD (`agents learn`).
**Szachy** GUI i terminal z pełną logiką, agent vs agent, turniej,
PGN; **Snake** turowy. Aplikacje AI (Gemini/Grok/Claude/ChatGPT)
i Proton Mail mają GUI i sesje lokalne RAM — prawdziwe logowanie,
API i E2E niepodłączone.

## Sieć

Prawdziwy stack w kernelu: Ethernet, ARP, IPv4, ICMP, UDP, DHCP,
DNS (A/AAAA, fallback DNS-over-TCP), TCP, HTTP/1.0 GET/POST z obsługą
przekierowań, NTP (domyślnie **ntp.zegar.umk.pl**). Sterowniki:
e1000 (x86_64), virtio-net (ARM/ARM64). Firewall INPUT/FORWARD DROP,
audyt połączeń, agenci tylko z uprawnieniem `siec`. Stack
synchroniczny, jedno TCP naraz, brak serwera TCP.

**HTTPS:** TLS 1.3 (X25519, ChaCha20-Poly1305, SNI), magazyn CA
z 32 rootami Mozilla i weryfikacją łańcucha X.509 (RSA/ECDSA, SAN,
ważność); bez CRL/OCSP i CertificateVerify. **IPv6:** link-local,
SLAAC, NDP, ICMPv6, `ping6`, DNS AAAA; brak TCP/IPv6.
**Tor:** walidacja `.onion` v3, klient SOCKS5, daemon Tor z lokalnym
SOCKS5 127.0.0.1:9050, bootstrap, katalog i obwód guard→middle→exit;
transport do prawdziwej sieci przez upstream SOCKS5 (kernel nie ma
protokołu komórek Tor), bez upstream CONNECT odrzucane.

Narzędzia sieciowe i bezpieczeństwa są defensywne: audyt własnej
sieci, haseł i urządzeń; ofensywne polecenia odrzucane i audytowane.
Remmina i PuTTY mają ikony GUI; usb-modeswitch, macchanger i adb są
terminalowe. Transport SSH systemu jest loopback i niezgodny
z OpenSSH na drucie (klucze agentów mają format OpenSSH).

## Bezpieczeństwo: SELinux i szyfrowanie

**SELinux MAC targeted (6.4, interfejs userspace 3.12):** konteksty
`user:role:type:level`, tryby Enforcing (domyślnie), Permissive
i Disabled. Człowiek `unconfined_t`, root/sudo `sysadm_t`, kernel
`kernel_t`, agenci `agent_t`/`agent_admin_t`/`agent_observer_t`.
Komendy `selinux`, `sestatus`, `getenforce`, `setenforce`, `chcon`,
`restorecon`, `getsebool`, `setsebool`, `semanage`, `ausearch`,
`matchpathcon`, `ls -Z`, `id -Z`, `ps -Z` — każda z `-help` i man.
Sekrety (`secret_t`, `system.cfg`, `agenci.cfg`, klucze prywatne SSH)
niedostępne dla zwykłego użytkownika i agentów; zmiana polityki
tylko człowiek/root; lockdown blokuje osłabienie; odmowy w audycie
AVC. Tryb, booleany i etykiety trwałe na JRK. To natywny silnik
ArmaniOS, nie port Linux/libselinux ani binarna polityka `.pp`.

Do tego: stack canary, W^X/NX i SMEP/SMAP gdzie wspierane, walidacja
i rate-limit agentów, sumy integralności, lockdown, audyt
`security log`, szyfrowanie JRK ChaCha20, auto-update newest-wins.

## Sprzęt, instalator i ustawienia

Wykrywanie sprzętu przy boot i instalacji (`hardware`/`sprzet`/
`lshw`), sterowniki newest-wins, instalacja `.inf`. Legacy: ISA,
COM/LPT, PS/2, ATA/IDE, RTC, VGA/SVGA, floppy, Sound Blaster 16,
NE2000. Modern: NVMe, USB UHCI (prawdziwa enumeracja z hubami)
oraz EHCI/xHCI (status portów), Wi-Fi 6/6E/7 (parser beaconów
802.11 i WPA2-PSK; brak sterownika karty i firmware, więc skan
radiowy niedostępny), Bluetooth, GPU Intel/AMD/NVIDIA, Thunderbolt,
TPM 2.0, virtio — wiele klas to wykrywanie/rejestr. AMD64:
wykrywanie CPU AMD i SVM/AMD-V, skan PCI GPU/chipsetu,
`amd-info`/`amd-gpu`, biblioteki `libamd*`/`libhip` (bez akceleracji
amdgpu i hypervisora SVM). Dźwięk: AC97 PCM DMA, HDA i virtio-sound
wykrywanie, mikser GUI.

**Instalator** graficzny w live: język, klawiatura, dysk, partycje
ESP+HOOD+JRK, użytkownik/hasło, getit, sterowniki, sprzęt,
podsumowanie, postęp, reboot; prawdziwa instalacja ATA PIO w QEMU,
boot z dysku przetestowany. **Rufus/ArmaniRufus** tworzy bootowalny
nośnik (MBR/GPT, BIOS/UEFI, DD/ISO) z weryfikacją CRC32; zapis tylko
`sudo rufus write ZAPISZ`. **Zegar:** domyślnie Europe/Warsaw, 19 stref
z DST. **Język i klawiatura:** polski i angielski, układy `pl`,
`pl-qwertz`, `en-us`, `en-gb`; po instalacji trwałe na JRK.

Multimedia: GIMP GUI (płótno RAM, warstwy, filtry, eksport PPM/BMP),
VLC i GOM Audio GUI z playlistami do 32 pozycji. **VLC** ma
w rejestrze wszystkie obsługiwane kodeki wideo (29: H.261,
MPEG-1/2/4, H.264, H.265, H.266/VVC, VP8, VP9, AV1, Theora,
VC-1, RealVideo, MJPEG, ProRes, DNxHD, CineForm, FFV1, Dirac,
Hap, Lagarith, HuffYUV, FLV1, VP6, SVQ3, Indeo, Cinepak, AVS2,
LCEVC), a **GOM Audio** wszystkie kodeki audio (35: AAC, HE-AAC,
ALAC, MP1, MP2, MP3, FLAC, Vorbis, Opus, AC-3, E-AC-3, DTS,
DTS-HD, TrueHD, PCM, ADPCM, WMA, AMR-NB/WB, GSM, Speex, APE,
WavPack, TTA, DSD, ATRAC, RealAudio, Musepack, Shorten, QCELP,
EVRC, iLBC, G.711, G.722, G.726); do tego 11 kodeków obrazu,
razem **75 kodeków** (`codecs list wideo|audio|obraz`,
`vlc codecs`, `gom codecs`, `codecs show <kodek>`).
Rozpoznawanie kontenerów/kodeków po nagłówku i rozszerzeniu
(MP4/MKV/WebM/AVI/MOV/TS/ASF/FLV/RealMedia/Ogg/WAV/FLAC/MP3
i formaty audio). Playlisty obu odtwarzaczy:
`playlist list|add <plik>|remove <nr>|clear|shuffle on|off|
repeat off|one|all|save [plik.m3u]|load [plik.m3u]`
(zapis/odczyt M3U na JRK, domyślnie
`/mnt/jrk/vlc-playlist.m3u` i `/mnt/jrk/gom-playlist.m3u`),
do tego play/pauza/stop/next/prev/seek/głośność/tempo,
napisy i ścieżki w VLC oraz equalizer w GOM. MP3 i H.264 mają
prawdziwe parsery, ale nie dekodery próbek/pikseli; pozostałe
kodeki mają status wprost w rejestrze (`rejestr` = dekodera brak),
więc odtwarzanie skompresowanych plików to oś czasu i raport,
nie dekodowanie klatek/próbek.

## Struktura repozytorium

```text
arch/           boot i linker x86_64, ARM, ARM64 (+ aeabi.c)
boot/           HOOD BIOS (stage1/stage2) i HOOD UEFI
kernel/         kernel ROBIN i podsystemy w C (w tym silnik
                przeglądarki browser_engine.c)
user/           runtime userspace ring 3 (browser_runtime.c,
                app_runtime.c, browser.ld)
tools/          check_help.py, test_qemu.py,
                test_kernel_features.py, make_images.py,
                make_font.py, make_wallpaper.py, make_ca_store.py,
                make_startup_voice.py, make_usermode_probe.py
docs/           screenshoty systemu
private/        prywatny głos startowy (poza git)
AGENTS.md       zasady pracy nad projektem
CHANGELOG.md    wszystkie zmiany, wpis po każdym commicie
README.md       ten plik, zawsze od nowa jako całość
.gitlab-ci.yml  CI: check_help + test-qemu + test-interrupts
                + test-boot-memory + test-usermode + test-browser
                + test-appclass + test-languages + test-media + test-full
Makefile        make / make images / make test-* / make run-*
LICENSE         MIT, autor ArmaniJRK
```

Screenshoty: [pulpit](docs/pulpit.png), [agenci](docs/agenci.png),
[brave](docs/brave.png), [brave-engine](docs/brave-engine.png),
[brave-homepage](docs/brave-homepage.png), [dyski](docs/dyski.png),
[szachy](docs/szachy.png), [atom](docs/atom.png),
[installer](docs/installer.png), [rufus](docs/rufus.png),
[protonmail](docs/protonmail.png), [gimp](docs/gimp.png),
[vlc](docs/vlc.png), [zegar](docs/zegar.png),
[ustawienia](docs/ustawienia.png) i pozostałe w `docs/`.

## Czego NIE ma (uczciwie)

- Testowane tylko w QEMU; brak testu na prawdziwym sprzęcie
  i bootu z prawdziwego USB.
- Userspace ring 3/ELF jest tylko na x86_64: jeden proces naraz,
  bez schedulera, VFS loadera, PIE/dynamic linking i pełnego
  syscall ABI (tylko `read`/`write`/`exit`); logika aplikacji
  i języków działa w userspace ring 3, ale compositor GUI,
  framebuffer i usługi uprzywilejowane zostają w kernelu
  (model hybrydowy), a pełne aplikacje GUI nie są osobnymi
  procesami z własnymi oknami. Sprzętowe IRQ są zamaskowane (PIC remapowany na
  32–47, stuby robią EOI), wejście działa pollingiem, PIT ~100 Hz.
  Alokator stron adresuje alokacje poniżej 1 GiB (bitmapa sięga
  4 GiB); SMEP/SMAP włączane tylko, gdy CPU je zgłasza.
- Stan live w RAM znika po reboot (po instalacji JRK i konfiguracja
  trwałe); JRK jeden poziom katalogów; obce FS tylko
  wykrywanie/metadane.
- Jedno TCP naraz, brak serwera TCP i TCP/IPv6; TLS tylko 1.3
  ChaCha20, bez CRL/OCSP i CertificateVerify; Tor bez protokołu
  komórek (upstream SOCKS5); Wi-Fi bez sterownika karty (parser
  i WPA2-PSK są, asocjacji brak); Bluetooth wykrywanie; USB
  enumeracja tylko UHCI; transport SSH niezgodny z OpenSSH na drucie;
  getit pobiera indeksy APT, ale nie zawartości `.deb` ze zdalnego
  repo, bez weryfikacji podpisu InRelease.
- Silnik przeglądarki to podzbiór HTML/CSS/JS: bez JIT, modułów,
  `fetch`/XHR, canvas, obrazów/wideo i zasobów zewnętrznych;
  dokument do 16 KiB, skrypt inline do 1,5 KiB. Brave Rewards bez
  portfela BAT; VPN bez WireGuard. Aplikacje AI i Proton bez
  prawdziwego logowania/API/E2E.
- Bez dekoderów wideo/audio mimo rejestru 75 kodeków — MP3/H.264
  tylko parsery, pozostałe status `rejestr`; GIMP bez XCF.
- SELinux to natywny silnik MAC zgodny z interfejsem userspace 3.12,
  nie port Linux/libselinux; JRK bez xattr.
- Win32/DOS i Python to minimalne podzbiory; Cython tłumaczy tylko
  podzbiór C; Rust/Kotlin/Ruby/Java/Node.js to podzbiory ArmaniOS
  na silniku JS Brave (bez pełnego rustc/JVM/CRuby/V8, crate/gem/
  npm/Maven); samonauka to proste wagi TD.
- ARM/ARM64: pulpit tekstowy, brak live install, zapisu dysku
  i AC97 (głos startowy i sowa tam nie grają); silnik
  przeglądarki, aplikacji i języków działa tam w kernelu
  jako fallback.
