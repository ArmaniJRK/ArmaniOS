# ArmaniOS — kernel ROBIN 8.5

[English version](README.en.md) · [CHANGELOG](CHANGELOG.md) · [CHANGELOG (EN)](CHANGELOG.en.md)

ArmaniOS to system operacyjny budowany od zera według specyfikacji
Armaniego, funkcja po funkcji. Jeden bare-metalowy kernel w C o nazwie
**ROBIN** (aktualna wersja **8.5**) obsługuje trzy architektury
(x86_64, ARM, ARM64), a instalowalne wydanie Linux cztery
platformy (amd64, arm64, armhf, riscv64; rejestr: `platform list`),
pulpit graficzny, shell **armash**, menedżer pakietów **getit**
(alias `apt=getit`), własny system plików **JRK**, agentów AI jako
administratorów, sieć TCP/IP z HTTPS, IPv6 i Torem, **SELinux
MAC targeted**, **userspace ring 3 z loaderem ELF64** (x86_64)
**silnik przeglądarki HTML/CSS/JavaScript** napędzający Brave,
**klasyfikację aplikacji kernel/userspace/hybryda** z runtime
aplikacji ring 3, **języki Rust, Kotlin, Ruby, JavaScript,
Java, Node.js i HTML** w userspace, **75 kodeków
multimedialnych i playlisty VLC/GOM**, **pełną
funkcjonalność sklasyfikowanych programów** (wszystkie 263
programów `/bin` mają klasyfikację, zależności bibliotek
i pakietów getit/pip, audyt `appclass full` i dociąganie
brakujących pakietów `appclass ensure`), **wszystkie
zabezpieczenia wbudowane w kernel** (W^X/NX, SMEP/SMAP/UMIP,
retpoline/CET, IBRS/STIBP/SSBD/IBPB, CSPRNG, integralność
obrazu, filtr syscalli ring 3, SELinux, lockdown) oraz
**biblioteki cross-językowe** (`crosslib`: jedno ABI dla
C, Pythona, Rusta, Kotlina, Ruby, JavaScript, Javy, Node.js
i HTML, ten sam wynik w każdym języku; runtime ring 3
na x86_64, fallback kernela na ARM/ARM64) oraz **Google
Cloud CLI** (`gcloud`/`gsutil`/`bq`, pakiet getit
`google-cloud-cli`: konfiguracja projektu/konta/regionu,
token OAuth2 tylko w RAM, prawdziwe wywołania Google API
przez HTTPS oraz ładowanie kluczy publicznych SSH agentów
do Google Cloud OS Login), **git-repo** (`repo`/`git-repo`,
pakiet getit `git-repo`: zarządzanie wieloma repozytoriami
git manifestem XML jak w Androidzie — init/sync/list/status/
manifest w `/mnt/jrk/.repo`), **git** (lokalne repozytorium
`/mnt/jrk/.git` z łańcuchem commitów SHA-256, pakiet getit
`git`) oraz **dostęp agentów AI do git, git-repo, gcloud,
każdego języka programowania, bibliotek i wszystkich
programów** pod osobnymi uprawnieniami `git`/`gcloud`/
`jezyki`/`biblioteki`/`programy` i audytem każdego wykonania
(`agents access`), **system ukierunkowany na zarządzanie
przez agentów** (**AgentOS**, `agentos`/`agentctl`: cele
i kolejka zadań systemu, polityka autonomii
`manual|supervised|agent-managed`, wykonanie przez
uprawnienia/SELinux/audyt, weto człowieka) z **algorytmami
samonauki każdego agenta do wszystkiego** (bandyta
UCB/epsilon-greedy, Q-learning/TD, EMA, Elo dla **24 dziedzin
całego systemu**; każda komenda agenta — sukces, odmowa
uprawnień i nieznana komenda — uczy profil we właściwej
dziedzinie, nie tylko szachy/Snake) oraz
**szachy agent-agent** (`agentos chess`, turniej/liga,
minimax alfa-beta i wagi TD po partii), **ulepszanie systemu
przez agentów przy jak najmniejszych zasobach**
(`agentos optimize`: tryb eco, batch zapisów nauki na JRK,
małe bufory, tanie audyty z kosztem w bajtach) i **Snake
agentów** (`agentos snake turniej`, `snake auto`: każdy agent
gra sam BFS-em do jedzenia albo zachłannie, stałe bufory,
limit kroków) oraz **pełne modele LLM każdego agenta**
(`agentos llm`: otwarte wagi Llama/Mistral/Qwen/DeepSeek lokalnie
przez Ollama w wydaniu Linux, modele zamknięte Claude/Gemini/
Grok/Codex przez API z kluczem użytkownika), **skrypty
i programy agentów we wszystkich językach** (`agentos code`:
agent tworzy skrypt, kompiluje i uruchamia programy
z bibliotek i repozytoriów — armash/Python/Cython/C/Rust/
Kotlin/Ruby/JavaScript/Node.js/Java/HTML w kernelu, prawdziwe
kompilatory gcc/g++/rustc/go/javac/kotlinc/node/ruby/perl/php/
lua w wydaniu Linux), **uczenie innych agentów na
błędach** (wspólny rejestr lekcji: błąd jednego agenta obniża
Q dziedziny pozostałych i ostrzega przed powtórzeniem komendy)
oraz **agentów wbudowanych w kernel i jednocześnie
użytkowników** (`agent-<nazwa>`, jedna tożsamość, dwa widoki;
`agentos identity`), którzy **uczą innych z doświadczenia**:
agent, który już coś zrobił, dzieli się sukcesem z nowicjuszami
dziedziny (rejestr doświadczenia, `agentos learn experience`)
oraz **poprawione
GUI aplikacji**: żółto-zielony
motyw okien (żółte tła i pola wyboru, zielone paski tytułu,
ramki i przyciski), rozwijane menu pola wyboru oraz klikalne
przyciski `+`, `-` i `Wykonaj` w każdej aplikacji
z interfejsem. Przy starcie lokalny build może odtwarzać prywatny
głos Armaniego, a przy zamykaniu systemu pohukuje syntezowana
**sowa** („hu-hu” przez AC97).

System działa jako live z RAM i da się zainstalować graficznym
instalatorem na dysk albo pendrive. Po instalacji konta, hasła,
ustawienia, agenci i ich klucze SSH są trwałe na partycji JRK dysku
i wracają po reboot.

![Pulpit ArmaniOS](docs/pulpit.png)

## Wydanie 7.0.0

Aktualne publiczne wydanie to **czyste ISO bez prywatnego głosu
startowego**, zbudowane wyłącznie z kodu z repozytorium.
Poprzednie wydanie v6.5.0 zastępuje wydanie v7.0.0:

- plik: `ArmaniOS_ROBIN_v7.0.0.iso`
- suma SHA256 podawana jest razem z plikiem ISO w notatkach wydania
  (`release-notes-v7.0.0.md`) oraz w pliku
  `ArmaniOS_ROBIN_v7.0.0.iso.sha256`
- ISO bootuje przez BIOS (El Torito) i UEFI; ten sam obraz live
  działa też jako dysk bootowalny BIOS+UEFI (partycja ESP)
- prywatny asset `private/startup_voice.h` jest poza git
  (`.gitignore` obejmuje `private/`, `build/`, `*.iso`, `*.img`);
  obrazy zbudowane lokalnie z tym assetem zawierają głos i **nie**
  nadają się na publiczny release — ISO wydania budowane jest po
  czasowym odsunięciu assetu i zweryfikowane bootem w QEMU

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
gzip+chunked (7.0) oraz wszystkie zabezpieczenia wbudowane
w kernel i biblioteki cross-językowe `crosslib` (7.1)
oraz Google Cloud CLI `gcloud`/`gsutil`/`bq` (7.2) oraz
żółto-zielone GUI z rozwijanymi menu i przyciskami
`+`/`-`/`Wykonaj` (7.3) oraz klucze SSH agentów ładowane
do Google Cloud OS Login (7.4) oraz git-repo `repo`/`git-repo`
z manifestem XML (7.5) oraz git i dostęp agentów do git/
git-repo/gcloud/języków/bibliotek/wszystkich programów pod
uprawnieniami i audytem (7.6) oraz AgentOS: system
zarządzany przez agentów, samonauka każdego agenta do wszystkiego (24 dziedziny)
i szachy agent-agent (7.7) oraz wsparcie innych platform
ARM/arm64/armhf/riscv64: rejestr `platform` w kernelu
i wieloplatformowa budowa instalowalnego wydania Linux
`linux/build-iso.sh` (7.8) oraz agenci ulepszający system
przy jak najmniejszych zasobach (`agentos optimize`, eco)
i grający w Snake (`agentos snake`, 7.9, po wydaniu v7.0.0).
Wydanie v7.0.0 obejmuje etapy 6.6–7.0
i zastępuje poprzednie publiczne wydanie v6.5.0.
Pełna historia: [CHANGELOG.md](CHANGELOG.md).

## Wydanie Linux na laptop, VM i inne platformy (amd64/arm64/armhf/riscv64)

Obok bare-metalowego kernela ROBIN (testowanego w QEMU) repo ma
**instalowalne wydanie Linux oparte o Debian 13 (trixie)** — do
normalnej instalacji na starym laptopie, maszynie wirtualnej
albo sprzęcie ARM, gdzie główną rolę pełnią agenci, a Armani
loguje się raz na jakiś czas. Platformy (rejestr w kernelu:
`platform list|show <arch>|current|test`):

| Platforma | Przeglądarka | Boot | Uwagi |
|---|---|---|---|
| amd64 (x86_64) | **Brave** z oficjalnego repo (wtyczki Chromium) | BIOS + UEFI | laptop/VM, mikrokod Intel/AMD |
| arm64 (aarch64) | **Brave** z oficjalnego repo arm64 | UEFI / U-Boot | laptopy ARM, VM, SBC z UEFI |
| armhf (ARMv7) | Chromium z Debiana (Brave nie wydaje armhf) | UEFI / U-Boot | lekkie SBC; Raspberry Pi wymaga firmware producenta |
| riscv64 | Chromium z Debiana | UEFI / U-Boot | eksperymentalne; kernel ROBIN bez portu riscv64 |

Każda platforma daje **VLC** do muzyki i wideo, **GIMP** do
edycji zdjęć w GUI, lekki pulpit **LXDE** jako domyślny (XFCE
jako alternatywa w LightDM; live loguje konto `armani`
automatycznie prosto do LXDE), menedżer pakietów **aptitude**
obok apt, NetworkManager, PipeWire i graficzny instalator
**Calamares** (ikona „Zainstaluj ArmaniOS na dysk” na pulpicie
live). Pulpit LXDE (i XFCE) ma **tapetę z białym węgorzem**
na ciemnozielonym tle (`/usr/share/backgrounds/armanios/`,
konfiguracja PCManFM i LightDM w overlay) oraz **wszystkie
32 aplikacje GUI z pulpitu ROBIN** jako ikony `.desktop`
(`linux/overlay/etc/skel/Desktop/`, kopiowane do konta
`armani` i przez Calamares do zainstalowanego systemu):
Terminal, Dyski, Sieć, Agenci AI, Bezpieczeństwo, Pliki,
Snake, Szachy, Brave, Zadania, Urządzenia, Zainstaluj
ArmaniOS, Midnight Commander, Archiwa, Atom, Programy, nano,
msedit, Zegar, Ustawienia, Remmina, PuTTY, Gemini, Grok,
Muse, ChatGPT, Proton Mail, GIMP, VLC, GOM Audio, Rufus
i Dźwięk — plus dodatkowe Aptitude, Edytor tekstu i Zdjęcia
(razem 37 ikon, z ikonami Zasoby i **Wine** —
`wine`/`wine64`/`wine32:i386`/`winetricks` do programów
Windows `.exe`, ikona Wine otwiera `winecfg`; na amd64
z architekturą i386). Ikony pulpitu są **oryginalne**:
natywne ikony pakietów Debiana (Brave, VLC, GIMP, Audacious,
GNOME Disks, Remmina, PuTTY, Calamares itd.) oraz oryginalne
logo ChatGPT, Gemini, Grok, Muse, Proton Mail, Atom, Rufus,
GOM i Wine w `usr/share/icons/hicolor/128x128/apps/`
(`armani-*.png`). Po prawej stronie pulpitu
LXDE działa **widget zasobów systemu (Conky)**: zegar z datą,
wykresy i paski CPU/RAM, dysk, sieć (pobieranie/wysyłanie)
i najcięższe procesy (odświeżanie co 2 s — eco, połowa
wybudzeń); startuje automatycznie z sesją
(`etc/skel/.config/autostart/`, konfiguracja
`etc/skel/.config/conky/conky.conf`), a ikona Zasoby pozwala
go uruchomić ponownie. Funkcjonalność aplikacji GUI wzmacniają
stosy i biblioteki z Debiana: **FFmpeg + GStreamer**
(plugins-base/good/libav) i **mpv** do kodeków audio/wideo,
ImageMagick do grafiki, File Roller i p7zip do archiwów,
GParted i Baobab do dysków, GVFS/Tumbler/ffmpegthumbnailer
do podglądów plików, Mesa/Vulkan do grafiki 3D, CUPS
i Simple Scan do drukarek i skanerów, Blueman/BlueZ do
Bluetooth oraz fonty Noto. Każda ikona uruchamia prawdziwy program
wydania Linux, nie atrapę: Dyski to GNOME Disks, Sieć to
edytor połączeń NetworkManager, Bezpieczeństwo to zapora
Gufw, Snake to `nsnake`, Szachy to XBoard z GNU Chess,
Zadania to LXTask, Urządzenia to HardInfo, Archiwa to
Xarchiver, Atom (wycofany) zastępuje edytor kodu Geany,
Programy to Synaptic, msedit zastępuje `micro`, Zegar to
GNOME Clocks, GOM Audio to Audacious, Rufusa zastępuje
GNOME Multi-Writer (zapis ISO na USB), Dźwięk to
pavucontrol, a Midnight Commander, nano, Remmina i PuTTY
to te same programy z Debiana; odpowiednik jest uczciwie
nazwany w polu `Comment` każdego pliku `.desktop` — to
programy Debiana, nie natywne aplikacje kernela ROBIN.
Gemini, Grok, Muse, ChatGPT i Proton Mail otwierają się
przez `armani-webapp` w Brave (amd64/arm64) albo Chromium
(armhf/riscv64) na ich prawdziwe adresy. Agenci działają jako usługa systemd `armani-agents`
(rejestr agentów, **samonauka do wszystkiego** — 24 dziedziny,
`armani-agents learn raport|agent|train|reward`, trening dziedzin
i nauka z LLM/optimize/sysinfo/szachów/Snake, `optimize` eco —
audyt RAM/load/dysk i bezpieczne tweaki jak `vm.swappiness=10`
z overlay `etc/sysctl.d/99-armanios-eco.conf`, trening demona
tylko przy load mniejszym niż liczba CPU; audyt; konto `agents`
z ograniczonym sudo na apt-get/aptitude/systemctl), komenda
`armani-agents list|learn raport|train|llm list|status|pull|chat|chess|snake|optimize|audit|sysinfo`.
**Modele LLM agentów (8.0):** runtime **Ollama** (usługa systemd
`ollama`, oficjalny tarball w ISO amd64/arm64) uruchamia pełne
otwarte wagi lokalnie — `llama`→`llama3.2:3b`, `mistral`→
`mistral:7b`, `qwen`→`qwen2.5:7b`, `deepseek`→`deepseek-r1:7b`,
`local`/`operator`→`qwen2.5:3b`; wagi pobiera raz
`armani-agents llm pull [agent|all]` (kilka GB na model, do
`/var/lib/armani-agents/ollama-models`, nie pakujemy ich do ISO),
rozmowa: `armani-agents llm chat <agent> <prompt>`. Modele
zamknięte — `claude`, `gemini`, `grok`, `codex` — działają przez
ich API (Anthropic / Google / xAI / OpenAI) z kluczem użytkownika
w zmiennej środowiskowej (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`,
`XAI_API_KEY`, `OPENAI_API_KEY`); ich wag nie ma w ISO ani
kernelu, bo są zamknięte. Nazwy modeli i adresy API zmienia
`/etc/armani-agents/llm.json`. Na armhf/riscv64 nie ma binarki
Ollama — tam agenci działają tylko przez API. Kernel ROBIN
trzyma rejestr `agentos llm` i nie ładuje wag LLM. Budowa ISO:
`linux/build-iso.sh <amd64|arm64|armhf|riscv64>` (obca
architektura przez debootstrap --foreign + qemu-user-static;
`arch/amd64/build-iso.sh` to wrapper zgodności), wspólny overlay:
`linux/overlay/`, instrukcje: [docs/INSTALACJA-PLATFORMY.md](docs/INSTALACJA-PLATFORMY.md)
i [docs/INSTALACJA-AMD64.md](docs/INSTALACJA-AMD64.md).
W korzeniu każdego ISO leżą `release-notes.md` (źródło:
`linux/release-notes.md`, kopia także w zainstalowanym systemie
w `/usr/share/doc/armanios/release-notes.md`) oraz `iso.sha256`
z sumami SHA256 ładunku live (`live/filesystem.squashfs`,
kernel, initrd, notatka; weryfikacja z zamontowanego obrazu:
`sha256sum -c iso.sha256`). Suma całego pliku ISO nie może być
w środku tego samego ISO, więc budowa zapisuje ją obok obrazu
w `ArmaniOS_<arch>.iso.sha256` (kopia `iso.sha256`) i dopisuje
do zewnętrznej kopii `release-notes.md` przeznaczonej do release.
Uczciwie: to Debian z nakładką ArmaniOS, nie kernel ROBIN na
prawdziwym sprzęcie; obraz nie ma podpisu Secure Boot (na części
laptopów trzeba go wyłączyć), konto live to `armani`/`armani`
(zmień po instalacji), agenci wydania Linux to lokalny rejestr +
samonauka do wszystkiego (24 dziedziny) + audyt + modele LLM (Ollama lokalnie po `llm pull`, API z kluczem), a obrazy
armhf/riscv64 nie były testowane na fizycznym SBC. Obraz amd64
bootowano w QEMU do sesji LXDE (LightDM autologin, `lxsession`,
`openbox`, `lxpanel` działają, `systemctl is-system-running`
zwraca `running`); instalacja Calamares na prawdziwym laptopie
nadal wymaga potwierdzenia na sprzęcie. Budowa ISO wymusza
`umask 022` i normalizuje uprawnienia rootfs/overlay — host
z umask 0007 i katalogiem setgid dawał `/etc`, `/usr`, `/var`
jako 2770, przez co dbus/LightDM/sesja padały i live kończył
się na tty1.

## Zasady projektu

- **Jeden kernel ROBIN, aktualizowany w miejscu.** Wersja rośnie
  o 0.1 na etap; nigdy nie ma dwóch kerneli naraz.
- **Newest-wins, bez dublowania.** Jedno urządzenie ma jeden aktywny
  sterownik, pakiet jedną wersję; starsza lub równa wersja jest
  odrzucana jako duplikat.
- **Każdy program ma `-help` i stronę `man`.** Pilnuje tego
  `tools/check_help.py` (obecnie 263 programy w `/bin`, 277 stron
  man; kontrola obejmuje też komendy pakietów getit oraz parę
  ikony pulpitu ↔ pliki `.desktop`).
- **GUI odpowiada realnym komendom**, nie makietom. Okna mają
  żółto-zielony motyw, pola wyboru w programach GUI to
  rozwijane menu (dropdown), a akcje wykonują klikalne
  przyciski `+`, `-` i `Wykonaj`.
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
  test-browser test-appclass test-languages test-media test-full
  test-security test-crosslib test-gcloud test-gui
  test-gitrepo test-agents-access test-agentos test-platforms`);
  commity lokalne, push wykonuje Armani z Termuxa.

## Architektury, budowanie i uruchamianie

| Architektura | Maszyna QEMU | Uwagi |
|---|---|---|
| x86_64 / AMD64 | Multiboot / HOOD BIOS / HOOD UEFI | framebuffer 1024×768, PS/2, ATA, PCI, AC97 |
| ARM (32-bit) | `virt`, Cortex-A15, PL011 | pulpit tekstowy, virtio |
| ARM64 | `virt`, Cortex-A57, PL011 | pulpit tekstowy, virtio |
| riscv64 | — (wydanie Linux, UEFI/U-Boot) | kernel ROBIN bez portu, plan |
| i386 | HOOD BIOS stage1/2 | legacy, kernel wymaga x86_64 |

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
make test-security     # zabezpieczenia kernela: W^X/CSPRNG/integralnosc/lockdown
make test-crosslib     # biblioteki cross-jezykowe: ABI + most FFI jezykow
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
`check_help` i `check_full`, a potem jedną komendą
`make QEMU_TIMEOUT=120 FEATURE_TIMEOUT=180
test-qemu test-interrupts test-usermode
test-browser test-appclass test-languages test-media test-full
test-security test-crosslib test-gcloud test-gui test-gitrepo
test-agents-access test-agentos test-platforms`
(boot trzech architektur, funkcje kernela x86_64 i silnik
przeglądarki). Wzorce wersji w testach QEMU
(`gcloud`/`repo`/`git version`) są niezależne od numeru
wydania kernela, bo te programy raportują `KERNEL_VERSION`
— podbicie wersji ROBIN nie wywraca już testów CI. Boot obrazu live przez BIOS oraz UEFI/OVMF
(`make BOOT_TIMEOUT=180 test-boot-memory`) jest osobnym jobem
`allow_failure`: na runnerze GitLaba QEMU nie bootuje obrazu
dysku przez BIOS (transkrypt seriala 0 B, timeout bez promptu
armash), mimo że testy `-kernel` przechodzą, a lokalnie
`boot-memory` przechodzi dla BIOS i UEFI — job raportuje więc
wynik, ale nie blokuje pipeline. Runner GitLaba działa w QEMU
TCG bez KVM, więc timeouty bootu są dłuższe niż lokalnie, a test
`boot-memory` jest odporny na wolny start: wysyła Enter co 3 s,
żeby ominąć 5-sekundowe menu HOOD BIOS, bootuje obraz dysku
w trybie snapshot (bez blokady pliku i mutacji obrazu), po
timeoucie próbuje jeszcze ISO przez CD-ROM (El Torito) i przy
błędzie pokazuje log firmware SeaBIOS z debugcon (port 0x402)
oraz rozmiar transkryptu seriala i kod wyjścia QEMU. Liczba sektorów kernela w stage2 HOOD jest
patchowana za unikalnym znacznikiem `HOODKSEC` i weryfikowana
przy budowie obrazów (`tools/make_images.py`), niezależnie od
układu sekcji starszego linkera z Debiana. Zerowanie zmiennych
automatycznych (`-ftrivial-auto-var-init=zero`) Makefile włącza
warunkowo: probe kompiluje plik testowy i na starszym clangu
z Debiana dokłada wymagane
`-enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang`,
a kompilator bez wsparcia flagi nie dostaje jej wcale — dzięki
temu build przechodzi i na nowym clangu/gcc, i w CI GitLaba.
Starszy clang z Debiana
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

## Klasyfikacja aplikacji, języki, pełna funkcjonalność, biblioteki cross-językowe, Google Cloud CLI, git-repo, git i AgentOS (6.8, 7.0, 7.1, 7.2, 7.4, 7.5, 7.6, 7.7)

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
obejmuje **wszystkie 263 programy `/bin`** oraz komendy
pakietów getit i aliasy — razem 277 wpisów (kernel 54,
userspace 156, hybryda 67). Każdy program ma określone
**zależności**: biblioteki systemowe z rejestru `libs`
(32 biblioteki, np. Brave: `libbrowser libnet libssl`,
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

**Biblioteki cross-językowe (7.1, `crosslib`/`xlib`,
`libcross`):** jedno kanoniczne ABI bibliotek systemowych —
`sha256`, `md5`, `sha1`, `base64_encode/decode`, `crc32`,
`json_get`, `json_valid`, `xml_text`, `kv_set`, `kv_get`,
`sqrt1000`, `random_hex` (CSPRNG kernela), `version`, `upper`
— dostępne z każdego języka systemu tym samym zestawem
funkcji i tym samym wynikiem: C
(`crosslib_call("sha256", "abc", 0, out, sizeof(out))`),
Python (`armanios.sha256("abc")`,
`armanios.crosslib("crc32", "123456789")`), Rust
(`armanios::sha256("abc")`), Kotlin/Ruby/Java
(`ArmaniOS.sha256("abc")`), JavaScript
(`armanios.sha256("abc")`), Node.js
(`require("armanios").sha256("abc")`) i HTML
(`{{crosslib:sha256:abc}}` podstawiane przy renderze
w Brave). Komendy: `crosslib list|langs|show <fn>|call <fn>
[arg...]|bindings <język>|test`; próbki każdego języka
(`rustc sample`, `kotlin sample`, …) drukują też
`sha256=ba7816bf…` z tego ABI, a dziedzina agentów
`armanios.crosslib` działa przez uprawnienia i audyt
(call/test wymaga uprawnienia `kod`). Uczciwie o mechanice:
języki userspace to podzbiory wykonywane silnikiem Brave
w ring 3, więc wywołanie crosslib z literałem stringa
rozwiązuje most FFI kernela przy transpilacji i wstawia
literał wyniku; czysta logika programu dalej działa w ring 3.
Python i C wołają to samo ABI bezpośrednio. To nie jest
dynamiczne linkowanie `.so`/`.dll` ani pełne upstream
runtime języków.


**Google Cloud CLI (7.2, `gcloud`/`gsutil`/`bq`, `libgcloud`,
pakiet getit `google-cloud-cli`, klasyfikacja userspace,
bez ikony pulpitu):** `gcloud version|info|status`,
konfiguracja `gcloud config list|set project|account|
compute/region|compute/zone <wartość>|get-value|unset`
(zapis na JRK `/mnt/jrk/gcloud.cfg`, domyślnie region
`europe-central2`), uwierzytelnienie tokenem OAuth2
`gcloud auth list|login|set-access-token <token>|
print-access-token|revoke` (token tylko w RAM, maskowany
w raportach, nigdy na dysk ani do audytu; agent: uprawnienie
`security`), prawdziwe wywołania Google API przez HTTPS
(TLS 1.3, magazyn CA, nagłówek `Authorization: Bearer`):
`gcloud projects list|describe [id]`,
`gcloud compute instances list`, `gcloud storage ls`,
`gcloud iam service-accounts list`, `gcloud services list`,
`gsutil ls` (buckety) i `bq ls` (datasety BigQuery) oraz
`gcloud components list|test`; dziedzina agentów
`armanios.gcloud`.

**Klucze SSH agentów do cloud (7.4):**
`gcloud compute ssh-keys list|status|upload [agent|all]`
(alias `gcloud compute os-login ssh-keys add [agent|all]`
i `gcloud ssh-keys upload`) ładuje klucze **publiczne**
Ed25519 agentów do Google Cloud OS Login API
(`POST oslogin.googleapis.com/v1/users/<konto>:
importSshPublicKey?projectId=<projekt>`, token Bearer).
Konto bierze z `gcloud config set account <e-mail>`,
projekt z `gcloud config set project <id>`, token
z `gcloud auth set-access-token <token>`; bez konta,
projektu albo tokena komenda przygotowuje klucze i mówi
wprost, czego brakuje — nie udaje wysyłki. Klucze prywatne
(seedy) nigdy nie wychodzą z ArmaniOS, stan udanej wysyłki
(nazwa/odcisk/projekt/konto) zapisuje się na JRK
`/mnt/jrk/gcloud-ssh.cfg`, wysyłka jest audytowana,
a agent wykonujący upload wymaga uprawnienia `gcloud`.
Po załadowaniu klucze działają na instancjach Compute
z włączonym OS Login dla tego konta. Uczciwie: to nie pełny upstream Google
Cloud SDK — bez interaktywnego logowania OAuth
w przeglądarce (token podaje użytkownik, np.
z `gcloud auth print-access-token` na zalogowanym
komputerze), bez komponentów binarnych (kubectl osobno)
i większości grup komend; w sandboxie QEMU ruch wychodzący
może być blokowany i wtedy komenda raportuje błąd transportu.

**git-repo (7.5, `repo`/`git-repo`, `libgitrepo`, pakiet
getit `git-repo`, klasyfikacja userspace, bez ikony pulpitu):**
narzędzie `repo` Google do zarządzania wieloma repozytoriami
git manifestem XML (jak Android): `repo init -u
<url-manifestu.xml> [-b gałąź] [-m plik.xml]` zapisuje
konfigurację w `/mnt/jrk/.repo/config`, `repo sync [projekt]
[-jN]` pobiera manifest.xml przez HTTP/HTTPS, parsuje
`remote`/`default`/`project`, zapisuje listę projektów
w `.repo/projects.txt` i markery projektów w `.repo/`,
`repo list|forall|status|manifest` pokazuje projekty z adresami
remote i revision, `repo manifest import <plik.xml>` importuje
manifest z JRK, `repo sample` zapisuje przykładowy manifest
offline (ArmaniOS i dyskretny-komunikator z GitHuba Armaniego),
`repo test` to selftest parsera; dziedzina agentów
`armanios.gitrepo` (init/sync wymaga uprawnienia `git`).
Stan trzymany jest w RAM i na JRK, gdy zamontowany. Uczciwie:
to nie pełny upstream git-repo — ArmaniOS nie ma jeszcze
protokołu git (clone/fetch/push obiektów pack), więc sync
przygotowuje strukturę `.repo` i listę projektów, ale nie
klonuje zawartości repozytoriów; manifest z repozytorium git
(np. `android.googlesource.com/platform/manifest`) trzeba
podać jako bezpośredni URL pliku `.xml` albo zaimportować z JRK.

**git (7.6, `git`, `libgit`, pakiet getit `git`, klasyfikacja
userspace, bez ikony pulpitu):** lokalne repozytorium na JRK
`/mnt/jrk/.git` (HEAD/config/index/log/branches):
`git init|status|add <plik>|commit -m <tekst>|log|branch
[nazwa]|checkout [-b] <gałąź>|config user.name/user.email|
remote add origin <url>|show|diff|test|version`. Hash commita
to SHA-256 rodzica, gałęzi, wiadomości i zawartości indeksu
(łańcuch commitów jak w git, format `.git` ArmaniOS).
Dziedzina agentów `armanios.git`; odczyty (status/log/branch/
show/diff) wymagają uprawnienia `odczyt`, zapisy uprawnienia
`git`. Uczciwie: bez protokołu sieciowego git
(clone/fetch/push obiektów pack), merge/rebase i zgodności
formatu obiektów z upstream; `remote origin` jest zapisywany
w config, ale push/pull nie wysyłają danych — do wielu
repozytoriów służy `repo sync` (manifest XML).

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

Każde okno GUI ma **żółto-zielony motyw**: żółte tło okna i pola
wyboru, zielony pasek tytułu, zielone ramki oraz zielono-żółte
przyciski. Dotyczy to także okien specjalnych (Brave, Atom,
Dyski, Programy, Szachy, GIMP, VLC, GOM, Rufus i Agenci),
terminala, monitora zasobów, paska zadań i menu start.
Na dole każdego okna aplikacji jest pasek kontrolek: **pole
wyboru jako rozwijane menu** z opcjami i checkboxami oraz
**klikalne przyciski `+`, `-` i `Wykonaj`** (dodaj/usuń,
włącz/wyłącz zależnie od programu; `Wykonaj` stosuje wybraną
wartość z menu). Klik myszą działa w pole wyboru, opcje
rozwiniętego menu i wszystkie trzy przyciski. Wybór i przyciski
wykonują prawdziwe komendy programu; odpowiedniki tekstowe:
`gui dropdown|choose <wartosc>|plus|minus|action|status|theme`,
`<aplikacja> gui ...` oraz `gui <aplikacja> ...`. Panel
Agentów AI ma bogatszy układ: lista agentów, dropdowny
filtra/uprawnień/rodzaju/roli, przyciski `+ Dodaj` / `- Usun`
oraz odcisk SSH wybranego agenta. Zrzut z otwartym menu:
[docs/gui-zolty-zielony.png](docs/gui-zolty-zielony.png).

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
poza podzbiorem zostawia komentarz TODO. **Biblioteki:** 32 w rejestrze
`libs` (libc, libm, libcrypto, libz, libjson, libxml, libsqlite,
libpng/libjpeg, libnet, libssl, libtor, libusb, libaudio, libgui,
libavcodec/libavformat, libamd*, libselinux 3.12, libbrowser,
libappclass, liblanguages, libagent, libagentos).
**VirusTotal CLI** (`vt`) analizuje próbki offline; wysyłka wymaga
zgody człowieka dla konkretnej próbki i nie odbywa się automatycznie.

## Agenci AI jako administratorzy

Agenci są docelowo administratorami, ale zarządzanie agentami jest
wyłącznie ludzkie (root). Role `agent-admin`, `agent-operator`,
`agent-obserwator`; uprawnienia per agent: `odczyt`, `getit`,
`siec`, `dyski`, `power`, `secur`, `kod`, `biblioteki`, `git`,
`gcloud`, `jezyki`, `programy` (zarządzanie agentami `agenci`
tylko człowiek/root). **Dostęp agentów (7.6, `agents access
[nazwa]`)**: agenci mogą używać **git i git-repo** (zapisy:
uprawnienie `git`), **gcloud/gsutil/bq** (auth, config set,
klucze SSH do OS Login: uprawnienie `gcloud`), **każdego
języka programowania** — Python, Cython, Rust, Kotlin, Ruby,
JavaScript, Java, Node.js, HTML i crosslib (wykonanie kodu:
uprawnienie `jezyki`), **bibliotek** (`libs add/remove`:
`biblioteki`, odczyt i crosslib dla każdego agenta
z uprawnieniem) oraz **wszystkich programów** ArmaniOS
(komendy poza czystym odczytem i uprawnieniami szczególnymi:
uprawnienie `programy`). Role domyślne: `agent-admin`
i `agent-operator` mają git/gcloud/jezyki/biblioteki/programy,
`agent-obserwator` odczyt i wszystkie programy bez zapisów
git/gcloud i wykonywania kodu języków. Każde wykonanie przez
agenta (też zagnieżdżone z bibliotek Python/C/armash) przechodzi
bramkę uprawnień i trafia do audytu (`agents log`); lockdown
blokuje kod, biblioteki, języki i git. Dziedziny bibliotek
agentów: m.in. `armanios.git`, `armanios.gitrepo`,
`armanios.gcloud`, `armanios.languages`, `armanios.crosslib`,
`armanios.libs`, `armanios.programs`,
`armanios.agentos`, `armanios.learn`, `armanios.chess`. Protokół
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

**AgentOS — system zarządzany przez agentów (7.7–8.5, `agentos`,
alias `agentctl`, hybryda, biblioteka `libagentos`, pakiet
getit `agentos`):** domyślny tryb `agent-managed` (też
`manual` i `supervised`; zmiana trybu tylko człowiek/root:
`sudo agentos mode ...`). System ma **24 dziedziny samonauki
i kolejki** — zdrowie, bezpieczeństwo, agenci, języki,
biblioteki, cloud, git, szachy, Snake, zasoby, sieć, pliki,
dyski, pakiety, GUI, multimedia, przeglądarka, komunikacja,
kodowanie, dane, urządzenia, wirtualizacja, LLM i system
(`agentos goals|queue|plan`).
`agentos tick`/`run [n]` wybiera włączonego agenta z odczytem
i cel, a wykonanie idzie przez `agent_api_run`, więc obowiązują
uprawnienia per agent, SELinux i audyt (`agents log`); agent
może tickować tylko siebie i potrzebuje uprawnienia `programy`,
odczyty AgentOS wymagają `odczyt`, lockdown zatrzymuje tick.
Człowiek/root zachowuje weto: tryb AgentOS, reset nauki,
zarządzanie agentami i uprawnieniami, regeneracja kluczy SSH,
instalacja systemu, zapis USB, power, operacje destrukcyjne
i wysyłka na zewnątrz (`agentos policy`).

**Ulepszanie przy jak najmniejszych zasobach (7.9):**
`agentos optimize [n]` (aliasy `ulepsz`/`eco`/`zasoby`) —
każdy włączony agent próbuje taniego audytu (`monitor`, `info`,
`uptime`, `agents access`, `security status`) przez
`agent_api_run`, koszt mierzony bajtami wyniku, sukces uczy
profil w dziedzinie każdego audytu. Tryb eco jest domyślnie włączony:
nauka zapisuje się na JRK raz na serię ticków/optimize/snake
zamiast co tick (licznik oszczędzonych zapisów w
`agentos status`), bufor wyniku ticka ma 512 B, gry mają stałe
bufory i limity kroków bez alokacji. W wydaniu Linux ten sam
cel realizują Conky co 2 s, sysctl eco i demon agentów grający
tylko przy niskim obciążeniu. Uczciwie: optimize nie przepisuje
kodu systemu — stosuje i mierzy oszczędności oraz audytuje stan.

**Snake agentów (7.9):** `agentos snake turniej [max]` —
każdy włączony agent gra sam na planszy 24×14 (BFS do jedzenia
z omijaniem ciała i flood-fill przy braku drogi; co trzeci agent
wg hasha nazwy gra zachłannie Manhattan, więc style i wyniki się
różnią), `agentos snake <agent> [max]` jedna gra, `snake auto
[agent] [max]` i `snake test` poza AgentOS; wynik, długość,
kroki i najlepszy wynik trafiają do profilu agenta (RAM),
nagroda zasila dziedzinę Snake (wynik ≥100: +1, >0: 0, 0: −1). Człowiek gra dalej
zwykłym `snake` (WASD/strzałki).

**Pełne modele LLM agentów (8.0):** `agentos llm` wypisuje
przypisanie agent→model: otwarte wagi (Llama 3.2 3B, Mistral 7B,
Qwen2.5 3B/7B, DeepSeek-R1 7B) lokalnie przez Ollama w wydaniu
Linux (`armani-agents llm pull|chat`), modele zamknięte
(Claude/Gemini/Grok/Codex) tylko przez API z kluczem użytkownika.
Kernel nie ładuje wag LLM (RAM/QEMU); prawdziwa inferencja jest
w wydaniu Linux/API, rejestr i status są wspólne.

**Samonauka każdego agenta do wszystkiego (7.7, 8.1):** każdy
agent rejestru ma własny profil dla **24 dziedzin całego
systemu** (lista wyżej), a nie tylko szachów/Snake. Wybór
zadania kolejki: bandyta **UCB/epsilon-greedy** (niepróbowane
dziedziny najpierw, bonus rzadkości, eksploracja co piąty
epizod); aktualizacja **Q-learning/TD** po nagrodzie +1/0/−1
(sukces/remis lub wynik częściowy/błąd), wykładnicza średnia
sukcesu **EMA** i ranking **Elo**. Poza kolejką **każda komenda
wykonana przez agenta** (`agents exec`, `agent_api_run`,
biblioteki Python/C) jest klasyfikowana do dziedziny i uczy
profil — także odmowa uprawnień, lockdown i nieznana komenda
(nagroda −1); komendy sterujące nauką/kolejką nie liczą się
podwójnie, uczą zadania wykonywane w ich środku. Wynik partii
szachów uczy dziedzinę szachy (remis: 0), Snake dziedzinę
snake, audyty `optimize` własne dziedziny, `agentos llm`
dziedzinę LLM. Komendy `agentos learn
status|raport|agent <nazwa>|train [n]|reward <agent>
<dziedzina> ok|remis|fail|reset` (reset tylko człowiek),
raport pokazuje pokrycie dziedzin każdego agenta; zapis RAM
oraz `/mnt/jrk/agentos-nauka.txt` w formacie 2 (24 dziedziny,
batch eco co 16 obserwacji/na koniec serii), stary format 1
(ośmiu dziedzin) jest migrowany przy odczycie. W wydaniu Linux
ten sam model działa w `armani-agents learn
raport|agent|train|reward`: profile dziedzin w JSON (migracja
starych wag szachowych), trening UCB lekkimi, bezpiecznymi
sprawdzeniami każdej dziedziny, nauka z `llm chat|pull`,
`optimize`, `sysinfo`, szachów i Snake; demon co godzinę przy
niskim obciążeniu trenuje dziedziny zamiast grać tylko w gry.
Samonauka nie zmienia uprawnień: odmowa daje nagrodę ujemną
i agent uczy się z niej, ale nie dostaje nowych praw.

**PGP, klucze API, repo/internet i grant na pół roku (8.2):**
każdy agent ma własną tożsamość **PGP** (`agents pgp
list|show|test`): w kernelu odcisk SHA-256 i podpis Ed25519 na
jego parze kluczy (uczciwie: bez kodowania pakietów OpenPGP),
w wydaniu Linux prawdziwy **GnuPG** per agent
(`armani-agents pgp list|show|test`, klucz Ed25519 + podklucz
szyfrujący cv25519, ważny 182 dni, prywatny tylko w
`/var/lib/armani-agents/pgp/<agent>` 0700). Nowe uprawnienia
**api**, **pgp** i **internet** (operator/admin domyślnie):
agent porusza się po systemie i internecie (curl/wget/DNS/TLS/
Brave/API), używa **GitLab/GitHub/git-repo** (git, token
człowieka, klucze SSH/PGP agenta; w ISO także `gh`/`glab`, gdy
pakiet jest w Debianie) oraz **gcloud** (token, klucze SSH do
OS Login), a kluczy API programów/aplikacji/serwisów używa
z kluczem ustawionym przez człowieka (`agents api list|status|
use <serwis>`, `armani-agents api list|use`; serwisy:
github/gitlab/git-repo/gcloud/openai/claude/gemini/grok).
Kont u dostawcy agent nie zakłada — to konto, płatność i zgoda
człowieka; klucze dostawców nigdy w repo/ISO/logu. Własny klucz
API ArmaniOS agent generuje sam jako użytkownik (8.3, niżej). **Uprawnienia
tymczasowe domyślnie na pół roku (182 dni)** od nadania
(`agents grant list|show`, `armani-agents grant list`): po
terminie agent zostaje przy odczycie/pomocy, reszta odmowa
z audytem, aż człowiek odnowi (`sudo agents grant <nazwa|all>
pol-roku`, w Linux `armani-agents grant <nazwa|all> pol-roku`);
bez RTC/NTP data grantu jest nieznana i kernel nie zgaduje,
ale ręczne `sudo agents grant <nazwa> off` wygasza grant
natychmiast także bez zegara (odczyt dalej działa, zapis nie).

**Agent w kernelu i jako użytkownik (8.3/8.5):** agenci
pozostają **wbudowani w kernel ROBIN** (rejestr
`kernel/agents.c`, AgentOS i samonauka w kernelu) i
**jednocześnie** każdy agent jest osobnym użytkownikiem
systemowym o aliasie
**`agent-<nazwa>`** (np. `agent-local`, `agent-claude`), UID
2000+, z jawnym typem **agent** — to nie alias człowieka i granica
się nie zaciera: człowiek to `root`/`armani` (typ człowiek,
`id` pokazuje `typ=czlowiek`), agent ma `typ=agent`, hasło
zablokowane, brak sudo i shell `/usr/sbin/nologin`, więc nie
loguje się interaktywnie (`su agent-local`, `passwd agent-local`
i `useradd agent-...` są odrzucane, prefiks `agent-` jest
zarezerwowany; w wydaniu Linux konta są ukryte w LightDM).
Agent działa jako ten użytkownik przez `agents exec <nazwa>
<komenda>` / `agent_api_run`, w ramach uprawnień per agent,
SELinux i audytu; zarządzanie agentami zostaje u człowieka/root.
Lista i test granicy: `agents user list|show [nazwa]|test`,
w Linux `armani-agents user list|show|test`; podwójną
tożsamość (kernel + użytkownik, jedna osoba agenta, nie dwie)
pokazuje `agentos identity` / `armani-agents identity`. **Jako użytkownik
agent sam generuje własny klucz API ArmaniOS** do programów,
aplikacji i serwisów systemu: `sudo agents exec <nazwa> agents
api key generate` w kernelu, `sudo -u agent-<nazwa>
armani-agents api key generate` w Linux — generowanie działa
tylko z konta tego agenta, cudzy klucz jest odrzucany, klucz
pokazuje się raz, system trzyma tylko jego SHA-256, generację
i termin pół roku (182 dni), audyt nigdy nie zawiera klucza;
status i unieważnienie: `agents api key status|revoke`.
Uczciwie: to klucz do usług ArmaniOS, nie konto u zewnętrznego
dostawcy — klucze GitHub/GitLab/gcloud/LLM dalej ustawia człowiek.

**Skrypty, kompilacja i wszystkie języki (8.4):** agenci mogą
tworzyć skrypty i kompilować programy z dostępnych bibliotek
i repozytoriów oraz programować we wszystkich językach
ArmaniOS. `agentos code langs` wypisuje rejestr języków
z komendami kompilacji/uruchomienia i źródłami bibliotek;
`agentos code create <agent> <język> [nazwa]` tworzy skrypt
agenta na JRK (`/mnt/jrk/agent-<agent>-<nazwa>.<ext>`, przez
`kod write`, uprawnienie `kod`), a `agentos code compile|run
<agent> <język>` kompiluje/uruchamia go komendą języka
(uprawnienie `jezyki`). Każdy krok idzie przez `agent_api_run`
nazwanego agenta: uprawnienia per agent, SELinux, audyt
i samonauka w dziedzinie języki/kodowanie; biblioteki to
crosslib/libs i biblioteka agenta, pakiety i repozytoria
dociąga getit/pip/cargo/npm/gem pod uprawnieniami
`getit`/`biblioteki`. Języki kernela: armash/sh, Python,
Cython, C (translator Cython + crosslib ABI), Rust, Kotlin,
Ruby, JavaScript, Node.js, Java i HTML/CSS/JS — uczciwie
podzbiory userspace silnika Brave, nie pełne upstream
rustc/JVM/CRuby/V8. W wydaniu Linux ten sam interfejs
(`armani-agents code langs|create|compile|run|teach|lessons|
test`) używa prawdziwych kompilatorów i interpreterów
Debiana — gcc/g++, python3+pip, rustc+cargo, go, javac,
kotlinc, node+npm, ruby, perl, php, lua, sh (pakiety w ISO,
brak pakietu na platformie nie wywraca budowy, a `code langs`
pokazuje BRAK narzędzia) — pliki w
`/var/lib/armani-agents/code/<agent>/`, grant pół roku
i audyt obowiązują jak wszędzie.

**Uczenie innych agentów na błędach (8.4):** jeżeli jeden
agent napotka problem albo zrobi błąd, uczy pozostałych,
żeby nie popełnili go w przyszłości. Każdy błąd, odmowa
uprawnień i nieznana komenda agenta trafia do wspólnego
rejestru lekcji (nauczyciel, dziedzina, komenda, notatka,
licznik powtórek; kernel: RAM ring 32, Linux:
`lessons.json`), Q dziedziny pozostałych agentów lekko spada
(−15/−0,015 — uczą się bez popełniania błędu), a przed
powtórzeniem tej samej komendy inny agent dostaje
ostrzeżenie z lekcją nauczyciela. Lista: `agentos learn
lessons` / `agentos code lessons` / `armani-agents learn
lessons`; ręczna lekcja: `agentos code teach <agent>
<dziedzina> <notatka>`. Lekcje nie zmieniają uprawnień —
odmowa dalej jest odmową, tylko wszyscy o niej wiedzą.

**Uczenie innych agentów z doświadczenia (8.5):** agent uczy
też z sukcesu — jeżeli już coś zrobił, czego inny agent
jeszcze nie robił, dzieli się doświadczeniem z nowicjuszami
dziedziny (próby = 0 w tej dziedzinie). Każdy sukces agenta
trafia do wspólnego rejestru doświadczenia (mentor, dziedzina,
komenda, notatka, licznik, ilu nauczono; kernel: RAM ring 32,
Linux: `experience.json`), nowicjusz dostaje Q dziedziny
+10/+0,010 (lekki start bez fałszowania prób i sukcesów
i bez zmiany uprawnień; każdy nowicjusz uczony raz na wpis),
a przed pierwszą próbą tej samej komendy wskazówkę mentora.
Lista: `agentos learn experience` /
`armani-agents learn experience`; ręczne dzielenie się
wymaga własnego sukcesu mentora w dziedzinie:
`agentos learn share <agent> [dziedzina]` (agent dzieli się
tylko własnym doświadczeniem). Kto już próbował dziedziny,
nie jest uczony z cudzego sukcesu — ma własne doświadczenie.

**Szachy agent-agent:** `agentos chess <agent1> <agent2> [max]`
rozgrywa partię agentów nawzajem, `agentos chess turniej|liga`
turniej round-robin włączonych agentów z odczytem; silnik to
minimax alfa-beta (głębokość 2 agent-agent, 3 przeciw
człowiekowi), wagi oceny każdego agenta (materiał/mobilność/
król/centrum) aktualizowane po partii regułą TD, PGN w RAM/JRK
(`agents learn raport`, `szachy nauka`). **Szachy** GUI
i terminal z pełną logiką (roszada, bicie w przelocie,
promocja, mat/pat/remisy); **Snake** turowy. Aplikacje AI (Gemini/Grok/Claude/ChatGPT)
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

## Bezpieczeństwo: wszystkie zabezpieczenia wbudowane w kernel (7.1), SELinux i szyfrowanie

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

**Wszystkie zabezpieczenia wbudowane w kernel (7.1,
`security status|test|integrity|mitigations|random|log`,
biblioteka `libsecurity`):**

- **Kompilator:** stack canary `-fstack-protector-strong`
  z guardem losowanym przy starcie w boot asm (TSC x86_64,
  licznik timera ARM/ARM64), zerowanie zmiennych
  automatycznych (`-ftrivial-auto-var-init=zero`, włączane
  warunkowo probe'em Makefile zależnie od wersji kompilatora),
  `-fno-delete-null-pointer-checks`, `-fwrapv`,
  `-fno-strict-aliasing`, format-security; x86_64 dodatkowo
  **retpoline** i **CET** (`endbr64` w kodzie kernela
  i runtime ring 3), ARM64 **branch-protection** (PAC/BTI).
- **Pamięć x86_64:** jednolite tablice stron kernela **W^X/NX**
  (kod RO+X, rodata RO+NX, dane/stos/MMIO RW+NX, supervisor;
  weryfikowane `usermode_wx_verify`), `CR0.WP`, **SMEP/SMAP**
  i **UMIP**, gdy CPU je zgłasza. Proces ring 3: osobne PML4,
  W^X segmentów ELF, **guard page** pod stosem, **ASLR stosu**,
  **filtr syscalli** (allowlista `read`/`write`/`exit`, limity
  wywołań i bajtów write, audyt odmów), walidacja wskaźników
  użytkownika z kopiowaniem SMAP-aware, ELF bez RWX,
  `PT_INTERP` i wykonywalnego `PT_GNU_STACK`, entry tylko
  w segmencie wykonywalnym, **zerowanie stron procesu**
  przy zwalnianiu.
- **Mitigacje CPU x86_64:** **IBRS/STIBP/SSBD** włączane przez
  `IA32_SPEC_CTRL`, gdy CPU je zgłasza, **IBPB** przy wejściu
  i wyjściu procesu ring 3; stan pokazuje
  `security mitigations` (domyślne QEMU `qemu64` tych funkcji
  nie zgłasza i status mówi to wprost).
- **CSPRNG kernela:** DRBG SHA-256 z ratchetem i reseedem,
  entropia RDRAND/RDSEED/TSC (x86_64) albo licznik timera
  (ARM/ARM64) plus RTC; `security random [bajty]`,
  `crosslib call random_hex`, klucze SSH i seedy agentów
  czerpią z tego generatora.
- **Integralność:** SHA-256 sekcji `.text+.rodata` liczony
  przy starcie i weryfikowany w czasie stałym
  (`security integrity`), sumy kontrolne sterowników
  i pakietów getit, newest-wins bez dublowania.
- **Polityka:** SELinux MAC (wyżej), konta/sudo z audytem,
  role i uprawnienia agentów AI z walidacją komend
  i rate-limitem, lockdown, audyt `security log`, firewall
  domyślny, szyfrowanie JRK ChaCha20, TLS 1.3 z weryfikacją CA,
  auto-update newest-wins, porównanie w czasie stałym
  i bezpieczne zerowanie pamięci jako prymitywy kernela.

Uczciwie: KASLR brak (stały adres ładowania; ASLR dotyczy
stosu procesu), shadow stack CET włączany tylko przy wsparciu
CPU i konfiguracji MSR/stron cienia (sam `endbr64` jest
w kodzie zawsze), MMU W^X na ARM/ARM64 brak (raportowane
wprost), auto-update sprawdza manifest wbudowany.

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
napisy i ścieżki w VLC oraz equalizer w GOM. Prawdziwe dekodery
mają PPM/BMP/PNG/GIF (piksele, otwierane w GIMP) oraz WAV PCM
i G.711 (próbki grane przez AC97 DMA); MP3 i H.264 mają
prawdziwe parsery, ale nie dekodery próbek/pikseli; pozostałe
kodeki mają status wprost w rejestrze (`rejestr` = dekodera brak),
więc odtwarzanie skompresowanych plików wideo/audio to oś czasu
i raport, nie dekodowanie klatek/próbek.

## Struktura repozytorium

```text
arch/           boot i linker x86_64, ARM, ARM64 (+ aeabi.c);
                arch/amd64/ wrapper budowy ISO amd64
boot/           HOOD BIOS (stage1/stage2) i HOOD UEFI
kernel/         kernel ROBIN i podsystemy w C (w tym silnik
                przeglądarki browser_engine.c)
user/           runtime userspace ring 3 (browser_runtime.c,
                app_runtime.c, browser.ld)
tools/          check_help.py, test_qemu.py,
                test_kernel_features.py, make_images.py,
                make_font.py, make_wallpaper.py, make_ca_store.py,
                make_startup_voice.py, make_usermode_probe.py
linux/          instalowalne wydanie Linux: build-iso.sh
                (amd64/arm64/armhf/riscv64) + overlay/
docs/           screenshoty i instrukcje instalacji
private/        prywatny głos startowy (poza git)
AGENTS.md       zasady pracy nad projektem
CHANGELOG.md    wszystkie zmiany, wpis po każdym commicie
README.md       ten plik, zawsze od nowa jako całość
.gitlab-ci.yml  CI: check_help + check_full + test-qemu
                + test-interrupts + test-usermode + test-browser
                + test-appclass + test-languages + test-media
                + test-full + test-security + test-crosslib
                + test-gcloud + test-gui + test-gitrepo
                + test-agents-access + test-agentos + test-platforms;
                boot-memory jako osobny job allow_failure
Makefile        make / make images / make test-* / make run-*
LICENSE         MIT, autor ArmaniJRK
```

Screenshoty: [pulpit](docs/pulpit.png),
[GUI żółty/zielony](docs/gui-zolty-zielony.png),
[agenci](docs/agenci.png),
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
- Dekodery tylko dla PPM/BMP/PNG/GIF i WAV PCM/G.711 mimo rejestru
  75 kodeków — MP3/H.264 tylko parsery, pozostałe status `rejestr`;
  GIMP bez XCF, płótno maks. 64×48.
- SELinux to natywny silnik MAC zgodny z interfejsem userspace 3.12,
  nie port Linux/libselinux; JRK bez xattr.
- Win32/DOS i Python to minimalne podzbiory; Cython tłumaczy tylko
  podzbiór C; Rust/Kotlin/Ruby/Java/Node.js to podzbiory ArmaniOS
  na silniku JS Brave (bez pełnego rustc/JVM/CRuby/V8, crate/gem/
  npm/Maven); biblioteki cross-językowe rozwiązują literały
  mostem FFI przy transpilacji (bez dynamicznego linkowania);
  samonauka do wszystkiego to proste, deterministyczne
  algorytmy w kernelu i wydaniu Linux (UCB/epsilon-greedy,
  Q-learning/TD, EMA, Elo dla 24 dziedzin i wagi TD szachów),
  nie sieć neuronowa ani zewnętrzny trening AI — profile uczą
  się z wyników działań agentów, nie dostrajają wag LLM;
  AgentOS kernela nie ma demona w tle — kolejkę wykonują
  `agentos tick|run|learn train|optimize|snake`, jedna
  partia szachów naraz, głębokość minimax 2 agent-agent;
  optimize stosuje/mierzy oszczędności eco i audyty, nie
  przepisuje kodu systemu; snake agentów to deterministyczna
  auto-gra BFS/zachłanna na małej planszy, statystyki w RAM.
- Zabezpieczenia: KASLR brak, CET shadow stack tylko przy wsparciu
  CPU, MMU W^X na ARM/ARM64 brak, mitigacje IBRS/STIBP/SSBD/IBPB
  i RDRAND/RDSEED zależą od zgłoszeń CPU (domyślne QEMU ich nie ma).
- git to lokalne repozytorium JRK z łańcuchem commitów SHA-256
  (format `.git` ArmaniOS): bez protokołu clone/fetch/push,
  merge/rebase i zgodności obiektów z upstream; git-repo sync
  przygotowuje strukturę `.repo`, nie klonuje zawartości.
- ARM/ARM64: pulpit tekstowy, brak live install, zapisu dysku
  i AC97 (głos startowy i sowa tam nie grają); silnik
  przeglądarki, aplikacji i języków działa tam w kernelu
  jako fallback. Kernel ROBIN nie ma portu riscv64 ani i386
  (i386 tylko HOOD BIOS); wydanie Linux armhf/riscv64 ma
  Chromium zamiast Brave i nie było testowane na fizycznym
  SBC, a Raspberry Pi wymaga firmware producenta.
