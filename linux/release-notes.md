# ArmaniOS amd64 — release notes

Instalowalne ISO ArmaniOS na laptop amd64 (x86_64) i maszynę
wirtualną. Obraz live bootuje przez BIOS i UEFI, loguje konto
`armani` automatycznie do pulpitu LXDE i pozwala zainstalować
system na dysk graficznym instalatorem Calamares (ikona
„Zainstaluj ArmaniOS na dysk” na pulpicie).

## Co zawiera obraz

- Debian 13 (trixie) z nakładką ArmaniOS, kernel Linux amd64,
  firmware Wi-Fi/Ethernet oraz mikrokod Intel i AMD.
- Pulpit **LXDE** jako domyślny (XFCE do wyboru w LightDM),
  tapeta z białym węgorzem na ciemnozielonym tle, logo ładowania
  bez zmian.
- Wszystkie 32 aplikacje GUI z pulpitu ROBIN jako ikony na
  pulpicie LXDE, plus Aptitude, Edytor tekstu, Zdjęcia i Zasoby
  (razem 37 ikon, z Wine). Każda ikona uruchamia prawdziwy program
  wydania Linux; odpowiedniki (np. Dyski → GNOME Disks,
  Atom → Geany, Rufus → GNOME Multi-Writer, GOM Audio →
  Audacious) są uczciwie nazwane w opisie ikony.
- **Brave** z oficjalnego repozytorium (pełny silnik Chromium,
  wtyczki), **VLC** i mpv/FFmpeg/GStreamer do muzyki i wideo,
  **GIMP** i ImageMagick do edycji zdjęć, Proton Mail, Gemini,
  Grok, Muse i ChatGPT przez Brave.
- **Wine** (`wine`/`wine64`/`wine32:i386`/`winetricks`):
  programy Windows `.exe`, ikona Wine na pulpicie otwiera
  `winecfg`. Ikony pulpitu oryginalne: natywne ikony
  pakietów oraz logo ChatGPT/Gemini/Grok/Claude/Proton
  Mail/Atom/Rufus/GOM/Wine.
- Widget zasobów systemu po prawej stronie pulpitu (Conky):
  zegar z datą, wykresy i paski CPU/RAM, dysk, sieć i procesy.
- Menedżer pakietów **aptitude** obok apt, NetworkManager,
  PipeWire, CUPS, Bluetooth, narzędzia dyskowe
  (GNOME Disks, GParted), Remmina, PuTTY, Midnight Commander.
- Agenci ArmaniOS jako usługa systemd `armani-agents` (rejestr
  agentów, samonauka, szachy i Snake agent-agent, `optimize`
  eco przy jak najmniejszych zasobach, audyt; konto `agents`
  z ograniczonym sudo), komenda
  `armani-agents list|chess|snake|optimize|audit|sysinfo`.
  Eco: Conky co 2 s, `vm.swappiness=10` (sysctl overlay),
  gry demona tylko przy niskim obciążeniu.

Kernel bare-metal **ROBIN 7.8** (x86_64/ARM/ARM64, rejestr
platform amd64/arm64/armhf/riscv64) jest rozwijany w tym samym
repozytorium; to ISO amd64 jest instalowalnym wydaniem Linux,
nie kernelem ROBIN na prawdziwym sprzęcie.

## Konto live

- login: `armani`, hasło: `armani` — zmień hasło po instalacji.

## Weryfikacja plików

- W korzeniu tego ISO leżą `release-notes.md` (ten plik) oraz
  `iso.sha256` z sumami SHA256 ładunku live
  (`live/filesystem.squashfs`, `live/vmlinuz`, `live/initrd.img`,
  `release-notes.md`). Po zamontowaniu ISO sprawdź:
  `sha256sum -c iso.sha256` w katalogu zamontowanego obrazu.
- Suma SHA256 **całego pliku ISO** nie może znajdować się
  w środku tego samego ISO (dodanie pliku zmienia sumę), dlatego
  jest podana na zewnątrz: w pliku `ArmaniOS_amd64.iso.sha256`
  (kopia: `iso.sha256`) publikowanym razem z ISO w release oraz
  dopisana na końcu zewnętrznej kopii `release-notes.md`.
  Sprawdzenie po pobraniu: `sha256sum -c ArmaniOS_amd64.iso.sha256`
  w katalogu z plikiem ISO.
- Ta sama notatka jest też w zainstalowanym systemie:
  `/usr/share/doc/armanios/release-notes.md`.

## Ograniczenia

- Obraz bez podpisu Secure Boot — na części laptopów trzeba
  wyłączyć Secure Boot w UEFI.
- Instalacja Calamares na prawdziwym laptopie wymaga jeszcze
  potwierdzenia na sprzęcie; obraz zweryfikowano bootem w QEMU
  do sesji LXDE.
- Agenci wydania Linux to lokalny rejestr + samonauka + audyt,
  bez wbudowanych modeli LLM.
