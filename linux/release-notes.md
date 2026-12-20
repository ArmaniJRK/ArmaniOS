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
  agentów, **samonauka do wszystkiego** — 24 dziedziny całego
  systemu, Q-learning/TD + EMA + Elo, `armani-agents learn
  raport|agent|train|reward`, nauka z LLM/optimize/sysinfo/
  szachów/Snake, `optimize` eco przy jak najmniejszych
  zasobach, audyt; konto `agents` z ograniczonym sudo), komenda
  `armani-agents list|learn raport|train|llm list|status|pull|chat|chess|snake|optimize|audit|sysinfo`.
  Każdy agent jest osobnym użytkownikiem **`agent-<nazwa>`**
  (UID 2000+, typ agent, nie człowiek: nologin, hasło
  zablokowane, bez sudo, ukryty w LightDM; człowiek to
  `armani`/`root`) i jako ten użytkownik sam generuje własny
  klucz API ArmaniOS: `sudo -u agent-<nazwa> armani-agents
  api key generate` (klucz raz, w stanie tylko SHA-256, ważny
  pół roku; lista kont: `armani-agents user list`).
  Eco: Conky co 2 s, `vm.swappiness=10` (sysctl overlay),
  trening dziedzin demona tylko przy niskim obciążeniu.

Kernel bare-metal **ROBIN 8.4** (x86_64/ARM/ARM64, rejestr
platform amd64/arm64/armhf/riscv64) jest rozwijany w tym samym
repozytorium; to ISO amd64 jest instalowalnym wydaniem Linux,
nie kernelem ROBIN na prawdziwym sprzęcie.

- **Skrypty i kompilacja agentów (8.4):** `armani-agents code
  langs|create|compile|run` — agenci tworzą skrypty, kompilują
  programy z bibliotek i repozytoriów (apt/pip/cargo/npm/gem)
  i programują we wszystkich językach: sh, Python, Cython, C,
  C++, Rust, Go, Kotlin, Ruby, JavaScript/Node.js, Java, Perl,
  PHP, Lua i HTML (prawdziwe kompilatory Debiana w ISO, pliki
  w `/var/lib/armani-agents/code/<agent>/`, grant pół roku,
  audyt). Błąd jednego agenta uczy pozostałych: wspólny
  rejestr lekcji (`armani-agents learn lessons`, ręcznie
  `code teach`), ostrzeżenie przed powtórzeniem komendy.

## Konto live

- login: `armani`, hasło: `armani` — zmień hasło po instalacji.

## Weryfikacja plików

- W korzeniu tego ISO leżą `release-notes.md` (ten plik),
  `release-notes.en.md` (wersja angielska) oraz
  `iso.sha256` z sumami SHA256 ładunku live
  (`live/filesystem.squashfs`, `live/vmlinuz`, `live/initrd.img`,
  `release-notes.md`, `release-notes.en.md`). Po zamontowaniu ISO
  sprawdź: `sha256sum -c iso.sha256` w katalogu zamontowanego
  obrazu.
- Suma SHA256 **całego pliku ISO** nie może znajdować się
  w środku tego samego ISO (dodanie pliku zmienia sumę), dlatego
  jest podana na zewnątrz: w pliku `ArmaniOS_amd64.iso.sha256`
  (kopia: `iso.sha256`) publikowanym razem z ISO w release oraz
  dopisana na końcu zewnętrznej kopii `release-notes.md`
  i `release-notes.en.md`.
  Sprawdzenie po pobraniu: `sha256sum -c ArmaniOS_amd64.iso.sha256`
  w katalogu z plikiem ISO.
- Ta sama notatka jest też w zainstalowanym systemie:
  `/usr/share/doc/armanios/release-notes.md` (i
  `release-notes.en.md`).

## Ograniczenia

- Obraz bez podpisu Secure Boot — na części laptopów trzeba
  wyłączyć Secure Boot w UEFI.
- Instalacja Calamares na prawdziwym laptopie wymaga jeszcze
  potwierdzenia na sprzęcie; obraz zweryfikowano bootem w QEMU
  do sesji LXDE.
- Agenci wydania Linux to lokalny rejestr + samonauka do wszystkiego (24 dziedziny) + audyt,
  z pełnymi modelami LLM: Ollama lokalnie (Llama/Mistral/Qwen/DeepSeek po `armani-agents llm pull`) i API Claude/Gemini/Grok/Codex z kluczem użytkownika; wag modeli zamkniętych nie ma w ISO.
