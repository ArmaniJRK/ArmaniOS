# ArmaniOS — kernel ROBIN 6.5

ArmaniOS to system operacyjny budowany od zera według specyfikacji
Armaniego, funkcja po funkcji. Jeden bare-metalowy kernel w C o nazwie
**ROBIN** (aktualna wersja **6.5**) obsługuje trzy architektury,
pulpit graficzny, shell **armash**, menedżer pakietów **getit**
(alias `apt=getit`), własny system plików **JRK**, agentów AI jako
administratorów, sieć TCP/IP z HTTPS, IPv6 i Torem oraz **SELinux
MAC targeted**. Przy starcie lokalny build może odtwarzać prywatny
głos Armaniego, a przy zamykaniu systemu pohukuje syntezowana
**sowa** („hu-hu” przez AC97).

System działa jako live z RAM i da się zainstalować graficznym
instalatorem na dysk albo pendrive. Po instalacji konta, hasła,
ustawienia, agenci i ich klucze SSH są trwałe na partycji JRK dysku
i wracają po reboot.

![Pulpit ArmaniOS](docs/pulpit.png)

## Wydanie 6.5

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
z interfejsem userspace 3.12 (6.4) oraz głos sowy przy zamykaniu
systemu (6.5). Pełna historia: [CHANGELOG.md](CHANGELOG.md).

## Zasady projektu

- **Jeden kernel ROBIN, aktualizowany w miejscu.** Wersja rośnie
  o 0.1 na etap; nigdy nie ma dwóch kerneli naraz.
- **Newest-wins, bez dublowania.** Jedno urządzenie ma jeden aktywny
  sterownik, pakiet jedną wersję; starsza lub równa wersja jest
  odrzucana jako duplikat.
- **Każdy program ma `-help` i stronę `man`.** Pilnuje tego
  `tools/check_help.py` (obecnie 229 programów w `/bin`, 241 stron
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
- Testy w QEMU na trzech architekturach przed commitem
  (`make test-qemu`); commity lokalne, push wykonuje Armani
  z Termuxa.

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

CI GitLaba (`.gitlab-ci.yml`) buduje kernel na trzy architektury,
uruchamia `check_help` i `make test-qemu`. Starszy clang z Debiana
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
trwałe na JRK. Renderowanie to tekst ciała strony HTTP/HTTPS/Tor —
bez HTML/CSS/JS; Rewards bez portfela BAT, VPN bez WireGuard
(włączenie = transport Tor).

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
pyserial). Instalatory `.deb` (nieskompresowane) i `.exe` (PE/COFF),
minimalna warstwa Win32/DOS (nie Wine ani DOSBox).

**Python:** natywny podzbiór w kernelu (REPL, `python -c`, skrypty
JRK, biblioteki math/random/time/os/sys/json/string i `armanios`).
**Cython** (`cython`, alias `c2py`) tłumaczy podzbiór C na Python;
poza podzbiorem zostawia komentarz TODO. **Biblioteki:** 23 w rejestrze
`libs` (libc, libm, libcrypto, libz, libjson, libxml, libsqlite,
libpng/libjpeg, libnet, libssl, libtor, libusb, libaudio, libgui,
libavcodec/libavformat, libamd*, libselinux 3.12, libagent).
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
VLC i GOM Audio GUI (listy, odtwarzanie jako oś czasu), rejestr
19 kodeków; MP3 i H.264 mają prawdziwe parsery, ale nie dekodery
próbek/pikseli.

## Struktura repozytorium

```text
arch/           boot i linker x86_64, ARM, ARM64 (+ aeabi.c)
boot/           HOOD BIOS (stage1/stage2) i HOOD UEFI
kernel/         kernel ROBIN i podsystemy w C
tools/          check_help.py, test_qemu.py, make_images.py,
                make_font.py, make_wallpaper.py, make_ca_store.py,
                make_startup_voice.py
docs/           screenshoty systemu
private/        prywatny głos startowy (poza git)
AGENTS.md       zasady pracy nad projektem
CHANGELOG.md    wszystkie zmiany, wpis po każdym commicie
README.md       ten plik, zawsze od nowa jako całość
.gitlab-ci.yml  CI: build 3 architektur + check_help + test-qemu
Makefile        make / make images / make test-qemu / make run-*
LICENSE         MIT, autor ArmaniJRK
```

Screenshoty: [pulpit](docs/pulpit.png), [agenci](docs/agenci.png),
[brave](docs/brave.png), [dyski](docs/dyski.png),
[szachy](docs/szachy.png), [atom](docs/atom.png),
[installer](docs/installer.png), [rufus](docs/rufus.png),
[protonmail](docs/protonmail.png), [gimp](docs/gimp.png),
[vlc](docs/vlc.png), [zegar](docs/zegar.png),
[ustawienia](docs/ustawienia.png) i pozostałe w `docs/`.

## Czego NIE ma (uczciwie)

- Testowane tylko w QEMU; brak testu na prawdziwym sprzęcie
  i bootu z prawdziwego USB.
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
- Brave bez silnika HTML/CSS/JS; Rewards bez portfela BAT; VPN bez
  WireGuard. Aplikacje AI i Proton bez prawdziwego logowania/API/E2E.
- Bez dekoderów wideo/audio — MP3/H.264 tylko parsery; GIMP bez XCF.
- SELinux to natywny silnik MAC zgodny z interfejsem userspace 3.12,
  nie port Linux/libselinux; JRK bez xattr.
- Win32/DOS i Python to minimalne podzbiory; Cython tłumaczy tylko
  podzbiór C; samonauka to proste wagi TD.
- ARM/ARM64: pulpit tekstowy, brak live install, zapisu dysku
  i AC97 (głos startowy i sowa tam nie grają).
