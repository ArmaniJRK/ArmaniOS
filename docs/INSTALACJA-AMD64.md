# ArmaniOS amd64 — instalacja na laptopie i maszynie wirtualnej

Wydanie **amd64** to instalowalny system oparty o **Debian 13
(trixie) x86_64** z nakładką ArmaniOS: agenci jako główni
administratorzy, prawdziwa przeglądarka **Brave** (oficjalne repo
Brave, silniki Chromium, wtyczki ze sklepu Chrome), **VLC** do
muzyki i wideo, **GIMP** do edycji zdjęć, lekki pulpit **LXDE**
(domyślny; XFCE jako alternatywa w LightDM), menedżer pakietów
**aptitude** i instalator graficzny **Calamares**. To osobne wydanie obok bare-metalowego
kernela ROBIN (QEMU) — ROBIN nie zastępuje Linuxa na prawdziwym
laptopie, a wydanie amd64 daje normalny, codzienny system.

## Wymagania

- Laptop/PC **amd64 (x86_64)**, UEFI lub BIOS, min. 4 GB RAM
  (zalecane 8 GB), min. 25 GB wolnego dysku.
- Maszyna wirtualna: VirtualBox/VMware/QEMU, 4 GB RAM, 25 GB dysku,
  włączone EFI (opcjonalnie), akceleracja 3D opcjonalna.
- Pendrive min. 4 GB do instalacji na laptopie.

## Instalacja na laptopie

1. Pobierz `ArmaniOS_amd64.iso` i zweryfikuj sumę:
   `sha256sum -c ArmaniOS_amd64.iso.sha256`.
2. Nagraj ISO na pendrive (balenaEtcher, Rufus w trybie DD albo
   `dd if=ArmaniOS_amd64.iso of=/dev/sdX bs=4M status=progress` —
   **uwaga: dd kasuje cały pendrive**, sprawdź literę dysku).
3. Uruchom laptopa z pendrive (menu boot: zwykle F12/F8/Esc).
   Jeśli Secure Boot blokuje start, wyłącz go w UEFI — obraz nie ma
   podpisu Secure Boot.
4. System wstanie jako live. Konto live: **armani / armani**.
5. Kliknij na pulpicie **„Zainstaluj ArmaniOS na dysk”** (Calamares),
   wybierz język, dysk/partycjonowanie i konto. Instalacja kasuje
   wybrane partycje — zrób kopię ważnych danych wcześniej.
6. Po instalacji uruchom ponownie bez pendrive i zaloguj się kontem
   utworzonym w instalatorze. Zmień hasło, jeśli zostało domyślne.

## Instalacja w maszynie wirtualnej

1. Utwórz VM typu Linux/Debian 64-bit, 4 GB RAM, dysk 25 GB.
2. Podepnij `ArmaniOS_amd64.iso` jako napęd CD/DVD i uruchom VM.
3. Dalej jak wyżej: live, potem instalator Calamares na dysk VM.

## Agenci — główna rola

- Usługa `armani-agents.service` działa od startu: cykl samonauki
  szachowej agentów (grają między sobą, wagi i ranking Elo zapisują
  w `/var/lib/armani-agents/`), audyt w `audit.log`.
- Komendy: `armani-agents list`, `armani-agents chess 20`,
  `armani-agents audit`, `armani-agents sysinfo`.
- Konto systemowe `agents` ma ograniczone sudo (apt-get, aptitude,
  systemctl,
  armani-agents) — agenci zarządzają pakietami i usługami, ale nie
  mają pełnego roota bez hasła. Pełne zarządzanie agentami i
  uprawnieniami zostaje przy człowieku/root.
- Uczciwie: agenci w tym wydaniu to lokalny rejestr + samonauka
  szachowa + audyt, **nie** wbudowane modele LLM. Podłączenie
  prawdziwego modelu (API/klucz) to osobny krok.

## Programy GUI

- **Brave** — normalna przeglądarka: strony, wideo, wtyczki
  Chromium, synchronizacja konta Brave.
- **VLC** — muzyka i wideo z kodekami systemowymi, playlisty.
- **GIMP** — edycja zdjęć i grafiki.
- **LXDE** (domyślny pulpit: PCManFM, LXTerminal, panel),
  XFCE jako alternatywa do wyboru na ekranie logowania LightDM,
  Thunar (pliki), Mousepad (tekst), Ristretto (zdjęcia),
  NetworkManager (Wi-Fi/Ethernet), PipeWire (dźwięk).
- **aptitude** — tekstowy menedżer pakietów Debiana obok apt:
  `sudo aptitude update`, `sudo aptitude install <pakiet>`,
  samo `sudo aptitude` otwiera interfejs tekstowy; pomoc:
  `aptitude -h`, `man aptitude`.

## Budowa ISO ze źródeł

`linux/build-iso.sh amd64` (root, Debian/Ubuntu; wrapper: `arch/amd64/build-iso.sh`): debootstrap
Debian trixie, pakiety (kernel, LXDE + XFCE, aptitude, Brave
z oficjalnego repo, VLC, GIMP, Calamares, firmware), overlay `linux/overlay/`
(agenci, usługa, konfiguracja Calamares), squashfs live i hybrydowe
ISO GRUB (BIOS+UEFI) przez `grub-mkrescue`.

## Ograniczenia uczciwie

- Brak podpisu Secure Boot — na części laptopów trzeba go wyłączyć.
- Firmware Wi-Fi/GPU: dołączone pakiety firmware Debiana
  (iwlwifi, realtek, misc-nonfree, mikrokod Intel/AMD), ale bardzo
  nowy sprzęt może wymagać nowszego kernela niż trixie.
- Konto live ma znane hasło `armani` — po instalacji używaj konta
  z instalatora i własnego hasła.
- Aktualizacje: normalne `sudo apt update && sudo apt upgrade`
  albo `sudo aptitude update && sudo aptitude safe-upgrade`
  (Debian + repo Brave).
