# ArmaniOS — platformy i instalacja

ArmaniOS ma dwie linie: bare-metalowy kernel **ROBIN**
(x86_64, ARM 32-bit, ARM64; testowany w QEMU) oraz
**instalowalne wydanie Linux** oparte o Debian 13 (trixie)
z LXDE, aptitude, VLC, GIMP, Calamares i agentami jako
głównymi administratorami. W kernelu rejestr platform
pokazuje komenda `platform list` / `platform show <arch>`.

## Macierz platform

| Platforma | Kernel ROBIN | Wydanie Linux | Przeglądarka | Boot |
|---|---|---|---|---|
| amd64 (x86_64) | pełny: GUI, ring 3/ELF, HOOD BIOS+UEFI | ISO live + Calamares, laptop/VM | Brave (oficjalne repo) | BIOS + UEFI |
| arm64 (aarch64) | pulpit tekstowy QEMU virt | ISO live UEFI + Calamares | Brave (oficjalne repo arm64) | UEFI / U-Boot |
| armhf (ARMv7) | ARM 32-bit, pulpit tekstowy QEMU virt | obraz live + Calamares, lekkie SBC | Chromium z Debiana | UEFI / U-Boot |
| riscv64 | brak portu ROBIN (plan) | obraz live eksperymentalny + Calamares | Chromium z Debiana | UEFI / U-Boot |
| i386 | tylko HOOD BIOS stage1/2 | brak (Debian 13 bez instalatora i386) | — | legacy BIOS |

Brave nie wydaje buildów armhf ani riscv64, dlatego tam
przeglądarką jest Chromium z repozytorium Debiana (te same
silniki Chromium i wtyczki). Na amd64 i arm64 Brave pochodzi
z oficjalnego repozytorium Brave i aktualizuje się przez apt.

## Budowa ISO

Jeden skrypt dla wszystkich platform (root, Debian/Ubuntu;
budowa obcej architektury wymaga `qemu-user-static`
i `binfmt-support`):

```sh
linux/build-iso.sh amd64     # albo arm64 / armhf / riscv64
DRY_RUN=1 linux/build-iso.sh arm64   # sam plan budowy
arch/amd64/build-iso.sh           # wrapper zgodności dla amd64
```

Wynik: `~/workspace/your_files/ArmaniOS_<arch>.iso` wraz
z sumą `.sha256`. Overlay (agenci, usługa systemd, Calamares,
LightDM/LXDE) jest wspólny: `linux/overlay/`.

## Instalacja

1. Nagraj ISO na pendrive (np. Rufus, `dd`, Ventoy) albo
   podepnij do maszyny wirtualnej (4 GB RAM, 25 GB dysku).
2. Boot: amd64 BIOS albo UEFI (Secure Boot wyłącz — obraz
   nie ma podpisu); arm64/armhf/riscv64 tylko UEFI/U-Boot
   zgodne z Debianem. Raspberry Pi i podobne SBC wymagają
   firmware producenta — samo ISO ich nie zastąpi.
3. Live: konto `armani` / hasło `armani` (zmień po instalacji),
   pulpit LXDE (XFCE do wyboru w LightDM).
4. Ikona „Zainstaluj ArmaniOS na dysk” uruchamia Calamares.
5. Po instalacji agenci działają jako usługa systemd
   `armani-agents`; konto `agents` ma ograniczone sudo
   (apt-get/aptitude/systemctl/armani-agents), komenda
   `armani-agents list|chess|audit|sysinfo`.

Uczciwie: wydanie Linux to Debian z nakładką ArmaniOS, nie
kernel ROBIN na prawdziwym sprzęcie; agenci to lokalny
rejestr + samonauka + audyt, bez wbudowanych modeli LLM.
Obrazy armhf/riscv64 nie były testowane na fizycznym SBC.
