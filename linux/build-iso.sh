#!/bin/sh
# ArmaniOS: instalowalne ISO oparte o Debian 13 (trixie) dla platform:
#   amd64   - laptop/VM x86_64, BIOS+UEFI, Brave z oficjalnego repo
#   arm64   - laptopy ARM/VM/SBC z UEFI, Brave z oficjalnego repo arm64
#   armhf   - lekkie SBC ARMv7 (UEFI/U-Boot), Chromium z Debiana
#   riscv64 - eksperymentalne, UEFI/U-Boot, Chromium z Debiana
# Kazda platforma: LXDE (domyslny) + XFCE, aptitude, VLC, GIMP,
# Calamares, agenci ArmaniOS jako glowni administratorzy (systemd).
# Uzycie: linux/build-iso.sh [amd64|arm64|armhf|riscv64]
# DRY_RUN=1 wypisuje plan budowy bez wykonywania.
# Budowa obcej architektury wymaga qemu-user-static + binfmt
# (debootstrap --foreign i drugi etap w chroocie przez qemu).
set -eu
# KRYTYCZNE: host budujacy moze miec umask 0007 i katalog domowy
# setgid (2770 root:nogroup). Bez umask 022 debootstrap i cp -a
# overlay tworza /etc, /usr, /var jako 2770, przez co w obrazie
# live dbus (messagebus), LightDM i sesja uzytkownika nie maja
# dostepu do systemu plikow: dbus.service pada, LXDE nie wstaje,
# zostaje tylko tty1. Cala budowa idzie wiec na umask 022,
# a uprawnienia rootfs normalizujemy jeszcze przed squashfs.
umask 022
ARCH="${1:-${ARCH:-amd64}}"
case "$ARCH" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
    arm|armv7l) ARCH=armhf ;;
    riscv|rv64) ARCH=riscv64 ;;
esac
SUITE=trixie
MIRROR="${MIRROR:-http://deb.debian.org/debian}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HOME/armanios-$ARCH-build}"
ROOTFS="$WORK/rootfs"
ISO="$WORK/iso"
OUT="${OUT:-$HOME/workspace/your_files/ArmaniOS_$ARCH.iso}"

case "$ARCH" in
    amd64)
        KERNEL_PKG=linux-image-amd64
        GRUB_PKGS="grub-efi-amd64 grub-pc-bin"
        FIRMWARE="firmware-linux-free firmware-iwlwifi firmware-realtek firmware-misc-nonfree intel-microcode amd64-microcode"
        BROWSER=brave
        QEMU_USER=""
        ;;
    arm64)
        KERNEL_PKG=linux-image-arm64
        GRUB_PKGS="grub-efi-arm64"
        FIRMWARE="firmware-linux-free firmware-iwlwifi firmware-realtek firmware-misc-nonfree"
        BROWSER=brave
        QEMU_USER=qemu-aarch64-static
        ;;
    armhf)
        KERNEL_PKG=linux-image-armmp-lpae
        GRUB_PKGS="grub-efi-arm"
        FIRMWARE="firmware-linux-free firmware-realtek firmware-misc-nonfree"
        BROWSER=chromium
        QEMU_USER=qemu-arm-static
        ;;
    riscv64)
        KERNEL_PKG=linux-image-riscv64
        GRUB_PKGS="grub-efi-riscv64"
        FIRMWARE="firmware-linux-free firmware-misc-nonfree"
        BROWSER=chromium
        QEMU_USER=qemu-riscv64-static
        ;;
    *)
        echo "Nieznana platforma: $ARCH (amd64|arm64|armhf|riscv64)" >&2
        exit 2
        ;;
esac

if [ "${DRY_RUN:-0}" = "1" ]; then
    echo "ArmaniOS $ARCH: Debian $SUITE, kernel $KERNEL_PKG"
    echo "  bootloader: $GRUB_PKGS (UEFI$([ "$ARCH" = amd64 ] && echo ' + BIOS'))"
    echo "  przegladarka: $BROWSER; pulpit LXDE+XFCE; aptitude; VLC; GIMP; Calamares"
    echo "  jezyki agentow: gcc/g++/python3+pip/rustc+cargo/go/javac/kotlinc/node+npm/ruby/perl/php/lua (code create|compile|run, lekcje z bledow)"
    echo "  modele LLM agentow: $(case $ARCH in amd64|arm64) echo 'Ollama lokalnie (Llama/Mistral/Qwen/DeepSeek, llm pull) + API';; *) echo 'tylko API (brak Ollama na te platforme)';; esac)"
    echo "  firmware: $FIRMWARE"
    echo "  qemu-user: ${QEMU_USER:-brak (architektura hosta)}"
    echo "  wynik: $OUT"
    exit 0
fi

mkdir -p "$WORK" "$(dirname "$OUT")" "$WORK/tmp"
# grub-mkrescue kopiuje ISO przez TMPDIR; /tmp hosta bywa malym tmpfs
TMPDIR="$WORK/tmp"; export TMPDIR
chmod g-s "$WORK" 2>/dev/null || true
HOST_ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
if [ ! -f "$ROOTFS/.debootstrap-done" ]; then
    if [ "$ARCH" = "$HOST_ARCH" ]; then
        debootstrap --arch="$ARCH" \
            --components=main,contrib,non-free,non-free-firmware \
            "$SUITE" "$ROOTFS" "$MIRROR"
    else
        command -v "$QEMU_USER" >/dev/null 2>&1 || {
            echo "Brak $QEMU_USER: zainstaluj qemu-user-static i binfmt-support" >&2
            exit 1
        }
        debootstrap --foreign --arch="$ARCH" \
            --components=main,contrib,non-free,non-free-firmware \
            "$SUITE" "$ROOTFS" "$MIRROR"
        cp "$(command -v "$QEMU_USER")" "$ROOTFS/usr/bin/"
        chroot "$ROOTFS" /debootstrap/debootstrap --second-stage
    fi
    touch "$ROOTFS/.debootstrap-done"
fi

cat > "$ROOTFS/etc/apt/sources.list" <<EOF
deb $MIRROR $SUITE main contrib non-free non-free-firmware
deb $MIRROR $SUITE-updates main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security $SUITE-security main contrib non-free non-free-firmware
EOF
echo "armanios" > "$ROOTFS/etc/hostname"
cat > "$ROOTFS/etc/hosts" <<'EOF'
127.0.0.1 localhost armanios
::1 localhost ip6-localhost ip6-loopback
EOF

if [ "$BROWSER" = brave ]; then
    # Oficjalne repozytorium Brave (amd64 i arm64; wtyczki Chromium)
    curl -fsSLo "$ROOTFS/usr/share/keyrings/brave-browser-archive-keyring.gpg" \
        https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/brave-browser-archive-keyring.gpg] https://brave-browser-apt-release.s3.brave.com/ stable main" \
        > "$ROOTFS/etc/apt/sources.list.d/brave-browser-release.list"
    # Pakiety Brave pobieramy na hoscie (chroot moze nie miec CA/proxy),
    # repozytorium zostaje w systemie do aktualizacji po instalacji.
    BRAVE_INDEX="$(curl -fsSL "https://brave-browser-apt-release.s3.brave.com/dists/stable/main/binary-$ARCH/Packages")"
    BRAVE_DEB="$(printf '%s\n' "$BRAVE_INDEX" | awk '/^Filename:/{print $2; exit}')"
    curl -fsSLo "$ROOTFS/tmp/brave-browser.deb" \
        "https://brave-browser-apt-release.s3.brave.com/$BRAVE_DEB"
    BRAVE_KEYRING="$(printf '%s\n' "$BRAVE_INDEX" | awk '/^Package: brave-keyring/{f=1} f && /^Filename:/{print $2; exit}')"
    curl -fsSLo "$ROOTFS/tmp/brave-keyring.deb" \
        "https://brave-browser-apt-release.s3.brave.com/$BRAVE_KEYRING"
fi

# Pelne modele LLM agentow: runtime Ollama (oficjalny tarball) dla
# amd64/arm64; wagi otwartych modeli pobiera armani-agents llm pull
# po instalacji (kilka GB, nie pakujemy ich do ISO). armhf/riscv64:
# brak binarki Ollama - agenci dzialaja przez API z kluczem.
case "$ARCH" in
    amd64|arm64)
        curl -fsSL "https://ollama.com/download/ollama-linux-$ARCH.tgz" \
            | tar -xz -C "$ROOTFS/usr/local"
        ;;
esac

mount -t proc proc "$ROOTFS/proc" 2>/dev/null || true
mount -t sysfs sys "$ROOTFS/sys" 2>/dev/null || true
mount --bind /dev "$ROOTFS/dev" 2>/dev/null || true
mount --bind /dev/pts "$ROOTFS/dev/pts" 2>/dev/null || true
cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf" || true
# Proxy budujacego hosta (jesli jest) tylko na czas budowy, usuwany przed squashfs
for f in /etc/apt/apt.conf.d/*proxy*; do
    [ -f "$f" ] && cp "$f" "$ROOTFS/etc/apt/apt.conf.d/99build-proxy"
done
grep -q hatch-egress-proxy /etc/hosts 2>/dev/null && \
    grep hatch-egress-proxy /etc/hosts >> "$ROOTFS/etc/hosts" || true

# Zmienne platformy dla chroota (heredoc bez cytowania: $ rozwijane tu)
# TMPDIR hosta ($WORK/tmp) nie istnieje w chroocie: postinst
# ssl-cert (mktemp) padal na nim i cala budowa konczyla sie
# bledem dpkg przy cups - kasujemy TMPDIR dla chroota.
chroot "$ROOTFS" /usr/bin/env -u TMPDIR -u http_proxy -u https_proxy -u HTTP_PROXY \
    -u HTTPS_PROXY -u all_proxy -u ALL_PROXY /bin/sh -e <<CHROOT
export DEBIAN_FRONTEND=noninteractive
# Wine: programy Windows 32-bit wymagaja architektury i386
if [ "$ARCH" = amd64 ]; then dpkg --add-architecture i386; fi
apt-get update || true
apt-get install -y --no-install-recommends ca-certificates
apt-get update || true
apt-get install -y --no-install-recommends \
    $KERNEL_PKG live-boot systemd-sysv dbus sudo locales \
    network-manager wpasupplicant $FIRMWARE \
    xserver-xorg-core xserver-xorg-video-all xserver-xorg-input-all \
    lightdm lightdm-gtk-greeter lxde lxterminal pcmanfm \
    xfce4 xfce4-terminal thunar mousepad aptitude \
    ristretto pavucontrol pipewire wireplumber pipewire-pulse \
    vlc gimp \
    mc putty remmina remmina-plugin-rdp remmina-plugin-vnc \
    xarchiver gnome-disk-utility lxtask network-manager-gnome \
    gnome-clocks xboard gnuchess nsnake geany micro gufw \
    hardinfo synaptic audacious gnome-multi-writer alsa-utils \
    wine winetricks \
    conky-all ffmpeg mpv imagemagick file-roller gparted baobab \
    gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
    gstreamer1.0-libav mesa-utils vulkan-tools gvfs-backends \
    tumbler ffmpegthumbnailer fonts-noto-core p7zip-full \
    cups system-config-printer simple-scan blueman bluez \
    calamares $GRUB_PKGS os-prober efibootmgr \
    python3 git gnupg openssh-client openssh-server curl wget ca-certificates \
    jq rsync \
    fonts-dejavu fonts-liberation htop nano \
    squashfs-tools xorriso grub-common
if [ "$ARCH" = amd64 ]; then
    apt-get install -y --no-install-recommends wine32:i386 || true
fi
# Agenci 8.2: CLI repo GitHub/GitLab (gdy pakiet jest w Debianie;
# brak pakietu nie wywraca budowy - git+token+SSH/PGP dziala dalej)
apt-get install -y --no-install-recommends gh glab || true
# Agenci 8.4: skrypty i kompilacja programow we wszystkich
# jezykach z bibliotek i repozytoriow (armani-agents code).
# Grupy osobno z || true: brak pakietu na platformie (np.
# kotlin/rustc na armhf/riscv64) nie wywraca calej budowy,
# a code langs uczciwie pokazuje BRAK narzedzia.
apt-get install -y --no-install-recommends build-essential python3-pip || true
apt-get install -y --no-install-recommends nodejs npm ruby perl php-cli lua5.4 || true
apt-get install -y --no-install-recommends rustc cargo golang || true
apt-get install -y --no-install-recommends default-jdk-headless kotlin || true
if [ "$BROWSER" = brave ]; then
    apt-get install -y --no-install-recommends /tmp/brave-keyring.deb /tmp/brave-browser.deb
    rm -f /tmp/brave-browser.deb /tmp/brave-keyring.deb
else
    # Brave nie wydaje tej platformy: Chromium z Debiana
    apt-get install -y --no-install-recommends chromium
fi
echo "pl_PL.UTF-8 UTF-8" >> /etc/locale.gen
echo "en_US.UTF-8 UTF-8" >> /etc/locale.gen
locale-gen
echo "LANG=pl_PL.UTF-8" > /etc/default/locale
ln -sf /usr/share/zoneinfo/Europe/Warsaw /etc/localtime
# Konto Armaniego (haslo: armani - zmien po instalacji) i konto agentow
id armani >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo,audio,video,netdev,plugdev armani
echo "armani:armani" | chpasswd
id agents >/dev/null 2>&1 || useradd -r -m -d /var/lib/armani-agents -s /bin/bash agents
echo "agents ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/bin/aptitude, /usr/bin/systemctl, /usr/local/bin/armani-agents" \
    > /etc/sudoers.d/armani-agents
chmod 440 /etc/sudoers.d/armani-agents
# ROBIN 8.3: kazdy agent jest osobnym uzytkownikiem agent-<nazwa>
# (uid 2000+, typ agent, nie czlowiek): nologin, haslo zablokowane,
# bez sudo, ukryty w LightDM/AccountsService. Alias z prefiksem
# agent- celowo odroznia go od konta czlowieka armani/root.
# Jako ten uzytkownik agent sam generuje wlasny klucz API:
# sudo -u agent-<nazwa> armani-agents api key generate
mkdir -p /var/lib/AccountsService/users /var/lib/armani-agents/api-keys /var/lib/armani-agents/users /var/lib/armani-agents/code
chmod 711 /var/lib/armani-agents /var/lib/armani-agents/api-keys
uid=2000
for a in local codex claude gemini grok mistral llama deepseek qwen operator; do
    login="agent-$a"
    home="/var/lib/armani-agents/users/$login"
    id "$login" >/dev/null 2>&1 || useradd -u "$uid" -g agents -d "$home" -s /usr/sbin/nologin -c "ArmaniOS agent $a (nie czlowiek)" "$login"
    usermod -L "$login" || true
    mkdir -p "$home" "/var/lib/armani-agents/api-keys/$a" "/var/lib/armani-agents/code/$a"
    chown "$login:agents" "$home" "/var/lib/armani-agents/api-keys/$a" "/var/lib/armani-agents/code/$a"
    chmod 700 "$home" "/var/lib/armani-agents/api-keys/$a" "/var/lib/armani-agents/code/$a"
    printf '[User]\nSystemAccount=true\n' > "/var/lib/AccountsService/users/$login"
    uid=$((uid + 1))
done
systemctl enable NetworkManager lightdm ssh armani-agents ollama || true
# Domyslny cel graficzny: samo "enable lightdm" tworzy tylko alias
# display-manager.service, a debootstrap nie ustawia default.target
# w /etc - bez tego systemd moze wstac w multi-user (tty1, bez GUI).
systemctl set-default graphical.target || true
apt-get clean
rm -rf /var/lib/apt/lists/*
CHROOT

# Overlay ArmaniOS: agenci, usluga systemd, skrot na pulpicie
cp -a "$HERE/overlay/." "$ROOTFS/"
# Release notes takze w zainstalowanym systemie (Calamares kopiuje
# rootfs): /usr/share/doc/armanios/release-notes.md. Ta sama
# notatka laduje nizej w korzeniu ISO obok iso.sha256.
mkdir -p "$ROOTFS/usr/share/doc/armanios"
cp "$HERE/release-notes.md" "$ROOTFS/usr/share/doc/armanios/release-notes.md"
cp "$HERE/release-notes.en.md" "$ROOTFS/usr/share/doc/armanios/release-notes.en.md"
chmod 644 "$ROOTFS/usr/share/doc/armanios/release-notes.md" \
    "$ROOTFS/usr/share/doc/armanios/release-notes.en.md"
# Normalizacja uprawnien (patrz umask na gorze): katalogi glowne
# rootfs i wszystko z overlay ma byc czytelne dla kazdego, inaczej
# dbus/LightDM/sesja LXDE padaja na braku dostepu do /etc i /usr.
# Nie ruszamy celowo prywatnych sciezek pakietow (/root, /etc/shadow,
# /etc/ssl/private, home uzytkownika) - ich tryby ustawiaja pakiety.
chmod 755 "$ROOTFS"
for d in etc usr var home opt srv mnt media boot; do
    [ -d "$ROOTFS/$d" ] && chmod 755 "$ROOTFS/$d"
done
( cd "$HERE/overlay" && find . -type d -print ) | while read -r d; do
    chmod 755 "$ROOTFS/$d"
done
( cd "$HERE/overlay" && find . -type f -print ) | while read -r f; do
    chmod 644 "$ROOTFS/$f"
done
chmod 755 "$ROOTFS/usr/local/bin/armani-agents" "$ROOTFS/usr/local/bin/armani-webapp"
mkdir -p "$ROOTFS/etc/systemd/system/multi-user.target.wants"
ln -sf /etc/systemd/system/armani-agents.service \
    "$ROOTFS/etc/systemd/system/multi-user.target.wants/armani-agents.service"
ln -sf /etc/systemd/system/ollama.service \
    "$ROOTFS/etc/systemd/system/multi-user.target.wants/ollama.service"
# Jawny default.target=graphical.target w rootfs (nie polegamy na
# symlinku z /usr/lib ani na systemctl w chroocie): inaczej live
# bootuje tylko do tty1 i LightDM/LXDE nigdy nie startuje.
ln -sf /usr/lib/systemd/system/graphical.target \
    "$ROOTFS/etc/systemd/system/default.target"
mkdir -p "$ROOTFS/etc/systemd/system/graphical.target.wants"
ln -sf /usr/lib/systemd/system/lightdm.service \
    "$ROOTFS/etc/systemd/system/graphical.target.wants/display-manager.service"
# Czysty pulpit konta armani: bez starych ikon z poprzednich
# budow rootfs (skel jest jedynym zrodlem ikon pulpitu).
rm -rf "$ROOTFS/home/armani/Desktop"
mkdir -p "$ROOTFS/home/armani/Desktop"
# Caly skel (pulpit z aplikacjami + konfiguracja LXDE/XFCE z tapeta
# bialego wegorza), nie tylko Desktop: inaczej pcmanfm startuje
# z czarnym tlem i bez ikon aplikacji.
cp -a "$ROOTFS/etc/skel/." "$ROOTFS/home/armani/" || true
chmod 755 "$ROOTFS/home/armani/Desktop/"*.desktop 2>/dev/null || true
chroot "$ROOTFS" chown -R armani:armani /home/armani
chroot "$ROOTFS" chown -R agents:agents /var/lib/armani-agents || true
# Konta agent-<nazwa> (8.3): po chown powyzej przywroc wlascicieli
# katalogow domowych i kluczy API kazdego agenta.
chroot "$ROOTFS" sh -c '
chmod 711 /var/lib/armani-agents /var/lib/armani-agents/api-keys
for a in local codex claude gemini grok mistral llama deepseek qwen operator; do
    mkdir -p "/var/lib/armani-agents/users/agent-$a" "/var/lib/armani-agents/api-keys/$a"
    chown "agent-$a:agents" "/var/lib/armani-agents/users/agent-$a" "/var/lib/armani-agents/api-keys/$a"
    chmod 700 "/var/lib/armani-agents/users/agent-$a" "/var/lib/armani-agents/api-keys/$a"
done' || true

rm -f "$ROOTFS/etc/apt/apt.conf.d/99build-proxy"
# qemu-user tylko do budowy obcej architektury, nie do obrazu
[ -n "$QEMU_USER" ] && rm -f "$ROOTFS/usr/bin/$QEMU_USER"
umount "$ROOTFS/dev/pts" "$ROOTFS/dev" "$ROOTFS/sys" "$ROOTFS/proc" \
    "$ROOTFS/mnt/out" "$ROOTFS/mnt/iso" 2>/dev/null || true

# Squashfs live + kernel/initrd (narzedzia hosta, a jak ich brak -
# te z rootfs Debiana: squashfs-tools/xorriso/grub sa w obrazie)
if command -v mksquashfs >/dev/null 2>&1; then
    MKSQUASHFS=mksquashfs
else
    MKSQUASHFS="$ROOTFS/usr/bin/mksquashfs"
fi
rm -rf "$ISO"
mkdir -p "$ISO/live" "$ISO/boot/grub"
"$MKSQUASHFS" "$ROOTFS" "$ISO/live/filesystem.squashfs" -comp zstd -Xcompression-level 3 -b 1M \
    -wildcards -e 'proc/*' 'sys/*' 'dev/*' 'run/*' 'tmp/*' \
    'var/cache/apt/archives/*'
cp "$ROOTFS"/boot/vmlinuz-* "$ISO/live/vmlinuz"
cp "$ROOTFS"/boot/initrd.img-* "$ISO/live/initrd.img"
# Release notes i sumy kontrolne w korzeniu ISO. iso.sha256
# zawiera sumy ladunku live (squashfs/kernel/initrd/notatka),
# weryfikowalne z zamontowanego obrazu: sha256sum -c iso.sha256.
# Sumy calego pliku ISO nie da sie wlozyc do srodka tego samego
# ISO (dodanie pliku zmienia sume) - finalna suma jest w pliku
# $OUT.sha256 obok ISO i dopisana do zewnetrznej kopii notatki.
cp "$HERE/release-notes.md" "$ISO/release-notes.md"
cp "$HERE/release-notes.en.md" "$ISO/release-notes.en.md"
{
    echo "# ArmaniOS $ARCH: sumy SHA256 ladunku live w tym ISO."
    echo "# Weryfikacja z zamontowanego obrazu: sha256sum -c iso.sha256"
    echo "# Suma calego pliku ISO jest w zewnetrznym pliku .sha256"
    echo "# publikowanym razem z ISO (nie moze byc w srodku ISO)."
    ( cd "$ISO" && sha256sum live/filesystem.squashfs live/vmlinuz \
        live/initrd.img release-notes.md release-notes.en.md )
} > "$ISO/iso.sha256"
chmod 644 "$ISO/release-notes.md" "$ISO/release-notes.en.md" "$ISO/iso.sha256"

cat > "$ISO/boot/grub/grub.cfg" <<EOF
set timeout=10
set default=0
menuentry "ArmaniOS $ARCH (live LXDE, agenci + przegladarka + VLC + GIMP)" {
    linux /live/vmlinuz boot=live components quiet splash locales=pl_PL.UTF-8 keyboard-layouts=pl
    initrd /live/initrd.img
}
menuentry "ArmaniOS $ARCH (live, tryb awaryjny nomodeset)" {
    linux /live/vmlinuz boot=live components nomodeset locales=pl_PL.UTF-8 keyboard-layouts=pl
    initrd /live/initrd.img
}
EOF

VOLID="$(printf 'ARMANIOS_%s' "$ARCH" | tr 'a-z' 'A-Z')"
if command -v grub-mkrescue >/dev/null 2>&1 && [ "$ARCH" = "$HOST_ARCH" ]; then
    grub-mkrescue -o "$OUT" "$ISO" -- -volid "$VOLID"
else
    # grub-mkrescue z rootfs docelowej architektury w chroocie
    # (dla obcej architektury przez qemu-user), ISO i wynik bind-mount.
    [ -n "$QEMU_USER" ] && cp "$(command -v "$QEMU_USER")" "$ROOTFS/usr/bin/"
    mkdir -p "$ROOTFS/mnt/iso" "$ROOTFS/mnt/out"
    mount --bind "$ISO" "$ROOTFS/mnt/iso"
    mount --bind "$(dirname "$OUT")" "$ROOTFS/mnt/out"
    chroot "$ROOTFS" grub-mkrescue -o "/mnt/out/$(basename "$OUT")" \
        /mnt/iso -- -volid "$VOLID"
    umount "$ROOTFS/mnt/out" "$ROOTFS/mnt/iso"
    [ -n "$QEMU_USER" ] && rm -f "$ROOTFS/usr/bin/$QEMU_USER"
fi
# Zewnetrzne pliki release obok ISO: suma calego ISO (sama nazwa
# pliku, zeby sha256sum -c dzialal w katalogu pobierania), kopia
# iso.sha256 oraz release-notes.md z dopisana finalna suma ISO.
( cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" ) > "$OUT.sha256"
cp "$OUT.sha256" "$(dirname "$OUT")/iso.sha256"
cp "$HERE/release-notes.md" "$(dirname "$OUT")/release-notes.md"
cp "$HERE/release-notes.en.md" "$(dirname "$OUT")/release-notes.en.md"
{
    echo ""
    echo "## Suma kontrolna tego pliku ISO"
    echo ""
    echo "- \`$(basename "$OUT")\` SHA256: \`$(awk '{print $1}' "$OUT.sha256")\`"
    echo "- Weryfikacja: \`sha256sum -c $(basename "$OUT").sha256\`"
} >> "$(dirname "$OUT")/release-notes.md"
{
    echo ""
    echo "## Checksum of this ISO file"
    echo ""
    echo "- \`$(basename "$OUT")\` SHA256: \`$(awk '{print $1}' "$OUT.sha256")\`"
    echo "- Verify: \`sha256sum -c $(basename "$OUT").sha256\`"
} >> "$(dirname "$OUT")/release-notes.en.md"
echo "Gotowe: $OUT"
ls -lh "$OUT"
