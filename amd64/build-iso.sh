#!/bin/sh
# ArmaniOS amd64: instalowalne ISO oparte o Debian 13 (trixie), x86_64/amd64.
# Prawdziwa przegladarka Brave (oficjalne repo Brave, wtyczki Chromium),
# VLC (muzyka/wideo), GIMP (edycja zdjec), LXDE (domyslny lekki pulpit,
# XFCE jako alternatywa), aptitude, instalator Calamares,
# agenci ArmaniOS jako glowni administratorzy (usluga systemd).
# Uruchamiac jako root na Debianie/Ubuntu amd64. Wynik: $OUT (domyslnie
# ~/workspace/your_files/ArmaniOS_amd64.iso).
set -eu
WORK="${WORK:-$HOME/amd64-build}"
ROOTFS="$WORK/rootfs"
ISO="$WORK/iso"
OUT="${OUT:-$HOME/workspace/your_files/ArmaniOS_amd64.iso}"
SUITE=trixie
MIRROR="${MIRROR:-http://deb.debian.org/debian}"
HERE="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$WORK" "$(dirname "$OUT")"
chmod g-s "$WORK" 2>/dev/null || true
if [ ! -f "$ROOTFS/.debootstrap-done" ]; then
    debootstrap --arch=amd64 --components=main,contrib,non-free,non-free-firmware \
        "$SUITE" "$ROOTFS" "$MIRROR"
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

# Oficjalne repozytorium Brave (prawdziwy Brave z silnikami Chromium i wtyczkami)
curl -fsSLo "$ROOTFS/usr/share/keyrings/brave-browser-archive-keyring.gpg" \
    https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/brave-browser-archive-keyring.gpg] https://brave-browser-apt-release.s3.brave.com/ stable main" \
    > "$ROOTFS/etc/apt/sources.list.d/brave-browser-release.list"
# Pakiet Brave pobieramy na hoscie (chroot moze nie miec jeszcze CA/proxy),
# repozytorium zostaje w systemie do aktualizacji po instalacji.
BRAVE_DEB="$(curl -fsSL https://brave-browser-apt-release.s3.brave.com/dists/stable/main/binary-amd64/Packages \
    | awk '/^Filename:/{print $2; exit}')"
curl -fsSLo "$ROOTFS/tmp/brave-browser.deb" \
    "https://brave-browser-apt-release.s3.brave.com/$BRAVE_DEB"
BRAVE_KEYRING="$(curl -fsSL https://brave-browser-apt-release.s3.brave.com/dists/stable/main/binary-amd64/Packages \
    | awk '/^Package: brave-keyring/{f=1} f && /^Filename:/{print $2; exit}')"
curl -fsSLo "$ROOTFS/tmp/brave-keyring.deb" \
    "https://brave-browser-apt-release.s3.brave.com/$BRAVE_KEYRING"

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

chroot "$ROOTFS" /usr/bin/env -u http_proxy -u https_proxy -u HTTP_PROXY \
    -u HTTPS_PROXY -u all_proxy -u ALL_PROXY /bin/sh -e <<'CHROOT'
export DEBIAN_FRONTEND=noninteractive
apt-get update || true
apt-get install -y --no-install-recommends ca-certificates
apt-get update || true
apt-get install -y --no-install-recommends \
    linux-image-amd64 live-boot systemd-sysv dbus sudo locales \
    network-manager wpasupplicant firmware-linux-free firmware-iwlwifi \
    firmware-realtek firmware-misc-nonfree intel-microcode amd64-microcode \
    xserver-xorg-core xserver-xorg-video-all xserver-xorg-input-all \
    lightdm lightdm-gtk-greeter lxde lxterminal pcmanfm \
    xfce4 xfce4-terminal thunar mousepad aptitude \
    ristretto pavucontrol pipewire wireplumber pipewire-pulse \
    vlc gimp \
    calamares grub-efi-amd64 grub-pc-bin os-prober efibootmgr \
    python3 git openssh-server curl wget ca-certificates \
    fonts-dejavu fonts-liberation htop nano
apt-get install -y --no-install-recommends /tmp/brave-keyring.deb /tmp/brave-browser.deb
rm -f /tmp/brave-browser.deb /tmp/brave-keyring.deb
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
systemctl enable NetworkManager lightdm ssh armani-agents || true
apt-get clean
rm -rf /var/lib/apt/lists/*
CHROOT

# Overlay ArmaniOS: agenci, usluga systemd, skrot na pulpicie
cp -a "$HERE/overlay/." "$ROOTFS/"
chmod +x "$ROOTFS/usr/local/bin/armani-agents"
mkdir -p "$ROOTFS/etc/systemd/system/multi-user.target.wants"
ln -sf /etc/systemd/system/armani-agents.service \
    "$ROOTFS/etc/systemd/system/multi-user.target.wants/armani-agents.service"
mkdir -p "$ROOTFS/home/armani/Desktop"
cp -a "$ROOTFS/etc/skel/Desktop/." "$ROOTFS/home/armani/Desktop/" || true
chroot "$ROOTFS" chown -R armani:armani /home/armani
chroot "$ROOTFS" chown -R agents:agents /var/lib/armani-agents || true

rm -f "$ROOTFS/etc/apt/apt.conf.d/99build-proxy"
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

cat > "$ISO/boot/grub/grub.cfg" <<'EOF'
set timeout=10
set default=0
menuentry "ArmaniOS amd64 (live LXDE, agenci + Brave + VLC + GIMP)" {
    linux /live/vmlinuz boot=live components quiet splash locales=pl_PL.UTF-8 keyboard-layouts=pl
    initrd /live/initrd.img
}
menuentry "ArmaniOS amd64 (live, tryb awaryjny nomodeset)" {
    linux /live/vmlinuz boot=live components nomodeset locales=pl_PL.UTF-8 keyboard-layouts=pl
    initrd /live/initrd.img
}
EOF

if command -v grub-mkrescue >/dev/null 2>&1; then
    grub-mkrescue -o "$OUT" "$ISO" -- -volid ARMANIOS_AMD64
else
    # Brak narzedzi na hoscie: grub-mkrescue z rootfs w chroocie,
    # katalog ISO i wynik podmontowane bind-mountem.
    mkdir -p "$ROOTFS/mnt/iso" "$ROOTFS/mnt/out"
    mount --bind "$ISO" "$ROOTFS/mnt/iso"
    mount --bind "$(dirname "$OUT")" "$ROOTFS/mnt/out"
    chroot "$ROOTFS" grub-mkrescue -o "/mnt/out/$(basename "$OUT")" \
        /mnt/iso -- -volid ARMANIOS_AMD64
    umount "$ROOTFS/mnt/out" "$ROOTFS/mnt/iso"
fi
sha256sum "$OUT" > "$OUT.sha256"
echo "Gotowe: $OUT"
ls -lh "$OUT"
