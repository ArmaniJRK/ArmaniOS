#!/usr/bin/env python3
"""Buduje obrazy startowe ArmaniOS Live z bootloaderem HOOD.

Uklad dysku live (sektory 512 B):
  LBA 0      MBR / HOOD stage1 (+ tablica partycji)
  LBA 1..32  HOOD stage2 (menu BIOS)
  LBA 33..   kernel x86_64 (surowy obraz)
  LBA 8192   partycja ESP (FAT, EFI/BOOT/BOOTX64.EFI) - UEFI

Wyjscia w build/:
  armanios-live.img   dysk live bootowalny BIOS i UEFI
  armanios-live.iso   ISO live (El Torito: BIOS hard-disk emu + UEFI)
  esp.img             sam obraz ESP (do testow UEFI)

Wymaga: mtools (mformat/mcopy), xorriso (tylko ISO).
"""
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "build")
SECTOR = 512
KERNEL_LBA = 33
ESP_LBA = 8192  # kernel >2 MiB (glos startowy, indeks apt)
ESP_SECTORS = 8192          # 4 MiB
TOTAL_SECTORS = ESP_LBA + ESP_SECTORS


def read(name):
    with open(os.path.join(BUILD, name), "rb") as f:
        return f.read()


def partition_entry(bootable, ptype, start, count):
    # CHS wypelnione 0xFEFFFF (LBA-only), jak robią nowoczesne narzędzia
    return struct.pack("<B3sB3sII", 0x80 if bootable else 0,
                       b"\xfe\xff\xff", ptype, b"\xfe\xff\xff",
                       start, count)


def make_esp():
    esp_path = os.path.join(BUILD, "esp.img")
    with open(esp_path, "wb") as f:
        f.truncate(ESP_SECTORS * SECTOR)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    def run(*args):
        subprocess.run(args, check=True, env=env)
    run("mformat", "-i", esp_path, "-v", "ARMANIOS", "::")
    run("mmd", "-i", esp_path, "::/EFI")
    run("mmd", "-i", esp_path, "::/EFI/BOOT")
    run("mcopy", "-i", esp_path,
        os.path.join(BUILD, "BOOTX64.EFI"), "::/EFI/BOOT/BOOTX64.EFI")
    with open(esp_path, "rb") as f:
        return f.read()


def make_disk():
    stage1 = read("hood-stage1.bin")
    stage2 = bytearray(read("hood-stage2.bin"))
    kernel = read("kernel-x86_64.bin")
    if len(stage1) > 440:
        sys.exit(f"stage1 za duzy: {len(stage1)} > 440 B")
    if len(stage2) > 32 * SECTOR:
        sys.exit(f"stage2 za duzy: {len(stage2)} > {32 * SECTOR} B")
    kernel_sectors = (len(kernel) + SECTOR - 1) // SECTOR
    if KERNEL_LBA + kernel_sectors > ESP_LBA:
        sys.exit("kernel nie miesci sie przed partycja ESP")

    # patch liczby sektorow kernela w stage2 za unikalnym
    # znacznikiem 8 B 'HOODKSEC' (sam 'HOOD' wystepuje tez jako
    # immediate w fill_bootinfo; przy innym ukladzie linkera
    # patchowanie ostatniego wystapienia moglo trafic w kod
    # i stage2 ladowalby domyslne 64 sektory kernela)
    magic = b"HOODKSEC"
    if stage2.count(magic) != 1:
        sys.exit("znacznik HOODKSEC w stage2: oczekiwano 1, jest "
                 f"{stage2.count(magic)}")
    idx = stage2.find(magic)
    struct.pack_into("<I", stage2, idx + len(magic), kernel_sectors)
    if struct.unpack_from("<I", stage2, idx + len(magic))[0] != kernel_sectors:
        sys.exit("weryfikacja patcha kernel_sectors nieudana")

    img = bytearray(TOTAL_SECTORS * SECTOR)
    # MBR: kod stage1 + tablica partycji + sygnatura
    img[0:len(stage1)] = stage1
    # partycja 1: ESP (UEFI), partycja 2: HOOD+kernel (BIOS)
    img[446:462] = partition_entry(True, 0xEF, ESP_LBA, ESP_SECTORS)
    img[462:478] = partition_entry(False, 0x83, 1, ESP_LBA - 1)
    img[510:512] = b"\x55\xaa"
    # stage2 i kernel
    img[SECTOR:SECTOR + len(stage2)] = stage2
    off = KERNEL_LBA * SECTOR
    img[off:off + len(kernel)] = kernel
    # ESP
    esp = make_esp()
    img[ESP_LBA * SECTOR:ESP_LBA * SECTOR + len(esp)] = esp

    path = os.path.join(BUILD, "armanios-live.img")
    with open(path, "wb") as f:
        f.write(img)
    print(f"{path}: {len(img)} B, kernel {kernel_sectors} sektorow")
    return path


def make_iso(disk_path):
    staging = os.path.join(BUILD, "iso")
    os.makedirs(os.path.join(staging, "boot"), exist_ok=True)
    # obraz boot BIOS (emulacja dysku twardego) = dysk live,
    # ale libisofs wymaga w boot image dokladnie jednej partycji
    with open(disk_path, "rb") as f:
        disk = bytearray(f.read())
    disk[446:510] = b"\0" * 64
    disk[446:462] = partition_entry(True, 0x83, 0, TOTAL_SECTORS)
    with open(os.path.join(staging, "boot", "hood-bios.img"), "wb") as f:
        f.write(disk)
    with open(os.path.join(BUILD, "esp.img"), "rb") as f:
        esp = f.read()
    with open(os.path.join(staging, "boot", "efi.img"), "wb") as f:
        f.write(esp)
    with open(os.path.join(staging, "README.txt"), "w") as f:
        f.write("ArmaniOS Live - bootloader HOOD (BIOS + UEFI).\n"
                "System dziala z RAM, bez instalacji.\n")
    iso_path = os.path.join(BUILD, "armanios-live.iso")
    subprocess.run([
        "xorriso", "-as", "mkisofs", "-iso-level", "3",
        "-V", "ARMANIOS_LIVE",
        "-b", "boot/hood-bios.img", "-c", "boot/boot.cat",
        "-hard-disk-boot",
        "-eltorito-alt-boot", "-e", "boot/efi.img", "-no-emul-boot",
        "-o", iso_path, staging,
    ], check=True)
    print(f"{iso_path}: {os.path.getsize(iso_path)} B")
    return iso_path


if __name__ == "__main__":
    disk = make_disk()
    if "--no-iso" not in sys.argv:
        make_iso(disk)
