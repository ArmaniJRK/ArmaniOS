#!/usr/bin/env python3
"""Testy funkcji kernela ArmaniOS w QEMU (x86_64, serial).

Tryby (cele Makefile):
    make test-interrupts    -> interrupts
    make test-boot-memory   -> boot-memory
    make test-usermode      -> usermode
    make test-browser       -> browser
    make test-appclass      -> appclass
    make test-languages     -> languages
    make test-media         -> media
    make test-full          -> full

Zakres uczciwie, zgodnie ze stanem kernela ROBIN 6.7:
- interrupts: IDT wyjątków CPU 0-31 i bramka int 0x80; sprzętowe
  IRQ nadal polling (PIT ~100 Hz). Test: TSC/PIT (`uptime`),
  INT 21h warstwy DOS, wyjątek UD2 procesu ring 3 (`usermode
  fault`: proces kończy się, kernel działa dalej) i shell po nim.
- boot-memory: boot end-to-end obrazu live przez HOOD BIOS
  (MBR, mapa E820) i HOOD UEFI (OVMF, GetMemoryMap), bootinfo
  v2 (`hood`: loader, typ bootu, regiony mapy), /proc/meminfo
  (MemTotal/MemFree z alokatora stron) i `usermode memory`.
  Wymaga obrazów z `make images` (mtools, xorriso) i OVMF.
- usermode: ring 3 x86_64 (GDT/TSS, osobne PML4 procesu),
  syscall int 0x80 write/exit, loader statycznych ELF64 ET_EXEC
  i odzyskiwanie po wyjątku procesu (`usermode test`: probe
  write/exit=42 + UD2), a do tego konta/sudo, SELinux Enforcing
  i bramka uprawnień agentów (obserwator: odczyt tak, instalacja
  pakietu nie).
- browser: silnik HTML/CSS/JavaScript w runtime userspace ring 3
  (statyczny ELF, syscall read/write), Brave brave://engine-test,
  DOM/linki/przyciski/onclick/console/brave js oraz -help/man.

Każdy tryb bootuje QEMU, czeka na prompt armash i wysyła komendy
po jednej, sprawdzając odpowiedź każdej komendy osobno (nie cały
transkrypt, żeby banner bootu nie dawał fałszywego PASS).

Użycie:
    python3 tools/test_kernel_features.py <tryb> [--timeout 60]
    python3 tools/test_kernel_features.py --selftest

--selftest sprawdza logikę asercji na syntetycznych odpowiedziach
(bez QEMU), do lokalnej weryfikacji skryptu.

Kod wyjścia 0 = PASS, 1 = FAIL (z ostatnimi liniami seriala).
"""

import argparse
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT = b"armani@armanios:~$"

# tryb -> lista (komenda, [oczekiwane fragmenty odpowiedzi])
# Fragmenty celowo nie występują w samej komendzie (echo seriala).
COMMANDS = {
    "interrupts": [
        ("uptime", ["TSC od startu kernela", "PIT"]),
        ("cat /proc/uptime", [r"^\d+\.00\r?$"]),
        ("win32 list", ["DOS INT 21h: AH=02h,09h,40h,4Ch"]),
        ("usermode fault", ["wyjatek procesu #6",
                            "kernel dziala dalej"]),
        ("uptime", ["cykli"]),
    ],
    "usermode": [
        ("usermode status", ["ring 3", "alokator stron"]),
        ("usermode memory", ["mapa pamieci fizycznej", "usable"]),
        ("usermode test", ["ELF ring3: write",
                           "usermode test: PASS"]),
        ("id", [r"uid=1000\(armani\)", "sudoers=tak"]),
        ("id -Z", [r"context=\w+:\w+:\w+_t"]),
        ("getenforce", ["Enforcing"]),
        ("sudo -l", ["masz prawo sudo"]),
        ("sudo agents exec obserwator uptime",
         ["TSC od startu kernela"], "armani"),
        ("sudo agents exec obserwator getit install calc",
         ["odmowa, brak uprawnienia"], "armani"),
    ],
    "browser": [
        ("browser status", ["silnik HTML/CSS/JavaScript",
                            "userspace ring 3"]),
        ("browser test", ["CSS kaskada i kolory PASS",
                          "JS mutacja DOM PASS",
                          "onclick przycisku PASS",
                          "browser test: PASS"]),
        ("brave brave://engine-test",
         ["Tytul: Silnik Brave - test", "HTML i CSS dzialaja",
          "JS dziala: DOM zmieniony"]),
        ("brave dom", ["link 0: Strona powitalna Brave",
                       "przycisk 0: Kliknij mnie",
                       "console: silnik start"]),
        ("brave links", ["-> brave://welcome"]),
        ("brave button 0", ["Kliknieto przycisk",
                            "console: klik przycisku obsluzony"]),
        ("brave console", ["console: silnik start"]),
        # armash zdejmuje cudzyslowy jak shell, wiec literal liczbowy
        ("brave js document.title = 12345;",
         ["brave js: wykonano, tytul: 12345"]),
        ("brave click 0", ["Privacy. By Default."]),
        ("browser -help", ["silnik przegladarki HTML/CSS/JavaScript"]),
        ("man browser", ["runtime userspace ring 3"]),
        ("usermode status", ["read=0, write=1, exit=60"]),
    ],
    "appclass": [
        ("appclass list", ["Klasyfikacja aplikacji", "snake -> userspace",
                           "selinux -> kernel", "brave -> hybryda"]),
        ("appclass show snake", ["snake -> userspace"]),
        ("appclass run snake 7", ["Snake userspace", "wynik=7",
                                  "userspace ring 3"]),
        ("appclass run selinux", ["klasa kernel", "nie uruchamiam"]),
        ("appclass test", ["appclass test: PASS"]),
        ("sudo getit install rust", ["Klasyfikacja instalacji: rust -> userspace"], "armani"),
        ("pip install html5lib", ["Klasyfikacja instalacji: html5lib -> userspace"]),
        ("appclass -help", ["klasyfikacja aplikacji kernel/userspace"]),
        ("man appclass", ["klasyfikacja aplikacji kernel/userspace"]),
    ],
    "languages": [
        ("languages list", ["Rust", "Kotlin", "Ruby", "JavaScript",
                            "Java", "Node.js", "HTML"]),
        ("rustc sample", ["Rust 6x7=42"]),
        ("kotlin sample", ["Kotlin 6x7=42"]),
        ("ruby sample", ["Ruby 6x7=42"]),
        ("js sample", ["JavaScript 6x7=42"]),
        ("java sample", ["Java 6x7=42"]),
        ("node sample", ["Node.js 6x7=42"]),
        ("html sample", ["HTML dziala", "html ok"]),
        ("languages test", ["languages test: PASS"]),
        ("rustc -help", ["Rust userspace"]),
        ("man html", ["HTML userspace"]),
    ],
    "media": [
        ("sudo mkfs.jrk", ["utworzono JRK"], "armani"),
        ("sudo mount /dev/ram0 /mnt/jrk", ["zamontowany na /mnt/jrk"], "armani"),
        ("codecs test", ["rozpoznawanie naglowkow 7/7 OK",
                         "parser MP3", "parser H.264",
                         "rejestr wideo/audio/obraz 29/35/11 OK"]),
        ("vlc codecs", ["Rejestr kodekow ArmaniOS: wideo 29",
                        "h266", "prores", "ffv1"]),
        ("gom codecs", ["audio 35", "truehd", "wavpack", "g726"]),
        ("vlc sample", ["przykladowa lista odtwarzania"]),
        ("vlc playlist add /mnt/jrk/klip.vvc",
         ["dodano do playlisty klip.vvc", "kodek h266"]),
        ("vlc playlist repeat all", ["repeat all"]),
        ("vlc playlist shuffle on", ["shuffle on"]),
        ("vlc playlist save", ["zapisano playliste M3U",
                               "vlc-playlist.m3u", "6 pozycji"]),
        ("vlc playlist clear", ["playlista wyczyszczona", "lista 0/32"]),
        ("vlc playlist load", ["wczytano playliste", "6 pozycji"]),
        ("gom sample", ["przykladowa lista odtwarzania"]),
        ("gom playlist add /mnt/jrk/utwor.wv",
         ["dodano do playlisty utwor.wv", "kodek wavpack"]),
        ("gom playlist save", ["zapisano playliste M3U",
                               "gom-playlist.m3u", "6 pozycji"]),
        ("gom playlist remove 6", ["usunieto pozycje playlisty",
                                   "lista 5/32"]),
        ("vlc -help", ["wszystkie kodeki wideo", "playlist list"]),
        ("man gom", ["wszystkie kodeki audio", "playlist list"]),
    ],
    "full": [
        ("appclass full", ["sklasyfikowane programy=265",
                           "/bin sklasyfikowane 251/251",
                           "appclass full: PASS"]),
        ("appclass deps brave", ["biblioteki wymagane:",
                                 "libbrowser", "getit:html5",
                                 "pip:html5lib"]),
        ("appclass full vlc", ["vlc -> userspace",
                               "pelna funkcjonalnosc: OK"]),
        ("libs test libz", ["OK   libz inflate zlib 296B",
                            "OK   libz inflate gzip.CRC32 296B"]),
        ("libs test libpng", ["OK   libpng dekoder pikseli 2x2"]),
        ("codecs show png", ["status: pelny"]),
        ("zip -help", ["archiwa zip"]),
        ("sudo appclass ensure all", ["appclass ensure all: pakiety gotowe=25 braki=0",
                                      "pelna funkcjonalnosc: OK"], "armani"),
        ("appclass verify", ["appclass verify: PASS"]),
        ("rustc sample", ["Rust 6x7=42"]),
        ("python -c \"import requests; print(requests.__version__)\"",
         [r"2\.3\d"]),
        ("appclass -help", ["deps <app>", "ensure <app|all>"]),
        ("man appclass", ["pelnej funkcjonalnosci"]),
    ],
}

# boot-memory: komendy wspólne dla BIOS i UEFI; `hood` ma osobne
# oczekiwania per typ bootu, dokładane w boot_memory_commands().
BOOT_MEMORY_COMMON = [
    ("cat /proc/meminfo", [r"MemTotal:\s*[1-9]\d* KiB",
                           r"MemFree:\s*[1-9]\d* KiB",
                           r"KernelRAM:\s*[1-9]\d* KiB"]),
    ("usermode memory", ["mapa pamieci fizycznej", "usable"]),
    ("cat /proc/version", ["ArmaniOS kernel", "x86_64"]),
]


def boot_memory_commands(boot_type):
    if boot_type == "BIOS":
        hood = ("hood", ["loader: HOOD BIOS", "boot: BIOS", "mapa pamieci: regionow"])
    else:
        hood = ("hood", ["loader: HOOD UEFI", "boot: UEFI", "mapa pamieci: regionow"])
    return [hood] + BOOT_MEMORY_COMMON


def check_response(command, expected, response):
    """Sprawdź odpowiedź jednej komendy; zwraca listę braków."""
    missing = []
    for pattern in expected:
        if re.search(pattern, response, re.MULTILINE):
            continue
        missing.append(pattern)
    return missing


def tail_lines(data, count=40):
    text = data.decode("utf-8", errors="replace")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(lines[-count:])


class QemuSession:
    """QEMU z serialem na stdio; komendy po promptcie armash."""

    def __init__(self, args, timeout):
        self.timeout = timeout
        self.buf = b""
        self.pos = 0
        self.proc = subprocess.Popen(
            args, cwd=ROOT, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def _read_until_prompt(self, deadline):
        start = self.pos
        while True:
            idx = self.buf.find(PROMPT, start)
            if idx >= 0:
                self.pos = idx + len(PROMPT)
                return self.buf[start:idx].decode(
                    "utf-8", errors="replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self.proc.poll() is not None:
                return None
            ready, _, _ = select.select(
                [self.proc.stdout], [], [], min(remaining, 1.0))
            if ready:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
                if not chunk:
                    return None
                self.buf += chunk

    def run_commands(self, commands):
        """Boot + komendy; zwraca (ok, opis_bledu)."""
        deadline = time.monotonic() + self.timeout
        if self._read_until_prompt(deadline) is None:
            return False, "timeout: brak promptu armash po boocie"
        # boot moze wydrukowac prompt kilka razy (desktop+shell):
        # oproznij kolejke, zeby odpowiedzi nie byly opoznione o jedna
        time.sleep(0.5)
        while True:
            ready, _, _ = select.select(
                [self.proc.stdout], [], [], 0.2)
            if not ready:
                break
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                break
            self.buf += chunk
        self.pos = len(self.buf)
        for entry in commands:
            command, expected = entry[0], entry[1]
            self.proc.stdin.write(command.encode() + b"\n")
            self.proc.stdin.flush()
            if len(entry) > 2:
                # np. haslo sudo: czekaj na prompt hasla, wpisz je
                deadline = time.monotonic() + self.timeout
                while b"haslo" not in self.buf and \
                        time.monotonic() < deadline:
                    ready, _, _ = select.select(
                        [self.proc.stdout], [], [], 1.0)
                    if ready:
                        chunk = os.read(self.proc.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        self.buf += chunk
                self.proc.stdin.write(entry[2].encode() + b"\n")
                self.proc.stdin.flush()
            response = self._read_until_prompt(
                time.monotonic() + self.timeout)
            if response is None:
                return False, f"timeout po komendzie: {command}"
            missing = check_response(command, expected, response)
            if missing:
                return False, (f"komenda {command!r}: brak "
                               f"{missing} w odpowiedzi:\n{response}")
        return True, ""

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def run_session(label, args, commands, timeout):
    print(f"{label}: boot QEMU, komend: {len(commands)}")
    try:
        session = QemuSession(args, timeout)
    except FileNotFoundError:
        print(f"FAIL: {label}: brak qemu-system-x86_64 w PATH "
              f"(Debian/Ubuntu: qemu-system-x86)")
        return False
    try:
        ok, error = session.run_commands(commands)
    finally:
        transcript = session.buf
        session.close()
    if ok:
        print(f"{label}: PASS")
        return True
    print(f"FAIL: {label}: {error}")
    print("Ostatnie linie seriala:")
    print(tail_lines(transcript))
    return False


def kernel_args():
    return ["qemu-system-x86_64",
            "-kernel", "build/kernel-x86_64.bin",
            "-display", "none", "-serial", "stdio",
            "-monitor", "none", "-no-reboot"]


def find_ovmf():
    code_candidates = [
        os.environ.get("OVMF_CODE", ""),
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF.fd",
    ]
    vars_candidates = [
        os.environ.get("OVMF_VARS_SRC", ""),
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
    ]
    code = next((p for p in code_candidates if p and os.path.isfile(p)),
                None)
    variables = next(
        (p for p in vars_candidates if p and os.path.isfile(p)), None)
    return code, variables


def test_boot_memory(timeout):
    image = os.path.join(ROOT, "build/armanios-live.img")
    if not os.path.isfile(image):
        print("FAIL: boot-memory: brak build/armanios-live.img "
              "(najpierw `make images`; wymaga mtools i xorriso)")
        return False
    bios_args = ["qemu-system-x86_64",
                 "-drive", "file=build/armanios-live.img,format=raw,if=ide",
                 "-boot", "order=c",
                 "-display", "none", "-serial", "stdio",
                 "-monitor", "none", "-no-reboot"]
    ok = run_session("boot-memory BIOS", bios_args,
                     boot_memory_commands("BIOS"), timeout)
    if not ok:
        return False
    code, variables = find_ovmf()
    if not code or not variables:
        print("FAIL: boot-memory UEFI: brak OVMF "
              "(/usr/share/OVMF/OVMF_CODE_4M.fd; Debian: ovmf)")
        return False
    with tempfile.TemporaryDirectory() as tmp:
        vars_copy = os.path.join(tmp, "OVMF_VARS.fd")
        shutil.copyfile(variables, vars_copy)
        uefi_args = ["qemu-system-x86_64",
                     "-drive",
                     f"if=pflash,format=raw,readonly=on,file={code}",
                     "-drive",
                     f"if=pflash,format=raw,file={vars_copy}",
                     "-drive",
                     "file=build/armanios-live.img,format=raw,if=ide",
                     "-display", "none", "-serial", "stdio",
                     "-monitor", "none", "-no-reboot"]
        return run_session("boot-memory UEFI", uefi_args,
                           boot_memory_commands("UEFI"), timeout)


def selftest():
    """Logika asercji na syntetycznych odpowiedziach (bez QEMU)."""
    cases = [
        # (komenda, oczekiwane, odpowiedz, ma_przejsc)
        ("uptime", ["TSC od startu kernela", "PIT"],
         "TSC od startu kernela: 123 cykli (PIT ~100 Hz)\n", True),
        ("uptime", ["TSC od startu kernela"], "nieznana komenda\n",
         False),
        ("cat /proc/uptime", [r"^\d+\.00\r?$"], "42.00\n", True),
        ("cat /proc/uptime", [r"^\d+\.00\r?$"], "brak pliku\n", False),
        ("id -Z", [r"context=\w+:\w+:\w+_t"],
         "context=armani_u:unconfined_r:unconfined_t:s0\n", True),
        ("getenforce", ["Enforcing"], "Permissive\n", False),
        ("cat /proc/meminfo", [r"KernelRAM:\s*[1-9]\d* KiB"],
         "KernelRAM:\t2048 KiB\n", True),
        ("cat /proc/meminfo", [r"KernelRAM:\s*[1-9]\d* KiB"],
         "KernelRAM:\t0 KiB\n", False),
    ]
    ok = True
    for command, expected, response, should_pass in cases:
        passed = not check_response(command, expected, response)
        if passed != should_pass:
            print(f"FAIL selftest: {command!r} oczekiwano "
                  f"{should_pass}, wyszlo {passed}")
            ok = False
    # Komendy każdego trybu mają niepuste oczekiwania.
    for mode, commands in list(COMMANDS.items()) + [
            ("boot-memory", boot_memory_commands("BIOS")),
            ("boot-memory", boot_memory_commands("UEFI"))]:
        for entry in commands:
            command, expected = entry[0], entry[1]
            if not expected:
                print(f"FAIL selftest: {mode} {command!r} bez asercji")
                ok = False
    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?",
                        choices=["interrupts", "boot-memory",
                                 "usermode", "browser",
                                 "appclass", "languages", "media", "full"])
    parser.add_argument("--timeout", type=int, default=60,
                        help="timeout bootu/komendy w sekundach")
    parser.add_argument("--selftest", action="store_true",
                        help="tylko logika asercji, bez QEMU")
    args = parser.parse_args()

    if args.selftest:
        return 0 if selftest() else 1
    if not args.mode:
        parser.error("podaj tryb albo --selftest")

    if args.mode == "boot-memory":
        ok = test_boot_memory(args.timeout)
    else:
        kernel = os.path.join(ROOT, "build/kernel-x86_64.bin")
        if not os.path.isfile(kernel):
            print(f"FAIL: {args.mode}: brak build/kernel-x86_64.bin "
                  f"(najpierw `make`)")
            return 1
        ok = run_session(args.mode, kernel_args(),
                         COMMANDS[args.mode], args.timeout)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
