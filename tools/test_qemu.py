#!/usr/bin/env python3
"""Test bootu ArmaniOS w QEMU na trzech architekturach.

Dla kazdej architektury: start QEMU z kernelem z build/, czekaj
na prompt armash (armani@armanios:~$), wyslij `uname -m` i sprawdz
odpowiedz. Architektury ida sekwencyjnie, nie rownolegle: shell
kernela polluje serial w petli, wiec trzy QEMU naraz na slabym
runnerze CI potrafia zaglodzic ARM (TCG) i test pada na timeout,
choc system bootuje.

Komende wysylamy dopiero po promptcie - znaki wyslane w trakcie
bootu moga przepasc w FIFO UART-a, zanim shell zacznie czytac.

Uzycie:
    python3 tools/test_qemu.py [--timeout 30] [--arch ARM ...]
                               [--verbose]
    make test-qemu

Kod wyjscia 0 = wszystkie architektury PASS, 1 = ktoras FAIL.
Przy FAIL wypisujemy ostatnie linie seriala, zeby bylo widac,
gdzie boot stanal.
"""

import argparse
import os
import select
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# nazwa, binarka qemu, argumenty, kernel, oczekiwane `uname -m`
ARCHES = [
    ("x86_64", "qemu-system-x86_64",
     ["-kernel", "build/kernel-x86_64.bin"],
     "build/kernel-x86_64.bin", "x86_64"),
    ("ARM", "qemu-system-arm",
     ["-machine", "virt", "-cpu", "cortex-a15",
      "-kernel", "build/kernel-arm.elf"],
     "build/kernel-arm.elf", "arm (32-bit)"),
    ("ARM64", "qemu-system-aarch64",
     ["-machine", "virt", "-cpu", "cortex-a57",
      "-kernel", "build/kernel-arm64.elf"],
     "build/kernel-arm64.elf", "arm64 (aarch64)"),
]

PROMPT = b"armani@armanios:~$"


def tail_lines(data, count=40):
    text = data.decode("utf-8", errors="replace")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(lines[-count:])


def run_arch(name, qemu, args, kernel, expected, timeout, verbose):
    """Boot jednej architektury; zwraca True przy PASS."""
    kernel_path = os.path.join(ROOT, kernel)
    if not os.path.isfile(kernel_path):
        print(f"FAIL: {name}: brak {kernel} (najpierw `make`)")
        return False

    cmd = [qemu, *args,
           "-display", "none", "-serial", "stdio",
           "-monitor", "none", "-no-reboot"]
    try:
        proc = subprocess.Popen(
            cmd, cwd=ROOT,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT)
    except FileNotFoundError:
        print(f"FAIL: {name}: brak {qemu} w PATH "
              f"(Debian/Ubuntu: qemu-system-x86 qemu-system-arm)")
        return False

    buf = b""
    sent_at = None        # offset w buf, od ktorego szukamy odpowiedzi
    deadline = time.monotonic() + timeout
    ok = False
    try:
        os.set_blocking(proc.stdout.fileno(), False)
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                # QEMU zakonczyl sie sam; doczytaj reszte wyjscia.
                rest = proc.stdout.read() or b""
                buf += rest
                break
            ready, _, _ = select.select([proc.stdout], [], [], 0.1)
            if ready:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if chunk:
                    buf += chunk
                    if verbose:
                        sys.stdout.write(
                            chunk.decode("utf-8", errors="replace"))
                        sys.stdout.flush()
            if sent_at is None and PROMPT in buf:
                print(f"{name}: booted, checking `uname -m`")
                sent_at = len(buf)
                proc.stdin.write(b"uname -m\n")
                proc.stdin.flush()
            if sent_at is not None:
                answer = buf[sent_at:]
                # Odpowiedz to osobna linia z nazwa architektury;
                # echo komendy i baner bootu sie nie licza.
                for line in answer.replace(b"\r", b"").split(b"\n"):
                    if line.strip() == expected.encode():
                        ok = True
                        break
                if ok:
                    break
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    if ok:
        print(f"{name}: PASS")
    else:
        stage = "uname -m" if sent_at is not None else "boot/shell"
        print(f"FAIL: {name}: timed out after {timeout}s waiting "
              f"for {stage} output")
        print("Last serial output:")
        print(tail_lines(buf))
    return ok


def main():
    parser = argparse.ArgumentParser(
        description="Boot ArmaniOS w QEMU (x86_64/ARM/ARM64) "
                    "i sprawdzenie `uname -m`.")
    parser.add_argument("--timeout", type=int, default=30,
                        help="timeout na architekture w sekundach "
                             "(domyslnie 30)")
    parser.add_argument("--arch", action="append", dest="arches",
                        metavar="ARCH",
                        help="tylko ta architektura (x86_64/ARM/ARM64); "
                             "mozna powtarzac")
    parser.add_argument("--verbose", action="store_true",
                        help="pokazuj serial na zywo")
    opts = parser.parse_args()

    selected = ARCHES
    if opts.arches:
        wanted = {a.upper() for a in opts.arches}
        selected = [a for a in ARCHES if a[0].upper() in wanted]
        if not selected:
            print("FAIL: nieznana architektura: "
                  + ", ".join(opts.arches))
            return 1

    results = [run_arch(*arch, opts.timeout, opts.verbose)
               for arch in selected]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
