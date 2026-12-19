#!/usr/bin/env python3
"""Smoke-test boot and the uname command on all supported QEMU architectures."""
import argparse
import os
import selectors
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
READY_MARKER = b"armani@armanios:~$"
BOOT_MARKER = b"Shell domyslny: armash"
TESTS = (
    (
        "x86_64",
        "qemu-system-x86_64",
        ("-kernel", str(BUILD / "kernel-x86_64.bin")),
        b"architektura: x86_64",
        b"x86_64",
    ),
    (
        "ARM",
        "qemu-system-arm",
        (
            "-machine", "virt",
            "-cpu", "cortex-a15",
            "-kernel", str(BUILD / "kernel-arm.elf"),
        ),
        b"architektura: arm (32-bit)",
        b"arm (32-bit)",
    ),
    (
        "ARM64",
        "qemu-system-aarch64",
        (
            "-machine", "virt",
            "-cpu", "cortex-a57",
            "-kernel", str(BUILD / "kernel-arm64.elf"),
        ),
        b"architektura: arm64 (aarch64)",
        b"arm64 (aarch64)",
    ),
)


def smoke_test(name, emulator, kernel_args, boot_arch, uname_arch, timeout):
    executable = shutil.which(emulator)
    if executable is None:
        raise RuntimeError(f"{emulator} is not installed")

    command = [
        executable,
        *kernel_args,
        "-nographic",
        "-serial", "stdio",
        "-monitor", "none",
        "-no-reboot",
    ]
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )
    output = bytearray()
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    response_start = None

    try:
        while time.monotonic() < deadline:
            for key, _ in selector.select(min(0.1, deadline - time.monotonic())):
                chunk = os.read(key.fileobj.fileno(), 4096)
                if not chunk:
                    raise RuntimeError(f"{name}: QEMU exited before the shell was ready")
                output.extend(chunk)
                text = bytes(output)

                if boot_arch not in text:
                    continue
                if response_start is None and BOOT_MARKER in text and READY_MARKER in text:
                    process.stdin.write(b"uname -m\n")
                    process.stdin.flush()
                    response_start = len(output)
                    print(f"{name}: booted, checking `uname -m`")
                if response_start is not None and uname_arch in text[response_start:]:
                    print(f"{name}: PASS")
                    return

        tail = bytes(output[-2000:]).decode(errors="replace")
        raise RuntimeError(
            f"{name}: timed out after {timeout:g}s waiting for boot/shell/uname output\n"
            f"Last serial output:\n{tail}"
        )
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        process.stdout.close()
        process.stdin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=30, help="seconds allowed per architecture")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    failures = 0
    for test in TESTS:
        try:
            smoke_test(*test, args.timeout)
        except (OSError, RuntimeError) as error:
            failures += 1
            print(f"FAIL: {error}", file=sys.stderr)
    if failures:
        return 1
    print("QEMU smoke tests passed on all architectures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
