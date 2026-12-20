#!/usr/bin/env python3
"""Generuj build/usermode_probe.h: statyczne ELF64 ET_EXEC x86_64
do testu ring 3 (USERMODE_SELFTEST). Probe: write+exit(42) przez
int 0x80; probe-fault: UD2 (wyjatek #6, kernel odzyskuje sterowanie).
Uklad jak wbudowany builder w kernel/usermode.c."""
import struct
import sys

USER_BASE = 0x40000000
MSG = b"ELF ring3: write przez syscall int 0x80 dziala\n"


def build_elf(fault):
    code_off = 120  # 64 ehdr + 56 phdr
    code = bytearray()
    if fault:
        code += b"\x0f\x0b"  # ud2
    else:
        code += b"\xb8" + struct.pack("<I", 1)      # mov eax,1
        code += b"\xbf" + struct.pack("<I", 1)      # mov edi,1
        lea_end = code_off + len(code) + 7
        msg_off = code_off + 37
        code += b"\x48\x8d\x35" + struct.pack("<i", msg_off - lea_end)
        code += b"\xba" + struct.pack("<I", len(MSG))
        code += b"\xcd\x80"                          # int 0x80
    code += b"\xb8" + struct.pack("<I", 60)          # mov eax,60
    code += b"\xbf" + struct.pack("<I", 42)          # mov edi,42
    code += b"\xcd\x80\x0f\x0b"
    total = code_off + len(code)
    if not fault:
        total = code_off + 37 + len(MSG)
    elf = bytearray(total)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2   # ELF64
    elf[5] = 1   # little-endian
    elf[6] = 1
    struct.pack_into("<HHI", elf, 16, 2, 62, 1)      # ET_EXEC, x86_64
    struct.pack_into("<Q", elf, 24, USER_BASE + code_off)
    struct.pack_into("<Q", elf, 32, 64)              # phoff
    struct.pack_into("<HHH", elf, 52, 64, 56, 1)
    struct.pack_into("<II", elf, 64, 1, 5)           # PT_LOAD R+X
    struct.pack_into("<QQQQQ", elf, 72, 0, USER_BASE, USER_BASE,
                     total, total)
    struct.pack_into("<Q", elf, 112, 0x1000)
    elf[code_off:code_off + len(code)] = code
    if not fault:
        elf[code_off + 37:code_off + 37 + len(MSG)] = MSG
    return bytes(elf)


def array(name, data):
    body = ",".join(str(b) for b in data)
    return f"static const unsigned char {name}[]={{{body}}};\n"


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "build/usermode_probe.h"
    with open(out, "w") as f:
        f.write("/* generowane: tools/make_usermode_probe.py */\n")
        f.write(array("usermode_probe_elf", build_elf(False)))
        f.write(array("usermode_probe_fault_elf", build_elf(True)))


if __name__ == "__main__":
    main()
