#!/usr/bin/env python3
"""Generuje prywatny dzwiek startowy ArmaniOS z pliku audio.

Uzycie: python3 tools/make_startup_voice.py <plik.mp3|wav|...>

Wynik: private/startup_voice.h (IMA ADPCM mono 22050 Hz).
Katalog private/ jest w .gitignore: glos Armaniego NIE trafia do
publicznego repo. Kernel odtwarza go przez AC97 przy starcie
(startup-sound on|off|play|status). Bez tego pliku system buduje
sie normalnie i raportuje brak prywatnego zasobu.
Wymaga ffmpeg do konwersji wejscia na PCM.
"""
import struct
import subprocess
import sys
from pathlib import Path

RATE = 22050
STEP = [7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31,
        34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130,
        143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
        494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411,
        1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026,
        4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442,
        11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623,
        27086, 29794, 32767]
IDX = [-1, -1, -1, -1, 2, 4, 6, 8]


def clamp(v):
    return max(-32768, min(32767, v))


def decode_nib(pred, idx, n):
    step = STEP[idx]
    diff = step >> 3
    if n & 4:
        diff += step
    if n & 2:
        diff += step >> 1
    if n & 1:
        diff += step >> 2
    pred = clamp(pred - diff if n & 8 else pred + diff)
    idx = max(0, min(88, idx + IDX[n & 7]))
    return pred, idx


def encode(samples):
    pred = idx = 0
    out = bytearray()
    hi = None
    for s in samples:
        step = STEP[idx]
        diff = s - pred
        n = 8 if diff < 0 else 0
        ad = abs(diff)
        if ad >= step:
            n |= 4
            ad -= step
        if ad >= step >> 1:
            n |= 2
            ad -= step >> 1
        if ad >= step >> 2:
            n |= 1
        pred, idx = decode_nib(pred, idx, n)
        if hi is None:
            hi = n
        else:
            out.append(hi | (n << 4))
            hi = None
    if hi is not None:
        out.append(hi)
    return bytes(out)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    src = Path(sys.argv[1])
    root = Path(__file__).resolve().parent.parent
    private = root / "private"
    private.mkdir(exist_ok=True)
    pcm = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", str(src), "-ac", "1",
         "-ar", str(RATE),
         "-af", "loudnorm=I=-16:TP=-1.5:LRA=11,"
                "afade=t=in:st=0:d=0.02,areverse,"
                "afade=t=in:st=0:d=0.30,areverse",
         "-f", "s16le", "-"],
        check=True, capture_output=True).stdout
    samples = list(struct.unpack("<%dh" % (len(pcm) // 2), pcm))
    data = encode(samples)
    lines = [
        "/* PRYWATNY dzwiek startowy Armaniego - NIE publikowac.",
        "   Wygenerowane przez tools/make_startup_voice.py z notatki",
        "   glosowej Armaniego. Katalog private/ jest w .gitignore,",
        "   wiec ten plik nie trafia do publicznego repo. Obrazy",
        "   live/ISO zbudowane z tym plikiem zawieraja glos - nie",
        "   publikuj ich jako release bez decyzji Armaniego. */",
        "#define STARTUP_VOICE_RATE %d" % RATE,
        "#define STARTUP_VOICE_SAMPLES %d" % len(samples),
        "static const unsigned char startup_voice_adpcm[] = {",
    ]
    for i in range(0, len(data), 16):
        lines.append("    " + ",".join(str(b) for b in data[i:i + 16]) + ",")
    lines.append("};")
    out = private / "startup_voice.h"
    out.write_text("\n".join(lines) + "\n")
    (private / "README-PRIVATE.txt").write_text(
        "PRYWATNE: glos Armaniego jako dzwiek startowy ArmaniOS.\n"
        "Nie commitowac (private/ jest w .gitignore), nie publikowac\n"
        "obrazow live/ISO zbudowanych z tym zasobem bez decyzji\n"
        "Armaniego. Regeneracja: python3 tools/make_startup_voice.py "
        "<plik-audio>\n")
    print("OK: %s (%.1f s, %d probek, %d B ADPCM)"
          % (out, len(samples) / RATE, len(samples), len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
