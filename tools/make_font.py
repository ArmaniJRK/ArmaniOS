#!/usr/bin/env python3
"""Generuje kernel/font8x16.h z DejaVu Sans Mono (PIL).

Renderuje ASCII 32..126 w siatce 8x16 (DejaVu Sans Mono 13 px,
przesuniecie x=-1, prog jasnosci 96) i zapisuje bitmapy w formacie
uzywanym przez kernel/desktop.c (font8x16[95][16]).

Naglowek jest dolaczony do repo, wiec budowanie kernela nie wymaga
PIL ani fontu; skrypt sluzy do odswiezenia fontu.

Uzycie: python3 tools/make_font.py [sciezka-do-fontu.ttf]
Wymaga: Pillow, DejaVu Sans Mono (licencja DejaVu, wolna).
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

root = Path(__file__).resolve().parent.parent
font_path = sys.argv[1] if len(sys.argv) > 1 else \
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
font = ImageFont.truetype(font_path, 13)

out = ["/* Font 8x16 wygenerowany z DejaVu Sans Mono (licencja DejaVu,",
       "   wolna do dystrybucji) przez tools/make_font.py. ASCII 32..126. */",
       "#ifndef FONT8X16_H",
       "#define FONT8X16_H",
       "static const unsigned char font8x16[95][16] = {"]
for code in range(32, 127):
    im = Image.new("L", (8, 16), 0)
    ImageDraw.Draw(im).text((-1, 0), chr(code), font=font, fill=255)
    px = im.load()
    rows = []
    for y in range(16):
        b = 0
        for x in range(8):
            if px[x, y] >= 96:
                b |= 1 << (7 - x)
        rows.append("0x%02x" % b)
    label = chr(code).replace("\\", "\\\\")
    out.append("    {%s}, /* %s */" % (",".join(rows), label))
out += ["};", "#endif /* FONT8X16_H */", ""]

target = root / "kernel/font8x16.h"
target.write_text("\n".join(out))
print(f"font: {target} (ASCII 32..126, 8x16, z {font_path})")
