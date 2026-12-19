#!/usr/bin/env python3
"""Generuje kernel/wallpaper_bitmap.h z grafiki tapety.

Uzycie: python3 tools/make_wallpaper.py <plik-zrodlowy>
Wycina srodkowy kadr 4:3 z wezem i skaluje do 256x192 RGB565;
kernel skaluje bilinearowo do 1024x768.
"""
import sys
from PIL import Image

src = sys.argv[1] if len(sys.argv) > 1 else "wallpaper.jpg"
im = Image.open(src).convert("RGB")
w, h = im.size
# Kadr 4:3 obejmujacy weza (dolna-srodkowa czesc pionowej grafiki).
crop_h = int(w * 3 / 4)
top = max(0, min(h - crop_h, int(h * 0.36)))
im = im.crop((0, top, w, top + crop_h)).resize((256, 192), Image.LANCZOS)
px = list(im.getdata())
out = ["/* Tapeta pulpitu: bialy wegorz, zielone oczy, ciemnozielone tlo.",
       "   Wygenerowane tools/make_wallpaper.py, 256x192 RGB565. */",
       "#define WALLPAPER_W 256",
       "#define WALLPAPER_H 192",
       "static const unsigned short wallpaper_bitmap[WALLPAPER_W * WALLPAPER_H] = {"]
for y in range(192):
    row = []
    for x in range(256):
        r, g, b = px[y * 256 + x]
        row.append("0x%04x" % (((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)))
    out.append(",".join(row) + ",")
out.append("};")
open("kernel/wallpaper_bitmap.h", "w").write("\n".join(out) + "\n")
print("kernel/wallpaper_bitmap.h: 256x192 RGB565, kadr y=%d..%d" % (top, top + crop_h))
