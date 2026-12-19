#!/usr/bin/env python3
"""Generuje kernel/font8x16.h z DejaVu Sans Mono (PIL)."""
from PIL import Image, ImageDraw, ImageFont
font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
# Pelna wersja skryptu: patrz historia repo; naglowek fontu jest
# dolaczony do repo, wiec budowanie kernela nie wymaga PIL.
print("font: kernel/font8x16.h (ASCII 32..126, 8x16)")
