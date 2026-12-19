#!/usr/bin/env python3
"""Sprawdza powiazania rejestrow ArmaniOS.

Zasada Armaniego: kazdy program ma -help i strone man. Kontrola
obejmuje:
- rejestr /bin (kernel/users.c) -> rejestr pomocy (kernel/help.c),
- komendy pakietow getit (kernel/getit.c) -> rejestr pomocy
  (pakiet AMD bez wpisu pomocy byl zerwanym powiazaniem),
- ikony pulpitu (kernel/desktop.c desk_icons) <-> pliki
  /usr/share/applications/*.desktop (kernel/vfs.c): ta sama liczba,
- duplikaty w rejestrze pomocy.
Uzycie: python3 tools/check_help.py
"""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
users = (root / "kernel/users.c").read_text()
help_c = (root / "kernel/help.c").read_text()
getit = (root / "kernel/getit.c").read_text()
desktop = (root / "kernel/desktop.c").read_text()
vfs = (root / "kernel/vfs.c").read_text()

m = re.search(r"bin_programs\[\] = \{(.*?)\};", users, re.S)
bin_names = re.findall(r'"([^"]+)"', m.group(1))
help_names = re.findall(r'^\s*\{ "([^"]+)",', help_c, re.M)

# Komendy pakietow getit: pola name/version/desc/command w repo[].
repo = re.search(r"static struct package repo\[\] = \{(.*?)\n\};",
                 getit, re.S).group(1)
pkg_cmds = re.findall(
    r'\{\s*"[^"]+",\s*"[^"]+",\s*"[^"]*",\s*\n?\s*"([^"]+)",', repo)

# Ikony pulpitu i pliki .desktop musza isc w parze (liczba).
icons = re.findall(r'\{\s*"[^"]+",\s*\d+,\s*"[^"]+",\s*0x[0-9A-Fa-f]+\s*\}',
                   re.search(r"desk_icons\[DESK_ICONS\] = \{(.*?)\n\};",
                             desktop, re.S).group(1))
desk_files = re.findall(r'"/usr/share/applications/([^"]+)\.desktop"', vfs)

problems = []
missing = [n for n in bin_names if n not in help_names]
if missing:
    problems.append("BRAK -help/man dla programow /bin: " +
                    ", ".join(missing))
missing_pkg = [n for n in pkg_cmds if n not in help_names]
if missing_pkg:
    problems.append("BRAK -help/man dla komend pakietow getit: " +
                    ", ".join(missing_pkg))
dupes = sorted({n for n in help_names if help_names.count(n) > 1})
if dupes:
    problems.append("DUPLIKATY w rejestrze pomocy: " + ", ".join(dupes))
if len(icons) != len(desk_files):
    problems.append(
        f"IKONY != .desktop: desk_icons={len(icons)}, "
        f"/usr/share/applications={len(desk_files)} "
        f"({', '.join(desk_files)})")
if len(set(desk_files)) != len(desk_files):
    problems.append("DUPLIKATY plikow .desktop w vfs.c")

if problems:
    for p in problems:
        print(p)
    sys.exit(1)
print(f"OK: {len(bin_names)} programow /bin, {len(help_names)} stron man "
      f"(kazdy program ma -help i man), {len(pkg_cmds)} komend pakietow "
      f"getit z pomoca, {len(icons)} ikon pulpitu = "
      f"{len(desk_files)} plikow .desktop")
