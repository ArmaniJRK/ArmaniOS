#!/usr/bin/env python3
"""Sprawdza zasade ArmaniOS: kazdy program ma -help i strone man.

Kazdy program z rejestru /bin (kernel/users.c) musi miec wpis
w rejestrze pomocy (kernel/help.c). Wpisy spoza /bin to man
i komendy pakietow getit (/usr/bin). Uzycie: python3 tools/check_help.py
"""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
users = (root / "kernel/users.c").read_text()
help_c = (root / "kernel/help.c").read_text()

m = re.search(r"bin_programs\[\] = \{(.*?)\};", users, re.S)
bin_names = re.findall(r'"([^"]+)"', m.group(1))
help_names = re.findall(r'^\s*\{ "([^"]+)",', help_c, re.M)

missing = [n for n in bin_names if n not in help_names]
dupes = sorted({n for n in help_names if help_names.count(n) > 1})
if missing or dupes:
    if missing:
        print("BRAK -help/man dla programow:", ", ".join(missing))
    if dupes:
        print("DUPLIKATY w rejestrze pomocy:", ", ".join(dupes))
    sys.exit(1)
print(f"OK: {len(bin_names)} programow /bin, {len(help_names)} stron man "
      "(kazdy program ma -help i man)")
