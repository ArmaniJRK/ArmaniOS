#!/usr/bin/env python3
"""Kontrola pelnej funkcjonalnosci sklasyfikowanych programow (7.0).

Sprawdza na hoscie (bez QEMU), ze:
- kazdy program /bin (kernel/users.c) ma wpis klasyfikacji
  kernel/userspace/hybryda (kernel/appclass.c), bez duplikatow,
- kazda komenda pakietow getit i kazdy wpis help ma klasyfikacje,
- tokeny zaleznosci deps_libs()/deps_pkgs() istnieja w rejestrach
  bibliotek (kernel/libs.c), pakietow getit (kernel/getit.c)
  i modulow pip (kernel/programs.c).

Kod wyjscia 0 = OK, 1 = braki (wypisane na stdout).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def main():
    users = read("kernel/users.c")
    bin_programs = re.findall(
        r'"([^"]+)"',
        re.search(r"bin_programs\[\] = \{(.*?)\};", users, re.S).group(1))

    appclass = read("kernel/appclass.c")
    registry = re.findall(r'\{"([^"]+)",([012]),"([^"]+)"\}', appclass)
    reg_names = [r[0] for r in registry]

    help_src = read("kernel/help.c")
    help_names = re.findall(r'\{\s*"([^"]+)",\s*"', help_src.split(
        "help_registry[] = {", 1)[1].split("};", 1)[0])

    getit = read("kernel/getit.c")
    repo = re.search(r"static struct package repo\[\] = \{(.*?)\n\};",
                     getit, re.S).group(1)
    pkg_names = re.findall(r'\{\s*"([^"]+)",\s*"[^"]+",', repo)
    pkg_commands = re.findall(
        r'\{\s*"[^"]+",\s*"[^"]+",\s*"[^"]+",\s*"([^"]+)"', repo)

    programs = read("kernel/programs.c")
    pip_repo = re.search(r"static struct pip_pkg pip_repo\[\] = \{(.*?)\n\};",
                         programs, re.S).group(1)
    pip_names = re.findall(r'\{\s*"([^"]+)",', pip_repo)

    libs = read("kernel/libs.c")
    lib_names = re.findall(r'\{\s*"(lib[^"]+)",\s*"', libs)

    errors = []
    if len(reg_names) != len(set(reg_names)):
        errors.append("duplikaty w rejestrze klasyfikacji")
    for name in bin_programs:
        if name not in reg_names:
            errors.append(f"/bin bez klasyfikacji: {name}")
    for name in pkg_commands:
        if name not in reg_names:
            errors.append(f"komenda getit bez klasyfikacji: {name}")
    for name in help_names:
        if name not in reg_names:
            errors.append(f"help/man bez klasyfikacji: {name}")

    deps_libs = re.findall(r'return "((?:lib[a-z0-9-]+ ?)+)";', appclass)
    for group in deps_libs:
        for tok in group.split():
            if tok not in lib_names:
                errors.append(f"zaleznosc biblioteki nie istnieje: {tok}")
    deps_pkgs = re.findall(r'"((?:(?:getit|pip):[a-z0-9-]+ ?)+)"', appclass)
    for group in deps_pkgs:
        for tok in group.split():
            kind, _, name = tok.partition(":")
            known = pkg_names if kind == "getit" else pip_names
            if name not in known:
                errors.append(f"zaleznosc pakietu nie istnieje: {tok}")

    if errors:
        print("check_full: FAIL")
        for e in sorted(set(errors)):
            print(" -", e)
        return 1
    from collections import Counter
    counts = Counter(r[1] for r in registry)
    print(f"OK: {len(bin_programs)} programow /bin sklasyfikowanych "
          f"{len(bin_programs)}/{len(bin_programs)}, rejestr "
          f"{len(registry)} wpisow (kernel={counts['0']} "
          f"userspace={counts['1']} hybryda={counts['2']}), "
          f"{len(lib_names)} bibliotek, {len(pkg_names)} pakietow getit, "
          f"{len(pip_names)} modulow pip, zaleznosci kompletne")
    return 0


if __name__ == "__main__":
    sys.exit(main())
