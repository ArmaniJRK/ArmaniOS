#!/usr/bin/env python3
"""Testy funkcji kernela ArmaniOS w QEMU (x86_64, serial).

Tryby (cele Makefile):
    make test-interrupts    -> interrupts
    make test-boot-memory   -> boot-memory
    make test-usermode      -> usermode
    make test-browser       -> browser
    make test-appclass      -> appclass
    make test-languages     -> languages
    make test-media         -> media
    make test-full          -> full
    make test-security      -> security
    make test-crosslib      -> crosslib
    make test-gui           -> gui
    make test-gitrepo       -> gitrepo

Zakres uczciwie, zgodnie ze stanem kernela ROBIN 6.7:
- interrupts: IDT wyjątków CPU 0-31 i bramka int 0x80; sprzętowe
  IRQ nadal polling (PIT ~100 Hz). Test: TSC/PIT (`uptime`),
  INT 21h warstwy DOS, wyjątek UD2 procesu ring 3 (`usermode
  fault`: proces kończy się, kernel działa dalej) i shell po nim.
- boot-memory: boot end-to-end obrazu live przez HOOD BIOS
  (MBR, mapa E820) i HOOD UEFI (OVMF, GetMemoryMap), bootinfo
  v2 (`hood`: loader, typ bootu, regiony mapy), /proc/meminfo
  (MemTotal/MemFree z alokatora stron) i `usermode memory`.
  Wymaga obrazów z `make images` (mtools, xorriso) i OVMF.
- usermode: ring 3 x86_64 (GDT/TSS, osobne PML4 procesu),
  syscall int 0x80 write/exit, loader statycznych ELF64 ET_EXEC
  i odzyskiwanie po wyjątku procesu (`usermode test`: probe
  write/exit=42 + UD2), a do tego konta/sudo, SELinux Enforcing
  i bramka uprawnień agentów (obserwator: odczyt tak, instalacja
  pakietu nie).
- browser: silnik HTML/CSS/JavaScript w runtime userspace ring 3
  (statyczny ELF, syscall read/write), Brave brave://engine-test,
  DOM/linki/przyciski/onclick/console/brave js oraz -help/man.

Każdy tryb bootuje QEMU, czeka na prompt armash i wysyła komendy
po jednej, sprawdzając odpowiedź każdej komendy osobno (nie cały
transkrypt, żeby banner bootu nie dawał fałszywego PASS).

Odporność na wolny runner CI (GitLab, TCG bez KVM): boot-memory
BIOS wysyła Enter co 3 s, żeby ominąć 5-sekundowe menu HOOD,
obraz dysku bootuje w trybie snapshot (bez blokady pliku i bez
mutacji obrazu), a timeout bootu raportuje rozmiar transkryptu
oraz kod wyjścia QEMU. Na runnerze GitLaba boot obrazu dysku
przez BIOS nie rusza wcale (transkrypt seriala 0 B, mimo że
testy `-kernel` przechodzą, a lokalnie boot-memory PASS), więc
BIOS próbuje najpierw obraz dysku, a po timeoucie ISO przez
CD-ROM (El Torito, inna ścieżka SeaBIOS), z logiem firmware
SeaBIOS na debugcon (port 0x402) w transkrypcie do diagnozy.
W CI GitLaba boot-memory jest osobnym jobem `allow_failure`,
żeby nie blokował pipeline; lokalnie nadal jest twardym testem.

Użycie:
    python3 tools/test_kernel_features.py <tryb> [--timeout 60]
    python3 tools/test_kernel_features.py --selftest

--selftest sprawdza logikę asercji na syntetycznych odpowiedziach
(bez QEMU), do lokalnej weryfikacji skryptu.

Kod wyjścia 0 = PASS, 1 = FAIL (z ostatnimi liniami seriala).
"""

import argparse
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT = b"armani@armanios:~$"

# tryb -> lista (komenda, [oczekiwane fragmenty odpowiedzi])
# Fragmenty celowo nie występują w samej komendzie (echo seriala).
COMMANDS = {
    "interrupts": [
        ("uptime", ["TSC od startu kernela", "PIT"]),
        ("cat /proc/uptime", [r"^\d+\.00\r?$"]),
        ("win32 list", ["DOS INT 21h: AH=02h,09h,40h,4Ch"]),
        ("usermode fault", ["wyjatek procesu #6",
                            "kernel dziala dalej"]),
        ("uptime", ["cykli"]),
    ],
    "usermode": [
        ("usermode status", ["ring 3", "alokator stron"]),
        ("usermode memory", ["mapa pamieci fizycznej", "usable"]),
        ("usermode test", ["ELF ring3: write",
                           "usermode test: PASS"]),
        ("id", [r"uid=1000\(armani\)", "sudoers=tak"]),
        ("id -Z", [r"context=\w+:\w+:\w+_t"]),
        ("getenforce", ["Enforcing"]),
        ("sudo -l", ["masz prawo sudo"]),
        ("sudo agents exec obserwator uptime",
         ["TSC od startu kernela"], "armani"),
        ("sudo agents exec obserwator getit install calc",
         ["odmowa, brak uprawnienia"], "armani"),
    ],
    "browser": [
        ("browser status", ["silnik HTML/CSS/JavaScript",
                            "userspace ring 3"]),
        ("browser test", ["CSS kaskada i kolory PASS",
                          "JS mutacja DOM PASS",
                          "onclick przycisku PASS",
                          "browser test: PASS"]),
        ("brave brave://engine-test",
         ["Tytul: Silnik Brave - test", "HTML i CSS dzialaja",
          "JS dziala: DOM zmieniony"]),
        ("brave dom", ["link 0: Strona powitalna Brave",
                       "przycisk 0: Kliknij mnie",
                       "console: silnik start"]),
        ("brave links", ["-> brave://welcome"]),
        ("brave button 0", ["Kliknieto przycisk",
                            "console: klik przycisku obsluzony"]),
        ("brave console", ["console: silnik start"]),
        # armash zdejmuje cudzyslowy jak shell, wiec literal liczbowy
        ("brave js document.title = 12345;",
         ["brave js: wykonano, tytul: 12345"]),
        ("brave click 0", ["Privacy. By Default."]),
        ("browser -help", ["silnik przegladarki HTML/CSS/JavaScript"]),
        ("man browser", ["runtime userspace ring 3"]),
        ("usermode status", ["read=0, write=1, exit=60"]),
    ],
    "appclass": [
        ("appclass list", ["Klasyfikacja aplikacji", "snake -> userspace",
                           "selinux -> kernel", "brave -> hybryda"]),
        ("appclass show snake", ["snake -> userspace"]),
        ("appclass run snake 7", ["Snake userspace", "wynik=7",
                                  "userspace ring 3"]),
        ("appclass run selinux", ["klasa kernel", "nie uruchamiam"]),
        ("appclass test", ["appclass test: PASS"]),
        ("sudo getit install rust", ["Klasyfikacja instalacji: rust -> userspace"], "armani"),
        ("pip install html5lib", ["Klasyfikacja instalacji: html5lib -> userspace"]),
        ("appclass -help", ["klasyfikacja aplikacji kernel/userspace"]),
        ("man appclass", ["klasyfikacja aplikacji kernel/userspace"]),
    ],
    "languages": [
        ("languages list", ["Rust", "Kotlin", "Ruby", "JavaScript",
                            "Java", "Node.js", "HTML"]),
        ("rustc sample", ["Rust 6x7=42"]),
        ("kotlin sample", ["Kotlin 6x7=42"]),
        ("ruby sample", ["Ruby 6x7=42"]),
        ("js sample", ["JavaScript 6x7=42"]),
        ("java sample", ["Java 6x7=42"]),
        ("node sample", ["Node.js 6x7=42"]),
        ("html sample", ["HTML dziala", "html ok"]),
        ("languages test", ["languages test: PASS"]),
        ("rustc -help", ["Rust userspace"]),
        ("man html", ["HTML userspace"]),
    ],
    "media": [
        ("sudo mkfs.jrk", ["utworzono JRK"], "armani"),
        ("sudo mount /dev/ram0 /mnt/jrk", ["zamontowany na /mnt/jrk"], "armani"),
        ("codecs test", ["rozpoznawanie naglowkow 7/7 OK",
                         "parser MP3", "parser H.264",
                         "rejestr wideo/audio/obraz 29/35/11 OK"]),
        ("vlc codecs", ["Rejestr kodekow ArmaniOS: wideo 29",
                        "h266", "prores", "ffv1"]),
        ("gom codecs", ["audio 35", "truehd", "wavpack", "g726"]),
        ("vlc sample", ["przykladowa lista odtwarzania"]),
        ("vlc playlist add /mnt/jrk/klip.vvc",
         ["dodano do playlisty klip.vvc", "kodek h266"]),
        ("vlc playlist repeat all", ["repeat all"]),
        ("vlc playlist shuffle on", ["shuffle on"]),
        ("vlc playlist save", ["zapisano playliste M3U",
                               "vlc-playlist.m3u", "6 pozycji"]),
        ("vlc playlist clear", ["playlista wyczyszczona", "lista 0/32"]),
        ("vlc playlist load", ["wczytano playliste", "6 pozycji"]),
        ("gom sample", ["przykladowa lista odtwarzania"]),
        ("gom playlist add /mnt/jrk/utwor.wv",
         ["dodano do playlisty utwor.wv", "kodek wavpack"]),
        ("gom playlist save", ["zapisano playliste M3U",
                               "gom-playlist.m3u", "6 pozycji"]),
        ("gom playlist remove 6", ["usunieto pozycje playlisty",
                                   "lista 5/32"]),
        ("vlc -help", ["wszystkie kodeki wideo", "playlist list"]),
        ("man gom", ["wszystkie kodeki audio", "playlist list"]),
    ],
    "full": [
        ("appclass full", ["sklasyfikowane programy=277",
                           "/bin sklasyfikowane 263/263",
                           "appclass full: PASS"]),
        ("appclass deps brave", ["biblioteki wymagane:",
                                 "libbrowser", "getit:html5",
                                 "pip:html5lib"]),
        ("appclass full vlc", ["vlc -> userspace",
                               "pelna funkcjonalnosc: OK"]),
        ("libs test libz", ["OK   libz inflate zlib 296B",
                            "OK   libz inflate gzip.CRC32 296B"]),
        ("libs test libpng", ["OK   libpng dekoder pikseli 2x2"]),
        ("codecs show png", ["status: pelny"]),
        ("zip -help", ["archiwa zip"]),
        ("sudo appclass ensure all", ["appclass ensure all: pakiety gotowe=29 braki=0",
                                      "pelna funkcjonalnosc: OK"], "armani"),
        ("appclass verify", ["appclass verify: PASS"]),
        ("rustc sample", ["Rust 6x7=42"]),
        ("python -c \"import requests; print(requests.__version__)\"",
         [r"2\.3\d"]),
        ("appclass -help", ["deps <app>", "ensure <app|all>"]),
        ("man appclass", ["pelnej funkcjonalnosci"]),
    ],
    "security": [
        ("security status", ["Zabezpieczenia wbudowane w kernel ROBIN",
                             r"W\^X/NX: wlaczone i zweryfikowane",
                             "filtr syscalli",
                             "CSPRNG kernela",
                             "integralnosc obrazu kernela: SHA-256",
                             "SELinux MAC: Enforcing"]),
        ("security test", ["security test: PASS"]),
        ("security integrity", ["integralnosc: OK"]),
        ("security mitigations", ["mitigacje CPU x86_64: retpoline",
                                  "IBRS:"]),
        ("security random 8", [r"CSPRNG \(.+\): [0-9a-f]{16}"]),
        ("usermode status", [r"hardening: W\^X kernela zweryfikowane",
                             r"guard page \+ ASLR stosu"]),
        ("usermode test", ["usermode test: PASS"]),
        ("sudo security lockdown on", ["lockdown: WLACZONY"], "armani"),
        ("sudo getit install calc", ["lockdown"], "armani"),
        ("sudo security lockdown off", ["lockdown: wylaczony"], "armani"),
        ("security -help", ["wszystkie zabezpieczenia wbudowane w kernel"]),
        ("man security", ["filtr syscalli ring 3"]),
    ],
    "crosslib": [
        ("crosslib list", ["Biblioteki cross-jezykowe",
                           "sha256", "random_hex", "libcross"]),
        ("crosslib langs", ["armanios::sha256", "ArmaniOS.sha256",
                            "require"]),
        ("crosslib call sha256 abc",
         ["ba7816bf8f01cfea414140de5dae2223"
          "b00361a396177a9cb410ff61f20015ad"]),
        ("crosslib call crc32 123456789", ["cbf43926"]),
        ("crosslib bindings rust", ["armanios::sha256",
                                    "wynik sha256"]),
        ("crosslib bindings node", ["require", "wynik sha256"]),
        ("crosslib test", ["crosslib test: PASS"]),
        ("rustc sample", ["Rust 6x7=42", "sha256=ba7816bf"]),
        ("kotlin sample", ["Kotlin 6x7=42", "sha256=ba7816bf"]),
        ("ruby sample", ["Ruby 6x7=42", "ba7816bf"]),
        ("js sample", ["JavaScript 6x7=42", "sha256=ba7816bf"]),
        ("java sample", ["Java 6x7=42", "sha256=ba7816bf"]),
        ("node sample", ["Node.js 6x7=42", "sha256=ba7816bf"]),
        ("html sample", ["HTML dziala", "sha256=ba7816bf"]),
        ("python -c \"import armanios; print(armanios.sha256('abc'))\"",
         ["ba7816bf8f01cfea414140de5dae2223"]),
        ("libs test libcross", ["OK   libcross ABI"]),
        ("libs test libsecurity", ["OK   libsecurity CSPRNG"]),
        ("crosslib -help", ["biblioteki cross-jezykowe"]),
        ("man crosslib", ["jedno ABI"]),
    ],
    "gcloud": [
        ("gcloud version", ["Google Cloud SDK", r"gcloud [0-9]+\.[0-9]+",
                            "gsutil", "bq"]),
        ("gcloud info", ["Google Cloud CLI", "project:",
                         "token:"]),
        ("gcloud config set project armanios-test",
         ["Updated property"]),
        ("gcloud config get-value project", ["armanios-test"]),
        ("gcloud config list", ["[core]", "armanios-test",
                                "europe-central2"]),
        ("gcloud auth list", ["Credentialed Accounts"]),
        ("gcloud projects list", ["brak tokena dostepu"]),
        ("gcloud compute ssh-keys list",
         ["Klucze SSH agentow do Google Cloud", "ssh-ed25519",
          "SHA256:", "klucze prywatne"]),
        ("gcloud compute ssh-keys upload all",
         ["brak konta", "OS Login", "klucze publiczne"]),
        ("gcloud config set account armani@example.com",
         ["Updated property"]),
        ("gcloud compute os-login ssh-keys add all",
         ["brak tokena dostepu", "OS Login"]),
        ("gcloud components list", ["gsutil", "bq",
                                    "google-cloud-cli"]),
        ("gcloud test", ["gcloud test: PASS"]),
        ("gsutil version", ["Google Cloud SDK"]),
        ("bq version", ["Google Cloud SDK"]),
        ("appclass show gcloud", ["gcloud -> userspace"]),
        ("appclass deps gcloud", ["libgcloud",
                                  "getit:google-cloud-cli"]),
        ("sudo getit install google-cloud-cli",
         ["google-cloud-cli", "userspace"], "armani"),
        ("gcloud -help", ["Google Cloud CLI"]),
        ("man gcloud", ["set-access-token", "ssh-keys upload", "OS Login"]),
        ("gsutil -help", ["Google Cloud Storage"]),
        ("bq -help", ["BigQuery"]),
    ],
    "gitrepo": [
        ("repo version", [r"repo version [0-9]+\.[0-9]+", "git-repo"]),
        ("git-repo version", [r"repo version [0-9]+\.[0-9]+"]),
        ("repo sample", ["przykladowy manifest", ".repo/manifest.xml"]),
        ("repo sync", ["ArmaniOS <- https://github.com/ArmaniJRK/ArmaniOS.git",
                       "dyskretny-komunikator", "projektow 2/2",
                       "protokolu git"]),
        ("repo list", ["ArmaniOS : https://github.com/ArmaniJRK/ArmaniOS.git",
                       "projektow: 2"]),
        ("repo status", [r"git-repo \(ArmaniOS\)", "manifest-url:",
                         r"sample \(offline\)"]),
        ("repo manifest", ["<manifest>", "ArmaniOS"]),
        ("repo init -u https://android.googlesource.com/platform/manifest -b main",
         ["repo init: manifest", "galaz main", ".repo/config"]),
        ("repo test", ["repo test: PASS"]),
        ("appclass show repo", ["repo -> userspace"]),
        ("appclass deps repo", ["libgitrepo", "getit:git-repo"]),
        ("sudo getit install git-repo", ["git-repo", "userspace"], "armani"),
        ("repo -help", [r"git-repo \(narzedzie repo Google\)"]),
        ("man repo", ["manifestem XML", "repo sync|list"]),
        ("git-repo -help", ["alias repo: git-repo"]),
    ],
    "agents-access": [
        ("git version", [r"git version [0-9]+\.[0-9]+", "SHA-256"]),
        ("sudo mkfs.jrk", ["utworzono JRK"], "armani"),
        ("sudo mount /dev/ram0 /mnt/jrk",
         ["zamontowany na /mnt/jrk"], "armani"),
        ("git init", ["Initialized empty Git repository",
                      "/mnt/jrk/.git"]),
        ("zapisz /mnt/jrk/notatka.txt Czesc ArmaniOS",
         ["zapisz: zapisano"]),
        ("git add notatka.txt", ["git add: notatka.txt",
                                  "indeks"]),
        ("git status", ["On branch main",
                        "Changes to be committed", "notatka.txt"]),
        ("git commit -m pierwszy", [r"\[main", "pierwszy",
                                    r"file\(s\) changed"]),
        ("git log", ["commit ", "pierwszy"]),
        ("git branch dev", ["utworzono galaz dev"]),
        ("git checkout dev", ["Switched to branch 'dev'"]),
        ("git checkout main", ["Switched to branch 'main'"]),
        ("git remote add origin https://github.com/ArmaniJRK/ArmaniOS.git",
         ["origin -> https://github.com/ArmaniJRK/ArmaniOS.git"]),
        ("git test", ["git test: PASS"]),
        ("agents access", ["Dostep agentow AI", "git/git-repo",
                           "gcloud", "jezyki",
                           "wszystkie programy",
                           r"\[x\] git/git-repo", r"\[x\] gcloud",
                           r"\[x\] jezyki"]),
        ("agents access obserwator",
         ["obserwator", r"\[ \] git/git-repo", r"\[ \] gcloud",
          r"\[ \] jezyki", r"\[x\] wszystkie programy"]),
        ("sudo agents exec local git status",
         ["On branch main"], "armani"),
        ("sudo agents exec local git commit -m agent",
         ["nothing to commit"], "armani"),
        ("sudo agents exec obserwator git commit -m x",
         ["odmowa, brak uprawnienia"], "armani"),
        ("sudo agents exec local gcloud config set project test-agent",
         ["Updated property"], "armani"),
        ("sudo agents exec obserwator gcloud config set project x",
         ["odmowa, brak uprawnienia"], "armani"),
        ("sudo agents exec local rustc sample",
         ["Rust 6x7=42"], "armani"),
        ("sudo agents exec obserwator rustc sample",
         ["odmowa, brak uprawnienia"], "armani"),
        ("sudo agents exec obserwator python -c print(6*7)",
         ["odmowa, brak uprawnienia"], "armani"),
        ("sudo agents exec local repo list",
         ["brak manifestu"], "armani"),
        ("sudo agents exec local libs list",
         ["libgit", "libgcloud"], "armani"),
        ("agents log", ["local/agent-operator git status -> OK",
                        "obserwator/agent-obserwator git commit"]),
        ("appclass show git", ["git -> userspace"]),
        ("appclass deps git", ["libgit", "getit:git"]),
        ("sudo getit install git", ["git", "userspace"], "armani"),
        ("git -help", ["git: lokalne repozytorium"]),
        ("man git", ["lancuchem commitow SHA-256"]),
        ("agents pgp list", ["Tozsamosci PGP agentow", "local",
                             r"\[x\] pgp"]),
        ("agents pgp test local",
         ["agents pgp test local: OK"]),
        ("agents api list", ["Klucze API agentow", "github",
                             "gitlab", "gcloud",
                             "klucz API ArmaniOS agent generuje sam"]),
        ("sudo agents exec local agents api use github",
         ["agents api use github"], "armani"),
        ("agents user list", ["agent-local", "uid=2000", "typ=agent",
                              "nie czlowiek", "sudo=nie"]),
        ("agents user test", ["agents user test:", "typ=agent",
                              "granica zachowana"]),
        ("id", [r"uid=1000\(armani\)", "typ=czlowiek"]),
        ("su agent-local", ["konto agenta", "nie czlowieka"]),
        ("agents api key generate",
         ["klucz generuje sam agent jako uzytkownik agent-"]),
        ("sudo agents exec local agents api key generate",
         ["uzytkownik agent-local typ=agent", "aos_agent_local_",
          "SHA-256"], "armani"),
        ("agents api key status local",
         ["agent-local typ=agent klucz=aktywny"]),
        ("sudo agents exec local agents api key generate obserwator",
         ["tylko wlasny klucz"], "armani"),
        ("agents grant list", ["Uprawnienia tymczasowe agentow",
                               "pol roku = 182 dni", "local"]),
        ("sudo agents grant local off",
         ["agents grant local off"], "armani"),
        # odczyt po wygasnieciu grantu dalej dziala (git status),
        # zapis (git commit) ma byc odmowiony
        ("sudo agents exec local git status",
         ["On branch main"], "armani"),
        ("sudo agents exec local git commit -m x",
         ["uprawnienia tymczasowe wygasly"], "armani"),
        ("sudo agents grant local pol-roku",
         ["agents grant local pol-roku"], "armani"),
        ("agents access", ["api", "pgp", "internet",
                           r"\[x\] api", r"\[x\] pgp",
                           r"\[x\] internet"]),
        ("agents -help", ["agents access", "agents pgp",
                          "agents api", "agents user",
                          "api key generate", "agents grant"]),
    ],
    "agentos": [
        ("agentos status", ["system ukierunkowany na zarzadzanie przez agentow",
                            "tryb: agent-managed",
                            "UCB/epsilon-greedy",
                            "Q-learning/TD"]),
        ("agentos policy", ["Polityka autonomii AgentOS",
                            "Czlowiek/root zachowuje weto",
                            "nie zmienia", "uprawnien: lepszy wynik"]),
        ("agentos goals", ["Cele systemu zarzadzanego przez agentow",
                           "zdrowie", "bezpieczenstwo", "szachy",
                           "snake", "siec", "przegladarka", "llm",
                           "system", "kazda komenda agenta"]),
        ("agentos plan", ["Plan kolejki AgentOS", "local",
                          "Elo="]),
        ("agentos tick", ["agentos tick #", "samonauka:",
                          "nagroda"]),
        ("agentos run 3", ["agentos run: tickow 3",
                           "raport nauki"]),
        ("agentos learn raport", ["Samonauka kazdego agenta do wszystkiego",
                                  "24 dziedzin", "local", "obserwator",
                                  "dziedziny=", "najlepsza="]),
        ("agentos learn agent local", ["Samonauka agenta do wszystkiego: local",
                                       "zdrowie", "siec", "llm", "Q="]),
        ("agentos learn reward local zdrowie ok",
         ["agentos learn reward: local", r"cel=zdrowie \+1"]),
        ("agentos learn reward local siec remis",
         ["agentos learn reward: local", r"cel=siec 0"]),
        ("sudo agents exec local net status",
         ["net", "status"], "armani"),
        ("agentos learn agent local",
         ["siec", "proby="]),
        ("agentos learn train 2", ["agentos run: tickow 2",
                                   "Samonauka kazdego agenta do wszystkiego"]),
        ("sudo agentos mode supervised", ["agentos mode: supervised"], "armani"),
        ("sudo agentos mode agent-managed", ["agentos mode: agent-managed"], "armani"),
        ("sudo agents exec local agentos status",
         ["system ukierunkowany na zarzadzanie przez agentow"], "armani"),
        ("sudo agents exec obserwator agentos tick",
         ["agentos tick #", "agent obserwator"], "armani"),
        ("sudo agents exec obserwator agentos mode manual",
         ["zarzadzanie agentami tylko dla czlowieka/root"], "armani"),
        ("agentos optimize 3", ["agentos optimize: agenci probuja ulepszac",
                                "jak najmniej zasobow",
                                "agentos optimize: prob=3"]),
        ("agentos snake turniej 300", ["agentos snake: turniej agentow",
                                       "zwyciezca turnieju", "wynik="]),
        ("agentos snake local 300", ["agentos snake: agent gra sam",
                                     "local wynik="]),
        ("snake auto local 300", ["snake auto: agent local", "wynik="]),
        ("snake test", ["snake test: PASS"]),
        ("agentos chess local obserwator 20",
         ["agenci graja nawzajem", "KONIEC PARTII",
          r"samonauka \(TD\): wagi po partii"]),
        ("agents learn raport", [r"Samonauka agentow \(szachy\)",
                                 "local", "obserwator"]),
        ("agentos llm", ["agentos llm: pelne modele LLM agentow",
                         "llama3.2:3b", "API Anthropic",
                         "Kernel ROBIN nie laduje wag LLM"]),
        ("agentos code langs", ["Jezyki programowania agentow",
                                "armash", "python", "rust",
                                "kotlin", "node", "html",
                                "biblioteki", "repozytoriow"]),
        ("sudo mkfs.jrk", ["utworzono JRK"], "armani"),
        ("sudo mkfs.jrk", ["utworzono JRK"], "armani"),
        ("sudo mount /dev/ram0 /mnt/jrk",
         ["zamontowany na /mnt/jrk"], "armani"),
        ("agentos code create local python program",
         ["agentos code create: agent local tworzy skrypt",
          "agentos code create: OK"]),
        ("agentos code compile local python",
         ["agentos code compile: agent local Python",
          "agentos code compile: OK"]),
        ("agentos code run local rust",
         ["agentos code run: agent local Rust",
          "agentos code run: OK"]),
        ("agentos code run local node",
         ["agentos code run: agent local Node.js",
          "agentos code run: OK"]),
        ("sudo agents exec obserwator agentos code compile obserwator python",
         ["odmowa, brak uprawnienia: kazdy jezyk"], "armani"),
        ("agentos code teach local kodowanie najpierw compile potem run",
         ["agentos code teach: agent local uczy pozostalych",
          "kodowanie"]),
        ("agentos learn lessons",
         ["Lekcje agentow z bledow", "local -> wszyscy",
          "kodowanie"]),
        ("agentos identity",
         ["Tozsamosc agentow", "wbudowany w kernel ROBIN",
          "uzytkownik agent-local", "typ=agent",
          "Jedna tozsamosc, dwa widoki"]),
        ("agentos learn share local",
         ["agentos learn share: mentor local", "nowicjuszy="]),
        ("agentos learn experience",
         ["Doswiadczenie agentow-mentorow", "nowicjusze",
          "proby=0"]),
        ("agentos code test", ["agentos code test: PASS",
                               "jezykow=11", "nauka na bledach"]),
        ("agentos test", ["agentos test: PASS",
                          "UCB/Q-learning/EMA/Elo=OK", "dziedziny=24",
                          "samonauka do wszystkiego"]),
        ("libs test libagentos", ["OK   libagentos UCB/Q-learning/EMA/Elo"]),
        ("appclass show agentos", ["agentos -> hybryda"]),
        ("appclass deps agentos", ["libagentos", "getit:agentos"]),
        ("sudo getit install agentos", ["agentos", "hybryda"], "armani"),
        ("agentos -help", ["system ukierunkowany na zarzadzanie przez agentow",
                           "optimize", "snake", "code langs",
                           "rejestr lekcji", "doswiadczenia",
                           r"chess \[agent1 agent2"]),
        ("man agentos", ["Q-learning/TD", "jak najmniejszych zasobach", "snake",
                         "24 dziedziny", "samonauka do wszystkiego",
                         "code langs", "lekcji", "wszystkich jezykach"]),
        ("agentctl -help", ["alias agentos"]),
        ("agents log", ["agentos tick", "szachy"]),
    ],
    "platforms": [
        ("platform list", ["Platformy ArmaniOS", "platforma amd64",
                           "platforma arm64", "platforma armhf",
                           "platforma riscv64", "linux/build-iso.sh"]),
        ("platform show arm64", ["platforma arm64", "Brave",
                                 "ISO live UEFI", "LXDE"]),
        ("platform show aarch64", ["platforma arm64"]),
        ("platform show arm", ["platforma armhf", "Chromium",
                               "Raspberry Pi"]),
        ("platform show riscv64", ["platforma riscv64",
                                   "brak portu kernela ROBIN",
                                   "Chromium"]),
        ("platform current", ["biezaca architektura kernela ROBIN: x86_64",
                              "platforma amd64"]),
        ("platform test", ["platform test: PASS"]),
        ("platform show sparc", ["nieznana platforma"]),
        ("appclass show platform", ["platform -> userspace"]),
        ("platform -help", ["rejestr platform ArmaniOS", "arm64"]),
        ("man platform", ["riscv64", "Chromium armhf/riscv64"]),
        ("platforms -help", ["alias platform"]),
    ],
    "gui": [
        ("gui theme", ["motyw okien zolty/zielony"]),
        ("gui brave status", ["gui Brave:", r"\[Wykonaj\]",
                              "motyw okien: zolty/zielony",
                              r"przyciski: \[\+\] \[-\] \[Wykonaj\]"]),
        ("brave gui dropdown", ["rozwijane menu Strona otwarte",
                                r"\[x\]home", r"\[ \]engine-test"]),
        ("brave gui choose engine-test",
         ["wybrano Strona = engine-test", "Silnik Brave - test"]),
        ("brave gui action", [r"gui \[Wykonaj\]: Strona = engine-test",
                              "Silnik Brave - test"]),
        ("net gui dropdown", ["rozwijane menu Lacze otwarte",
                              r"\[x\]auto", r"\[ \]wifi"]),
        ("net gui choose wifi", ["wybrano Lacze = wifi",
                                 "net link wifi"]),
        ("gui action", [r"gui \[Wykonaj\]: Lacze = wifi"]),
        ("gui net status", ["gui Siec:", r"\[Wykonaj\]",
                            "motyw okien: zolty/zielony"]),
        ("programy gui status", ["gui Programy:", r"\[Wykonaj\]"]),
        ("agents gui status", ["Agenci", "dropdown"]),
        ("gui -help", ["zolty/zielony motyw okien",
                       r"przyciski \+,-,Wykonaj"]),
        ("man gui", ["rozwijane menu pola wyboru",
                     "przycisk Wykonaj"]),
    ],
}

# boot-memory: komendy wspólne dla BIOS i UEFI; `hood` ma osobne
# oczekiwania per typ bootu, dokładane w boot_memory_commands().
BOOT_MEMORY_COMMON = [
    ("cat /proc/meminfo", [r"MemTotal:\s*[1-9]\d* KiB",
                           r"MemFree:\s*[1-9]\d* KiB",
                           r"KernelRAM:\s*[1-9]\d* KiB"]),
    ("usermode memory", ["mapa pamieci fizycznej", "usable"]),
    ("cat /proc/version", ["ArmaniOS kernel", "x86_64"]),
]


def boot_memory_commands(boot_type):
    if boot_type == "BIOS":
        hood = ("hood", ["loader: HOOD BIOS", "boot: BIOS", "mapa pamieci: regionow"])
    else:
        hood = ("hood", ["loader: HOOD UEFI", "boot: UEFI", "mapa pamieci: regionow"])
    return [hood] + BOOT_MEMORY_COMMON


def check_response(command, expected, response):
    """Sprawdź odpowiedź jednej komendy; zwraca listę braków."""
    missing = []
    for pattern in expected:
        if re.search(pattern, response, re.MULTILINE):
            continue
        missing.append(pattern)
    return missing


def tail_lines(data, count=40):
    text = data.decode("utf-8", errors="replace")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(lines[-count:])


class QemuSession:
    """QEMU z serialem na stdio; komendy po promptcie armash."""

    def __init__(self, args, timeout):
        self.timeout = timeout
        self.buf = b""
        self.pos = 0
        self.proc = subprocess.Popen(
            args, cwd=ROOT, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def _read_until_prompt(self, deadline, poke_enter=False):
        start = self.pos
        last_poke = 0.0
        while True:
            idx = self.buf.find(PROMPT, start)
            if idx >= 0:
                self.pos = idx + len(PROMPT)
                return self.buf[start:idx].decode(
                    "utf-8", errors="replace")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self.proc.poll() is not None:
                return None
            # Menu HOOD BIOS czeka 5 s na klawisz; Enter z seriala
            # wybiera wpis domyslny od razu. Na wolnym runnerze CI
            # (TCG bez KVM) oszczedza to czas i omija zaleznosc od
            # tickow BIOS. Nadmiarowe Entery trafiaja do shella jako
            # puste linie i sa odrzucane przy oproznianiu kolejki.
            if poke_enter and time.monotonic() - last_poke >= 3.0:
                last_poke = time.monotonic()
                try:
                    self.proc.stdin.write(b"\r")
                    self.proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    return None
            ready, _, _ = select.select(
                [self.proc.stdout], [], [], min(remaining, 1.0))
            if ready:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
                if not chunk:
                    return None
                self.buf += chunk

    def run_commands(self, commands, poke_enter=False):
        """Boot + komendy; zwraca (ok, opis_bledu)."""
        deadline = time.monotonic() + self.timeout
        if self._read_until_prompt(deadline, poke_enter) is None:
            return False, "timeout: brak promptu armash po boocie"
        # boot moze wydrukowac prompt kilka razy (desktop+shell):
        # oproznij kolejke, zeby odpowiedzi nie byly opoznione o jedna
        time.sleep(0.5)
        while True:
            ready, _, _ = select.select(
                [self.proc.stdout], [], [], 0.2)
            if not ready:
                break
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                break
            self.buf += chunk
        self.pos = len(self.buf)
        for entry in commands:
            command, expected = entry[0], entry[1]
            self.proc.stdin.write(command.encode() + b"\n")
            self.proc.stdin.flush()
            if len(entry) > 2:
                # np. haslo sudo: czekaj na prompt hasla, wpisz je
                deadline = time.monotonic() + self.timeout
                while b"haslo" not in self.buf and \
                        time.monotonic() < deadline:
                    ready, _, _ = select.select(
                        [self.proc.stdout], [], [], 1.0)
                    if ready:
                        chunk = os.read(self.proc.stdout.fileno(), 65536)
                        if not chunk:
                            break
                        self.buf += chunk
                self.proc.stdin.write(entry[2].encode() + b"\n")
                self.proc.stdin.flush()
            response = self._read_until_prompt(
                time.monotonic() + self.timeout)
            if response is None:
                return False, f"timeout po komendzie: {command}"
            missing = check_response(command, expected, response)
            if missing:
                return False, (f"komenda {command!r}: brak "
                               f"{missing} w odpowiedzi:\n{response}")
        return True, ""

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def run_session(label, args, commands, timeout, poke_enter=False,
                retries=0, debug_log=None):
    for attempt in range(retries + 1):
        if attempt:
            print(f"{label}: ponawiam probe {attempt + 1} "
                  f"(timeout {timeout} s)")
        print(f"{label}: boot QEMU, komend: {len(commands)}")
        try:
            session = QemuSession(args, timeout)
        except FileNotFoundError:
            print(f"FAIL: {label}: brak qemu-system-x86_64 w PATH "
                  f"(Debian/Ubuntu: qemu-system-x86)")
            return False
        try:
            ok, error = session.run_commands(commands, poke_enter)
        finally:
            transcript = session.buf
            returncode = session.proc.poll()
            session.close()
        if ok:
            print(f"{label}: PASS")
            return True
        print(f"FAIL: {label}: {error} "
              f"(transkrypt seriala: {len(transcript)} B, "
              f"kod wyjscia QEMU: {returncode})")
        print("Ostatnie linie seriala:")
        print(tail_lines(transcript))
        if debug_log and os.path.isfile(debug_log):
            with open(debug_log, "rb") as f:
                dbg = f.read()
            print(f"Log firmware (debugcon, {len(dbg)} B), "
                  f"ostatnie linie:")
            print(tail_lines(dbg))
        if not error.startswith("timeout"):
            return False
    return False


def kernel_args():
    return ["qemu-system-x86_64",
            "-kernel", "build/kernel-x86_64.bin",
            "-display", "none", "-serial", "stdio",
            "-monitor", "none", "-no-reboot"]


def find_ovmf():
    code_candidates = [
        os.environ.get("OVMF_CODE", ""),
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF.fd",
    ]
    vars_candidates = [
        os.environ.get("OVMF_VARS_SRC", ""),
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
    ]
    code = next((p for p in code_candidates if p and os.path.isfile(p)),
                None)
    variables = next(
        (p for p in vars_candidates if p and os.path.isfile(p)), None)
    return code, variables


def test_boot_memory(timeout):
    image = os.path.join(ROOT, "build/armanios-live.img")
    if not os.path.isfile(image):
        print("FAIL: boot-memory: brak build/armanios-live.img "
              "(najpierw `make images`; wymaga mtools i xorriso)")
        return False
    # Log firmware SeaBIOS przez debugcon (port 0x402) do pliku:
    # timeout na runnerze CI pokazuje, gdzie SeaBIOS stanal,
    # zamiast pustych 0 B seriala. Serial zostaje stdio (mux
    # chardev psul wejscie komend lokalnie).
    def serial_args(debug_name):
        return ["-display", "none", "-serial", "stdio",
                "-chardev",
                f"file,id=dbg,path=build/{debug_name}",
                "-device", "isa-debugcon,iobase=0x402,"
                           "chardev=dbg",
                "-monitor", "none", "-no-reboot"]
    # snapshot=on: zapisy goscia ida do tymczasowej nakladki,
    # obraz nie jest blokowany ani mutowany przez test.
    bios_args = ["qemu-system-x86_64",
                 "-drive",
                 "file=build/armanios-live.img,format=raw,if=ide,"
                 "index=0,media=disk,snapshot=on",
                 "-boot", "order=c,menu=off"] + \
        serial_args("boot-memory-bios-debug.log")
    ok = run_session("boot-memory BIOS", bios_args,
                     boot_memory_commands("BIOS"), timeout,
                     poke_enter=True,
                     debug_log=os.path.join(
                         ROOT, "build/boot-memory-bios-debug.log"))
    if not ok:
        # Runner GitLaba: boot obrazu dysku przez BIOS nie rusza
        # (0 B seriala), choc -kernel dziala. Druga proba: ISO
        # przez CD-ROM (El Torito hard-disk emu, inna sciezka
        # SeaBIOS niz ide-hd).
        iso = os.path.join(ROOT, "build/armanios-live.iso")
        if not os.path.isfile(iso):
            return False
        print("boot-memory BIOS: proba z ISO (CD-ROM, El Torito)")
        iso_args = ["qemu-system-x86_64",
                    "-cdrom", "build/armanios-live.iso",
                    "-boot", "order=d,menu=off"] + \
            serial_args("boot-memory-iso-debug.log")
        ok = run_session("boot-memory BIOS ISO", iso_args,
                         boot_memory_commands("BIOS"), timeout,
                         poke_enter=True,
                         debug_log=os.path.join(
                             ROOT,
                             "build/boot-memory-iso-debug.log"))
        if not ok:
            return False
    code, variables = find_ovmf()
    if not code or not variables:
        print("FAIL: boot-memory UEFI: brak OVMF "
              "(/usr/share/OVMF/OVMF_CODE_4M.fd; Debian: ovmf)")
        return False
    with tempfile.TemporaryDirectory() as tmp:
        vars_copy = os.path.join(tmp, "OVMF_VARS.fd")
        shutil.copyfile(variables, vars_copy)
        uefi_args = ["qemu-system-x86_64",
                     "-drive",
                     f"if=pflash,format=raw,readonly=on,file={code}",
                     "-drive",
                     f"if=pflash,format=raw,file={vars_copy}",
                     "-drive",
                     "file=build/armanios-live.img,format=raw,if=ide,"
                     "index=0,media=disk,snapshot=on",
                     "-display", "none", "-serial", "stdio",
                     "-monitor", "none", "-no-reboot"]
        return run_session("boot-memory UEFI", uefi_args,
                           boot_memory_commands("UEFI"), timeout,
                           retries=1)


def selftest():
    """Logika asercji na syntetycznych odpowiedziach (bez QEMU)."""
    cases = [
        # (komenda, oczekiwane, odpowiedz, ma_przejsc)
        ("uptime", ["TSC od startu kernela", "PIT"],
         "TSC od startu kernela: 123 cykli (PIT ~100 Hz)\n", True),
        ("uptime", ["TSC od startu kernela"], "nieznana komenda\n",
         False),
        ("cat /proc/uptime", [r"^\d+\.00\r?$"], "42.00\n", True),
        ("cat /proc/uptime", [r"^\d+\.00\r?$"], "brak pliku\n", False),
        ("id -Z", [r"context=\w+:\w+:\w+_t"],
         "context=armani_u:unconfined_r:unconfined_t:s0\n", True),
        ("getenforce", ["Enforcing"], "Permissive\n", False),
        ("cat /proc/meminfo", [r"KernelRAM:\s*[1-9]\d* KiB"],
         "KernelRAM:\t2048 KiB\n", True),
        ("cat /proc/meminfo", [r"KernelRAM:\s*[1-9]\d* KiB"],
         "KernelRAM:\t0 KiB\n", False),
    ]
    ok = True
    for command, expected, response, should_pass in cases:
        passed = not check_response(command, expected, response)
        if passed != should_pass:
            print(f"FAIL selftest: {command!r} oczekiwano "
                  f"{should_pass}, wyszlo {passed}")
            ok = False
    # Komendy każdego trybu mają niepuste oczekiwania.
    for mode, commands in list(COMMANDS.items()) + [
            ("boot-memory", boot_memory_commands("BIOS")),
            ("boot-memory", boot_memory_commands("UEFI"))]:
        for entry in commands:
            command, expected = entry[0], entry[1]
            if not expected:
                print(f"FAIL selftest: {mode} {command!r} bez asercji")
                ok = False
    print("selftest:", "PASS" if ok else "FAIL")
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?",
                        choices=["interrupts", "boot-memory",
                                 "usermode", "browser",
                                 "appclass", "languages", "media", "full", "security",
                                 "crosslib", "gcloud", "gui", "gitrepo",
                                 "agents-access", "agentos", "platforms"])
    parser.add_argument("--timeout", type=int, default=60,
                        help="timeout bootu/komendy w sekundach")
    parser.add_argument("--selftest", action="store_true",
                        help="tylko logika asercji, bez QEMU")
    args = parser.parse_args()

    if args.selftest:
        return 0 if selftest() else 1
    if not args.mode:
        parser.error("podaj tryb albo --selftest")

    if args.mode == "boot-memory":
        ok = test_boot_memory(args.timeout)
    else:
        kernel = os.path.join(ROOT, "build/kernel-x86_64.bin")
        if not os.path.isfile(kernel):
            print(f"FAIL: {args.mode}: brak build/kernel-x86_64.bin "
                  f"(najpierw `make`)")
            return 1
        ok = run_session(args.mode, kernel_args(),
                         COMMANDS[args.mode], args.timeout)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
