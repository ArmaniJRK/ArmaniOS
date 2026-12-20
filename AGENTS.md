# AGENTS.md — zasady pracy nad ArmaniOS

## Pomoc programów: zawsze `-help` i `man`

Zasada Armaniego: **do programów zawsze dodajemy opcje `-help`
oraz `man`**. Każdy program ArmaniOS musi obsługiwać:

- `<program> -help`, `<program> --help` i `<program> help` —
  krótka pomoc: opis, składnia, opcje, przykład;
- `man <program>` — pełna strona manuala
  (`/usr/share/man/man1/<program>.1`);
- `help <program>` — ta sama krótka pomoc.

Przy dodawaniu nowego programu:

1. Dopisz program do rejestru `/bin` w `kernel/users.c`
   (pakiety getit: komenda w `kernel/getit.c`).
2. Dopisz wpis do rejestru pomocy w `kernel/help.c`:
   nazwa, składnia (argumenty), opis, opcje/podkomendy, przykład.
   Aliasy dostają własny wpis.
3. Uruchom `python3 tools/check_help.py` — musi przejść
   (każdy program z `/bin` ma `-help` i stronę man).
4. Przetestuj w QEMU: `<program> -help` i `man <program>`.

Pomoc ma działać także dla komend wymagających sudo
(np. `halt -help` nie zatrzymuje systemu) i dla agentów AI
z uprawnieniem `odczyt` — obsługuje to `help_handle()`
w `kernel/help.c`, wołane przed bramką uprawnień.

## Pozostałe zasady projektu

- Jeden kernel, aktualizowany w miejscu; wersja w
  `kernel/drivers.h` (`KERNEL_VERSION`), podbijana o 0.1
  na etap. Sterowniki i pakiety: newest-wins, bez dublowania.
- Budowanie bez ostrzeżeń na x86_64, ARM i ARM64 (`make`),
  testy w QEMU na trzech architekturach przed commitem.
- Uczciwie raportować ograniczenia (stan live w RAM,
  QEMU only, zakres parserów/dekoderów) — nie udawać działających funkcji.
- Nic nie pushować bez polecenia Armaniego; commity lokalne.

## Kernel ROBIN i README

- Kernel nazywa się **ROBIN** (`KERNEL_NAME` w
  `kernel/drivers.h`), wersja rośnie o 0.1 na etap.
- `README.md` utrzymujemy jako **całość**: przy zmianie
  aktualizujemy właściwą sekcję tematyczną, nie dopisujemy
  osobnej sekcji co commit.

## CHANGELOG i README

Zasada Armaniego: **do repo dodajemy plik `CHANGELOG.md`
ze wszystkimi zmianami od początku i dopisujemy wpis
po każdym commicie** (na górze pliku, z datą, wersją
kernela ROBIN i hashem commita, gdy znany). **Plik
`README.md` zawsze tworzymy od nowa, uwzględniając
system jako całość** — tematycznie, z aktualną wersją
i ograniczeniami, bez dopisywania osobnej sekcji
co commit.

## Wersje angielskie dokumentacji

Zasada Armaniego: **README, CHANGELOG i release-notes mają też
wersje przetłumaczone na angielski** — `README.en.md`,
`CHANGELOG.en.md` i `linux/release-notes.en.md`. Przy każdej
zmianie polskiej wersji aktualizujemy też angielską (ten sam
wpis CHANGELOG na górze obu plików, README jako całość w obu
językach); release-notes.en.md trafia do ISO i obok ISO tak
samo jak wersja polska (`linux/build-iso.sh`).
