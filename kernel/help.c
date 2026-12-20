/* ArmaniOS: pomoc -help/--help/help i strony man dla WSZYSTKICH
   programow. Zasada Armaniego: kazdy program ma opcje -help
   oraz strone man. Nowy program = wpis w rejestrze ponizej
   (tools/check_help.py sprawdza pokrycie /bin). Strony man
   zyja w /usr/share/man/man1/<program>.1 (vfs.c). */
#include "help.h"
#include "arch.h"
#include "drivers.h"

struct help_entry {
    const char *name;     /* nazwa programu */
    const char *synopsis; /* argumenty po nazwie */
    const char *desc;     /* krotki opis */
    const char *options;  /* opcje/podkomendy */
    const char *example;  /* przyklad uzycia */
};

static const struct help_entry help_registry[] = {
    { "help", "[program]", "lista komend shella albo krotka pomoc programu", "-help/--help/help: ta pomoc; help <program>: pomoc programu", "help brave" },
    { "info", "", "informacje o systemie ArmaniOS i architekturze", "-help/--help/help", "info" },
    { "echo", "[tekst]", "wypisuje tekst; rozwija zmienne armash ($PATH, $USER)", "-help/--help/help", "echo $PATH" },
    { "ls", "[-Z] [sciezka]", "listuje katalog drzewa folderow w RAM; -Z pokazuje konteksty SELinux", "-Z: konteksty SELinux plikow; -help/--help/help", "ls -Z /mnt/jrk" },
    { "cd", "[sciezka]", "zmienia katalog biezacy (~, ., .. obslugiwane)", "-help/--help/help", "cd /etc" },
    { "pwd", "", "wypisuje katalog biezacy", "-help/--help/help", "pwd" },
    { "tree", "[sciezka]", "pokazuje drzewo folderow systemu", "-help/--help/help", "tree /" },
    { "cat", "<plik>", "pokazuje zawartosc pliku wirtualnego lub JRK", "-help/--help/help", "cat /etc/os-release" },
    { "which", "<program>", "pokazuje sciezke programu w PATH (/bin albo /usr/bin)", "-help/--help/help", "which sudo" },
    { "whoami", "", "nazwa biezacego konta", "-help/--help/help", "whoami" },
    { "id", "[-Z]", "uid/gid i grupy biezacego konta; -Z kontekst SELinux podmiotu", "-Z: context=user:role:type:s0; -help/--help/help", "id -Z" },
    { "su", "[root|armani]", "zmiana konta po podaniu hasla konta docelowego", "-help/--help/help; tylko czlowiek", "su root" },
    { "sudo", "<komenda>", "wykonuje komenda jako root po hasle wlasnego konta", "-l: lista uprawnien; -help/--help/help; tylko czlowiek", "sudo getit install calc" },
    { "passwd", "", "zmiana hasla biezacego konta (zainstalowany: hash zapisywany na JRK, live: RAM)", "-help/--help/help; tylko czlowiek", "passwd" },
    { "useradd", "<nazwa> [haslo] [sudo]", "nowe konto uzytkownika (zainstalowany: zapisywane na JRK)", "sudo useradd <nazwa> [haslo] [sudo]; bez hasla pyta bez echa; tylko czlowiek/root", "sudo useradd gosciu" },
    { "userdel", "<nazwa>", "usuniecie konta (nie root, nie biezace; zainstalowany: JRK)", "sudo userdel <nazwa>; tylko czlowiek/root", "sudo userdel gosciu" },
    { "persist", "[status|save|load|sync]", "trwalosc po instalacji: konta/hasla/ustawienia/tapeta/jezyk/strefa/agenci na JRK dysku", "status; save|load|sync (sudo); pliki /mnt/jrk/system.cfg i agenci.cfg; live: tylko RAM", "persist status" },
    { "trwalosc", "[status|save|load|sync]", "alias persist: trwalosc konfiguracji na JRK po instalacji", "jak persist: status/save/load/sync", "trwalosc status" },
    { "export", "[ZMIENNA=wartosc]", "ustawia zmienna srodowiskowa armash (np. PATH)", "-help/--help/help", "export PATH=/bin:/usr/bin" },
    { "getit", "<komenda>", "menedzer pakietow w stylu APT (repo wbudowane + zrodla sieciowe apt)", "update pobiera indeksy InRelease/Packages ze zrodel apt przez HTTP/HTTPS (cache /mnt/jrk/getit-cache.txt); list|search|show obejmuja indeks sieciowy; install|remove|upgrade|sources add|sources remove: sudo; sources|drivers|gui; install <plik.deb>: instalator .deb; zawartosci .deb ze zdalnego repo nie pobiera", "getit update" },
    { "apt", "<komenda>", "alias getit (apt=getit): pakiety, zrodla sieciowe apt i instalatory .deb", "apt update pobiera indeksy InRelease/Packages ze zrodel apt (Kali, sources add) przez HTTP/HTTPS; list|search|show|sources|drivers|gui; apt install ./plik.deb; install/remove/upgrade/sources add/remove: sudo", "apt update" },
    { "dpkg", "<opcja>", "pakiety .deb: instalacja, lista, usuwanie, metadane", "-i <plik.deb> (sudo)|-l|-r <pakiet> (sudo)|--info <plik.deb>|--contents <plik.deb>|--example", "dpkg --example" },
    { "exeinfo", "<plik.exe>", "rozpoznaje plik .exe PE/COFF: maszyna, sekcje, subsystem, payload instalatora", "-help/--help/help; uruchomienie konsolowe: win32/wine", "exeinfo setup.exe" },
    { "wine", "<plik.exe|.com> [INSTALUJ]", "minimalna warstwa Win32/DOS: loader PE, importy kernel32/user32/msvcrt, programy konsolowe i DOS", "INSTALUJ: instalator (sudo+potwierdzenie); bez: uruchomienie win32/dos; zakres minimalny, nie Wine", "wine hello-win32.exe" },
    { "win32", "<plik.exe>|imports <plik.exe>|list", "loader PE + stuby Win32 (GetStdHandle/WriteConsole/ExitProcess/MessageBox/printf)", "imports: lista importow; list: obslugiwane API; emulator podzbioru x86-64", "win32 hello-win32.exe" },
    { "dos", "<plik.com|plik.exe>", "srodowisko DOS: programy .com i MZ .exe, INT 21h AH=02/09/40/4C", "podzbior 8086; zakres minimalny, nie DOSBox", "dos hello.com" },
    { "dosbox-stub", "<plik.com|plik.exe>", "alias dos: minimalne srodowisko DOS (INT 21h)", "jak dos; nie DOSBox", "dosbox-stub hello-dos.exe" },
    { "przyklad-win32", "", "tworzy przyklady hello-win32.exe (PE console), hello.com i hello-dos.exe (DOS) w JRK", "-help/--help/help; wymaga zamontowanego JRK", "przyklad-win32" },
    { "remmina", "[gui|list|add|remove|connect]", "Remmina GUI: zdalny pulpit RDP/VNC/SSH/SPICE, lista polaczen, ikona na pulpicie", "gui|list; add <nazwa> <rdp|vnc|ssh|spice> <host[:port]>; remove <nazwa>; connect <nazwa> (SSH localhost dziala, RDP/VNC nie wpiete w stack)", "remmina connect dom-ssh" },
    { "putty", "[gui|list|add|remove|connect|ssh|telnet|serial]", "PuTTY GUI/terminal: sesje SSH/telnet/serial, ikona na pulpicie", "gui|list; add <nazwa> <ssh|telnet|serial> <host[:port]>; remove <nazwa>; connect <sesja>; ssh [user@host] [komenda] (loopback); telnet/serial", "putty ssh armani@localhost whoami" },
    { "usb-modeswitch", "[list|rules|switch <vid:pid>]", "przelaczanie trybow modemow USB (CD-ROM -> modem), lista urzadzen i regul", "list; rules; switch <vid:pid> (sudo; urzadzenie nieobecne = uczciwy raport)", "usb-modeswitch rules" },
    { "usbmodeswitch", "[list|rules|switch <vid:pid>]", "alias usb-modeswitch: tryby modemow USB", "jak usb-modeswitch", "usbmodeswitch list" },
    { "macchanger", "[-s|-l|-r|-m <MAC>|-p] [eth0]", "zmiana MAC wlasnej karty eth0 (sudo, audyt, przywracanie stalego)", "-s pokaz; -l producenci; -r losowy (sudo); -m <MAC> wlasny (sudo); -p przywroc staly (sudo)", "sudo macchanger -r eth0" },
    { "adb", "<komenda>", "Android Debug Bridge: devices, shell, install, push/pull (bez urzadzenia uczciwie)", "devices|version|shell|install|push|pull|logcat|reboot|connect|start-server|kill-server", "adb devices" },
    { "przyklad-exe", "", "tworzy przykladowy instalator /mnt/jrk/setup.exe (PE/COFF z payloadem hello-win)", "-help/--help/help; wymaga zamontowanego JRK", "przyklad-exe" },
    { "hello-win", "", "program zainstalowany z przykladowego instalatora .exe (JRK/RAM)", "-help/--help/help; dostepny po: sudo installer exe setup.exe INSTALUJ", "hello-win" },
    { "chmod", "+x|-x <plik>", "flaga wykonywalnosci pliku JRK (skrypty .sh)", "+x: wykonywalny; -x: niewykonywalny; 755/644", "chmod +x /mnt/jrk/test.sh" },
    { "hood", "[list|entries]", "bootloader HOOD w stylu GRUB: dyski i wpisy startowe", "list|entries|help; -help/--help", "hood list" },
    { "lscpu", "", "informacje o procesorze", "-help/--help/help", "lscpu" },
    { "lspci", "", "lista urzadzen PCI (x86_64) albo virtio-mmio (ARM)", "-help/--help/help", "lspci" },
    { "lsusb", "", "USB: enumeracja UHCI (urzadzenia, huby, klasy), status portow EHCI/xHCI", "-help/--help/help; transfery EHCI/xHCI: brak (tylko porty)", "lsusb" },
    { "usb", "[list|scan]", "alias lsusb: rescan i lista urzadzen USB (UHCI + huby)", "list|scan; -help/--help/help", "usb" },
    { "wifi", "[scan|status|connect <ssid> [haslo]|disconnect|selftest]", "alias iw: Wi-Fi (parser beaconow 802.11 + WPA2-PSK; bez karty/MAC asocjacja niedostepna)", "jak iw: scan/status/connect/disconnect/selftest", "wifi selftest" },
    { "cacerts", "[count|list|selftest]", "magazyn rootow CA dla TLS (32 rooty Mozilla): lista i selftest X.509/ECDSA", "count; list; selftest; alias ca-store; bez CRL/OCSP", "cacerts list" },
    { "ca-store", "[count|list|selftest]", "alias cacerts: magazyn rootow CA TLS", "jak cacerts: count/list/selftest", "ca-store count" },
    { "lsmod", "", "aktywne sterowniki, jeden na urzadzenie (newest-wins)", "-help/--help/help", "lsmod" },
    { "dmesg", "", "log startowy kernela i sterownikow", "-help/--help/help", "dmesg" },
    { "date", "", "data i czas lokalny wybranej strefy (domyslnie Europe/Warsaw) + UTC z RTC/NTP", "-help/--help/help; strefa: clock gui, zmiana: sudo timezone set <strefa>", "date" },
    { "uptime", "", "czas pracy systemu", "-help/--help/help", "uptime" },
    { "vm", "", "wykrywanie maszyny wirtualnej/hypervisora", "-help/--help/help", "vm" },
    { "sandbox", "", "ograniczenia srodowiska live/sandbox", "-help/--help/help", "sandbox" },
    { "agents", "<komenda>", "agenci AI-administratorzy: lista, dodawanie, uprawnienia, dostawcy, GUI, biblioteki", "builtin|list [filtr]|gui [filtr]|gui dropdown filter|kind|role|perm|close|gui choose <wartosc>|gui plus|minus|perm-plus|perm-minus|toggle|status|select|add|remove|perm|enable|disable|revoke|log|providers|provider|endpoint|apikey|ask|network status|probe|exec|access|lib|learn status|raport|reset|agentos status|tick|learn|chess|ssh list|ssh show [nazwa]|ssh pubkey [nazwa]|ssh authorized|ssh test [nazwa|all]|ssh regen <nazwa|all>|pgp list|pgp show [nazwa]|pgp test [nazwa|all]|api list|api status|api use <serwis>|api key generate|api key status|api key revoke|user list|user show [nazwa]|user test|grant list|grant show [nazwa]|help; kazdy agent ma wlasna pare kluczy SSH Ed25519 (ssh-ed25519, odcisk SHA256, klucz publiczny format OpenSSH), seed prywatny tylko RAM albo zaszyfrowany w agenci.cfg na JRK i nigdy nie wypisywany; ssh regen tylko czlowiek/sudo, ssh test agent tylko wlasny klucz z uprawnieniem security, audyt; GUI: pola wyboru z rozwijanego menu (filtr/rodzaj/rola/uprawnienia z [x]), przyciski +/- dodaja/usuwaja agenta i nadaja/odbieraja uprawnienie, klik myszy; agent network: transport HTTP/HTTPS; uprawnienia: odczyt/getit/siec/dyski/power/secur/kod/biblioteki/git/gcloud/jezyki/programy/api/pgp/internet (agents access: git/git-repo/gcloud/kazdy jezyk/biblioteki/wszystkie programy/api/pgp/internet pod uprawnieniami i audytem); kazdy agent ma tozsamosc PGP Ed25519 (agents pgp list|show|test, kernel bez pakietow OpenPGP, GnuPG w wydaniu Linux), agent jest uzytkownikiem o aliasie agent-<nazwa> uid 2000+ typ agent (nie czlowiek, bez hasla/sudo/logowania, agents user list|show|test) i sam generuje wlasny klucz API ArmaniOS (agents api key generate tylko sam agent, klucz raz, hash tylko, wazny pol roku); klucze dostawcow github/gitlab/git-repo/gcloud/LLM ustawia czlowiek, kont u dostawcy agent nie zaklada, poruszanie po systemie i internecie pod uprawnieniami; uprawnienia tymczasowe domyslnie na pol roku (182 dni, agents grant list, potem tylko odczyt, odnowienie sudo agents grant <nazwa|all> pol-roku tylko czlowiek); zmiany: sudo", "agents builtin" },
    { "agentlib", "[list|<nazwa>|example <nazwa>]", "biblioteki zarzadzania systemem dla agentow AI (Python armanios.*, C agent_api_run)", "list; <nazwa>; example <nazwa>; uprawnienia per agent + audyt", "agentlib getit" },
    { "agent", "<komenda>", "agent lokalny/skryptowy i protokol @agent", "local raport|aktualizacja; run <skrypt>; script <nazwa> = <komendy>", "agent local raport" },
    { "agentos", "[status|policy|goals|queue|plan|tick|run [n]|mode|learn|code|identity|optimize [n]|snake [turniej]|chess|test]", "system ukierunkowany na zarzadzanie przez agentow: cele, kolejka zadan, polityka autonomii, samonauka kazdego agenta do wszystkiego (24 dziedziny), ulepszanie przy jak najmniejszych zasobach, snake i szachy agent-agent", "status|policy|goals|queue|plan: tryb, cele systemu i nastepne zadania agentow; tick [force]|run [n]: wykonaj kolejke przez agent_api_run (uprawnienia per agent, SELinux, audyt); sudo agentos mode manual|supervised|agent-managed: tryb autonomii tylko czlowiek/root; learn status|raport|agent <nazwa>|train [n]|reward <agent> <dziedzina> ok|remis|fail|reset: samonauka do wszystkiego - kazdy agent ma wlasny profil UCB/epsilon-greedy + Q-learning/TD + EMA + Elo dla 24 dziedzin (zdrowie/bezpieczenstwo/agenci/jezyki/biblioteki/cloud/git/szachy/snake/zasoby/siec/pliki/dyski/pakiety/gui/multimedia/przegladarka/komunikacja/kodowanie/dane/urzadzenia/wirtualizacja/llm/system), kazda komenda agenta (sukces/odmowa/nieznana) uczy profil w swojej dziedzinie, zapis RAM/JRK agentos-nauka.txt format 2 z migracja formatu 1, reset tylko czlowiek; optimize [n]|ulepsz|eco: agenci probuja ulepszac system przy jak najmniejszych zasobach (tanie audyty monitor/info/uptime/agents/security przez agent_api_run, koszt w bajtach wyniku, eco batch zapisow nauki JRK 1 na serie, bufor 512 B); snake [agent|turniej] [max]: agenci graja w Snake sami (BFS/zachlannie, stale bufory, limit krokow, nagroda do dziedziny snake); chess [agent1 agent2 [max]|turniej|liga]: agenci graja w szachy nawzajem (minimax alfa-beta, wagi TD i nagroda dziedziny szachy po partii, PGN); llm: modele LLM agentow; code langs|create <agent> <jezyk> [nazwa]|compile|run <agent> <jezyk>|teach <agent> <dziedzina> <notatka>|lessons|test: agenci tworza skrypty (kod write na JRK, uprawnienie kod), kompilują i uruchamiaja programy we wszystkich jezykach (armash/Python/Cython/C/Rust/Kotlin/Ruby/JavaScript/Node.js/Java/HTML, uprawnienie jezyki) z bibliotek crosslib/libs i repozytoriow getit/pip/cargo/npm, kazdy krok przez agent_api_run (SELinux, audyt, samonauka); blad jednego agenta uczy pozostalych - wspolny rejestr lekcji (learn lessons), Q dziedziny innych agentow -15 i ostrzezenie przed powtorzeniem tej samej komendy; learn experience|share <agent> [dziedzina]: agent, ktory juz cos zrobil, uczy z doswiadczenia nowicjuszy dziedziny (proby=0, Q +10, wskazowka mentora przed pierwsza proba); identity: agenci wbudowani w kernel ROBIN i jednoczesnie uzytkownicy agent-<nazwa> uid 2000+ typ agent, jedna tozsamosc dwa widoki; test: selftest algorytmow; agent tick/run/train/chess wymaga uprawnienia programy i tickuje tylko siebie, odczyty wymagaja odczyt; samonauka nie zmienia uprawnien", "agentos tick" },
    { "agentctl", "[status|policy|goals|queue|plan|tick|run [n]|mode|learn|code|optimize|snake|chess|test]", "alias agentos: system zarzadzany przez agentow, samonauka do wszystkiego (24 dziedziny), optimize eco, snake i szachy agent-agent", "jak agentos: status|policy|goals|queue|plan|tick|run [n]|mode|learn raport|lessons|train|code langs|create|compile|run|teach|optimize [n]|snake turniej|chess|test; tryb i reset nauki tylko czlowiek/root", "agentctl snake turniej" },
    { "platform", "[list|show <arch>|current|test]", "rejestr platform ArmaniOS: kernel ROBIN i instalowalne wydanie Linux amd64/arm64/armhf/riscv64", "list: wszystkie platformy; show amd64|arm64|armhf|riscv64|i386 (aliasy x86_64/aarch64/arm): kernel ROBIN, wydanie Linux, przegladarka (Brave amd64/arm64, Chromium armhf/riscv64), boot; current: biezaca architektura; test: selftest rejestru; budowa ISO: linux/build-iso.sh <arch>", "platform show arm64" },
    { "platforms", "[list|show <arch>|current|test]", "alias platform: rejestr platform amd64/arm64/armhf/riscv64", "jak platform: list|show <arch>|current|test", "platforms list" },
    { "security", "<komenda>", "wszystkie zabezpieczenia wbudowane w kernel: W^X/NX, SMEP/SMAP/UMIP, retpoline/CET, IBRS/STIBP/SSBD/IBPB, CSPRNG, integralnosc obrazu, filtr syscalli ring 3, SELinux, lockdown, auto-update, audyt", "status|test|integrity|mitigations|random [bajty]|log|lockdown on|off|auto-update on|off|status; SELinux: sestatus/getenforce; zmiany: sudo; agent: uprawnienie security", "security status" },
    { "update", "<komenda>", "aktualizacje newest-wins kernela, sterownikow i pakietow", "status|check|auto on|off|apply <nazwa> <wersja>; apply/auto: sudo", "update check" },
    { "selinux", "[status|policy|contexts|booleans|audit|test|config <tryb>|relabel]", "SELinux MAC targeted (userspace 3.12, silnik natywny): konteksty user:role:type:s0 ludzi/agentow/plikow, polityka, AVC audit, booleany", "status|policy|contexts|booleans|audit|test; config enforcing|permissive|disabled i relabel: sudo; ls -Z/id -Z/ps -Z; agent: odczyt, polityka tylko czlowiek/root", "selinux status" },
    { "sestatus", "[-v]", "status SELinux: tryb, polityka targeted, kontekst, AVC, trwalosc JRK", "-v: szczegoly (etykiety, booleany, typy); -help/--help/help", "sestatus -v" },
    { "getenforce", "", "biezacy tryb SELinux: Enforcing, Permissive albo Disabled", "-help/--help/help", "getenforce" },
    { "setenforce", "Enforcing|Permissive|Disabled|1|0", "ustawia tryb SELinux i zapisuje config na JRK (sudo, sysadm_t; lockdown blokuje oslabienie)", "Enforcing|Permissive|Disabled|1|0; tylko czlowiek/root", "sudo setenforce Permissive" },
    { "chcon", "[-R] -t <typ> <sciezka>|<user:role:type:s0> <sciezka>", "zmienia etykiete SELinux pliku/katalogu (sudo; zapis na JRK)", "-R rekurencyjnie; -t typ, -u user, -r role, -l level; pelny kontekst; typy: selinux policy", "sudo chcon -t secret_t /mnt/jrk/tajne.txt" },
    { "restorecon", "[-v] [-R] <sciezka>", "przywraca domyslna etykiete SELinux z file_contexts (sudo; zapis na JRK)", "-v: Relabeled from/to; -R rekurencyjnie", "sudo restorecon -v /mnt/jrk/tajne.txt" },
    { "getsebool", "[-a|<boolean>]", "booleany polityki SELinux targeted", "-a: wszystkie; <boolean>: jeden", "getsebool -a" },
    { "setsebool", "[-P] <boolean> on|off", "ustawia boolean SELinux i zapisuje na JRK (sudo, sysadm_t)", "-P: trwale (zawsze zapisywane); on|off|1|0", "sudo setsebool agent_network off" },
    { "semanage", "fcontext -l|boolean -l|user -l", "zarzadzanie polityka SELinux: file_contexts, booleany, mapowanie user-role", "fcontext -l; boolean -l; user -l", "semanage fcontext -l" },
    { "ausearch", "[-m AVC]", "audyt odmow AVC SELinux (scontext/tcontext/tclass/permissive)", "-m AVC; agent: uprawnienie security", "ausearch -m AVC" },
    { "matchpathcon", "<sciezka>", "domyslny kontekst SELinux sciezki wg file_contexts", "-help/--help/help", "matchpathcon /mnt/jrk/system.cfg" },
    { "desktop", "[fb|icons arrange [on|off]|icons sort nazwa|kategoria|domyslna|icons status|list|save|load|reset|move <aplikacja> <x> <y>|menu]", "pulpit GUI LXDE-style: ikony aplikacji z autorozmieszczaniem w siatce, sortowaniem i menu pulpitu, monitor po prawej", "fb: framebuffer; icons arrange/sort/status/list/save/load/reset/move: uklad ikon (zapis /mnt/jrk/desktop-icons.txt); menu: menu pulpitu (klik pustego miejsca)", "desktop icons sort nazwa" },
    { "gui", "[fb|icons|dropdown|choose <wartosc>|plus|minus|action|status|theme|<aplikacja> dropdown|choose|plus|minus|action]", "pulpit GUI i wspolne kontrolki programow GUI (7.3): zolty/zielony motyw okien, pole wyboru rozwijane menu i przyciski +,-,Wykonaj w kazdym oknie, jak panel Agentow", "fb/icons: pulpit; dropdown: otworz/zamknij rozwijane menu pola wyboru aktywnego okna; choose <wartosc>: wybor z menu (prawdziwa komenda programu); plus/minus: przyciski dodaj/usun; action|button|apply|wykonaj: przycisk Wykonaj stosuje wybrana wartosc; theme|motyw: zolty/zielony kolor okien; status: pola wyboru i przyciski; gui <aplikacja> ... albo <aplikacja> gui ... dla dowolnego programu; klik mysza w pole wyboru, opcje menu i przyciski +,-,Wykonaj", "gui brave dropdown" },
    { "wallpaper", "[status|set|off]", "tapeta pulpitu: bialy wegorz, zielone oczy, ciemnozielone tlo (domyslnie wlaczona)", "status; set: ustaw bialego wegorza; off: jednolite tlo; alias: tapeta; zainstalowany: wybor zapisywany na JRK", "wallpaper set" },
    { "tapeta", "[status|set|off]", "alias wallpaper: tapeta pulpitu z bialym wegorzem", "status|set|off", "tapeta status" },
    { "amd-info", "[cpu|svm|gpu|chipset|all]", "wsparcie AMD64: wykrywanie CPU AMD (CPUID, SVM/AMD-V), GPU AMD/ATI i chipsetu AMD na PCI", "cpu|svm|gpu|chipset|all; alias: amd64", "amd-info cpu" },
    { "amd-gpu", "[list|status]", "GPU AMD/ATI na PCI (vendor 1002): lista i status sterownika wykrywania", "list|status; akceleracja amdgpu/ROCm: brak", "amd-gpu list" },
    { "amd64", "[cpu|svm|gpu|chipset|all]", "alias amd-info: wsparcie systemu AMD64", "cpu|svm|gpu|chipset|all", "amd64 all" },
    { "amd-microcode", "", "pakiet getit (zrodlo amd): mikrokod CPU AMD - wpis indeksu, pobieranie/ladowanie mikrokodu niedostepne", "-help/--help/help; instalacja: sudo getit install amd-microcode; wykrywanie: amd-info", "amd-microcode" },
    { "amdgpu-firmware", "", "pakiet getit (zrodlo amd): firmware GPU AMD - wpis indeksu, pobieranie/ladowanie firmware niedostepne", "-help/--help/help; instalacja: sudo getit install amdgpu-firmware; wykrywanie: amd-gpu", "amdgpu-firmware" },
    { "amd-tools", "", "pakiet getit (zrodlo amd): narzedzia AMD - wpis indeksu; prawdziwe narzedzia w systemie: amd-info i amd-gpu", "-help/--help/help; instalacja: sudo getit install amd-tools", "amd-tools" },
    { "monitor", "", "monitor zasobow (CPU, RAM kernela, zadania, siec)", "-help/--help/help", "monitor" },
    { "top", "", "alias monitor: monitor zasobow", "-help/--help/help", "top" },
    { "ifconfig", "", "interfejsy sieciowe: lo i eth0 (MAC, link, IP z DHCP, RX/TX)", "-help/--help/help", "ifconfig" },
    { "iwconfig", "", "interfejsy bezprzewodowe Wi-Fi (parser 802.11/WPA2 jest, karty MAC brak - uczciwie)", "-help/--help/help", "iwconfig" },
    { "nmap", "[cel]", "skan uslug lokalnego kernela i test osiagalnosci celu (ICMP)", "-help/--help/help", "nmap 10.0.2.2" },
    { "net", "<komenda>", "zarzadzanie polaczeniem: status (aktywne lacze LAN/Wi-Fi/modem USB), up/down, DHCP, NTP, transport, GUI, symulacja ikony paska", "status|list|up|down|dhcp|ntp|gui|transport http|https|tor|status|link auto|lan|wifi|usb|off; transport: sudo", "net status" },
    { "nmcli", "<komenda>", "alias net: zarzadzanie polaczeniem sieciowym", "status|up|down|dhcp|link auto|lan|wifi|usb|off; -help/--help/help", "nmcli status" },
    { "ip", "[-6] [addr|route|link|neigh]", "adresy IPv4/IPv6, trasy, link, tablice ARP i NDP stacku TCP/IP", "addr|route|link|neigh; -6: IPv6 (addr add <adres>/64); -help/--help/help", "ip -6 addr" },
    { "ping", "[-c n] <host>", "ICMP echo request na stacku TCP/IP (DNS + ARP + ICMP)", "-c n: liczba prob; agent: uprawnienie siec", "ping 10.0.2.2" },
    { "ping6", "[-c n] <adres|host>", "ICMPv6 echo request (NDP, DNS AAAA, link-local/globalny)", "-c n: liczba prob; agent: uprawnienie siec", "ping6 ::1" },
    { "ipv6", "[status|rs]", "IPv6: link-local EUI-64, SLAAC z RA, router, DNS RDNSS, NDP", "status; rs: Router Solicitation i oczekiwanie na RA; agent: siec", "ipv6 rs" },
    { "nslookup", "<nazwa>", "zapytanie DNS A do serwera z DHCP", "-help/--help/help; agent: uprawnienie siec", "nslookup example.com" },
    { "host", "<nazwa>", "alias nslookup: rozwiazywanie nazwy DNS", "-help/--help/help", "host example.com" },
    { "dig", "<nazwa>", "alias nslookup: zapytanie DNS", "-help/--help/help", "dig example.com" },
    { "curl", "[-I] [--tor] <http://|https://host/sciezka>", "HTTP/HTTPS GET: TLS 1.3 (X25519+ChaCha20-Poly1305), --tor przez tornet SOCKS5/.onion", "-I: tylko status; --tor: przez demona Tor; certyfikat weryfikowany przeciw magazynowi CA (cacerts); agent: siec", "curl https://example.com/" },
    { "wget", "[--tor] <http://|https://host/sciezka>", "pobieranie HTTP/HTTPS GET do RAM (TLS 1.3, --tor przez Tor)", "-help/--help/help; agent: uprawnienie siec", "wget https://example.com/" },
    { "tls", "<host>[:port]|selftest", "klient TLS 1.3: handshake X25519+ChaCha20-Poly1305, weryfikacja lancucha certyfikatu do roota CA (SAN, waznosc)", "selftest: wektory RFC7748/8439 + ECDSA/SHA-384; bez CRL/OCSP i CertificateVerify; agent: siec", "tls example.com" },
    { "tornet", "<komenda>", "biblioteka transportu Tor: SOCKS5 do lokalnego daemona Tor, .onion v3, HTTP/HTTPS przez tunel", "status|circuit|proxy [<host> <port>]|check <host>|curl <url>|lib|selftest; domyslnie 127.0.0.1:9050 (sudo tor start); proxy: sudo; agent: siec", "tornet circuit" },
    { "tor", "<komenda>", "daemon Tor w systemie: usluga, lokalny SOCKS5 127.0.0.1:9050, katalog przekaznikow, obwod guard->middle->exit", "start|stop|restart (sudo, tylko czlowiek); status|bootstrap|catalog [refresh <url>]|circuit [new]|log|config|socks|selftest; upstream [<host> <port>|none] (sudo); check <host>|curl <url>|lib; agent: siec (status/circuit/catalog/curl)", "sudo tor start" },
    { "tordaemon", "<komenda>", "alias tor: daemon Tor (usluga, SOCKS5 lokalnie, katalog, obwod)", "start|stop|restart|status|catalog|circuit [new]|log|config|upstream; start/stop/upstream: sudo czlowieka", "tordaemon status" },
    { "dhclient", "", "klient DHCP: adres IP, maska, brama i DNS z serwera", "-help/--help/help", "dhclient" },
    { "udhcpc", "", "alias dhclient: klient DHCP", "-help/--help/help", "udhcpc" },
    { "netstat", "", "polaczenia TCP, statystyki RX/TX i firewall", "-help/--help/help", "netstat" },
    { "ss", "", "alias netstat: gniazda i statystyki sieci", "-help/--help/help", "ss" },
    { "firewall", "[status]", "firewall domyslny: INPUT DROP poza odpowiedziami, audyt polaczen", "status; -help/--help/help", "firewall" },
    { "iptables", "[status]", "alias firewall: reguly i liczniki pakietow", "status; -help/--help/help", "iptables" },
    { "testdisk", "", "odczyt partycji i systemow plikow z dysku ATA (tylko odczyt)", "-help/--help/help", "testdisk" },
    { "gparted", "", "partycje dysku ATA, GUI/tekstowo (tylko odczyt, bez formatowania)", "-help/--help/help", "gparted" },
    { "disks", "[list|status|select sda|sdb|ram0|part pN|properties|check [pN]|plan|op <operacja> [pN] [wartosc]|apply|undo [ostatnia|wszystko]]", "zarzadzanie dyskami GUI w stylu Acronis Disk Director: toolbar operacji, lista dyskow, pasek partycji, tabela, plan oczekujacy", "list|status; select sda|sdb|ram0; part pN; properties; check [pN] (MBR 0x55AA/zakresy/nakladanie/FS); plan; op create [MiB] [fs]|delete|format|resize|move|convert|split|merge|label|check [pN] [wartosc] (sudo, polskie aliasy utworz/usun/formatuj/rozmiar/przenies/konwertuj/podziel/polacz/etykieta/sprawdz); apply (sudo: sda symulacja live chroniony, sdb prawdziwe edycje MBR z weryfikacja, ram0 format JRK; move bez kopiowania danych, etykiety RAM, GPT tylko odczyt); undo [ostatnia|wszystko]; gui dropdown|choose|plus|minus|status; agent: uprawnienie dyski", "sudo disks op create 64" },
    { "dyski", "[list|select|part|properties|check|plan|op|apply|undo]", "alias disks: zarzadzanie dyskami GUI w stylu Acronis Disk Director", "jak disks: select/part/properties/check/plan; op create|delete|format|resize|move|convert|split|merge|label|check (sudo); apply (sudo, sda symulacja, sdb MBR, ram0 JRK); undo; gui plus/minus", "dyski" },
    { "ntp", "[status|sync]", "klient NTP: serwer domyslny ntp.zegar.umk.pl (UMK Torun); sync ustawia zegar UTC i pokazuje czas lokalny strefy", "status|sync (UDP/123 na stacku TCP/IP)", "ntp sync" },
    { "clock", "[gui|status|list|set <strefa>]", "ustawienia zegara GUI: strefa czasowa (domyslnie Europe/Warsaw), lista stref z DST, czas lokalny i UTC; ikona Zegar, klik daty w pasku", "gui|ustawienia; status; list; set <strefa> (sudo, tylko czlowiek); pasek/date/ntp sync w tej strefie", "clock gui" },
    { "timezone", "[status|list|set <strefa>]", "strefa czasowa zegara: domyslnie Europe/Warsaw (CET/CEST), reguly DST EU/US/AU/NZ", "status; list (biezace przesuniecia); set <strefa> (sudo, tylko czlowiek; zainstalowany: JRK, live: RAM)", "sudo timezone set Europe/Warsaw" },
    { "timedatectl", "[status|list-timezones|set-timezone <strefa>]", "alias clock/timezone w stylu systemd: status, lista stref, ustawianie strefy", "status; list-timezones; set-timezone <strefa> (sudo)", "timedatectl status" },
    { "zegar", "[gui|status|list|set <strefa>]", "alias clock: ustawienia zegara i strefy czasowej GUI", "gui; status; list; set <strefa> (sudo)", "zegar gui" },
    { "language", "[gui|status|list|set pl|en]", "jezyk systemu: polski (pl, domyslny) albo angielski (en); wybor w ustawieniach GUI i przy instalacji; te same uklady klawiatury dla obu jezykow", "gui|ustawienia; status; list; set pl|en (sudo, tylko czlowiek; zainstalowany: JRK, live: RAM; /etc/locale.conf)", "sudo language set en" },
    { "jezyk", "[gui|status|list|set pl|en]", "alias language: jezyk systemu polski/angielski w ustawieniach i instalatorze", "gui; status; list; set pl|en (sudo)", "jezyk status" },
    { "keyboard", "[gui|status|list|set <uklad>]", "uklad klawiatury: pl (programisty QWERTY), pl-qwertz (maszynistki), en-us, en-gb; te same rodzaje ukladu dla jezyka pl i en; pasek pokazuje [PL]/[EN-US], PS/2 mapuje wg ukladu", "gui|ustawienia; status; list; set pl|pl-qwertz|en-us|en-gb (sudo, tylko czlowiek, /etc/vconsole.conf)", "sudo keyboard set en-gb" },
    { "klawiatura", "[gui|status|list|set <uklad>]", "alias keyboard: uklad klawiatury pl/pl-qwertz/en-us/en-gb w ustawieniach i instalatorze", "gui; status; list; set <uklad> (sudo)", "klawiatura list" },
    { "ustawienia", "[gui|jezyk pl|en|keyboard <uklad>]", "ustawienia systemu GUI: jezyk polski/angielski i uklad klawiatury (te same uklady dla obu jezykow), ikona Ustawienia, klik [PL] w pasku", "gui; jezyk pl|en (sudo); keyboard <uklad> (sudo); status", "ustawienia gui" },
    { "settings", "[gui|language pl|en|keyboard <layout>]", "alias ustawienia: system settings GUI, language Polish/English and keyboard layout", "gui; language pl|en (sudo); keyboard <layout> (sudo); status", "settings gui" },
    { "taskbar", "[show|hide|auto on|auto off]", "pasek zadan samoukrywajacy; tylko uruchomione programy; po prawej: [Dzwiek], ikona lacza LAN/Wi-Fi/modem USB, [LAN], [PL] uklad klawiatury, data/czas lokalny strefy; klik ikony otwiera Siec, klik [PL] ustawienia, klik daty ustawienia zegara", "show|hide|auto on|auto off", "taskbar show" },
    { "pliki", "", "menedzer plikow GUI: drzewo folderow i /bin", "-help/--help/help", "pliki" },
    { "files", "", "alias pliki: menedzer plikow GUI", "-help/--help/help", "files" },
    { "snake", "[gui|auto [agent] [max]|test]", "gra Snake: WASD/strzalki, q wyjscie; snake gui: okno z wynikiem; snake auto: agent gra sam (BFS/zachlanny, stale bufory); agentos snake turniej: wszyscy agenci", "gui|auto [agent] [max]|test; -help/--help/help; czlowiek gra WASD, auto wymaga uprawnienia programy", "snake auto local 600" },
    { "szachy", "[gui|nowa|plansza|ruch <e2e4>|cofnij|vs <agent>|auto <a1> <a2> [max]|turniej|partia|nauka]", "szachy: pelna logika (roszada, bicie w przelocie, promocja, mat/pat/remisy), terminal i GUI, agenci graja miedzy soba i ucza sie (wagi TD); agentos chess/turniej/liga", "gui: okno na pulpicie (ikona Szachy); ruch e2e4 albo e4/Sf3/O-O; vs <agent> [czarne]; auto/turniej: agent-agent przez uprawnienia (wlaczony+odczyt, audyt); partia: PGN RAM/JRK; nauka: wagi agentow", "szachy auto local obserwator" },
    { "chess", "[gui|nowa|plansza|ruch <e2e4>|cofnij|vs <agent>|auto <a1> <a2> [max]|turniej|partia|nauka]", "alias szachy: szachy terminal+GUI, agent vs agent, samonauka wag", "jak szachy; agents learn status|raport|reset", "chess vs local" },
    { "terminal", "", "terminal Atom na pulpicie (armash)", "-help/--help/help", "terminal" },
    { "blkid", "", "wykrywanie systemow plikow po sygnaturach z sektorow dysku", "-help/--help/help", "blkid" },
    { "fs", "<komenda>", "systemy plikow: lista znanych i wykrywanie na dysku", "list|detect; -help/--help/help", "fs list" },
    { "mkfs.jrk", "", "tworzy system plikow JRK na ramdysku /dev/ram0 (sudo)", "-help/--help/help", "sudo mkfs.jrk" },
    { "fsck.jrk", "", "sprawdza spojnosc zamontowanego JRK", "-help/--help/help", "fsck.jrk" },
    { "mount", "/dev/ram0 /mnt/jrk", "montuje JRK w /mnt/jrk (sudo)", "-help/--help/help", "sudo mount /dev/ram0 /mnt/jrk" },
    { "umount", "", "odmontowuje JRK (sudo); dane zostaja w RAM do remount", "-help/--help/help", "sudo umount" },
    { "zapisz", "<plik> <tekst>", "zapisuje tekst do pliku JRK (szyfrowany ChaCha20)", "-help/--help/help", "zapisz /mnt/jrk/notatka.txt Czesc" },
    { "touch", "<plik>", "tworzy pusty plik JRK", "-help/--help/help", "touch /mnt/jrk/plik.txt" },
    { "mkdir", "<katalog>", "tworzy katalog JRK (jeden poziom)", "-help/--help/help", "mkdir /mnt/jrk/dokumenty" },
    { "rm", "<plik>", "usuwa plik JRK", "-help/--help/help", "rm /mnt/jrk/plik.txt" },
    { "brave", "[adres|zapytanie|home|tab|bookmark|history|download|settings|shields|rewards|vpn|engine|dom|links|click|button|console|js]", "przegladarka Brave GUI jak prawdziwa: karty, pasek adresu, Shields/Rewards/VPN/menu, pasek zakladek, strona domowa https://pl.xhamster.com, HTTP/HTTPS/Tor, silnik HTML/CSS/JavaScript w userspace ring 3 (ARM/ARM64: fallback kernela)", "home|homepage [adres]|reset; tab new [adres]|close [n]|list|<n>; back|forward|reload; bookmark add [adres]|list|open <n>|remove <n>; history [clear]; download [adres]|downloads [clear] (zapis na /mnt/jrk); settings; shields|rewards|vpn on|off|status (VPN = transport Tor, bez WireGuard; Rewards bez portfela BAT); private on|off; search <tekst>; search-engine brave|google|duckduckgo; zoom 50-200; bookmarks-bar on|off; default; find <tekst>; silnik: engine status|test, dom, links, click <n> (link), button <n> (onclick), console, js <kod>; brave://welcome|newtab|settings|bookmarks|history|downloads|rewards|shields|vpn|version|engine-test; file:///mnt/jrk/<plik.html>; adres bez schematu = domena albo wyszukiwanie; klik mysza kart/paska/ikon; agent: nawigacja siec, js/button/engine test kod", "brave brave://engine-test" },
    { "przegladarka", "[adres|home|tab|bookmark|history|download|settings|engine|dom|links|click|button|console|js]", "alias brave: przegladarka Brave GUI z silnikiem HTML/CSS/JavaScript, strona domowa https://pl.xhamster.com", "jak brave: home|homepage|tab|back|forward|reload|bookmark|history|download|settings|shields|rewards|vpn|private|search|zoom|engine|dom|links|click|button|console|js; -help/--help/help", "przegladarka brave://engine-test" },
    { "ps", "[-Z]", "lista zadan/procesow (model kooperacyjny, PID, stan); -Z konteksty SELinux procesow i agentow", "-Z: LABEL PID CMD; -help/--help/help", "ps -Z" },
    { "kill", "<pid|nazwa>", "konczy zadanie (sudo; kernel i shell chronione)", "-help/--help/help", "sudo kill snake" },
    { "taskmgr", "[select|focus|kill|start <pid|nazwa>]", "menedzer zadan GUI: przycisk [Kill proces], zakonczenie i przelaczanie procesow", "select: zaznacz proces; kill [POTWIERDZAM]: zakoncz (sudo, systemowe: potwierdzenie); focus|start", "sudo taskmgr kill snake" },
    { "busybox", "[--list|<aplet> [argumenty]]", "BusyBox: jeden program, wiele apletow (ls/cat/echo/cp/mv/rm/mkdir/ps/kill/grep/sed/awk/sh)", "--list: lista apletow; busybox <aplet> ...; -help/--help/help", "busybox --list" },
    { "uname", "[-a|-s|-r|-m]", "nazwa kernela ROBIN, wersja i architektura ArmaniOS", "-a: wszystko; -s: kernel; -r: wersja; -m: architektura", "uname -a" },
    { "devmgr", "[enable|disable <nazwa>|rescan|hardware|inf <plik.inf>|example-inf]", "menedzer urzadzen GUI: wykrywanie sprzetu, sterowniki newest-wins, wlacz/wylacz, instalacja .inf", "enable|disable|rescan|inf: sudo; example-inf tworzy /mnt/jrk/przyklad.inf; urzadzenia krytyczne chronione", "sudo devmgr inf przyklad.inf" },
    { "sound", "[status|test|volume 0-100|mute|unmute|gui]", "dzwiek: AC97/Intel HDA/virtio-sound/SB16 + PC speaker, glosnosc, test tonu, mikser GUI", "status|test|volume <0-100>|mute|unmute|gui; ikona w pasku przed ikona lacza i [LAN]", "sound gui" },
    { "alsamixer", "[0-100|mute|unmute|gui]", "mikser dzwieku: pasek glosnosci Master, GUI z ikony w pasku", "0-100: ustaw glosnosc; mute|unmute|gui", "alsamixer gui" },
    { "mikser", "", "mikser dzwieku GUI: glosnosc/wyciszenie, ikona w pasku przed ikona lacza i [LAN]", "-help/--help/help; sound volume 0-100|mute|unmute", "mikser" },
    { "dzwiek", "", "alias mikser: sterowanie dzwiekiem GUI", "-help/--help/help", "dzwiek" },
    { "aplay", "[test|-l]", "odtwarzanie testowe: ton 440 Hz AC97 DMA albo PC speaker; -l lista urzadzen", "test; -l", "aplay test" },
    { "speaker-test", "", "test tonu glosnika/karty dzwiekowej (jak aplay test)", "-help/--help/help", "speaker-test" },
    { "startup-sound", "[on|off|play|stop|status]", "dzwiek startowy: prywatny glos Armaniego przy boot przez AC97 (domyslnie wlaczony, asset private/ poza publicznym repo)", "on: wlacz i graj; off: wylacz i zatrzymaj; play: odtworz teraz; stop: zatrzymaj; status: stan i zasob; mute: sound mute", "startup-sound off" },
    { "shutdown-sound", "[on|off|play|stop|status]", "dzwiek zamykania: syntezowane pohukiwanie sowy (392+349 Hz) przed halt/shutdown/reboot przez AC97, domyslnie wlaczony", "on: wlacz i pohukaj; off: wylacz i zatrzymaj; play: pohukaj teraz; stop: zatrzymaj; status: stan i urzadzenie; mute: sound mute; bez AC97 (ARM/ARM64) uczciwie cisza", "shutdown-sound play" },
    { "hardware", "", "raport sprzetu legacy (~1996) i modern (NVMe/xHCI/Wi-Fi 6/7/BT5/Thunderbolt/TPM) oraz sterownikow", "-help/--help/help; ponowne wykrywanie: sudo devmgr rescan", "hardware" },
    { "sprzet", "", "alias hardware: wykryty sprzet i sterowniki", "-help/--help/help", "sprzet" },
    { "lshw", "", "alias hardware: wykryty sprzet i sterowniki", "-help/--help/help", "lshw" },
    { "urzadzenia", "", "alias devmgr: menedzer urzadzen GUI", "-help/--help/help", "urzadzenia" },
    { "menedzer-zadan", "", "alias taskmgr: menedzer zadan GUI", "-help/--help/help", "menedzer-zadan" },
    { "python", "[-c kod|plik.py]", "natywny Python (podzbior): REPL, -c, skrypty JRK, biblioteki math/os/sys/json/armanios", "-c <kod>; plik.py; bez argumentow: REPL", "python -c \"print(6*7)\"" },
    { "python3", "[-c kod|plik.py]", "alias python", "-c <kod>; plik.py", "python3 -c \"print(2+3)\"" },
    { "py", "[-c kod|plik.py]", "alias python", "-c <kod>; plik.py", "py" },
    { "window", "<komenda> [aplikacja]", "przyciski okien: zamknij, minimalizuj do paska, maksymalizuj, przywroc", "close|minimize|maximize|restore|list", "window minimize brave" },
    { "ssh", "<user@localhost> [komenda]", "klient SSH: sesja loopback, auth haslem/kluczem; hosty zewnetrzne: klient SSH po TCP nie wpiety", "-help/--help/help; tylko czlowiek", "ssh armani@localhost whoami" },
    { "sshd", "[status|start|stop]", "serwer SSH loopback, domyslnie wylaczony; start/stop: sudo", "status|start|stop", "sudo sshd start" },
    { "ssh-keygen", "", "generuje pare kluczy SSH w RAM (~/.ssh)", "-help/--help/help", "ssh-keygen" },
    { "ssh-copy-id", "<user@localhost>", "dopisuje klucz publiczny do authorized_keys konta", "-help/--help/help", "ssh-copy-id armani@localhost" },
    { "aircrack-ng", "<komenda>", "audyt wlasnej sieci Wi-Fi (obrona): skan interfejsow, analiza wlasnego pliku, checklista, sila wlasnego hasla", "scan|analyze|checklist|password <wlasne-haslo>; polecenia ofensywne odrzucane", "aircrack-ng scan" },
    { "ettercap", "<komenda>", "audyt wlasnej sieci (obrona), jak aircrack-ng; bez MITM na innych", "scan|analyze|checklist|password <wlasne-haslo>", "ettercap checklist" },
    { "wifite", "<komenda>", "audyt wlasnej sieci Wi-Fi (obrona); bez deauth/lamania cudzych hasel", "scan|analyze|checklist|password <wlasne-haslo>", "wifite scan" },
    { "mc", "[gui|cp|mv|rm|view ...]", "Midnight Commander: dwa panele /bin i /mnt/jrk, operacje na plikach JRK, GUI", "gui|cp <zrodlo> <cel>|mv|rm|view <plik>", "mc" },
    { "archiwum", "<komenda>", "menedzer archiwow JRKAR1 + tar/tar.gz/zip, GUI i terminal", "create|list|extract [plik]|gui", "archiwum create paczka.jrk" },
    { "tar", "<komenda>", "archiwa tar/tar.gz/zip + JRKAR1 (alias archiwum)", "create|list|extract [plik]|gui", "tar list paczka.tar.gz" },
    { "zip", "<komenda>", "archiwa zip/tar.gz (stored+deflate, alias archiwum)", "list|extract [plik.zip]", "zip list paczka.zip" },
    { "unzip", "<komenda>", "rozpakowanie zip/tar.gz do /mnt/jrk (alias archiwum)", "extract [plik.zip]", "unzip extract paczka.zip" },
    { "hashcat", "<komenda>", "audyt wlasnych hasel/hashy (obrona): sila hasla, typ hasha, benchmark", "audit <wlasne-haslo>|check <hash>|identify <hash>|benchmark", "hashcat audit Trudne-Haslo-2026!" },
    { "john", "<komenda>", "John the Ripper: audyt wlasnych hasel/hashy (obrona)", "audit <wlasne-haslo>|check <hash>|identify <hash>|benchmark", "john identify <hash>" },
    { "crypto", "<komenda>", "szyfrowanie systemu domyslnie (ChaCha20, JRK): status, lock, unlock, zmiana hasla", "status|lock|unlock <haslo>|passwd <nowe>; lock/unlock/passwd: sudo", "crypto status" },
    { "armash", "[-c komenda|plik.sh]", "domyslny shell ArmaniOS na wzor bash: zmienne, aliasy, historia, potoki |, przekierowania > >> <, skrypty .sh", "-c <komenda>; plik.sh; -help/--help/help", "armash -c \"echo $SHELL\"" },
    { "atom", "[plik]", "edytor/terminal GUI Atom: drzewo plikow, zakladki, Open Terminal Here, panel terminala", "-help/--help/help", "atom README.md" },
    { "nano", "[plik|gui]", "edytor tekstu w stylu GNU nano: numery linii, zapis JRK, pliki wirtualne tylko odczyt", "^O zapis; ^W szukaj; ^K usun linie; ^G pomoc; ^X wyjscie; -help/--help/help", "nano /mnt/jrk/notatka.txt" },
    { "msedit", "[plik|gui]", "edytor tekstu w stylu Microsoft Edit: menu File/Edit/Search, zapis JRK, pliki wirtualne tylko odczyt", "Ctrl+S zapis; Ctrl+F szukaj; Ctrl+K usun linie; Ctrl+Q wyjscie; -help/--help/help", "msedit /mnt/jrk/notatka.txt" },
    { "bluetoothctl", "[show|devices]", "Bluetooth: wykrywanie kontrolera PCI/USB, stan (brak sprzetu w QEMU uczciwie)", "show|devices; -help/--help/help", "bluetoothctl show" },
    { "iw", "[dev|list|scan|status|connect <ssid> [haslo]|disconnect|selftest]", "Wi-Fi/WLAN: parser beaconow 802.11 (SSID/kanal/RSN) + WPA2-PSK PMK; bez karty i sterownika MAC skan radiowy i asocjacja niedostepne (uczciwie)", "dev|list|scan|status; connect <ssid> [haslo]: wyprowadza PMK, bez asocjacji; disconnect; selftest: parser+PMK wektor 802.11i", "iw selftest" },
    { "input", "[status]", "klawiatura i mysz PS/2 na x86_64: stan i test", "status; -help/--help/help", "input status" },
    { "grep", "<wzorzec>", "filtruje linie wejscia potoku zawierajace wzorzec (armash)", "-help/--help/help", "ls /bin | grep armash" },
    { "wc", "", "liczy linie/slowa/znaki wejscia potoku (armash)", "-help/--help/help", "ls /bin | wc" },
    { "head", "", "pierwsze linie wejscia potoku (armash)", "-help/--help/help", "ls /bin | head" },
    { "tail", "", "ostatnie linie wejscia potoku (armash)", "-help/--help/help", "ls /bin | tail" },
    { "alias", "[nazwa=komenda]", "aliasy armash: lista albo ustawienie aliasu", "-help/--help/help", "alias ll=ls" },
    { "unalias", "<nazwa>", "usuwa alias armash", "-help/--help/help", "unalias ll" },
    { "history", "", "historia komend armash (RAM)", "-help/--help/help", "history" },
    { "env", "", "zmienne srodowiskowe armash", "-help/--help/help", "env" },
    { "printenv", "", "alias env: zmienne srodowiskowe", "-help/--help/help", "printenv" },
    { "source", "<plik.sh>", "wykonuje skrypt armash .sh w biezacej sesji", "-help/--help/help", "source hello.sh" },
    { "exit", "", "konczy sesje armash/SSH albo wraca z konta su", "-help/--help/help", "exit" },
    { "installer", "<komenda>", "instalator graficzny w live: jezyk/klawiatura, dysk, partycje ESP/HOOD/JRK, konto+haslo i konfiguracja (ustawienia/agenci) zapisywane na JRK - trwalosc po reboot", "lang pl|en|keyboard pl|pl-qwertz|en-us|en-gb|disk|user|password|hardware|summary|run INSTALUJ|exe <plik.exe> INSTALUJ; run/exe: sudo + potwierdzenie", "installer" },
    { "instalator", "<komenda>", "alias installer: instalator graficzny w live", "lang|disk|user|password|summary|run INSTALUJ", "instalator" },
    { "zainstaluj", "", "alias installer: instalator graficzny w live", "-help/--help/help", "zainstaluj" },
    { "halt", "", "zatrzymuje CPU; przedtem glos sowy (shutdown-sound) (sudo/root; agent tylko z uprawnieniem power)", "-help/--help/help", "sudo halt" },
    { "shutdown", "", "zamyka system jak halt; przedtem glos sowy (shutdown-sound) (sudo/root; agent tylko z uprawnieniem power)", "-help/--help/help", "sudo shutdown" },
    { "reboot", "", "resetuje maszyne; przedtem glos sowy (shutdown-sound) (sudo/root; agent tylko z uprawnieniem power)", "-help/--help/help", "sudo reboot" },
    { "man", "[program]", "strony manuala programow ArmaniOS z /usr/share/man/man1", "bez argumentu: lista stron; man <program>: pelna strona; -help/--help/help", "man brave" },
    { "logo", "", "ekran ladowania z logo ArmaniOS i paskiem postepu", "-help/--help/help", "logo" },
    { "menu", "", "menu aplikacji spod logo na pasku (zamiast START)", "-help/--help/help", "menu" },
    { "start", "", "alias menu: menu aplikacji spod logo", "-help/--help/help", "start" },
    { "programy", "", "GUI listy programow getit i python-pip", "-help/--help/help", "programy" },
    { "sklep", "", "GUI sklepu programow getit i python-pip", "-help/--help/help", "sklep" },
    { "store", "", "alias sklep: GUI sklepu programow", "-help/--help/help", "store" },
    { "pip", "<komenda>", "python-pip: pakiety Pythona w RAM (lista/instalacja)", "list|install <pakiet>|help", "pip list" },
    { "python-pip", "<komenda>", "alias pip: pakiety Pythona w RAM", "list|install <pakiet>|help", "python-pip list" },
    { "diskdirector", "<komenda>", "zarzadzanie dyskami GUI w stylu Acronis Disk Director (alias disks)", "select/part/properties/check/plan; op create|delete|format|resize|move|convert|split|merge|label|check [pN] [wartosc] i apply: sudo (sda symulacja, sdb edycje MBR, ram0 JRK); undo [ostatnia|wszystko]; gui dropdown/plus/minus", "diskdirector" },
    { "acronis", "<komenda>", "alias disks/diskdirector: zarzadzanie dyskami GUI", "jak disks: op/apply sudo, check/plan/properties odczyt, undo planu, gui plus/minus", "acronis" },
    { "gemini", "[gui|login <email>|login-google <email>|register <email>|logout|status|chat <tekst>]", "Google Gemini GUI: czat, logowanie na istniejace konto / przez Google / nowe konto (sesja lokalna RAM, bez sieci)", "gui; login/login-google/register <email> (hasla nie przyjmuje); logout; status; chat <tekst>", "gemini login-google armani@example.com" },
    { "grok", "[gui|login <email>|login-google <email>|register <email>|logout|status|chat <tekst>]", "Grok GUI: czat, logowanie na istniejace konto / przez Google / nowe konto (sesja lokalna RAM, bez sieci)", "gui; login/login-google/register <email>; logout; status; chat <tekst>", "grok gui" },
    { "Muse", "[gui|login <email>|login-google <email>|register <email>|logout|status|chat <tekst>]", "Muse GUI: czat, logowanie na istniejace konto / przez Google / nowe konto (sesja lokalna RAM, bez sieci)", "gui; login/login-google/register <email>; logout; status; chat <tekst>", "Muse login armani@example.com" },
    { "chatgpt", "[gui|login <email>|login-google <email>|register <email>|logout|status|chat <tekst>]", "ChatGPT GUI: czat, logowanie na istniejace konto / przez Google / nowe konto (sesja lokalna RAM, bez sieci)", "gui; login/login-google/register <email>; logout; status; chat <tekst>", "chatgpt chat czesc" },
    { "pendrive", "[list|status|mount|umount|install INSTALUJ]", "pendrive USB mass-storage: wykrywanie, montowanie /mnt/usb, instalacja systemu na pendrive", "list/status; mount/umount; install INSTALUJ (sudo, kasuje caly pendrive); installer pendrive", "sudo pendrive install INSTALUJ" },
    { "protonmail", "[gui|login <email>|logout|status|folders|list|folder <nazwa>|read <nr>|compose <adres> <temat> :: <tresc>|send|delete <nr>|search <tekst>]", "Proton Mail GUI: skrzynka i foldery, lista wiadomosci, czytanie, pisanie/szkice, logowanie lokalnej sesji RAM (hasla niezapisywane, E2E nieaktywne, nic nie wysylane do Proton)", "gui; login <email>; logout; status; folders; list; folder odebrane|wyslane|szkice|kosz; read <nr>; compose/send <adres> <temat> :: <tresc>; delete <nr>; search <tekst>", "protonmail login armani@proton.me" },
    { "proton", "[gui|login <email>|logout|status|list|read <nr>|compose|send|delete <nr>|search <tekst>]", "alias protonmail: Proton Mail GUI (skrzynka lokalna RAM, sesja lokalna, E2E nieaktywne)", "jak protonmail: gui/login/logout/status/list/read/compose/send/delete/search", "proton list" },
    { "gimp", "[gui|demo|new [w h]|color <kolor>|brush <n>|fill [kolor]|line|rect|circle|layer|filter|undo|open|save]", "GIMP GUI: edytor grafiki, plotno RAM 64x48, warstwy, narzedzia, filtry, eksport PPM/BMP na JRK, odczyt PPM (bez XCF)", "gui; demo; new [w h]; color <nazwa|rrggbb>; brush <1-8>; fill [kolor]; pixel x y; line x1 y1 x2 y2; rect x y w h [fill]; circle cx cy r [fill]; layer 0|1|merge; filter invert|gray|blur; undo; open <plik.ppm>; save <plik.ppm|.bmp>; info", "gimp demo" },
    { "vlc", "[gui|sample|open <plik>|play|pause|stop|next|prev|seek|volume|rate|subtitles|playlist|status|codecs]", "VLC GUI: odtwarzacz wideo, playlista 32, wszystkie kodeki wideo z rejestru (29), rozpoznawanie kontenera, napisy i sciezki, tempo (dekoderow wideo brak - codecs list wideo)", "gui; sample; open/add <plik JRK>; play [nr]; pause; stop; next; prev; seek <s|+s|-s>; volume <0-100>; rate <50|100|150|200>; subtitles <n|off>; audio-track <n>; playlist list|add <plik>|remove <nr>|clear|shuffle on|off|repeat off|one|all|save [plik.m3u]|load [plik.m3u]; status; codecs [kodek]", "vlc sample" },
    { "gom", "[gui|sample|open <plik>|play|pause|stop|next|prev|seek|volume|rate|eq|playlist|status|codecs]", "GOM Audio GUI: odtwarzacz audio, playlista 32, wszystkie kodeki audio z rejestru (35), equalizer, rozpoznawanie kodeka (dekoderow audio brak - codecs list audio)", "gui; sample; open/add <plik JRK>; play [nr]; pause; stop; next; prev; seek <s|+s|-s>; volume <0-100>; rate <50|100|150|200>; eq flat|rock|pop|jazz|klasyczna|bas|wokal; playlist list|add <plik>|remove <nr>|clear|shuffle on|off|repeat off|one|all|save [plik.m3u]|load [plik.m3u]; status; codecs [kodek]", "gom sample" },
    { "gom-audio", "[gui|sample|play|pause|eq|status]", "alias gom: GOM Audio, odtwarzacz audio GUI z equalizerem", "jak gom: gui/sample/open/play/pause/stop/next/prev/seek/volume/rate/eq/playlist list/add/remove/clear/shuffle/repeat/save/load/status/codecs", "gom-audio play" },
    { "gomaudio", "[gui|sample|play|pause|eq|status]", "alias gom: GOM Audio, odtwarzacz audio GUI z equalizerem", "jak gom: gui/sample/open/play/pause/stop/next/prev/seek/volume/rate/eq/playlist list/add/remove/clear/shuffle/repeat/save/load/status/codecs", "gomaudio status" },
    { "codecs", "[list [wideo|audio|obraz]|show <kodek>|detect <plik>|probe <plik>|test]", "rejestr 75 kodekow (29 wideo, 35 audio, 11 obraz) ze statusem; parsery MP3 i H.264 - dekoderow probek/pikseli BRAK (uczciwie)", "list [wideo|audio|obraz]; show <kodek>; detect <plik JRK>; probe <plik JRK>: szczegoly MP3/H.264; test: parsery na syntetycznych strumieniach", "codecs probe plik.mp3" },
    { "kodeki", "[list|show <kodek>|detect <plik>|probe <plik>|test]", "alias codecs: rejestr kodekow, parsery MP3/H.264 (dekoderow brak)", "jak codecs: list/show/detect/probe/test", "kodeki probe film.h264" },
    { "hello", "", "pakiet getit: powitanie z nazwa architektury", "-help/--help/help", "hello" },
    { "calc", "<a> <op> <b>", "pakiet getit: kalkulator liczb calkowitych (+ - * / %)", "-help/--help/help", "calc 6 * 7" },
    { "czas", "", "pakiet getit: licznik komend sesji", "-help/--help/help", "czas" },
    { "notatka", "[tekst]", "pakiet getit notatnik: notatka w RAM", "notatka <tekst> zapisuje; sama notatka pokazuje", "notatka kupic mleko" },
    { "los", "[max]", "pakiet getit: losowanie liczby", "-help/--help/help", "los 100" },
    { "kali-themes", "", "pakiet getit z repo Kali: motywy (indeks pobiera apt update, zawartosci .deb nie pobiera)", "-help/--help/help", "kali-themes" },
    { "kali-wallpapers", "", "pakiet getit z repo Kali: tapety (indeks pobiera apt update, zawartosci .deb nie pobiera)", "-help/--help/help", "kali-wallpapers" },
    { "kali-menu", "", "pakiet getit z repo Kali: menu aplikacji (indeks pobiera apt update, zawartosci .deb nie pobiera)", "-help/--help/help", "kali-menu" },
    { "libs", "[list|show <nazwa>|test [nazwa|all]|add <nazwa> <wersja> <opis>|remove <nazwa>]", "biblioteki systemowe i dodane przez agentow: libc/libm/libcrypto/libz/libjson/libxml/libsqlite/libpng/libjpeg/libnet/libssl/libusb/libaudio/libgui/libagent", "list; show <nazwa>; test; add/remove: nowa biblioteka do rejestru + zrodlo na JRK (agent: uprawnienie biblioteki, lockdown blokuje, audyt); Python: hashlib/base64/sqlite3/urllib/socket/ssl/xml/image", "libs add libprzyklad 1.0 przykladowa biblioteka" },
    { "kod", "[status|list|show <plik>|write <plik> <tekst>|append <plik> <tekst>|fix <plik> <stary> <nowy>]", "edytowanie i poprawianie kodu na JRK bez edytora interaktywnego", "show/pokaz; write/edytuj; append/dopisz; fix/popraw zamienia pierwsze wystapienie; agent: uprawnienie kod, lockdown blokuje, audyt", "kod fix /mnt/jrk/main.c blad poprawka" },
    { "code", "[status|list|show|write|append|fix ...]", "alias kod: edytowanie i poprawianie kodu na JRK", "jak kod; agent: uprawnienie kod, lockdown blokuje, audyt", "code show /mnt/jrk/main.c" },
    { "sha256sum", "[-s tekst|<plik JRK>]", "SHA-256 pliku JRK albo tekstu (-s) z libcrypto", "-s <tekst>: hash tekstu; bez -s: plik /mnt/jrk/<plik>", "sha256sum -s abc" },
    { "md5sum", "[-s tekst|<plik JRK>]", "MD5 pliku JRK albo tekstu (-s) z libcrypto (tylko identyfikacja)", "-s <tekst>: hash tekstu; bez -s: plik /mnt/jrk/<plik>", "md5sum -s abc" },
    { "vt", "[file <plik>|hash <hash>|report|sample|apikey|upload <plik> POTWIERDZAM|status]", "VirusTotal CLI: analiza lokalna offline probki (SHA-256/MD5/typ/entropia/heurystyka), bez wysylki bez zgody czlowieka", "file <plik JRK>; hash <md5|sha1|sha256>; report; sample: probka testowa; apikey/upload: tylko czlowiek; agent: uprawnienie security", "vt sample" },
    { "rufus", "[gui|status|image <plik>|device /dev/sdb|scheme mbr|gpt|firmware bios|uefi|bios+uefi|mode dd|iso|fs fat32|ntfs|exfat|label <nazwa>|cluster <B>|quick on|off|badblocks on|off|verify|write ZAPISZ]", "Rufus GUI: bootowalny nosnik USB - wybor obrazu ISO/img, pendrive, schemat MBR/GPT, BIOS/UEFI, zapis z weryfikacja CRC32 (kasuje caly pendrive)", "gui; status; image armanios-live.iso|plik JRK; sample; device /dev/sdb; scheme mbr|gpt (GPT tylko UEFI); firmware bios|uefi|bios+uefi; mode dd|iso; fs fat32|ntfs|exfat; label <nazwa>; cluster 512..32768; quick/badblocks on|off; verify; write ZAPISZ (sudo, tylko czlowiek)", "sudo rufus write ZAPISZ" },
    { "armanirufus", "[gui|status|image <plik>|scheme mbr|gpt|firmware bios|uefi|write ZAPISZ]", "alias rufus: ArmaniRufus, bootowalny nosnik USB GUI", "jak rufus: gui/status/image/device/scheme/firmware/mode/fs/label/cluster/verify/write ZAPISZ (sudo)", "armanirufus gui" },
    { "cython", "[plik.c [-o plik.py]|sample|test|status]", "Cython: tlumaczenie C na Python (alias c2py): podzbior C (funkcje, deklaracje/tablice, if/else, for->range, while, switch/case, printf->print f-string, puts, operatory logiczne) na kod Pythona", "plik.c z JRK na ekran; -o plik.py zapisuje wynik na JRK (agent: uprawnienie kod); sample: wbudowany przyklad; test: autotest; alias c2py = te same komendy; struct/enum/typedef/wskazniki = komentarz TODO; wynik standardowy Python/CPython (natywny python bez f-stringow)", "cython przyklad.c -o przyklad.py" },
    { "c2py", "[plik.c [-o plik.py]|sample|test|status]", "alias cython: Cython, tlumaczenie C na Python", "jak cython: plik.c z JRK na ekran; -o plik.py zapisuje wynik na JRK (agent: uprawnienie kod); sample/test/status", "c2py przyklad.c -o przyklad.py" },
    { "usermode", "[status|memory|test|run [plik.elf]|fault]", "userspace x86_64: mapa pamieci E820/UEFI/Multiboot, alokator stron 4 KiB, IDT wyjatkow 0-31, ring 3 (GDT/TSS), syscall int 0x80 read/write/exit, loader statycznych ELF64 ET_EXEC z osobna przestrzenia adresowa", "status: ring 3/SMEP/SMAP; memory: regiony mapy; test: probe ELF write/exit=42 + UD2 (proces konczy sie, kernel dziala); run [plik.elf]: ELF z JRK albo wbudowany probe; fault: ELF z UD2; read=0/write=1 kanal I/O procesu (runtime przegladarki); agent: run/test/fault wymaga uprawnienia kod; jeden proces naraz, bez schedulera/PIE/dynamic linking", "usermode test" },
    { "elf", "[status|memory|test|run [plik.elf]|fault]", "alias usermode: loader ELF64 i ring 3 (x86_64)", "jak usermode: status/memory/test/run/fault", "elf test" },
    { "browser", "[status|test|render <plik.html>|dom|links|buttons|console]", "silnik przegladarki HTML/CSS/JavaScript: runtime userspace ring 3 na x86_64 (statyczny ELF64, syscall read/write), fallback kernela na ARM/ARM64; DOM, kaskada CSS, JS z mutacjami DOM", "status: tryb i statystyki dokumentu; test: strona testowa (DOM/CSS/JS/console/linki/przyciski/onclick); render /mnt/jrk/<plik.html>: render pliku JRK; dom|links|buttons|console: biezacy dokument Brave; agent: test/render wymaga uprawnienia kod", "browser test" },
    { "silnik", "[status|test|render <plik.html>|dom|links|buttons|console]", "alias browser: silnik HTML/CSS/JavaScript przegladarki Brave (ring 3 / fallback kernela)", "jak browser: status|test|render|dom|links|buttons|console; -help/--help/help", "silnik status" },
    { "appclass", "[list|kernel|userspace|hybryda|show <app>|run <app> [args]|deps <app>|full [app]|ensure <app|all> [online]|verify|test]", "klasyfikacja aplikacji kernel/userspace/hybryda: aplikacje, gry, edytory, multimedia, klienci i runtime jezykow w userspace ring 3 (jak przegladarka), sprzet/sterowniki/FS/stack/bezpieczenstwo w kernelu, GUI z operacjami uprzywilejowanymi jako hybryda; klasyfikacja tez podczas instalacji getit/.deb/.exe/pip i instalatora systemu, manifest /mnt/jrk/appclass.txt", "list: caly rejestr; kernel|userspace|hybryda: filtr; show <app>: klasa i powod; run <app>: logika aplikacji w procesie ring 3 (fallback ARM/ARM64); deps: biblioteki i pakiety wymagane; full: audyt pelnej funkcjonalnosci wszystkich sklasyfikowanych programow (/bin, -help/man, biblioteki, pakiety); ensure: dociaga brakujace pakiety getit/pip, online najpierw pobiera indeksy getit update; verify: audyt + runtime; test: selftest; install-class <zrodlo> <nazwa> [opis]: klasyfikacja reczna; agent run/test wymaga uprawnienia kod", "appclass run snake 7" },
    { "klasyfikacja", "[list|show <app>|run <app>|deps <app>|full|ensure <app|all> [online]|verify|test]", "alias appclass: klasyfikacja aplikacji kernel/userspace/hybryda, pelna funkcjonalnosc i zaleznosci programow", "jak appclass: list|kernel|userspace|hybryda|show|run|deps|full|ensure|verify|test", "klasyfikacja list" },
    { "languages", "[list|status|test|sample <jezyk>]", "jezyki programowania userspace: Rust, Kotlin, Ruby, JavaScript, Java, Node.js i HTML; podzbiory ArmaniOS wykonywane silnikiem Brave w ring 3, HTML renderowany w Brave, skladnia w atom/nano/msedit, pakiety getit/pip", "list/status: jezyki i tryb runtime; test: przyklady wszystkich jezykow; sample rust|kotlin|ruby|javascript|java|node|html; agent test/sample wymaga uprawnienia kod; uczciwie bez pelnego rustc/JVM/CRuby/V8 i pobierania crate/gem/npm", "languages test" },
    { "jezyki", "[list|test|sample <jezyk>]", "alias languages: Rust, Kotlin, Ruby, JavaScript, Java, Node.js i HTML w userspace", "jak languages: list|status|test|sample", "jezyki list" },
    { "crosslib", "[list|langs|show <fn>|call <fn> [arg...]|bindings <jezyk>|test]", "biblioteki cross-jezykowe: jedno ABI (sha256/md5/sha1/base64/crc32/json/xml/kv/sqrt/random/version/upper) dla C, Python, Rust, Kotlin, Ruby, JavaScript, Java, Node.js i HTML, ten sam wynik w kazdym jezyku", "list: funkcje ABI i biblioteki zrodlowe; langs: skladnia wywolan; show <fn>; call <fn> [arg...]: wywolanie ABI; bindings c|python|rust|kotlin|ruby|javascript|java|node|html: przyklad wiazania; test: selftest ABI i mostu FFI; w kodzie jezyka: armanios::sha256(\"abc\") Rust, ArmaniOS.sha256(\"abc\") Kotlin/Ruby/Java, armanios.sha256(\"abc\") JS/Python, {{crosslib:sha256:abc}} HTML; agent call/test wymaga uprawnienia kod", "crosslib call sha256 abc" },
    { "xlib", "[list|langs|show <fn>|call <fn>|bindings <jezyk>|test]", "alias crosslib: biblioteki cross-jezykowe, jedno ABI dla wszystkich jezykow", "jak crosslib: list|langs|show|call|bindings|test", "xlib list" },
    { "gcloud", "[version|info|config|auth|projects|compute|storage|iam|services|components|test]", "Google Cloud CLI: zarzadzanie Google Cloud (config, auth tokenem, projekty, Compute, Storage, IAM, uslugi)", "version|info|status; config list|set project|account|compute/region|compute/zone <wartosc>|get-value|unset (JRK /mnt/jrk/gcloud.cfg); auth list|login|set-access-token <token>|print-access-token|revoke (token tylko RAM, maskowany); projects list|describe [id]; compute instances list; compute ssh-keys list|status|upload [agent|all] oraz compute os-login ssh-keys add [agent|all] (alias ssh-keys upload): laduje klucze PUBLICZNE SSH Ed25519 agentow do Google Cloud OS Login API (importSshPublicKey, konto z config account, projekt z config project, token Bearer; klucze prywatne nigdy nie wychodza z ArmaniOS, stan wysylki na JRK gcloud-ssh.cfg; agent upload wymaga uprawnienia security); storage ls|buckets list; iam service-accounts list; services list; components list; test; wywolania API przez HTTPS z Bearer tokenem; pakiet getit google-cloud-cli; agent auth/config set wymaga uprawnienia security", "gcloud config set project moj-projekt" },
    { "repo", "[init -u <url.xml> [-b galaz]|sync [projekt]|list|status|manifest|forall|sample|test|version]", "git-repo (narzedzie repo Google): zarzadzanie wieloma repozytoriami git manifestem XML jak w Androidzie", "init -u <url-manifestu.xml> [-b galaz] [-m plik.xml]: konfiguracja w /mnt/jrk/.repo/config; sync [projekt] [-jN]: pobiera manifest.xml (HTTP/HTTPS), parsuje remote/default/project, zapisuje .repo/projects.txt i markery projektow; list|forall: projekty z adresami remote i revision; status: konfiguracja i projekty; manifest: pokazuje manifest, manifest import <plik.xml>: import z JRK; sample: przykladowy manifest offline; test: selftest parsera; pakiet getit git-repo; agent init/sync wymaga uprawnienia kod; uczciwie bez protokolu git clone - sync przygotowuje strukture .repo, nie klonuje zawartosci", "repo init -u https://example.com/default.xml -b main" },
    { "git-repo", "[init|sync|list|status|manifest|sample|test|version]", "alias repo: git-repo, manifest XML wielu repozytoriow git", "jak repo: init -u <url.xml>|sync|list|status|manifest|forall|sample|test|version; pomoc: repo -help", "git-repo sample" },
    { "git", "[init|status|add <plik>|commit -m <tekst>|log|branch [nazwa]|checkout [-b] <galaz>|config [user.name <x>|user.email <x>|list]|remote [-v|add origin <url>]|show|diff|test|version]", "git: lokalne repozytorium na JRK z lancuchem commitow SHA-256", "init: /mnt/jrk/.git (HEAD/config/index/log/branches); add <plik>: indeks; commit -m <tekst>: hash SHA-256 rodzica+wiadomosci+indeksu; log/branch/checkout/show/diff: historia i galezie; config user.name/user.email, remote add origin <url> (tylko config); pakiet getit git, biblioteka libgit; agent: odczyt status/log, zapisy wymagaja uprawnienia git; uczciwie bez clone/fetch/push/merge - wiele repozytoriow: repo sync", "git init" },
    { "gsutil", "[ls|version]", "Google Cloud Storage CLI (czesc Google Cloud CLI): lista bucketow projektu", "ls: buckety projektu z config gcloud (API Storage, token); version; pomoc: gcloud -help", "gsutil ls" },
    { "bq", "[ls|version]", "BigQuery CLI (czesc Google Cloud CLI): lista datasetow projektu", "ls: datasety BigQuery projektu z config gcloud (API, token); version; pomoc: gcloud -help", "bq ls" },
    { "rustc", "[--version|status|sample|test|-e <kod>|<plik.rs> [-o wynik]]", "Rust userspace: podzbior fn main/let/println! wykonywany runtime ring 3, pliki .rs z JRK, skladnia w edytorach", "--version/status/sample/test; -e <kod>; <plik.rs>: kompilacja podzbioru i uruchomienie; agent wymaga uprawnienia kod", "rustc sample" },
    { "cargo", "[--version|status|sample|run|build|test|new <nazwa>]", "Cargo/Rust userspace: projekt Cargo.toml + src/main.rs, run/build/test podzbioru ArmaniOS", "--version/status/sample/run/build/test/new; agent wymaga uprawnienia kod", "cargo run" },
    { "kotlin", "[--version|status|sample|test|-e <kod>|<plik.kt|.kts>]", "Kotlin userspace: podzbior fun main/val/var/println runtime ring 3, pliki .kt/.kts z JRK", "--version/status/sample/test; -e <kod>; plik z JRK; agent wymaga uprawnienia kod", "kotlin sample" },
    { "kotlinc", "[--version|status|sample|<plik.kt>]", "kompilator Kotlin userspace (podzbior ArmaniOS, bez pelnej JVM)", "jak kotlin: --version/status/sample/test/plik", "kotlinc sample" },
    { "ruby", "[--version|status|sample|test|-e <kod>|<plik.rb>]", "Ruby userspace: podzbior puts/zmienne/if/while/interpolacja runtime ring 3, pliki .rb z JRK", "--version/status/sample/test; -e <kod>; plik z JRK; agent wymaga uprawnienia kod", "ruby sample" },
    { "javascript", "[--version|status|sample|test|-e <kod>|<plik.js>]", "JavaScript userspace: silnik Brave HTML/CSS/JS w ring 3, console.log, pliki .js z JRK", "--version/status/sample/test; -e <kod>; plik z JRK; agent wymaga uprawnienia kod", "javascript sample" },
    { "js", "[--version|status|sample|test|-e <kod>|<plik.js>]", "alias javascript: JavaScript userspace silnika Brave ring 3", "jak javascript", "js sample" },
    { "node", "[--version|status|sample|test|-e <kod>|<plik.js>]", "Node.js userspace: podzbior console/process.argv/require stub na silniku JS Brave ring 3, pliki .js/.mjs/.cjs", "--version/status/sample/test; -e <kod>; plik z JRK; bez npm/pobierania modulow; agent wymaga uprawnienia kod", "node sample" },
    { "nodejs", "[--version|status|sample|test|-e <kod>|<plik.js>]", "alias node: Node.js userspace", "jak node", "nodejs sample" },
    { "java", "[--version|status|sample|test|-e <kod>|<plik.java>]", "Java userspace: podzbior class/main/System.out.println runtime ring 3, pliki .java z JRK, bez pelnej JVM", "--version/status/sample/test; -e <kod>; plik z JRK; agent wymaga uprawnienia kod", "java sample" },
    { "javac", "[--version|status|sample|<plik.java>]", "kompilator Java userspace (podzbior ArmaniOS, bez bajtkodu JVM)", "jak java: --version/status/sample/test/plik", "javac sample" },
    { "html", "[status|sample|test|render|open|validate <plik.html>|create <plik.html>]", "HTML userspace: render HTML/CSS/JavaScript w Brave/silniku ring 3, pliki .html z JRK, skladnia w edytorach, brave file:///mnt/jrk/<plik.html>", "status/sample/test; render|open|validate <plik.html>; create <plik.html>: przyklad na JRK; agent test/render wymaga uprawnienia kod", "html sample" },
    { "users", "", "konta ArmaniOS: czlowiek root/armani oraz agenci agent-<nazwa> uid 2000+ typ agent (nie czlowiek, bez hasla/sudo), su/sudo/passwd/useradd/userdel", "-help/--help/help; konta: id (typ=czlowiek/agent), whoami, sudo -l, agents user list; prefiks agent- zarezerwowany dla agentow", "id" },
    { "claude", "[gui|login <email>|status|chat <tekst>]", "alias Muse: Claude GUI, klient AI userspace (sesja lokalna RAM)", "jak Muse: gui/login/status/chat", "Muse status" },
    { "virustotal-cli", "[file <plik>|hash <hash>|report|sample|apikey|upload <plik> POTWIERDZAM|status]", "alias vt: VirusTotal CLI, analiza lokalna offline probek", "jak vt; agent: uprawnienie security, klucz/upload tylko czlowiek", "virustotal-cli file probka-test.txt" },
};
#define NHELP (int)(sizeof(help_registry) / sizeof(help_registry[0]))

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }

static const struct help_entry *find_entry(const char *name) {
    /* pelna sciezka tez dziala: /bin/brave, /usr/bin/calc */
    if (starts(name, "/bin/")) name += 5;
    else if (starts(name, "/usr/bin/")) name += 9;
    for (int i = 0; i < NHELP; i++)
        if (streq(help_registry[i].name, name)) return &help_registry[i];
    return 0;
}

int help_is_program(const char *name) { return find_entry(name) != 0; }
int help_count(void) { return NHELP; }
int help_each(void (*cb)(const char *name)) {
    for (int i = 0; i < NHELP; i++) cb(help_registry[i].name);
    return NHELP;
}

/* Krotka pomoc: <program> -help / --help / help. */
int help_print_short(const char *name) {
    const struct help_entry *e = find_entry(name);
    if (!e) return 0;
    kputs(e->name);
    if (e->synopsis[0]) { kputs(" "); kputs(e->synopsis); }
    kputs(" - "); kputs(e->desc); kputs("\n");
    kputs("uzycie: "); kputs(e->name);
    if (e->synopsis[0]) { kputs(" "); kputs(e->synopsis); }
    kputs("\n");
    kputs("opcje: "); kputs(e->options); kputs("\n");
    kputs("przyklad: "); kputs(e->example); kputs("\n");
    kputs("pelna pomoc: man "); kputs(e->name); kputs("\n");
    return 1;
}

/* Pelna strona manuala: man <program> i cat /usr/share/man/man1/<program>.1 */
int help_print_man(const char *name) {
    const struct help_entry *e = find_entry(name);
    if (!e) return 0;
    kputs(e->name); kputs("(1)  ArmaniOS " KERNEL_VERSION
          "  Podrecznik uzytkownika  "); kputs(e->name); kputs("(1)\n\n");
    kputs("NAZWA\n    "); kputs(e->name); kputs(" - ");
    kputs(e->desc); kputs("\n\n");
    kputs("SKLADNIA\n    "); kputs(e->name);
    if (e->synopsis[0]) { kputs(" "); kputs(e->synopsis); }
    kputs("\n    "); kputs(e->name);
    kputs(" -help | --help | help\n\n");
    kputs("OPIS\n    "); kputs(e->desc); kputs(".\n");
    kputs("    Program wbudowany w kernel ArmaniOS (rejestr /bin, "
          "pakiety getit w /usr/bin),\n");
    kputs("    stan w RAM znika po reboot (wersja live).\n\n");
    kputs("OPCJE\n    "); kputs(e->options); kputs("\n");
    kputs("    -help, --help, help\n");
    kputs("        krotka pomoc programu (opis, skladnia, opcje, "
          "przyklad).\n\n");
    kputs("PRZYKLADY\n    "); kputs(e->example); kputs("\n\n");
    kputs("ZOBACZ TAKZE\n    man, help, getit(1), armash(1)\n");
    kputs("    Strona: /usr/share/man/man1/"); kputs(e->name);
    kputs(".1\n");
    return 1;
}

static void print_man_list(void) {
    kputs("strony man ArmaniOS (/usr/share/man/man1), "
          "uzycie: man <program>\n");
    int col = 0;
    for (int i = 0; i < NHELP; i++) {
        kputs(help_registry[i].name);
        int pad = 16 - slen(help_registry[i].name);
        if (pad < 1) pad = 1;
        for (int p = 0; p < pad; p++) kputs(" ");
        if (++col == 4) { kputs("\n"); col = 0; }
    }
    if (col) kputs("\n");
}

/* Czy linia to prosba o pomoc: "<program> -help|--help|help",
   "help <program>", "man [program]". Zwraca 1 = obsluzone.
   Wolane przed bramka uprawnien: pomoc jest zawsze dostepna,
   takze dla komend admin i agentow z uprawnieniem odczyt. */
int help_handle(const char *line) {
    /* man [program] */
    if (streq(line, "man")) { print_man_list(); return 1; }
    if (starts(line, "man ")) {
        const char *arg = line + 4;
        while (*arg == ' ') arg++;
        if (streq(arg, "-help") || streq(arg, "--help") ||
            streq(arg, "help"))
            return help_print_short("man");
        if (!help_print_man(arg)) {
            kputs("man: brak strony manuala dla '"); kputs(arg);
            kputs("' (lista: man)\n");
        }
        return 1;
    }
    /* help <program> */
    if (starts(line, "help ")) {
        const char *arg = line + 5;
        while (*arg == ' ') arg++;
        if (streq(arg, "-help") || streq(arg, "--help") ||
            streq(arg, "help"))
            return help_print_short("help");
        if (help_print_short(arg)) return 1;
        return 0;   /* nieznany: shell pokaze liste/komunikat */
    }
    /* <program> -help | --help | help (dokladnie jeden argument) */
    char word[32];
    int n = 0;
    while (line[n] && line[n] != ' ' && n < 31) {
        word[n] = line[n]; n++;
    }
    word[n] = 0;
    if (!line[n]) return 0;
    const char *arg = line + n;
    while (*arg == ' ') arg++;
    if (!streq(arg, "-help") && !streq(arg, "--help") &&
        !streq(arg, "help"))
        return 0;
    return help_print_short(word);
}

