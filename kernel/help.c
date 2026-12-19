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
    { "ls", "[sciezka]", "listuje katalog drzewa folderow w RAM", "-help/--help/help", "ls /bin" },
    { "cd", "[sciezka]", "zmienia katalog biezacy (~, ., .. obslugiwane)", "-help/--help/help", "cd /etc" },
    { "pwd", "", "wypisuje katalog biezacy", "-help/--help/help", "pwd" },
    { "tree", "[sciezka]", "pokazuje drzewo folderow systemu", "-help/--help/help", "tree /" },
    { "cat", "<plik>", "pokazuje zawartosc pliku wirtualnego lub JRK", "-help/--help/help", "cat /etc/os-release" },
    { "which", "<program>", "pokazuje sciezke programu w PATH (/bin albo /usr/bin)", "-help/--help/help", "which sudo" },
    { "whoami", "", "nazwa biezacego konta", "-help/--help/help", "whoami" },
    { "id", "", "uid/gid i grupy biezacego konta", "-help/--help/help", "id" },
    { "su", "[root|armani]", "zmiana konta po podaniu hasla konta docelowego", "-help/--help/help; tylko czlowiek", "su root" },
    { "sudo", "<komenda>", "wykonuje komenda jako root po hasle wlasnego konta", "-l: lista uprawnien; -help/--help/help; tylko czlowiek", "sudo getit install calc" },
    { "passwd", "", "zmiana hasla biezacego konta (RAM)", "-help/--help/help; tylko czlowiek", "passwd" },
    { "export", "[ZMIENNA=wartosc]", "ustawia zmienna srodowiskowa armash (np. PATH)", "-help/--help/help", "export PATH=/bin:/usr/bin" },
    { "getit", "<komenda>", "menedzer pakietow w stylu APT (repozytorium wbudowane, RAM)", "update|list|search|show|install|remove|upgrade|sources|drivers|gui; install <plik.deb>: instalator .deb; install/remove: sudo", "sudo getit install ./przyklad.deb" },
    { "apt", "<komenda>", "alias getit (apt=getit): pakiety i instalatory .deb", "update|list|search|show|install|remove|upgrade|sources|drivers|gui; apt install ./plik.deb; install/remove/upgrade: sudo", "sudo apt install ./przyklad.deb" },
    { "dpkg", "<opcja>", "pakiety .deb: instalacja, lista, usuwanie, metadane", "-i <plik.deb> (sudo)|-l|-r <pakiet> (sudo)|--info <plik.deb>|--contents <plik.deb>|--example", "dpkg --example" },
    { "exeinfo", "<plik.exe>", "rozpoznaje plik .exe PE/COFF: maszyna, sekcje, subsystem, payload instalatora", "-help/--help/help; uruchomienie konsolowe: win32/wine", "exeinfo setup.exe" },
    { "wine", "<plik.exe|.com> [INSTALUJ]", "minimalna warstwa Win32/DOS: loader PE, importy kernel32/user32/msvcrt, programy konsolowe i DOS", "INSTALUJ: instalator (sudo+potwierdzenie); bez: uruchomienie win32/dos; zakres minimalny, nie Wine", "wine hello-win32.exe" },
    { "win32", "<plik.exe>|imports <plik.exe>|list", "loader PE + stuby Win32 (GetStdHandle/WriteConsole/ExitProcess/MessageBox/printf)", "imports: lista importow; list: obslugiwane API; emulator podzbioru x86-64", "win32 hello-win32.exe" },
    { "dos", "<plik.com|plik.exe>", "srodowisko DOS: programy .com i MZ .exe, INT 21h AH=02/09/40/4C", "podzbior 8086; zakres minimalny, nie DOSBox", "dos hello.com" },
    { "dosbox-stub", "<plik.com|plik.exe>", "alias dos: minimalne srodowisko DOS (INT 21h)", "jak dos; nie DOSBox", "dosbox-stub hello-dos.exe" },
    { "przyklad-win32", "", "tworzy przyklady hello-win32.exe (PE console), hello.com i hello-dos.exe (DOS) w JRK", "-help/--help/help; wymaga zamontowanego JRK", "przyklad-win32" },
    { "remmina", "[gui|list|add|remove|connect]", "Remmina GUI: zdalny pulpit RDP/VNC/SSH/SPICE, lista polaczen, ikona na pulpicie", "gui|list; add <nazwa> <rdp|vnc|ssh|spice> <host[:port]>; remove <nazwa>; connect <nazwa> (SSH localhost dziala, RDP/VNC brak stacku TCP/IP)", "remmina connect dom-ssh" },
    { "putty", "[gui|list|add|connect|ssh|telnet|serial]", "PuTTY GUI/terminal: sesje SSH/telnet/serial, ikona na pulpicie", "gui|list; add <nazwa> <ssh|telnet|serial> <host[:port]>; connect <sesja>; ssh [user@host] [komenda] (loopback); telnet/serial", "putty ssh armani@localhost whoami" },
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
    { "lsusb", "", "kontroler USB i porty (x86_64)", "-help/--help/help", "lsusb" },
    { "lsmod", "", "aktywne sterowniki, jeden na urzadzenie (newest-wins)", "-help/--help/help", "lsmod" },
    { "dmesg", "", "log startowy kernela i sterownikow", "-help/--help/help", "dmesg" },
    { "date", "", "data i czas z RTC; zrodlo NTP UMK Torun", "-help/--help/help", "date" },
    { "uptime", "", "czas pracy systemu", "-help/--help/help", "uptime" },
    { "vm", "", "wykrywanie maszyny wirtualnej/hypervisora", "-help/--help/help", "vm" },
    { "sandbox", "", "ograniczenia srodowiska live/sandbox", "-help/--help/help", "sandbox" },
    { "agents", "<komenda>", "agenci AI-administratorzy: lista, dodawanie, uprawnienia, dostawcy, GUI, biblioteki", "builtin|list [filtr]|gui [filtr]|select|add|remove|perm|enable|disable|revoke|log|providers|provider|apikey|exec|lib|help; filtr: wszyscy|wbudowani|dodani|wlaczeni|wylaczeni; zmiany: sudo", "agents builtin" },
    { "agentlib", "[list|<nazwa>|example <nazwa>]", "biblioteki zarzadzania systemem dla agentow AI (Python armanios.*, C agent_api_run)", "list; <nazwa>; example <nazwa>; uprawnienia per agent + audyt", "agentlib getit" },
    { "agent", "<komenda>", "agent lokalny/skryptowy i protokol @agent", "local raport|aktualizacja; run <skrypt>; script <nazwa> = <komendy>", "agent local raport" },
    { "security", "<komenda>", "zabezpieczenia natywne: status, lockdown, auto-update, audyt", "status|log|lockdown on|off|auto-update on|off|status; zmiany: sudo", "security status" },
    { "update", "<komenda>", "aktualizacje newest-wins kernela, sterownikow i pakietow", "status|check|auto on|off|apply <nazwa> <wersja>; apply/auto: sudo", "update check" },
    { "desktop", "", "pulpit GUI LXDE-style: ikony aplikacji, monitor po prawej", "-help/--help/help", "desktop" },
    { "gui", "", "alias desktop: pulpit GUI", "-help/--help/help", "gui" },
    { "monitor", "", "monitor zasobow (CPU, RAM kernela, zadania, siec)", "-help/--help/help", "monitor" },
    { "top", "", "alias monitor: monitor zasobow", "-help/--help/help", "top" },
    { "ifconfig", "", "interfejsy sieciowe: lo i eth0 (MAC, link, brak IP bez stacku)", "-help/--help/help", "ifconfig" },
    { "iwconfig", "", "interfejsy bezprzewodowe Wi-Fi (uczciwie: brak karty w QEMU)", "-help/--help/help", "iwconfig" },
    { "nmap", "[cel]", "skan uslug lokalnego kernela; skan sieci niedostepny bez stacku TCP/IP", "-help/--help/help", "nmap 192.168.1.1" },
    { "net", "<komenda>", "zarzadzanie polaczeniem: status, up/down, DHCP-stub, NTP, transport, GUI", "status|list|up|down|dhcp|ntp|gui|transport http|https|tor|status; transport: sudo", "net transport tor" },
    { "nmcli", "<komenda>", "alias net: zarzadzanie polaczeniem sieciowym", "status|up|down|dhcp; -help/--help/help", "nmcli status" },
    { "testdisk", "", "odczyt partycji i systemow plikow z dysku ATA (tylko odczyt)", "-help/--help/help", "testdisk" },
    { "gparted", "", "partycje dysku ATA, GUI/tekstowo (tylko odczyt, bez formatowania)", "-help/--help/help", "gparted" },
    { "disks", "", "aplikacja GUI zarzadzania dyskami", "-help/--help/help", "disks" },
    { "ntp", "[status|sync]", "klient NTP: serwer domyslny ntp.zegar.umk.pl (UMK Torun)", "status|sync; sync niedostepny bez UDP/IP", "ntp status" },
    { "taskbar", "[show|hide|auto on|auto off]", "pasek zadan samoukrywajacy; tylko uruchomione programy", "show|hide|auto on|auto off", "taskbar show" },
    { "pliki", "", "menedzer plikow GUI: drzewo folderow i /bin", "-help/--help/help", "pliki" },
    { "files", "", "alias pliki: menedzer plikow GUI", "-help/--help/help", "files" },
    { "snake", "[gui]", "gra Snake: WASD/strzalki, q wyjscie; snake gui: okno z wynikiem", "gui; -help/--help/help; tylko czlowiek", "snake" },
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
    { "brave", "[adres]", "przegladarka GUI w stylu Brave: zakladki, Shields, strony lokalne", "tab; adres brave://welcome, about:armanios, file:///...; https: brak sieci", "brave brave://welcome" },
    { "przegladarka", "[adres]", "alias brave: przegladarka GUI", "tab; -help/--help/help", "przegladarka" },
    { "ps", "", "lista zadan/procesow (model kooperacyjny, PID, stan)", "-help/--help/help", "ps" },
    { "kill", "<pid|nazwa>", "konczy zadanie (sudo; kernel i shell chronione)", "-help/--help/help", "sudo kill snake" },
    { "taskmgr", "[select|focus|kill|start <pid|nazwa>]", "menedzer zadan GUI: przycisk [Kill proces], zakonczenie i przelaczanie procesow", "select: zaznacz proces; kill [POTWIERDZAM]: zakoncz (sudo, systemowe: potwierdzenie); focus|start", "sudo taskmgr kill snake" },
    { "busybox", "[--list|<aplet> [argumenty]]", "BusyBox: jeden program, wiele apletow (ls/cat/echo/cp/mv/rm/mkdir/ps/kill/grep/sed/awk/sh)", "--list: lista apletow; busybox <aplet> ...; -help/--help/help", "busybox --list" },
    { "uname", "[-a|-s|-r|-m]", "nazwa kernela ROBIN, wersja i architektura ArmaniOS", "-a: wszystko; -s: kernel; -r: wersja; -m: architektura", "uname -a" },
    { "devmgr", "[enable|disable <nazwa>|rescan|hardware|inf <plik.inf>|example-inf]", "menedzer urzadzen GUI: wykrywanie sprzetu, sterowniki newest-wins, wlacz/wylacz, instalacja .inf", "enable|disable|rescan|inf: sudo; example-inf tworzy /mnt/jrk/przyklad.inf; urzadzenia krytyczne chronione", "sudo devmgr inf przyklad.inf" },
    { "sound", "[status|test|volume 0-100|mute|unmute|gui]", "dzwiek: AC97/Intel HDA/virtio-sound/SB16 + PC speaker, glosnosc, test tonu, mikser GUI", "status|test|volume <0-100>|mute|unmute|gui; ikona w pasku obok sieci i zegara", "sound gui" },
    { "alsamixer", "[0-100|mute|unmute|gui]", "mikser dzwieku: pasek glosnosci Master, GUI z ikony w pasku", "0-100: ustaw glosnosc; mute|unmute|gui", "alsamixer gui" },
    { "mikser", "", "mikser dzwieku GUI: glosnosc/wyciszenie, ikona w pasku obok sieci i zegara", "-help/--help/help; sound volume 0-100|mute|unmute", "mikser" },
    { "dzwiek", "", "alias mikser: sterowanie dzwiekiem GUI", "-help/--help/help", "dzwiek" },
    { "aplay", "[test|-l]", "odtwarzanie testowe: ton 440 Hz AC97 DMA albo PC speaker; -l lista urzadzen", "test; -l", "aplay test" },
    { "speaker-test", "", "test tonu glosnika/karty dzwiekowej (jak aplay test)", "-help/--help/help", "speaker-test" },
    { "hardware", "", "raport sprzetu legacy (~1996) i modern (NVMe/xHCI/Wi-Fi 6/7/BT5/Thunderbolt/TPM) oraz sterownikow", "-help/--help/help; ponowne wykrywanie: sudo devmgr rescan", "hardware" },
    { "sprzet", "", "alias hardware: wykryty sprzet i sterowniki", "-help/--help/help", "sprzet" },
    { "lshw", "", "alias hardware: wykryty sprzet i sterowniki", "-help/--help/help", "lshw" },
    { "urzadzenia", "", "alias devmgr: menedzer urzadzen GUI", "-help/--help/help", "urzadzenia" },
    { "menedzer-zadan", "", "alias taskmgr: menedzer zadan GUI", "-help/--help/help", "menedzer-zadan" },
    { "python", "[-c kod|plik.py]", "natywny Python (podzbior): REPL, -c, skrypty JRK, biblioteki math/os/sys/json/armanios", "-c <kod>; plik.py; bez argumentow: REPL", "python -c \"print(6*7)\"" },
    { "python3", "[-c kod|plik.py]", "alias python", "-c <kod>; plik.py", "python3 -c \"print(2+3)\"" },
    { "py", "[-c kod|plik.py]", "alias python", "-c <kod>; plik.py", "py" },
    { "window", "<komenda> [aplikacja]", "przyciski okien: zamknij, minimalizuj do paska, maksymalizuj, przywroc", "close|minimize|maximize|restore|list", "window minimize brave" },
    { "ssh", "<user@localhost> [komenda]", "klient SSH: sesja loopback, auth haslem/kluczem; hosty zewnetrzne: brak TCP/IP", "-help/--help/help; tylko czlowiek", "ssh armani@localhost whoami" },
    { "sshd", "[status|start|stop]", "serwer SSH loopback, domyslnie wylaczony; start/stop: sudo", "status|start|stop", "sudo sshd start" },
    { "ssh-keygen", "", "generuje pare kluczy SSH w RAM (~/.ssh)", "-help/--help/help", "ssh-keygen" },
    { "ssh-copy-id", "<user@localhost>", "dopisuje klucz publiczny do authorized_keys konta", "-help/--help/help", "ssh-copy-id armani@localhost" },
    { "aircrack-ng", "<komenda>", "audyt wlasnej sieci Wi-Fi (obrona): skan interfejsow, analiza wlasnego pliku, checklista, sila wlasnego hasla", "scan|analyze|checklist|password <wlasne-haslo>; polecenia ofensywne odrzucane", "aircrack-ng scan" },
    { "ettercap", "<komenda>", "audyt wlasnej sieci (obrona), jak aircrack-ng; bez MITM na innych", "scan|analyze|checklist|password <wlasne-haslo>", "ettercap checklist" },
    { "wifite", "<komenda>", "audyt wlasnej sieci Wi-Fi (obrona); bez deauth/lamania cudzych hasel", "scan|analyze|checklist|password <wlasne-haslo>", "wifite scan" },
    { "mc", "[gui|cp|mv|rm|view ...]", "Midnight Commander: dwa panele /bin i /mnt/jrk, operacje na plikach JRK, GUI", "gui|cp <zrodlo> <cel>|mv|rm|view <plik>", "mc" },
    { "archiwum", "<komenda>", "menedzer archiwow JRKAR1 w JRK/RAM, GUI i terminal", "create|list|extract [plik]|gui", "archiwum create paczka.jrk" },
    { "tar", "<komenda>", "alias archiwum (format JRKAR1)", "create|list|extract [plik]|gui", "tar list paczka.jrk" },
    { "hashcat", "<komenda>", "audyt wlasnych hasel/hashy (obrona): sila hasla, typ hasha, benchmark", "audit <wlasne-haslo>|check <hash>|identify <hash>|benchmark", "hashcat audit Trudne-Haslo-2026!" },
    { "john", "<komenda>", "John the Ripper: audyt wlasnych hasel/hashy (obrona)", "audit <wlasne-haslo>|check <hash>|identify <hash>|benchmark", "john identify <hash>" },
    { "crypto", "<komenda>", "szyfrowanie systemu domyslnie (ChaCha20, JRK): status, lock, unlock, zmiana hasla", "status|lock|unlock <haslo>|passwd <nowe>; lock/unlock/passwd: sudo", "crypto status" },
    { "armash", "[-c komenda|plik.sh]", "domyslny shell ArmaniOS na wzor bash: zmienne, aliasy, historia, potoki |, przekierowania > >> <, skrypty .sh", "-c <komenda>; plik.sh; -help/--help/help", "armash -c \"echo $SHELL\"" },
    { "atom", "[plik]", "edytor/terminal GUI Atom: drzewo plikow, zakladki, Open Terminal Here, panel terminala", "-help/--help/help", "atom README.md" },
    { "nano", "[plik|gui]", "edytor tekstu w stylu GNU nano: numery linii, zapis JRK, pliki wirtualne tylko odczyt", "^O zapis; ^W szukaj; ^K usun linie; ^G pomoc; ^X wyjscie; -help/--help/help", "nano /mnt/jrk/notatka.txt" },
    { "msedit", "[plik|gui]", "edytor tekstu w stylu Microsoft Edit: menu File/Edit/Search, zapis JRK, pliki wirtualne tylko odczyt", "Ctrl+S zapis; Ctrl+F szukaj; Ctrl+K usun linie; Ctrl+Q wyjscie; -help/--help/help", "msedit /mnt/jrk/notatka.txt" },
    { "bluetoothctl", "[show|devices]", "Bluetooth: wykrywanie kontrolera PCI/USB, stan (brak sprzetu w QEMU uczciwie)", "show|devices; -help/--help/help", "bluetoothctl show" },
    { "iw", "[dev|list]", "Wi-Fi/WLAN: interfejsy bezprzewodowe (brak karty w QEMU uczciwie)", "dev|list; -help/--help/help", "iw dev" },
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
    { "installer", "<komenda>", "instalator graficzny w live: jezyk, dysk, partycje ESP/HOOD/JRK, uzytkownik, getit i sterowniki 3rd party", "lang|disk|user|password|hardware|summary|run INSTALUJ|exe <plik.exe> INSTALUJ; run/exe: sudo + potwierdzenie", "installer" },
    { "instalator", "<komenda>", "alias installer: instalator graficzny w live", "lang|disk|user|password|summary|run INSTALUJ", "instalator" },
    { "zainstaluj", "", "alias installer: instalator graficzny w live", "-help/--help/help", "zainstaluj" },
    { "halt", "", "zatrzymuje CPU (sudo/root; agent tylko z uprawnieniem power)", "-help/--help/help", "sudo halt" },
    { "reboot", "", "resetuje maszyne (sudo/root; agent tylko z uprawnieniem power)", "-help/--help/help", "sudo reboot" },
    { "man", "[program]", "strony manuala programow ArmaniOS z /usr/share/man/man1", "bez argumentu: lista stron; man <program>: pelna strona; -help/--help/help", "man brave" },
    { "logo", "", "ekran ladowania z logo ArmaniOS i paskiem postepu", "-help/--help/help", "logo" },
    { "menu", "", "menu aplikacji spod logo na pasku (zamiast START)", "-help/--help/help", "menu" },
    { "start", "", "alias menu: menu aplikacji spod logo", "-help/--help/help", "start" },
    { "programy", "", "GUI listy programow getit i python-pip", "-help/--help/help", "programy" },
    { "sklep", "", "GUI sklepu programow getit i python-pip", "-help/--help/help", "sklep" },
    { "store", "", "alias sklep: GUI sklepu programow", "-help/--help/help", "store" },
    { "pip", "<komenda>", "python-pip: pakiety Pythona w RAM (lista/instalacja)", "list|install <pakiet>|help", "pip list" },
    { "python-pip", "<komenda>", "alias pip: pakiety Pythona w RAM", "list|install <pakiet>|help", "python-pip list" },
    { "diskdirector", "<komenda>", "zarzadzanie dyskami GUI w stylu Acronis Disk Director", "op/apply: sudo; -help/--help/help", "diskdirector" },
    { "acronis", "<komenda>", "alias diskdirector: zarzadzanie dyskami GUI", "op/apply: sudo; -help/--help/help", "acronis" },
    { "hello", "", "pakiet getit: powitanie z nazwa architektury", "-help/--help/help", "hello" },
    { "calc", "<a> <op> <b>", "pakiet getit: kalkulator liczb calkowitych (+ - * / %)", "-help/--help/help", "calc 6 * 7" },
    { "czas", "", "pakiet getit: licznik komend sesji", "-help/--help/help", "czas" },
    { "notatka", "[tekst]", "pakiet getit notatnik: notatka w RAM", "notatka <tekst> zapisuje; sama notatka pokazuje", "notatka kupic mleko" },
    { "los", "[max]", "pakiet getit: losowanie liczby", "-help/--help/help", "los 100" },
    { "kali-themes", "", "pakiet getit z repo Kali: motywy (bez sieci: stub)", "-help/--help/help", "kali-themes" },
    { "kali-wallpapers", "", "pakiet getit z repo Kali: tapety (bez sieci: stub)", "-help/--help/help", "kali-wallpapers" },
    { "kali-menu", "", "pakiet getit z repo Kali: menu aplikacji (bez sieci: stub)", "-help/--help/help", "kali-menu" },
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

