/* ArmaniOS - wspolny kernel (niezalezny od architektury).
   Wypisuje powitanie na konsoli szeregowej i obsluguje prosta
   petle komend przez UART/serial: help, info, echo, halt, reboot. */
#include "arch.h"
#include "getit.h"
#include "hood.h"
#include "drivers.h"
#include "agents.h"
#include "agentos.h"
#include "platform.h"
#include "security.h"
#include "desktop.h"
#include "users.h"
#include "vfs.h"
#include "snake.h"
#include "chess.h"
#include "fs.h"
#include "tasks.h"
#include "python.h"
#include "ssh.h"
#include "tools.h"
#include "crypto.h"
#include "installer.h"
#include "armash.h"
#include "input.h"
#include "atom.h"
#include "help.h"
#include "programs.h"
#include "editor.h"
#include "exe.h"
#include "win32.h"
#include "agentlib.h"
#include "remote.h"
#include "busybox.h"
#include "aiapps.h"
#include "netstack.h"
#include "tornet.h"
#include "tordaemon.h"
#include "libs.h"
#include "vt.h"
#include "protonmail.h"
#include "media.h"
#include "rufus.h"
#include "amd.h"
#include "persist.h"
#include "cython.h"
#include "selinux.h"
#include "usermode.h"
#include "browser.h"
#include "appclass.h"
#include "languages.h"
#include "crosslib.h"
#include "gcloud.h"
#include "gitrepo.h"
#include "git.h"

/* Przechwytywanie wyjscia (potoki/przekierowania armash):
   gdy aktywne, kputs pisze do bufora RAM zamiast na serial. */
static char *capture_buf;
static int capture_max, capture_len;
void kputs_capture_start(char *buf, int max) {
    capture_buf = buf; capture_max = max; capture_len = 0;
    if (max > 0) buf[0] = 0;
}
void kputs_capture_end(void) { capture_buf = 0; capture_max = 0; }

void kputs(const char *s) {
    while (*s) {
        if (capture_buf) {
            if (capture_len < capture_max - 1) {
                capture_buf[capture_len++] = *s;
                capture_buf[capture_len] = 0;
            }
            s++;
            continue;
        }
        if (*s == '\n') serial_putc('\r');
        serial_putc(*s++);
    }
}

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int starts(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) return 0;
    }
    return 1;
}

static void print_info(void) {
    kputs("ArmaniOS, kernel " KERNEL_NAME " " KERNEL_VERSION " (bare-metal)\n");
    kputs("architektura: ");
    kputs(arch_name());
    kputs("\n");
    kputs("konsola: serial/UART, pulpit: desktop (ikony aplikacji, monitor po prawej), drzewo folderow w RAM: tree /\n");
    kputs("filesystem: JRK (domyslny, ramdysk /mnt/jrk) + wykrywanie znanych FS (blkid)\n");
    kputs("zadania: model kooperacyjny (ps/taskmgr); stack TCP/IP: DHCP/DNS/TCP/HTTP\n");
    kputs("ssh/sshd: sesja loopback (ssh armani@localhost), sshd domyslnie wylaczony\n");
    kputs("crypto: szyfrowanie systemu domyslnie (ChaCha20, JRK), hashcat/john audyt wlasny\n");
    kputs("shell: armash (/bin/armash, domyslny, na wzor bash); Atom: atom\n");
    kputs("wejscie: serial + klawiatura/mysz PS/2 na x86_64 (input status)\n");
}

static void print_help(void) {
    kputs("komendy:\n");
    kputs("  help         - ta lista; help <program> - pomoc programu\n");
    kputs("  man [program] - strony manuala; kazdy program ma -help/--help/help\n");
    kputs("  info         - informacje o systemie\n");
    kputs("  echo <tekst> - wypisz tekst\n");
    kputs("  getit ...    - menedzer pakietow (getit help)\n");
    kputs("  hood ...     - program startowy HOOD (hood help)\n");
    kputs("  lscpu/lspci/lsusb/lsmod/dmesg - sprzet i sterowniki\n");
    kputs("  date/uptime  - czas z RTC / czas pracy\n");
    kputs("  vm/sandbox   - srodowisko: hypervisor i ograniczenia\n");
    kputs("  agents ...   - agenci AI-administratorzy (agents help)\n");
    kputs("  agentos ...  - system zarzadzany przez agentow, samonauka, szachy agent-agent\n");
    kputs("  security ... - zabezpieczenia i auto-update (security help)\n");
    kputs("  update ...   - aktualizacje newest-wins (update check)\n");
    kputs("  desktop/gui  - pulpit LXDE-style, monitor po prawej, terminal Atom\n");
    kputs("  logo         - ekran ladowania z logo ArmaniOS (kernel ROBIN)\n");
    kputs("  uname -a     - kernel ROBIN, wersja, architektura\n");
    kputs("  busybox --list - applety BusyBox (ls/cat/cp/grep/sed/awk/sh)\n");
    kputs("  menu/start   - menu aplikacji spod logo na pasku (zamiast START)\n");
    kputs("  monitor/top  - monitor zasobow\n");
    kputs("  ip/ping/ping6/ipv6/curl/wget/tls/tornet - TCP/IP+IPv6, HTTPS TLS 1.3, Tor SOCKS5\n");
    kputs("  testdisk/gparted/disks - dyski GUI w stylu Acronis Disk Director (disks -help)\n");
    kputs("  programy/sklep - GUI listy programow getit i python-pip; pip list|install\n");
    kputs("  ntp - serwer czasu UMK Torun (ntp.zegar.umk.pl); taskbar - pasek samoukrywajacy\n");
    kputs("  ls/cd/pwd/tree/cat - drzewo folderow w RAM (tree /)\n");
    kputs("  which <prog>, echo $PATH - sciezka programow /bin:/usr/bin\n");
    kputs("  pliki - menedzer plikow GUI; snake - gra Snake\n");
    kputs("  szachy/chess - szachy terminal+GUI, agenci graja i ucza sie (szachy -help)\n");
    kputs("  blkid/fs list - systemy plikow; mkfs.jrk/fsck.jrk/mount - JRK\n");
    kputs("  brave [adres] - przegladarka GUI (lokalne, http/https, .onion przez Tor)\n");
    kputs("  ps/kill/taskmgr - menedzer zadan GUI z opcja [Kill proces]; devmgr - urzadzenia\n");
    kputs("  net transport http|https|tor - transport sieciowy\n");
    kputs("  sudo tor start|stop, tor status|catalog|circuit - daemon Tor (SOCKS5 127.0.0.1:9050)\n");
    kputs("  cython plik.c [-o plik.py] - tlumaczenie C na Python (alias c2py; cython sample|test)\n");
    kputs("  python [-c kod|plik.py] - natywny Python (biblioteki math/os/sys/json/armanios)\n");
    kputs("  window close|minimize|maximize|restore - przyciski okien [X][_][[]]\n");
    kputs("  aircrack-ng/ettercap/wifite - audyt wlasnej sieci (obrona)\n");
    kputs("  mc - Midnight Commander; archiwum create|list|extract|gui\n");
    kputs("  ssh user@localhost [komenda], sshd status|start|stop, ssh-keygen\n");
    kputs("  hashcat/john audit|check|benchmark - audyt wlasnych hasel\n");
    kputs("  crypto status|lock|unlock <haslo> - szyfrowanie systemu\n");
    kputs("  whoami/id, su [root|armani], sudo <komenda>, passwd - superuser\n");
    kputs("  armash - shell domyslny /bin/armash (zmienne, aliasy, potoki |, > >> <, skrypty .sh)\n");
    kputs("  atom [plik] - edytor/terminal GUI (drzewo plikow, zakladki, Open Terminal Here)\n");
    kputs("  nano <plik> / msedit <plik> - edytory tekstu (JRK zapis, ^O/^S zapis, ^X/^Q wyjscie)\n");
    kputs("  apt install ./plik.deb / dpkg -i|-l|-r - instalatory .deb (flaga getit/apt)\n");
    kputs("  ./skrypt.sh / skrypt.sh - skrypty .sh jako program shella (shebang #!/bin/armash)\n");
    kputs("  agents providers - dostawcy agentow AI do wyboru (OpenAI/Claude/Gemini/...)\n");
    kputs("  bluetoothctl/iw/iwconfig/ifconfig - Bluetooth, Wi-Fi, Ethernet\n");
    kputs("  gemini/grok/claude/chatgpt - aplikacje AI GUI (login/login-google/register/chat)\n");
    kputs("  pendrive list|mount|install INSTALUJ - pendrive USB i instalacja systemu\n");
    kputs("  protonmail - Proton Mail GUI (skrzynka, czytanie, pisanie, sesja lokalna)\n");
    kputs("  gimp/vlc/gom - edytor grafiki, odtwarzacz wideo i audio GUI; codecs - rejestr kodekow\n");
    kputs("  rufus/armanirufus - bootowalny nosnik USB GUI (MBR/GPT, BIOS/UEFI, sudo write ZAPISZ)\n");
    kputs("  remmina/putty - zdalny pulpit i SSH GUI; usb-modeswitch/macchanger/adb\n");
    kputs("  sound/alsamixer/aplay - dzwiek AC97/HDA/PC speaker; hardware - wykryty sprzet\n");
    kputs("  startup-sound on|off|play|status - glos Armaniego przy starcie (domyslnie wlaczony)\n");
    kputs("  shutdown-sound on|off|play|status - glos sowy przy zamykaniu (domyslnie wlaczony)\n");
    kputs("  persist status|save|load - trwalosc po instalacji (konta/ustawienia/agenci na JRK)\n");
    kputs("  sestatus/getenforce/setenforce/chcon/restorecon - SELinux MAC targeted (ls -Z, id -Z, ps -Z)\n");
    kputs("  usermode/elf status|memory|test|run [plik.elf] - ring 3, IDT, alokator stron, loader ELF64 (x86_64)\n");
    kputs("  appclass list|show|run|deps|full|ensure|verify - klasyfikacja i pelna funkcjonalnosc programow\n");
    kputs("  rustc/cargo/kotlin/ruby/js/node/java/html - jezyki userspace (languages list|test)\n");
    kputs("  crosslib/xlib list|call|bindings|test - biblioteki cross-jezykowe (jedno ABI)\n");
    kputs("  gcloud/gsutil/bq - Google Cloud CLI (config/auth/projects/compute/storage)\n");
    kputs("  repo/git-repo - git-repo: manifest XML wielu repozytoriow (init/sync/list/status)\n");
    kputs("  useradd/userdel - konta (zainstalowany: zapisywane na JRK)\n");
    kputs("  devmgr rescan|inf <plik.inf> - wykrywanie sprzetu i sterownik .inf (sudo)\n");
    kputs("  input status - klawiatura i mysz PS/2 (x86_64)\n");
    kputs("  halt/shutdown - zatrzymaj CPU (przedtem sowa, shutdown-sound)\n");
    kputs("  reboot       - zresetuj maszyne (przedtem sowa)\n");
}

#define LINE_MAX 128

/* Wykonanie jednej komendy shella. Uzywane przez petle czlowieka
   i przez agentow AI (po kontroli roli w agents.c). */
int shell_execute_raw(const char *line) {
    /* wywolanie pelna sciezka: /bin/<program> albo /usr/bin/<program> */
    if (starts(line, "/bin/")) return shell_execute_raw(line + 5);
    if (starts(line, "/usr/bin/")) return shell_execute_raw(line + 9);
    /* pomoc -help/man zawsze dostepna (takze komendy admin) */
    if (help_handle(line)) return 1;
    /* biblioteki agenta: komendy zagniezdzone (Python/armash)
       w kontekscie agenta musza miescic sie w jego uprawnieniach */
    if (!agent_api_gate(line)) return 1;
    if (!users_authorize(line)) return 1;
    if (!selinux_check_command(line)) return 1;
    /* kontrolki GUI przed handlerami programow: 'brave gui
       dropdown' to menu, nie adres; bramki powyzej obowiazuja */
    if (desktop_gui_handle(line)) return 1;
    if (selinux_handle(line)) return 1;
    if (usermode_handle(line)) return 1;
    if (browser_handle(line)) return 1;
    if (appclass_handle(line)) return 1;
    if (languages_handle(line)) return 1;
    if (crosslib_handle(line)) return 1;
    if (gcloud_handle(line)) return 1;
    if (gitrepo_handle(line)) return 1;
    if (git_handle(line)) return 1;
    if (fs_handle(line)) return 1;
    if (vfs_handle(line)) return 1;
    if (snake_handle(line)) return 1;
    if (chess_handle(line)) return 1;
    if (users_handle(line)) return 1;
    if (netstack_handle(line)) return 1;
    if (tordaemon_handle(line)) return 1;
    if (tornet_handle(line)) return 1;
    if (libs_handle(line)) return 1;
    if (vt_handle(line)) return 1;
    if (cython_handle(line)) return 1;
    if (streq(line, "help")) { print_help(); return 1; }
    if (streq(line, "info")) { print_info(); return 1; }
    if (starts(line, "echo ")) { kputs(line + 5); kputs("\n"); return 1; }
    if (streq(line, "echo")) { kputs("\n"); return 1; }
    if (streq(line, "halt") || streq(line, "shutdown")) {
        drivers_shutdown_sound_before_power(line);
        kputs("Zatrzymuje CPU. Czesc!\n");
        arch_halt();
        return 1;
    }
    if (streq(line, "reboot")) {
        drivers_shutdown_sound_before_power("reboot");
        kputs("Reset maszyny...\n");
        arch_reboot();
        return 1;
    }
    if (programs_handle(line)) return 1;
    if (editor_handle(line)) return 1;
    if (atom_handle(line)) return 1;
    if (input_handle(line)) return 1;
    if (aiapps_handle(line)) return 1;
    if (protonmail_handle(line)) return 1;
    if (media_handle(line)) return 1;
    if (rufus_handle(line)) return 1;
    if (amd_handle(line)) return 1;
    if (persist_handle(line)) return 1;
    if (win32_handle(line)) return 1;
    if (exe_handle(line)) return 1;
    if (installer_handle(line)) return 1;
    if (crypto_handle(line)) return 1;
    if (tools_handle(line)) return 1;
    if (busybox_handle(line)) return 1;
    if (remote_handle(line)) return 1;
    if (ssh_handle(line)) return 1;
    if (python_handle(line)) return 1;
    if (tasks_handle(line)) return 1;
    if (desktop_handle(line)) return 1;
    if (security_handle(line)) return 1;
    if (platform_handle(line)) return 1;
    if (agentos_handle(line)) return 1;
    if (agents_handle(line)) return 1;
    if (drivers_handle(line)) return 1;
    if (hood_handle(line)) return 1;
    if (getit_handle(line)) return 1;
    if (getit_try_command(line)) return 1;
    return 0;
}

/* Kazda komenda idzie przez armash (domyslny shell): zmienne,
   aliasy, potoki i przekierowania; zwykle komendy delegowane
   do shell_execute_raw bez zmian. */
int shell_execute(const char *line) {
    return armash_exec(line);
}

void kernel_main(void) {
    serial_init();
    usermode_init();  /* mapa pamieci, alokator stron, IDT/GDT/TSS, ring 3 */
    kputs("\n");
    kputs("====================================\n");
    kputs("  ArmaniOS, kernel " KERNEL_NAME " " KERNEL_VERSION " - hello!\n");
    kputs("  architektura: ");
    kputs(arch_name());
    kputs("\n");
    kputs("====================================\n");
    {
        int in = input_init();
        if (in & 1) kputs("input: klawiatura PS/2 gotowa (shell takze z klawiatury)\n");
        if (in & 2) kputs("input: mysz PS/2 gotowa (kursor na pulpicie, klik ikon/okien)\n");
        if (!in) kputs("input: brak PS/2 na tej architekturze - wejscie tylko serial\n");
    }
    drivers_init();
    desktop_boot_splash();  /* logo + pasek postepu */
    agents_init();
    security_init();
    users_init();
    selinux_init();
    ssh_init();
    crypto_init();
    persist_boot();  /* zainstalowany JRK: konta/ustawienia/agenci */
    drivers_startup_sound_boot();  /* glos Armaniego (wg ustawien) */
    kputs("Shell domyslny: armash (/bin/armash). Wpisz 'help' i Enter.\n");

    char line[LINE_MAX];
    for (;;) {
        users_prompt();
        int n = 0;
        int overflow = 0;
        int hist_idx = armash_history_count();
        int esc_state = 0;   /* sekwencje ESC [ A/B ze serialu */
        for (;;) {
            int c = serial_poll();
            if (c < 0) c = input_poll_char();
            if (c < 0) {
                drivers_startup_sound_poll();
                drivers_shutdown_sound_poll();
                int mx, my;
                if (input_mouse_click(&mx, &my))
                    desktop_mouse_click(mx, my);
                else if (input_mouse_moved())
                    desktop_mouse_moved();
                continue;
            }
            /* strzalki z terminala serial: ESC [ A/B */
            if (esc_state == 1) {
                esc_state = (c == '[') ? 2 : 0;
                continue;
            }
            if (esc_state == 2) {
                esc_state = 0;
                if (c == 'A') c = KEY_UP;
                else if (c == 'B') c = KEY_DOWN;
                else continue;
            } else if (c == 27) {
                esc_state = 1;
                continue;
            }
            if (c == KEY_UP || c == KEY_DOWN) {
                int count = armash_history_count();
                if (c == KEY_UP && hist_idx > 0) hist_idx--;
                else if (c == KEY_DOWN && hist_idx < count) hist_idx++;
                else continue;
                while (n > 0) { n--; kputs("\b \b"); }
                const char *h = hist_idx < count
                                ? armash_history_get(hist_idx) : "";
                while (h[n] && n < LINE_MAX - 1) {
                    line[n] = h[n];
                    serial_putc(h[n]);
                    n++;
                }
                continue;
            }
            if (c >= KEY_LEFT) continue;   /* inne klawisze specjalne */
            if (c == '\r' || c == '\n') {
                serial_putc('\r');
                serial_putc('\n');
                break;
            }
            if ((c == 0x7f || c == 0x08) && n > 0) {
                n--;
                kputs("\b \b");
                continue;
            }
            if (c >= 32 && c < 127) {
                if (n < LINE_MAX - 1) {
                    line[n++] = (char)c;
                    serial_putc((char)c);
                } else {
                    overflow = 1;  /* za dluga linia: odrzuc w calosci */
                }
            }
        }
        line[n] = 0;

        if (overflow) {
            kputs("security: linia za dluga (>127 znakow) - "
                  "komenda odrzucona w calosci\n");
            security_event("shell: za dluga linia odrzucona (ochrona bufora)");
            continue;
        }
        if (n == 0) continue;
        desktop_history_add(line);
        armash_history_add(line);
        getit_tick();
        if (!(line[0] == '@')) agents_human_tick();
        security_tick();
        if (!shell_execute(line)) {
            kputs("Nieznana komenda: ");
            kputs(line);
            kputs(" (wpisz 'help')\n");
        }
    }
}
