#ifndef FS_H
#define FS_H
/* Systemy plikow ArmaniOS (kernel 1.0):
   - wykrywanie znanych FS po sygnaturach z prawdziwych sektorow
     dysku (FAT12/16/32, exFAT, NTFS, ext2/3/4, ISO9660, UDF,
     HFS+, APFS, btrfs, XFS, F2FS, squashfs, JRK, ramfs/tmpfs),
   - JRK: nowy domyslny system plikow ArmaniOS, format on-disk
     udokumentowany w README, ramdysk w RAM montowany /mnt/jrk,
     kompatybilny z DOS (nazwy 8.3 jako aliasy, atrybuty DOS)
     i Linux/Unix (uprawnienia, wlasciciel, dlugie nazwy),
   - przegladarka Brave (karty/zakladki/historia/pobieranie/
   Shields/Rewards/VPN, HTTP/HTTPS/Tor, strona domowa
   https://pl.xhamster.com).
   Pelny zapis tylko JRK; obce FS: wykrywanie + metadane, bez
   udawania zapisu. */
void kputs(const char *s);
int fs_handle(const char *line);
/* Wykryj FS partycji od LBA start; zwraca nazwe lub 0. */
const char *fs_detect_at(unsigned lba);
/* Jak fs_detect_at, ale dla dysku master(0)/slave(1) (5.9). */
const char *fs_detect_drive(int drive, unsigned lba);
/* Linie okna Brave GUI. */
int brave_gui_lines(char lines[][72], int max_lines);
const char *brave_current_url(void);
const char *brave_homepage_url(void);
int brave_homepage_set(const char *url);
int brave_tab_count(void);
/* Brave 5.8: karty, Shields/Rewards/VPN, zakladki, ustawienia. */
int brave_active_tab(void);
const char *brave_tab_url_at(int i);
const char *brave_tab_title_at(int i);
int brave_shields_on(void);
int brave_rewards_on(void);
int brave_vpn_on(void);
int brave_private_on(void);
int brave_zoom_pct(void);
int brave_bookmarks_bar_on(void);
int brave_default_browser(void);
const char *brave_search_engine_name(void);
int brave_can_back(void);
int brave_can_forward(void);
int brave_bookmark_count(void);
const char *brave_bookmark_at(int i);
int brave_bookmark_import(const char *url);
void brave_settings_import(int shields, int rewards, int vpn,
                           int zoom, int bar, int def,
                           const char *search);
/* Dla Pythona/os: odczyt/zapis/listowanie JRK. */
int fs_jrk_read(const char *path, char *buf, int max);
int fs_jrk_write(const char *path, const char *text);
/* Katalog na JRK (jeden poziom, np. /mnt/jrk/.repo dla git-repo). */
int fs_jrk_mkdir(const char *path);
int fs_jrk_list(const char *path, char names[][32], int max);
/* Flagi plikow JRK (bajt w inode): .deb dostaje domyslnie flage
   instalacji przez getit/apt, .sh flage wykonywalnosci (armash),
   .exe flage instalatora Windows (domyslna akcja: installer exe).
   fs_jrk_flags zwraca flagi albo -1 (brak pliku/niezamontowany). */
#define FS_JRK_FLAG_INSTALL 1   /* instalator .deb: getit/apt */
#define FS_JRK_FLAG_EXEC    2   /* wykonywalny skrypt .sh */
#define FS_JRK_FLAG_EXE     4   /* instalator .exe (PE/COFF) */
int fs_jrk_flags(const char *path);
int fs_jrk_set_exec(const char *path, int on);
/* Zapis binarny na JRK (np. przykladowy pakiet .deb z getit). */
int fs_jrk_write_bin(const char *path, const unsigned char *data,
                     int len);
/* Odczyt binarny z JRK (np. plik .exe PE/COFF); zwraca dlugosc. */
int fs_jrk_read_bin(const char *path, unsigned char *buf, int max);
/* Przeszyfruj dane wszystkich plikow JRK (zmiana hasla crypto). */
void fs_jrk_transform(void (*fn)(unsigned char *data, int len, unsigned seed));
/* Instalator: swiezy JRK + eksport sektorow na dysk docelowy. */
int fs_jrk_prepare_install(const char *user, const char *lang);
int fs_jrk_export_sector(unsigned idx, unsigned char buf[512]);
/* Trwalosc (5.4): wczytaj partycje JRK (MBR typ 0x4A) z dysku
   master, zamontuj i wlacz write-through zmienionych sektorow.
   Zwraca 1, gdy znaleziono zainstalowany JRK. */
int fs_jrk_load_installed(void);
int fs_jrk_persistent(void);      /* JRK na dysku, nie tylko RAM */
int fs_jrk_mounted(void);
unsigned fs_jrk_backing_lba(void);
int fs_jrk_sync(void);            /* zapisz zmienione sektory */
void fs_jrk_detach_backing(void); /* instalator: nie nadpisz mastera */
/* Weryfikator klucza crypto w superbloku (offset 64, 32B):
   po zmianie hasla crypto boot startuje zablokowany. */
int fs_jrk_crypto_verifier(unsigned char out[32]);
void fs_jrk_set_crypto_verifier(const unsigned char v[32]);
#endif
