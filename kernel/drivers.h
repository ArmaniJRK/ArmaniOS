#ifndef DRIVERS_H
#define DRIVERS_H

/* Sterowniki urzadzen systemowych ArmaniOS (w stylu Linuksa).
   Rejestr sterownikow z zasada Armaniego: zawsze najnowszy kernel/
   sterownik, bez dublowania - jedno urzadzenie ma dokladnie jeden
   aktywny sterownik. Rejestracja nowszej wersji tego samego
   sterownika zastępuje stara (stara wykluczona), rejestracja
   starszej lub rownej wersji jest odrzucana jako duplikat. */

#define KERNEL_NAME "ROBIN"
#define KERNEL_VERSION "7.1"

void kputs(const char *s);

/* Inicjalizacja: rejestracja sterownikow, wykrywanie urzadzen,
   log startowy do bufora dmesg. */
void drivers_init(void);

/* Komendy shella: lscpu, lspci, lsusb, lsmod, dmesg, date, uptime.
   Zwraca 1, jesli linia byla jedna z nich. */
int drivers_handle(const char *line);

/* Wersja aktywnego sterownika (major<<16|minor), 0 = brak. */
unsigned drivers_version_of(const char *name);

/* Proba aktualizacji sterownika: tylko nowsza wersja zastępuje
   stara (newest-wins), starsza/rowna odrzucana z logiem.
   Zwraca 1 = zaktualizowano i prze-sondowano, 0 = odrzucono. */
int drivers_try_update(const char *name, unsigned version);

/* Integralność rejestru: sumy kontrolne sterowników. */
void drivers_integrity(int *ok, int *total);

/* --- dane dla pulpitu/monitora i narzedzi sieciowych (0.5) --- */
struct net_info {
    int present;          /* wykryto karte sieciowa */
    int link;             /* link fizyczny (jesli da sie odczytac) */
    unsigned vendor, device;
    unsigned char mac[6];
    int mac_valid;
    char name[40];        /* np. "e1000 (Intel 8086:100e)" */
};
void drivers_net_info(struct net_info *out);
/* Bluetooth i WLAN (Wi-Fi): wykrywanie PCI po klasie urzadzenia
   i znanych vendor ID; w QEMU zwykle brak - raportowane wprost. */
struct radio_info {
    int present;
    unsigned vendor, device;
    char name[48];
};
void drivers_bluetooth_info(struct radio_info *out);
/* Kontroler USB (usb-modeswitch/adb): wykrycie + nazwa. */
struct usb_info {
    int present;
    char name[48];
};
void drivers_usb_info(struct usb_info *out);
/* macchanger: nadpisanie MAC eth0 w rejestrze kernela
   (mac=0 przywraca adres staly karty). Zwraca 1 = OK. */
int drivers_set_mac(const unsigned char mac[6]);
/* Warstwa ramkowa NIC (3.7): e1000 TX/RX (x86_64), virtio-net
   mmio TX/RX (ARM/ARM64), polling. Dla stacku TCP/IP. */
int drivers_net_hw_init(void);
int drivers_net_send(const unsigned char *frame, int len);
int drivers_net_recv(unsigned char *buf, int max); /* 0 = brak ramki */
unsigned long long drivers_net_ms(void);
void drivers_net_debug(char *out, int max);
void drivers_net_stats(unsigned long long *rx, unsigned long long *tx);
int drivers_mac_permanent(unsigned char mac[6]);
void drivers_wlan_info(struct radio_info *out);
unsigned long long drivers_uptime_seconds(void);
const char *drivers_cpu_name(void);
void drivers_counts(int *active, int *total);
unsigned drivers_fb_bar(void);   /* BAR0 VGA (x86_64), 0 = brak */

/* --- dyski i czas (0.6): testdisk/gparted, pasek z zegarem --- */
struct disk_info {
    int present;              /* wykryto dysk ATA/virtio-blk */
    int readable;             /* umiemy czytac sektory (ATA PIO) */
    unsigned sectors;         /* rozmiar w sektorach 512 B */
    char model[44];
    char kind[24];            /* "ATA PIO" / "virtio-blk" */
};
void drivers_disk_info(struct disk_info *out);
/* Odczyt jednego sektora 512 B (tylko odczyt, nigdy zapis).
   Zwraca 1 = OK. */
int drivers_disk_read_sector(unsigned lba, unsigned char buf[512]);
/* Dyski ATA master(0)/slave(1): info, odczyt i zapis sektorow
   (zapis uzywany przez instalator GUI na dysk docelowy). */
void drivers_disk_info_n(int drive, struct disk_info *out);
int drivers_disk_read_sector_drive(int drive, unsigned lba,
                                   unsigned char buf[512]);
int drivers_disk_write_sector_drive(int drive, unsigned lba,
                                    const unsigned char buf[512]);
/* "2026-12-19 00:53" czasu lokalnego w wybranej strefie
   (RTC/NTP trzymaja UTC, pasek pokazuje czas lokalny),
   0 = RTC niedostepny. */
int drivers_datetime_str(char *dst, int max);

/* --- strefa czasowa zegara (4.7) ---
   Domyslnie Europe/Warsaw. RTC (CMOS/PL031) i NTP daja UTC;
   czas lokalny = UTC + przesuniecie strefy z regula czasu
   letniego (DST) dla stref, ktore go maja. Wybor zyje w RAM
   (live), zmiana: clock/timezone (sudo), GUI Zegar. */
int drivers_timezone_count(void);
const char *drivers_timezone_name_at(int i);
const char *drivers_timezone_name(void);       /* wybrana */
int drivers_timezone_set(const char *name);    /* 1 = ustawiono */
int drivers_timezone_offset_minutes(void);     /* biezace, z DST */
int drivers_timezone_offset_at(int i);         /* dla listy stref */
const char *drivers_timezone_abbr(void);       /* CET/CEST/UTC... */
const char *drivers_timezone_abbr_at(int i);
int drivers_timezone_is_dst(void);
int drivers_utc_epoch(unsigned *epoch);        /* RTC albo NTP */
void drivers_set_utc_epoch(unsigned epoch);    /* synchronizacja NTP */
int drivers_format_epoch(char *dst, int max, unsigned epoch,
                         int local); /* "YYYY-MM-DD HH:MM:SS" */

#endif

/* Menedzer urzadzen (1.1) */
int drivers_device_lines(char lines[][72], int max);
int drivers_set_enabled(const char *name, int on);

/* --- dzwiek i wykrywanie sprzetu (3.0/3.1) --- */
struct sound_info {
    int present;              /* karta PCI AC97/HDA albo virtio-sound */
    int pc_speaker;           /* PC speaker (x86_64, PIT kanal 2) */
    unsigned vendor, device;
    unsigned bar0, bar1;      /* AC97: NAM/NABM; HDA: MMIO */
    int volume;               /* 0..100 */
    int muted;
    char kind[28];            /* AC97 / Intel HDA / virtio-sound */
    char name[56];
};
void drivers_sound_info(struct sound_info *out);
int drivers_sound_set_volume(int volume);   /* -1 = tylko odczyt */
int drivers_sound_set_mute(int muted);
/* PCM 48 kHz 16-bit stereo przez AC97 DMA (x86_64); 1 = DCH. */
int drivers_sound_play_pcm(const short *stereo, int frames);
/* Dzwiek startowy (4.3): prywatny glos Armaniego z private/
   (poza publicznym repo), AC97 DMA + poll z petli glownej.
   Komenda: startup-sound on|off|play|stop|status. */
void drivers_startup_sound_boot(void);
int drivers_startup_sound_enabled(void);
void drivers_startup_sound_set_enabled(int on);
void drivers_startup_sound_poll(void);
/* Dzwiek zamykania (6.5): syntezowane pohukiwanie sowy
   (dwa tony 392 i 349 Hz z obwiednia, AC97 DMA 48 kHz)
   przy halt/shutdown/reboot. Domyslnie wlaczony, mute
   respektowany, ustawienie trwale na JRK (persist.c).
   Komenda: shutdown-sound on|off|play|stop|status.
   before_power gra i czeka na koniec DMA (z timeoutem)
   przed zatrzymaniem/resetem; bez AC97 uczciwy komunikat. */
void drivers_shutdown_sound_before_power(const char *what);
int drivers_shutdown_sound_enabled(void);
void drivers_shutdown_sound_set_enabled(int on);
void drivers_shutdown_sound_poll(void);
/* Raport wykrytego sprzetu i dobranych sterownikow (live/instalator). */
int drivers_hardware_lines(char lines[][72], int max);
void drivers_hardware_summary(char *dst, int max);
void drivers_rescan(void);    /* ponowne wykrywanie calego sprzetu */
/* Dopasowanie HWID z pliku .inf do wykrytego urzadzenia PCI. */
int drivers_match_pci(unsigned vendor, unsigned device);
/* Rejestracja sterownika z .inf: newest-wins, bez dublowania.
   Zwraca 1 = zainstalowano/zaktualizowano, 0 = duplikat starszy/rowny. */
int drivers_register_inf(const char *name, const char *cls,
                         unsigned version, const char *detail);
