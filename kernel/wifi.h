#ifndef WIFI_H
#define WIFI_H
/* Wi-Fi / 802.11 (ROBIN 5.4) - zakres mozliwy bez sprzetu:
   - wykrywanie kart WLAN na PCI (drivers.c, vendorzy Intel/
     Broadcom/Qualcomm-Atheros/MediaTek/Realtek/Marvell),
   - parser ramek zarzadzania 802.11 (beacon/probe response):
     SSID, BSSID, kanal (DS), zabezpieczenia RSN/WPA2,
   - WPA2-PSK: wyprowadzenie PMK PBKDF2-HMAC-SHA1 (4096 iteracji,
     wektor testowy IEEE 802.11i w selftest),
   - stan polaczenia (zadany SSID) i raport firmware.
   UCZCIWIE: kernel nie ma sterownika MAC zadnej karty Wi-Fi
   ani firmware producenta, a QEMU nie udostepnia karty WLAN -
   skan radiowy i asocjacja z AP sa niedostepne i raportowane
   wprost; parser i kryptografia sa prawdziwe i testowane. */
void kputs(const char *s);

struct wifi_ap {
    char ssid[33];
    unsigned char bssid[6];
    int channel;       /* 0 = nieznany */
    int rsn;           /* 1 = RSN/WPA2 w beaconie */
    int privacy;       /* bit privacy z capability */
};
/* Parsuj beacon/probe-response 802.11. Zwraca 1 = OK. */
int wifi_parse_beacon(const unsigned char *frame, int len,
                      struct wifi_ap *out);
/* PMK WPA2-PSK: PBKDF2-HMAC-SHA1(haslo, SSID, 4096, 32). */
void wifi_wpa2_pmk(const char *passphrase, const char *ssid,
                   unsigned char pmk[32]);
/* Selftest: syntetyczny beacon + wektor PMK 802.11i.
   Zwraca liczbe bledow. */
int wifi_selftest(void);
#endif
