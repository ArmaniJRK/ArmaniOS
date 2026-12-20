#ifndef LIBS_H
#define LIBS_H

/* Biblioteki systemowe ArmaniOS (kernel ROBIN 3.9).
   Zadanie Armaniego: "Dodaj wszystkie biblioteki, ktorych
   brakuje w systemie, a sa potrzebne". Kazda biblioteka ma
   REALNA minimalna implementacje w kernelu (nie sam wpis
   w rejestrze), ale zadna nie udaje pelnego odpowiednika
   z Linuxa - zakres kazdej jest opisany w rejestrze
   (komenda libs show <nazwa>) i w README.
   Dostep: programy C (API lib_* ponizej), Python (moduly
   hashlib/base64/sqlite3/urllib/socket/ssl/xml/image),
   agenci AI (agentlib: armanios.libs / armanios.vt oraz
   komendy shella przez uprawnienia per agent + audyt). */

void kputs(const char *s);

/* ---------- rejestr bibliotek ---------- */
struct sys_lib {
    const char *name;     /* np. "libcrypto" */
    const char *version;  /* wersja biblioteki ArmaniOS */
    const char *desc;     /* opis po polsku (ASCII) */
    const char *api;      /* glowne funkcje / modul Python */
    const char *scope;    /* uczciwy zakres i ograniczenia */
};
int libs_count(void);
const struct sys_lib *libs_get(int i);
const struct sys_lib *libs_find(const char *name);

/* Komendy: libs [list|show <nazwa>|test [nazwa|all]],
   sha256sum/md5sum [-s tekst|<plik JRK>].
   Zwraca 1, jesli linia byla jedna z nich. */
int libs_handle(const char *line);

/* ---------- libc (podstawy string/stdlib/stdio) ---------- */
int lib_strlen(const char *s);
int lib_strcmp(const char *a, const char *b);
int lib_strncmp(const char *a, const char *b, int n);
char *lib_strcpy(char *d, const char *s, int max);
char *lib_strcat(char *d, const char *s, int max);
const char *lib_strstr(const char *hay, const char *needle);
void *lib_memcpy(void *d, const void *s, int n);
void *lib_memset(void *d, int v, int n);
int lib_memcmp(const void *a, const void *b, int n);
int lib_atoi(const char *s);
void lib_itoa(int v, char *dst, int max);
/* printf-lite: %s %d %u %x %c %% (bez float, bez szerokosci). */
int lib_snprintf(char *dst, int max, const char *fmt, ...);

/* ---------- libm (staly przecinek x1000, bez FPU) ---------- */
int libm_sqrt1000(int x1000);          /* sqrt(x)*1000 */
int libm_sin1000(int rad1000);
int libm_cos1000(int rad1000);
int libm_pow_int(int base, int exp);   /* calkowite */
int libm_abs(int v);

/* ---------- libcrypto / hash ---------- */
void lib_sha256(const unsigned char *data, int len,
                unsigned char out[32]);
void lib_sha1(const unsigned char *data, int len,
              unsigned char out[20]);
void lib_md5(const unsigned char *data, int len,
             unsigned char out[16]);
/* Hex (male litery) do dst, zwraca dlugosc. */
int lib_hex(const unsigned char *data, int len, char *dst, int max);
void lib_sha256_hex(const unsigned char *data, int len, char *dst);
void lib_md5_hex(const unsigned char *data, int len, char *dst);
/* base64: zwraca dlugosc wyniku albo -1. */
int lib_base64_encode(const unsigned char *in, int len,
                      char *dst, int max);
int lib_base64_decode(const char *in, unsigned char *dst, int max);

/* ---------- libz (CRC32 + kompresja RLE) ---------- */
unsigned lib_crc32(const unsigned char *data, int len);
/* RLE: pary (licznik, bajt) dla serii >=3, escape 0x00.
   To NIE jest DEFLATE/zlib - wlasny prosty format ArmaniOS. */
int lib_rle_compress(const unsigned char *in, int len,
                     unsigned char *out, int max);
int lib_rle_decompress(const unsigned char *in, int len,
                       unsigned char *out, int max);
int lib_inflate(const unsigned char *in, int len,
                unsigned char *out, int max);
int lib_zlib_decompress(const unsigned char *in, int len,
                        unsigned char *out, int max);
int lib_gzip_decompress(const unsigned char *in, int len,
                        unsigned char *out, int max);

/* ---------- libjson (parser + generator) ---------- */
int lib_json_valid(const char *json);  /* pelna walidacja skladni */
/* Wartosc klucza obiektu najwyzszego poziomu: string albo
   liczba/bool/null jako tekst. Zwraca 1, jesli znaleziono. */
int lib_json_get(const char *json, const char *key,
                 char *dst, int max);
int lib_json_keys(const char *json);   /* klucze top-level, -1 blad */
/* Generator: escapowanie stringa do JSON (z cudzyslowami). */
int lib_json_escape(const char *s, char *dst, int max);

/* ---------- libxml (parser podstawowy) ---------- */
int lib_xml_root(const char *xml, char *dst, int max);
int lib_xml_text(const char *xml, const char *tag,
                 char *dst, int max);
int lib_xml_count(const char *xml, const char *tag);
int lib_xml_valid(const char *xml);    /* zagniezdzenie tagow */

/* ---------- libsqlite (tabela klucz-wartosc RAM + JRK) ----------
   Minimalna baza: jedna tabela w RAM, zapis/odczyt pliku
   tekstowego na JRK. To NIE jest SQLite (brak SQL JOIN,
   indeksow, transakcji) - prosty silnik KV o zgodnym
   przeznaczeniu dla malych danych programow i agentow. */
int lib_kv_set(const char *key, const char *value);
int lib_kv_get(const char *key, char *dst, int max);
int lib_kv_del(const char *key);
int lib_kv_count(void);
int lib_kv_save(const char *jrk_path); /* 1 = zapisano na JRK */
int lib_kv_load(const char *jrk_path);

/* ---------- libpng/libjpeg (naglowki i wymiary) ---------- */
int lib_image_decode_rgb(const unsigned char *data, int len,
                         unsigned char *rgb, int max,
                         int *w_out, int *h_out);
struct lib_image_info {
    char format[12];  /* PNG/JPEG/GIF/BMP/? */
    int width, height;
    int ok;
};
int lib_image_parse(const unsigned char *data, int len,
                    struct lib_image_info *out);

/* ---------- libnet / sockets (na stacku TCP/IP 3.7) ---------- */
int lib_net_configured(void);
int lib_net_http_get(const char *url, char *out, int max,
                     int *status);
/* Jedno polaczenie TCP naraz (jak stack): open/send/recv/close. */
int lib_socket_open(const char *host, int port);
int lib_socket_send(const unsigned char *data, int len);
int lib_socket_recv(unsigned char *data, int max, int timeout_ms);
void lib_socket_close(void);

/* ---------- libssl / TLS (na TLS 1.3 z 3.8) ----------
   Certyfikat serwera NIE jest weryfikowany (brak magazynu
   CA) - jak komenda tls/curl https. Tylko GET. */
int lib_ssl_https_get(const char *url, char *out, int max,
                      int *status);
const char *lib_ssl_version(void);

/* ---------- libusb / libaudio / libgui ---------- */
int lib_usb_present(char *name, int max);
int lib_audio_info(char *dst, int max);   /* opis karty + glosnosc */
int lib_audio_set_volume(int volume);     /* -1 = tylko odczyt */
int lib_gui_info(char *dst, int max);     /* framebuffer/pulpit */
int lib_gui_open_desktop(void);           /* komenda desktop */

/* ---------- libagent (rozszerzenie agentlib) ---------- */
/* Wykonaj komenda jako agent (uprawnienia + audyt). */
int lib_agent_run(const char *agent, const char *cmd);
const char *lib_agent_current(void);
int lib_agent_libs_count(void);  /* dziedziny agentlib + systemowe */

#endif
