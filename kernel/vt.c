/* VirusTotal CLI (vt / virustotal-cli), kernel ROBIN 3.9.
   Analiza lokalna offline + uczciwy raport o API online.
   Patrz vt.h. Agenci: security (agents.c), klucz/upload:
   tylko czlowiek (cmd_perm zwraca 0 dla vt apikey/upload). */
#include "vt.h"
#include "libs.h"
#include "fs.h"
#include "netstack.h"
#include "security.h"
#include "arch.h"
#include "input.h"
#include "drivers.h"

static int streq(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int starts(const char *s, const char *p) {
    int i = 0; while (p[i]) { if (s[i] != p[i]) return 0; i++; }
    return 1;
}
static void putnum(int v) {
    char b[16]; lib_itoa(v, b, sizeof(b)); kputs(b);
}

/* Klucz API: tylko RAM, bez echa przy wpisywaniu, nigdy
   nie wypisywany ani nie logowany, znika po reboot. */
static char vt_apikey[96];
static int vt_apikey_set;

/* Ostatni raport analizy (RAM) dla vt report / vt hash. */
static char last_name[96];
static char last_sha256[65];
static char last_md5[33];
static char last_verdict[96];
static int last_size, last_score, last_valid;

/* Wbudowana nieszkodliwa probka testowa (tekst, nie malware):
   zawiera marker testowy i slowa, ktore heurystyka ma wykryc,
   zeby bylo widac dzialanie analizy bez prawdziwego zagrozenia. */
static const char sample_text[] =
    "ARMANIOS-VT-TEST-SAMPLE (nieszkodliwa probka testowa)\n"
    "To nie jest malware. Plik sluzy tylko do testu analizy vt.\n"
    "Przykladowe podejrzane slowa do wykrycia przez heurystyke:\n"
    "powershell -enc, cmd.exe /c, VirtualAlloc, CreateRemoteThread,\n"
    "http://przyklad.invalid/payload, eval(, /bin/sh, wget, curl\n"
    "Koniec probki testowej ArmaniOS.\n";

static unsigned char sample_buf[8192];

static int read_sample(const char *arg, char *path_out, int max) {
    char path[96];
    if (starts(arg, "/mnt/jrk/"))
        lib_strcpy(path, arg, sizeof(path));
    else
        lib_snprintf(path, sizeof(path), "/mnt/jrk/%s", arg);
    int len = fs_jrk_read_bin(path, sample_buf, sizeof(sample_buf));
    if (len >= 0) {
        lib_strcpy(path_out, path, max);
        return len;
    }
    /* wbudowana probka z RAM, gdy JRK niezamontowany/brak pliku */
    if (streq(arg, "probka-test.txt") ||
        streq(arg, "/mnt/jrk/probka-test.txt")) {
        int n = lib_strlen(sample_text);
        lib_memcpy(sample_buf, sample_text, n);
        lib_strcpy(path_out, "probka-test.txt (wbudowana, RAM)", max);
        return n;
    }
    return -1;
}

/* Entropia Shannona x100 (0..800) bez float: log2 przez
   dlugosc bitowa + tablice mantysy co 1/16. */
static int log2_x1000(unsigned v) {
    static const int mant[16] = {
        0, 87, 170, 248, 322, 392, 459, 524,
        585, 644, 700, 754, 807, 858, 907, 954
    };
    if (!v) return 0;
    int bits = 0;
    unsigned t = v;
    while (t > 1) { t >>= 1; bits++; }
    unsigned frac = bits >= 4 ? (v >> (bits - 4)) & 15
                              : (v << (4 - bits)) & 15;
    return bits * 1000 + mant[frac];
}
static int entropy_x100(const unsigned char *data, int len) {
    if (len <= 0) return 0;
    int counts[256];
    for (int i = 0; i < 256; i++) counts[i] = 0;
    for (int i = 0; i < len; i++) counts[data[i]]++;
    /* H = log2(len) - sum(c*log2(c))/len */
    /* suma miesci sie w int (max ~8192*13000), bez div 64-bit
       (ARM32 nie ma __aeabi_ldivmod w tym kernelu) */
    int sum = 0;
    for (int i = 0; i < 256; i++)
        if (counts[i] > 1)
            sum += counts[i] * log2_x1000((unsigned)counts[i]);
    int h1000 = log2_x1000((unsigned)len) - sum / len;
    if (h1000 < 0) h1000 = 0;
    return h1000 / 10;
}

static const char *detect_type(const unsigned char *d, int len,
                               char *detail, int max) {
    detail[0] = 0;
    if (len >= 64 && d[0] == 'M' && d[1] == 'Z') {
        unsigned pe = d[60] | (d[61] << 8) | (d[62] << 16) |
                      ((unsigned)d[63] << 24);
        if (pe + 6 <= (unsigned)len && d[pe] == 'P' &&
            d[pe+1] == 'E' && d[pe+2] == 0 && d[pe+3] == 0) {
            unsigned machine = d[pe+4] | (d[pe+5] << 8);
            lib_snprintf(detail, max,
                         "PE/COFF Windows, maszyna 0x%x, PE offset %u",
                         machine, pe);
            return "wykonywalny PE (Windows .exe/.dll)";
        }
        lib_strcpy(detail, "naglowek MZ bez sygnatury PE", max);
        return "DOS MZ / uszkodzony PE";
    }
    if (len >= 20 && d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' &&
        d[3] == 'F') {
        lib_snprintf(detail, max, "ELF %s, typ %d, maszyna %d",
                     d[4] == 2 ? "64-bit" : "32-bit",
                     d[16] | (d[17] << 8), d[18] | (d[19] << 8));
        return "wykonywalny ELF (Linux)";
    }
    if (len >= 2 && d[0] == '#' && d[1] == '!') {
        int n = 0;
        while (n < len && d[n] != '\n' && n < max - 1) {
            detail[n] = (char)d[n]; n++;
        }
        detail[n] = 0;
        return "skrypt (shebang)";
    }
    struct lib_image_info img;
    if (lib_image_parse(d, len, &img)) {
        lib_snprintf(detail, max, "%s %dx%d", img.format,
                     img.width, img.height);
        return "obraz";
    }
    if (len >= 4 && lib_memcmp(d, "%PDF", 4) == 0)
        return "dokument PDF";
    if (len >= 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 &&
        d[3] == 4)
        return "archiwum ZIP (tez .docx/.jar/.apk)";
    if (len >= 4 && d[0] == 0x1f && d[1] == 0x8b)
        return "archiwum gzip";
    int printable = 0;
    for (int i = 0; i < len; i++)
        if ((d[i] >= 32 && d[i] < 127) || d[i] == '\n' ||
            d[i] == '\r' || d[i] == '\t')
            printable++;
    if (len > 0 && printable * 100 / len >= 95)
        return "tekst";
    lib_snprintf(detail, max, "drukowalne %d%%",
                 len ? printable * 100 / len : 0);
    return "dane binarne (nieznany format)";
}

static const char *keywords[] = {
    "powershell", "cmd.exe", "CreateRemoteThread", "VirtualAlloc",
    "WriteProcessMemory", "ShellExecute", "URLDownloadToFile",
    "http://", "https://", "eval(", "base64", "/bin/sh",
    "wget ", "curl ", "socket", "keylog", "ransom", "encrypt",
    "mimikatz", "sekurlsa", "reg add", "schtasks", "certutil",
};
#define NKEYWORDS (int)(sizeof(keywords) / sizeof(keywords[0]))

static int contains_ci(const unsigned char *d, int len,
                       const char *needle) {
    int nl = lib_strlen(needle);
    for (int i = 0; i + nl <= len; i++) {
        int ok = 1;
        for (int j = 0; j < nl; j++) {
            char a = (char)d[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) { ok = 0; break; }
        }
        if (ok) return 1;
    }
    return 0;
}

static int vt_analyze(const char *arg) {
    char path[128];
    int len = read_sample(arg, path, sizeof(path));
    if (len < 0) {
        kputs("vt: brak probki '"); kputs(arg);
        kputs("' (JRK: sudo mount /dev/ram0 /mnt/jrk; "
              "probka testowa: vt sample)\n");
        return 1;
    }
    char sha256[65], md5[33], sha1hex[41];
    unsigned char digest[32];
    lib_sha256_hex(sample_buf, len, sha256);
    lib_md5_hex(sample_buf, len, md5);
    lib_sha1(sample_buf, len, digest);
    lib_hex(digest, 20, sha1hex, sizeof(sha1hex));
    unsigned crc = lib_crc32(sample_buf, len);
    int ent = entropy_x100(sample_buf, len);
    char detail[128];
    const char *type = detect_type(sample_buf, len, detail,
                                   sizeof(detail));
    int eicar = contains_ci(sample_buf, len, "EICAR-STANDARD") ||
                contains_ci(sample_buf, len,
                            "X5O!P%@AP[4\\PZX54(P^)7CC)7}");
    int test_sample = contains_ci(sample_buf, len,
                                  "ARMANIOS-VT-TEST-SAMPLE");
    int hits = 0;
    char hit_list[256]; hit_list[0] = 0;
    for (int i = 0; i < NKEYWORDS; i++) {
        if (contains_ci(sample_buf, len, keywords[i])) {
            hits++;
            if (hit_list[0]) lib_strcat(hit_list, ", ",
                                        sizeof(hit_list));
            lib_strcat(hit_list, keywords[i], sizeof(hit_list));
        }
    }
    int executable = starts(type, "wykonywalny") ||
                     starts(type, "skrypt") || starts(type, "DOS");
    int score = hits * 10;
    if (executable) score += 20;
    if (ent > 700) score += 30;
    else if (ent > 600) score += 15;
    if (eicar) score = 100;
    if (score > 100) score = 100;

    kputs("VirusTotal CLI - analiza lokalna offline (probka NIE "
          "zostala wyslana)\n");
    kputs("  plik: "); kputs(path); kputs("\n");
    kputs("  rozmiar: "); putnum(len); kputs(" B\n");
    kputs("  typ: "); kputs(type);
    if (detail[0]) { kputs(" ("); kputs(detail); kputs(")"); }
    kputs("\n");
    kputs("  SHA-256: "); kputs(sha256); kputs("\n");
    kputs("  SHA-1:   "); kputs(sha1hex); kputs("\n");
    kputs("  MD5:     "); kputs(md5); kputs("\n");
    kputs("  CRC32:   0x");
    { char b[16]; lib_snprintf(b, sizeof(b), "%x", crc); kputs(b); }
    kputs("\n");
    kputs("  entropia: "); putnum(ent / 100); kputs(".");
    if (ent % 100 < 10) kputs("0");
    putnum(ent % 100); kputs(" / 8.00");
    kputs(ent > 700 ? " (wysoka: mozliwe pakowanie/szyfrowanie)\n"
                    : "\n");
    kputs("  podejrzane slowa: "); putnum(hits);
    if (hits) { kputs(" ("); kputs(hit_list); kputs(")"); }
    kputs("\n");
    const char *verdict;
    if (eicar)
        verdict = "marker testowy EICAR (nieszkodliwy plik testowy AV)";
    else if (test_sample)
        verdict = "probka testowa ArmaniOS (nieszkodliwa, slowa "
                  "podejrzane sa celowe)";
    else if (score >= 60)
        verdict = "PODEJRZANA (heurystyka lokalna, nie wyrok VT)";
    else if (score >= 30)
        verdict = "wymaga uwagi (heurystyka lokalna)";
    else
        verdict = "brak oznak zagrozenia (heurystyka lokalna)";
    kputs("  wynik heurystyki: "); putnum(score);
    kputs("/100 - "); kputs(verdict); kputs("\n");
    kputs("  VirusTotal online: ");
    if (!vt_apikey_set)
        kputs("brak klucza API (vt apikey, tylko czlowiek); "
              "analiza tylko lokalna\n");
    else if (!netstack_configured())
        kputs("klucz ustawiony, ale brak sieci (net dhcp); "
              "analiza tylko lokalna\n");
    else
        kputs("klucz i siec sa, ale stack ma tylko HTTPS GET bez "
              "naglowka x-apikey - zapytanie VT API niedostepne, "
              "probka nie wyslana\n");

    lib_strcpy(last_name, path, sizeof(last_name));
    lib_strcpy(last_sha256, sha256, sizeof(last_sha256));
    lib_strcpy(last_md5, md5, sizeof(last_md5));
    lib_strcpy(last_verdict, verdict, sizeof(last_verdict));
    last_size = len; last_score = score; last_valid = 1;
    security_event("vt: analiza lokalna probki (offline)");
    return 1;
}

static int vt_hash(const char *hash) {
    int len = lib_strlen(hash);
    int hexok = len == 32 || len == 40 || len == 64;
    for (int i = 0; hexok && i < len; i++) {
        char c = hash[i];
        hexok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                (c >= 'A' && c <= 'F');
    }
    if (!hexok) {
        kputs("vt hash: podaj hash MD5 (32), SHA-1 (40) albo "
              "SHA-256 (64 znaki hex)\n");
        return 1;
    }
    kputs("vt hash: "); kputs(hash); kputs(" (");
    kputs(len == 32 ? "MD5" : len == 40 ? "SHA-1" : "SHA-256");
    kputs(")\n");
    if (last_valid &&
        (lib_strcmp(hash, last_sha256) == 0 ||
         lib_strcmp(hash, last_md5) == 0)) {
        kputs("  znany lokalnie: "); kputs(last_name);
        kputs(", wynik "); putnum(last_score); kputs("/100 - ");
        kputs(last_verdict); kputs("\n");
        return 1;
    }
    /* hash wbudowanej probki testowej tez rozpoznajemy offline */
    char sha256[65];
    lib_sha256_hex((const unsigned char *)sample_text,
                   lib_strlen(sample_text), sha256);
    if (lib_strcmp(hash, sha256) == 0) {
        kputs("  znany lokalnie: probka-test.txt (wbudowana, "
              "nieszkodliwa)\n");
        return 1;
    }
    kputs("  nieznany lokalnie. Zapytanie VirusTotal online: ");
    if (!vt_apikey_set)
        kputs("brak klucza API (vt apikey, tylko czlowiek)\n");
    else if (!netstack_configured())
        kputs("brak sieci (net dhcp)\n");
    else
        kputs("stack ma tylko HTTPS GET bez naglowka x-apikey - "
              "VT API niedostepne, nic nie wyslano\n");
    return 1;
}

static int vt_report(void) {
    if (!last_valid) {
        kputs("vt report: brak analizy w tej sesji "
              "(vt file <plik> albo vt sample)\n");
        return 1;
    }
    kputs("VirusTotal CLI - ostatni raport lokalny:\n");
    kputs("  plik: "); kputs(last_name); kputs("\n");
    kputs("  rozmiar: "); putnum(last_size); kputs(" B\n");
    kputs("  SHA-256: "); kputs(last_sha256); kputs("\n");
    kputs("  MD5:     "); kputs(last_md5); kputs("\n");
    kputs("  wynik: "); putnum(last_score); kputs("/100 - ");
    kputs(last_verdict); kputs("\n");
    kputs("  probka nie zostala wyslana do VirusTotal "
          "(analiza offline)\n");
    return 1;
}

static int vt_sample(void) {
    int ok = fs_jrk_write("/mnt/jrk/probka-test.txt", sample_text);
    if (ok >= 0)
        kputs("vt sample: utworzono /mnt/jrk/probka-test.txt "
              "(nieszkodliwa probka testowa)\n");
    else
        kputs("vt sample: JRK niezamontowany, probka dostepna "
              "z RAM jako probka-test.txt\n");
    return vt_analyze("probka-test.txt");
}

static int vt_apikey_cmd(void) {
    /* tylko czlowiek: agents.c cmd_perm zwraca 0 dla vt apikey,
       wiec agent tu nie dotrze; klucz bez echa, tylko RAM */
    kputs("Klucz API VirusTotal (bez echa, tylko RAM, nie "
          "logowany, znika po reboot): ");
    int n = 0;
    for (;;) {
        int c = serial_poll();
        if (c < 0) c = input_poll_char();
        if (c < 0) continue;
        if (c == '\r' || c == '\n') {
            serial_putc('\r'); serial_putc('\n');
            break;
        }
        if ((c == 0x7f || c == 0x08) && n > 0) { n--; continue; }
        if (c >= 32 && c < 127 && n < (int)sizeof(vt_apikey) - 1)
            vt_apikey[n++] = (char)c;
    }
    vt_apikey[n] = 0;
    vt_apikey_set = n > 0;
    kputs(vt_apikey_set
              ? "vt: klucz API ustawiony w RAM (nie pokazywany)\n"
              : "vt: pusty klucz - usunieto klucz z RAM\n");
    security_event("vt: klucz API ustawiony w RAM (nie logowany)");
    return 1;
}

static int vt_upload(const char *arg) {
    /* arg: <plik> [POTWIERDZAM]; tylko czlowiek (cmd_perm=0) */
    char file[96]; int n = 0;
    while (arg[n] && arg[n] != ' ' && n < 95) {
        file[n] = arg[n]; n++;
    }
    file[n] = 0;
    const char *rest = arg + n;
    while (*rest == ' ') rest++;
    if (!file[0]) {
        kputs("uzycie: vt upload <plik> POTWIERDZAM\n");
        return 1;
    }
    if (!streq(rest, "POTWIERDZAM")) {
        kputs("vt upload: wysylka probki do VirusTotal wymaga "
              "wyraznej zgody czlowieka.\n");
        kputs("  Jesli na pewno: vt upload "); kputs(file);
        kputs(" POTWIERDZAM\n");
        kputs("  Domyslnie vt analizuje tylko lokalnie (vt file ");
        kputs(file); kputs("), nic nie wysyla.\n");
        return 1;
    }
    if (!vt_apikey_set) {
        kputs("vt upload: brak klucza API (vt apikey) - "
              "probka NIE wyslana\n");
        return 1;
    }
    if (!netstack_configured()) {
        kputs("vt upload: brak sieci (net dhcp) - "
              "probka NIE wyslana\n");
        return 1;
    }
    kputs("vt upload: zgoda, klucz i siec sa, ale stack sieciowy "
          "ArmaniOS ma tylko HTTP/HTTPS GET (bez POST/multipart "
          "i bez naglowka x-apikey), wiec wysylka do VirusTotal "
          "API jest niedostepna - probka NIE wyslana.\n");
    security_event("vt upload: proba wysylki, brak POST w stacku, "
                   "probka nie wyslana");
    return 1;
}

static int vt_status(void) {
    kputs("VirusTotal CLI (vt/virustotal-cli), kernel ROBIN ");
    kputs(KERNEL_VERSION); kputs("\n");
    kputs("  tryb: analiza lokalna offline (hash/typ/entropia/"
          "heurystyka)\n");
    kputs("  klucz API: ");
    kputs(vt_apikey_set ? "ustawiony w RAM (nie pokazywany)\n"
                        : "brak (vt apikey, tylko czlowiek)\n");
    kputs("  siec: ");
    kputs(netstack_configured() ? "skonfigurowana (DHCP)\n"
                                : "brak (net dhcp)\n");
    kputs("  online VT API: niedostepne (stack: tylko HTTPS GET "
          "bez x-apikey/POST) - uczciwie, bez udawania\n");
    kputs("  agenci AI: analiza z uprawnieniem security, odmowy "
          "w audycie (agents log); klucz/upload tylko czlowiek\n");
    kputs("  komendy: vt file <plik>|hash <hash>|report|sample|"
          "apikey|upload <plik> POTWIERDZAM|status\n");
    return 1;
}

int vt_handle(const char *line) {
    const char *arg = 0;
    if (streq(line, "vt") || streq(line, "virustotal-cli"))
        return vt_status();
    if (starts(line, "vt ")) arg = line + 3;
    else if (starts(line, "virustotal-cli ")) arg = line + 15;
    else return 0;
    while (*arg == ' ') arg++;
    if (streq(arg, "status")) return vt_status();
    if (streq(arg, "report")) return vt_report();
    if (streq(arg, "sample")) return vt_sample();
    if (streq(arg, "apikey")) return vt_apikey_cmd();
    if (starts(arg, "file ")) return vt_analyze(arg + 5);
    if (starts(arg, "hash ")) return vt_hash(arg + 5);
    if (starts(arg, "upload ")) return vt_upload(arg + 7);
    if (streq(arg, "upload")) return vt_upload("");
    kputs("vt: nieznana podkomenda '"); kputs(arg);
    kputs("' (vt -help)\n");
    return 1;
}
