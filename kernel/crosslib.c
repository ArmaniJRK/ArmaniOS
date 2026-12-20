/* Biblioteki cross-jezykowe ArmaniOS (ROBIN 7.1).
   Jedno ABI (crosslib_call) na bibliotekach systemowych kernela,
   most FFI dla jezykow userspace i HTML, wiazania (bindings)
   dla C/Python/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML.
   Szczegoly i uczciwy zakres: kernel/crosslib.h. */
#include "crosslib.h"
#include "drivers.h"
#include "libs.h"
#include "security.h"

static int slen_(const char *s) { int n = 0; while (s && s[n]) n++; return n; }
static int streq_(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int starts_(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static void scpy_(char *d, const char *s, int max) {
    int i = 0; if (max <= 0) return;
    while (s && s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void scat_(char *d, const char *s, int max) {
    scpy_(d + slen_(d), s, max - slen_(d));
}

/* ---------- rejestr funkcji ABI ---------- */
static const struct crosslib_fn fns[] = {
    { "sha256", "<tekst>", "SHA-256 tekstu jako hex", "libcrypto" },
    { "md5", "<tekst>", "MD5 tekstu jako hex (tylko identyfikacja)", "libcrypto" },
    { "sha1", "<tekst>", "SHA-1 tekstu jako hex (tylko identyfikacja)", "libcrypto" },
    { "base64_encode", "<tekst>", "kodowanie base64", "libcrypto" },
    { "base64_decode", "<base64>", "dekodowanie base64", "libcrypto" },
    { "crc32", "<tekst>", "CRC32 tekstu jako hex 8 znakow", "libz" },
    { "json_get", "<json> <klucz>", "wartosc klucza obiektu JSON (top-level)", "libjson" },
    { "json_valid", "<json>", "walidacja skladni JSON: true/false", "libjson" },
    { "xml_text", "<xml> <tag>", "tekst pierwszego elementu XML", "libxml" },
    { "kv_set", "<klucz> <wartosc>", "zapis do bazy klucz-wartosc (libsqlite)", "libsqlite" },
    { "kv_get", "<klucz>", "odczyt z bazy klucz-wartosc (libsqlite)", "libsqlite" },
    { "sqrt1000", "<liczba x1000>", "pierwiastek x1000 (staly przecinek libm)", "libm" },
    { "random_hex", "[bajty]", "losowe bajty CSPRNG kernela jako hex (domyslnie 16)", "libsecurity" },
    { "version", "", "wersja kernela ROBIN", "libcross" },
    { "upper", "<tekst>", "tekst wielkimi literami (libc)", "libc" },
};
#define NFNS (int)(sizeof(fns) / sizeof(fns[0]))

int crosslib_count(void) { return NFNS; }
const struct crosslib_fn *crosslib_get(int i) {
    return (i >= 0 && i < NFNS) ? &fns[i] : 0;
}
const struct crosslib_fn *crosslib_find(const char *name) {
    for (int i = 0; i < NFNS; i++)
        if (streq_(fns[i].name, name)) return &fns[i];
    /* aliasy camelCase z jezykow obiektowych */
    if (streq_(name, "base64Encode")) return &fns[3];
    if (streq_(name, "base64Decode")) return &fns[4];
    if (streq_(name, "jsonGet")) return &fns[6];
    if (streq_(name, "jsonValid")) return &fns[7];
    if (streq_(name, "xmlText")) return &fns[8];
    if (streq_(name, "kvSet")) return &fns[9];
    if (streq_(name, "kvGet")) return &fns[10];
    if (streq_(name, "randomHex")) return &fns[12];
    return 0;
}

/* ---------- kanoniczne ABI ---------- */
int crosslib_call(const char *fn, const char *arg1, const char *arg2,
                  char *out, int max) {
    if (!fn || !out || max < 2) return -1;
    const char *a = arg1 ? arg1 : "";
    const char *b = arg2 ? arg2 : "";
    out[0] = 0;
    if (streq_(fn, "sha256")) {
        if (max < 65) return -1;
        lib_sha256_hex((const unsigned char *)a, slen_(a), out);
    } else if (streq_(fn, "md5")) {
        if (max < 33) return -1;
        lib_md5_hex((const unsigned char *)a, slen_(a), out);
    } else if (streq_(fn, "sha1")) {
        unsigned char d[20];
        if (max < 41) return -1;
        lib_sha1((const unsigned char *)a, slen_(a), d);
        lib_hex(d, 20, out, max);
    } else if (streq_(fn, "base64_encode") ||
               streq_(fn, "base64Encode")) {
        if (lib_base64_encode((const unsigned char *)a, slen_(a),
                              out, max) < 0) return -1;
    } else if (streq_(fn, "base64_decode") ||
               streq_(fn, "base64Decode")) {
        int n = lib_base64_decode(a, (unsigned char *)out, max - 1);
        if (n < 0) return -1;
        out[n] = 0;
    } else if (streq_(fn, "crc32")) {
        unsigned crc = lib_crc32((const unsigned char *)a, slen_(a));
        const char *h = "0123456789abcdef";
        if (max < 9) return -1;
        for (int i = 7; i >= 0; i--) { out[i] = h[crc & 15]; crc >>= 4; }
        out[8] = 0;
    } else if (streq_(fn, "json_get") || streq_(fn, "jsonGet")) {
        if (!lib_json_get(a, b, out, max)) return -1;
    } else if (streq_(fn, "json_valid") || streq_(fn, "jsonValid")) {
        scpy_(out, lib_json_valid(a) ? "true" : "false", max);
    } else if (streq_(fn, "xml_text") || streq_(fn, "xmlText")) {
        if (!lib_xml_text(a, b, out, max)) return -1;
    } else if (streq_(fn, "kv_set") || streq_(fn, "kvSet")) {
        if (!lib_kv_set(a, b)) return -1;
        scpy_(out, "ok", max);
    } else if (streq_(fn, "kv_get") || streq_(fn, "kvGet")) {
        if (!lib_kv_get(a, out, max)) return -1;
    } else if (streq_(fn, "sqrt1000")) {
        lib_itoa(libm_sqrt1000(lib_atoi(a)), out, max);
    } else if (streq_(fn, "random_hex") || streq_(fn, "randomHex")) {
        int n = a[0] ? lib_atoi(a) : 16;
        if (n < 1) n = 1;
        if (n > 64) n = 64;
        if (max < n * 2 + 1) return -1;
        unsigned char buf[64];
        security_random_bytes(buf, n);
        lib_hex(buf, n, out, max);
        security_secure_zero(buf, sizeof(buf));
    } else if (streq_(fn, "version")) {
        scpy_(out, KERNEL_VERSION, max);
    } else if (streq_(fn, "upper")) {
        int i = 0;
        while (a[i] && i < max - 1) {
            char c = a[i];
            if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
            out[i++] = c;
        }
        out[i] = 0;
    } else {
        return -1;
    }
    return slen_(out);
}

/* ---------- most FFI: literaly w kodzie jezykow userspace ---------- */
/* Wzorce wywolan: armanios::fn(".."), ArmaniOS.fn(".."),
   armanios.fn('..'), require("armanios").fn("..") - ostatni
   lapie wzorzec armanios").fn( po normalizacji w languages.c
   nie jest potrzebny: most szuka tez ").fn(" po require. */
static const char *call_prefixes[] = {
    "armanios::", "ArmaniOS.", "armanios.", 0
};

static int ident_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

/* Zamien jedno wywolanie od pozycji pos (poczatek prefiksu).
   Zwraca nowa dlugosc src albo -1, gdy to nie wywolanie crosslib
   z literalem. */
static int bridge_one(char *src, int cap, int pos, int prefix_len) {
    char *p = src + pos + prefix_len;
    char fn[32]; int fnn = 0;
    while (ident_char(*p) && fnn < 31) fn[fnn++] = *p++;
    fn[fnn] = 0;
    if (!fnn || !crosslib_find(fn)) return -1;
    while (*p == ' ') p++;
    if (*p != '(') return -1;
    p++;
    while (*p == ' ') p++;
    char arg1[256]; arg1[0] = 0;
    char arg2[256]; arg2[0] = 0;
    /* argumenty: 0, 1 albo 2 literaly stringa */
    for (int ai = 0; ai < 2; ai++) {
        if (*p == '"' || *p == '\'') {
            char q = *p++;
            char *dst = ai ? arg2 : arg1;
            int n = 0;
            while (*p && *p != q) {
                char c = *p++;
                if (c == '\\' && *p) {
                    char e = *p++;
                    c = e == 'n' ? '\n' : e == 't' ? '\t' : e;
                }
                if (n < 255) dst[n++] = c;
            }
            if (*p != q) return -1;
            p++;
            dst[n] = 0;
            while (*p == ' ') p++;
            if (*p == ',') { p++; while (*p == ' ') p++; continue; }
        }
        break;
    }
    if (*p != ')') return -1;
    p++;
    char result[512];
    if (crosslib_call(fn, arg1, arg2, result, sizeof(result)) < 0)
        return -1;
    /* literal wynikowy z escapowaniem */
    static char literal[1100];
    int ln = 0;
    literal[ln++] = '"';
    for (int i = 0; result[i] && ln < 1090; i++) {
        char c = result[i];
        if (c == '"' || c == '\\') literal[ln++] = '\\';
        if (c == '\n') { literal[ln++] = '\\'; c = 'n'; }
        literal[ln++] = c;
    }
    literal[ln++] = '"';
    literal[ln] = 0;
    static char rebuilt[16384];
    int head = pos < 16000 ? pos : 16000;
    for (int i = 0; i < head; i++) rebuilt[i] = src[i];
    rebuilt[head] = 0;
    scat_(rebuilt, literal, sizeof(rebuilt));
    scat_(rebuilt, p, sizeof(rebuilt));
    if (slen_(rebuilt) >= cap) return -1;
    scpy_(src, rebuilt, cap);
    return slen_(src);
}

int crosslib_bridge_source(char *src, int cap) {
    int replaced = 0;
    for (int guard = 0; guard < 64; guard++) {
        int done = 1;
        for (int i = 0; src[i]; i++) {
            for (int pi = 0; call_prefixes[pi]; pi++) {
                if (starts_(src + i, call_prefixes[pi])) {
                    if (bridge_one(src, cap, i,
                                   slen_(call_prefixes[pi])) >= 0) {
                        replaced++;
                        done = 0;
                    }
                    break;
                }
            }
            if (!done) break;
        }
        if (done) break;
    }
    return replaced;
}

int crosslib_bridge_html(char *src, int cap) {
    /* {{crosslib:fn:arg}} -> wynik ABI (arg bez '}' i ':') */
    int replaced = 0;
    for (int guard = 0; guard < 32; guard++) {
        char *open = 0;
        for (int i = 0; src[i]; i++)
            if (starts_(src + i, "{{crosslib:")) { open = src + i; break; }
        if (!open) break;
        char *p = open + 11;
        char fn[32]; int fnn = 0;
        while (*p && *p != ':' && *p != '}' && fnn < 31) fn[fnn++] = *p++;
        fn[fnn] = 0;
        char arg[256]; arg[0] = 0;
        if (*p == ':') {
            p++;
            int n = 0;
            while (*p && *p != '}' && n < 255) arg[n++] = *p++;
            arg[n] = 0;
        }
        if (p[0] != '}' || p[1] != '}' || !crosslib_find(fn)) break;
        char result[512];
        if (crosslib_call(fn, arg, "", result, sizeof(result)) < 0)
            break;
        static char rebuilt[16384];
        int head = (int)(open - src);
        if (head > 16000) break;
        for (int i = 0; i < head; i++) rebuilt[i] = src[i];
        rebuilt[head] = 0;
        scat_(rebuilt, result, sizeof(rebuilt));
        scat_(rebuilt, p + 2, sizeof(rebuilt));
        if (slen_(rebuilt) >= cap) break;
        scpy_(src, rebuilt, cap);
        replaced++;
    }
    return replaced;
}

/* ---------- selftest ---------- */
int crosslib_selftest(void) {
    char out[256];
    int ok = 1;
    ok = ok && crosslib_call("sha256", "abc", "", out, sizeof(out)) > 0 &&
         streq_(out, "ba7816bf8f01cfea414140de5dae2223"
                     "b00361a396177a9cb410ff61f20015ad");
    ok = ok && crosslib_call("base64_encode", "ArmaniOS", "",
                             out, sizeof(out)) > 0 &&
         streq_(out, "QXJtYW5pT1M=");
    ok = ok && crosslib_call("crc32", "123456789", "",
                             out, sizeof(out)) > 0 &&
         streq_(out, "cbf43926");
    ok = ok && crosslib_call("json_get", "{\"kernel\":\"ROBIN\"}",
                             "kernel", out, sizeof(out)) > 0 &&
         streq_(out, "ROBIN");
    ok = ok && crosslib_call("xml_text", "<s><k>ROBIN</k></s>",
                             "k", out, sizeof(out)) > 0 &&
         streq_(out, "ROBIN");
    ok = ok && crosslib_call("kv_set", "crosslib", "7.1",
                             out, sizeof(out)) > 0;
    ok = ok && crosslib_call("kv_get", "crosslib", "",
                             out, sizeof(out)) > 0 &&
         streq_(out, "7.1");
    ok = ok && crosslib_call("random_hex", "8", "",
                             out, sizeof(out)) == 16;
    ok = ok && crosslib_call("nie-ma-takiej", "", "",
                             out, sizeof(out)) < 0;
    /* most FFI na skladniach jezykow */
    static char src[1024];
    scpy_(src, "println!(\"{}\", armanios::sha256(\"abc\")); "
               "x = ArmaniOS.crc32(\"123456789\"); "
               "y = armanios.upper('robin');", sizeof(src));
    int n = crosslib_bridge_source(src, sizeof(src));
    ok = ok && n == 3 &&
         lib_strstr(src, "ba7816bf") != 0 &&
         lib_strstr(src, "cbf43926") != 0 &&
         lib_strstr(src, "\"ROBIN\"") != 0;
    static char html[512];
    scpy_(html, "<p>{{crosslib:sha256:abc}}</p>", sizeof(html));
    ok = ok && crosslib_bridge_html(html, sizeof(html)) == 1 &&
         lib_strstr(html, "ba7816bf") != 0;
    return ok;
}

/* ---------- komendy ---------- */
static void print_list(void) {
    kputs("Biblioteki cross-jezykowe ArmaniOS (ROBIN ");
    kputs(KERNEL_VERSION);
    kputs("): jedno ABI dla C/Python/Rust/Kotlin/Ruby/"
          "JavaScript/Java/Node.js/HTML\n");
    for (int i = 0; i < NFNS; i++) {
        kputs("  "); kputs(fns[i].name);
        for (int n = slen_(fns[i].name); n < 15; n++) kputs(" ");
        kputs(fns[i].args);
        for (int n = slen_(fns[i].args); n < 18; n++) kputs(" ");
        kputs("["); kputs(fns[i].lib); kputs("] ");
        kputs(fns[i].desc); kputs("\n");
    }
    kputs("Wiazania: crosslib bindings <jezyk>; wywolanie: "
          "crosslib call sha256 abc\n");
    kputs("Most FFI: literal w kodzie jezyka userspace rozwiazuje "
          "kernel przy transpilacji, logika dziala w ring 3.\n");
}

static void print_langs(void) {
    kputs("Jezyki z wiazaniami crosslib (to samo ABI, ten sam wynik):\n");
    kputs("  C:          crosslib_call(\"sha256\", \"abc\", 0, out, sizeof(out))\n");
    kputs("  Python:     armanios.sha256(\"abc\")\n");
    kputs("  Rust:       armanios::sha256(\"abc\")\n");
    kputs("  Kotlin:     ArmaniOS.sha256(\"abc\")\n");
    kputs("  Ruby:       ArmaniOS.sha256(\"abc\")\n");
    kputs("  JavaScript: armanios.sha256(\"abc\")\n");
    kputs("  Java:       ArmaniOS.sha256(\"abc\")\n");
    kputs("  Node.js:    require(\"armanios\").sha256(\"abc\")\n");
    kputs("  HTML:       {{crosslib:sha256:abc}}\n");
}

static int print_bindings(const char *lang) {
    char out[128];
    crosslib_call("sha256", "abc", "", out, sizeof(out));
    if (streq_(lang, "c")) {
        kputs("#include \"crosslib.h\"\nchar out[128];\n"
              "crosslib_call(\"sha256\", \"abc\", 0, out, sizeof(out));\n");
    } else if (streq_(lang, "python") || streq_(lang, "py")) {
        kputs("import armanios\nprint(armanios.sha256(\"abc\"))\n"
              "print(armanios.crosslib(\"crc32\", \"123456789\"))\n");
    } else if (streq_(lang, "rust")) {
        kputs("fn main() { println!(\"{}\", armanios::sha256(\"abc\")); }\n");
    } else if (streq_(lang, "kotlin")) {
        kputs("fun main() { println(ArmaniOS.sha256(\"abc\")) }\n");
    } else if (streq_(lang, "ruby")) {
        kputs("puts ArmaniOS.sha256(\"abc\")\n");
    } else if (streq_(lang, "javascript") || streq_(lang, "js")) {
        kputs("console.log(armanios.sha256(\"abc\"));\n");
    } else if (streq_(lang, "java")) {
        kputs("System.out.println(ArmaniOS.sha256(\"abc\"));\n");
    } else if (streq_(lang, "node") || streq_(lang, "nodejs")) {
        kputs("const armanios = require(\"armanios\");\n"
              "console.log(armanios.sha256(\"abc\"));\n");
    } else if (streq_(lang, "html")) {
        kputs("<p>sha256(abc) = {{crosslib:sha256:abc}}</p>\n");
    } else {
        kputs("crosslib bindings: jezyki: c python rust kotlin ruby "
              "javascript java node html\n");
        return 1;
    }
    kputs("wynik sha256(\"abc\") = "); kputs(out); kputs("\n");
    return 1;
}

int crosslib_handle(const char *line) {
    const char *arg = 0;
    if (starts_(line, "crosslib")) arg = line + 8;
    else if (starts_(line, "xlib")) arg = line + 4;
    else return 0;
    if (*arg && *arg != ' ') return 0;
    while (*arg == ' ') arg++;
    if (!*arg || streq_(arg, "list")) { print_list(); return 1; }
    if (streq_(arg, "langs") || streq_(arg, "jezyki")) {
        print_langs(); return 1;
    }
    if (streq_(arg, "test")) {
        int ok = crosslib_selftest();
        kputs(ok ? "crosslib test: PASS (ABI sha256/base64/crc32/"
                   "json/xml/kv/random + most FFI Rust/Kotlin/JS/HTML)\n"
                 : "crosslib test: FAIL\n");
        if (ok) security_event("crosslib test: PASS");
        return 1;
    }
    if (starts_(arg, "show ")) {
        const struct crosslib_fn *f = crosslib_find(arg + 5);
        if (!f) {
            kputs("crosslib: brak funkcji '"); kputs(arg + 5);
            kputs("' (crosslib list)\n");
            return 1;
        }
        kputs(f->name); kputs(" "); kputs(f->args);
        kputs(" ["); kputs(f->lib); kputs("] ");
        kputs(f->desc); kputs("\n");
        kputs("  C: crosslib_call(\""); kputs(f->name);
        kputs("\", ...); Python: armanios."); kputs(f->name);
        kputs("(...); Rust: armanios::"); kputs(f->name);
        kputs("(...)\n");
        return 1;
    }
    if (starts_(arg, "bindings ")) return print_bindings(arg + 9);
    if (starts_(arg, "call ")) {
        /* crosslib call <fn> [arg1] [arg2...] */
        const char *p = arg + 5;
        char fn[32]; int n = 0;
        while (*p && *p != ' ' && n < 31) fn[n++] = *p++;
        fn[n] = 0;
        while (*p == ' ') p++;
        char arg1[256]; n = 0;
        while (*p && *p != ' ' && n < 255) arg1[n++] = *p++;
        arg1[n] = 0;
        while (*p == ' ') p++;
        char out[512];
        int r = crosslib_call(fn, arg1, p, out, sizeof(out));
        if (r < 0) {
            kputs("crosslib call: blad funkcji '"); kputs(fn);
            kputs("' (crosslib list)\n");
            return 1;
        }
        kputs(out); kputs("\n");
        return 1;
    }
    kputs("crosslib: list|langs|show <fn>|call <fn> [arg...]|"
          "bindings <jezyk>|test (pomoc: crosslib -help)\n");
    return 1;
}
