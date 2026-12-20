/* Silnik przegladarki ArmaniOS (ROBIN 6.7): menedzer dokumentu
   HTML/CSS/JavaScript dla Brave i komend browser/silnik.
   x86_64: render w procesie userspace ring 3 (osadzony ELF
   user/browser_runtime.c, kanal syscall read/write); ARM/ARM64:
   ten sam silnik w kernelu jako jawny fallback. Protokol renderu
   silnika: @title/@meta/@console/@link/@button + linie L ze stylem. */
#include "browser.h"
#include "browser_engine.h"
#include "fs.h"
#include "security.h"
#include "usermode.h"

#ifdef ARCH_X86_64
#include "browser_runtime.h"   /* generowane: build/browser_runtime.h */
#endif

typedef unsigned int u32;

#define MAX_RENDER_LINES 128
#define MAX_LINKS 32
#define MAX_BUTTONS 32
#define MAX_CONSOLE_LINES 16
#define SOURCE_CAP 16384
#define INPUT_CAP 49152
#define OUTPUT_CAP 32768

struct render_line {
    char text[80];
    u32 fg, bg;
    int bold, align, size;
};
static struct render_line render_lines[MAX_RENDER_LINES];
static int render_line_n;
static char link_hrefs[MAX_LINKS][128];
static char link_labels[MAX_LINKS][64];
static int link_n;
static char button_labels[MAX_BUTTONS][64];
static int button_n;
static char console_lines_arr[MAX_CONSOLE_LINES][160];
static int console_n;
static char doc_title_buf[96];
static char doc_url[128];
static char source_buf[SOURCE_CAP];
static int source_len;
static int has_document;
static struct browser_engine_stats last_stats;
static int last_mode_ring3 __attribute__((unused));
static int last_render_failed_ring3 __attribute__((unused));

#ifdef ARCH_X86_64
static char input_buf[INPUT_CAP];
#endif
static char output_buf[OUTPUT_CAP];

static int slen_(const char *s) { int n = 0; while (s && s[n]) n++; return n; }
static int streq_(const char *a, const char *b) {
    int i = 0; while (a[i] && a[i] == b[i]) i++; return a[i] == b[i];
}
static int starts_(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static void scpy_(char *d, const char *s, int max) {
    int i = 0;
    if (max <= 0) return;
    while (s && s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
#ifdef ARCH_X86_64
static void scat_(char *d, const char *s, int max) {
    scpy_(d + slen_(d), s, max - slen_(d));
}
#endif
static int contains_(const char *hay, const char *needle) {
    int nl = slen_(needle);
    if (!nl) return 1;
    for (int i = 0; hay[i]; i++) {
        int ok = 1;
        for (int j = 0; j < nl; j++)
            if (hay[i + j] != needle[j]) { ok = 0; break; }
        if (ok) return 1;
    }
    return 0;
}
static void put_int(int v) {
    char buf[16];
    int n = 0;
    if (v < 0) { kputs("-"); v = -v; }
    if (!v) { kputs("0"); return; }
    while (v) { buf[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) { char c[2] = { buf[--n], 0 }; kputs(c); }
}
static int parse_num(const char *s) {
    int v = 0, any = 0, sign = 1;
    if (*s == '-') { sign = -1; s++; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s++ - '0'); any = 1; }
    return any ? sign * v : -1;
}

const char *browser_mode(void) {
#ifdef ARCH_X86_64
    if (last_render_failed_ring3)
        return "kernel (fallback po bledzie runtime ring 3)";
    return usermode_ring3_ready()
        ? "userspace ring 3 (statyczny ELF64, syscall read/write)"
        : "kernel (fallback; ring 3 niedostepny)";
#else
    (void)last_mode_ring3;
    return "kernel (fallback ARM/ARM64; brak ring 3/ELF x86_64)";
#endif
}

/* Strona testowa silnika: brave://engine-test i browser test. */
static const char test_page[] =
    "<!DOCTYPE html><html><head><title>Silnik Brave - test</title>"
    "<style>"
    "body { background: #102030; color: #ffffff; }"
    "h1 { text-align: center; color: #ffd700; }"
    ".hot { color: #ff5722; font-weight: bold; }"
    "#status { color: #00e676; }"
    "a { color: #40c4ff; }"
    "</style></head><body>"
    "<h1>ArmaniOS Brave</h1>"
    "<p class=\"hot\">HTML i CSS dzialaja</p>"
    "<p id=\"status\">JS jeszcze nie</p>"
    "<p><a href=\"brave://welcome\">Strona powitalna Brave</a></p>"
    "<button onclick=\"klik()\">Kliknij mnie</button>"
    "<ul><li>DOM</li><li>kaskada CSS</li><li>JavaScript</li></ul>"
    "<script>"
    "function klik() {"
    "  document.getElementById('status').textContent ="
    "    'Kliknieto przycisk (onclick JS)';"
    "  console.log('klik przycisku obsluzony');"
    "}"
    "document.getElementById('status').textContent ="
    "  'JS dziala: DOM zmieniony przez skrypt';"
    "console.log('silnik start');"
    "</script>"
    "</body></html>";
const char *browser_test_page_html(void) { return test_page; }

/* Parsowanie protokolu silnika do struktur dokumentu. */
static u32 parse_hex6(const char *s) {
    u32 v = 0;
    for (int i = 0; i < 6 && s[i]; i++) {
        int c = s[i], d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = (v << 4) | (u32)d;
    }
    return v;
}
static void parse_protocol(char *buf) {
    render_line_n = link_n = button_n = console_n = 0;
    doc_title_buf[0] = 0;
    char *p = buf;
    while (*p) {
        char *line = p;
        while (*p && *p != '\n') p++;
        if (*p == '\n') *p++ = 0;
        if (starts_(line, "@title ")) {
            scpy_(doc_title_buf, line + 7, sizeof(doc_title_buf));
        } else if (starts_(line, "@console ")) {
            if (console_n < MAX_CONSOLE_LINES)
                scpy_(console_lines_arr[console_n++], line + 9, 160);
        } else if (starts_(line, "@link ")) {
            /* @link <i> <href> <etykieta> */
            const char *q = line + 6;
            while (*q && *q != ' ') q++;
            if (*q == ' ') q++;
            const char *href = q;
            while (*q && *q != ' ') q++;
            if (link_n < MAX_LINKS) {
                int n = (int)(q - href);
                if (n > 127) n = 127;
                for (int i = 0; i < n; i++) link_hrefs[link_n][i] = href[i];
                link_hrefs[link_n][n] = 0;
                scpy_(link_labels[link_n], *q == ' ' ? q + 1 : href, 64);
                link_n++;
            }
        } else if (starts_(line, "@button ")) {
            const char *q = line + 8;
            while (*q && *q != ' ') q++;
            if (*q == ' ') q++;
            if (button_n < MAX_BUTTONS)
                scpy_(button_labels[button_n++], q, 64);
        } else if (starts_(line, "L ") && render_line_n < MAX_RENDER_LINES) {
            /* L <fg6> <bg6> <flags> <align> <size> <tekst> */
            struct render_line *l = &render_lines[render_line_n];
            const char *q = line + 2;
            l->fg = parse_hex6(q); q += 6;
            if (*q == ' ') q++;
            l->bg = parse_hex6(q); q += 6;
            if (*q == ' ') q++;
            l->bold = q[0] == 'b';
            while (*q && *q != ' ') q++;
            if (*q == ' ') q++;
            l->align = parse_num(q);
            while (*q && *q != ' ') q++;
            if (*q == ' ') q++;
            l->size = parse_num(q);
            while (*q && *q != ' ') q++;
            if (*q == ' ') q++;
            scpy_(l->text, q, sizeof(l->text));
            render_line_n++;
        }
    }
}

int browser_render_document(const char *url, const char *html, int html_len,
                            int click_button, const char *extra_js) {
    if (!html || html_len < 0) return 0;
    if (html_len > SOURCE_CAP - 1) html_len = SOURCE_CAP - 1;
    scpy_(doc_url, url ? url : "", sizeof(doc_url));
    for (int i = 0; i < html_len; i++) source_buf[i] = html[i];
    source_buf[html_len] = 0;
    source_len = html_len;

    int rendered = 0;
    last_mode_ring3 = 0;
    last_render_failed_ring3 = 0;
#ifdef ARCH_X86_64
    if (usermode_ring3_ready()) {
        /* wejscie runtime: naglowek + extra JS + HTML */
        int jslen = extra_js ? slen_(extra_js) : 0;
        if (jslen > 2047) jslen = 2047;
        char header[64];
        scpy_(header, "BROWSER1 click=", sizeof(header));
        char nb[16];
        int v = click_button, n = 0;
        if (v < 0) { scat_(header, "-", sizeof(header)); v = -v; }
        if (!v) nb[n++] = '0';
        char rev[16]; int rn = 0;
        while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
        while (rn) nb[n++] = rev[--rn];
        nb[n] = 0;
        scat_(header, nb, sizeof(header));
        scat_(header, " jslen=", sizeof(header));
        v = jslen; n = 0; rn = 0;
        if (!v) nb[n++] = '0';
        while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
        while (rn) nb[n++] = rev[--rn];
        nb[n] = 0;
        scat_(header, nb, sizeof(header));
        scat_(header, "\n", sizeof(header));
        int pos = 0;
        for (int i = 0; header[i] && pos < INPUT_CAP - 1; i++)
            input_buf[pos++] = header[i];
        for (int i = 0; i < jslen && pos < INPUT_CAP - 1; i++)
            input_buf[pos++] = extra_js[i];
        for (int i = 0; i < html_len && pos < INPUT_CAP - 1; i++)
            input_buf[pos++] = html[i];
        int out_len = 0;
        int r = usermode_run_elf_io(browser_runtime_elf,
                                    (int)browser_runtime_elf_len,
                                    "browser-runtime",
                                    input_buf, pos,
                                    output_buf, OUTPUT_CAP, &out_len);
        if (r == 0 && out_len > 0) {
            output_buf[out_len < OUTPUT_CAP ? out_len : OUTPUT_CAP - 1] = 0;
            last_mode_ring3 = 1;
            rendered = 1;
        } else {
            last_render_failed_ring3 = 1;
            kputs("browser: runtime ring 3 nieudany (exit=");
            put_int(r);
            kputs("), fallback silnika w kernelu\n");
            security_event("browser: runtime ring 3 nieudany, fallback");
        }
    }
#endif
    if (!rendered) {
        struct browser_engine_options options;
        options.click_button = click_button;
        options.extra_js = extra_js;
        int out_len = browser_engine_render(html, html_len, &options,
                                            output_buf, OUTPUT_CAP,
                                            &last_stats);
        if (out_len < 0) return 0;
        rendered = 1;
    } else {
        /* statystyki z linii @meta protokolu */
        last_stats.nodes = last_stats.rules = last_stats.scripts = 0;
        last_stats.external_scripts = last_stats.errors = 0;
        const char *m = output_buf;
        while (*m && !starts_(m, "@meta ")) {
            while (*m && *m != '\n') m++;
            if (*m == '\n') m++;
        }
        if (starts_(m, "@meta ")) {
            const char *keys[5] = { "nodes=", "rules=", "scripts=",
                                    "external=", "errors=" };
            int *dst[5] = { &last_stats.nodes, &last_stats.rules,
                            &last_stats.scripts,
                            &last_stats.external_scripts,
                            &last_stats.errors };
            for (int k = 0; k < 5; k++) {
                const char *q = m;
                while (*q && *q != '\n' && !starts_(q, keys[k])) q++;
                if (starts_(q, keys[k]))
                    *dst[k] = parse_num(q + slen_(keys[k]));
            }
        }
    }
    parse_protocol(output_buf);
    last_stats.links = link_n;
    last_stats.buttons = button_n;
    last_stats.console_lines = console_n;
    last_stats.rendered_lines = render_line_n;
    has_document = 1;
    return 1;
}
int browser_click_button(int index) {
    if (!has_document || index < 0 || index >= button_n) return 0;
    char url[128];
    scpy_(url, doc_url, sizeof(url));
    return browser_render_document(url, source_buf, source_len, index, 0);
}
int browser_run_js(const char *code) {
    if (!has_document || !code || !code[0]) return 0;
    char url[128];
    scpy_(url, doc_url, sizeof(url));
    return browser_render_document(url, source_buf, source_len, -1, code);
}
void browser_clear_document(void) {
    has_document = 0;
    render_line_n = link_n = button_n = console_n = 0;
    doc_title_buf[0] = 0;
    doc_url[0] = 0;
    source_len = 0;
}
const char *browser_doc_title(void) { return doc_title_buf; }
int browser_has_document(void) { return has_document; }
int browser_line_count(void) { return render_line_n; }
int browser_styled_line(int i, char *text, int max,
                        unsigned *fg, unsigned *bg,
                        int *bold, int *align, int *size) {
    if (i < 0 || i >= render_line_n) return 0;
    scpy_(text, render_lines[i].text, max);
    if (fg) *fg = render_lines[i].fg;
    if (bg) *bg = render_lines[i].bg;
    if (bold) *bold = render_lines[i].bold;
    if (align) *align = render_lines[i].align;
    if (size) *size = render_lines[i].size;
    return 1;
}
int browser_link_count(void) { return link_n; }
const char *browser_link_href(int i) {
    return i >= 0 && i < link_n ? link_hrefs[i] : "";
}
const char *browser_link_label(int i) {
    return i >= 0 && i < link_n ? link_labels[i] : "";
}
int browser_button_count(void) { return button_n; }
const char *browser_button_label(int i) {
    return i >= 0 && i < button_n ? button_labels[i] : "";
}
int browser_console_count(void) { return console_n; }
const char *browser_console_line(int i) {
    return i >= 0 && i < console_n ? console_lines_arr[i] : "";
}

void browser_print_status(void) {
    kputs("browser: silnik HTML/CSS/JavaScript (ROBIN 6.7)\n");
    kputs("  tryb: "); kputs(browser_mode()); kputs("\n");
    kputs("  HTML: DOM, encje, formularze; CSS: selektory "
          "tag/.klasa/#id/potomek, kaskada, style inline, kolory;\n");
    kputs("  JS: zmienne/funkcje/if/while/for, console/alert, "
          "document.getElementById/querySelector, mutacje DOM, "
          "onclick/addEventListener, setTimeout\n");
    kputs("  uczciwie: bez JIT/modulow/fetch/canvas/obrazow/wideo; "
          "skrypty zewnetrzne liczone, nie pobierane\n");
    if (has_document) {
        kputs("  dokument: "); kputs(doc_url);
        kputs(" tytul: "); kputs(doc_title_buf); kputs("\n");
        kputs("  DOM wezlow="); put_int(last_stats.nodes);
        kputs(" regul CSS="); put_int(last_stats.rules);
        kputs(" skryptow="); put_int(last_stats.scripts);
        kputs(" zewnetrznych="); put_int(last_stats.external_scripts);
        kputs(" linkow="); put_int(link_n);
        kputs(" przyciskow="); put_int(button_n);
        kputs(" bledow JS="); put_int(last_stats.errors);
        kputs(" linii="); put_int(render_line_n); kputs("\n");
    } else kputs("  dokument: brak (brave brave://engine-test)\n");
}
void browser_print_dom(void) {
    if (!has_document) {
        kputs("browser dom: brak dokumentu "
              "(brave brave://engine-test albo browser test)\n");
        return;
    }
    kputs("DOM: "); kputs(doc_url);
    kputs(" tytul=\""); kputs(doc_title_buf); kputs("\"\n");
    for (int i = 0; i < render_line_n; i++) {
        kputs("  "); kputs(render_lines[i].text); kputs("\n");
    }
    for (int i = 0; i < link_n; i++) {
        kputs("  link "); put_int(i); kputs(": ");
        kputs(link_labels[i]); kputs(" -> ");
        kputs(link_hrefs[i]); kputs("\n");
    }
    for (int i = 0; i < button_n; i++) {
        kputs("  przycisk "); put_int(i); kputs(": ");
        kputs(button_labels[i]); kputs("\n");
    }
    for (int i = 0; i < console_n; i++) {
        kputs("  console: "); kputs(console_lines_arr[i]); kputs("\n");
    }
}

static int line_contains(const char *needle) {
    for (int i = 0; i < render_line_n; i++)
        if (contains_(render_lines[i].text, needle)) return 1;
    return 0;
}
static int console_contains(const char *needle) {
    for (int i = 0; i < console_n; i++)
        if (contains_(console_lines_arr[i], needle)) return 1;
    return 0;
}
int browser_selftest(void) {
    int ok = 1;
    kputs("browser test: silnik HTML/CSS/JS, tryb: ");
    kputs(browser_mode()); kputs("\n");
    if (!browser_render_document("brave://engine-test", test_page,
                                 slen_(test_page), -1, 0)) {
        kputs("browser test: FAIL render strony testowej\n");
        return 0;
    }
    struct { const char *name; int pass; } checks[8];
    int nc = 0;
    checks[nc].name = "DOM i tytul";
    checks[nc++].pass = streq_(doc_title_buf, "Silnik Brave - test") &&
                        last_stats.nodes > 10;
    checks[nc].name = "CSS kaskada i kolory";
    checks[nc++].pass = last_stats.rules >= 5 && render_line_n > 0 &&
                        render_lines[0].bg == 0x102030;
    checks[nc].name = "JS mutacja DOM";
    checks[nc++].pass = line_contains("JS dziala: DOM zmieniony");
    checks[nc].name = "JS console.log";
    checks[nc++].pass = console_contains("silnik start");
    checks[nc].name = "linki";
    checks[nc++].pass = link_n >= 1 &&
                        streq_(link_hrefs[0], "brave://welcome");
    checks[nc].name = "przyciski";
    checks[nc++].pass = button_n >= 1 &&
                        contains_(button_labels[0], "Kliknij");
    for (int i = 0; i < nc; i++) {
        kputs("browser test: "); kputs(checks[i].name);
        kputs(checks[i].pass ? " PASS\n" : " FAIL\n");
        if (!checks[i].pass) ok = 0;
    }
    if (browser_click_button(0) &&
        line_contains("Kliknieto przycisk") &&
        console_contains("klik przycisku")) {
        kputs("browser test: onclick przycisku PASS\n");
    } else {
        kputs("browser test: onclick przycisku FAIL\n");
        ok = 0;
    }
    if (browser_run_js("document.title = 'Tytul z brave js';"
                       "console.log('extra js ok');") &&
        streq_(doc_title_buf, "Tytul z brave js") &&
        console_contains("extra js ok")) {
        kputs("browser test: brave js (extra JS) PASS\n");
    } else {
        kputs("browser test: brave js (extra JS) FAIL\n");
        ok = 0;
    }
    /* przywroc strone testowa po kliku dla GUI */
    browser_render_document("brave://engine-test", test_page,
                            slen_(test_page), -1, 0);
    kputs(ok ? "browser test: PASS (HTML/CSS/JavaScript, DOM, "
               "console, linki, przyciski, onclick)\n"
             : "browser test: FAIL\n");
    security_event(ok ? "browser: selftest silnika PASS"
                      : "browser: selftest silnika FAIL");
    return ok;
}

int browser_handle(const char *line) {
    const char *arg = 0;
    if (starts_(line, "browser")) arg = line + 7;
    else if (starts_(line, "silnik")) arg = line + 6;
    else return 0;
    if (*arg && *arg != ' ') return 0;
    while (*arg == ' ') arg++;
    if (!*arg || streq_(arg, "status")) { browser_print_status(); return 1; }
    if (streq_(arg, "test")) { browser_selftest(); return 1; }
    if (streq_(arg, "dom")) { browser_print_dom(); return 1; }
    if (streq_(arg, "links")) {
        if (!link_n) kputs("browser links: brak linkow\n");
        for (int i = 0; i < link_n; i++) {
            kputs("link "); put_int(i); kputs(": ");
            kputs(link_labels[i]); kputs(" -> ");
            kputs(link_hrefs[i]); kputs("\n");
        }
        return 1;
    }
    if (streq_(arg, "buttons")) {
        if (!button_n) kputs("browser buttons: brak przyciskow\n");
        for (int i = 0; i < button_n; i++) {
            kputs("przycisk "); put_int(i); kputs(": ");
            kputs(button_labels[i]); kputs("\n");
        }
        return 1;
    }
    if (streq_(arg, "console")) {
        if (!console_n) kputs("browser console: pusta\n");
        for (int i = 0; i < console_n; i++) {
            kputs("console: "); kputs(console_lines_arr[i]); kputs("\n");
        }
        return 1;
    }
    if (starts_(arg, "render ")) {
        const char *path = arg + 7;
        while (*path == ' ') path++;
        static char file_buf[SOURCE_CAP];
        int n = fs_jrk_read(path, file_buf, SOURCE_CAP);
        if (n <= 0) {
            kputs("browser render: nie moge odczytac ");
            kputs(path);
            kputs(" (JRK zamontowany? sudo mkfs.jrk, mount)\n");
            return 1;
        }
        if (browser_render_document(path, file_buf, n, -1, 0)) {
            kputs("browser: wyrenderowano "); kputs(path);
            kputs(" ("); kputs(browser_mode()); kputs(")\n");
            browser_print_dom();
        } else kputs("browser render: silnik odrzucil dokument\n");
        return 1;
    }
    kputs("browser: status|test|render <plik.html>|dom|links|"
          "buttons|console (pomoc: browser -help)\n");
    return 1;
}
