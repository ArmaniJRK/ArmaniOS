/* Runtime przegladarki ArmaniOS w userspace ring 3 (ROBIN 6.7).
   Statyczny ELF64 ET_EXEC pod 0x40000000, bez libc: czyta dokument
   przez syscall read=0 (int 0x80), renderuje go silnikiem
   HTML/CSS/JavaScript (kernel/browser_engine.c, ten sam kod co
   fallback kernela na ARM/ARM64) i oddaje protokol renderu przez
   write=1. Protokol wejscia: naglowek "BROWSER1 click=<n>
   jslen=<n>\n", potem jslen bajtow dodatkowego JS, potem HTML.
   Wyjscie: @title/@meta/@console/@link/@button + linie L ze stylem. */
#include "browser_engine.h"

typedef unsigned long long u64;

static char input_buf[49152];
static char output_buf[32768];
static char extra_js[2048];

static long sys3(long nr, long a, long b, long c) {
    long ret;
    __asm__ volatile("int $0x80"
                     : "=a"(ret)
                     : "a"(nr), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return ret;
}
/* Kompilator moze emitowac wywolania memset/memcpy: wlasne wersje. */
void *memset(void *dst, int v, u64 n) {
    unsigned char *d = (unsigned char *)dst;
    for (u64 i = 0; i < n; i++) d[i] = (unsigned char)v;
    return dst;
}
void *memcpy(void *dst, const void *src, u64 n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (u64 i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static int starts(const char *s, const char *p) {
    while (*p) if (*s++ != *p++) return 0;
    return 1;
}
static int parse_int(const char **pp) {
    const char *p = *pp;
    int sign = 1, v = 0;
    if (*p == '-') { sign = -1; p++; }
    while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
    *pp = p;
    return sign * v;
}

__attribute__((section(".text.start"), noreturn))
void _start(void) {
    int total = 0;
    for (;;) {
        long n = sys3(0, 0, (long)(input_buf + total),
                      (long)(sizeof(input_buf) - 1 - total));
        if (n <= 0) break;
        total += (int)n;
        if (total >= (int)sizeof(input_buf) - 1) break;
    }
    input_buf[total] = 0;
    int click = -1, jslen = 0, html_off = 0;
    if (starts(input_buf, "BROWSER1 ")) {
        const char *p = input_buf + 9;
        while (*p && *p != '\n') {
            if (starts(p, "click=")) { p += 6; click = parse_int(&p); }
            else if (starts(p, "jslen=")) { p += 6; jslen = parse_int(&p); }
            else p++;
        }
        if (*p == '\n') p++;
        html_off = (int)(p - input_buf);
        if (jslen < 0) jslen = 0;
        if (jslen > (int)sizeof(extra_js) - 1)
            jslen = (int)sizeof(extra_js) - 1;
        if (html_off + jslen > total) jslen = total - html_off;
        for (int i = 0; i < jslen; i++) extra_js[i] = input_buf[html_off + i];
        extra_js[jslen] = 0;
        html_off += jslen;
    }
    struct browser_engine_options options;
    options.click_button = click;
    options.extra_js = jslen ? extra_js : 0;
    struct browser_engine_stats stats;
    int out_len = browser_engine_render(input_buf + html_off,
                                        total - html_off, &options,
                                        output_buf, sizeof(output_buf),
                                        &stats);
    if (out_len < 0) {
        const char *err = "@console BLAD: silnik odrzucil dokument\n";
        int n = 0;
        while (err[n]) n++;
        sys3(1, 1, (long)err, n);
        sys3(60, 1, 0, 0);
    }
    int done = 0;
    while (done < out_len) {
        long n = sys3(1, 1, (long)(output_buf + done), out_len - done);
        if (n <= 0) break;
        done += (int)n;
    }
    sys3(60, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}
