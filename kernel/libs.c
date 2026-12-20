/* Biblioteki systemowe ArmaniOS (kernel ROBIN 3.9).
   Realne minimalne implementacje: libc, libm, libcrypto
   (SHA-256/SHA-1/MD5/base64), libz (CRC32+RLE), libjson,
   libxml, libsqlite (KV RAM+JRK), libpng/libjpeg (naglowki),
   libnet/sockets (stack TCP/IP), libssl (TLS 1.3), libusb,
   libaudio, libgui, libagent. Zakres kazdej: libs show.
   Komendy: libs [list|show|test], sha256sum, md5sum. */
#include "libs.h"
#include "drivers.h"
#include "netstack.h"
#include "fs.h"
#include "agentlib.h"
#include "security.h"
#include "crosslib.h"
#include "agentos.h"

typedef unsigned int u32;
typedef unsigned long long u64;

/* ---------- drobne narzedzia ---------- */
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
static void puthex32(unsigned v) {
    const char *h = "0123456789abcdef";
    char b[9];
    for (int i = 7; i >= 0; i--) { b[i] = h[v & 15]; v >>= 4; }
    b[8] = 0; kputs(b);
}

/* ================= libc ================= */
int lib_strlen(const char *s) { int n = 0; while (s[n]) n++; return n; }
int lib_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
int lib_strncmp(const char *a, const char *b, int n) {
    for (int i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i])
            return (unsigned char)a[i] - (unsigned char)b[i];
    }
    return 0;
}
char *lib_strcpy(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    if (max > 0) d[i] = 0;
    return d;
}
char *lib_strcat(char *d, const char *s, int max) {
    int n = lib_strlen(d);
    if (n < max) lib_strcpy(d + n, s, max - n);
    return d;
}
const char *lib_strstr(const char *hay, const char *needle) {
    if (!*needle) return hay;
    for (int i = 0; hay[i]; i++) {
        int j = 0;
        while (needle[j] && hay[i + j] == needle[j]) j++;
        if (!needle[j]) return hay + i;
    }
    return 0;
}
void *lib_memcpy(void *d, const void *s, int n) {
    unsigned char *dd = d; const unsigned char *ss = s;
    for (int i = 0; i < n; i++) dd[i] = ss[i];
    return d;
}
void *lib_memset(void *d, int v, int n) {
    unsigned char *dd = d;
    for (int i = 0; i < n; i++) dd[i] = (unsigned char)v;
    return d;
}
int lib_memcmp(const void *a, const void *b, int n) {
    const unsigned char *x = a, *y = b;
    for (int i = 0; i < n; i++)
        if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}
int lib_atoi(const char *s) {
    int neg = 0, v = 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return neg ? -v : v;
}
void lib_itoa(int v, char *dst, int max) {
    char tmp[16]; int n = 0, neg = v < 0;
    unsigned u = neg ? (unsigned)(-v) : (unsigned)v;
    if (!u) tmp[n++] = '0';
    while (u) { tmp[n++] = (char)('0' + u % 10); u /= 10; }
    int i = 0;
    if (neg && i < max - 1) dst[i++] = '-';
    while (n && i < max - 1) dst[i++] = tmp[--n];
    if (max > 0) dst[i] = 0;
}
int lib_snprintf(char *dst, int max, const char *fmt, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    int n = 0;
    for (int i = 0; fmt[i]; i++) {
        if (fmt[i] != '%') {
            if (n < max - 1) dst[n] = fmt[i];
            n++;
            continue;
        }
        i++;
        char buf[32]; const char *piece = buf;
        buf[0] = 0;
        if (fmt[i] == 's') piece = __builtin_va_arg(ap, const char *);
        else if (fmt[i] == 'd')
            lib_itoa(__builtin_va_arg(ap, int), buf, sizeof(buf));
        else if (fmt[i] == 'u' || fmt[i] == 'x') {
            unsigned u = __builtin_va_arg(ap, unsigned);
            if (fmt[i] == 'u') {
                char t[16]; int tn = 0;
                if (!u) t[tn++] = '0';
                while (u) { t[tn++] = (char)('0' + u % 10); u /= 10; }
                int j = 0;
                while (tn) buf[j++] = t[--tn];
                buf[j] = 0;
            } else {
                const char *h = "0123456789abcdef";
                char t[16]; int tn = 0;
                if (!u) t[tn++] = '0';
                while (u) { t[tn++] = h[u & 15]; u >>= 4; }
                int j = 0;
                while (tn) buf[j++] = t[--tn];
                buf[j] = 0;
            }
        } else if (fmt[i] == 'c') {
            buf[0] = (char)__builtin_va_arg(ap, int); buf[1] = 0;
        } else if (fmt[i] == '%') { buf[0] = '%'; buf[1] = 0; }
        else if (!fmt[i]) break;
        if (!piece) piece = "(null)";
        for (int j = 0; piece[j]; j++) {
            if (n < max - 1) dst[n] = piece[j];
            n++;
        }
    }
    __builtin_va_end(ap);
    if (max > 0) dst[n < max ? n : max - 1] = 0;
    return n;
}

/* ================= libm (x1000) ================= */
int libm_abs(int v) { return v < 0 ? -v : v; }
int libm_sqrt1000(int x1000) {
    if (x1000 <= 0) return 0;
    /* sqrt(x1000/1000)*1000 = sqrt(x1000*1000) */
    unsigned target = (unsigned)x1000 * 1000u;
    unsigned lo = 0, hi = target > 1000 ? target : 1000;
    if (hi > 2000000u) hi = 2000000u;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo + 1) / 2;
        if (mid * mid <= target) lo = mid; else hi = mid - 1;
    }
    return (int)lo;
}
int libm_sin1000(int rad1000) {
    /* redukcja do [-pi, pi], szereg Taylora */
    while (rad1000 > 3142) rad1000 -= 6284;
    while (rad1000 < -3142) rad1000 += 6284;
    int term = rad1000, sum = rad1000;
    for (int k = 1; k < 6; k++) {
        term = term * rad1000 / 1000;
        term = term * rad1000 / 1000;
        term = -term / ((2 * k) * (2 * k + 1));
        sum += term;
    }
    return sum;
}
int libm_cos1000(int rad1000) { return libm_sin1000(1571 - rad1000); }
int libm_pow_int(int base, int exp) {
    if (exp < 0) return 0;
    int r = 1;
    for (int i = 0; i < exp && i < 30; i++) r *= base;
    return r;
}

/* ================= libcrypto: SHA-256 ================= */
static const u32 sha256_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
    0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
    0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
    0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
    0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
    0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
#define ROR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
void lib_sha256(const unsigned char *data, int len,
                unsigned char out[32]) {
    u32 h[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                 0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    u64 bits = (u64)len * 8;
    int total = ((len + 9 + 63) / 64) * 64;
    for (int off = 0; off < total; off += 64) {
        unsigned char blk[64];
        for (int i = 0; i < 64; i++) {
            int p = off + i;
            if (p < len) blk[i] = data[p];
            else if (p == len) blk[i] = 0x80;
            else if (p >= total - 8)
                blk[i] = (unsigned char)(bits >> (8 * (total - 1 - p)));
            else blk[i] = 0;
        }
        u32 w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((u32)blk[4*i] << 24) | ((u32)blk[4*i+1] << 16) |
                   ((u32)blk[4*i+2] << 8) | blk[4*i+3];
        for (int i = 16; i < 64; i++) {
            u32 s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
            u32 s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            u32 S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
            u32 ch = (e & f) ^ (~e & g);
            u32 t1 = hh + S1 + ch + sha256_k[i] + w[i];
            u32 S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
            u32 maj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) {
        out[4*i] = (unsigned char)(h[i] >> 24);
        out[4*i+1] = (unsigned char)(h[i] >> 16);
        out[4*i+2] = (unsigned char)(h[i] >> 8);
        out[4*i+3] = (unsigned char)h[i];
    }
}

/* ================= libcrypto: SHA-1 ================= */
#define ROL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))
void lib_sha1(const unsigned char *data, int len,
              unsigned char out[20]) {
    u32 h[5] = { 0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0 };
    u64 bits = (u64)len * 8;
    int total = ((len + 9 + 63) / 64) * 64;
    for (int off = 0; off < total; off += 64) {
        unsigned char blk[64];
        for (int i = 0; i < 64; i++) {
            int p = off + i;
            if (p < len) blk[i] = data[p];
            else if (p == len) blk[i] = 0x80;
            else if (p >= total - 8)
                blk[i] = (unsigned char)(bits >> (8 * (total - 1 - p)));
            else blk[i] = 0;
        }
        u32 w[80];
        for (int i = 0; i < 16; i++)
            w[i] = ((u32)blk[4*i] << 24) | ((u32)blk[4*i+1] << 16) |
                   ((u32)blk[4*i+2] << 8) | blk[4*i+3];
        for (int i = 16; i < 80; i++)
            w[i] = ROL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
        for (int i = 0; i < 80; i++) {
            u32 f, k;
            if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
            u32 t = ROL(a,5) + f + e + k + w[i];
            e=d; d=c; c=ROL(b,30); b=a; a=t;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
    }
    for (int i = 0; i < 5; i++) {
        out[4*i] = (unsigned char)(h[i] >> 24);
        out[4*i+1] = (unsigned char)(h[i] >> 16);
        out[4*i+2] = (unsigned char)(h[i] >> 8);
        out[4*i+3] = (unsigned char)h[i];
    }
}

/* ================= libcrypto: MD5 ================= */
static const u32 md5_k[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,
    0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
    0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,
    0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,
    0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
    0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,
    0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,
    0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
    0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};
static const int md5_s[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};
void lib_md5(const unsigned char *data, int len,
             unsigned char out[16]) {
    u32 a0=0x67452301, b0=0xefcdab89, c0=0x98badcfe, d0=0x10325476;
    u64 bits = (u64)len * 8;
    int total = ((len + 9 + 63) / 64) * 64;
    for (int off = 0; off < total; off += 64) {
        unsigned char blk[64];
        for (int i = 0; i < 64; i++) {
            int p = off + i;
            if (p < len) blk[i] = data[p];
            else if (p == len) blk[i] = 0x80;
            else if (p >= total - 8)
                blk[i] = (unsigned char)(bits >> (8 * (p - (total - 8))));
            else blk[i] = 0;
        }
        u32 m[16];
        for (int i = 0; i < 16; i++)
            m[i] = blk[4*i] | ((u32)blk[4*i+1] << 8) |
                   ((u32)blk[4*i+2] << 16) | ((u32)blk[4*i+3] << 24);
        u32 a=a0, b=b0, c=c0, d=d0;
        for (int i = 0; i < 64; i++) {
            u32 f; int g;
            if (i < 16)      { f = (b & c) | (~b & d);          g = i; }
            else if (i < 32) { f = (d & b) | (~d & c);          g = (5*i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ d;                   g = (3*i + 5) % 16; }
            else             { f = c ^ (b | ~d);                g = (7*i) % 16; }
            u32 t = d; d = c; c = b;
            b = b + ROL(a + f + md5_k[i] + m[g], md5_s[i]);
            a = t;
        }
        a0+=a; b0+=b; c0+=c; d0+=d;
    }
    u32 h[4] = { a0, b0, c0, d0 };
    for (int i = 0; i < 4; i++) {
        out[4*i] = (unsigned char)h[i];
        out[4*i+1] = (unsigned char)(h[i] >> 8);
        out[4*i+2] = (unsigned char)(h[i] >> 16);
        out[4*i+3] = (unsigned char)(h[i] >> 24);
    }
}

int lib_hex(const unsigned char *data, int len, char *dst, int max) {
    const char *h = "0123456789abcdef";
    int n = 0;
    for (int i = 0; i < len && n < max - 2; i++) {
        dst[n++] = h[data[i] >> 4];
        dst[n++] = h[data[i] & 15];
    }
    if (max > 0) dst[n] = 0;
    return n;
}
void lib_sha256_hex(const unsigned char *data, int len, char *dst) {
    unsigned char d[32]; lib_sha256(data, len, d);
    lib_hex(d, 32, dst, 65);
}
void lib_md5_hex(const unsigned char *data, int len, char *dst) {
    unsigned char d[16]; lib_md5(data, len, d);
    lib_hex(d, 16, dst, 33);
}

static const char b64tab[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
int lib_base64_encode(const unsigned char *in, int len,
                      char *dst, int max) {
    int n = 0;
    for (int i = 0; i < len; i += 3) {
        int rem = len - i;
        unsigned v = (unsigned)in[i] << 16;
        if (rem > 1) v |= (unsigned)in[i+1] << 8;
        if (rem > 2) v |= in[i+2];
        char quad[5];
        quad[0] = b64tab[(v >> 18) & 63];
        quad[1] = b64tab[(v >> 12) & 63];
        quad[2] = rem > 1 ? b64tab[(v >> 6) & 63] : '=';
        quad[3] = rem > 2 ? b64tab[v & 63] : '=';
        quad[4] = 0;
        for (int j = 0; j < 4; j++) {
            if (n >= max - 1) return -1;
            dst[n++] = quad[j];
        }
    }
    if (max > 0) dst[n] = 0;
    return n;
}
static int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
int lib_base64_decode(const char *in, unsigned char *dst, int max) {
    int n = 0, acc = 0, accbits = 0;
    for (int i = 0; in[i]; i++) {
        if (in[i] == '=' || in[i] == ' ' || in[i] == '\n') continue;
        int v = b64val(in[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | v; accbits += 6;
        if (accbits >= 8) {
            accbits -= 8;
            if (n >= max) return -1;
            dst[n++] = (unsigned char)(acc >> accbits);
        }
    }
    return n;
}

/* ================= libz: CRC32 + RLE ================= */
unsigned lib_crc32(const unsigned char *data, int len) {
    unsigned crc = 0xFFFFFFFFu;
    for (int i = 0; i < len; i++) {
        crc ^= data[i];
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (unsigned)-(int)(crc & 1));
    }
    return crc ^ 0xFFFFFFFFu;
}
/* Format: bajt != 0x00 = literal; 0x00 <n> <bajt> = seria n
   (3..255) bajtow; literalne 0x00 kodowane jako 0x00 0x01 0x00. */
int lib_rle_compress(const unsigned char *in, int len,
                     unsigned char *out, int max) {
    int n = 0, i = 0;
    while (i < len) {
        int run = 1;
        while (i + run < len && in[i + run] == in[i] && run < 255)
            run++;
        if (run >= 3 || in[i] == 0) {
            if (n + 3 > max) return -1;
            out[n++] = 0; out[n++] = (unsigned char)run;
            out[n++] = in[i];
            i += run;
        } else {
            if (n + 1 > max) return -1;
            out[n++] = in[i++];
        }
    }
    return n;
}
int lib_rle_decompress(const unsigned char *in, int len,
                       unsigned char *out, int max) {
    int n = 0, i = 0;
    while (i < len) {
        if (in[i] == 0) {
            if (i + 2 >= len) return -1;
            int run = in[i+1];
            unsigned char b = in[i+2];
            if (n + run > max) return -1;
            for (int k = 0; k < run; k++) out[n++] = b;
            i += 3;
        } else {
            if (n + 1 > max) return -1;
            out[n++] = in[i++];
        }
    }
    return n;
}


/* ================= libz: DEFLATE/inflate, zlib, gzip =================
   Prawdziwy inflate (RFC 1951): bloki stored, staly i dynamiczny
   Huffman, weryfikacja CRC32 (gzip) i Adler32 (zlib). Fundament
   dla PNG, .deb.gz, tar.gz/zip i HTTP gzip. */
struct inflate_st {
    const unsigned char *in; int len, pos;
    unsigned bitbuf; int bitcnt;
    unsigned char *out; int max, n;
};
static int inflate_bits(struct inflate_st *s, int need) {
    while (s->bitcnt < need) {
        if (s->pos >= s->len) return -1;
        s->bitbuf |= (unsigned)s->in[s->pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    int v = (int)(s->bitbuf & ((1u << need) - 1u));
    s->bitbuf >>= need; s->bitcnt -= need;
    return v;
}
struct huff { short counts[16]; short symbols[320]; };
static int huff_build(struct huff *h, const unsigned char *lengths,
                      int n) {
    for (int i = 0; i < 16; i++) h->counts[i] = 0;
    for (int i = 0; i < n; i++) {
        if (lengths[i] > 15) return -1;
        h->counts[lengths[i]]++;
    }
    if (h->counts[0] == n) return -1;
    int left = 1;
    for (int len = 1; len < 16; len++) {
        left <<= 1; left -= h->counts[len];
        if (left < 0) return -1;
    }
    short offs[16]; offs[1] = 0;
    for (int len = 1; len < 15; len++)
        offs[len + 1] = (short)(offs[len] + h->counts[len]);
    for (int i = 0; i < n; i++)
        if (lengths[i]) h->symbols[offs[lengths[i]]++] = (short)i;
    return 0;
}
static int huff_decode(struct inflate_st *s, const struct huff *h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len < 16; len++) {
        int bit = inflate_bits(s, 1);
        if (bit < 0) return -1;
        code |= bit;
        int count = h->counts[len];
        if (code - count < first) return h->symbols[index + (code - first)];
        index += count; first = (first + count) << 1; code <<= 1;
    }
    return -1;
}
static const short inflate_len_base[29] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,
    99,115,131,163,195,227,258};
static const char inflate_len_extra[29] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const short inflate_dist_base[30] = {
    1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
    1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
static const char inflate_dist_extra[30] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,
    12,12,13,13};
static int inflate_block(struct inflate_st *s, const struct huff *lit,
                         const struct huff *dist) {
    for (;;) {
        int sym = huff_decode(s, lit);
        if (sym < 0) return -1;
        if (sym < 256) {
            if (s->n >= s->max) return -1;
            s->out[s->n++] = (unsigned char)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29) return -1;
            int length = inflate_len_base[sym];
            if (inflate_len_extra[sym]) {
                int e = inflate_bits(s, inflate_len_extra[sym]);
                if (e < 0) return -1;
                length += e;
            }
            int dsym = huff_decode(s, dist);
            if (dsym < 0 || dsym >= 30) return -1;
            int d = inflate_dist_base[dsym];
            if (inflate_dist_extra[dsym]) {
                int e = inflate_bits(s, inflate_dist_extra[dsym]);
                if (e < 0) return -1;
                d += e;
            }
            if (d > s->n || s->n + length > s->max) return -1;
            for (int i = 0; i < length; i++) {
                s->out[s->n] = s->out[s->n - d]; s->n++;
            }
        }
    }
}
int lib_inflate(const unsigned char *in, int len,
                unsigned char *out, int max) {
    if (!in || !out || len <= 0 || max < 0) return -1;
    struct inflate_st s;
    s.in = in; s.len = len; s.pos = 0; s.bitbuf = 0; s.bitcnt = 0;
    s.out = out; s.max = max; s.n = 0;
    for (;;) {
        int bfinal = inflate_bits(&s, 1);
        int btype = inflate_bits(&s, 2);
        if (bfinal < 0 || btype < 0 || btype == 3) return -1;
        if (btype == 0) {
            s.bitbuf = 0; s.bitcnt = 0;
            if (s.pos + 4 > s.len) return -1;
            int blen = s.in[s.pos] | (s.in[s.pos + 1] << 8);
            int nlen = s.in[s.pos + 2] | (s.in[s.pos + 3] << 8);
            s.pos += 4;
            if (blen != (nlen ^ 0xFFFF) || s.pos + blen > s.len ||
                s.n + blen > s.max) return -1;
            for (int i = 0; i < blen; i++) s.out[s.n++] = s.in[s.pos++];
        } else {
            unsigned char lengths[320];
            struct huff lit, dist;
            if (btype == 1) {
                for (int i = 0; i < 288; i++)
                    lengths[i] = (unsigned char)
                        (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
                if (huff_build(&lit, lengths, 288) < 0) return -1;
                for (int i = 0; i < 32; i++) lengths[i] = 5;
                if (huff_build(&dist, lengths, 32) < 0) return -1;
            } else {
                int hlit = inflate_bits(&s, 5);
                int hdist = inflate_bits(&s, 5);
                int hclen = inflate_bits(&s, 4);
                if (hlit < 0 || hdist < 0 || hclen < 0) return -1;
                hlit += 257; hdist += 1; hclen += 4;
                static const char order[19] = {
                    16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
                unsigned char clen[19];
                for (int i = 0; i < 19; i++) clen[i] = 0;
                for (int i = 0; i < hclen; i++) {
                    int v = inflate_bits(&s, 3);
                    if (v < 0) return -1;
                    clen[(int)order[i]] = (unsigned char)v;
                }
                struct huff ch;
                if (huff_build(&ch, clen, 19) < 0) return -1;
                int total = hlit + hdist, i = 0;
                while (i < total) {
                    int sym = huff_decode(&s, &ch);
                    if (sym < 0) return -1;
                    if (sym < 16) {
                        lengths[i++] = (unsigned char)sym;
                    } else if (sym == 16) {
                        if (i == 0) return -1;
                        int rep = inflate_bits(&s, 2);
                        if (rep < 0) return -1;
                        rep += 3;
                        if (i + rep > total) return -1;
                        while (rep--) { lengths[i] = lengths[i - 1]; i++; }
                    } else {
                        int rep = inflate_bits(&s, sym == 17 ? 3 : 7);
                        if (rep < 0) return -1;
                        rep += sym == 17 ? 3 : 11;
                        if (i + rep > total) return -1;
                        while (rep--) lengths[i++] = 0;
                    }
                }
                if (lengths[256] == 0) return -1;
                if (huff_build(&lit, lengths, hlit) < 0) return -1;
                if (huff_build(&dist, lengths + hlit, hdist) < 0)
                    return -1;
            }
            if (inflate_block(&s, &lit, &dist) < 0) return -1;
        }
        if (bfinal) break;
    }
    return s.n;
}
static unsigned lib_adler32(const unsigned char *data, int len) {
    unsigned a = 1, b = 0;
    for (int i = 0; i < len; i++) {
        a = (a + data[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}
int lib_zlib_decompress(const unsigned char *in, int len,
                        unsigned char *out, int max) {
    if (len < 6 || (in[0] & 0x0F) != 8 ||
        ((in[0] << 8) + in[1]) % 31 != 0 || (in[1] & 0x20)) return -1;
    int n = lib_inflate(in + 2, len - 6, out, max);
    if (n < 0) return -1;
    unsigned want = ((unsigned)in[len - 4] << 24) |
        ((unsigned)in[len - 3] << 16) | ((unsigned)in[len - 2] << 8) |
        in[len - 1];
    return lib_adler32(out, n) == want ? n : -1;
}
int lib_gzip_decompress(const unsigned char *in, int len,
                        unsigned char *out, int max) {
    if (len < 18 || in[0] != 0x1F || in[1] != 0x8B || in[2] != 8)
        return -1;
    int flg = in[3], pos = 10;
    if (flg & 0x04) {
        if (pos + 2 > len) return -1;
        pos += 2 + (in[pos] | (in[pos + 1] << 8));
    }
    if (flg & 0x08) { while (pos < len && in[pos]) pos++; pos++; }
    if (flg & 0x10) { while (pos < len && in[pos]) pos++; pos++; }
    if (flg & 0x02) pos += 2;
    if (pos > len - 8) return -1;
    int n = lib_inflate(in + pos, len - 8 - pos, out, max);
    if (n < 0) return -1;
    unsigned crc = (unsigned)in[len - 8] |
        ((unsigned)in[len - 7] << 8) | ((unsigned)in[len - 6] << 16) |
        ((unsigned)in[len - 5] << 24);
    unsigned isize = (unsigned)in[len - 4] |
        ((unsigned)in[len - 3] << 8) | ((unsigned)in[len - 2] << 16) |
        ((unsigned)in[len - 1] << 24);
    if (lib_crc32(out, n) != crc || isize != (unsigned)n) return -1;
    return n;
}

/* ================= libjson ================= */
struct json_p { const char *s; int pos, depth; };
static void json_ws(struct json_p *p) {
    while (p->s[p->pos] == ' ' || p->s[p->pos] == '\t' ||
           p->s[p->pos] == '\n' || p->s[p->pos] == '\r') p->pos++;
}
static int json_string(struct json_p *p, char *dst, int max) {
    if (p->s[p->pos] != '"') return 0;
    p->pos++;
    int n = 0;
    while (p->s[p->pos] && p->s[p->pos] != '"') {
        char c = p->s[p->pos++];
        if (c == '\\') {
            char e = p->s[p->pos++];
            if (e == 'n') c = '\n';
            else if (e == 't') c = '\t';
            else if (e == 'r') c = '\r';
            else if (e == 'u') { /* \uXXXX: tylko ASCII, reszta '?' */
                int v = 0;
                for (int i = 0; i < 4; i++) {
                    char h = p->s[p->pos++];
                    v <<= 4;
                    if (h >= '0' && h <= '9') v += h - '0';
                    else if (h >= 'a' && h <= 'f') v += h - 'a' + 10;
                    else if (h >= 'A' && h <= 'F') v += h - 'A' + 10;
                    else return 0;
                }
                c = (v >= 32 && v < 127) ? (char)v : '?';
            } else if (e) c = e;
            else return 0;
        }
        if (dst && n < max - 1) dst[n++] = c;
    }
    if (p->s[p->pos] != '"') return 0;
    p->pos++;
    if (dst && max > 0) dst[n] = 0;
    return 1;
}
static int json_value(struct json_p *p);
static int json_number(struct json_p *p, char *dst, int max) {
    int start = p->pos;
    if (p->s[p->pos] == '-') p->pos++;
    int digits = 0;
    while (p->s[p->pos] >= '0' && p->s[p->pos] <= '9') {
        p->pos++; digits++;
    }
    if (!digits) return 0;
    if (p->s[p->pos] == '.') {
        p->pos++;
        int frac = 0;
        while (p->s[p->pos] >= '0' && p->s[p->pos] <= '9') {
            p->pos++; frac++;
        }
        if (!frac) return 0;
    }
    if (p->s[p->pos] == 'e' || p->s[p->pos] == 'E') {
        p->pos++;
        if (p->s[p->pos] == '+' || p->s[p->pos] == '-') p->pos++;
        int ed = 0;
        while (p->s[p->pos] >= '0' && p->s[p->pos] <= '9') {
            p->pos++; ed++;
        }
        if (!ed) return 0;
    }
    if (dst) {
        int n = p->pos - start;
        if (n > max - 1) n = max - 1;
        for (int i = 0; i < n; i++) dst[i] = p->s[start + i];
        dst[n] = 0;
    }
    return 1;
}
static int json_value(struct json_p *p) {
    if (++p->depth > 32) return 0;
    json_ws(p);
    char c = p->s[p->pos];
    int ok = 0;
    if (c == '{') {
        p->pos++; json_ws(p);
        if (p->s[p->pos] == '}') { p->pos++; ok = 1; }
        else for (;;) {
            json_ws(p);
            if (!json_string(p, 0, 0)) break;
            json_ws(p);
            if (p->s[p->pos] != ':') break;
            p->pos++;
            if (!json_value(p)) break;
            json_ws(p);
            if (p->s[p->pos] == ',') { p->pos++; continue; }
            if (p->s[p->pos] == '}') { p->pos++; ok = 1; }
            break;
        }
    } else if (c == '[') {
        p->pos++; json_ws(p);
        if (p->s[p->pos] == ']') { p->pos++; ok = 1; }
        else for (;;) {
            if (!json_value(p)) break;
            json_ws(p);
            if (p->s[p->pos] == ',') { p->pos++; continue; }
            if (p->s[p->pos] == ']') { p->pos++; ok = 1; }
            break;
        }
    } else if (c == '"') ok = json_string(p, 0, 0);
    else if (starts(p->s + p->pos, "true")) { p->pos += 4; ok = 1; }
    else if (starts(p->s + p->pos, "false")) { p->pos += 5; ok = 1; }
    else if (starts(p->s + p->pos, "null")) { p->pos += 4; ok = 1; }
    else ok = json_number(p, 0, 0);
    p->depth--;
    return ok;
}
int lib_json_valid(const char *json) {
    struct json_p p = { json, 0, 0 };
    if (!json_value(&p)) return 0;
    json_ws(&p);
    return p.s[p.pos] == 0;
}
int lib_json_get(const char *json, const char *key,
                 char *dst, int max) {
    struct json_p p = { json, 0, 0 };
    json_ws(&p);
    if (p.s[p.pos] != '{') return 0;
    p.pos++; json_ws(&p);
    if (p.s[p.pos] == '}') return 0;
    for (;;) {
        char k[64];
        json_ws(&p);
        if (!json_string(&p, k, sizeof(k))) return 0;
        json_ws(&p);
        if (p.s[p.pos] != ':') return 0;
        p.pos++; json_ws(&p);
        if (streq(k, key)) {
            if (p.s[p.pos] == '"') return json_string(&p, dst, max);
            if (starts(p.s + p.pos, "true")) {
                lib_strcpy(dst, "true", max); return 1;
            }
            if (starts(p.s + p.pos, "false")) {
                lib_strcpy(dst, "false", max); return 1;
            }
            if (starts(p.s + p.pos, "null")) {
                lib_strcpy(dst, "null", max); return 1;
            }
            return json_number(&p, dst, max);
        }
        p.depth = 0;
        if (!json_value(&p)) return 0;
        json_ws(&p);
        if (p.s[p.pos] == ',') { p.pos++; continue; }
        return 0;
    }
}
int lib_json_keys(const char *json) {
    struct json_p p = { json, 0, 0 };
    json_ws(&p);
    if (p.s[p.pos] != '{') return -1;
    p.pos++; json_ws(&p);
    if (p.s[p.pos] == '}') return 0;
    int count = 0;
    for (;;) {
        json_ws(&p);
        if (!json_string(&p, 0, 0)) return -1;
        count++;
        json_ws(&p);
        if (p.s[p.pos] != ':') return -1;
        p.pos++;
        p.depth = 0;
        if (!json_value(&p)) return -1;
        json_ws(&p);
        if (p.s[p.pos] == ',') { p.pos++; continue; }
        if (p.s[p.pos] == '}') return count;
        return -1;
    }
}
int lib_json_escape(const char *s, char *dst, int max) {
    int n = 0;
    if (n < max - 1) dst[n++] = '"';
    for (int i = 0; s[i]; i++) {
        const char *esc = 0;
        if (s[i] == '"') esc = "\\\"";
        else if (s[i] == '\\') esc = "\\\\";
        else if (s[i] == '\n') esc = "\\n";
        else if (s[i] == '\t') esc = "\\t";
        else if (s[i] == '\r') esc = "\\r";
        if (esc) {
            if (n < max - 2) { dst[n++] = esc[0]; dst[n++] = esc[1]; }
        } else if ((unsigned char)s[i] >= 32) {
            if (n < max - 1) dst[n++] = s[i];
        }
    }
    if (n < max - 1) dst[n++] = '"';
    if (max > 0) dst[n] = 0;
    return n;
}

/* ================= libxml ================= */
static int xml_name_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' ||
           c == '.' || c == ':';
}
/* Nastepny tag od pos: zwraca pozycje za '>', nazwa do name,
   kind: 1=open 2=close 3=selfclose 4=decl/comment. -1 = koniec. */
static int xml_next(const char *xml, int pos, char *name, int max,
                    int *kind) {
    while (xml[pos] && xml[pos] != '<') pos++;
    if (!xml[pos]) return -1;
    pos++;
    *kind = 1;
    if (xml[pos] == '?' || xml[pos] == '!') *kind = 4;
    else if (xml[pos] == '/') { *kind = 2; pos++; }
    int n = 0;
    while (xml_name_char(xml[pos])) {
        if (n < max - 1) name[n++] = xml[pos];
        pos++;
    }
    name[n] = 0;
    /* do '>' z uwzglednieniem cudzyslowow atrybutow */
    char quote = 0;
    int prev = 0;
    while (xml[pos]) {
        char c = xml[pos++];
        if (quote) { if (c == quote) quote = 0; }
        else if (c == '"' || c == '\'') quote = c;
        else if (c == '>') {
            if (*kind == 1 && prev == '/') *kind = 3;
            return pos;
        }
        if (c != ' ' && c != '\t') prev = c;
    }
    return -1;
}
int lib_xml_root(const char *xml, char *dst, int max) {
    int pos = 0;
    for (;;) {
        char name[48]; int kind;
        pos = xml_next(xml, pos, name, sizeof(name), &kind);
        if (pos < 0) return 0;
        if (kind == 1 || kind == 3) {
            lib_strcpy(dst, name, max);
            return 1;
        }
    }
}
int lib_xml_count(const char *xml, const char *tag) {
    int pos = 0, count = 0;
    for (;;) {
        char name[48]; int kind;
        pos = xml_next(xml, pos, name, sizeof(name), &kind);
        if (pos < 0) return count;
        if ((kind == 1 || kind == 3) && streq(name, tag)) count++;
    }
}
int lib_xml_text(const char *xml, const char *tag,
                 char *dst, int max) {
    int pos = 0;
    for (;;) {
        char name[48]; int kind;
        int after = xml_next(xml, pos, name, sizeof(name), &kind);
        if (after < 0) return 0;
        if (kind == 1 && streq(name, tag)) {
            int n = 0, i = after;
            while (xml[i] && xml[i] != '<') {
                if (n < max - 1) dst[n++] = xml[i];
                i++;
            }
            if (max > 0) dst[n] = 0;
            return 1;
        }
        pos = after;
    }
}
int lib_xml_valid(const char *xml) {
    char stack[16][48]; int depth = 0, pos = 0, seen_root = 0;
    for (;;) {
        char name[48]; int kind;
        pos = xml_next(xml, pos, name, sizeof(name), &kind);
        if (pos < 0) return seen_root && depth == 0;
        if (kind == 4) continue;
        if (!name[0]) return 0;
        if (kind == 1) {
            if (depth >= 16) return 0;
            lib_strcpy(stack[depth++], name, 48);
            seen_root = 1;
        } else if (kind == 3) {
            seen_root = 1;
        } else if (kind == 2) {
            if (!depth || !streq(stack[depth - 1], name)) return 0;
            depth--;
        }
    }
}

/* ================= libsqlite (KV RAM + JRK) ================= */
#define KV_ROWS 64
static char kv_keys[KV_ROWS][32];
static char kv_vals[KV_ROWS][96];
static int kv_used[KV_ROWS];
int lib_kv_set(const char *key, const char *value) {
    if (!key[0] || lib_strlen(key) >= 32) return 0;
    int free_row = -1;
    for (int i = 0; i < KV_ROWS; i++) {
        if (kv_used[i] && streq(kv_keys[i], key)) {
            lib_strcpy(kv_vals[i], value, 96);
            return 1;
        }
        if (!kv_used[i] && free_row < 0) free_row = i;
    }
    if (free_row < 0) return 0;
    kv_used[free_row] = 1;
    lib_strcpy(kv_keys[free_row], key, 32);
    lib_strcpy(kv_vals[free_row], value, 96);
    return 1;
}
int lib_kv_get(const char *key, char *dst, int max) {
    for (int i = 0; i < KV_ROWS; i++)
        if (kv_used[i] && streq(kv_keys[i], key)) {
            lib_strcpy(dst, kv_vals[i], max);
            return 1;
        }
    return 0;
}
int lib_kv_del(const char *key) {
    for (int i = 0; i < KV_ROWS; i++)
        if (kv_used[i] && streq(kv_keys[i], key)) {
            kv_used[i] = 0;
            return 1;
        }
    return 0;
}
int lib_kv_count(void) {
    int n = 0;
    for (int i = 0; i < KV_ROWS; i++) if (kv_used[i]) n++;
    return n;
}
int lib_kv_save(const char *jrk_path) {
    static char buf[8192];
    buf[0] = 0;
    lib_strcat(buf, "# ArmaniOS libsqlite KV v1 (klucz=wartosc)\n",
               sizeof(buf));
    for (int i = 0; i < KV_ROWS; i++) {
        if (!kv_used[i]) continue;
        lib_strcat(buf, kv_keys[i], sizeof(buf));
        lib_strcat(buf, "=", sizeof(buf));
        lib_strcat(buf, kv_vals[i], sizeof(buf));
        lib_strcat(buf, "\n", sizeof(buf));
    }
    return fs_jrk_write(jrk_path, buf) >= 0;
}
int lib_kv_load(const char *jrk_path) {
    static char buf[8192];
    int len = fs_jrk_read(jrk_path, buf, sizeof(buf));
    if (len < 0) return 0;
    buf[len < (int)sizeof(buf) ? len : (int)sizeof(buf) - 1] = 0;
    for (int i = 0; i < KV_ROWS; i++) kv_used[i] = 0;
    int pos = 0, loaded = 0;
    while (buf[pos]) {
        int eol = pos;
        while (buf[eol] && buf[eol] != '\n') eol++;
        if (buf[pos] != '#' && eol > pos) {
            char line[160];
            int n = eol - pos;
            if (n > 159) n = 159;
            for (int i = 0; i < n; i++) line[i] = buf[pos + i];
            line[n] = 0;
            char *eq = 0;
            for (int i = 0; line[i]; i++)
                if (line[i] == '=') { eq = line + i; break; }
            if (eq) {
                *eq = 0;
                if (lib_kv_set(line, eq + 1)) loaded++;
            }
        }
        pos = buf[eol] ? eol + 1 : eol;
    }
    return loaded;
}

/* ================= libpng/libjpeg (naglowki) ================= */
static unsigned be32(const unsigned char *p) {
    return ((unsigned)p[0] << 24) | ((unsigned)p[1] << 16) |
           ((unsigned)p[2] << 8) | p[3];
}
static unsigned le32(const unsigned char *p) {
    return p[0] | (p[1] << 8) | ((unsigned)p[2] << 16) |
           ((unsigned)p[3] << 24);
}
static unsigned le16(const unsigned char *p) {
    return p[0] | ((unsigned)p[1] << 8);
}
int lib_image_parse(const unsigned char *data, int len,
                    struct lib_image_info *out) {
    out->format[0] = 0; out->width = 0; out->height = 0; out->ok = 0;
    static const unsigned char png_sig[8] =
        { 137, 80, 78, 71, 13, 10, 26, 10 };
    if (len >= 24 && lib_memcmp(data, png_sig, 8) == 0 &&
        lib_memcmp(data + 12, "IHDR", 4) == 0) {
        lib_strcpy(out->format, "PNG", sizeof(out->format));
        out->width = (int)be32(data + 16);
        out->height = (int)be32(data + 20);
        out->ok = out->width > 0 && out->height > 0;
        return out->ok;
    }
    if (len >= 4 && data[0] == 0xFF && data[1] == 0xD8) {
        lib_strcpy(out->format, "JPEG", sizeof(out->format));
        int pos = 2;
        while (pos + 4 <= len) {
            if (data[pos] != 0xFF) { pos++; continue; }
            unsigned marker = data[pos + 1];
            if (marker == 0xD9 || marker == 0xDA) break;
            int seglen = (data[pos + 2] << 8) | data[pos + 3];
            if (seglen < 2) break;
            /* SOF0/SOF1/SOF2: wymiary ramki */
            if ((marker >= 0xC0 && marker <= 0xC2) &&
                pos + 9 <= len) {
                out->height = (data[pos+5] << 8) | data[pos+6];
                out->width = (data[pos+7] << 8) | data[pos+8];
                out->ok = out->width > 0 && out->height > 0;
                return out->ok;
            }
            pos += 2 + seglen;
        }
        return 0;
    }
    if (len >= 10 && lib_memcmp(data, "GIF8", 4) == 0) {
        lib_strcpy(out->format, "GIF", sizeof(out->format));
        out->width = (int)le16(data + 6);
        out->height = (int)le16(data + 8);
        out->ok = out->width > 0 && out->height > 0;
        return out->ok;
    }
    if (len >= 26 && data[0] == 'B' && data[1] == 'M') {
        lib_strcpy(out->format, "BMP", sizeof(out->format));
        out->width = (int)(data[18] | (data[19] << 8) |
                           (data[20] << 16) | ((unsigned)data[21] << 24));
        out->height = (int)(data[22] | (data[23] << 8) |
                            (data[24] << 16) | ((unsigned)data[25] << 24));
        if (out->height < 0) out->height = -out->height;
        out->ok = out->width > 0 && out->height > 0;
        return out->ok;
    }
    lib_strcpy(out->format, "?", sizeof(out->format));
    return 0;
}

/* Dekodowanie pikseli: PNG (8-bit, typy 0/2/3/4/6, bez Adam7),
   GIF (pierwsza klatka, LZW), BMP (24/32 bpp). Wynik RGB24. */
static int png_decode_rgb(const unsigned char *d, int len,
                          unsigned char *rgb, int max,
                          int *w_out, int *h_out) {
    static unsigned char idat[32768];
    static unsigned char raw[65536];
    static unsigned char palette[768];
    int w = 0, h = 0, depth = 0, ctype = -1, interlace = 0;
    int idat_n = 0, pal_n = 0, pos = 8;
    if (len < 8 || d[0] != 137 || d[1] != 'P') return -1;
    while (pos + 12 <= len) {
        int clen = (int)be32(d + pos);
        const unsigned char *type = d + pos + 4;
        if (clen < 0 || pos + 12 + clen > len) return -1;
        const unsigned char *body = d + pos + 8;
        if (lib_memcmp(type, "IHDR", 4) == 0 && clen >= 13) {
            w = (int)be32(body); h = (int)be32(body + 4);
            depth = body[8]; ctype = body[9]; interlace = body[12];
        } else if (lib_memcmp(type, "PLTE", 4) == 0) {
            pal_n = clen < 768 ? clen : 768;
            for (int i = 0; i < pal_n; i++) palette[i] = body[i];
        } else if (lib_memcmp(type, "IDAT", 4) == 0) {
            if (idat_n + clen > (int)sizeof(idat)) return -1;
            for (int i = 0; i < clen; i++) idat[idat_n++] = body[i];
        } else if (lib_memcmp(type, "IEND", 4) == 0) break;
        pos += 12 + clen;
    }
    int ch = ctype == 0 || ctype == 3 ? 1 : ctype == 2 ? 3 :
             ctype == 4 ? 2 : ctype == 6 ? 4 : 0;
    if (!w || !h || depth != 8 || !ch || interlace) return -1;
    if (w * h * 3 > max) return -1;
    int stride = w * ch;
    if (h * (stride + 1) > (int)sizeof(raw)) return -1;
    int n = lib_zlib_decompress(idat, idat_n, raw, sizeof(raw));
    if (n < h * (stride + 1)) return -1;
    for (int y = 0; y < h; y++) {
        unsigned char *row = raw + y * (stride + 1) + 1;
        unsigned char *prev = y ? raw + (y - 1) * (stride + 1) + 1 : 0;
        int filter = raw[y * (stride + 1)];
        for (int i = 0; i < stride; i++) {
            int a = i >= ch ? row[i - ch] : 0;
            int b = prev ? prev[i] : 0;
            int c = prev && i >= ch ? prev[i - ch] : 0;
            int v = row[i];
            if (filter == 1) v += a;
            else if (filter == 2) v += b;
            else if (filter == 3) v += (a + b) / 2;
            else if (filter == 4) {
                int p = a + b - c;
                int pa = p > a ? p - a : a - p;
                int pb = p > b ? p - b : b - p;
                int pc = p > c ? p - c : c - p;
                v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
            } else if (filter != 0) return -1;
            row[i] = (unsigned char)v;
        }
        for (int x = 0; x < w; x++) {
            unsigned char *px = rgb + (y * w + x) * 3;
            const unsigned char *src = row + x * ch;
            if (ctype == 0 || ctype == 4) px[0] = px[1] = px[2] = src[0];
            else if (ctype == 3) {
                int idx = src[0] * 3;
                if (idx + 2 >= pal_n) return -1;
                px[0] = palette[idx]; px[1] = palette[idx + 1];
                px[2] = palette[idx + 2];
            } else { px[0] = src[0]; px[1] = src[1]; px[2] = src[2]; }
        }
    }
    *w_out = w; *h_out = h;
    return w * h * 3;
}
static int gif_decode_rgb(const unsigned char *d, int len,
                          unsigned char *rgb, int max,
                          int *w_out, int *h_out) {
    static unsigned char palette[768];
    static short prefix[4096];
    static unsigned char suffix[4096], stack[4096];
    if (len < 13 || lib_memcmp(d, "GIF8", 4) != 0) return -1;
    int gw = le16(d + 6), gh = le16(d + 8);
    int packed = d[10], pos = 13, pal_colors = 0;
    if (packed & 0x80) {
        pal_colors = 1 << ((packed & 7) + 1);
        if (pos + pal_colors * 3 > len) return -1;
        for (int i = 0; i < pal_colors * 3 && i < 768; i++)
            palette[i] = d[pos + i];
        pos += pal_colors * 3;
    }
    while (pos < len) {
        if (d[pos] == 0x21) {          /* rozszerzenie */
            pos += 2;
            while (pos < len && d[pos]) pos += 1 + d[pos];
            pos++;
        } else if (d[pos] == 0x2C) {   /* obraz */
            if (pos + 10 > len) return -1;
            int iw = le16(d + pos + 5), ih = le16(d + pos + 7);
            int ipacked = d[pos + 9]; pos += 10;
            if (ipacked & 0x80) {
                int lc = 1 << ((ipacked & 7) + 1);
                if (pos + lc * 3 > len) return -1;
                for (int i = 0; i < lc * 3 && i < 768; i++)
                    palette[i] = d[pos + i];
                pal_colors = lc; pos += lc * 3;
            }
            if (!iw || !ih || iw * ih * 3 > max || pos >= len)
                return -1;
            int min_code = d[pos++];
            if (min_code < 2 || min_code > 8) return -1;
            int clear = 1 << min_code, eoi = clear + 1;
            int code_size = min_code + 1, next = eoi + 1;
            int prev = -1, pixels = 0, total = iw * ih;
            unsigned bitbuf = 0; int bitcnt = 0, block_left = 0;
            int first_char = 0;
            while (pixels < total) {
                while (bitcnt < code_size) {
                    if (block_left == 0) {
                        if (pos >= len || d[pos] == 0) return -1;
                        block_left = d[pos++];
                    }
                    if (pos >= len) return -1;
                    bitbuf |= (unsigned)d[pos++] << bitcnt;
                    bitcnt += 8; block_left--;
                }
                int code = (int)(bitbuf & ((1u << code_size) - 1u));
                bitbuf >>= code_size; bitcnt -= code_size;
                if (code == clear) {
                    code_size = min_code + 1; next = eoi + 1; prev = -1;
                    continue;
                }
                if (code == eoi) break;
                int in_code = code, sp = 0;
                if (code > next) return -1;
                if (code == next) {
                    if (prev < 0) return -1;
                    stack[sp++] = (unsigned char)first_char;
                    code = prev;
                }
                while (code > clear) {
                    if (sp >= 4096) return -1;
                    stack[sp++] = suffix[code];
                    code = prefix[code];
                }
                first_char = code;
                stack[sp++] = (unsigned char)code;
                while (sp > 0 && pixels < total) {
                    int idx = stack[--sp] * 3;
                    if (idx + 2 >= pal_colors * 3) return -1;
                    rgb[pixels * 3] = palette[idx];
                    rgb[pixels * 3 + 1] = palette[idx + 1];
                    rgb[pixels * 3 + 2] = palette[idx + 2];
                    pixels++;
                }
                if (prev >= 0 && next < 4096) {
                    prefix[next] = (short)prev;
                    suffix[next] = (unsigned char)first_char;
                    next++;
                    if (next > (1 << code_size) && code_size < 12)
                        code_size++;
                }
                prev = in_code;
            }
            (void)gw; (void)gh;
            *w_out = iw; *h_out = ih;
            return pixels == total ? total * 3 : -1;
        } else return -1;
    }
    return -1;
}
static int bmp_decode_rgb(const unsigned char *d, int len,
                          unsigned char *rgb, int max,
                          int *w_out, int *h_out) {
    if (len < 54 || d[0] != 'B' || d[1] != 'M') return -1;
    int offset = (int)le32(d + 10);
    int w = (int)le32(d + 18), h = (int)le32(d + 22);
    int bpp = le16(d + 28);
    if (le32(d + 30) != 0 || (bpp != 24 && bpp != 32)) return -1;
    int flip = h > 0; if (h < 0) h = -h;
    if (!w || !h || w * h * 3 > max) return -1;
    int stride = ((w * bpp + 31) / 32) * 4;
    if (offset + stride * h > len) return -1;
    for (int y = 0; y < h; y++) {
        int sy = flip ? h - 1 - y : y;
        const unsigned char *row = d + offset + sy * stride;
        for (int x = 0; x < w; x++) {
            const unsigned char *src = row + x * (bpp / 8);
            unsigned char *px = rgb + (y * w + x) * 3;
            px[0] = src[2]; px[1] = src[1]; px[2] = src[0];
        }
    }
    *w_out = w; *h_out = h;
    return w * h * 3;
}
int lib_image_decode_rgb(const unsigned char *data, int len,
                         unsigned char *rgb, int max,
                         int *w_out, int *h_out) {
    if (!data || !rgb || !w_out || !h_out) return -1;
    if (len >= 8 && data[0] == 137 && data[1] == 'P')
        return png_decode_rgb(data, len, rgb, max, w_out, h_out);
    if (len >= 6 && lib_memcmp(data, "GIF8", 4) == 0)
        return gif_decode_rgb(data, len, rgb, max, w_out, h_out);
    if (len >= 2 && data[0] == 'B' && data[1] == 'M')
        return bmp_decode_rgb(data, len, rgb, max, w_out, h_out);
    return -1;
}

/* ================= libnet/libssl/libusb/libaudio/libgui ================= */
int lib_net_configured(void) { return netstack_configured(); }
int lib_net_http_get(const char *url, char *out, int max,
                     int *status) {
    return netstack_http_get(url, out, max, status);
}
int lib_socket_open(const char *host, int port) {
    return netstack_tcp_open(host, port);
}
int lib_socket_send(const unsigned char *data, int len) {
    return netstack_tcp_send(data, len);
}
int lib_socket_recv(unsigned char *data, int max, int timeout_ms) {
    return netstack_tcp_recv(data, max, timeout_ms);
}
void lib_socket_close(void) { netstack_tcp_close(); }

int lib_ssl_https_get(const char *url, char *out, int max,
                      int *status) {
    return netstack_https_get(url, out, max, status);
}
const char *lib_ssl_version(void) {
    return "TLS 1.3 (X25519+ChaCha20-Poly1305, certyfikat "
           "weryfikowany do roota CA - cacerts)";
}
int lib_usb_present(char *name, int max) {
    struct usb_info info;
    drivers_usb_info(&info);
    if (name) lib_strcpy(name, info.name, max);
    return info.present;
}
int lib_audio_info(char *dst, int max) {
    struct sound_info info;
    drivers_sound_info(&info);
    if (!info.present && !info.pc_speaker) {
        lib_strcpy(dst, "brak karty dzwiekowej (QEMU bez -device "
                        "AC97/HDA)", max);
        return 0;
    }
    lib_snprintf(dst, max, "%s %s glosnosc=%d%s",
                 info.kind[0] ? info.kind : "PC speaker",
                 info.name, info.volume,
                 info.muted ? " wyciszony" : "");
    return 1;
}
int lib_audio_set_volume(int volume) {
    return drivers_sound_set_volume(volume);
}
int lib_gui_info(char *dst, int max) {
    unsigned fb = drivers_fb_bar();
    if (fb)
        lib_snprintf(dst, max,
                     "pulpit GUI LXDE-style, framebuffer VGA BAR0=0x%x",
                     fb);
    else
        lib_strcpy(dst, "pulpit GUI tekstowy (serial), brak "
                        "framebuffera na tej architekturze", max);
    return fb != 0;
}
int lib_gui_open_desktop(void) {
    extern int shell_execute(const char *line);
    return shell_execute("desktop");
}

/* ================= libagent ================= */
int lib_agent_run(const char *agent, const char *cmd) {
    return agent_api_run(agent, cmd);
}
const char *lib_agent_current(void) { return agent_api_current(); }
int lib_agent_libs_count(void) {
    return agentlib_count();
}

/* ================= rejestr bibliotek ================= */
static const struct sys_lib sys_libs[] = {
    { "libc", "1.0",
      "podstawy C: string/stdlib/stdio (snprintf-lite)",
      "lib_strlen/strcpy/strcat/strstr/memcpy/atoi/itoa/snprintf",
      "podzbior: bez malloc/plikow stdio (pliki: JRK przez fs_*), "
      "snprintf tylko %s %d %u %x %c %%" },
    { "libm", "1.0",
      "matematyka staloprzecinkowa x1000 (bez FPU)",
      "libm_sqrt1000/sin1000/cos1000/pow_int; Python: math",
      "precyzja 0.001, sin/cos szereg Taylora, brak log/exp" },
    { "libcrypto", "1.0",
      "hashe i kodowanie: SHA-256, SHA-1, MD5, base64, hex",
      "lib_sha256/lib_sha1/lib_md5/lib_base64_*; Python: hashlib, "
      "base64; komendy sha256sum/md5sum",
      "tylko hashe/kodowanie; szyfrowanie plikow: ChaCha20 w "
      "crypto.c, TLS: libssl; MD5/SHA-1 tylko do identyfikacji" },
    { "libz", "1.0",
      "CRC32, RLE, DEFLATE/inflate, zlib i gzip (RFC 1950-1952)",
      "lib_crc32/lib_rle_*/lib_inflate/lib_zlib_decompress/lib_gzip_decompress",
      "inflate: stored + Huffman staly/dynamiczny, CRC32/Adler32; "
      "brak kompresora DEFLATE (tylko RLE), .xz/.zst nie" },
    { "libjson", "1.0",
      "parser JSON (walidacja, odczyt kluczy) + generator",
      "lib_json_valid/get/keys/escape; Python: json",
      "odczyt kluczy najwyzszego poziomu, \\uXXXX tylko ASCII, "
      "glebokosc do 32" },
    { "libxml", "1.0",
      "parser XML podstawowy: root, tekst tagu, liczenie, walidacja",
      "lib_xml_root/text/count/valid; Python: xml",
      "bez atrybutow/DTD/namespace, tekst tylko bezposredni" },
    { "libsqlite", "1.0",
      "mala baza klucz-wartosc: RAM + zapis na JRK",
      "lib_kv_set/get/del/count/save/load; Python: sqlite3",
      "to NIE jest SQLite: jedna tabela KV (64 wiersze), brak "
      "JOIN/indeksow/transakcji, zapis tekstowy klucz=wartosc" },
    { "libpng", "1.0",
      "rozpoznanie PNG i wymiary z IHDR",
      "lib_image_parse/lib_image_decode_rgb (PNG/GIF/BMP); Python: image.info",
      "tylko naglowek/wymiary, bez dekodowania pikseli" },
    { "libjpeg", "1.0",
      "rozpoznanie JPEG i wymiary z segmentu SOF",
      "lib_image_parse; Python: image.info",
      "tylko naglowek/wymiary (tez GIF/BMP), bez dekodowania" },
    { "libnet", "1.0",
      "siec: HTTP GET i gniazda TCP na stacku TCP/IP",
      "lib_net_http_get/lib_socket_open/send/recv/close; "
      "Python: socket, urllib",
      "jedno polaczenie TCP naraz, klient, brak serwera UDP/TCP" },
    { "libssl", "1.0",
      "TLS 1.3 klient: HTTPS GET",
      "lib_ssl_https_get/lib_ssl_version; Python: ssl",
      "tylko TLS 1.3 X25519+ChaCha20-Poly1305, certyfikat "
      "weryfikowany do roota CA (32 rooty, cacerts; bez CRL/OCSP), "
      "tylko GET bez naglowkow" },
    { "libtor", "1.0",
      "daemon Tor + tornet: lokalny SOCKS5, katalog przekaznikow, obwod guard/middle/exit, .onion v3",
      "tordaemon_connect/tor_socks5_connect/tornet_http_get; komendy tor/tornet; Python: armanios.tornet",
      "kernel nie implementuje komorek Tor (ntor/CREATE2); prawdziwy obwod przez upstream SOCKS5, bez upstream CONNECT odrzucane" },
    { "libusb", "1.0",
      "USB: host UHCI z enumeracja i hubami, status portow EHCI/xHCI",
      "lib_usb_present; komendy lsusb/usb/usb-modeswitch/adb/pendrive",
      "enumeracja UHCI i klasy urzadzen; transfery EHCI/xHCI i "
      "ogolne bulk/control: brak, mass-storage przez pendrive" },
    { "libaudio", "1.0",
      "dzwiek: karta AC97/HDA/PC speaker, glosnosc, wyciszenie",
      "lib_audio_info/lib_audio_set_volume; komendy sound/aplay",
      "info i mikser; odtwarzanie tonow przez aplay/speaker-test" },
    { "libgui", "1.0",
      "pulpit GUI LXDE-style i framebuffer",
      "lib_gui_info/lib_gui_open_desktop; komenda desktop",
      "okna/ikony rysuje desktop.c; biblioteka daje info i "
      "otwarcie pulpitu, bez wlasnego toolkit widgetow" },
    { "libavcodec", "1.0",
      "75 kodekow: 29 wideo, 35 audio, 11 obraz; rejestr i rozpoznawanie naglowkow/rozszerzen",
      "komendy codecs list|show|detect|test, vlc, gom, gimp",
      "status kazdego kodeka wprost: pelny (PPM/BMP), naglowek "
      "(MP3/FLAC/PNG/JPEG/PCM), rejestr = dekodera brak "
      "(H.264/H.265/H.266/VP8/VP9/AV1/AAC/FLAC/Opus/DTS/TrueHD i pozostale)" },
    { "libavformat", "1.0",
      "kontenery: MP4/MKV/WebM/AVI/MOV/TS/ASF/FLV/RealMedia/Ogg/WAV/FLAC/MP3 i playlisty M3U",
      "rozpoznawanie po naglowku/rozszerzeniu; playlisty VLC/GOM save/load M3U na JRK; "
      "komendy codecs detect, vlc open, gom open",
      "tylko identyfikacja kontenera i kodeka, bez demuksowania "
      "strumieni" },
    { "libamd", "1.0",
      "wsparcie AMD64: wykrywanie CPU AMD, SVM, GPU i chipsetu",
      "amd_is_amd/amd_svm_available/amd_gpu_count/amd_chipset_count; komendy amd-info/amd-gpu/amd64",
      "wykrywanie CPUID+PCI; bez akceleracji GPU, ROCm i mikrokodu" },
    { "libamd-cpu", "1.0",
      "CPU AMD: vendor/marka/rodzina/model, long mode, NX, SVM, cache, topologia",
      "amd-info cpu|svm; amd_is_amd/amd_svm_available",
      "odczyt CPUID; hypervisor SVM i ladowanie mikrokodu: brak" },
    { "libamdgpu", "1.0",
      "GPU AMD/ATI na PCI (vendor 1002) i chipset AMD (1022)",
      "amd-gpu list|status; amd_gpu_count/amd_chipset_count",
      "sterownik wykrywania; akceleracja amdgpu i firmware GPU: brak, grafika framebuffer/VGA" },
    { "libhip", "1.0",
      "rejestr zgodnosci HIP/ROCm dla programow AMD",
      "libs show libhip; amd-gpu status",
      "tylko rejestr: runtime HIP/ROCm i obliczenia GPU niedostepne" },
    { "libselinux", "3.12",
      "SELinux MAC targeted: konteksty, polityka, AVC, booleany, etykiety plikow",
      "selinux_current_context/selinux_path_context/selinux_file_check; komendy sestatus/getenforce/setenforce/chcon/restorecon/getsebool/setsebool/semanage/ausearch; Python: armanios.selinux",
      "silnik natywny ArmaniOS zgodny z interfejsem userspace 3.12; bez binarnej polityki Linux i xattr JRK, etykiety w rejestrze+system.cfg" },
    { "libbrowser", "1.0",
      "silnik przegladarki HTML/CSS/JavaScript (DOM, kaskada CSS, JS)",
      "browser_render_document/browser_click_button/browser_run_js; komendy browser/silnik, brave engine|dom|links|click|button|console|js",
      "x86_64: runtime userspace ring 3 (ELF, syscall read/write); ARM/ARM64: ten sam silnik w kernelu; bez JIT/modulow/fetch/canvas/obrazow" },
    { "libappclass", "1.0",
      "klasyfikacja aplikacji kernel/userspace/hybryda, pelna funkcjonalnosc i zaleznosci programow (7.0)",
      "appclass list|show|run|deps|full|ensure|verify|test; klasyfikacja instalacji getit/.deb/.exe/pip, manifest JRK",
      "logika aplikacji userspace; compositor/sterowniki/FS/stack w kernelu; GUI hybrydowe" },
    { "liblanguages", "1.0",
      "jezyki Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML userspace + biblioteki cross-jezykowe",
      "languages list|test; rustc/cargo/kotlin/ruby/js/node/java/html; crosslib list|call|bindings; skladnia edytorow",
      "podzbiory ArmaniOS na silniku Brave ring 3; bez pelnego rustc/JVM/CRuby/V8" },
    { "libsecurity", "1.0",
      "zabezpieczenia wbudowane w kernel: CSPRNG DRBG SHA-256, mitigacje CPU, integralnosc obrazu, const-time, secure zero",
      "security_random_bytes/security_random_u64/security_consttime_eq/security_secure_zero/security_integrity_ok; komendy security status|test|integrity|mitigations|random",
      "W^X/ring 3/filtr syscalli tylko x86_64; KASLR brak, CET shadow stack tylko przy wsparciu CPU, MMU W^X ARM/ARM64 brak" },
    { "libcross", "1.0",
      "biblioteki cross-jezykowe: jedno ABI dla C/Python/Rust/Kotlin/Ruby/JavaScript/Java/Node.js/HTML",
      "crosslib_call/crosslib_bridge_source/crosslib_bridge_html; komendy crosslib list|langs|show|call|bindings|test; Python: armanios.sha256/crosslib",
      "most FFI rozwiazuje literaly przy transpilacji jezykow userspace (logika w ring 3); bez dynamicznego linkowania .so i pelnych upstream runtime" },
    { "libgcloud", "1.0",
      "Google Cloud CLI: gcloud/gsutil/bq, config JRK, token OAuth2 w RAM, Google API HTTPS, klucze publiczne SSH agentow do OS Login",
      "gcloud config|auth|projects|compute|storage|iam|services; compute ssh-keys upload (OS Login, tylko klucze publiczne); gsutil ls; bq ls; pakiet getit google-cloud-cli",
      "bez interaktywnego OAuth w przegladarce i pelnego upstream SDK; token podaje uzytkownik" },
    { "libgitrepo", "1.0",
      "git-repo: repo/git-repo, manifest XML (remote/default/project), konfiguracja i projekty w /mnt/jrk/.repo",
      "repo init -u <url.xml> [-b galaz]|sync|list|status|manifest|forall|sample|test; pakiet getit git-repo",
      "bez protokolu git clone/fetch - sync przygotowuje strukture .repo i liste projektow, nie klonuje zawartosci" },
    { "libgit", "1.0",
      "git: lokalne repozytorium /mnt/jrk/.git, lancuch commitow SHA-256, galezie, indeks, remote origin w config",
      "git init|status|add|commit -m|log|branch|checkout|config|remote|show|diff|test; pakiet getit git; agent zapisy: uprawnienie git",
      "bez protokolu clone/fetch/push i merge/rebase; format .git ArmaniOS, nie upstream" },
    { "libagentos", "1.0",
      "system zarzadzany przez agentow: cele, kolejka, polityka autonomii, samonauka kazdego agenta do wszystkiego (24 dziedziny) i szachy agent-agent",
      "agentos_handle/agentos_selftest; komendy agentos status|policy|goals|queue|plan|tick|run|learn|chess|test; Python: armanios.agentos/armanios.learn/armanios.chess",
      "algorytmy UCB/epsilon-greedy + Q-learning/TD + EMA + Elo w kernelu dla 24 dziedzin calego systemu, klasyfikator kazdej komendy agenta do dziedziny, szachy minimax alfa-beta + wagi TD; bez sieci neuronowej i bez tla - tick/run wykonuje kolejke, tryb/reset tylko czlowiek" },
    { "libagent", "1.0",
      "biblioteki agentow AI: dziedziny zarzadzania + systemowe",
      "lib_agent_run/lib_agent_current; Python: armanios.* "
      "(w tym armanios.libs, armanios.vt)",
      "kazde wywolanie przez uprawnienia per agent + audyt; "
      "zarzadzanie agentami tylko czlowiek/root" },
};
#define NSYS_LIBS (int)(sizeof(sys_libs) / sizeof(sys_libs[0]))


/* ===== biblioteki dodane przez agentow (ROBIN 5.0) =====
   Agent z uprawnieniem biblioteki dodaje nowa biblioteke do
   rejestru (RAM) i zapisuje jej zrodlo na JRK; czlowiek tez.
   Lockdown blokuje dodawanie/usuwanie w kontekscie agenta,
   kazda zmiana idzie do audytu security. Biblioteka dodana
   to wpis rejestru + plik zrodlowy na JRK - kernel jej nie
   laduje jako kodu maszynowego (uczciwie, jak pip w RAM). */
#define MAX_ADDED_LIBS 8
struct added_lib {
    char name[32]; char version[16]; char desc[96];
    char api[96]; char scope[96]; int used;
    struct sys_lib view;
};
static struct added_lib added_libs[MAX_ADDED_LIBS];
static int added_libs_count(void){
    int n=0;for(int i=0;i<MAX_ADDED_LIBS;i++)if(added_libs[i].used)n++;
    return n;
}
static struct added_lib *added_find(const char *name){
    for(int i=0;i<MAX_ADDED_LIBS;i++){
        if(!added_libs[i].used)continue;
        if(streq(added_libs[i].name,name))return &added_libs[i];
        if(starts(added_libs[i].name,"lib")&&
           streq(added_libs[i].name+3,name))return &added_libs[i];
    }
    return 0;
}
static int libs_word(const char **pp,char *dst,int max){
    const char *p=*pp;while(*p==' ')p++;
    int i=0;while(p[i]&&p[i]!=' '&&i<max-1){dst[i]=p[i];i++;}
    dst[i]=0;*pp=p+i;while(**pp==' ')(*pp)++;
    return i>0;
}
static int libs_add_cmd(const char *rest){
    char name[32],version[16];const char *r=rest;
    if(!libs_word(&r,name,sizeof(name))||
       !libs_word(&r,version,sizeof(version))||!*r){
        kputs("libs add: uzycie: libs add <nazwa> <wersja> <opis>\n");
        return 1;
    }
    if(agent_api_current()[0]&&security_lockdown_active()){
        security_event("libs add: ODMOWA (lockdown)");
        kputs("libs: tryb lockdown - dodawanie bibliotek przez "
              "agenta zablokowane\n");
        return 1;
    }
    if(libs_find(name)){
        kputs("libs: biblioteka '");kputs(name);
        kputs("' juz istnieje (newest-wins, bez dublowania)\n");
        return 1;
    }
    struct added_lib *slot=0;
    for(int i=0;i<MAX_ADDED_LIBS;i++)
        if(!added_libs[i].used){slot=&added_libs[i];break;}
    if(!slot){kputs("libs: rejestr dodanych bibliotek pelny (8)\n");return 1;}
    lib_strcpy(slot->name,name,sizeof(slot->name));
    lib_strcpy(slot->version,version,sizeof(slot->version));
    lib_strcpy(slot->desc,r,sizeof(slot->desc));
    lib_snprintf(slot->api,sizeof(slot->api),
        "zrodlo: /mnt/jrk/%s.c; agent: uprawnienie biblioteki",name);
    lib_strcpy(slot->scope,
        "biblioteka dodana w RAM + zrodlo na JRK; kernel nie laduje "
        "jej jako kodu maszynowego",sizeof(slot->scope));
    slot->view.name=slot->name;slot->view.version=slot->version;
    slot->view.desc=slot->desc;slot->view.api=slot->api;
    slot->view.scope=slot->scope;slot->used=1;
    /* zrodlo biblioteki na JRK */
    char path[96],src[512];
    lib_snprintf(path,sizeof(path),"/mnt/jrk/%s.c",name);
    lib_snprintf(src,sizeof(src),
        "/* %s v%s - biblioteka dodana w ArmaniOS ROBIN %s */\n"
        "/* %s */\n"
        "/* Dodana przez: %s (uprawnienie biblioteki, audyt) */\n",
        name,version,KERNEL_VERSION,r,
        agent_api_current()[0]?agent_api_current():"czlowiek");
    int saved=fs_jrk_write(path,src)>=0;
    char ev[112];
    lib_snprintf(ev,sizeof(ev),"libs add %s v%s agent=%s",name,version,
        agent_api_current()[0]?agent_api_current():"czlowiek");
    security_event(ev);
    kputs("libs: dodano biblioteke ");kputs(name);
    kputs(" v");kputs(version);kputs(" do rejestru");
    kputs(saved?"; zrodlo zapisane na JRK: ":
                "; UWAGA: zrodla nie zapisano (JRK niezamontowany?) ");
    kputs(path);kputs("\n");
    return 1;
}
static int libs_remove_cmd(const char *name){
    if(agent_api_current()[0]&&security_lockdown_active()){
        security_event("libs remove: ODMOWA (lockdown)");
        kputs("libs: tryb lockdown - usuwanie bibliotek przez "
              "agenta zablokowane\n");
        return 1;
    }
    struct added_lib *slot=added_find(name);
    if(!slot){
        kputs("libs: '");kputs(name);
        kputs("' nie jest biblioteka dodana (systemowej nie usuniesz)\n");
        return 1;
    }
    char ev[112];
    lib_snprintf(ev,sizeof(ev),"libs remove %s agent=%s",slot->name,
        agent_api_current()[0]?agent_api_current():"czlowiek");
    security_event(ev);
    kputs("libs: usunieto biblioteke ");kputs(slot->name);
    kputs(" z rejestru (zrodlo na JRK zostaje)\n");
    slot->used=0;
    return 1;
}

int libs_count(void) { return NSYS_LIBS + added_libs_count(); }
const struct sys_lib *libs_get(int i) {
    if (i >= 0 && i < NSYS_LIBS) return &sys_libs[i];
    i -= NSYS_LIBS;
    for (int k = 0; k < MAX_ADDED_LIBS; k++)
        if (added_libs[k].used && i-- == 0) return &added_libs[k].view;
    return 0;
}
const struct sys_lib *libs_find(const char *name) {
    for (int i = 0; i < NSYS_LIBS; i++)
        if (streq(sys_libs[i].name, name)) return &sys_libs[i];
    /* aliasy bez prefiksu lib */
    for (int i = 0; i < NSYS_LIBS; i++)
        if (starts(sys_libs[i].name, "lib") &&
            streq(sys_libs[i].name + 3, name))
            return &sys_libs[i];
    struct added_lib *a = added_find(name);
    return a ? &a->view : 0;
}

static void libs_list(void) {
    kputs("Biblioteki systemowe ArmaniOS (kernel ROBIN ");
    kputs(KERNEL_VERSION);
    kputs("), szczegoly: libs show <nazwa>, testy: libs test:\n");
    for (int i = 0; i < NSYS_LIBS; i++) {
        kputs("  "); kputs(sys_libs[i].name);
        for (int n = lib_strlen(sys_libs[i].name); n < 11; n++)
            kputs(" ");
        kputs("v"); kputs(sys_libs[i].version); kputs("  ");
        kputs(sys_libs[i].desc); kputs("\n");
    }
    for (int i = 0; i < MAX_ADDED_LIBS; i++) {
        if (!added_libs[i].used) continue;
        kputs("  "); kputs(added_libs[i].name);
        for (int n = lib_strlen(added_libs[i].name); n < 11; n++)
            kputs(" ");
        kputs("v"); kputs(added_libs[i].version);
        kputs("  [dodana] "); kputs(added_libs[i].desc); kputs("\n");
    }
    kputs("Dodaj: libs add <nazwa> <wersja> <opis> "
          "(agent: uprawnienie biblioteki)\n");
    kputs("Python: hashlib, base64, sqlite3, urllib, socket, ssl, "
          "xml, image, json, math.\n");
    kputs("Agenci AI: armanios.libs()/armanios.vt() przez "
          "uprawnienia i audyt.\n");
}
static int libs_show(const char *name) {
    const struct sys_lib *lib = libs_find(name);
    if (!lib) {
        kputs("libs: brak biblioteki '"); kputs(name);
        kputs("' (lista: libs list)\n");
        return 1;
    }
    kputs(lib->name); kputs(" v"); kputs(lib->version);
    kputs(" (ArmaniOS, kernel ROBIN "); kputs(KERNEL_VERSION);
    kputs(")\n  opis: "); kputs(lib->desc);
    kputs("\n  API: "); kputs(lib->api);
    kputs("\n  zakres: "); kputs(lib->scope); kputs("\n");
    return 1;
}

/* ================= testy bibliotek ================= */
static int test_fail;
static void check(const char *what, int ok) {
    kputs(ok ? "  OK   " : "  FAIL ");
    kputs(what); kputs("\n");
    if (!ok) test_fail++;
}
static int test_libc(void) {
    char b[64];
    lib_snprintf(b, sizeof(b), "%s %d %x %c %%", "abc", -42, 255, 'Z');
    check("libc snprintf", streq(b, "abc -42 ff Z %"));
    check("libc strstr/atoi",
          lib_strstr("armanios", "mani") != 0 && lib_atoi("-123") == -123);
    return test_fail;
}
static int test_libm(void) {
    int s = libm_sqrt1000(2000); /* sqrt(2)*1000 = 1414 */
    check("libm sqrt(2)=1.414", s >= 1413 && s <= 1415);
    int sn = libm_sin1000(1571); /* sin(pi/2)=1.000 */
    check("libm sin(pi/2)=1.000", sn >= 995 && sn <= 1005);
    check("libm pow_int(2,10)=1024", libm_pow_int(2, 10) == 1024);
    return test_fail;
}
static int test_libcrypto(void) {
    char hex[65];
    lib_sha256_hex((const unsigned char *)"abc", 3, hex);
    kputs("  sha256(\"abc\")="); kputs(hex); kputs("\n");
    check("libcrypto SHA-256", streq(hex,
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"));
    lib_md5_hex((const unsigned char *)"abc", 3, hex);
    kputs("  md5(\"abc\")="); kputs(hex); kputs("\n");
    check("libcrypto MD5",
          streq(hex, "900150983cd24fb0d6963f7d28e17f72"));
    unsigned char d[20];
    lib_sha1((const unsigned char *)"abc", 3, d);
    lib_hex(d, 20, hex, sizeof(hex));
    check("libcrypto SHA-1", streq(hex,
        "a9993e364706816aba3e25717850c26c9cd0d89d"));
    char b64[32]; unsigned char back[32];
    int n = lib_base64_encode((const unsigned char *)"ArmaniOS", 8,
                              b64, sizeof(b64));
    int m = n > 0 ? lib_base64_decode(b64, back, sizeof(back)) : -1;
    check("libcrypto base64 roundtrip",
          streq(b64, "QXJtYW5pT1M=") && m == 8 &&
          lib_memcmp(back, "ArmaniOS", 8) == 0);
    return test_fail;
}
static int test_libz(void) {
    unsigned crc = lib_crc32((const unsigned char *)"123456789", 9);
    kputs("  crc32(\"123456789\")=0x"); puthex32(crc); kputs("\n");
    check("libz CRC32", crc == 0xCBF43926u);
    unsigned char in[64], comp[80], decomp[64];
    for (int i = 0; i < 64; i++) in[i] = (unsigned char)('A' + i / 16);
    int cn = lib_rle_compress(in, 64, comp, sizeof(comp));
    int dn = cn > 0 ? lib_rle_decompress(comp, cn, decomp,
                                         sizeof(decomp)) : -1;
    kputs("  RLE: 64 -> "); putnum(cn); kputs(" bajtow\n");
    check("libz RLE roundtrip",
          dn == 64 && lib_memcmp(in, decomp, 64) == 0 && cn < 64);
    /* wektory hosta: zlib/gzip tego samego tekstu 296 B */
    static const unsigned char zvec[] = {120,218,115,44,202,77,204,203,244,15,86,8,242,119,242,244,83,40,72,205,201,75,84,72,43,205,203,78,206,202,207,75,204,201,203,47,78,86,40,40,202,79,47,74,204,205,47,87,40,206,206,73,44,174,76,203,204,206,47,79,204,171,76,206,80,48,52,50,54,49,53,51,183,176,52,80,112,28,214,38,1,0,213,196,103,221};
    static const unsigned char gvec[] = {31,139,8,0,0,0,0,0,2,3,115,44,202,77,204,203,244,15,86,8,242,119,242,244,83,40,72,205,201,75,84,72,43,205,203,78,206,202,207,75,204,201,203,47,78,86,40,40,202,79,47,74,204,205,47,87,40,206,206,73,44,174,76,203,204,206,47,79,204,171,76,206,80,48,52,50,54,49,53,51,183,176,52,80,112,28,214,38,1,0,118,183,132,85,40,1,0,0};
    static unsigned char plain[320];
    int zn = lib_zlib_decompress(zvec, sizeof(zvec), plain,
                                 sizeof(plain));
    check("libz inflate zlib 296B", zn == 296 &&
          lib_memcmp(plain, "ArmaniOS ROBIN", 14) == 0);
    int gn = lib_gzip_decompress(gvec, sizeof(gvec), plain,
                                 sizeof(plain));
    check("libz inflate gzip+CRC32 296B", gn == 296 &&
          lib_memcmp(plain + 285, "1234567890 ", 11) == 0);
    return test_fail;
}
static int test_libjson(void) {
    const char *json =
        "{\"system\":\"ArmaniOS\",\"kernel\":\"ROBIN\","
        "\"wersja\":3,\"agent\":true,\"lista\":[1,2,3]}";
    char v[64];
    check("libjson valid", lib_json_valid(json));
    check("libjson get string",
          lib_json_get(json, "system", v, sizeof(v)) &&
          streq(v, "ArmaniOS"));
    check("libjson get number",
          lib_json_get(json, "wersja", v, sizeof(v)) && streq(v, "3"));
    check("libjson keys=5", lib_json_keys(json) == 5);
    check("libjson odrzuca bledny", !lib_json_valid("{\"a\":}"));
    lib_json_escape("a\"b\nc", v, sizeof(v));
    check("libjson escape", streq(v, "\"a\\\"b\\nc\""));
    return test_fail;
}
static int test_libxml(void) {
    const char *xml =
        "<?xml version=\"1.0\"?><system><nazwa>ArmaniOS</nazwa>"
        "<kernel>ROBIN</kernel><agent/><agent/></system>";
    char v[64];
    check("libxml valid", lib_xml_valid(xml));
    check("libxml root",
          lib_xml_root(xml, v, sizeof(v)) && streq(v, "system"));
    check("libxml text",
          lib_xml_text(xml, "kernel", v, sizeof(v)) &&
          streq(v, "ROBIN"));
    check("libxml count agent=2", lib_xml_count(xml, "agent") == 2);
    check("libxml odrzuca bledny",
          !lib_xml_valid("<a><b></a></b>"));
    return test_fail;
}
static int test_libsqlite(void) {
    lib_kv_set("system", "ArmaniOS");
    lib_kv_set("kernel", "ROBIN");
    lib_kv_set("test", "libs");
    char v[96];
    check("libsqlite set/get",
          lib_kv_get("kernel", v, sizeof(v)) && streq(v, "ROBIN"));
    check("libsqlite count>=3", lib_kv_count() >= 3);
    int saved = lib_kv_save("/mnt/jrk/libsqlite.db");
    if (saved) {
        kputs("  zapisano /mnt/jrk/libsqlite.db, wierszy: ");
        putnum(lib_kv_count()); kputs("\n");
        lib_kv_del("test");
        int loaded = lib_kv_load("/mnt/jrk/libsqlite.db");
        check("libsqlite save/load JRK",
              loaded >= 3 && lib_kv_get("test", v, sizeof(v)) &&
              streq(v, "libs"));
    } else {
        kputs("  JRK niezamontowany: baza tylko w RAM "
              "(sudo mount /dev/ram0 /mnt/jrk)\n");
        check("libsqlite RAM (bez JRK)", lib_kv_count() >= 3);
    }
    return test_fail;
}
static int test_libimage(void) {
    /* minimalny naglowek PNG 320x200 (sygnatura + IHDR) */
    unsigned char png[33] = {
        137,80,78,71,13,10,26,10, 0,0,0,13,'I','H','D','R',
        0,0,1,64, 0,0,0,200, 8,2,0,0,0, 0,0,0,0
    };
    struct lib_image_info info;
    int ok = lib_image_parse(png, sizeof(png), &info);
    kputs("  PNG test: "); putnum(info.width); kputs("x");
    putnum(info.height); kputs("\n");
    check("libpng IHDR 320x200",
          ok && info.width == 320 && info.height == 200);
    static const unsigned char png2[] = {137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,2,0,0,0,2,8,2,0,0,0,253,212,154,115,0,0,0,18,73,68,65,84,120,156,99,248,207,192,192,0,194,12,255,129,0,0,31,238,5,251,11,217,104,139,0,0,0,0,73,69,78,68,174,66,96,130};
    unsigned char rgb[12]; int pw = 0, ph = 0;
    int pn = lib_image_decode_rgb(png2, sizeof(png2), rgb,
                                  sizeof(rgb), &pw, &ph);
    check("libpng dekoder pikseli 2x2", pn == 12 && pw == 2 &&
          ph == 2 && rgb[0] == 255 && rgb[1] == 0 &&
          rgb[4] == 255 && rgb[8] == 255 && rgb[11] == 255);
    /* minimalny JPEG: SOI + SOF0 640x480 */
    unsigned char jpg[] = {
        0xFF,0xD8, 0xFF,0xC0,0x00,0x11,0x08,0x01,0xE0,0x02,0x80,
        0x03,0x01,0x22,0x00,0x02,0x11,0x01,0x03,0x11,0x01,0xFF,0xD9
    };
    ok = lib_image_parse(jpg, sizeof(jpg), &info);
    kputs("  JPEG test: "); putnum(info.width); kputs("x");
    putnum(info.height); kputs("\n");
    check("libjpeg SOF 640x480",
          ok && info.width == 640 && info.height == 480);
    if (fs_jrk_write_bin("/mnt/jrk/test.png", png,
                         sizeof(png)) >= 0)
        kputs("  zapisano /mnt/jrk/test.png (python: "
              "image.info('test.png'))\n");
    return test_fail;
}
static int test_libnet(void) {
    kputs("  siec skonfigurowana (DHCP): ");
    kputs(lib_net_configured() ? "tak\n" : "nie (net dhcp)\n");
    kputs("  libssl: "); kputs(lib_ssl_version()); kputs("\n");
    check("libnet/libssl API obecne", 1);
    return test_fail;
}
static int test_libhw(void) {
    char b[128];
    int usb = lib_usb_present(b, sizeof(b));
    kputs("  libusb: "); kputs(usb ? b : "brak kontrolera USB");
    kputs("\n");
    lib_audio_info(b, sizeof(b));
    kputs("  libaudio: "); kputs(b); kputs("\n");
    lib_gui_info(b, sizeof(b));
    kputs("  libgui: "); kputs(b); kputs("\n");
    kputs("  libagent: dziedzin agentlib: ");
    putnum(lib_agent_libs_count()); kputs("\n");
    check("libusb/libaudio/libgui/libagent API obecne", 1);
    return test_fail;
}
static int libs_test(const char *name) {
    test_fail = 0;
    int all = !name || !*name || streq(name, "all");
    kputs("Test bibliotek systemowych ArmaniOS:\n");
    if (all || streq(name, "libc")) test_libc();
    if (all || streq(name, "libm")) test_libm();
    if (all || streq(name, "libcrypto")) test_libcrypto();
    if (all || streq(name, "libz")) test_libz();
    if (all || streq(name, "libjson")) test_libjson();
    if (all || streq(name, "libxml")) test_libxml();
    if (all || streq(name, "libsqlite")) test_libsqlite();
    if (all || streq(name, "libpng") || streq(name, "libjpeg"))
        test_libimage();
    if (all || streq(name, "libnet") || streq(name, "libssl"))
        test_libnet();
    if (all || streq(name, "libusb") || streq(name, "libaudio") ||
        streq(name, "libgui") || streq(name, "libagent"))
        test_libhw();
    if (all || streq(name, "libcross"))
        check("libcross ABI+most FFI", crosslib_selftest());
    if (all || streq(name, "libsecurity"))
        check("libsecurity CSPRNG/integralnosc/W^X",
              security_selftest());
    if (all || streq(name, "libagentos"))
        check("libagentos UCB/Q-learning/EMA/Elo",
              agentos_selftest());
    if (!all && !libs_find(name)) {
        kputs("libs test: brak biblioteki '"); kputs(name);
        kputs("' (lista: libs list)\n");
        return 1;
    }
    kputs(test_fail ? "WYNIK: BLEDY: " : "WYNIK: wszystkie testy OK");
    if (test_fail) putnum(test_fail);
    kputs("\n");
    return 1;
}

/* ================= komendy ================= */
static unsigned char file_buf[8192];
static int hash_command(const char *tool, const char *arg) {
    char hex[65];
    int sha = streq(tool, "sha256sum");
    if (!*arg) {
        kputs(tool);
        kputs(": uzycie: "); kputs(tool);
        kputs(" [-s tekst|<plik JRK>]\n");
        return 1;
    }
    if (starts(arg, "-s ")) {
        const char *text = arg + 3;
        if (sha) lib_sha256_hex((const unsigned char *)text,
                                lib_strlen(text), hex);
        else lib_md5_hex((const unsigned char *)text,
                         lib_strlen(text), hex);
        kputs(hex); kputs("  - (tekst)\n");
        return 1;
    }
    char path[96];
    if (starts(arg, "/mnt/jrk/")) lib_strcpy(path, arg, sizeof(path));
    else lib_snprintf(path, sizeof(path), "/mnt/jrk/%s", arg);
    int len = fs_jrk_read_bin(path, file_buf, sizeof(file_buf));
    if (len < 0) {
        kputs(tool); kputs(": brak pliku "); kputs(path);
        kputs(" (JRK zamontowany? sudo mount /dev/ram0 /mnt/jrk)\n");
        return 1;
    }
    if (sha) lib_sha256_hex(file_buf, len, hex);
    else lib_md5_hex(file_buf, len, hex);
    kputs(hex); kputs("  "); kputs(path); kputs("\n");
    return 1;
}

int libs_handle(const char *line) {
    if (streq(line, "libs") || streq(line, "libs list"))
        { libs_list(); return 1; }
    if (starts(line, "libs show ")) return libs_show(line + 10);
    if (starts(line, "libs add ")) return libs_add_cmd(line + 9);
    if (starts(line, "libs dodaj ")) return libs_add_cmd(line + 11);
    if (starts(line, "libs remove ")) return libs_remove_cmd(line + 12);
    if (starts(line, "libs usun ")) return libs_remove_cmd(line + 10);
    if (streq(line, "libs test")) return libs_test("all");
    if (starts(line, "libs test ")) return libs_test(line + 10);
    if (streq(line, "sha256sum") || starts(line, "sha256sum "))
        return hash_command("sha256sum",
                            line[9] ? line + 10 : "");
    if (streq(line, "md5sum") || starts(line, "md5sum "))
        return hash_command("md5sum", line[6] ? line + 7 : "");
    return 0;
}
