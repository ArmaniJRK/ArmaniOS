/* Wi-Fi 802.11: parser beaconow + WPA2-PSK. Patrz wifi.h. */
#include "wifi.h"

typedef unsigned int u32;
typedef unsigned char u8;
typedef unsigned long long u64;

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static u32 rol(u32 x, int n) { return (x << n) | (x >> (32 - n)); }

/* ---------- SHA-1 (do HMAC/PBKDF2 WPA2) ---------- */
static void sha1(const u8 *msg, int len, u8 out[20]) {
    u32 h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476,
                0xC3D2E1F0};
    int total = ((len + 9 + 63) / 64) * 64;
    for (int off = 0; off < total; off += 64) {
        u8 blk[64];
        for (int i = 0; i < 64; i++) {
            int p = off + i;
            if (p < len) blk[i] = msg[p];
            else if (p == len) blk[i] = 0x80;
            else if (p >= total - 8)
                blk[i] = (u8)(((u64)len * 8) >> (8 * (total - 1 - p)));
            else blk[i] = 0;
        }
        u32 w[80];
        for (int i = 0; i < 16; i++)
            w[i] = (u32)blk[i * 4] << 24 | (u32)blk[i * 4 + 1] << 16 |
                   (u32)blk[i * 4 + 2] << 8 | blk[i * 4 + 3];
        for (int i = 16; i < 80; i++)
            w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            u32 f, k;
            if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else             { f = b ^ c ^ d;                   k = 0xCA62C1D6; }
            u32 tmp = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (u8)(h[i] >> 24); out[i * 4 + 1] = (u8)(h[i] >> 16);
        out[i * 4 + 2] = (u8)(h[i] >> 8); out[i * 4 + 3] = (u8)h[i];
    }
}
static void hmac_sha1(const u8 *key, int klen, const u8 *msg, int mlen,
                      u8 out[20]) {
    u8 k[64], buf[64 + 256];
    for (int i = 0; i < 64; i++) k[i] = 0;
    if (klen > 64) sha1(key, klen, k);
    else for (int i = 0; i < klen; i++) k[i] = key[i];
    for (int i = 0; i < 64; i++) buf[i] = k[i] ^ 0x36;
    for (int i = 0; i < mlen && i < 256; i++) buf[64 + i] = msg[i];
    u8 inner[20];
    sha1(buf, 64 + mlen, inner);
    for (int i = 0; i < 64; i++) buf[i] = k[i] ^ 0x5C;
    for (int i = 0; i < 20; i++) buf[64 + i] = inner[i];
    sha1(buf, 64 + 20, out);
}
void wifi_wpa2_pmk(const char *passphrase, const char *ssid,
                   unsigned char pmk[32]) {
    /* PBKDF2-HMAC-SHA1, 4096 iteracji, 32 bajty (2 bloki). */
    int plen = slen(passphrase), sl = slen(ssid);
    for (int block = 1; block <= 2; block++) {
        u8 msg[40];
        for (int i = 0; i < sl && i < 32; i++) msg[i] = (u8)ssid[i];
        msg[sl] = 0; msg[sl + 1] = 0; msg[sl + 2] = 0;
        msg[sl + 3] = (u8)block;
        u8 u[20], t[20];
        hmac_sha1((const u8 *)passphrase, plen, msg, sl + 4, u);
        for (int i = 0; i < 20; i++) t[i] = u[i];
        for (int iter = 1; iter < 4096; iter++) {
            hmac_sha1((const u8 *)passphrase, plen, u, 20, u);
            for (int i = 0; i < 20; i++) t[i] ^= u[i];
        }
        int n = block == 1 ? 20 : 12;
        for (int i = 0; i < n; i++) pmk[(block - 1) * 20 + i] = t[i];
    }
}

/* ---------- parser beacon / probe response ---------- */
int wifi_parse_beacon(const unsigned char *f, int len,
                      struct wifi_ap *out) {
    /* Naglowek MAC 24B + fixed params 12B (timestamp, interval,
       capability), potem tagged parameters. */
    if (len < 36) return 0;
    int subtype = (f[0] >> 4) & 0xF;
    int type = (f[0] >> 2) & 0x3;
    if (type != 0 || (subtype != 8 && subtype != 5)) return 0;
    for (int i = 0; i < 6; i++) out->bssid[i] = f[16 + i];
    unsigned cap = f[34] | (f[35] << 8);
    out->privacy = (cap & 0x10) ? 1 : 0;
    out->ssid[0] = 0; out->channel = 0; out->rsn = 0;
    int p = 36;
    while (p + 2 <= len) {
        int id = f[p], l = f[p + 1];
        if (p + 2 + l > len) break;
        const u8 *v = f + p + 2;
        if (id == 0 && l <= 32) {           /* SSID */
            int i = 0;
            for (; i < l; i++)
                out->ssid[i] = (v[i] >= 32 && v[i] < 127) ? (char)v[i] : '?';
            out->ssid[i] = 0;
        } else if (id == 3 && l >= 1) {     /* DS parameter set */
            out->channel = v[0];
        } else if (id == 48) {              /* RSN (WPA2) */
            out->rsn = 1;
        }
        p += 2 + l;
    }
    return 1;
}

int wifi_selftest(void) {
    int err = 0;
    /* Syntetyczny beacon: SSID ArmaniWiFi, kanal 6, RSN. */
    static const u8 beacon[] = {
        0x80, 0x00, 0x00, 0x00,                         /* FC + duration */
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,             /* DA broadcast */
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,             /* SA */
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,             /* BSSID */
        0x00, 0x00,                                     /* seq */
        0, 0, 0, 0, 0, 0, 0, 0,                         /* timestamp */
        0x64, 0x00,                                     /* interval */
        0x31, 0x04,                                     /* capability+privacy */
        0, 10, 'A', 'r', 'm', 'a', 'n', 'i', 'W', 'i', 'F', 'i',
        1, 4, 0x82, 0x84, 0x8B, 0x96,                   /* rates */
        3, 1, 6,                                        /* kanal 6 */
        48, 20, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4,
        1, 0, 0, 0x0F, 0xAC, 2, 0, 0,                   /* RSN WPA2-PSK */
    };
    struct wifi_ap ap;
    if (!wifi_parse_beacon(beacon, (int)sizeof(beacon), &ap)) err++;
    else {
        const char *want = "ArmaniWiFi";
        for (int i = 0; want[i]; i++)
            if (ap.ssid[i] != want[i]) err++;
        if (ap.channel != 6 || !ap.rsn || !ap.privacy) err++;
        if (ap.bssid[0] != 0x00 || ap.bssid[5] != 0x55) err++;
    }
    /* Wektor IEEE 802.11i: haslo "password", SSID "IEEE". */
    static const u8 want_pmk[32] = {
        0xF4, 0x2C, 0x6F, 0xC5, 0x2D, 0xF0, 0xEB, 0xEF,
        0x9E, 0xBB, 0x4B, 0x90, 0xB3, 0x8A, 0x5F, 0x90,
        0x2E, 0x83, 0xFE, 0x1B, 0x13, 0x5A, 0x70, 0xE2,
        0x3A, 0xED, 0x76, 0x2E, 0x97, 0x10, 0xA1, 0x2E,
    };
    u8 pmk[32];
    wifi_wpa2_pmk("password", "IEEE", pmk);
    for (int i = 0; i < 32; i++) if (pmk[i] != want_pmk[i]) err++;
    return err;
}
