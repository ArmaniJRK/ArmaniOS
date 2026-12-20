/* Klient TLS 1.3 ArmaniOS: X25519 + ChaCha20-Poly1305 +
   SHA-256/HKDF, handshake z weryfikacja Finished, HTTPS GET.
   Ograniczenia w tls.h (brak weryfikacji lancucha CA). */
#include "tls.h"
#include "security.h"
#include "x509.h"
#include "drivers.h"
#include "libs.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *dst, const char *src, int max) {
    int i = 0;
    while (src[i] && i < max - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void scat(char *dst, const char *src, int max) {
    int n = slen(dst); scpy(dst + n, src, max - n);
}
static void memz(void *p, int n) { u8 *b = (u8 *)p; while (n--) *b++ = 0; }
static void memc(void *d, const void *s, int n) {
    u8 *dd = (u8 *)d; const u8 *ss = (const u8 *)s;
    while (n--) *dd++ = *ss++;
}
static int memeq(const u8 *a, const u8 *b, int n) {
    u8 d = 0;
    for (int i = 0; i < n; i++) d |= (u8)(a[i] ^ b[i]);
    return d == 0;
}
static u32 rol32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }
static u32 ror32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
static u32 ld32le(const u8 *p) {
    return p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static void st32le(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

/* ---------- SHA-256 (kontekst, do transkryptu TLS) ---------- */
struct sha256 { u32 h[8]; u64 len; u8 buf[64]; int buflen; };
static const u32 sha_k[64] = {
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
static void sha_block(struct sha256 *s, const u8 *p) {
    u32 w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((u32)p[4*i] << 24) | ((u32)p[4*i+1] << 16) |
               ((u32)p[4*i+2] << 8) | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        u32 s0 = ror32(w[i-15],7) ^ ror32(w[i-15],18) ^ (w[i-15] >> 3);
        u32 s1 = ror32(w[i-2],17) ^ ror32(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],
        e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = ror32(e,6) ^ ror32(e,11) ^ ror32(e,25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + S1 + ch + sha_k[i] + w[i];
        u32 S0 = ror32(a,2) ^ ror32(a,13) ^ ror32(a,22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}
static void sha_init(struct sha256 *s) {
    s->h[0]=0x6a09e667; s->h[1]=0xbb67ae85; s->h[2]=0x3c6ef372;
    s->h[3]=0xa54ff53a; s->h[4]=0x510e527f; s->h[5]=0x9b05688c;
    s->h[6]=0x1f83d9ab; s->h[7]=0x5be0cd19;
    s->len = 0; s->buflen = 0;
}
static void sha_update(struct sha256 *s, const u8 *p, int len) {
    s->len += (u64)len;
    while (len > 0) {
        int take = 64 - s->buflen;
        if (take > len) take = len;
        memc(s->buf + s->buflen, p, take);
        s->buflen += take; p += take; len -= take;
        if (s->buflen == 64) { sha_block(s, s->buf); s->buflen = 0; }
    }
}
static void sha_final(struct sha256 *s, u8 out[32]) {
    u64 bits = s->len * 8;
    u8 pad = 0x80;
    sha_update(s, &pad, 1);
    pad = 0;
    while (s->buflen != 56) sha_update(s, &pad, 1);
    u8 lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (u8)(bits >> (56 - 8 * i));
    /* buflen==56: dopisz dlugosc bez liczenia do s->len */
    memc(s->buf + 56, lb, 8);
    sha_block(s, s->buf);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (u8)(s->h[i] >> 24); out[4*i+1] = (u8)(s->h[i] >> 16);
        out[4*i+2] = (u8)(s->h[i] >> 8); out[4*i+3] = (u8)s->h[i];
    }
}
static void sha256_once(const u8 *p, int len, u8 out[32]) {
    struct sha256 s; sha_init(&s); sha_update(&s, p, len);
    sha_final(&s, out);
}
static void hmac256(const u8 *key, int klen, const u8 *msg, int mlen,
                    u8 out[32]) {
    u8 k[64], ipad[64], opad[64], inner[32];
    memz(k, 64);
    if (klen > 64) sha256_once(key, klen, k);
    else memc(k, key, klen);
    for (int i = 0; i < 64; i++) {
        ipad[i] = (u8)(k[i] ^ 0x36); opad[i] = (u8)(k[i] ^ 0x5c);
    }
    struct sha256 s;
    sha_init(&s); sha_update(&s, ipad, 64); sha_update(&s, msg, mlen);
    sha_final(&s, inner);
    sha_init(&s); sha_update(&s, opad, 64); sha_update(&s, inner, 32);
    sha_final(&s, out);
}
/* HKDF-Expand-Label TLS 1.3 (bez kontekstu albo z hashem). */
static void hkdf_expand_label(const u8 secret[32], const char *label,
                              const u8 *ctx, int ctxlen,
                              u8 *out, int outlen) {
    u8 info[128]; int o = 0;
    info[o++] = (u8)(outlen >> 8); info[o++] = (u8)outlen;
    const char *prefix = "tls13 ";
    int ll = 6 + slen(label);
    info[o++] = (u8)ll;
    memc(info + o, prefix, 6); o += 6;
    memc(info + o, label, slen(label)); o += slen(label);
    info[o++] = (u8)ctxlen;
    if (ctxlen) { memc(info + o, ctx, ctxlen); o += ctxlen; }
    u8 t[32]; int done = 0; u8 counter = 1;
    while (done < outlen) {
        u8 msg[160]; int mo = 0;
        if (done > 0) { memc(msg, t, 32); mo = 32; }
        memc(msg + mo, info, o); mo += o;
        msg[mo++] = counter++;
        hmac256(secret, 32, msg, mo, t);
        int take = outlen - done; if (take > 32) take = 32;
        memc(out + done, t, take); done += take;
    }
}
static void derive_secret(const u8 secret[32], const char *label,
                          const u8 transcript_hash[32], u8 out[32]) {
    hkdf_expand_label(secret, label, transcript_hash, 32, out, 32);
}

/* ---------- entropia (slaba: czas+MAC+licznik, uczciwie) ---------- */
static u8 rng_state[32];
static u32 rng_counter;
void tls_seed_entropy(const u8 *data, int len) {
    u8 buf[96]; int o = 0;
    memc(buf, rng_state, 32); o = 32;
    int take = len > 60 ? 60 : len;
    memc(buf + o, data, take); o += take;
    st32le(buf + o, rng_counter++); o += 4;
    sha256_once(buf, o, rng_state);
}
static void rng_bytes(u8 *out, int len) {
    while (len > 0) {
        u8 buf[40], hash[32];
        memc(buf, rng_state, 32);
        st32le(buf + 32, rng_counter++);
        sha256_once(buf, 36, hash);
        memc(rng_state, hash, 32);
        int take = len > 32 ? 32 : len;
        memc(out, hash, take); out += take; len -= take;
    }
}

/* ---------- X25519: pole 2^255-19, 16x16-bit limb ---------- */
typedef u16 fe[16];
static const fe fe_p = {0xFFED,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
                        0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
                        0xFFFF,0xFFFF,0xFFFF,0x7FFF};
/* Normalizacja tablicy 32-bitowych limb (base 2^16) do fe mod p. */
static void fe_norm(fe out, u64 v[32]) {
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < 31; i++) {
            v[i + 1] += v[i] >> 16;
            v[i] &= 0xFFFF;
        }
        /* zlozenie bitow >= 256: 2^256 = 38 (mod p) */
        u64 hi = 0;
        for (int i = 31; i >= 16; i--) {
            hi |= v[i];
            v[i - 16] += v[i] * 38;
            v[i] = 0;
        }
        if (!hi && v[15] < 0x10000) break;
    }
    for (int i = 0; i < 16; i++) out[i] = (u16)v[i];
    /* warunkowe odjecie p (kilka razy, wartosc < 2p po zlozeniu) */
    for (int tries = 0; tries < 4; tries++) {
        int ge = 1;
        for (int i = 15; i >= 0; i--) {
            if (out[i] < fe_p[i]) { ge = 0; break; }
            if (out[i] > fe_p[i]) break;
        }
        if (!ge) break;
        int borrow = 0;
        for (int i = 0; i < 16; i++) {
            int d = (int)out[i] - (int)fe_p[i] - borrow;
            borrow = d < 0 ? 1 : 0;
            out[i] = (u16)(d & 0xFFFF);
        }
    }
}
static void fe_from32(fe out, const u8 in[32]) {
    for (int i = 0; i < 16; i++)
        out[i] = (u16)(in[2*i] | (in[2*i+1] << 8));
    out[15] &= 0x7FFF;                  /* maska bitu 255 (RFC 7748) */
}
static void fe_to32(u8 out[32], const fe a) {
    for (int i = 0; i < 16; i++) {
        out[2*i] = (u8)a[i]; out[2*i+1] = (u8)(a[i] >> 8);
    }
}
static void fe_add(fe out, const fe a, const fe b) {
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++) v[i] = (u64)a[i] + b[i];
    fe_norm(out, v);
}
static void fe_sub(fe out, const fe a, const fe b) {
    u64 v[32]; memz(v, sizeof(v));
    /* a + 2p - b, zeby nie zejsc ponizej zera */
    for (int i = 0; i < 16; i++)
        v[i] = (u64)a[i] + 2u * fe_p[i] - b[i];
    fe_norm(out, v);
}
static void fe_mul(fe out, const fe a, const fe b) {
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            v[i + j] += (u64)a[i] * b[j];
    fe_norm(out, v);
}
static void fe_mul_small(fe out, const fe a, u32 m) {
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++) v[i] = (u64)a[i] * m;
    fe_norm(out, v);
}
static void fe_cswap(fe a, fe b, int swap) {
    u16 mask = swap ? 0xFFFF : 0;
    for (int i = 0; i < 16; i++) {
        u16 t = (u16)(mask & (a[i] ^ b[i]));
        a[i] ^= t; b[i] ^= t;
    }
}
static void fe_invert(fe out, const fe a) {
    /* a^(p-2), p-2 = 2^255-21 */
    fe r; memz(r, sizeof(r)); r[0] = 1;
    fe base; memc(base, a, sizeof(fe));
    for (int i = 254; i >= 0; i--) {
        fe_mul(r, r, r);
        int bit;
        if (i >= 5) bit = 1;                    /* bity 5..254: 1 */
        else bit = (0xEB >> i) & 1;             /* ...11101011 */
        if (bit) fe_mul(r, r, base);
    }
    memc(out, r, sizeof(fe));
}
static void x25519(u8 out[32], const u8 scalar_in[32],
                   const u8 u_in[32]) {
    u8 k[32]; memc(k, scalar_in, 32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;     /* clamp */
    fe x1, x2, z2, x3, z3;
    fe_from32(x1, u_in);
    memz(x2, sizeof(x2)); x2[0] = 1;
    memz(z2, sizeof(z2));
    memc(x3, x1, sizeof(fe));
    memz(z3, sizeof(z3)); z3[0] = 1;
    int swap = 0;
    for (int t = 254; t >= 0; t--) {
        int bit = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= bit;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = bit;
        fe A, B, C, D, E, AA, BB, DA, CB, t1, t2;
        fe_add(A, x2, z2); fe_sub(B, x2, z2);
        fe_add(C, x3, z3); fe_sub(D, x3, z3);
        fe_mul(AA, A, A); fe_mul(BB, B, B);
        fe_sub(E, AA, BB);
        fe_mul(DA, D, A); fe_mul(CB, C, B);
        fe_add(t1, DA, CB); fe_mul(x3, t1, t1);
        fe_sub(t1, DA, CB); fe_mul(t2, t1, t1);
        fe_mul(z3, x1, t2);
        fe_mul(x2, AA, BB);
        fe_mul_small(t1, E, 121665);            /* a24 */
        fe_add(t2, AA, t1);
        fe_mul(z2, E, t2);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);
    fe inv, res;
    fe_invert(inv, z2);
    fe_mul(res, x2, inv);
    fe_to32(out, res);
}

/* ---------- ChaCha20-Poly1305 (RFC 8439) ---------- */
static void chacha_block(const u8 key[32], const u8 nonce[12],
                         u32 counter, u8 out[64]) {
    static const char sigma[] = "expand 32-byte k";
    u32 st[16], orig[16];
    for (int i = 0; i < 4; i++) st[i] = ld32le((const u8 *)sigma + 4*i);
    for (int i = 0; i < 8; i++) st[4+i] = ld32le(key + 4*i);
    st[12] = counter;
    for (int i = 0; i < 3; i++) st[13+i] = ld32le(nonce + 4*i);
    memc(orig, st, sizeof(st));
#define QR(a,b,c,d) do { \
    st[a] += st[b]; st[d] = rol32(st[d] ^ st[a], 16); \
    st[c] += st[d]; st[b] = rol32(st[b] ^ st[c], 12); \
    st[a] += st[b]; st[d] = rol32(st[d] ^ st[a], 8); \
    st[c] += st[d]; st[b] = rol32(st[b] ^ st[c], 7); } while (0)
    for (int i = 0; i < 10; i++) {
        QR(0,4,8,12); QR(1,5,9,13); QR(2,6,10,14); QR(3,7,11,15);
        QR(0,5,10,15); QR(1,6,11,12); QR(2,7,8,13); QR(3,4,9,14);
    }
#undef QR
    for (int i = 0; i < 16; i++) st32le(out + 4*i, st[i] + orig[i]);
}
static void chacha_xor(const u8 key[32], const u8 nonce[12],
                       u32 counter, u8 *data, int len) {
    u8 block[64];
    while (len > 0) {
        chacha_block(key, nonce, counter++, block);
        int take = len > 64 ? 64 : len;
        for (int i = 0; i < take; i++) data[i] ^= block[i];
        data += take; len -= take;
    }
}
/* Poly1305: akum. base 2^16, 9 limb, mod 2^130-5. */
typedef u16 poly_acc[9];
static void poly_reduce(poly_acc a, const u64 v_in[18]) {
    u64 v[18]; memc(v, v_in, sizeof(v));
    for (int round = 0; round < 6; round++) {
        for (int i = 0; i < 17; i++) {
            v[i + 1] += v[i] >> 16;
            v[i] &= 0xFFFF;
        }
        /* bity >= 130: limb8 gorna czesc + limby 9..17, x5 */
        u64 hi[10];
        for (int i = 0; i < 9; i++)
            hi[i] = (v[8 + i] >> 2) | ((v[9 + i] & 3) << 14);
        hi[9] = v[17] >> 2;
        v[8] &= 3;
        int any = 0;
        for (int i = 9; i < 18; i++) { any |= (int)v[i]; v[i] = 0; }
        any |= (int)hi[0];
        for (int i = 0; i < 10; i++) v[i] += hi[i] * 5;
        if (!any && v[8] <= 3) {
            /* jeszcze normalizacja przeniesien */
            int big = 0;
            for (int i = 0; i < 9; i++) if (v[i] > 0xFFFF) big = 1;
            if (!big) break;
        }
    }
    for (int i = 0; i < 9; i++) a[i] = (u16)v[i];
}
static void poly1305_mac(const u8 key[32], const u8 *aad, int aadlen,
                         const u8 *ct, int ctlen, u8 tag[16]) {
    u8 r_bytes[16]; memc(r_bytes, key, 16);
    r_bytes[3] &= 15; r_bytes[7] &= 15; r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252; r_bytes[8] &= 252; r_bytes[12] &= 252;
    u16 r[8];
    for (int i = 0; i < 8; i++)
        r[i] = (u16)(r_bytes[2*i] | (r_bytes[2*i+1] << 8));
    poly_acc acc; memz(acc, sizeof(acc));
    /* dane: aad || pad16 || ct || pad16 || len(aad)64 || len(ct)64 */
    const u8 *parts[4]; int plens[4];
    u8 lenbuf[16]; memz(lenbuf, 16);
    st32le(lenbuf, (u32)aadlen); st32le(lenbuf + 8, (u32)ctlen);
    static const u8 zeros[16] = {0};
    parts[0] = aad; plens[0] = aadlen;
    parts[1] = zeros; plens[1] = (16 - (aadlen & 15)) & 15;
    parts[2] = ct; plens[2] = ctlen;
    parts[3] = zeros; plens[3] = (16 - (ctlen & 15)) & 15;
    /* przetwarzanie strumieniowe blokow 16B + blok dlugosci */
    u8 block[16]; int blen = 0;
    for (int part = 0; part < 5; part++) {
        const u8 *p = part < 4 ? parts[part] : lenbuf;
        int n = part < 4 ? plens[part] : 16;
        while (n > 0) {
            int take = 16 - blen; if (take > n) take = n;
            memc(block + blen, p, take);
            blen += take; p += take; n -= take;
            if (blen == 16) {
                u64 v[18]; memz(v, sizeof(v));
                for (int i = 0; i < 8; i++)
                    v[i] = (u64)acc[i] +
                           (u16)(block[2*i] | (block[2*i+1] << 8));
                v[8] = (u64)acc[8] + 1;         /* bit 128 */
                poly_acc sum; poly_reduce(sum, v);
                memz(v, sizeof(v));
                for (int i = 0; i < 9; i++)
                    for (int j = 0; j < 8; j++)
                        v[i + j] += (u64)sum[i] * r[j];
                poly_reduce(acc, v);
                blen = 0;
            }
        }
    }
    /* tag = (acc mod p) + s (mod 2^128); acc < 2^130 po
       redukcji, wiec jedno warunkowe odjecie p = 2^130-5 */
    static const u16 p_limbs[9] = {0xFFFB,0xFFFF,0xFFFF,0xFFFF,
                                   0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0003};
    int ge_p = 1;
    for (int i = 8; i >= 0; i--) {
        if (acc[i] < p_limbs[i]) { ge_p = 0; break; }
        if (acc[i] > p_limbs[i]) break;
    }
    if (ge_p) {
        int borrow = 0;
        for (int i = 0; i < 9; i++) {
            int d = (int)acc[i] - (int)p_limbs[i] - borrow;
            borrow = d < 0 ? 1 : 0;
            acc[i] = (u16)(d & 0xFFFF);
        }
    }
    u32 carry = 0;
    for (int i = 0; i < 8; i++) {
        u32 cur = (u32)acc[i] +
                  (u16)(key[16 + 2*i] | (key[17 + 2*i] << 8)) + carry;
        tag[2*i] = (u8)cur; tag[2*i+1] = (u8)(cur >> 8);
        carry = cur >> 16;
    }
}
static void aead_encrypt(const u8 key[32], const u8 nonce[12],
                         const u8 *aad, int aadlen,
                         u8 *data, int len, u8 tag[16]) {
    u8 poly_key[32];
    u8 block[64];
    chacha_block(key, nonce, 0, block);
    memc(poly_key, block, 32);
    chacha_xor(key, nonce, 1, data, len);
    poly1305_mac(poly_key, aad, aadlen, data, len, tag);
}
static int aead_decrypt(const u8 key[32], const u8 nonce[12],
                        const u8 *aad, int aadlen,
                        u8 *data, int len, const u8 tag[16]) {
    u8 poly_key[32], block[64], calc[16];
    chacha_block(key, nonce, 0, block);
    memc(poly_key, block, 32);
    poly1305_mac(poly_key, aad, aadlen, data, len, calc);
    if (!memeq(calc, tag, 16)) return 0;
    chacha_xor(key, nonce, 1, data, len);
    return 1;
}

/* ---------- rekordy TLS ---------- */
#define TLS_REC_MAX 18432
static u8 rec_buf[TLS_REC_MAX];
static u8 plain_buf[TLS_REC_MAX];

static int io_read_exact(struct tls_io *io, u8 *buf, int len,
                         int timeout_ms) {
    int got = 0;
    while (got < len) {
        int n = io->recv(io->ctx, buf + got, len - got, timeout_ms);
        if (n <= 0) return 0;
        got += n;
    }
    return 1;
}
/* Czytaj rekord: typ do *type, payload do rec_buf, dlugosc zwraca
   albo -1. */
static int read_record(struct tls_io *io, int *type, int timeout_ms) {
    u8 hdr[5];
    if (!io_read_exact(io, hdr, 5, timeout_ms)) return -1;
    *type = hdr[0];
    int len = (hdr[3] << 8) | hdr[4];
    if (len > TLS_REC_MAX - 5) return -1;
    memc(rec_buf, hdr, 5);
    if (len > 0 && !io_read_exact(io, rec_buf + 5, len, timeout_ms))
        return -1;
    return len;
}
struct tls_keys { u8 key[32]; u8 iv[12]; u64 seq; };
static void keys_from_secret(struct tls_keys *k, const u8 secret[32]) {
    hkdf_expand_label(secret, "key", 0, 0, k->key, 32);
    hkdf_expand_label(secret, "iv", 0, 0, k->iv, 12);
    k->seq = 0;
}
static void record_nonce(const struct tls_keys *k, u8 nonce[12]) {
    memc(nonce, k->iv, 12);
    u64 s = k->seq;
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= (u8)(s >> (8 * i));
}
static int send_encrypted(struct tls_io *io, struct tls_keys *k,
                          u8 inner_type, const u8 *data, int len) {
    static u8 out[TLS_REC_MAX];
    if (len + 1 + 16 + 5 > TLS_REC_MAX) return 0;
    int plain_len = len + 1;
    out[0] = 23; out[1] = 0x03; out[2] = 0x03;
    out[3] = (u8)((plain_len + 16) >> 8);
    out[4] = (u8)(plain_len + 16);
    memc(out + 5, data, len);
    out[5 + len] = inner_type;
    u8 nonce[12], tag[16];
    record_nonce(k, nonce);
    aead_encrypt(k->key, nonce, out, 5, out + 5, plain_len, tag);
    memc(out + 5 + plain_len, tag, 16);
    k->seq++;
    return io->send(io->ctx, out, 5 + plain_len + 16);
}
/* Deszyfruj rekord z rec_buf (payload len): plaintext do
   plain_buf, typ wewnetrzny do *inner; zwraca dlugosc albo -1. */
static int decrypt_record(struct tls_keys *k, int len, int *inner) {
    if (len < 17) return -1;
    int plain_len = len - 16;
    memc(plain_buf, rec_buf + 5, plain_len);
    u8 nonce[12];
    record_nonce(k, nonce);
    if (!aead_decrypt(k->key, nonce, rec_buf, 5, plain_buf,
                      plain_len, rec_buf + 5 + plain_len))
        return -1;
    k->seq++;
    int end = plain_len;
    while (end > 0 && plain_buf[end - 1] == 0) end--;   /* padding */
    if (end == 0) return -1;
    *inner = plain_buf[end - 1];
    return end - 1;
}

/* ---------- parsowanie certyfikatu (tylko raport) ---------- */
static void hex_str(char *dst, const u8 *in, int n) {
    const char *hex = "0123456789abcdef";
    for (int i = 0; i < n; i++) {
        dst[2*i] = hex[in[i] >> 4]; dst[2*i+1] = hex[in[i] & 15];
    }
    dst[2*n] = 0;
}
static void cert_report(const u8 *der, int len, struct tls_info *info) {
    u8 hash[32];
    sha256_once(der, len, hash);
    hex_str(info->fingerprint, hash, 32);
    info->cert_len = len;
    info->cert_cn[0] = 0; info->cert_san[0] = 0;
    /* CN: OID 55 04 03, potem tag stringa i dlugosc */
    for (int i = 0; i + 6 < len; i++) {
        if (der[i] == 0x55 && der[i+1] == 0x04 && der[i+2] == 0x03) {
            int t = der[i+3];
            if (t == 0x0C || t == 0x13 || t == 0x16 || t == 0x14) {
                int l = der[i+4];
                if (l < 0x80 && i + 5 + l <= len && l < 63) {
                    memc(info->cert_cn, der + i + 5, l);
                    info->cert_cn[l] = 0;
                    break;
                }
            }
        }
    }
    /* SAN dNSName: OID 55 1D 11 ... tag 0x82 w obrebie ext */
    for (int i = 0; i + 4 < len; i++) {
        if (der[i] == 0x55 && der[i+1] == 0x1D && der[i+2] == 0x11) {
            int limit = i + 600 < len ? i + 600 : len;
            for (int j = i + 3; j + 2 < limit; j++) {
                if (der[j] == 0x82 && der[j+1] < 0x80 &&
                    der[j+1] > 0 && j + 2 + der[j+1] <= len &&
                    der[j+1] < 95) {
                    int ok = 1;
                    for (int c = 0; c < der[j+1]; c++) {
                        u8 ch = der[j + 2 + c];
                        if (ch < 33 || ch > 126) ok = 0;
                    }
                    if (ok) {
                        memc(info->cert_san, der + j + 2, der[j+1]);
                        info->cert_san[der[j+1]] = 0;
                        return;
                    }
                }
            }
            return;
        }
    }
}

/* ---------- handshake ---------- */
struct tls_session {
    struct tls_keys client_app, server_app;
    struct tls_info info;
};
static u8 hs_buf[4096];

static int build_client_hello(const char *host, const u8 pubkey[32],
                              const u8 random[32], u8 *out) {
    int o = 0;
    out[o++] = 1;                       /* ClientHello */
    int len_pos = o; o += 3;
    out[o++] = 0x03; out[o++] = 0x03;   /* legacy version */
    memc(out + o, random, 32); o += 32;
    out[o++] = 32;                      /* session id (compat) */
    rng_bytes(out + o, 32); o += 32;
    /* cipher suites: tylko ChaCha20-Poly1305-SHA256 */
    out[o++] = 0; out[o++] = 2;
    out[o++] = 0x13; out[o++] = 0x03;
    out[o++] = 1; out[o++] = 0;         /* compression: null */
    int ext_len_pos = o; o += 2;
    int ext_start = o;
    /* server_name (SNI), pomijamy dla adresow IP/onion */
    int is_ip = 1;
    for (int i = 0; host[i]; i++)
        if (!((host[i] >= '0' && host[i] <= '9') || host[i] == '.'))
            is_ip = 0;
    if (!is_ip) {
        int hl = slen(host);
        out[o++] = 0; out[o++] = 0;             /* type 0 */
        int el = 2 + 1 + 2 + hl;
        out[o++] = (u8)(el >> 8); out[o++] = (u8)el;
        out[o++] = (u8)((el - 2) >> 8); out[o++] = (u8)(el - 2);
        out[o++] = 0;                           /* host_name */
        out[o++] = (u8)(hl >> 8); out[o++] = (u8)hl;
        memc(out + o, host, hl); o += hl;
    }
    /* supported_groups: x25519 */
    out[o++] = 0; out[o++] = 10;
    out[o++] = 0; out[o++] = 4;
    out[o++] = 0; out[o++] = 2;
    out[o++] = 0; out[o++] = 29;
    /* signature_algorithms */
    out[o++] = 0; out[o++] = 13;
    out[o++] = 0; out[o++] = 8;
    out[o++] = 0; out[o++] = 6;
    out[o++] = 0x08; out[o++] = 0x04;   /* rsa_pss_rsae_sha256 */
    out[o++] = 0x04; out[o++] = 0x03;   /* ecdsa_secp256r1_sha256 */
    out[o++] = 0x04; out[o++] = 0x01;   /* rsa_pkcs1_sha256 */
    /* supported_versions: TLS 1.3 */
    out[o++] = 0; out[o++] = 43;
    out[o++] = 0; out[o++] = 3;
    out[o++] = 2;
    out[o++] = 0x03; out[o++] = 0x04;
    /* key_share: x25519 */
    out[o++] = 0; out[o++] = 51;
    out[o++] = 0; out[o++] = 38;
    out[o++] = 0; out[o++] = 36;
    out[o++] = 0; out[o++] = 29;
    out[o++] = 0; out[o++] = 32;
    memc(out + o, pubkey, 32); o += 32;
    int ext_len = o - ext_start;
    out[ext_len_pos] = (u8)(ext_len >> 8);
    out[ext_len_pos + 1] = (u8)ext_len;
    int body_len = o - 4;
    out[len_pos] = (u8)(body_len >> 16);
    out[len_pos + 1] = (u8)(body_len >> 8);
    out[len_pos + 2] = (u8)body_len;
    return o;
}

/* Pelny handshake; po sukcesie sesja gotowa do app data. */
static int tls_handshake(struct tls_io *io, const char *host,
                         struct tls_session *sess) {
    memz(&sess->info, sizeof(sess->info));
    scpy(sess->info.version, "TLS 1.3", 16);
    scpy(sess->info.cipher, "TLS_CHACHA20_POLY1305_SHA256", 40);
    sess->info.verified = 0;

    u8 priv[32], pub[32], random[32];
    static const u8 basepoint[32] = {9};
    rng_bytes(priv, 32);
    rng_bytes(random, 32);
    x25519(pub, priv, basepoint);

    int ch_len = build_client_hello(host, pub, random, hs_buf);
    struct sha256 transcript;
    sha_init(&transcript);
    sha_update(&transcript, hs_buf, ch_len);
    /* rekord ClientHello (legacy 0x0301) */
    static u8 rec_out[4200];
    rec_out[0] = 22; rec_out[1] = 0x03; rec_out[2] = 0x01;
    rec_out[3] = (u8)(ch_len >> 8); rec_out[4] = (u8)ch_len;
    memc(rec_out + 5, hs_buf, ch_len);
    if (!io->send(io->ctx, rec_out, 5 + ch_len)) return 0;

    /* ServerHello */
    int type = 0, rlen = -1;
    for (int tries = 0; tries < 4; tries++) {
        rlen = read_record(io, &type, 6000);
        if (rlen < 0) return 0;
        if (type == 20) continue;               /* CCS */
        break;
    }
    if (type != 22 || rlen < 4) return 0;
    const u8 *sh = rec_buf + 5;
    if (sh[0] != 2) return 0;                   /* ServerHello */
    int sh_len = (sh[1] << 16) | (sh[2] << 8) | sh[3];
    if (sh_len + 4 > rlen) return 0;
    /* HelloRetryRequest: random = SHA256("HelloRetryRequest") */
    static const u8 hrr_random[32] = {
        0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,
        0x1E,0x65,0xB8,0x91,0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,
        0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C };
    if (memeq(sh + 6, hrr_random, 32)) {
        kputs("tls: serwer wymaga HelloRetryRequest "
              "(nieobslugiwane)\n");
        return 0;
    }
    int p = 4 + 2 + 32;
    int sid_len = sh[p]; p += 1 + sid_len;
    int cipher = (sh[p] << 8) | sh[p+1]; p += 2;
    if (cipher != 0x1303) {
        kputs("tls: serwer wybral inny szyfr niz "
              "ChaCha20-Poly1305 (nieobslugiwany)\n");
        return 0;
    }
    p += 1;                                     /* compression */
    int ext_len = (sh[p] << 8) | sh[p+1]; p += 2;
    int ext_end = p + ext_len;
    u8 server_pub[32]; int have_pub = 0, have_ver = 0;
    while (p + 4 <= ext_end && p + 4 <= sh_len + 4) {
        int et = (sh[p] << 8) | sh[p+1];
        int el = (sh[p+2] << 8) | sh[p+3];
        p += 4;
        if (p + el > sh_len + 4) return 0;
        if (et == 51 && el == 36 && sh[p] == 0 && sh[p+1] == 29 &&
            sh[p+2] == 0 && sh[p+3] == 32) {
            memc(server_pub, sh + p + 4, 32);
            have_pub = 1;
        } else if (et == 43 && el == 2 &&
                   sh[p] == 0x03 && sh[p+1] == 0x04) {
            have_ver = 1;
        }
        p += el;
    }
    if (!have_pub || !have_ver) {
        kputs("tls: brak TLS 1.3/x25519 w ServerHello\n");
        return 0;
    }
    sha_update(&transcript, sh, sh_len + 4);

    /* harmonogram kluczy TLS 1.3 */
    u8 zero32[32]; memz(zero32, 32);
    u8 empty_hash[32]; sha256_once((const u8 *)"", 0, empty_hash);
    u8 early[32], derived[32], handshake_secret[32], master[32];
    u8 shared[32];
    x25519(shared, priv, server_pub);
    /* HKDF-Extract(salt=0, IKM=0) = HMAC(0, 0) */
    hmac256(zero32, 32, zero32, 32, early);
    derive_secret(early, "derived", empty_hash, derived);
    hmac256(derived, 32, shared, 32, handshake_secret);

    struct sha256 tcopy; memc(&tcopy, &transcript, sizeof(tcopy));
    u8 th[32]; sha_final(&tcopy, th);
    u8 c_hs_secret[32], s_hs_secret[32];
    derive_secret(handshake_secret, "c hs traffic", th, c_hs_secret);
    derive_secret(handshake_secret, "s hs traffic", th, s_hs_secret);
    struct tls_keys client_hs, server_hs;
    keys_from_secret(&client_hs, c_hs_secret);
    keys_from_secret(&server_hs, s_hs_secret);

    /* wiadomosci serwera: EE, Cert, CertVerify, Finished */
    int got_finished = 0;
    u8 server_finished_key[32];
    hkdf_expand_label(s_hs_secret, "finished", 0, 0,
                      server_finished_key, 32);
    for (int rec = 0; rec < 8 && !got_finished; rec++) {
        rlen = read_record(io, &type, 6000);
        if (rlen < 0) return 0;
        if (type == 20) continue;               /* CCS */
        if (type == 21) {                       /* alert jawny */
            kputs("tls: alert serwera w handshake\n");
            return 0;
        }
        if (type != 23) return 0;
        int inner = 0;
        int plen = decrypt_record(&server_hs, rlen, &inner);
        if (plen < 0) {
            kputs("tls: blad deszyfrowania handshake "
                  "(AEAD tag)\n");
            return 0;
        }
        if (inner != 22) continue;
        int off = 0;
        while (off + 4 <= plen) {
            int mt = plain_buf[off];
            int ml = (plain_buf[off+1] << 16) |
                     (plain_buf[off+2] << 8) | plain_buf[off+3];
            if (off + 4 + ml > plen) return 0;
            if (mt == 20) {                     /* Finished */
                struct sha256 tc; memc(&tc, &transcript, sizeof(tc));
                u8 th2[32]; sha_final(&tc, th2);
                u8 expect[32];
                hmac256(server_finished_key, 32, th2, 32, expect);
                if (ml != 32 ||
                    !memeq(expect, plain_buf + off + 4, 32)) {
                    kputs("tls: Finished serwera NIEZGODNY "
                          "(HMAC) - przerywam\n");
                    return 0;
                }
                got_finished = 1;
            } else if (mt == 11) {              /* Certificate */
                const u8 *c = plain_buf + off + 4;
                int cl = ml;
                if (cl > 4) {
                    int ctx_len = c[0];
                    int q = 1 + ctx_len;
                    int list_len = (c[q] << 16) | (c[q+1] << 8) | c[q+2];
                    q += 3;
                    int list_end = q + list_len;
                    if (list_end > cl) list_end = cl;
                    static u8 chain_buf[6][4096];
                    const u8 *certs[6]; int lens[6]; int ncert = 0;
                    while (q + 3 <= list_end && ncert < 6) {
                        int cert_len = (c[q] << 16) |
                                       (c[q+1] << 8) | c[q+2];
                        q += 3;
                        if (cert_len <= 0 || q + cert_len > list_end)
                            break;
                        int copy = cert_len > 4096 ? 4096 : cert_len;
                        memc(chain_buf[ncert], c + q, copy);
                        certs[ncert] = chain_buf[ncert];
                        lens[ncert] = copy;
                        ncert++;
                        q += cert_len;
                        /* rozszerzenia certyfikatu (2 bajty dl.) */
                        if (q + 2 <= list_end) {
                            int ext_len = (c[q] << 8) | c[q+1];
                            q += 2 + ext_len;
                        }
                    }
                    if (ncert > 0) {
                        cert_report(certs[0], lens[0], &sess->info);
                        unsigned epoch = 0;
                        drivers_utc_epoch(&epoch);
                        struct x509_result xr;
                        x509_verify_chain(certs, lens, ncert, host,
                                          epoch, &xr);
                        sess->info.verified = xr.verified;
                        scpy(sess->info.ca_root, xr.root_name,
                             sizeof(sess->info.ca_root));
                        scpy(sess->info.verify_reason, xr.reason,
                             sizeof(sess->info.verify_reason));
                    }
                }
            }
            sha_update(&transcript, plain_buf + off, 4 + ml);
            off += 4 + ml;
            if (got_finished) break;
        }
    }
    if (!got_finished) return 0;

    /* klucze aplikacji + master secret */
    struct sha256 tc2; memc(&tc2, &transcript, sizeof(tc2));
    u8 th3[32]; sha_final(&tc2, th3);
    derive_secret(handshake_secret, "derived", empty_hash, derived);
    hmac256(derived, 32, zero32, 32, master);
    u8 c_app_secret[32], s_app_secret[32];
    derive_secret(master, "c ap traffic", th3, c_app_secret);
    derive_secret(master, "s ap traffic", th3, s_app_secret);
    keys_from_secret(&sess->client_app, c_app_secret);
    keys_from_secret(&sess->server_app, s_app_secret);

    /* dummy CCS + client Finished */
    static const u8 ccs[6] = {20, 0x03, 0x03, 0, 1, 1};
    io->send(io->ctx, ccs, 6);
    u8 client_finished_key[32], verify[32];
    hkdf_expand_label(c_hs_secret, "finished", 0, 0,
                      client_finished_key, 32);
    hmac256(client_finished_key, 32, th3, 32, verify);
    u8 fin_msg[36];
    fin_msg[0] = 20;
    fin_msg[1] = 0; fin_msg[2] = 0; fin_msg[3] = 32;
    memc(fin_msg + 4, verify, 32);
    if (!send_encrypted(io, &client_hs, 22, fin_msg, 36)) return 0;

    char ev[96];
    scpy(ev, "net: TLS 1.3 handshake do ", 96);
    scat(ev, host, 96);
    scat(ev, sess->info.verified ? " (certyfikat zweryfikowany CA)"
                               : " (certyfikat NIEZWERYFIKOWANY)", 96);
    security_event(ev);
    return 1;
}

static void print_info(const char *host, const struct tls_info *info) {
    kputs("tls: "); kputs(info->version);
    kputs(", szyfr "); kputs(info->cipher);
    kputs(", host "); kputs(host); kputs("\n");
    if (info->cert_len) {
        kputs("tls: certyfikat liscia CN=");
        kputs(info->cert_cn[0] ? info->cert_cn : "(brak)");
        if (info->cert_san[0]) {
            kputs(" SAN="); kputs(info->cert_san);
        }
        kputs("\ntls: odcisk SHA-256 "); kputs(info->fingerprint);
        kputs("\n");
    }
    if (info->verified) {
        kputs("tls: certyfikat ZWERYFIKOWANY - lancuch do roota CA '");
        kputs(info->ca_root);
        kputs("' (magazyn CA, SAN i waznosc OK; bez CRL/OCSP)\n");
    } else {
        kputs("tls: UWAGA certyfikat NIEZWERYFIKOWANY (");
        kputs(info->verify_reason[0] ? info->verify_reason
                                     : "brak lancucha");
        kputs(") - szyfrowanie tak, tozsamosc niepotwierdzona\n");
    }
}

int tls_handshake_probe(struct tls_io *io, const char *host,
                        struct tls_info *info) {
    static struct tls_session sess;
    if (!tls_handshake(io, host, &sess)) return 0;
    if (info) memc(info, &sess.info, sizeof(*info));
    print_info(host, &sess.info);
    /* close_notify */
    u8 alert[2] = {1, 0};
    send_encrypted(io, &sess.client_app, 21, alert, 2);
    return 1;
}

/* Dekodowanie chunked w miejscu; zwraca nowa dlugosc. */
static int dechunk(char *buf, int len) {
    int r = 0, w = 0;
    while (r < len) {
        int size = 0, digits = 0;
        while (r < len && buf[r] != '\r' && buf[r] != '\n') {
            char c = buf[r++];
            int v = -1;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else if (c == ';') {
                while (r < len && buf[r] != '\r' && buf[r] != '\n') r++;
                break;
            }
            if (v >= 0) { size = size * 16 + v; digits++; }
        }
        while (r < len && (buf[r] == '\r' || buf[r] == '\n')) r++;
        if (!digits || size == 0) break;
        if (size > len - r) size = len - r;
        for (int i = 0; i < size; i++) buf[w++] = buf[r++];
        while (r < len && (buf[r] == '\r' || buf[r] == '\n')) r++;
    }
    buf[w] = 0;
    return w;
}

static int tls_https_request(struct tls_io *io, const char *host,
                             int port, const char *path,
                             const char *method, const char *body,
                             const char *auth_header,
                             char *out, int max,
                             int *status, struct tls_info *info) {
    if (status) *status = 0;
    static struct tls_session sess;
    if (!tls_handshake(io, host, &sess)) return -1;
    if (info) memc(info, &sess.info, sizeof(*info));
    print_info(host, &sess.info);

    static char req[4096];
    req[0] = 0;
    scat(req, method, 4096); scat(req, " ", 4096);
    scat(req, path, 4096);
    scat(req, " HTTP/1.1\r\nHost: ", 4096); scat(req, host, 4096);
    if (port != 443) {
        char nb[12]; int n = 0, v = port;
        char tmp[12]; int tn = 0;
        while (v) { tmp[tn++] = (char)('0' + v % 10); v /= 10; }
        nb[n++] = ':';
        while (tn) nb[n++] = tmp[--tn];
        nb[n] = 0;
        scat(req, nb, 4096);
    }
    scat(req, "\r\nUser-Agent: ArmaniOS-ROBIN (Brave/curl/agents)\r\n"
              "Accept: */*\r\nAccept-Encoding: gzip\r\nConnection: close\r\n", 4096);
    if (auth_header && auth_header[0]) {
        scat(req, auth_header, 4096);
        scat(req, "\r\n", 4096);
    }
    if (body) {
        char nb[16]; int v = slen(body), tn = 0;
        char rev[16]; int rn = 0;
        if (!v) rev[rn++] = '0';
        while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
        while (rn) nb[tn++] = rev[--rn];
        nb[tn] = 0;
        scat(req, "Content-Type: application/json\r\n"
                  "Content-Length: ", 4096);
        scat(req, nb, 4096);
        scat(req, "\r\n", 4096);
    }
    scat(req, "\r\n", 4096);
    if (body) scat(req, body, 4096);
    if (!send_encrypted(io, &sess.client_app, 23,
                        (const u8 *)req, slen(req)))
        return -1;

    static char resp[16384];
    int resp_len = 0, done = 0;
    for (int rec = 0; rec < 64 && !done; rec++) {
        int type = 0;
        int rlen = read_record(io, &type, 6000);
        if (rlen < 0) break;
        if (type == 20) continue;
        if (type != 23) break;
        int inner = 0;
        int plen = decrypt_record(&sess.server_app, rlen, &inner);
        if (plen < 0) {
            kputs("tls: blad AEAD w danych aplikacji\n");
            return -1;
        }
        if (inner == 21) { done = 1; break; }   /* close_notify */
        if (inner == 22) continue;              /* session ticket */
        if (inner != 23) continue;
        int room = (int)sizeof(resp) - 1 - resp_len;
        int take = plen < room ? plen : room;
        memc(resp + resp_len, plain_buf, take);
        resp_len += take;
        if (take < plen) break;
    }
    u8 alert[2] = {1, 0};
    send_encrypted(io, &sess.client_app, 21, alert, 2);
    if (resp_len <= 0) return -1;
    resp[resp_len] = 0;
    if (status && resp_len > 12 && resp[0] == 'H') {
        int s = 0;
        for (int i = 9; i < 12 && resp[i] >= '0' && resp[i] <= '9'; i++)
            s = s * 10 + (resp[i] - '0');
        *status = s;
    }
    int body_off = 0, chunked = 0;
    for (int i = 0; i + 3 < resp_len; i++) {
        if (resp[i] == '\r' && resp[i+1] == '\n' &&
            resp[i+2] == '\r' && resp[i+3] == '\n') {
            body_off = i + 4; break;
        }
    }
    /* naglowek Transfer-Encoding: chunked (bez wielkosci liter) */
    for (int i = 0; i + 7 < body_off; i++) {
        const char *w = "chunked";
        int ok = 1;
        for (int j = 0; j < 7; j++) {
            char c = resp[i + j];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c != w[j]) ok = 0;
        }
        if (ok) chunked = 1;
    }
    int blen = resp_len - body_off;
    memc(out, resp + body_off, blen < max - 1 ? blen : max - 1);
    int olen = blen < max - 1 ? blen : max - 1;
    out[olen] = 0;
    if (chunked) olen = dechunk(out, olen);
    /* Content-Encoding: gzip -> inflate (libz) */
    int gz = 0;
    for (int i = 0; i + 4 < body_off; i++) {
        const char *w = "gzip"; int ok = 1;
        for (int j = 0; j < 4; j++) {
            char c = resp[i + j];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c != w[j]) ok = 0;
        }
        if (ok) gz = 1;
    }
    if (gz && olen > 18) {
        static unsigned char plain[32768];
        int pn = lib_gzip_decompress((const unsigned char *)out,
                                     olen, plain,
                                     (int)sizeof(plain));
        if (pn >= 0) {
            if (pn >= max) pn = max - 1;
            memc(out, plain, pn); olen = pn; out[olen] = 0;
        }
    }
    char ev[96];
    scpy(ev, "net: HTTPS ", 96); scat(ev, method, 96);
    scat(ev, " ", 96); scat(ev, host, 96);
    security_event(ev);
    return olen;
}

int tls_https_get(struct tls_io *io, const char *host, int port,
                  const char *path, char *out, int max,
                  int *status, struct tls_info *info) {
    return tls_https_request(io, host, port, path, "GET", 0, 0,
                             out, max, status, info);
}
int tls_https_get_auth(struct tls_io *io, const char *host, int port,
                       const char *path, const char *auth_header,
                       char *out, int max, int *status,
                       struct tls_info *info) {
    return tls_https_request(io, host, port, path, "GET", 0,
                             auth_header, out, max, status, info);
}
int tls_https_post(struct tls_io *io, const char *host, int port,
                   const char *path, const char *body,
                   const char *auth_header,
                   char *out, int max, int *status,
                   struct tls_info *info) {
    return tls_https_request(io, host, port, path, "POST", body,
                             auth_header, out, max, status, info);
}

/* ---------- selftest: wektory RFC ---------- */
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return c - 'A' + 10;
}
static void unhex(u8 *out, const char *hex, int n) {
    for (int i = 0; i < n; i++)
        out[i] = (u8)((hexval(hex[2*i]) << 4) | hexval(hex[2*i+1]));
}
int tls_selftest(void) {
    int errors = 0;
    /* SHA-256("abc") */
    u8 hash[32], expect[32];
    sha256_once((const u8 *)"abc", 3, hash);
    unhex(expect,
          "ba7816bf8f01cfea414140de5dae2223"
          "b00361a396177a9cb410ff61f20015ad", 32);
    if (!memeq(hash, expect, 32)) errors++;
    /* X25519 RFC 7748 */
    u8 scalar[32], u[32], out[32];
    unhex(scalar,
          "a546e36bf0527c9d3b16154b82465edd"
          "62144c0ac1fc5a18506a2244ba449ac4", 32);
    unhex(u,
          "e6db6867583030db3594c1a424b15f7c"
          "726624ec26b3353b10a903a6d0ab1c4c", 32);
    unhex(expect,
          "c3da55379de9c6908e94ea4df28d084f"
          "32eccf03491c71f754b4075577a28552", 32);
    x25519(out, scalar, u);
    if (!memeq(out, expect, 32)) {
        /* raport hex do porownania z RFC */
        char hx[65]; hex_str(hx, out, 32);
        kputs("tls selftest X25519 wynik: "); kputs(hx); kputs("\n");
        errors++;
    }
    /* ChaCha20-Poly1305 AEAD RFC 8439 A.5 */
    u8 key[32], nonce[12], aad[12], tag[16], tag_expect[16];
    unhex(key,
          "808182838485868788898a8b8c8d8e8f"
          "909192939495969798999a9b9c9d9e9f", 32);
    unhex(nonce, "070000004041424344454647", 12);
    unhex(aad, "50515253c0c1c2c3c4c5c6c7", 12);
    static const char plain_text[] =
        "Ladies and Gentlemen of the class of '99: If I could "
        "offer you only one tip for the future, sunscreen "
        "would be it.";
    u8 buf[128];
    int plen = slen(plain_text);
    memc(buf, plain_text, plen);
    aead_encrypt(key, nonce, aad, 12, buf, plen, tag);
    unhex(tag_expect, "1ae10b594f09e26a7e902ecbd0600691", 16);
    if (!memeq(tag, tag_expect, 16)) {
        char hx[33]; hex_str(hx, tag, 16);
        kputs("tls selftest AEAD tag: "); kputs(hx); kputs("\n");
        errors++;
    }
    if (!aead_decrypt(key, nonce, aad, 12, buf, plen, tag) ||
        !memeq(buf, (const u8 *)plain_text, plen))
        errors++;
    if (x509_selftest()) errors++;
    kputs(errors ? "tls selftest: BLEDY\n"
                 : "tls selftest: OK (SHA-256/384, X25519 RFC7748, "
                   "ChaCha20-Poly1305 RFC8439, ECDSA P-256, "
                   "magazyn CA)\n");
    return errors;
}
