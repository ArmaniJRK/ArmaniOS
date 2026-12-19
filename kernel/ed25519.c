/* ArmaniOS: Ed25519 (RFC 8032). Patrz ed25519.h.
   Pole p = 2^255-19 na 16 limb 16-bit (jak X25519 w tls.c),
   krzywa -x^2 + y^2 = 1 + d*x^2*y^2, wspolrzedne rozszerzone
   (X, Y, Z, T), x = X/Z, y = Y/Z, T = XY/Z. */
#include "ed25519.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static void memz(void *p, int n) {
    u8 *b = (u8 *)p;
    for (int i = 0; i < n; i++) b[i] = 0;
}
static void memc(void *d, const void *s, int n) {
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    for (int i = 0; i < n; i++) dd[i] = ss[i];
}
static int memeq(const u8 *a, const u8 *b, int n) {
    u8 diff = 0;
    for (int i = 0; i < n; i++) diff |= (u8)(a[i] ^ b[i]);
    return diff == 0;
}

/* ================= SHA-512 ================= */
static u64 ror64(u64 x, int n) { return (x >> n) | (x << (64 - n)); }
static const u64 sha512_k[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL,0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL,0x142929670a0e6e70ULL,0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL,0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL,0xca273eceea26619cULL,0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};
/* SHA-512 z dwoch czesci (a || b), bez buforowania calosci. */
static void sha512_2(const u8 *a, int alen, const u8 *b, int blen,
                     u8 out[64]) {
    static const u64 iv[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
    u64 h[8];
    for (int i = 0; i < 8; i++) h[i] = iv[i];
    int len = alen + blen;
    int total = ((len + 17 + 127) / 128) * 128;
    for (int off = 0; off < total; off += 128) {
        u8 blk[128];
        for (int i = 0; i < 128; i++) {
            int p = off + i;
            if (p < alen) blk[i] = a[p];
            else if (p < len) blk[i] = b[p - alen];
            else if (p == len) blk[i] = 0x80;
            else if (p >= total - 8)
                blk[i] = (u8)(((u64)len * 8) >> (8 * (total - 1 - p)));
            else blk[i] = 0;
        }
        u64 w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = 0;
            for (int j = 0; j < 8; j++)
                w[i] = (w[i] << 8) | blk[8 * i + j];
        }
        for (int i = 16; i < 80; i++) {
            u64 s0 = ror64(w[i-15],1) ^ ror64(w[i-15],8) ^ (w[i-15] >> 7);
            u64 s1 = ror64(w[i-2],19) ^ ror64(w[i-2],61) ^ (w[i-2] >> 6);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        u64 va=h[0],vb=h[1],vc=h[2],vd=h[3];
        u64 ve=h[4],vf=h[5],vg=h[6],vh=h[7];
        for (int i = 0; i < 80; i++) {
            u64 S1 = ror64(ve,14) ^ ror64(ve,18) ^ ror64(ve,41);
            u64 ch = (ve & vf) ^ (~ve & vg);
            u64 t1 = vh + S1 + ch + sha512_k[i] + w[i];
            u64 S0 = ror64(va,28) ^ ror64(va,34) ^ ror64(va,39);
            u64 mj = (va & vb) ^ (va & vc) ^ (vb & vc);
            u64 t2 = S0 + mj;
            vh=vg; vg=vf; vf=ve; ve=vd+t1;
            vd=vc; vc=vb; vb=va; va=t1+t2;
        }
        h[0]+=va; h[1]+=vb; h[2]+=vc; h[3]+=vd;
        h[4]+=ve; h[5]+=vf; h[6]+=vg; h[7]+=vh;
    }
    for (int i = 0; i < 64; i++)
        out[i] = (u8)(h[i / 8] >> (56 - 8 * (i % 8)));
}

/* ================= pole p = 2^255-19, limb 16-bit ================= */
typedef u16 fe[16];
static const fe fe_p = {0xFFED,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
                        0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
                        0xFFFF,0xFFFF,0xFFFF,0x7FFF};
static void fe_norm(fe out, u64 v[32]) {
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < 31; i++) {
            v[i + 1] += v[i] >> 16;
            v[i] &= 0xFFFF;
        }
        u64 hi = 0;
        for (int i = 31; i >= 16; i--) {
            hi |= v[i];
            v[i - 16] += v[i] * 38;    /* 2^256 = 38 (mod p) */
            v[i] = 0;
        }
        if (!hi && v[15] < 0x10000) break;
    }
    for (int i = 0; i < 16; i++) out[i] = (u16)v[i];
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
static void fe_zero(fe out) { memz(out, sizeof(fe)); }
static void fe_one(fe out) { fe_zero(out); out[0] = 1; }
static void fe_from32(fe out, const u8 in[32]) {
    for (int i = 0; i < 16; i++)
        out[i] = (u16)(in[2*i] | (in[2*i+1] << 8));
    out[15] &= 0x7FFF;
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++) v[i] = out[i];
    fe_norm(out, v);
}
static void fe_to32(u8 out[32], const fe a) {
    for (int i = 0; i < 16; i++) {
        out[2*i] = (u8)a[i]; out[2*i+1] = (u8)(a[i] >> 8);
    }
}
static void fe_copy(fe out, const fe a) { memc(out, a, sizeof(fe)); }
static void fe_add(fe out, const fe a, const fe b) {
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++) v[i] = (u64)a[i] + b[i];
    fe_norm(out, v);
}
static void fe_sub(fe out, const fe a, const fe b) {
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++)
        v[i] = (u64)a[i] + 2u * fe_p[i] - b[i];
    fe_norm(out, v);
}
static void fe_neg(fe out, const fe a) {
    fe z; fe_zero(z); fe_sub(out, z, a);
}
static void fe_mul(fe out, const fe a, const fe b) {
    u64 v[32]; memz(v, sizeof(v));
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            v[i + j] += (u64)a[i] * b[j];
    fe_norm(out, v);
}
static int fe_is_zero(const fe a) {
    u16 acc = 0;
    for (int i = 0; i < 16; i++) acc |= a[i];
    return acc == 0;
}
static int fe_eq(const fe a, const fe b) {
    u16 acc = 0;
    for (int i = 0; i < 16; i++) acc |= (u16)(a[i] ^ b[i]);
    return acc == 0;
}
/* out = a^exp, exp little-endian 32 B. */
static void fe_pow(fe out, const fe a, const u8 exp[32]) {
    fe r, base;
    fe_one(r); fe_copy(base, a);
    for (int i = 254; i >= 0; i--) {
        fe_mul(r, r, r);
        if ((exp[i >> 3] >> (i & 7)) & 1) fe_mul(r, r, base);
    }
    fe_copy(out, r);
}
static void fe_invert(fe out, const fe a) {
    /* p-2 = 2^255-21 */
    static const u8 exp[32] = {
        0xEB,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x7F};
    fe_pow(out, a, exp);
}

/* Stale krzywej (little-endian). */
static const u8 ed_d_bytes[32] = {
    0xa3,0x78,0x59,0x13,0xca,0x4d,0xeb,0x75,
    0xab,0xd8,0x41,0x41,0x4d,0x0a,0x70,0x00,
    0x98,0xe8,0x79,0x77,0x79,0x40,0xc7,0x8c,
    0x73,0xfe,0x6f,0x2b,0xee,0x6c,0x03,0x52};
static const u8 ed_i_bytes[32] = {          /* sqrt(-1) */
    0xb0,0xa0,0x0e,0x4a,0x27,0x1b,0xee,0xc4,
    0x78,0xe4,0x2f,0xad,0x06,0x18,0x43,0x2f,
    0xa7,0xd7,0xfb,0x3d,0x99,0x00,0x4d,0x2b,
    0x0b,0xdf,0xc1,0x4f,0x80,0x24,0x83,0x2b};
static const u8 ed_bx_bytes[32] = {
    0x1a,0xd5,0x25,0x8f,0x60,0x2d,0x56,0xc9,
    0xb2,0xa7,0x25,0x95,0x60,0xc7,0x2c,0x69,
    0x5c,0xdc,0xd6,0xfd,0x31,0xe2,0xa4,0xc0,
    0xfe,0x53,0x6e,0xcd,0xd3,0x36,0x69,0x21};
static const u8 ed_by_bytes[32] = {
    0x58,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
    0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66};

/* ================= punkty Edwardsa (rozszerzone) ================= */
struct ed_point { fe x, y, z, t; };
static void ed_identity(struct ed_point *p) {
    fe_zero(p->x); fe_one(p->y); fe_one(p->z); fe_zero(p->t);
}
static void ed_base(struct ed_point *p) {
    fe_from32(p->x, ed_bx_bytes);
    fe_from32(p->y, ed_by_bytes);
    fe_one(p->z);
    fe_mul(p->t, p->x, p->y);
}
/* Dodawanie Hisila dla a = -1. */
static void ed_add(struct ed_point *out, const struct ed_point *p,
                   const struct ed_point *q) {
    fe d, a, b, c, dd, e, f, g, h, t1, t2;
    fe_from32(d, ed_d_bytes);
    fe_sub(t1, p->y, p->x); fe_sub(t2, q->y, q->x);
    fe_mul(a, t1, t2);                         /* A */
    fe_add(t1, p->y, p->x); fe_add(t2, q->y, q->x);
    fe_mul(b, t1, t2);                         /* B */
    fe_mul(t1, p->t, q->t); fe_mul(t2, d, t1);
    fe_add(c, t2, t2);                         /* C = 2dT1T2 */
    fe_mul(t1, p->z, q->z); fe_add(dd, t1, t1);/* D = 2Z1Z2 */
    fe_sub(e, b, a); fe_sub(f, dd, c);
    fe_add(g, dd, c); fe_add(h, b, a);
    fe_mul(out->x, e, f);
    fe_mul(out->y, g, h);
    fe_mul(out->t, e, h);
    fe_mul(out->z, f, g);
}
static void ed_double(struct ed_point *out, const struct ed_point *p) {
    fe a, b, c, d, e, f, g, h, t1;
    fe_mul(a, p->x, p->x);                     /* A = X^2 */
    fe_mul(b, p->y, p->y);                     /* B = Y^2 */
    fe_mul(t1, p->z, p->z); fe_add(c, t1, t1); /* C = 2Z^2 */
    fe_neg(d, a);                              /* D = -A */
    fe_add(t1, p->x, p->y); fe_mul(e, t1, t1);
    fe_sub(e, e, a); fe_sub(e, e, b);          /* E */
    fe_add(g, d, b); fe_sub(f, g, c); fe_sub(h, d, b);
    fe_mul(out->x, e, f);
    fe_mul(out->y, g, h);
    fe_mul(out->t, e, h);
    fe_mul(out->z, f, g);
}
/* out = scalar * p, scalar little-endian 32 B (< 2^255). */
static void ed_scalar_mul(struct ed_point *out,
                          const struct ed_point *p,
                          const u8 scalar[32]) {
    struct ed_point r, add;
    ed_identity(&r);
    for (int i = 254; i >= 0; i--) {
        ed_double(&r, &r);
        if ((scalar[i >> 3] >> (i & 7)) & 1) {
            ed_add(&add, &r, p);
            r = add;
        }
    }
    *out = r;
}
static void ed_encode(u8 out[32], const struct ed_point *p) {
    fe zinv, x, y;
    fe_invert(zinv, p->z);
    fe_mul(x, p->x, zinv);
    fe_mul(y, p->y, zinv);
    fe_to32(out, y);
    if (x[0] & 1) out[31] |= 0x80;   /* znak x w najstarszym bicie */
}
/* Dekodowanie punktu; 0 = punkt nie istnieje / zla kodowanie. */
static int ed_decode(struct ed_point *out, const u8 in[32]) {
    int sign = (in[31] >> 7) & 1;
    fe y, yy, num, den, xx, x, d, one, t1;
    fe_from32(y, in);
    fe_mul(yy, y, y);
    fe_one(one);
    fe_sub(num, yy, one);                      /* y^2 - 1 */
    fe_from32(d, ed_d_bytes);
    fe_mul(t1, d, yy); fe_add(den, t1, one);   /* d*y^2 + 1 */
    fe_invert(t1, den);
    fe_mul(xx, num, t1);                       /* x^2 */
    /* x = xx^((p+3)/8), korekta mnozeniem przez sqrt(-1) */
    static const u8 exp[32] = {
        0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x0F};
    fe_pow(x, xx, exp);
    fe_mul(t1, x, x);
    if (!fe_eq(t1, xx)) {
        fe i_const;
        fe_from32(i_const, ed_i_bytes);
        fe_mul(x, x, i_const);
        fe_mul(t1, x, x);
        if (!fe_eq(t1, xx)) return 0;
    }
    if (fe_is_zero(x) && sign) return 0;       /* RFC 8032 */
    if ((int)(x[0] & 1) != sign) fe_neg(x, x);
    fe_copy(out->x, x);
    fe_copy(out->y, y);
    fe_one(out->z);
    fe_mul(out->t, x, y);
    return 1;
}
static int ed_point_eq(const struct ed_point *p,
                       const struct ed_point *q) {
    fe a, b, c, d;
    fe_mul(a, p->x, q->z); fe_mul(b, q->x, p->z);
    fe_mul(c, p->y, q->z); fe_mul(d, q->y, p->z);
    return fe_eq(a, b) && fe_eq(c, d);
}

/* ================= skalary mod L ================= */
/* L = 2^252 + 27742317777372353535851937790883648493 */
static const u8 ed_l_bytes[32] = {
    0xED,0xD3,0xF5,0x5C,0x1A,0x63,0x12,0x58,
    0xD6,0x9C,0xF7,0xA2,0xDE,0xF9,0xDE,0x14,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10};
static int sc_cmp(const u8 a[32], const u8 b[32]) {
    for (int i = 31; i >= 0; i--) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}
static void sc_sub_l(u8 a[32]) {              /* a -= L (a >= L) */
    int borrow = 0;
    for (int i = 0; i < 32; i++) {
        int d = (int)a[i] - (int)ed_l_bytes[i] - borrow;
        borrow = d < 0 ? 1 : 0;
        a[i] = (u8)(d & 0xFF);
    }
}
static void sc_reduce64(u8 out[32], const u8 in[64]) {
    u8 r[32];
    memz(r, sizeof(r));
    for (int i = 511; i >= 0; i--) {
        int carry = (in[i >> 3] >> (i & 7)) & 1;
        for (int j = 0; j < 32; j++) {
            int next = (r[j] >> 7) & 1;
            r[j] = (u8)((r[j] << 1) | carry);
            carry = next;
        }
        if (sc_cmp(r, ed_l_bytes) >= 0) sc_sub_l(r);
    }
    memc(out, r, 32);
}
static void sc_addmod(u8 out[32], const u8 a[32], const u8 b[32]) {
    u8 r[32];
    int carry = 0;
    for (int i = 0; i < 32; i++) {
        int s = a[i] + b[i] + carry;
        r[i] = (u8)(s & 0xFF);
        carry = s >> 8;
    }
    if (carry || sc_cmp(r, ed_l_bytes) >= 0) sc_sub_l(r);
    memc(out, r, 32);
}
static void sc_mulmod(u8 out[32], const u8 a[32], const u8 b[32]) {
    u8 r[32];
    memz(r, sizeof(r));
    for (int i = 255; i >= 0; i--) {
        sc_addmod(r, r, r);
        if ((b[i >> 3] >> (i & 7)) & 1) sc_addmod(r, r, a);
    }
    memc(out, r, 32);
}

/* ================= API ================= */
static void ed_expand(const u8 seed[32], u8 scalar[32], u8 prefix[32]) {
    u8 h[64];
    sha512_2(seed, 32, 0, 0, h);
    memc(scalar, h, 32);
    scalar[0] &= 248;
    scalar[31] &= 63;
    scalar[31] |= 64;
    memc(prefix, h + 32, 32);
    memz(h, sizeof(h));
}
void ed25519_public_key(const unsigned char seed[32],
                        unsigned char public_key[32]) {
    u8 scalar[32], prefix[32];
    struct ed_point base, pub;
    ed_expand(seed, scalar, prefix);
    ed_base(&base);
    ed_scalar_mul(&pub, &base, scalar);
    ed_encode(public_key, &pub);
    memz(scalar, sizeof(scalar));
    memz(prefix, sizeof(prefix));
}
void ed25519_sign(const unsigned char seed[32],
                  const unsigned char *msg, int len,
                  unsigned char signature[64]) {
    if (len < 0) len = 0;
    if (len > 256) len = 256;
    u8 scalar[32], prefix[32], pub[32], h[64], r[32], k[32], s[32];
    struct ed_point base, rpoint;
    ed_expand(seed, scalar, prefix);
    ed_base(&base);
    {
        struct ed_point pubpoint;
        ed_scalar_mul(&pubpoint, &base, scalar);
        ed_encode(pub, &pubpoint);
    }
    sha512_2(prefix, 32, msg, len, h);
    sc_reduce64(r, h);
    ed_scalar_mul(&rpoint, &base, r);
    ed_encode(signature, &rpoint);             /* R */
    /* k = SHA-512(R || A || M) mod L: trzy czesci przez bufor */
    {
        u8 buf[64 + 256];
        memc(buf, signature, 32);
        memc(buf + 32, pub, 32);
        if (len) memc(buf + 64, msg, len);
        sha512_2(buf, 64 + len, 0, 0, h);
        memz(buf, sizeof(buf));
    }
    sc_reduce64(k, h);
    sc_mulmod(s, k, scalar);
    sc_addmod(s, s, r);
    memc(signature + 32, s, 32);
    memz(scalar, sizeof(scalar));
    memz(prefix, sizeof(prefix));
    memz(h, sizeof(h));
    memz(r, sizeof(r));
    memz(k, sizeof(k));
    memz(s, sizeof(s));
}
int ed25519_verify(const unsigned char public_key[32],
                   const unsigned char *msg, int len,
                   const unsigned char signature[64]) {
    if (len < 0 || len > 256) return 0;
    if (sc_cmp(signature + 32, ed_l_bytes) >= 0) return 0;
    struct ed_point a, rpoint, base, sb, ka, sum;
    if (!ed_decode(&a, public_key)) return 0;
    if (!ed_decode(&rpoint, signature)) return 0;
    u8 h[64], k[32];
    {
        u8 buf[64 + 256];
        memc(buf, signature, 32);
        memc(buf + 32, public_key, 32);
        if (len) memc(buf + 64, msg, len);
        sha512_2(buf, 64 + len, 0, 0, h);
        memz(buf, sizeof(buf));
    }
    sc_reduce64(k, h);
    ed_base(&base);
    ed_scalar_mul(&sb, &base, signature + 32);
    ed_scalar_mul(&ka, &a, k);
    ed_add(&sum, &rpoint, &ka);
    return ed_point_eq(&sb, &sum);
}
int ed25519_selftest(void) {
    /* RFC 8032, test 1: pusta wiadomosc. */
    static const u8 seed[32] = {
        0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,
        0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
        0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,
        0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
    static const u8 want_pub[32] = {
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,
        0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
        0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,
        0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
    static const u8 want_sig[64] = {
        0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,
        0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,
        0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,
        0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,
        0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,
        0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,
        0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,
        0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0x0b};
    u8 pub[32], sig[64];
    int errors = 0;
    ed25519_public_key(seed, pub);
    if (!memeq(pub, want_pub, 32)) errors++;
    ed25519_sign(seed, (const u8 *)"", 0, sig);
    if (!memeq(sig, want_sig, 64)) errors++;
    if (!ed25519_verify(pub, (const u8 *)"", 0, sig)) errors++;
    sig[0] ^= 1;
    if (ed25519_verify(pub, (const u8 *)"", 0, sig)) errors++;
    return errors;
}
