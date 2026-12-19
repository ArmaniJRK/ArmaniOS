/* X.509 chain verification - patrz x509.h. */
#include "x509.h"
#include "ca_store.h"

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

static void scpy(char *d, const char *s, int max) {
    int i = 0;
    while (s[i] && i < max - 1) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int memeq(const u8 *a, const u8 *b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}
static void memz(void *p, int n) { u8 *b = p; while (n--) *b++ = 0; }
static void memc(void *d, const void *s, int n) {
    u8 *dd = d; const u8 *ss = s;
    while (n--) *dd++ = *ss++;
}

/* Kompilator generuje wywolania memcpy/memset dla przypisan
   duzych struktur bn - kernel freestanding ich nie mial. */
void *memcpy(void *d, const void *s, unsigned long n) {
    u8 *dd = d; const u8 *ss = s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memset(void *d, int c, unsigned long n) {
    u8 *dd = d;
    while (n--) *dd++ = (u8)c;
    return d;
}
void *memmove(void *d, const void *s, unsigned long n) {
    u8 *dd = d; const u8 *ss = s;
    if (dd < ss) { while (n--) *dd++ = *ss++; }
    else { dd += n; ss += n; while (n--) *--dd = *--ss; }
    return d;
}

/* ================= SHA-256/384/512 ================= */
static u32 ror32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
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
static void sha256_hash(const u8 *msg, int len, u8 out[32]) {
    u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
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
        u32 w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((u32)blk[4*i] << 24) | ((u32)blk[4*i+1] << 16) |
                   ((u32)blk[4*i+2] << 8) | blk[4*i+3];
        for (int i = 16; i < 64; i++) {
            u32 s0 = ror32(w[i-15],7) ^ ror32(w[i-15],18) ^ (w[i-15] >> 3);
            u32 s1 = ror32(w[i-2],17) ^ ror32(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            u32 S1 = ror32(e,6) ^ ror32(e,11) ^ ror32(e,25);
            u32 ch = (e & f) ^ (~e & g);
            u32 t1 = hh + S1 + ch + sha256_k[i] + w[i];
            u32 S0 = ror32(a,2) ^ ror32(a,13) ^ ror32(a,22);
            u32 mj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) {
        out[4*i] = (u8)(h[i] >> 24); out[4*i+1] = (u8)(h[i] >> 16);
        out[4*i+2] = (u8)(h[i] >> 8); out[4*i+3] = (u8)h[i];
    }
}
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
static void sha512_hash(const u8 *msg, int len, u8 *out, int outlen) {
    u64 h[8];
    if (outlen == 48) {           /* SHA-384 IV */
        static const u64 iv[8] = {
            0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,
            0x9159015a3070dd17ULL,0x152fecd8f70e5939ULL,
            0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,
            0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL};
        for (int i = 0; i < 8; i++) h[i] = iv[i];
    } else {
        static const u64 iv[8] = {
            0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,
            0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
            0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,
            0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
        for (int i = 0; i < 8; i++) h[i] = iv[i];
    }
    int total = ((len + 17 + 127) / 128) * 128;
    for (int off = 0; off < total; off += 128) {
        u8 blk[128];
        for (int i = 0; i < 128; i++) {
            int p = off + i;
            if (p < len) blk[i] = msg[p];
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
        u64 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 80; i++) {
            u64 S1 = ror64(e,14) ^ ror64(e,18) ^ ror64(e,41);
            u64 ch = (e & f) ^ (~e & g);
            u64 t1 = hh + S1 + ch + sha512_k[i] + w[i];
            u64 S0 = ror64(a,28) ^ ror64(a,34) ^ ror64(a,39);
            u64 mj = (a & b) ^ (a & c) ^ (b & c);
            u64 t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < outlen; i++)
        out[i] = (u8)(h[i / 8] >> (56 - 8 * (i % 8)));
}
static int hash_for_alg(int hash_alg, const u8 *msg, int len, u8 *out) {
    /* 256/384/512 */
    if (hash_alg == 256) { sha256_hash(msg, len, out); return 32; }
    if (hash_alg == 384) { sha512_hash(msg, len, out, 48); return 48; }
    if (hash_alg == 512) { sha512_hash(msg, len, out, 64); return 64; }
    return 0;
}

/* ================= bignum Montgomery ================= */
#define BN_MAX 128            /* 4096 bitow */
struct bn { u32 v[BN_MAX]; };  /* 512 B: duze zmienne lokalne
   tego modulu sa static, bo stos kernela ma 16 KiB (ARM
   przepełnial sie w ECDSA); funkcje nie sa rekurencyjne
   ani wspolbiezne (jeden watek kernela). */
struct bn_ctx {
    struct bn mod;
    int n;                    /* liczba limb 32-bit */
    u32 nprime;               /* -mod^-1 mod 2^32 */
    struct bn r2;             /* R^2 mod mod */
};
static void bn_zero(struct bn *a) { memz(a, sizeof(*a)); }
static void bn_from_bytes(struct bn *a, const u8 *d, int len) {
    bn_zero(a);
    for (int i = 0; i < len; i++) {
        int limb = (len - 1 - i) / 4;
        if (limb < BN_MAX)
            a->v[limb] |= (u32)d[i] << (8 * ((len - 1 - i) % 4));
    }
}
static void bn_to_bytes(const struct bn *a, u8 *d, int len) {
    for (int i = 0; i < len; i++) {
        int limb = (len - 1 - i) / 4;
        d[i] = limb < BN_MAX
            ? (u8)(a->v[limb] >> (8 * ((len - 1 - i) % 4))) : 0;
    }
}
static int bn_cmp_n(const struct bn *a, const struct bn *b, int n) {
    for (int i = n - 1; i >= 0; i--) {
        if (a->v[i] > b->v[i]) return 1;
        if (a->v[i] < b->v[i]) return -1;
    }
    return 0;
}
static int bn_is_zero_n(const struct bn *a, int n) {
    for (int i = 0; i < n; i++) if (a->v[i]) return 0;
    return 1;
}
/* a -= b (zakladamy a>=b), n limb */
static void bn_sub_n(struct bn *a, const struct bn *b, int n) {
    u64 borrow = 0;
    for (int i = 0; i < n; i++) {
        u64 cur = (u64)a->v[i] - b->v[i] - borrow;
        a->v[i] = (u32)cur;
        borrow = (cur >> 63) & 1;
    }
}
static void bn_addmod(struct bn *out, const struct bn *a,
                      const struct bn *b, const struct bn_ctx *ctx) {
    int n = ctx->n;
    u64 carry = 0;
    static struct bn r;
    for (int i = 0; i < n; i++) {
        u64 cur = (u64)a->v[i] + b->v[i] + carry;
        r.v[i] = (u32)cur; carry = cur >> 32;
    }
    for (int i = n; i < BN_MAX; i++) r.v[i] = 0;
    if (carry || bn_cmp_n(&r, &ctx->mod, n) >= 0)
        bn_sub_n(&r, &ctx->mod, n);
    *out = r;
}
static void bn_submod(struct bn *out, const struct bn *a,
                      const struct bn *b, const struct bn_ctx *ctx) {
    int n = ctx->n;
    static struct bn r; r = *a;
    if (bn_cmp_n(a, b, n) < 0) {
        u64 carry = 0;
        for (int i = 0; i < n; i++) {
            u64 cur = (u64)r.v[i] + ctx->mod.v[i] + carry;
            r.v[i] = (u32)cur; carry = cur >> 32;
        }
    }
    bn_sub_n(&r, b, n);
    for (int i = n; i < BN_MAX; i++) r.v[i] = 0;
    *out = r;
}
/* Montgomery multiplication: out = a*b*R^-1 mod mod */
static void bn_mont_mul(struct bn *out, const struct bn *a,
                        const struct bn *b, const struct bn_ctx *ctx) {
    int n = ctx->n;
    static u32 t[2 * BN_MAX + 2];
    for (int i = 0; i < 2 * n + 2; i++) t[i] = 0;
    for (int i = 0; i < n; i++) {
        u64 carry = 0;
        for (int j = 0; j < n; j++) {
            u64 cur = (u64)t[i + j] + (u64)a->v[i] * b->v[j] + carry;
            t[i + j] = (u32)cur; carry = cur >> 32;
        }
        t[i + n] = (u32)carry;
    }
    for (int i = 0; i < n; i++) {
        u32 m = t[i] * ctx->nprime;
        u64 carry = 0;
        for (int j = 0; j < n; j++) {
            u64 cur = (u64)t[i + j] + (u64)m * ctx->mod.v[j] + carry;
            t[i + j] = (u32)cur; carry = cur >> 32;
        }
        int k = i + n;
        while (carry) {
            u64 cur = (u64)t[k] + carry;
            t[k] = (u32)cur; carry = cur >> 32; k++;
        }
    }
    static struct bn r; bn_zero(&r);
    for (int i = 0; i < n; i++) r.v[i] = t[n + i];
    if (t[2 * n] || bn_cmp_n(&r, &ctx->mod, n) >= 0)
        bn_sub_n(&r, &ctx->mod, n);
    *out = r;
}
static int bn_ctx_init(struct bn_ctx *ctx, const u8 *mod_bytes, int len) {
    while (len > 1 && mod_bytes[0] == 0) { mod_bytes++; len--; }
    if (len > BN_MAX * 4) return 0;
    bn_from_bytes(&ctx->mod, mod_bytes, len);
    ctx->n = (len + 3) / 4;
    if (!(ctx->mod.v[0] & 1)) return 0;    /* modul nieparzysty */
    u32 inv = 1;
    for (int i = 0; i < 5; i++)
        inv = inv * (2 - ctx->mod.v[0] * inv);
    ctx->nprime = 0u - inv;
    /* R^2 mod mod: podwajanie 2*32*n razy */
    static struct bn r; bn_zero(&r); r.v[0] = 1;
    for (int i = 0; i < 64 * ctx->n; i++)
        bn_addmod(&r, &r, &r, ctx);
    ctx->r2 = r;
    return 1;
}
static void bn_to_mont(struct bn *out, const struct bn *a,
                       const struct bn_ctx *ctx) {
    bn_mont_mul(out, a, &ctx->r2, ctx);
}
static void bn_from_mont(struct bn *out, const struct bn *a,
                         const struct bn_ctx *ctx) {
    static struct bn one; bn_zero(&one); one.v[0] = 1;
    bn_mont_mul(out, a, &one, ctx);
}
/* out = a^exp mod mod (a i out zwykle, nie Montgomery) */
static void bn_modpow(struct bn *out, const struct bn *a,
                      const u8 *exp, int exp_len,
                      const struct bn_ctx *ctx) {
    static struct bn base, result, one;
    bn_zero(&one); one.v[0] = 1;
    bn_to_mont(&base, a, ctx);
    bn_to_mont(&result, &one, ctx);
    for (int i = 0; i < exp_len * 8; i++) {
        int bit = (exp[i / 8] >> (7 - i % 8)) & 1;
        bn_mont_mul(&result, &result, &result, ctx);
        if (bit) bn_mont_mul(&result, &result, &base, ctx);
    }
    bn_from_mont(out, &result, ctx);
}

/* ================= RSA PKCS#1 v1.5 ================= */
static const u8 di_prefix_256[] = {
    0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,
    0x04,0x02,0x01,0x05,0x00,0x04,0x20};
static const u8 di_prefix_384[] = {
    0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,
    0x04,0x02,0x02,0x05,0x00,0x04,0x30};
static const u8 di_prefix_512[] = {
    0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,
    0x04,0x02,0x03,0x05,0x00,0x04,0x40};
static int rsa_verify(const u8 *modulus, int mod_len, unsigned exponent,
                      int hash_alg, const u8 *msg, int msg_len,
                      const u8 *sig, int sig_len) {
    while (mod_len > 1 && modulus[0] == 0) { modulus++; mod_len--; }
    if (sig_len != mod_len) return 0;
    static struct bn_ctx ctx;
    if (!bn_ctx_init(&ctx, modulus, mod_len)) return 0;
    static struct bn s, m;
    bn_from_bytes(&s, sig, sig_len);
    if (bn_cmp_n(&s, &ctx.mod, ctx.n) >= 0) return 0;
    u8 exp_bytes[4] = {(u8)(exponent >> 24), (u8)(exponent >> 16),
                       (u8)(exponent >> 8), (u8)exponent};
    bn_modpow(&m, &s, exp_bytes, 4, &ctx);
    static u8 em[BN_MAX * 4];
    bn_to_bytes(&m, em, mod_len);
    u8 hash[64];
    int hlen = hash_for_alg(hash_alg, msg, msg_len, hash);
    const u8 *prefix = hash_alg == 256 ? di_prefix_256 :
                       hash_alg == 384 ? di_prefix_384 : di_prefix_512;
    int plen = 19;
    int t_len = plen + hlen;
    if (mod_len < t_len + 11) return 0;
    if (em[0] != 0x00 || em[1] != 0x01) return 0;
    int i = 2;
    while (i < mod_len - t_len - 1) {
        if (em[i] != 0xFF) return 0;
        i++;
    }
    if (em[i] != 0x00) return 0;
    i++;
    if (!memeq(em + i, prefix, plen)) return 0;
    return memeq(em + i + plen, hash, hlen);
}

/* ================= ECDSA P-256/P-384 ================= */
struct ec_curve {
    int bits, size;
    const u8 *p, *a, *b, *gx, *gy, *n;
};
static const u8 p256_p[] = {
    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
static const u8 p256_a[] = {
    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFC,0xFF,0xFF,0xFF,0xFC};
static const u8 p256_b[] = {
    0x5A,0xC6,0x35,0xD8,0xAA,0x3A,0x93,0xE7,0xB3,0xEB,0xBD,0x55,
    0x76,0x98,0x86,0xBC,0x65,0x1D,0x06,0xB0,0xCC,0x53,0xB0,0xF6,
    0x3B,0xCE,0x3C,0x3E,0x27,0xD2,0x60,0x4B};
static const u8 p256_gx[] = {
    0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,0xF8,0xBC,0xE6,0xE5,
    0x63,0xA4,0x40,0xF2,0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,
    0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96};
static const u8 p256_gy[] = {
    0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,0x8E,0xE7,0xEB,0x4A,
    0x7C,0x0F,0x9E,0x16,0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,
    0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5};
static const u8 p256_n[] = {
    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,
    0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51};
static const u8 p384_p[] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF};
static const u8 p384_a[] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFC};
static const u8 p384_b[] = {
    0xB3,0x31,0x2F,0xA7,0xE2,0x3E,0xE7,0xE4,0x98,0x8E,0x05,0x6B,
    0xE3,0xF8,0x2D,0x19,0x18,0x1D,0x9C,0x6E,0xFE,0x81,0x41,0x12,
    0x03,0x14,0x08,0x8F,0x50,0x13,0x87,0x5A,0xC6,0x56,0x39,0x8D,
    0x8A,0x2E,0xD1,0x9D,0x2A,0x85,0xC8,0xED,0xD3,0xEC,0x2A,0xEF};
static const u8 p384_gx[] = {
    0xAA,0x87,0xCA,0x22,0xBE,0x8B,0x05,0x37,0x8E,0xB1,0xC7,0x1E,
    0xF3,0x20,0xAD,0x74,0x6E,0x1D,0x3B,0x62,0x8B,0xA7,0x9B,0x98,
    0x59,0xF7,0x41,0xE0,0x82,0x54,0x2A,0x38,0x55,0x02,0xF2,0x5D,
    0xBF,0x55,0x29,0x6C,0x3A,0x54,0x5E,0x38,0x72,0x76,0x0A,0xB7};
static const u8 p384_gy[] = {
    0x36,0x17,0xDE,0x4A,0x96,0x26,0x2C,0x6F,0x5D,0x9E,0x98,0xBF,
    0x92,0x92,0xDC,0x29,0xF8,0xF4,0x1D,0xBD,0x28,0x9A,0x14,0x7C,
    0xE9,0xDA,0x31,0x13,0xB5,0xF0,0xB8,0xC0,0x0A,0x60,0xB1,0xCE,
    0x1D,0x7E,0x81,0x9D,0x7A,0x43,0x1D,0x7C,0x90,0xEA,0x0E,0x5F};
static const u8 p384_n[] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xC7,0x63,0x4D,0x81,0xF4,0x37,0x2D,0xDF,0x58,0x1A,0x0D,0xB2,
    0x48,0xB0,0xA7,0x7A,0xEC,0xEC,0x19,0x6A,0xCC,0xC5,0x29,0x73};
static const struct ec_curve curve256 =
    {256, 32, p256_p, p256_a, p256_b, p256_gx, p256_gy, p256_n};
static const struct ec_curve curve384 =
    {384, 48, p384_p, p384_a, p384_b, p384_gx, p384_gy, p384_n};

/* Punkt Jacobiego, wspolrzedne w domenie Montgomery pola p. */
struct ec_point { struct bn x, y, z; int inf; };
static void ec_double(struct ec_point *out, const struct ec_point *pt,
                      const struct bn_ctx *fp) {
    if (pt->inf || bn_is_zero_n(&pt->y, fp->n)) {
        out->inf = 1; bn_zero(&out->x); bn_zero(&out->y);
        bn_zero(&out->z); return;
    }
    static struct bn y2, s, z2, t1, t2, m, x3, y3, z3, tmp;
    bn_mont_mul(&y2, &pt->y, &pt->y, fp);          /* y^2 */
    bn_mont_mul(&s, &pt->x, &y2, fp);
    bn_addmod(&s, &s, &s, fp); bn_addmod(&s, &s, &s, fp); /* 4xy^2 */
    bn_mont_mul(&z2, &pt->z, &pt->z, fp);
    bn_submod(&t1, &pt->x, &z2, fp);
    bn_addmod(&t2, &pt->x, &z2, fp);
    bn_mont_mul(&m, &t1, &t2, fp);
    bn_addmod(&tmp, &m, &m, fp);
    bn_addmod(&m, &tmp, &m, fp);                   /* M=3(x-z2)(x+z2) */
    bn_mont_mul(&x3, &m, &m, fp);
    bn_addmod(&tmp, &s, &s, fp);
    bn_submod(&x3, &x3, &tmp, fp);                 /* x3=M^2-2S */
    bn_submod(&tmp, &s, &x3, fp);
    bn_mont_mul(&y3, &m, &tmp, fp);
    bn_mont_mul(&tmp, &y2, &y2, fp);               /* y^4 */
    for (int i = 0; i < 3; i++) bn_addmod(&tmp, &tmp, &tmp, fp);
    bn_submod(&y3, &y3, &tmp, fp);                 /* y3=M(S-x3)-8y^4 */
    bn_mont_mul(&z3, &pt->y, &pt->z, fp);
    bn_addmod(&z3, &z3, &z3, fp);
    out->x = x3; out->y = y3; out->z = z3; out->inf = 0;
}
static void ec_add(struct ec_point *out, const struct ec_point *p1,
                   const struct ec_point *p2, const struct bn_ctx *fp) {
    if (p1->inf) { *out = *p2; return; }
    if (p2->inf) { *out = *p1; return; }
    static struct bn z1z1, z2z2, u1, u2, s1, s2, h, r, tmp, tmp2;
    bn_mont_mul(&z1z1, &p1->z, &p1->z, fp);
    bn_mont_mul(&z2z2, &p2->z, &p2->z, fp);
    bn_mont_mul(&u1, &p1->x, &z2z2, fp);
    bn_mont_mul(&u2, &p2->x, &z1z1, fp);
    bn_mont_mul(&tmp, &p2->z, &z2z2, fp);
    bn_mont_mul(&s1, &p1->y, &tmp, fp);
    bn_mont_mul(&tmp, &p1->z, &z1z1, fp);
    bn_mont_mul(&s2, &p2->y, &tmp, fp);
    if (bn_cmp_n(&u1, &u2, fp->n) == 0) {
        if (bn_cmp_n(&s1, &s2, fp->n) != 0) {
            out->inf = 1; bn_zero(&out->x); bn_zero(&out->y);
            bn_zero(&out->z); return;
        }
        ec_double(out, p1, fp);
        return;
    }
    bn_submod(&h, &u2, &u1, fp);
    bn_submod(&r, &s2, &s1, fp);
    bn_addmod(&r, &r, &r, fp);                     /* r=2(s2-s1) */
    static struct bn h2, h3, v;
    bn_addmod(&tmp, &h, &h, fp);
    bn_mont_mul(&h2, &tmp, &tmp, fp);              /* (2h)^2 */
    bn_mont_mul(&h3, &h, &h2, fp);
    bn_mont_mul(&v, &u1, &h2, fp);
    static struct bn x3, y3, z3;
    bn_mont_mul(&x3, &r, &r, fp);
    bn_submod(&x3, &x3, &h3, fp);
    bn_addmod(&tmp, &v, &v, fp);
    bn_submod(&x3, &x3, &tmp, fp);
    bn_submod(&tmp, &v, &x3, fp);
    bn_mont_mul(&y3, &r, &tmp, fp);
    bn_mont_mul(&tmp2, &s1, &h3, fp);
    bn_addmod(&tmp2, &tmp2, &tmp2, fp);
    bn_submod(&y3, &y3, &tmp2, fp);
    bn_addmod(&tmp, &p1->z, &p2->z, fp);
    bn_mont_mul(&z3, &tmp, &tmp, fp);
    bn_submod(&z3, &z3, &z1z1, fp);
    bn_submod(&z3, &z3, &z2z2, fp);
    bn_mont_mul(&z3, &z3, &h, fp);
    out->x = x3; out->y = y3; out->z = z3; out->inf = 0;
}
static void ec_scalar_mul(struct ec_point *out,
                          const struct ec_point *pt,
                          const u8 *scalar, int scalar_len,
                          const struct bn_ctx *fp) {
    static struct ec_point r;
    r.inf = 1; bn_zero(&r.x); bn_zero(&r.y); bn_zero(&r.z);
    for (int i = 0; i < scalar_len * 8; i++) {
        ec_double(&r, &r, fp);
        int bit = (scalar[i / 8] >> (7 - i % 8)) & 1;
        if (bit) ec_add(&r, &r, pt, fp);
    }
    *out = r;
}
static int ecdsa_verify(const struct ec_curve *curve,
                        const u8 *qx, const u8 *qy, int hash_alg,
                        const u8 *msg, int msg_len,
                        const struct bn *r_bn, const struct bn *s_bn) {
    static struct bn_ctx fp, fn;
    if (!bn_ctx_init(&fp, curve->p, curve->size)) return 0;
    if (!bn_ctx_init(&fn, curve->n, curve->size)) return 0;
    static struct bn n_bn;
    bn_from_bytes(&n_bn, curve->n, curve->size);
    if (bn_is_zero_n(r_bn, fn.n) || bn_is_zero_n(s_bn, fn.n))
        return 0;
    if (bn_cmp_n(r_bn, &n_bn, fn.n) >= 0 ||
        bn_cmp_n(s_bn, &n_bn, fn.n) >= 0)
        return 0;
    u8 hash[64];
    int hlen = hash_for_alg(hash_alg, msg, msg_len, hash);
    /* z = hash przyciety do bitow krzywej */
    static struct bn z;
    if (hlen > curve->size) {
        bn_from_bytes(&z, hash, curve->size);
    } else {
        bn_from_bytes(&z, hash, hlen);
    }
    /* w = s^-1 mod n; u1 = z*w, u2 = r*w (domena Montgomery n) */
    u8 exp_bytes[48];
    memc(exp_bytes, curve->n, curve->size);
    exp_bytes[curve->size - 1] -= 2;               /* n-2 */
    static struct bn s_mont, w_mont, z_mont, r_mont, u1_mont, u2_mont;
    static struct bn u1, u2;
    bn_to_mont(&s_mont, s_bn, &fn);
    /* modpow w domenie Montgomery: wynik tez Montgomery */
    {
        static struct bn base, result, one; base = s_mont;
        bn_zero(&one); one.v[0] = 1;
        bn_to_mont(&result, &one, &fn);
        for (int i = 0; i < curve->size * 8; i++) {
            int bit = (exp_bytes[i / 8] >> (7 - i % 8)) & 1;
            bn_mont_mul(&result, &result, &result, &fn);
            if (bit) bn_mont_mul(&result, &result, &base, &fn);
        }
        w_mont = result;
    }
    bn_to_mont(&z_mont, &z, &fn);
    bn_to_mont(&r_mont, r_bn, &fn);
    bn_mont_mul(&u1_mont, &z_mont, &w_mont, &fn);
    bn_mont_mul(&u2_mont, &r_mont, &w_mont, &fn);
    bn_from_mont(&u1, &u1_mont, &fn);
    bn_from_mont(&u2, &u2_mont, &fn);
    u8 u1_bytes[48], u2_bytes[48];
    bn_to_bytes(&u1, u1_bytes, curve->size);
    bn_to_bytes(&u2, u2_bytes, curve->size);
    /* punkty G i Q w domenie Montgomery pola */
    static struct ec_point g, q, p1, p2, sum;
    static struct bn tmp;
    bn_from_bytes(&tmp, curve->gx, curve->size);
    bn_to_mont(&g.x, &tmp, &fp);
    bn_from_bytes(&tmp, curve->gy, curve->size);
    bn_to_mont(&g.y, &tmp, &fp);
    bn_zero(&tmp); tmp.v[0] = 1;
    bn_to_mont(&g.z, &tmp, &fp);
    g.inf = 0;
    bn_from_bytes(&tmp, qx, curve->size);
    bn_to_mont(&q.x, &tmp, &fp);
    bn_from_bytes(&tmp, qy, curve->size);
    bn_to_mont(&q.y, &tmp, &fp);
    bn_zero(&tmp); tmp.v[0] = 1;
    bn_to_mont(&q.z, &tmp, &fp);
    q.inf = 0;
    ec_scalar_mul(&p1, &g, u1_bytes, curve->size, &fp);
    ec_scalar_mul(&p2, &q, u2_bytes, curve->size, &fp);
    ec_add(&sum, &p1, &p2, &fp);
    if (sum.inf) return 0;
    /* x afiniczne = X / Z^2 mod p */
    static struct bn z2, z2_inv, x_aff;
    bn_mont_mul(&z2, &sum.z, &sum.z, &fp);
    {
        u8 p_exp[48];
        memc(p_exp, curve->p, curve->size);
        p_exp[curve->size - 1] -= 2;               /* p-2 */
        static struct bn base, result, one; base = z2;
        bn_zero(&one); one.v[0] = 1;
        bn_to_mont(&result, &one, &fp);
        for (int i = 0; i < curve->size * 8; i++) {
            int bit = (p_exp[i / 8] >> (7 - i % 8)) & 1;
            bn_mont_mul(&result, &result, &result, &fp);
            if (bit) bn_mont_mul(&result, &result, &base, &fp);
        }
        z2_inv = result;
    }
    bn_mont_mul(&x_aff, &sum.x, &z2_inv, &fp);
    static struct bn x_plain;
    bn_from_mont(&x_plain, &x_aff, &fp);
    /* x mod n (x < p, n blisko p: jedno odjecie wystarcza
       dla P-256/P-384, ale robimy petle dla pewnosci) */
    while (bn_cmp_n(&x_plain, &n_bn, fn.n) >= 0)
        bn_sub_n(&x_plain, &n_bn, fn.n);
    return bn_cmp_n(&x_plain, r_bn, fn.n) == 0;
}

/* ================= ASN.1 / X.509 ================= */
struct tlv { int tag; const u8 *content; int len; const u8 *raw;
             int raw_len; };
static int read_tlv(const u8 *d, int len, int *pos, struct tlv *out) {
    if (*pos + 2 > len) return 0;
    int p = *pos;
    out->raw = d + p;
    out->tag = d[p++];
    if ((out->tag & 0x1F) == 0x1F) return 0;   /* tagi wielobajtowe */
    if (p >= len) return 0;
    int lb = d[p++];
    int length;
    if (lb & 0x80) {
        int n = lb & 0x7F;
        if (n == 0 || n > 3 || p + n > len) return 0;
        length = 0;
        for (int i = 0; i < n; i++) length = (length << 8) | d[p++];
    } else length = lb;
    if (p + length > len) return 0;
    out->content = d + p;
    out->len = length;
    out->raw_len = (p - *pos) + length;
    *pos = p + length;
    return 1;
}
static int oid_equal(const struct tlv *oid, const u8 *enc, int enc_len) {
    return oid->tag == 0x06 && oid->len == enc_len &&
           memeq(oid->content, enc, enc_len);
}
/* OID-y zakodowane (tresc, bez tagu/dlugości) */
static const u8 oid_rsa_enc[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01};
static const u8 oid_ec_pub[] = {0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01};
static const u8 oid_p256[] = {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07};
static const u8 oid_p384[] = {0x2B,0x81,0x04,0x00,0x22};
static const u8 oid_sha256_rsa[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B};
static const u8 oid_sha384_rsa[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0C};
static const u8 oid_sha512_rsa[] = {0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0D};
static const u8 oid_ecdsa_sha256[] = {0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02};
static const u8 oid_ecdsa_sha384[] = {0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x03};
static const u8 oid_ecdsa_sha512[] = {0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x04};
static const u8 oid_san[] = {0x55,0x1D,0x11};
static const u8 oid_basic_constraints[] = {0x55,0x1D,0x13};
static const u8 oid_cn[] = {0x55,0x04,0x03};

struct cert_info {
    const u8 *tbs; int tbs_len;
    const u8 *issuer; int issuer_len;     /* pelny TLV */
    const u8 *subject; int subject_len;
    unsigned not_before, not_after;
    int key_type;                          /* 1 RSA, 2 EC */
    const u8 *rsa_mod; int rsa_mod_len; unsigned rsa_exp;
    int ec_curve;                          /* 256/384 */
    const u8 *ec_x; const u8 *ec_y;
    int sig_hash;                          /* 256/384/512, 0=brak */
    int sig_is_ecdsa;
    const u8 *sig; int sig_len;
    const u8 *extensions; int extensions_len;
    char cn[64];
};
static unsigned time_to_epoch(const u8 *d, int len, int generalized) {
    /* YYMMDDHHMMSSZ albo YYYYMMDDHHMMSSZ */
    int i = 0, year;
    if (generalized) {
        if (len < 15) return 0;
        year = (d[0]-'0')*1000 + (d[1]-'0')*100 +
               (d[2]-'0')*10 + (d[3]-'0');
        i = 4;
    } else {
        if (len < 13) return 0;
        year = (d[0]-'0')*10 + (d[1]-'0');
        year += year < 50 ? 2000 : 1900;
        i = 2;
    }
    int mo = (d[i]-'0')*10 + (d[i+1]-'0');
    int day = (d[i+2]-'0')*10 + (d[i+3]-'0');
    int hh = (d[i+4]-'0')*10 + (d[i+5]-'0');
    int mm = (d[i+6]-'0')*10 + (d[i+7]-'0');
    int ss = (d[i+8]-'0')*10 + (d[i+9]-'0');
    /* dni od 1970-01-01 (algorytm civil) */
    int y = year - (mo <= 2);
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned mp = (unsigned)(mo > 2 ? mo - 3 : mo + 9);
    unsigned doy = (153 * mp + 2) / 5 + (unsigned)day - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long long days = (long long)era * 146097 + (long long)doe - 719468;
    return (unsigned)(days * 86400 + hh * 3600 + mm * 60 + ss);
}
static int parse_cert(const u8 *der, int len, struct cert_info *ci) {
    memz(ci, sizeof(*ci));
    int pos = 0;
    struct tlv outer, tbs, alg, sig;
    if (!read_tlv(der, len, &pos, &outer) || outer.tag != 0x30)
        return 0;
    int p = 0;
    const u8 *body = outer.content;
    int blen = outer.len;
    if (!read_tlv(body, blen, &p, &tbs) || tbs.tag != 0x30) return 0;
    ci->tbs = tbs.raw; ci->tbs_len = tbs.raw_len;
    if (!read_tlv(body, blen, &p, &alg)) return 0;
    if (!read_tlv(body, blen, &p, &sig) || sig.tag != 0x03 ||
        sig.len < 1 || sig.content[0] != 0)
        return 0;
    ci->sig = sig.content + 1; ci->sig_len = sig.len - 1;
    /* algorytm podpisu */
    {
        int ap = 0; struct tlv oid;
        if (!read_tlv(alg.content, alg.len, &ap, &oid)) return 0;
        if (oid_equal(&oid, oid_sha256_rsa, sizeof(oid_sha256_rsa)))
            ci->sig_hash = 256;
        else if (oid_equal(&oid, oid_sha384_rsa, sizeof(oid_sha384_rsa)))
            ci->sig_hash = 384;
        else if (oid_equal(&oid, oid_sha512_rsa, sizeof(oid_sha512_rsa)))
            ci->sig_hash = 512;
        else if (oid_equal(&oid, oid_ecdsa_sha256, sizeof(oid_ecdsa_sha256)))
            { ci->sig_hash = 256; ci->sig_is_ecdsa = 1; }
        else if (oid_equal(&oid, oid_ecdsa_sha384, sizeof(oid_ecdsa_sha384)))
            { ci->sig_hash = 384; ci->sig_is_ecdsa = 1; }
        else if (oid_equal(&oid, oid_ecdsa_sha512, sizeof(oid_ecdsa_sha512)))
            { ci->sig_hash = 512; ci->sig_is_ecdsa = 1; }
        else ci->sig_hash = 0;    /* PSS/Ed25519/SHA1: nieobslugiwane */
    }
    /* pola TBS */
    int tp = 0;
    struct tlv f;
    if (!read_tlv(tbs.content, tbs.len, &tp, &f)) return 0;
    if (f.tag == 0xA0) {                      /* version [0] */
        if (!read_tlv(tbs.content, tbs.len, &tp, &f)) return 0;
    }
    /* f = serial; dalej signature, issuer, validity, subject, spki */
    struct tlv issuer, validity, subject, spki;
    if (!read_tlv(tbs.content, tbs.len, &tp, &f)) return 0;
    if (!read_tlv(tbs.content, tbs.len, &tp, &issuer)) return 0;
    if (!read_tlv(tbs.content, tbs.len, &tp, &validity)) return 0;
    if (!read_tlv(tbs.content, tbs.len, &tp, &subject)) return 0;
    if (!read_tlv(tbs.content, tbs.len, &tp, &spki)) return 0;
    ci->issuer = issuer.raw; ci->issuer_len = issuer.raw_len;
    ci->subject = subject.raw; ci->subject_len = subject.raw_len;
    {
        int vp = 0; struct tlv nb, na;
        if (read_tlv(validity.content, validity.len, &vp, &nb) &&
            read_tlv(validity.content, validity.len, &vp, &na)) {
            ci->not_before = time_to_epoch(nb.content, nb.len,
                                           nb.tag == 0x18);
            ci->not_after = time_to_epoch(na.content, na.len,
                                          na.tag == 0x18);
        }
    }
    /* CN z subject */
    ci->cn[0] = 0;
    {
        int sp = 0; struct tlv rdn;
        while (read_tlv(subject.content, subject.len, &sp, &rdn)) {
            int rp = 0; struct tlv atv;
            while (read_tlv(rdn.content, rdn.len, &rp, &atv)) {
                int ap2 = 0; struct tlv oid, val;
                if (read_tlv(atv.content, atv.len, &ap2, &oid) &&
                    read_tlv(atv.content, atv.len, &ap2, &val) &&
                    oid_equal(&oid, oid_cn, sizeof(oid_cn))) {
                    int n = val.len < 63 ? val.len : 63;
                    memc(ci->cn, val.content, n); ci->cn[n] = 0;
                }
            }
        }
    }
    /* SPKI */
    {
        int kp = 0; struct tlv kalg, kbits;
        if (!read_tlv(spki.content, spki.len, &kp, &kalg)) return 0;
        if (!read_tlv(spki.content, spki.len, &kp, &kbits)) return 0;
        if (kbits.tag != 0x03 || kbits.len < 1 || kbits.content[0] != 0)
            return 0;
        int ap = 0; struct tlv oid, param;
        if (!read_tlv(kalg.content, kalg.len, &ap, &oid)) return 0;
        const u8 *key = kbits.content + 1;
        int klen = kbits.len - 1;
        if (oid_equal(&oid, oid_rsa_enc, sizeof(oid_rsa_enc))) {
            int rp = 0; struct tlv seq, mod, exp;
            if (!read_tlv(key, klen, &rp, &seq)) return 0;
            int sp2 = 0;
            if (!read_tlv(seq.content, seq.len, &sp2, &mod)) return 0;
            if (!read_tlv(seq.content, seq.len, &sp2, &exp)) return 0;
            ci->key_type = 1;
            ci->rsa_mod = mod.content; ci->rsa_mod_len = mod.len;
            ci->rsa_exp = 0;
            for (int i = 0; i < exp.len && i < 4; i++)
                ci->rsa_exp = (ci->rsa_exp << 8) | exp.content[i];
        } else if (oid_equal(&oid, oid_ec_pub, sizeof(oid_ec_pub))) {
            if (!read_tlv(kalg.content, kalg.len, &ap, &param))
                return 0;
            if (oid_equal(&param, oid_p256, sizeof(oid_p256)))
                ci->ec_curve = 256;
            else if (oid_equal(&param, oid_p384, sizeof(oid_p384)))
                ci->ec_curve = 384;
            else return 0;
            int size = ci->ec_curve / 8;
            if (klen != 1 + 2 * size || key[0] != 4) return 0;
            ci->key_type = 2;
            ci->ec_x = key + 1; ci->ec_y = key + 1 + size;
        } else return 0;
    }
    /* rozszerzenia [3] */
    ci->extensions = 0; ci->extensions_len = 0;
    while (tp < tbs.len) {
        struct tlv opt;
        if (!read_tlv(tbs.content, tbs.len, &tp, &opt)) break;
        if (opt.tag == 0xA3) {
            int ep = 0; struct tlv seq;
            if (read_tlv(opt.content, opt.len, &ep, &seq)) {
                ci->extensions = seq.content;
                ci->extensions_len = seq.len;
            }
        }
    }
    return 1;
}
/* Znajdz rozszerzenie po OID; zwraca wartosc (OCTET STRING content). */
static int find_extension(const struct cert_info *ci, const u8 *oid_enc,
                          int oid_len, const u8 **val, int *val_len) {
    if (!ci->extensions) return 0;
    int p = 0; struct tlv ext;
    while (read_tlv(ci->extensions, ci->extensions_len, &p, &ext)) {
        int ep = 0; struct tlv oid, v;
        if (!read_tlv(ext.content, ext.len, &ep, &oid)) continue;
        if (!oid_equal(&oid, oid_enc, oid_len)) continue;
        /* opcjonalny critical BOOLEAN */
        int save = ep;
        if (!read_tlv(ext.content, ext.len, &ep, &v)) return 0;
        if (v.tag == 0x01) {
            if (!read_tlv(ext.content, ext.len, &ep, &v)) return 0;
        }
        (void)save;
        if (v.tag != 0x04) return 0;
        *val = v.content; *val_len = v.len;
        return 1;
    }
    return 0;
}
static int cert_is_ca(const struct cert_info *ci) {
    const u8 *val; int vlen;
    if (!find_extension(ci, oid_basic_constraints,
                        sizeof(oid_basic_constraints), &val, &vlen))
        return 0;
    int p = 0; struct tlv seq, first;
    if (!read_tlv(val, vlen, &p, &seq)) return 0;
    int sp = 0;
    if (!read_tlv(seq.content, seq.len, &sp, &first)) return 0;
    return first.tag == 0x01 && first.len == 1 && first.content[0] != 0;
}
static int hostname_match(const char *pattern, const char *host) {
    /* wildcard *.example.com = jeden label; bez wielkosci liter */
    if (pattern[0] == '*' && pattern[1] == '.') {
        const char *dot = host;
        while (*dot && *dot != '.') dot++;
        if (!*dot || dot == host) return 0;
        pattern += 1; host = dot;
    }
    while (*pattern && *host) {
        char a = *pattern++, b = *host++;
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
    }
    return *pattern == *host;
}
static int cert_matches_host(const struct cert_info *ci,
                             const char *host) {
    const u8 *val; int vlen;
    if (find_extension(ci, oid_san, sizeof(oid_san), &val, &vlen)) {
        int p = 0; struct tlv seq, name;
        if (!read_tlv(val, vlen, &p, &seq)) return 0;
        int sp = 0, any_dns = 0;
        while (read_tlv(seq.content, seq.len, &sp, &name)) {
            if (name.tag == 0x82) {           /* dNSName */
                any_dns = 1;
                char pat[128];
                int n = name.len < 127 ? name.len : 127;
                memc(pat, name.content, n); pat[n] = 0;
                if (hostname_match(pat, host)) return 1;
            } else if (name.tag == 0x87 && name.len == 4) {
                /* iPAddress v4 */
                char ip[16]; int o = 0;
                for (int i = 0; i < 4; i++) {
                    int v = name.content[i];
                    char tmp[4]; int tn = 0;
                    if (!v) tmp[tn++] = '0';
                    char rev[4]; int rn = 0;
                    while (v) { rev[rn++] = (char)('0' + v % 10); v /= 10; }
                    while (rn) tmp[tn++] = rev[--rn];
                    for (int k = 0; k < tn; k++) ip[o++] = tmp[k];
                    if (i < 3) ip[o++] = '.';
                }
                ip[o] = 0;
                if (hostname_match(ip, host)) return 1;
            }
        }
        if (any_dns) return 0;
    }
    return ci->cn[0] && hostname_match(ci->cn, host);
}
/* Weryfikuj podpis certyfikatu kluczem wystawcy. */
static int verify_signature(const struct cert_info *ci,
                            int issuer_key_type,
                            const u8 *rsa_mod, int rsa_mod_len,
                            unsigned rsa_exp, int ec_curve,
                            const u8 *ec_x, const u8 *ec_y) {
    if (!ci->sig_hash) return -1;             /* nieobslugiwany alg */
    if (ci->sig_is_ecdsa) {
        if (issuer_key_type != 2) return 0;
        /* podpis ECDSA: SEQUENCE { INTEGER r, INTEGER s } */
        int p = 0; struct tlv seq, ri, si;
        if (!read_tlv(ci->sig, ci->sig_len, &p, &seq)) return 0;
        int sp = 0;
        if (!read_tlv(seq.content, seq.len, &sp, &ri)) return 0;
        if (!read_tlv(seq.content, seq.len, &sp, &si)) return 0;
        static struct bn r_bn, s_bn;
        bn_from_bytes(&r_bn, ri.content, ri.len);
        bn_from_bytes(&s_bn, si.content, si.len);
        const struct ec_curve *curve =
            ec_curve == 256 ? &curve256 : &curve384;
        return ecdsa_verify(curve, ec_x, ec_y, ci->sig_hash,
                            ci->tbs, ci->tbs_len, &r_bn, &s_bn);
    }
    if (issuer_key_type != 1) return 0;
    return rsa_verify(rsa_mod, rsa_mod_len, rsa_exp, ci->sig_hash,
                      ci->tbs, ci->tbs_len, ci->sig, ci->sig_len);
}

int x509_ca_count(void) { return CA_ROOTS_COUNT; }
const char *x509_ca_name(int i) {
    return (i >= 0 && i < CA_ROOTS_COUNT) ? ca_roots[i].name : "?";
}

int x509_verify_chain(const unsigned char *certs[], const int lens[],
                      int n, const char *host, unsigned epoch,
                      struct x509_result *out) {
    memz(out, sizeof(*out));
    scpy(out->reason, "brak certyfikatow", sizeof(out->reason));
    if (n <= 0 || n > 8) return 0;
    static struct cert_info infos[8];
    for (int i = 0; i < n; i++)
        if (!parse_cert(certs[i], lens[i], &infos[i])) {
            scpy(out->reason, "blad parsowania certyfikatu",
                 sizeof(out->reason));
            return 0;
        }
    /* nazwa hosta na lisciu */
    if (host && host[0] && !cert_matches_host(&infos[0], host)) {
        scpy(out->reason, "nazwa hosta nie pasuje do SAN/CN liscia",
             sizeof(out->reason));
        return 0;
    }
    int current = 0;
    int visited = 1 << 0;
    for (int step = 0; step < 8; step++) {
        struct cert_info *ci = &infos[current];
        if (epoch && ci->not_before && epoch < ci->not_before) {
            scpy(out->reason, "certyfikat jeszcze niewazny",
                 sizeof(out->reason));
            return 0;
        }
        if (epoch && ci->not_after && epoch > ci->not_after) {
            scpy(out->reason, "certyfikat wygasl",
                 sizeof(out->reason));
            return 0;
        }
        out->chain_len = step + 1;
        /* wystawca w magazynie rootow? */
        const struct ca_root *root = 0;
        for (int i = 0; i < CA_ROOTS_COUNT; i++)
            if (ca_roots[i].subject_len == ci->issuer_len &&
                memeq(ca_roots[i].subject, ci->issuer, ci->issuer_len)) {
                root = &ca_roots[i];
                break;
            }
        if (root) {
            int ok = verify_signature(ci, root->key_type,
                root->key1, root->key1_len,
                root->key_type == 1 ? root->exponent : 0,
                root->key_type == 2 ? (int)root->exponent : 0,
                root->key1, root->key2);
            if (ok < 0) {
                scpy(out->reason,
                     "nieobslugiwany algorytm podpisu (PSS/Ed25519/SHA1)",
                     sizeof(out->reason));
                return 0;
            }
            if (!ok) {
                scpy(out->reason, "podpis roota niezgodny",
                     sizeof(out->reason));
                return 0;
            }
            out->verified = 1;
            out->chain_len = step + 2;
            scpy(out->root_name, root->name, sizeof(out->root_name));
            scpy(out->reason, "lancuch do zaufanego roota CA",
                 sizeof(out->reason));
            return 1;
        }
        /* wystawca wsrod przeslanych certyfikatow? */
        int next = -1;
        for (int i = 0; i < n; i++) {
            if (visited & (1 << i)) continue;
            if (infos[i].subject_len == ci->issuer_len &&
                memeq(infos[i].subject, ci->issuer, ci->issuer_len)) {
                next = i;
                break;
            }
        }
        if (next < 0) {
            scpy(out->reason,
                 "wystawca spoza magazynu CA i lancucha",
                 sizeof(out->reason));
            return 0;
        }
        if (!cert_is_ca(&infos[next])) {
            scpy(out->reason,
                 "posrednik bez BasicConstraints CA",
                 sizeof(out->reason));
            return 0;
        }
        int ok = verify_signature(ci, infos[next].key_type,
            infos[next].rsa_mod, infos[next].rsa_mod_len,
            infos[next].rsa_exp, infos[next].ec_curve,
            infos[next].ec_x, infos[next].ec_y);
        if (ok < 0) {
            scpy(out->reason,
                 "nieobslugiwany algorytm podpisu (PSS/Ed25519/SHA1)",
                 sizeof(out->reason));
            return 0;
        }
        if (!ok) {
            scpy(out->reason, "podpis posrednika niezgodny",
                 sizeof(out->reason));
            return 0;
        }
        visited |= 1 << next;
        current = next;
    }
    scpy(out->reason, "lancuch za dlugi", sizeof(out->reason));
    return 0;
}

/* ================= selftest ================= */
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return c - 'A' + 10;
}
static void unhex(u8 *out, const char *hex, int n) {
    for (int i = 0; i < n; i++)
        out[i] = (u8)((hexval(hex[2*i]) << 4) | hexval(hex[2*i+1]));
}
int x509_selftest(void) {
    int err = 0;
    /* SHA-384("abc") */
    u8 hash[48], expect[48];
    sha512_hash((const u8 *)"abc", 3, hash, 48);
    unhex(expect,
          "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
          "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", 48);
    if (!memeq(hash, expect, 48)) err++;
    /* ECDSA P-256, wektor testowy (wiadomosc "sample") */
    u8 qx[32], qy[32];
    unhex(qx, "28077d93c00f0bffba717590889962d8"
              "b4ec0f946c415196c75112c0e1513116", 32);
    unhex(qy, "cbb9d67b272d516f0c081e38443c0f7f"
              "4e85e85fe9efb431eb331b05e6f5b85c", 32);
    static struct bn r_bn, s_bn;
    u8 rb[32], sb[32];
    unhex(rb, "94b249505dc5ff3aa51984ce72b007a6"
              "345cdd977a5103cdd4f0ea104509717d", 32);
    unhex(sb, "bcd688e12118010059dd1220fd30c176"
              "f27c78b938fadb32bbe4348757d7c2e2", 32);
    bn_from_bytes(&r_bn, rb, 32);
    bn_from_bytes(&s_bn, sb, 32);
    if (!ecdsa_verify(&curve256, qx, qy, 256,
                      (const u8 *)"sample", 6, &r_bn, &s_bn))
        err++;
    /* zly podpis musi zostac odrzucony */
    sb[31] ^= 1;
    bn_from_bytes(&s_bn, sb, 32);
    if (ecdsa_verify(&curve256, qx, qy, 256,
                     (const u8 *)"sample", 6, &r_bn, &s_bn))
        err++;
    return err;
}
