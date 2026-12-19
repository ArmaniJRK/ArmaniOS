/* Runtime AEABI dla ARM32 (tylko ARCH_ARM).
 *
 * Starszy clang z Debiana (obraz CI debian:bookworm-slim) emituje
 * wywolania funkcji pomocniczych __aeabi_* dla 64-bitowego dzielenia
 * i kopiowania pamieci, a kernel linkuje sie z -nostdlib, wiec bez
 * tego pliku linker pada na undefined symbol __aeabi_uldivmod /
 * __aeabi_memcpy. Nowszy clang potrafi te operacje rozwinac inline,
 * ale implementacje ponizej dzialaja niezaleznie od wersji.
 *
 * Uwaga na sygnatury AEABI: __aeabi_memset ma kolejnosc
 * (dest, n, c) - odwrotnie niz standardowe memset(dest, c, n),
 * a funkcje *_divmod zwracaja strukture {quot, rem}, co w AAPCS
 * daje iloraz w r0-r1 i reszte w r2-r3 (dla 64-bit).
 */

typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

/* --- pamiec: petle bajtowe przez volatile, zeby kompilator nie
 * zamienil ich z powrotem na wywolanie __aeabi_memcpy/memset --- */

static void aeabi_copy(void *dest, const void *src, u32 n) {
    volatile unsigned char *d = (volatile unsigned char *)dest;
    const volatile unsigned char *s = (const volatile unsigned char *)src;
    if (d > s) {
        while (n > 0) {
            n--;
            d[n] = s[n];
        }
    } else {
        for (u32 i = 0; i < n; i++)
            d[i] = s[i];
    }
}

static void aeabi_fill(void *dest, u32 n, int c) {
    volatile unsigned char *d = (volatile unsigned char *)dest;
    for (u32 i = 0; i < n; i++)
        d[i] = (unsigned char)c;
}

void __aeabi_memcpy(void *dest, const void *src, u32 n) {
    aeabi_copy(dest, src, n);
}
void __aeabi_memcpy4(void *dest, const void *src, u32 n) {
    aeabi_copy(dest, src, n);
}
void __aeabi_memcpy8(void *dest, const void *src, u32 n) {
    aeabi_copy(dest, src, n);
}
void __aeabi_memmove(void *dest, const void *src, u32 n) {
    aeabi_copy(dest, src, n);
}
void __aeabi_memmove4(void *dest, const void *src, u32 n) {
    aeabi_copy(dest, src, n);
}
void __aeabi_memmove8(void *dest, const void *src, u32 n) {
    aeabi_copy(dest, src, n);
}

/* Kolejnosc AEABI: (dest, n, c). */
void __aeabi_memset(void *dest, u32 n, int c) { aeabi_fill(dest, n, c); }
void __aeabi_memset4(void *dest, u32 n, int c) { aeabi_fill(dest, n, c); }
void __aeabi_memset8(void *dest, u32 n, int c) { aeabi_fill(dest, n, c); }
void __aeabi_memclr(void *dest, u32 n) { aeabi_fill(dest, n, 0); }
void __aeabi_memclr4(void *dest, u32 n) { aeabi_fill(dest, n, 0); }
void __aeabi_memclr8(void *dest, u32 n) { aeabi_fill(dest, n, 0); }

/* --- dzielenie 32-bit: przesuwanie i odejmowanie, bez operatorow
 * / i % na szerokich typach, zeby nie wygenerowac wywolan zwrotnych --- */

typedef struct {
    u32 quot;
    u32 rem;
} uidiv_t;

typedef struct {
    int quot;
    int rem;
} idiv_t;

uidiv_t __aeabi_uidivmod(u32 num, u32 den) {
    uidiv_t r;
    r.quot = 0;
    r.rem = num;
    if (den == 0)
        return r;
    u32 q = 0;
    u32 rem = 0;
    for (int i = 31; i >= 0; i--) {
        rem = (rem << 1) | ((num >> i) & 1u);
        if (rem >= den) {
            rem -= den;
            q |= (1u << i);
        }
    }
    r.quot = q;
    r.rem = rem;
    return r;
}

u32 __aeabi_uidiv(u32 num, u32 den) {
    return __aeabi_uidivmod(num, den).quot;
}

idiv_t __aeabi_idivmod(int num, int den) {
    idiv_t r;
    r.quot = 0;
    r.rem = num;
    if (den == 0)
        return r;
    u32 un = num < 0 ? (u32)(-(num + 1)) + 1u : (u32)num;
    u32 ud = den < 0 ? (u32)(-(den + 1)) + 1u : (u32)den;
    uidiv_t u = __aeabi_uidivmod(un, ud);
    r.quot = (int)u.quot;
    if ((num < 0) != (den < 0))
        r.quot = -r.quot;
    r.rem = (int)u.rem;
    if (num < 0)
        r.rem = -r.rem;
    return r;
}

int __aeabi_idiv(int num, int den) {
    return __aeabi_idivmod(num, den).quot;
}

/* --- dzielenie 64-bit na polowkach 32-bit --- */

typedef struct {
    u64 quot;
    u64 rem;
} uldiv_t;

typedef struct {
    i64 quot;
    i64 rem;
} ldiv_t;

static u64 u64_from(u32 hi, u32 lo) {
    return ((u64)hi << 32) | (u64)lo;
}

uldiv_t __aeabi_uldivmod(u64 num, u64 den) {
    uldiv_t r;
    r.quot = 0;
    r.rem = num;
    if (den == 0)
        return r;
    u32 n_hi = (u32)(num >> 32);
    u32 n_lo = (u32)num;
    u32 d_hi = (u32)(den >> 32);
    u32 d_lo = (u32)den;
    u32 q_hi = 0, q_lo = 0;
    u32 rem_hi = 0, rem_lo = 0;
    for (int i = 63; i >= 0; i--) {
        u32 bit = (i >= 32) ? ((n_hi >> (i - 32)) & 1u)
                            : ((n_lo >> i) & 1u);
        rem_hi = (rem_hi << 1) | (rem_lo >> 31);
        rem_lo = (rem_lo << 1) | bit;
        if (rem_hi > d_hi || (rem_hi == d_hi && rem_lo >= d_lo)) {
            u32 borrow = rem_lo < d_lo ? 1u : 0u;
            rem_lo -= d_lo;
            rem_hi -= d_hi + borrow;
            if (i >= 32)
                q_hi |= (1u << (i - 32));
            else
                q_lo |= (1u << i);
        }
    }
    r.quot = u64_from(q_hi, q_lo);
    r.rem = u64_from(rem_hi, rem_lo);
    return r;
}

ldiv_t __aeabi_ldivmod(i64 num, i64 den) {
    ldiv_t r;
    r.quot = 0;
    r.rem = num;
    if (den == 0)
        return r;
    u64 un = num < 0 ? (u64)(-(num + 1)) + 1u : (u64)num;
    u64 ud = den < 0 ? (u64)(-(den + 1)) + 1u : (u64)den;
    uldiv_t u = __aeabi_uldivmod(un, ud);
    r.quot = (i64)u.quot;
    if ((num < 0) != (den < 0))
        r.quot = -r.quot;
    r.rem = (i64)u.rem;
    if (num < 0)
        r.rem = -r.rem;
    return r;
}

/* --- przesuniecia i mnozenie 64-bit (na wszelki wypadek, gdyby
 * starszy clang je emitowal zamiast rozwijac inline) --- */

i64 __aeabi_llsl(i64 v, int shift) {
    if (shift <= 0)
        return v;
    if (shift >= 64)
        return 0;
    u32 hi = (u32)((u64)v >> 32);
    u32 lo = (u32)v;
    if (shift >= 32) {
        hi = lo << (shift - 32);
        lo = 0;
    } else {
        hi = (hi << shift) | (lo >> (32 - shift));
        lo = lo << shift;
    }
    return (i64)u64_from(hi, lo);
}

i64 __aeabi_llsr(i64 v, int shift) {
    if (shift <= 0)
        return v;
    if (shift >= 64)
        return 0;
    u32 hi = (u32)((u64)v >> 32);
    u32 lo = (u32)v;
    if (shift >= 32) {
        lo = hi >> (shift - 32);
        hi = 0;
    } else {
        lo = (lo >> shift) | (hi << (32 - shift));
        hi = hi >> shift;
    }
    return (i64)u64_from(hi, lo);
}

i64 __aeabi_lasr(i64 v, int shift) {
    if (shift <= 0)
        return v;
    if (shift >= 64)
        return v < 0 ? -1 : 0;
    u32 hi = (u32)((u64)v >> 32);
    u32 lo = (u32)v;
    u32 sign = v < 0 ? 0xffffffffu : 0u;
    if (shift >= 32) {
        lo = (int)hi >> (shift - 32);
        hi = sign;
    } else {
        lo = (lo >> shift) | (hi << (32 - shift));
        hi = (u32)((int)hi >> shift);
    }
    return (i64)u64_from(hi, lo);
}

i64 __aeabi_lmul(i64 a, i64 b) {
    u32 a_hi = (u32)((u64)a >> 32), a_lo = (u32)a;
    u32 b_hi = (u32)((u64)b >> 32), b_lo = (u32)b;
    u64 lo = (u64)a_lo * (u64)b_lo;
    u32 hi = (u32)(lo >> 32) + a_lo * b_hi + a_hi * b_lo;
    return (i64)u64_from(hi, (u32)lo);
}
