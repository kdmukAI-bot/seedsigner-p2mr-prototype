/*
 * Faster big-number arithmetic for mbedTLS's P-521 code, without changing mbedTLS's
 * sources. Every value it computes is the one mbedTLS computes (inverses, products, and
 * residues are unique), so keys and signatures are the same byte for byte.
 *
 * mbedTLS's elliptic-curve code (ecp.c) does its field arithmetic with general big-number
 * functions. The build links with
 *     -Wl,--wrap=mbedtls_mpi_gcd_modinv_odd
 *     -Wl,--wrap=mbedtls_mpi_mul_mpi
 *     -Wl,--wrap=mbedtls_mpi_safe_cond_assign
 * so that every call to them from another object file (ecp.c's, and this prototype's)
 * reaches the __wrap_ functions below. They handle numbers of up to 17 32-bit limbs
 * (P-521's field elements and scalars) and pass any other call on to mbedTLS's own
 * function (__real_). Calls inside bignum.c, which defines them, are not redirected.
 *
 * - The inversion: mbedTLS 3.6's constant-time binary GCD takes about 13 ms on the
 *   ESP32-P4, and every scalar multiplication ends with one. This is Bernstein and Yang's
 *   safegcd, in constant time, from libsecp256k1's modinv32 (src/modinv32_impl.h, MIT
 *   license, by Peter Dettman and Pieter Wuille), generalized from 9 to 18 signed limbs
 *   of 30 bits. It runs Bernstein and Yang's original divstep, with delta starting at 1,
 *   for a fixed 1,530 steps: their Theorem 11.2 ("Fast constant-time gcd computation and
 *   modular inversion", 2019) proves that floor((49d + 57) / 17) steps reach g = 0 for
 *   odd f and any g with f^2 + 4g^2 <= 5 * 2^(2d), which holds for 0 <= g < f < 2^521
 *   with d = 521: 1,505 steps. libsecp256k1's own variant (delta starting at 1/2) needs
 *   fewer at 256 bits, but its bound comes from a computation for 256-bit inputs only.
 * - The multiplication: mbedtls_mpi_mul_mpi() copies an input to the heap when the output
 *   is also an input (a third of ecp.c's multiplications), and squares by the general
 *   product. This copies the operands to the stack and multiplies 17 by 17 limbs two rows
 *   at a time, or squares by product scanning with each cross product computed once.
 * - The conditional assignment that reads every entry of the comb's table: the same
 *   masked copy with less work per limb.
 * - p2mr_p521_group_load() also replaces the group's reduction modulo p (grp->modp, which
 *   ecp.c calls after every multiplication) with one that reduces fully, in constant
 *   time, instead of leaving ecp.c a subtraction about half of the time.
 *
 * - For verification only, where every input is public: decoding a public key, and
 *   multiplying points by scalars (Straus's method with width-5 NAF digits), with field
 *   arithmetic of its own. G's multiples come from a fixed table (p521_g_table.inc), and
 *   signing has core 0 compute the public key's while the caller computes the nonce's
 *   point. These run in variable time and are never used on secrets.
 *
 * Apart from that last part, none of it branches on secret data. The checks that decide
 * whether to handle a call are on the modulus and the lengths of the numbers, which are
 * public, plus those that mbedTLS's own functions make on the same inputs.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "p521_field.h"

#include <mbedtls/bignum.h>
#include <mbedtls/ecp.h>
#include <mbedtls/error.h>
#include <mbedtls/platform.h>
#include <mbedtls/platform_util.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(mbedtls_mpi_uint) == 4, "32-bit limbs expected");

#ifdef ESP_PLATFORM
#include "esp_attr.h"
/* In internal RAM: every field operation runs through these, and code in flash competes
 * with the display for the cache */
#define FAST IRAM_ATTR __attribute__((noinline))
#else
#define FAST __attribute__((noinline))
#endif

/* mbedTLS's own functions, reached through --wrap (bignum_internal.h is not on the
 * include path of application code) */
int __real_mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi *G, mbedtls_mpi *I, const mbedtls_mpi *A,
                                      const mbedtls_mpi *N);
int __real_mbedtls_mpi_mul_mpi(mbedtls_mpi *X, const mbedtls_mpi *A, const mbedtls_mpi *B);
int __real_mbedtls_mpi_safe_cond_assign(mbedtls_mpi *X, const mbedtls_mpi *Y,
                                        unsigned char assign);

/* Hides a value from the optimizer, so that it can't turn masked arithmetic into branches
 * (as mbedtls_ct_compiler_opaque() does) */
static inline uint32_t opaque(uint32_t x) {
    __asm__ volatile("" : "+r"(x));
    return x;
}

#ifdef P2MR_P521_PROF
static void prof_add(int which, uint32_t start);
static uint32_t prof_now(void);
#define PROF_START uint32_t prof_t0_ = prof_now()
#define PROF_END(which) prof_add(which, prof_t0_)
enum { PR_INV, PR_MUL, PR_CSEL, PR_MODP, PR_OWN };
#else
#define PROF_START
#define PROF_END(which)
#endif

/* ---- Inversion --------------------------------------------------------------------- */

#define INV_BITS 521  /* the largest modulus handled */
#define INV_LIMBS 18  /* signed 30-bit limbs: 540 bits */
#define INV_ROUNDS 51 /* rounds of 30 divsteps: 1,530 */
#define M30 ((int32_t)0x3FFFFFFF)
_Static_assert(30 * INV_ROUNDS >= (49 * INV_BITS + 57) / 17,
               "fewer divsteps than Theorem 11.2 requires");

typedef struct {
    int32_t v[INV_LIMBS];
} s30_t;

typedef struct {
    int32_t u, v, q, r;
} trans_t;

/*
 * 30 divsteps on the bottom 30 bits of f and g: the transition matrix scaled by 2^30, and
 * the new eta = -delta. libsecp256k1's secp256k1_modinv32_divsteps_30() as it was before
 * its half-delta variant (eta starts at -1 for delta = 1).
 */
static FAST int32_t inv_divsteps_30(int32_t eta, uint32_t f0, uint32_t g0, trans_t *t) {
    uint32_t u = 1, v = 0, q = 0, r = 1;
    volatile uint32_t c1, c2;
    uint32_t mask1, mask2, f = f0, g = g0, x, y, z;
    for (int i = 0; i < 30; ++i) {
        /* masks for eta < 0 (delta > 0) and for g odd */
        c1 = (uint32_t)(eta >> 31);
        mask1 = c1;
        c2 = g & 1;
        mask2 = -c2;
        /* x, y, z: f, u, v, negated if eta < 0; added to g, q, r if g is odd */
        x = (f ^ mask1) - mask1;
        y = (u ^ mask1) - mask1;
        z = (v ^ mask1) - mask1;
        g += x & mask2;
        q += y & mask2;
        r += z & mask2;
        /* where both hold: eta = -eta - 1, f, u, v = g, q, r; otherwise eta = eta - 1 */
        mask1 &= mask2;
        eta = (int32_t)(((uint32_t)eta ^ mask1) - (mask1 + 1));
        f += g & mask1;
        u += q & mask1;
        v += r & mask1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    t->u = (int32_t)u;
    t->v = (int32_t)v;
    t->q = (int32_t)q;
    t->r = (int32_t)r;
    return eta;
}

/* [d, e] = t [d, e] / 2^30 modulo the modulus, from (-2 mod, mod) to (-2 mod, mod)
 * (secp256k1_modinv32_update_de_30) */
static FAST void inv_update_de(s30_t *d, s30_t *e, const trans_t *t, const s30_t *mod,
                               uint32_t inv30) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t di, ei, md, me, sd, se;
    int64_t cd, ce;
    sd = d->v[INV_LIMBS - 1] >> 31;
    se = e->v[INV_LIMBS - 1] >> 31;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d->v[0];
    ei = e->v[0];
    cd = (int64_t)u * di + (int64_t)v * ei;
    ce = (int64_t)q * di + (int64_t)r * ei;
    md -= (int32_t)((inv30 * (uint32_t)cd + (uint32_t)md) & (uint32_t)M30);
    me -= (int32_t)((inv30 * (uint32_t)ce + (uint32_t)me) & (uint32_t)M30);
    cd += (int64_t)mod->v[0] * md;
    ce += (int64_t)mod->v[0] * me;
    cd >>= 30;
    ce >>= 30;
    for (int i = 1; i < INV_LIMBS; ++i) {
        di = d->v[i];
        ei = e->v[i];
        cd += (int64_t)u * di + (int64_t)v * ei;
        ce += (int64_t)q * di + (int64_t)r * ei;
        cd += (int64_t)mod->v[i] * md;
        ce += (int64_t)mod->v[i] * me;
        d->v[i - 1] = (int32_t)cd & M30;
        cd >>= 30;
        e->v[i - 1] = (int32_t)ce & M30;
        ce >>= 30;
    }
    d->v[INV_LIMBS - 1] = (int32_t)cd;
    e->v[INV_LIMBS - 1] = (int32_t)ce;
}

/* [f, g] = t [f, g] / 2^30 (secp256k1_modinv32_update_fg_30) */
static FAST void inv_update_fg(s30_t *f, s30_t *g, const trans_t *t) {
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t fi, gi;
    int64_t cf, cg;
    fi = f->v[0];
    gi = g->v[0];
    cf = (int64_t)u * fi + (int64_t)v * gi;
    cg = (int64_t)q * fi + (int64_t)r * gi;
    cf >>= 30;
    cg >>= 30;
    for (int i = 1; i < INV_LIMBS; ++i) {
        fi = f->v[i];
        gi = g->v[i];
        cf += (int64_t)u * fi + (int64_t)v * gi;
        cg += (int64_t)q * fi + (int64_t)r * gi;
        f->v[i - 1] = (int32_t)cf & M30;
        cf >>= 30;
        g->v[i - 1] = (int32_t)cg & M30;
        cg >>= 30;
    }
    f->v[INV_LIMBS - 1] = (int32_t)cf;
    g->v[INV_LIMBS - 1] = (int32_t)cg;
}

/* r from (-2 mod, mod) to [0, mod), negated first if sign < 0
 * (secp256k1_modinv32_normalize_30) */
static void inv_normalize(s30_t *r, int32_t sign, const s30_t *mod) {
    volatile int32_t cond_add, cond_negate;
    int i;
    cond_add = r->v[INV_LIMBS - 1] >> 31;
    for (i = 0; i < INV_LIMBS; ++i) {
        r->v[i] += mod->v[i] & cond_add;
    }
    cond_negate = sign >> 31;
    for (i = 0; i < INV_LIMBS; ++i) {
        r->v[i] = (r->v[i] ^ cond_negate) - cond_negate;
    }
    for (i = 0; i < INV_LIMBS - 1; ++i) {
        r->v[i + 1] += r->v[i] >> 30;
        r->v[i] &= M30;
    }
    cond_add = r->v[INV_LIMBS - 1] >> 31;
    for (i = 0; i < INV_LIMBS; ++i) {
        r->v[i] += mod->v[i] & cond_add;
    }
    for (i = 0; i < INV_LIMBS - 1; ++i) {
        r->v[i + 1] += r->v[i] >> 30;
        r->v[i] &= M30;
    }
}

/* A number below 2^540 from 32-bit limbs (an of them) to 30-bit ones */
static void inv_to_s30(s30_t *r, const mbedtls_mpi_uint *a, size_t an) {
    for (int i = 0; i < INV_LIMBS; ++i) {
        const size_t bit = 30 * (size_t)i, w = bit / 32, s = bit % 32;
        const uint64_t lo = w < an ? a[w] : 0, hi = w + 1 < an ? a[w + 1] : 0;
        r->v[i] = (int32_t)(((lo | (hi << 32)) >> s) & (uint32_t)M30);
    }
}

/* A number in [0, 2^521) from 30-bit limbs to n 32-bit ones */
static void inv_from_s30(mbedtls_mpi_uint *out, size_t n, const s30_t *r) {
    memset(out, 0, n * sizeof(*out));
    for (int i = 0; i < INV_LIMBS; ++i) {
        const size_t bit = 30 * (size_t)i, w = bit / 32, s = bit % 32;
        const uint64_t x = (uint64_t)(uint32_t)r->v[i] << s;
        if (w < n) {
            out[w] |= (uint32_t)x;
        }
        if (w + 1 < n) {
            out[w + 1] |= (uint32_t)(x >> 32);
        }
    }
}

/*
 * d = a^-1 mod m, in [0, m), for an odd m of 3 to 521 bits and a in [1, m) (an and mn
 * limbs). Returns 0, MBEDTLS_ERR_MPI_NOT_ACCEPTABLE if a and m aren't coprime (never for
 * a prime m), or MBEDTLS_ERR_ERROR_CORRUPTION_DETECTED if g didn't reach 0, which Theorem
 * 11.2 rules out without a fault. Runs the same steps whatever a is.
 */
static int inv_core(s30_t *d, const mbedtls_mpi_uint *a, size_t an, const mbedtls_mpi_uint *m,
                    size_t mn) {
    int ret = 0;
    s30_t mod, e, f, g;
    inv_to_s30(&mod, m, mn);
    inv_to_s30(&g, a, an);
    /* The modulus's inverse modulo 2^30 by Newton's iteration: m is its own inverse
     * modulo 8, and each step doubles the bits that are right */
    const uint32_t m0 = (uint32_t)mod.v[0];
    uint32_t x = m0;
    for (int i = 0; i < 4; ++i) {
        x *= 2 - m0 * x;
    }
    const uint32_t inv30 = x & (uint32_t)M30;
    /* f = m, g = a, d = 0, e = 1, with f = d a and g = e a modulo m throughout */
    memset(d, 0, sizeof(*d));
    memset(&e, 0, sizeof(e));
    e.v[0] = 1;
    f = mod;
    int32_t eta = -1;
    for (int i = 0; i < INV_ROUNDS; ++i) {
        trans_t t;
        eta = inv_divsteps_30(eta, (uint32_t)f.v[0], (uint32_t)g.v[0], &t);
        inv_update_de(d, &e, &t, &mod, inv30);
        inv_update_fg(&f, &g, &t);
    }
    /* By the theorem, g is now 0 and f is the GCD or its negation: 1 or -1 when a and m
     * are coprime, which they are for a prime m. Limbs below the top one are in
     * [0, 2^30), so -1 is M30 in each of them and -1 in the top one. Anything else is a
     * fault, or a modulus that isn't prime; both refuse, whatever a is. */
    uint32_t g_any = 0, not_one = (uint32_t)(f.v[0] ^ 1),
             not_minus_one = (uint32_t)(f.v[INV_LIMBS - 1] ^ -1);
    for (int i = 0; i < INV_LIMBS; ++i) {
        g_any |= (uint32_t)g.v[i];
    }
    for (int i = 1; i < INV_LIMBS; ++i) {
        not_one |= (uint32_t)f.v[i];
    }
    for (int i = 0; i < INV_LIMBS - 1; ++i) {
        not_minus_one |= (uint32_t)(f.v[i] ^ M30);
    }
    if (g_any != 0) {
        ret = MBEDTLS_ERR_ERROR_CORRUPTION_DETECTED;
    } else if (not_one != 0 && not_minus_one != 0) {
        ret = MBEDTLS_ERR_MPI_NOT_ACCEPTABLE;
    } else {
        /* d a = f = +-1, so the inverse is d times f's sign */
        inv_normalize(d, f.v[INV_LIMBS - 1], &mod);
    }
    mbedtls_platform_zeroize(&e, sizeof(e));
    mbedtls_platform_zeroize(&f, sizeof(f));
    mbedtls_platform_zeroize(&g, sizeof(g));
    return ret;
}

/*
 * I = A^-1 mod N. Handles what ecp.c asks for: no GCD wanted, N odd, from 3 to 521 bits,
 * and A from 1 to N - 1. Anything else goes to mbedTLS's function, decided by checks on N
 * and the limb counts, and by mbedTLS's own checks on A (its sign and A <= N), plus
 * whether A is 0 or N, which have no inverse (ecp.c branches on a zero Z itself).
 */
int __wrap_mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi *G, mbedtls_mpi *I, const mbedtls_mpi *A,
                                      const mbedtls_mpi *N) {
    if (G != NULL || I == NULL || I == N || A == N || N->s < 0 ||
        mbedtls_mpi_get_bit(N, 0) != 1 || mbedtls_mpi_bitlen(N) > INV_BITS ||
        mbedtls_mpi_cmp_int(N, 3) < 0 || A->s < 0 || mbedtls_mpi_cmp_mpi(A, N) >= 0 ||
        mbedtls_mpi_cmp_int(A, 0) == 0) {
        return __real_mbedtls_mpi_gcd_modinv_odd(G, I, A, N);
    }
    PROF_START;
    s30_t d;
    /* A is read before I grows, since I may be A */
    int ret = inv_core(&d, A->p, A->n, N->p, N->n);
    if (ret == 0) {
        ret = mbedtls_mpi_grow(I, N->n);
    }
    if (ret == 0) {
        inv_from_s30(I->p, I->n, &d);
        I->s = 1;
    }
    mbedtls_platform_zeroize(&d, sizeof(d));
    PROF_END(PR_INV);
    return ret;
}

/* ---- Multiplication ---------------------------------------------------------------- */

#define FL 17 /* limbs of P-521's field elements and scalars (544 bits) */

/*
 * UMAAL (hi:lo = x y + hi + lo in one instruction) on the Arm cores that have it, which
 * include the Pi Zero W's ARM1176. GCC doesn't emit it for the portable code below. The
 * product and the square each use it unless P2MR_P521_NO_UMAAL_MUL or
 * P2MR_P521_NO_UMAAL_SQR (P2MR_P521_NO_UMAAL for both) keeps the portable code. Both
 * versions come from pq-sig-bench (harness/common/ecc/p521_verify.c), where UMAAL made
 * the Pi Zero 2 W's Cortex-A53 10% slower: measure each core before turning it on there.
 * On the Pi Zero W it took verification from 27.6 to 25.2 ms and keypair signing from
 * 52.8 to 50.7 ms. The smaller code also moved the SHRINCS code, which then signed 2%
 * slower on the ARM: see docs/knowledge/pi-zero-w-code-layout.md. Timed there, a UMAAL
 * took the same time for zero, small, and full-width operands, as did the UMULL that the
 * portable code compiles to: no early termination showed up that would leak a secret
 * operand's size.
 */
#if !defined(P2MR_P521_NO_UMAAL) && defined(__ARM_ARCH) && __ARM_ARCH >= 6 \
    && (!defined(__thumb__) || defined(__thumb2__))                        \
    && (!defined(__ARM_ARCH_PROFILE) || __ARM_ARCH_PROFILE != 'M' || defined(__ARM_FEATURE_DSP))
#ifndef P2MR_P521_NO_UMAAL_MUL
#define P2MR_P521_UMAAL_MUL 1
#endif
#ifndef P2MR_P521_NO_UMAAL_SQR
#define P2MR_P521_UMAAL_SQR 1
#endif
#endif

#if defined(P2MR_P521_UMAAL_MUL) || defined(P2MR_P521_UMAAL_SQR)
#define UMAAL(lo, hi, x, y) __asm__("umaal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(x), "r"(y))
#endif

/* (c2, c1, c0) += a * b */
#define MAC(a, b)                                                     \
    do {                                                              \
        const uint64_t p_ = (uint64_t)(a) * (b);                      \
        const uint32_t pl_ = (uint32_t)p_;                            \
        uint32_t ph_ = (uint32_t)(p_ >> 32);                          \
        c0 += pl_;                                                    \
        ph_ += c0 < pl_; /* ph_ <= 2^32 - 2, so this cannot overflow */ \
        c1 += ph_;                                                    \
        c2 += c1 < ph_;                                               \
    } while (0)

/* rp[j] += a[j] * bi + carry, with the new carry in carry. The sum is at most
 * (2^32 - 1)^2 + 2 (2^32 - 1), which fits in 64 bits. */
#define ROW_MAC(j)                                                 \
    do {                                                           \
        const uint64_t t_ = (uint64_t)a[j] * bi + rp[j] + carry;   \
        rp[j] = (uint32_t)t_;                                      \
        carry = (uint32_t)(t_ >> 32);                              \
    } while (0)

/*
 * r = a * b, 17 limbs each, by rows a * b[i] (operand scanning), two rows at a time and
 * each row unrolled: about 3,050 cycles on the ESP32-P4 in 1.7 KB of code. Product
 * scanning fully unrolled takes 2,950 cycles in 9.7 KB, and with the fully unrolled
 * square (5.7 KB) as well, the code of a point doubling didn't fit in the chip's
 * instruction cache: the doubling took 30% longer than its multiplications and squares
 * measured alone. One row at a time took 3,350 cycles.
 *
 * Step k of two rows at once: rp[k] += a[k] * b0 + a[k - 1] * b1 with the carries c0 and
 * c1 of the two rows. Each 64-bit sum is at most (2^32 - 1)^2 + 2 (2^32 - 1). */
#define PAIR_STEP(k)                                                            \
    do {                                                                        \
        const uint64_t t0_ = (uint64_t)a[k] * b0 + rp[k] + c0;                  \
        const uint64_t t1_ = (uint64_t)a[(k) - 1] * b1 + (uint32_t)t0_ + c1;    \
        rp[k] = (uint32_t)t1_;                                                  \
        c0 = (uint32_t)(t0_ >> 32);                                             \
        c1 = (uint32_t)(t1_ >> 32);                                             \
    } while (0)

#ifdef P2MR_P521_UMAAL_MUL

/* r = a * b, 17 limbs each, two rows at a time as in the portable product, each step one
 * UMAAL per row */
static FAST void mul_17(uint32_t *restrict r, const uint32_t *restrict a,
                        const uint32_t *restrict b) {
    memset(r, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < FL - 1; i += 2) {
        const uint32_t b0 = b[i], b1 = b[i + 1];
        uint32_t *rp = r + i;
        uint32_t lo = rp[0], c0 = 0, c1 = 0;
        UMAAL(lo, c0, a[0], b0);
        rp[0] = lo;
#pragma GCC unroll 16
        for (int k = 1; k < FL; k++) {
            lo = rp[k];
            UMAAL(lo, c0, a[k], b0);
            UMAAL(lo, c1, a[k - 1], b1);
            rp[k] = lo;
        }
        lo = c0;
        UMAAL(lo, c1, a[FL - 1], b1);
        rp[FL] = lo;
        rp[FL + 1] = c1;
    }
    /* The last row, b[16] */
    const uint32_t bi = b[FL - 1];
    uint32_t *rp = r + FL - 1;
    uint32_t c = 0;
#pragma GCC unroll 17
    for (int j = 0; j < FL; j++) {
        uint32_t lo = rp[j];
        UMAAL(lo, c, a[j], bi);
        rp[j] = lo;
    }
    rp[FL] = c;
}

#else

static FAST void mul_17(uint32_t *restrict r, const uint32_t *restrict a,
                        const uint32_t *restrict b) {
    memset(r, 0, FL * sizeof(uint32_t));
    /* Rows b[i] and b[i + 1] together, so that each limb of r is read and written once
     * for both. Pair i writes r[i] to r[i + 18]; r[i + 17] and r[i + 18] are new. */
    for (int i = 0; i < FL - 1; i += 2) {
        const uint32_t b0 = b[i], b1 = b[i + 1];
        uint32_t *rp = r + i;
        uint64_t t = (uint64_t)a[0] * b0 + rp[0];
        rp[0] = (uint32_t)t;
        uint32_t c0 = (uint32_t)(t >> 32), c1 = 0;
        PAIR_STEP(1);
        PAIR_STEP(2);
        PAIR_STEP(3);
        PAIR_STEP(4);
        PAIR_STEP(5);
        PAIR_STEP(6);
        PAIR_STEP(7);
        PAIR_STEP(8);
        PAIR_STEP(9);
        PAIR_STEP(10);
        PAIR_STEP(11);
        PAIR_STEP(12);
        PAIR_STEP(13);
        PAIR_STEP(14);
        PAIR_STEP(15);
        PAIR_STEP(16);
        t = (uint64_t)a[FL - 1] * b1 + c0 + c1;
        rp[FL] = (uint32_t)t;
        rp[FL + 1] = (uint32_t)(t >> 32);
    }
    /* The last row, b[16] */
    const uint32_t bi = b[FL - 1];
    uint32_t *rp = r + FL - 1;
    uint32_t carry = 0;
    ROW_MAC(0);
    ROW_MAC(1);
    ROW_MAC(2);
    ROW_MAC(3);
    ROW_MAC(4);
    ROW_MAC(5);
    ROW_MAC(6);
    ROW_MAC(7);
    ROW_MAC(8);
    ROW_MAC(9);
    ROW_MAC(10);
    ROW_MAC(11);
    ROW_MAC(12);
    ROW_MAC(13);
    ROW_MAC(14);
    ROW_MAC(15);
    ROW_MAC(16);
    rp[FL] = carry;
}

#endif /* P2MR_P521_UMAAL_MUL */

#ifdef P2MR_P521_UMAAL_SQR

/* r = a^2, 17 limbs: the 136 cross products once, row by row, then doubled with the 17
 * squares added */
static FAST void sqr_17(uint32_t r[2 * FL], const uint32_t a[FL]) {
    memset(r, 0, FL * sizeof(uint32_t));
    r[2 * FL - 1] = 0;
    /* Row i adds a[i] a[j] for j > i at r[i + j] and writes r[i + 17] */
#pragma GCC unroll 16
    for (int i = 0; i < FL - 1; i++) {
        const uint32_t ai = a[i];
        uint32_t c = 0;
#pragma GCC unroll 16
        for (int j = i + 1; j < FL; j++) {
            uint32_t lo = r[i + j];
            UMAAL(lo, c, ai, a[j]);
            r[i + j] = lo;
        }
        r[i + FL] = c;
    }
    /* r = 2 r + the squares, 64 bits at a time */
    uint32_t top = 0, carry = 0;
    for (int i = 0; i < FL; i++) {
        const uint32_t x0 = r[2 * i], x1 = r[2 * i + 1];
        uint32_t lo = (x0 << 1) | top, hi = carry;
        const uint32_t d1 = (x1 << 1) | (x0 >> 31);
        top = x1 >> 31;
        UMAAL(lo, hi, a[i], a[i]);
        r[2 * i] = lo;
        const uint32_t sum = d1 + hi;
        carry = sum < hi;
        r[2 * i + 1] = sum;
    }
}

#else

/* r = a^2, 17 limbs, by product scanning with each cross product computed once, fully
 * unrolled (5.7 KB of code). Squares are most of a point doubling's work, and a version
 * row by row took 27% longer. */
static FAST void sqr_17(uint32_t r[2 * FL], const uint32_t a[FL]) {
    uint32_t a0 = 0, a1 = 0, a2 = 0; /* the running sum */
#pragma GCC unroll 40
    for (int k = 0; k < 2 * FL - 1; k++) {
        uint32_t c0 = 0, c1 = 0, c2 = 0; /* this column's cross products */
#pragma GCC unroll 20
        for (int i = (k < FL ? 0 : k - (FL - 1)); i < k - i; i++) {
            MAC(a[i], a[k - i]);
        }
        c2 = (c2 << 1) | (c1 >> 31);
        c1 = (c1 << 1) | (c0 >> 31);
        c0 <<= 1;
        if ((k & 1) == 0) {
            MAC(a[k / 2], a[k / 2]);
        }
        a0 += c0;
        uint32_t carry = a0 < c0;
        a1 += carry;
        a2 += a1 < carry;
        a1 += c1;
        a2 += a1 < c1;
        a2 += c2;
        r[k] = a0;
        a0 = a1;
        a1 = a2;
        a2 = 0;
    }
    r[2 * FL - 1] = a0;
}

#endif /* P2MR_P521_UMAAL_SQR */


/* The number of limbs up to the most significant nonzero one, as mbedtls_mpi_mul_mpi()
 * counts them */
static inline size_t used_limbs(const mbedtls_mpi *A) {
    size_t i = A->n;
    while (i > 0 && A->p[i - 1] == 0) {
        i--;
    }
    return i;
}

/* An operand's 17 limbs: in place if it has them and isn't the output, else a copy */
static inline const uint32_t *operand_17(const mbedtls_mpi *A, size_t used,
                                         const mbedtls_mpi *X, uint32_t copy[FL]) {
    if (A->n >= FL && A != X) {
        return A->p;
    }
    memset(copy, 0, FL * sizeof(uint32_t));
    memcpy(copy, A->p, used * sizeof(uint32_t));
    return copy;
}

/*
 * X = A * B as mbedtls_mpi_mul_mpi() computes it: X grown to the operands' used limbs
 * added (one at least), the product, zeros above it, and a sign of 1 for a zero product.
 * The product goes straight into X when X has room for all 34 limbs and is neither
 * operand (as for most of ecp.c's multiplications); otherwise through the stack. An
 * operand that is also the output is copied to the stack first.
 */
FAST int __wrap_mbedtls_mpi_mul_mpi(mbedtls_mpi *X, const mbedtls_mpi *A, const mbedtls_mpi *B) {
    const size_t i = used_limbs(A), j = used_limbs(B);
    if (i > FL || j > FL) {
        return __real_mbedtls_mpi_mul_mpi(X, A, B);
    }
    PROF_START;
    uint32_t ca[FL], cb[FL], r[2 * FL];
    const int sign = (i == 0 || j == 0) ? 1 : A->s * B->s;
    const int copied_a = A->n < FL || A == X, copied_b = B != A && (B->n < FL || B == X);
    const uint32_t *a = operand_17(A, i, X, ca);
    const uint32_t *b = B == A ? a : operand_17(B, j, X, cb);
    const int direct = X != A && X != B && X->n >= 2 * FL;
    uint32_t *out = direct ? X->p : r;
    if (A == B) {
        sqr_17(out, a);
    } else {
        mul_17(out, a, b);
    }
    int ret = 0;
    if (direct) {
        memset(X->p + 2 * FL, 0, (X->n - 2 * FL) * sizeof(uint32_t));
    } else {
        ret = mbedtls_mpi_grow(X, i + j > 0 ? i + j : 1);
        if (ret == 0) {
            memset(X->p, 0, X->n * sizeof(uint32_t));
            memcpy(X->p, r, (i + j) * sizeof(uint32_t));
        }
        /* as mbedtls_mpi_mul_mpi() wipes its copies */
        mbedtls_platform_zeroize(r, sizeof(r));
    }
    if (ret == 0) {
        X->s = sign;
    }
    if (copied_a) {
        mbedtls_platform_zeroize(ca, sizeof(ca));
    }
    if (copied_b) {
        mbedtls_platform_zeroize(cb, sizeof(cb));
    }
    PROF_END(PR_MUL);
    return ret;
}

/* ---- Conditional assignment -------------------------------------------------------- */

/* X = Y if assign is nonzero, X unchanged otherwise, as mbedtls_mpi_safe_cond_assign():
 * X grown to Y's limbs, the sign and limbs selected by a mask, and X's limbs above Y's
 * cleared if assigning. No branch depends on assign. */
FAST int __wrap_mbedtls_mpi_safe_cond_assign(mbedtls_mpi *X, const mbedtls_mpi *Y,
                                             unsigned char assign) {
    PROF_START;
    if (X->n < Y->n) {
        const int ret = mbedtls_mpi_grow(X, Y->n);
        if (ret != 0) {
            return ret;
        }
    }
    uint32_t m = opaque(assign);
    m = (m | (0u - m)) >> 31;
    const uint32_t mask = opaque(0u - m);
    const uint32_t xs = (uint32_t)X->s, ys = (uint32_t)Y->s;
    X->s = (int)(xs ^ ((xs ^ ys) & mask));
    mbedtls_mpi_uint *x = X->p;
    const mbedtls_mpi_uint *y = Y->p;
    const size_t yn = Y->n, xn = X->n;
    size_t i = 0;
    if (yn == FL) {
        for (; i < FL; i++) {
            x[i] ^= (x[i] ^ y[i]) & mask;
        }
    } else {
        for (; i < yn; i++) {
            x[i] ^= (x[i] ^ y[i]) & mask;
        }
    }
    for (; i < xn; i++) {
        x[i] &= ~mask;
    }
    PROF_END(PR_CSEL);
    return 0;
}

/* ---- Reduction modulo p ------------------------------------------------------------ */

/* mbedTLS's own reduction, kept for the diagnostics */
static int (*s_mbedtls_modp)(mbedtls_mpi *);

/*
 * out = (in mod p) for p = 2^521 - 1 and an input below 2^1042 given as its low 16 limbs
 * (lo) and its limbs 16 to 33 (t), fully reduced, without branches: three passes over 17
 * limbs. out may be lo.
 *   S = A0 + A1 with in = A0 + 2^521 A1 and A0 < 2^521, so S < 2^522
 *   X = L + H + 1 with S = L + 2^521 H and L < 2^521, so X <= 2^521 + 1
 *   with k = X >> 521: in mod p = X - 2^521 if k = 1, X - 1 if k = 0
 */
static inline void fold_p521(uint32_t out[FL], const uint32_t lo[FL - 1],
                             const uint32_t t[FL + 1]) {
    uint64_t c = 0;
    for (size_t i = 0; i < FL - 1; i++) {
        c += (uint64_t)lo[i] + ((t[i] >> 9) | (t[i + 1] << 23));
        out[i] = (uint32_t)c;
        c >>= 32;
    }
    c += (uint64_t)(t[0] & 0x1ff) + ((t[FL - 1] >> 9) | (t[FL] << 23));
    /* S is out[0..15] and c; L + H + 1 */
    uint32_t top = (uint32_t)c;
    c = (uint64_t)(top >> 9) + 1;
    top &= 0x1ff;
    for (size_t i = 0; i < FL - 1; i++) {
        c += out[i];
        out[i] = (uint32_t)c;
        c >>= 32;
    }
    top += (uint32_t)c;
    /* X & (2^521 - 1), minus 1 - k */
    uint32_t borrow = 1 - (top >> 9);
    top &= 0x1ff;
    for (size_t i = 0; i < FL - 1; i++) {
        const uint32_t v = out[i];
        out[i] = v - borrow;
        borrow &= v == 0;
    }
    out[FL - 1] = top - borrow;
}

/*
 * N = N mod p for N below 2^1042 (ecp_modp() checks both N's sign and length before
 * calling grp->modp), fully reduced. As mbedTLS's ecp_mod_p521(), N is left alone below
 * 17 limbs.
 */
static FAST int mod_p521(mbedtls_mpi *N) {
    PROF_START;
    const size_t n = N->n;
    if (n < FL) {
        return 0;
    }
    uint32_t *p = N->p;
    uint32_t t[FL + 1];
    for (size_t j = 0; j < FL + 1; j++) {
        t[j] = FL - 1 + j < n ? p[FL - 1 + j] : 0;
    }
    fold_p521(p, p, t);
    for (size_t i = FL; i < n; i++) {
        p[i] = 0;
    }
    N->s = 1;
    PROF_END(PR_MODP);
    return 0;
}

int p2mr_p521_group_load(mbedtls_ecp_group *grp) {
    const int ret = mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP521R1);
    /* grp->modp is set only with MBEDTLS_ECP_NIST_OPTIM; without it ecp.c reduces with
     * mbedtls_mpi_mod_mpi() */
    if (ret == 0 && grp->modp != NULL) {
        s_mbedtls_modp = grp->modp;
        grp->modp = mod_p521;
    }
    return ret;
}

/* ---- Arithmetic on public data (verification) -------------------------------------- */

/*
 * Verification's inputs are all public: the public key, the message, and the signature
 * (when signing, the new signature is checked before it is handed out, and everything
 * this code reads from it is public once it is). These routines do verification's slow
 * parts on fixed 17-limb field elements in [0, p), with the multiplication and reduction
 * above instead of mbedTLS's general big-number code: decoding a point (a square root,
 * 519 squarings for P-521's p) and the multiplication e*P (wNAF with a window of 5).
 *
 * VARIABLE TIME: they branch on the scalar's digits and on special cases of point
 * addition. They are for public data only, never for a secret key or a nonce.
 */

typedef struct {
    uint32_t v[FL];
} fe_t;

typedef struct {
    fe_t x, y;
} aff_t;

/* Jacobian coordinates: (x / z^2, y / z^3); z = 0 is the point at infinity */
typedef struct {
    fe_t x, y, z;
} jac_t;

static const fe_t FE_P = {{0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                           0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                           0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                           0xffffffff, 0x1ff}};
static const fe_t FE_ZERO = {{0}};
static const fe_t FE_ONE = {{1}};

static FAST void fe_mul(fe_t *r, const fe_t *a, const fe_t *b) {
    uint32_t w[2 * FL];
    mul_17(w, a->v, b->v);
    fold_p521(r->v, w, w + FL - 1);
}

static FAST void fe_sqr(fe_t *r, const fe_t *a) {
    uint32_t w[2 * FL];
    sqr_17(w, a->v);
    fold_p521(r->v, w, w + FL - 1);
}

/* r = a + b mod p: a sum below 2p, minus p if it is p or more (r + 1 - 2^521) */
static FAST void fe_add(fe_t *r, const fe_t *a, const fe_t *b) {
    uint64_t c = 0;
    for (size_t i = 0; i < FL; i++) {
        c += (uint64_t)a->v[i] + b->v[i];
        r->v[i] = (uint32_t)c;
        c >>= 32;
    }
    int at_least_p = r->v[FL - 1] > 0x1ff;
    if (r->v[FL - 1] == 0x1ff) {
        at_least_p = 1;
        for (size_t i = 0; i < FL - 1 && at_least_p; i++) {
            at_least_p = r->v[i] == 0xffffffff;
        }
    }
    if (at_least_p) {
        for (size_t i = 0; i < FL && ++r->v[i] == 0; i++) {
        }
        r->v[FL - 1] -= 0x200;
    }
}

/* r = a - b mod p: a difference below 0 plus p, as 2^544 + a - b, minus 1, plus 2^521 */
static FAST void fe_sub(fe_t *r, const fe_t *a, const fe_t *b) {
    uint32_t borrow = 0;
    for (size_t i = 0; i < FL; i++) {
        const uint64_t d = (uint64_t)a->v[i] - b->v[i] - borrow;
        r->v[i] = (uint32_t)d;
        borrow = (uint32_t)(d >> 32) & 1;
    }
    if (borrow) {
        for (size_t i = 0; i < FL && r->v[i]-- == 0; i++) {
        }
        r->v[FL - 1] += 0x200;
    }
}

static int fe_is_zero(const fe_t *a) {
    uint32_t any = 0;
    for (size_t i = 0; i < FL; i++) {
        any |= a->v[i];
    }
    return any == 0;
}

static int fe_equal(const fe_t *a, const fe_t *b) {
    return memcmp(a->v, b->v, sizeof(a->v)) == 0;
}

/* a field element from a number below p */
static void fe_from_mpi(fe_t *r, const mbedtls_mpi *x) {
    memset(r, 0, sizeof(*r));
    memcpy(r->v, x->p, (x->n < FL ? x->n : FL) * sizeof(uint32_t));
}

static int fe_to_mpi(mbedtls_mpi *x, const fe_t *a) {
    int ret = mbedtls_mpi_lset(x, 0);
    if (ret == 0) {
        ret = mbedtls_mpi_grow(x, FL);
    }
    if (ret == 0) {
        memcpy(x->p, a->v, sizeof(a->v));
    }
    return ret;
}

/* r = a^-1 mod p, a nonzero */
static int fe_inv(fe_t *r, const fe_t *a) {
    s30_t d;
    const int ret = inv_core(&d, a->v, FL, FE_P.v, FL);
    if (ret == 0) {
        inv_from_s30(r->v, FL, &d);
    }
    return ret;
}

/* r = 2p for curves with a = -3 ("dbl-2001-b" in the Explicit-Formulas Database); r may
 * be p. Infinity stays infinity (z = 0). */
static void jac_double(jac_t *r, const jac_t *p) {
    fe_t delta, gamma, beta, alpha, t1, t2;
    fe_sqr(&delta, &p->z);
    fe_sqr(&gamma, &p->y);
    fe_mul(&beta, &p->x, &gamma);
    fe_sub(&t1, &p->x, &delta);
    fe_add(&t2, &p->x, &delta);
    fe_mul(&alpha, &t1, &t2);
    fe_add(&t1, &alpha, &alpha);
    fe_add(&alpha, &t1, &alpha); /* alpha = 3 (x - delta)(x + delta) */
    /* z3 = (y + z)^2 - gamma - delta, the last use of p */
    fe_add(&t1, &p->y, &p->z);
    fe_sqr(&t1, &t1);
    fe_sub(&t1, &t1, &gamma);
    fe_sub(&r->z, &t1, &delta);
    /* x3 = alpha^2 - 8 beta */
    fe_add(&t2, &beta, &beta);
    fe_add(&t2, &t2, &t2); /* 4 beta */
    fe_sqr(&t1, &alpha);
    fe_sub(&t1, &t1, &t2);
    fe_sub(&r->x, &t1, &t2);
    /* y3 = alpha (4 beta - x3) - 8 gamma^2 */
    fe_sub(&t2, &t2, &r->x);
    fe_mul(&t2, &alpha, &t2);
    fe_sqr(&t1, &gamma);
    fe_add(&t1, &t1, &t1);
    fe_add(&t1, &t1, &t1);
    fe_add(&t1, &t1, &t1);
    fe_sub(&r->y, &t2, &t1);
}

/* r = p + q with q affine ("madd-2007-bl"); r may be p. Handles p at infinity, p = q (a
 * doubling), and p = -q (infinity). */
static void jac_add_affine(jac_t *r, const jac_t *p, const aff_t *q) {
    if (fe_is_zero(&p->z)) {
        r->x = q->x;
        r->y = q->y;
        r->z = FE_ONE;
        return;
    }
    fe_t z1z1, u2, s2, h, hh, i, j, rr, v, t, y1j;
    fe_sqr(&z1z1, &p->z);
    fe_mul(&u2, &q->x, &z1z1);
    fe_mul(&s2, &q->y, &p->z);
    fe_mul(&s2, &s2, &z1z1);
    fe_sub(&h, &u2, &p->x);
    fe_sub(&rr, &s2, &p->y);
    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rr)) {
            jac_double(r, p);
        } else {
            r->x = FE_ONE;
            r->y = FE_ONE;
            r->z = FE_ZERO;
        }
        return;
    }
    fe_add(&rr, &rr, &rr); /* r = 2 (s2 - y1) */
    fe_sqr(&hh, &h);
    fe_add(&i, &hh, &hh);
    fe_add(&i, &i, &i); /* i = 4 hh */
    fe_mul(&j, &h, &i);
    fe_mul(&v, &p->x, &i);
    fe_mul(&y1j, &p->y, &j);
    fe_add(&y1j, &y1j, &y1j); /* 2 y1 j */
    /* z3 = (z1 + h)^2 - z1z1 - hh, the last use of p */
    fe_add(&t, &p->z, &h);
    fe_sqr(&t, &t);
    fe_sub(&t, &t, &z1z1);
    fe_sub(&r->z, &t, &hh);
    /* x3 = r^2 - j - 2 v */
    fe_sqr(&t, &rr);
    fe_sub(&t, &t, &j);
    fe_sub(&t, &t, &v);
    fe_sub(&r->x, &t, &v);
    /* y3 = r (v - x3) - 2 y1 j */
    fe_sub(&t, &v, &r->x);
    fe_mul(&t, &rr, &t);
    fe_sub(&r->y, &t, &y1j);
}

/* The affine coordinates of points none of which is at infinity, with one inversion
 * (Montgomery's trick) */
static int jac_to_affine_many(aff_t *out, const jac_t *in, size_t count) {
    fe_t c[8], inv, zi, zi2;
    if (count == 0 || count > 8) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }
    c[0] = in[0].z;
    for (size_t k = 1; k < count; k++) {
        fe_mul(&c[k], &c[k - 1], &in[k].z);
    }
    int ret = fe_inv(&inv, &c[count - 1]);
    if (ret != 0) {
        return ret;
    }
    for (size_t k = count; k-- > 0;) {
        if (k > 0) {
            fe_mul(&zi, &inv, &c[k - 1]);   /* 1 / z_k */
            fe_mul(&inv, &inv, &in[k].z); /* 1 / (z_0 ... z_(k-1)) */
        } else {
            zi = inv;
        }
        fe_sqr(&zi2, &zi);
        fe_mul(&out[k].x, &in[k].x, &zi2);
        fe_mul(&zi2, &zi2, &zi);
        fe_mul(&out[k].y, &in[k].y, &zi2);
    }
    return 0;
}

/* m as 17 limbs; m below 2^544 */
static void limbs_from_mpi(uint32_t out[FL], const mbedtls_mpi *m) {
    memset(out, 0, FL * sizeof(uint32_t));
    memcpy(out, m->p, (m->n < FL ? m->n : FL) * sizeof(uint32_t));
}

/* Bits start to start + count - 1 of m, as a number */
static void bit_range(uint32_t out[FL], const uint32_t m[FL], int start, int count) {
    memset(out, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < count && start + i < 32 * FL; i++) {
        const int b = start + i;
        out[i / 32] |= ((m[b / 32] >> (b % 32)) & 1) << (i % 32);
    }
}

/* The width-5 NAF of m: digits 0 or odd in [-15, 15], lowest first. Returns the number of
 * digits, at most one more than m's bit length, or -1 if more than max. */
static int wnaf_5(int8_t *digits, int max, const uint32_t m[FL]) {
    uint32_t k[FL + 1] = {0};
    memcpy(k, m, FL * sizeof(uint32_t));
    int len = 0;
    for (;;) {
        uint32_t any = 0;
        for (size_t i = 0; i < FL + 1; i++) {
            any |= k[i];
        }
        if (any == 0) {
            return len;
        }
        if (len == max) {
            return -1;
        }
        int d = 0;
        if (k[0] & 1) {
            d = (int)(k[0] & 31);
            if (d >= 16) {
                d -= 32;
            }
            /* k -= d */
            if (d > 0) {
                uint32_t borrow = (uint32_t)d;
                for (size_t i = 0; i < FL + 1 && borrow; i++) {
                    const uint32_t v = k[i];
                    k[i] = v - borrow;
                    borrow = v < borrow;
                }
            } else {
                uint32_t carry = (uint32_t)-d;
                for (size_t i = 0; i < FL + 1 && carry; i++) {
                    k[i] += carry;
                    carry = k[i] < carry;
                }
            }
        }
        digits[len++] = (int8_t)d;
        for (size_t i = 0; i < FL; i++) {
            k[i] = (k[i] >> 1) | (k[i + 1] << 31);
        }
        k[FL] >>= 1;
    }
}

/* table[k] = (2k + 1) p for k < 8, affine, for an affine point p of order above 15 */
static int odd_multiples(aff_t table[8], const aff_t *p) {
    jac_t odd[8], p2;
    aff_t p2_aff;
    table[0] = *p;
    odd[0].x = p->x;
    odd[0].y = p->y;
    odd[0].z = FE_ONE;
    jac_double(&p2, &odd[0]);
    int ret = jac_to_affine_many(&p2_aff, &p2, 1);
    for (int k = 1; k < 8 && ret == 0; k++) {
        jac_add_affine(&odd[k], &odd[k - 1], &p2_aff);
    }
    if (ret == 0) {
        ret = jac_to_affine_many(table + 1, odd + 1, 7);
    }
    return ret;
}

/* acc = the sum of m_j B_j for j below count (Straus's method, with shared doublings),
 * from the width-5 NAF digits of each m_j (lens[j] of them) and the tables
 * tables[j][k] = (2k + 1) B_j */
static void straus(jac_t *acc, int count, const aff_t *const tables[],
                   const int8_t *const digits[], const int lens[]) {
    int top = 0;
    for (int j = 0; j < count; j++) {
        top = lens[j] > top ? lens[j] : top;
    }
    acc->x = FE_ONE;
    acc->y = FE_ONE;
    acc->z = FE_ZERO;
    for (int i = top - 1; i >= 0; i--) {
        if (!fe_is_zero(&acc->z)) {
            jac_double(acc, acc);
        }
        for (int j = 0; j < count; j++) {
            const int d = i < lens[j] ? digits[j][i] : 0;
            if (d > 0) {
                jac_add_affine(acc, acc, &tables[j][d >> 1]);
            } else if (d < 0) {
                aff_t neg = tables[j][(-d) >> 1];
                fe_sub(&neg.y, &FE_ZERO, &neg.y);
                jac_add_affine(acc, acc, &neg);
            }
        }
    }
}

/* R = acc in affine coordinates (z = 1), as mbedTLS gives a product */
static int jac_to_point(mbedtls_ecp_point *R, const jac_t *acc) {
    if (fe_is_zero(&acc->z)) {
        return mbedtls_ecp_set_zero(R);
    }
    aff_t out;
    int ret = jac_to_affine_many(&out, acc, 1);
    if (ret == 0) {
        ret = fe_to_mpi(&R->X, &out.x);
    }
    if (ret == 0) {
        ret = fe_to_mpi(&R->Y, &out.y);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_lset(&R->Z, 1);
    }
    return ret;
}

/* Whether 1 <= m < n, the scalars mbedtls_ecp_mul() accepts for P-521 */
static int scalar_ok(const mbedtls_ecp_group *grp, const mbedtls_mpi *m) {
    return mbedtls_mpi_cmp_int(m, 1) >= 0 && mbedtls_mpi_cmp_mpi(m, &grp->N) < 0;
}

/*
 * R = m * P for a public m and P, as mbedtls_ecp_mul() computes it for P-521: m from 1 to
 * n - 1 and P a valid affine point, or MBEDTLS_ERR_ECP_INVALID_KEY. R is affine (z = 1).
 * VARIABLE TIME: for verification only.
 */
int p2mr_p521_mul_public(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R,
                         const mbedtls_mpi *m, const mbedtls_ecp_point *P) {
    if (!scalar_ok(grp, m) || mbedtls_ecp_check_pubkey(grp, P) != 0) {
        return MBEDTLS_ERR_ECP_INVALID_KEY;
    }
    uint32_t ml[FL];
    int8_t digits[FL * 32 + 1];
    aff_t table[8], p;
    limbs_from_mpi(ml, m);
    const int len = wnaf_5(digits, sizeof(digits), ml);
    fe_from_mpi(&p.x, &P->X);
    fe_from_mpi(&p.y, &P->Y);
    int ret = len < 0 ? MBEDTLS_ERR_ECP_BAD_INPUT_DATA : odd_multiples(table, &p);
    if (ret == 0) {
        const aff_t *tables[1] = {table};
        const int8_t *digit_rows[1] = {digits};
        jac_t acc;
        straus(&acc, 1, tables, digit_rows, &len);
        ret = jac_to_point(R, &acc);
    }
    return ret;
}

/*
 * m * P for a public m and P with P's multiples precomputed (in signing, core 0 does it
 * while the caller computes the nonce's point): the odd multiples of P and of 2^261 P, so
 * that m * P = m_lo P + m_hi (2^261 P) takes 261 doublings rather than 521.
 */
#define PRE_SPLIT 261

struct p2mr_p521_pre {
    aff_t table[2][8];
};

int p2mr_p521_pre_new(p2mr_p521_pre_t **out, const mbedtls_ecp_group *grp,
                      const mbedtls_ecp_point *P) {
    *out = NULL;
    if (mbedtls_ecp_check_pubkey(grp, P) != 0) {
        return MBEDTLS_ERR_ECP_INVALID_KEY;
    }
    p2mr_p521_pre_t *pre = mbedtls_calloc(1, sizeof(*pre));
    if (pre == NULL) {
        return MBEDTLS_ERR_ECP_ALLOC_FAILED;
    }
    aff_t p, q_aff;
    fe_from_mpi(&p.x, &P->X);
    fe_from_mpi(&p.y, &P->Y);
    int ret = odd_multiples(pre->table[0], &p);
    if (ret == 0) {
        /* 2^261 P, which is not at infinity: P's order n is a prime above 2^261 */
        jac_t q = {p.x, p.y, FE_ONE};
        for (int i = 0; i < PRE_SPLIT; i++) {
            jac_double(&q, &q);
        }
        ret = jac_to_affine_many(&q_aff, &q, 1);
    }
    if (ret == 0) {
        ret = odd_multiples(pre->table[1], &q_aff);
    }
    if (ret != 0) {
        mbedtls_free(pre);
        return ret;
    }
    *out = pre;
    return 0;
}

void p2mr_p521_pre_free(p2mr_p521_pre_t *pre) {
    mbedtls_free(pre); /* public data: no need to wipe it */
}

int p2mr_p521_mul_public_pre(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R,
                             const mbedtls_mpi *m, const p2mr_p521_pre_t *pre) {
    if (!scalar_ok(grp, m)) {
        return MBEDTLS_ERR_ECP_INVALID_KEY;
    }
    uint32_t ml[FL], part[FL];
    int8_t digits[2][PRE_SPLIT + 2];
    int lens[2];
    limbs_from_mpi(ml, m);
    for (int j = 0; j < 2; j++) {
        bit_range(part, ml, j * PRE_SPLIT, PRE_SPLIT);
        lens[j] = wnaf_5(digits[j], PRE_SPLIT + 2, part);
        if (lens[j] < 0) {
            return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
        }
    }
    const aff_t *tables[2] = {pre->table[0], pre->table[1]};
    const int8_t *digit_rows[2] = {digits[0], digits[1]};
    jac_t acc;
    straus(&acc, 2, tables, digit_rows, lens);
    return jac_to_point(R, &acc);
}

/*
 * m * G for a public m (verification's s), from a fixed table of the odd multiples of
 * 2^(131 j) G for j below 4: 131 doublings
 */
#define G_SPLIT 131
#include "p521_g_table.inc"

int p2mr_p521_mul_g_public(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R,
                           const mbedtls_mpi *m) {
    if (!scalar_ok(grp, m)) {
        return MBEDTLS_ERR_ECP_INVALID_KEY;
    }
    uint32_t ml[FL], part[FL];
    int8_t digits[4][G_SPLIT + 2];
    int lens[4];
    const aff_t *tables[4];
    const int8_t *digit_rows[4];
    limbs_from_mpi(ml, m);
    for (int j = 0; j < 4; j++) {
        bit_range(part, ml, j * G_SPLIT, G_SPLIT);
        lens[j] = wnaf_5(digits[j], G_SPLIT + 2, part);
        if (lens[j] < 0) {
            return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
        }
        tables[j] = G_TABLE[j];
        digit_rows[j] = digits[j];
    }
    jac_t acc;
    straus(&acc, 4, tables, digit_rows, lens);
    return jac_to_point(R, &acc);
}

/*
 * The point with X given by 66 big-endian bytes and an even Y, as
 * mbedtls_ecp_point_read_binary() of the compressed encoding (prefix 2) and
 * mbedtls_ecp_check_pubkey() find it: X below p, Y = (X^3 - 3X + b)^((p + 1) / 4)
 * with (p + 1) / 4 = 2^519, which must square back to it, and p - Y if Y is odd.
 * MBEDTLS_ERR_ECP_INVALID_KEY if there is no such point. For public data.
 */
int p2mr_p521_decode_even(const mbedtls_ecp_group *grp, const uint8_t x_bytes[66],
                          mbedtls_ecp_point *pt) {
    fe_t x, b, rhs, y, t;
    memset(&x, 0, sizeof(x));
    for (size_t i = 0; i < 66; i++) {
        const size_t bit = 8 * (65 - i);
        x.v[bit / 32] |= (uint32_t)x_bytes[i] << (bit % 32);
    }
    int below_p = x.v[FL - 1] < 0x1ff;
    for (size_t i = 0; i < FL - 1 && !below_p && x.v[FL - 1] == 0x1ff; i++) {
        below_p = x.v[i] != 0xffffffff;
    }
    if (x.v[FL - 1] > 0x1ff || !below_p) {
        return MBEDTLS_ERR_ECP_INVALID_KEY;
    }
    fe_from_mpi(&b, &grp->B);
    const fe_t three = {{3}};
    fe_sqr(&t, &x);
    fe_sub(&t, &t, &three);
    fe_mul(&t, &t, &x);
    fe_add(&rhs, &t, &b);
    y = rhs;
    for (int i = 0; i < 519; i++) {
        fe_sqr(&y, &y);
    }
    fe_sqr(&t, &y);
    if (!fe_equal(&t, &rhs)) {
        return MBEDTLS_ERR_ECP_INVALID_KEY;
    }
    if (y.v[0] & 1) {
        fe_sub(&y, &FE_ZERO, &y);
    }
    int ret = fe_to_mpi(&pt->X, &x);
    if (ret == 0) {
        ret = fe_to_mpi(&pt->Y, &y);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_lset(&pt->Z, 1);
    }
    return ret;
}

/* ---- Diagnostics (ESP32 only) ------------------------------------------------------ */

#ifdef P2MR_P521_DIAG
#include "p521_field_diag.inc"
#endif
