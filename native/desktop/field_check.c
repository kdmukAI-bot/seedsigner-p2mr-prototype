/*
 * Compares every routine of p521_field.c with mbedTLS's own function over random and edge
 * inputs, on the desktop: the inversion, the multiplication, the conditional assignment,
 * and the reduction modulo p, then verification's public-data code (field operations,
 * point additions' special cases, the table of multiples of G, decoding, and the three
 * scalar multiplications). It includes p521_field.c, to reach its static functions. Built
 * and run by `make -C native field-check`, which links with the same --wrap options as
 * the signer, so that __wrap_X is p521_field.c's and __real_X is mbedTLS's.
 *
 *   build/desktop/field_check [ROUNDS]
 *
 * Prints the cases and mismatches of each routine, and exits with status 1 on any
 * mismatch.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include <mbedtls/bignum.h>
#include <mbedtls/ecp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "p521_field.h"
/* The routines under test, with their static helpers */
#include "../p521_field.c"

int __wrap_mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi *G, mbedtls_mpi *I, const mbedtls_mpi *A,
                                      const mbedtls_mpi *N);
int __real_mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi *G, mbedtls_mpi *I, const mbedtls_mpi *A,
                                      const mbedtls_mpi *N);
int __wrap_mbedtls_mpi_mul_mpi(mbedtls_mpi *X, const mbedtls_mpi *A, const mbedtls_mpi *B);
int __real_mbedtls_mpi_mul_mpi(mbedtls_mpi *X, const mbedtls_mpi *A, const mbedtls_mpi *B);
int __wrap_mbedtls_mpi_safe_cond_assign(mbedtls_mpi *X, const mbedtls_mpi *Y,
                                        unsigned char assign);
int __real_mbedtls_mpi_safe_cond_assign(mbedtls_mpi *X, const mbedtls_mpi *Y,
                                        unsigned char assign);

static uint64_t s_state = 0x9e3779b97f4a7c15u;

static uint64_t rnd(void) {
    s_state ^= s_state >> 12;
    s_state ^= s_state << 25;
    s_state ^= s_state >> 27;
    return s_state * 0x2545f4914f6cdd1du;
}

static int fixed_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        out[i] = (unsigned char)rnd();
    }
    return 0;
}

/* x = a random number of up to `bits` bits; often with long runs of ones or zeros */
static void rand_bits(mbedtls_mpi *x, size_t bits) {
    unsigned char buf[160];
    const size_t bytes = (bits + 7) / 8 < sizeof(buf) ? (bits + 7) / 8 : sizeof(buf);
    const int kind = (int)(rnd() % 8);
    for (size_t i = 0; i < bytes; i++) {
        buf[i] = kind == 0 ? 0xff : kind == 1 ? (rnd() % 4 ? 0 : (unsigned char)rnd())
                                              : (unsigned char)rnd();
    }
    if (bits % 8 && bytes == (bits + 7) / 8) {
        buf[0] &= (unsigned char)((1u << (bits % 8)) - 1);
    }
    mbedtls_mpi_read_binary(x, buf, bytes);
}

/* dst = an exact copy of src: value, sign, and limb count */
static void clone(mbedtls_mpi *dst, const mbedtls_mpi *src) {
    mbedtls_mpi_free(dst);
    mbedtls_mpi_init(dst);
    mbedtls_mpi_grow(dst, src->n);
    if (src->n) {
        memcpy(dst->p, src->p, src->n * sizeof(mbedtls_mpi_uint));
    }
    dst->s = src->s;
}

/* Same value, sign, limb count, and limbs */
static int same_mpi(const mbedtls_mpi *a, const mbedtls_mpi *b) {
    return a->s == b->s && a->n == b->n &&
           (a->n == 0 || memcmp(a->p, b->p, a->n * sizeof(mbedtls_mpi_uint)) == 0);
}

/* Same value and sign */
static int same_value(const mbedtls_mpi *a, const mbedtls_mpi *b) {
    return mbedtls_mpi_cmp_mpi(a, b) == 0 && (a->s == b->s);
}

static int report(const char *name, long cases, long bad) {
    printf("%-28s %8ld cases, %ld mismatches\n", name, cases, bad);
    return bad != 0;
}

/* ---- Inversion ---- */
static int check_inversion(long rounds, const mbedtls_ecp_group *grp) {
    static const char *const PRIMES[] = {
        /* P-256 p, P-384 p, secp256k1 p and n, 2^255 - 19, and small ones */
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
        "3", "5", "65537"};
    enum { NP = sizeof(PRIMES) / sizeof(PRIMES[0]) };
    mbedtls_mpi mods[NP + 2], a, i1, i2, t;
    long cases = 0, bad = 0;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&i1);
    mbedtls_mpi_init(&i2);
    mbedtls_mpi_init(&t);
    for (int m = 0; m < NP + 2; m++) {
        mbedtls_mpi_init(&mods[m]);
    }
    mbedtls_mpi_copy(&mods[0], &grp->P);
    mbedtls_mpi_copy(&mods[1], &grp->N);
    for (int m = 0; m < NP; m++) {
        mbedtls_mpi_read_string(&mods[m + 2], 16, PRIMES[m]);
    }
    for (int m = 0; m < NP + 2; m++) {
        const mbedtls_mpi *N = &mods[m];
        const size_t nbits = mbedtls_mpi_bitlen(N);
        const long per = m < 2 ? rounds * 10 : rounds;
        for (long j = 0; j < per; j++) {
            /* edge values first, then random ones below N */
            if (j < 8) {
                static const int SMALL[] = {1, 2, 3, -1, -2, -3, 0, 0};
                if (j == 6) { /* (N - 1) / 2 */
                    mbedtls_mpi_copy(&a, N);
                    mbedtls_mpi_shift_r(&a, 1);
                } else if (j == 7) {
                    mbedtls_mpi_lset(&a, 1);
                    mbedtls_mpi_shift_l(&a, nbits - 1);
                } else if (SMALL[j] > 0) {
                    mbedtls_mpi_lset(&a, SMALL[j]);
                } else {
                    mbedtls_mpi_sub_int(&a, N, -SMALL[j]);
                }
            } else {
                rand_bits(&a, nbits);
                mbedtls_mpi_mod_mpi(&a, &a, N);
            }
            if (mbedtls_mpi_cmp_int(&a, 0) <= 0 || mbedtls_mpi_cmp_mpi(&a, N) >= 0) {
                continue;
            }
            /* extra zero limbs on A, and old contents in I */
            if (j % 7 == 3) {
                mbedtls_mpi_grow(&a, 20);
            }
            rand_bits(&i1, (size_t)(rnd() % 700) + 1);
            clone(&i2, &i1);
            int e1, e2;
            if (j % 5 == 2) { /* I aliasing A */
                clone(&i1, &a);
                clone(&i2, &a);
                e1 = __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &i1, N);
                e2 = __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &i2, N);
            } else {
                e1 = __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &a, N);
                e2 = __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &a, N);
            }
            /* also check the inverse itself: a * i = 1 mod N */
            __real_mbedtls_mpi_mul_mpi(&t, &i1, j % 5 == 2 ? &i2 : &a);
            int ok = 1;
            if (j % 5 != 2) {
                mbedtls_mpi_mod_mpi(&t, &t, N);
                ok = mbedtls_mpi_cmp_int(&t, 1) == 0;
            }
            cases++;
            if (e1 != e2 || !same_mpi(&i1, &i2) || !ok) {
                bad++;
                if (bad < 5) {
                    printf("inversion mismatch: modulus %d case %ld (%d %d)\n", m, j, e1, e2);
                }
            }
        }
    }
    /* calls it passes on: a GCD wanted, A = 0, A = N, an even modulus, a longer one */
    {
        mbedtls_mpi g1, g2, big;
        mbedtls_mpi_init(&g1);
        mbedtls_mpi_init(&g2);
        mbedtls_mpi_init(&big);
        mbedtls_mpi_lset(&a, 12345);
        cases++;
        bad += __wrap_mbedtls_mpi_gcd_modinv_odd(&g1, &i1, &a, &grp->P) !=
                   __real_mbedtls_mpi_gcd_modinv_odd(&g2, &i2, &a, &grp->P) ||
               !same_mpi(&g1, &g2) || !same_mpi(&i1, &i2);
        mbedtls_mpi_lset(&a, 0);
        cases++;
        bad += __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &a, &grp->P) !=
               __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &a, &grp->P);
        mbedtls_mpi_copy(&a, &grp->P);
        cases++;
        bad += __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &a, &grp->P) !=
               __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &a, &grp->P);
        mbedtls_mpi_lset(&big, 1);
        mbedtls_mpi_shift_l(&big, 600);
        mbedtls_mpi_sub_int(&big, &big, 3); /* 2^600 - 3, odd: passed on by length */
        mbedtls_mpi_lset(&a, 777);
        cases++;
        bad += __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &a, &big) !=
                   __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &a, &big) ||
               !same_mpi(&i1, &i2);
        mbedtls_mpi_lset(&big, 1000);
        cases++;
        bad += __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &a, &big) !=
               __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &a, &big);
        mbedtls_mpi_free(&g1);
        mbedtls_mpi_free(&g2);
        mbedtls_mpi_free(&big);
    }
    for (int m = 0; m < NP + 2; m++) {
        mbedtls_mpi_free(&mods[m]);
    }
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&i1);
    mbedtls_mpi_free(&i2);
    mbedtls_mpi_free(&t);
    return report("inversion", cases, bad);
}

/* An operand: random of a random length up to 18 limbs, or an edge value */
static void operand(mbedtls_mpi *x, const mbedtls_ecp_group *grp) {
    const int kind = (int)(rnd() % 16);
    switch (kind) {
        case 0:
            mbedtls_mpi_lset(x, (mbedtls_mpi_sint)(rnd() % 3));
            break;
        case 1:
            mbedtls_mpi_sub_int(x, &grp->P, (mbedtls_mpi_sint)(rnd() % 3));
            break;
        case 2:
            mbedtls_mpi_add_int(x, &grp->P, (mbedtls_mpi_sint)(rnd() % 3));
            break;
        case 3:
            mbedtls_mpi_lset(x, 1);
            mbedtls_mpi_shift_l(x, 544);
            mbedtls_mpi_sub_int(x, x, 1); /* 17 limbs of ones */
            break;
        case 4:
            rand_bits(x, (size_t)(rnd() % 600) + 1); /* sometimes over 17 limbs */
            break;
        case 5:
            mbedtls_mpi_sub_int(x, &grp->N, 1);
            break;
        default:
            rand_bits(x, kind < 10 ? 521 : (size_t)(rnd() % 544) + 1);
            break;
    }
    if (rnd() % 4 == 0) {
        x->s = -1;
    }
    if (rnd() % 6 == 0) {
        mbedtls_mpi_grow(x, x->n + (size_t)(rnd() % 6));
    }
}

static int check_multiplication(long rounds, const mbedtls_ecp_group *grp) {
    mbedtls_mpi a, b, x1, x2, a2, b2;
    long cases = 0, bad = 0;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    mbedtls_mpi_init(&a2);
    mbedtls_mpi_init(&b2);
    for (long j = 0; j < rounds * 20; j++) {
        operand(&a, grp);
        operand(&b, grp);
        /* the output's old contents */
        rand_bits(&x1, (size_t)(rnd() % 1200) + 1);
        clone(&x2, &x1);
        int e1 = 0, e2 = 0;
        switch (j % 6) {
            case 0:
                e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &a, &b);
                e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &b);
                break;
            case 1: /* square */
                e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &a, &a);
                e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &a);
                break;
            case 2: /* X = X * B */
                clone(&x1, &a);
                clone(&x2, &a);
                e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &x1, &b);
                e2 = __real_mbedtls_mpi_mul_mpi(&x2, &x2, &b);
                break;
            case 3: /* X = A * X */
                clone(&x1, &b);
                clone(&x2, &b);
                e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &a, &x1);
                e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &x2);
                break;
            case 4: /* X = X * X */
                clone(&x1, &a);
                clone(&x2, &a);
                e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &x1, &x1);
                e2 = __real_mbedtls_mpi_mul_mpi(&x2, &x2, &x2);
                break;
            default: /* equal values in distinct numbers */
                mbedtls_mpi_copy(&a2, &a);
                e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &a, &a2);
                e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &a2);
                break;
        }
        cases++;
        if (e1 != e2 || !same_mpi(&x1, &x2)) {
            bad++;
            if (bad < 5) {
                printf("multiplication mismatch: case %ld kind %ld\n", j, j % 6);
            }
        }
    }
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&a2);
    mbedtls_mpi_free(&b2);
    return report("multiplication", cases, bad);
}

static int check_assignment(long rounds) {
    mbedtls_mpi x1, x2, y;
    long cases = 0, bad = 0;
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    mbedtls_mpi_init(&y);
    for (long j = 0; j < rounds * 20; j++) {
        rand_bits(&x1, (size_t)(rnd() % 600) + 1);
        rand_bits(&y, rnd() % 2 ? 521 : (size_t)(rnd() % 600) + 1);
        if (rnd() % 3 == 0) {
            mbedtls_mpi_grow(&x1, x1.n + (size_t)(rnd() % 8));
        }
        if (rnd() % 3 == 0) {
            mbedtls_mpi_grow(&y, y.n + (size_t)(rnd() % 8));
        }
        if (rnd() % 4 == 0) {
            x1.s = -1;
        }
        if (rnd() % 4 == 0) {
            y.s = -1;
        }
        clone(&x2, &x1);
        const unsigned char assign = (unsigned char)(rnd() % 3 == 0 ? 0 : rnd() % 2 ? 1 : rnd());
        int e1, e2;
        if (j % 9 == 0) { /* X = Y */
            e1 = __wrap_mbedtls_mpi_safe_cond_assign(&x1, &x1, assign);
            e2 = __real_mbedtls_mpi_safe_cond_assign(&x2, &x2, assign);
        } else {
            e1 = __wrap_mbedtls_mpi_safe_cond_assign(&x1, &y, assign);
            e2 = __real_mbedtls_mpi_safe_cond_assign(&x2, &y, assign);
        }
        cases++;
        if (e1 != e2 || !same_mpi(&x1, &x2)) {
            bad++;
            if (bad < 5) {
                printf("assignment mismatch: case %ld\n", j);
            }
        }
    }
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&y);
    return report("conditional assignment", cases, bad);
}

/* ecp.c's ecp_modp() with the given grp->modp */
static int ecp_modp(mbedtls_mpi *N, const mbedtls_ecp_group *grp, int (*modp)(mbedtls_mpi *)) {
    if ((N->s < 0 && mbedtls_mpi_cmp_int(N, 0) != 0) || mbedtls_mpi_bitlen(N) > 2 * grp->pbits) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }
    int ret = modp(N);
    while (ret == 0 && N->s < 0 && mbedtls_mpi_cmp_int(N, 0) != 0) {
        ret = mbedtls_mpi_add_mpi(N, N, &grp->P);
    }
    while (ret == 0 && mbedtls_mpi_cmp_mpi(N, &grp->P) >= 0) {
        ret = mbedtls_mpi_sub_abs(N, N, &grp->P);
    }
    return ret;
}

static int check_reduction(long rounds, const mbedtls_ecp_group *fast,
                           const mbedtls_ecp_group *plain) {
    mbedtls_mpi a, b, x1, x2, t;
    long cases = 0, bad = 0, below_p = 0;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    mbedtls_mpi_init(&t);
    for (long j = 0; j < rounds * 20; j++) {
        const int kind = (int)(j % 12);
        if (kind < 6) { /* products of residues, as ecp.c reduces them */
            rand_bits(&a, 521);
            rand_bits(&b, 521);
            mbedtls_mpi_mod_mpi(&a, &a, &plain->P);
            mbedtls_mpi_mod_mpi(&b, &b, &plain->P);
            if (kind == 1) {
                mbedtls_mpi_sub_int(&a, &plain->P, 1);
            }
            __real_mbedtls_mpi_mul_mpi(&t, &a, kind == 2 ? &a : &b);
        } else if (kind == 6) { /* up to 2^1042 - 1 */
            rand_bits(&t, 1042);
        } else if (kind == 7) {
            mbedtls_mpi_lset(&t, 1);
            mbedtls_mpi_shift_l(&t, 1042);
            mbedtls_mpi_sub_int(&t, &t, (mbedtls_mpi_sint)(1 + rnd() % 3));
        } else if (kind == 8) { /* around p, 2^521, and 2p */
            mbedtls_mpi_copy(&t, &plain->P);
            mbedtls_mpi_mul_int(&t, &t, 1 + rnd() % 2);
            mbedtls_mpi_add_int(&t, &t, (mbedtls_mpi_sint)(rnd() % 5) - 2);
        } else if (kind == 9) { /* zero and small, and a negative zero */
            mbedtls_mpi_lset(&t, (mbedtls_mpi_sint)(rnd() % 3));
            mbedtls_mpi_grow(&t, (size_t)(rnd() % 40));
            if (rnd() % 2 && mbedtls_mpi_cmp_int(&t, 0) == 0) {
                t.s = -1;
            }
        } else if (kind == 10) { /* below 17 limbs, and 17 limbs above p */
            rand_bits(&t, (size_t)(rnd() % 544) + 1);
        } else { /* sums of residues, which ecp.c also passes through ecp_modp() */
            rand_bits(&t, 522);
        }
        if (rnd() % 4 == 0) {
            mbedtls_mpi_grow(&t, t.n + (size_t)(rnd() % 8));
        }
        clone(&x1, &t);
        clone(&x2, &t);
        const int e1 = ecp_modp(&x1, fast, fast->modp);
        const int e2 = ecp_modp(&x2, plain, plain->modp);
        /* the replacement alone: fully reduced for every input of 17 limbs or more */
        clone(&a, &t);
        if (t.n >= 17 && mbedtls_mpi_bitlen(&t) <= 1042 && fast->modp(&a) == 0) {
            below_p += mbedtls_mpi_cmp_mpi(&a, &plain->P) < 0;
            mbedtls_mpi_mod_mpi(&b, &t, &plain->P);
            bad += mbedtls_mpi_cmp_mpi(&a, &b) != 0 || mbedtls_mpi_cmp_mpi(&a, &plain->P) >= 0;
        }
        cases++;
        if (e1 != e2 || !same_value(&x1, &x2)) {
            bad++;
            if (bad < 5) {
                printf("reduction mismatch: case %ld kind %d\n", j, kind);
            }
        }
    }
    printf("(reduction fully below p in %ld cases)\n", below_p);
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&t);
    return report("reduction modulo p", cases, bad);
}


/* Decoding and e*P on public data against mbedTLS's point decoding and
 * mbedtls_ecp_mul() */
static int check_public(long rounds, const mbedtls_ecp_group *grp) {
    mbedtls_ecp_point q, d1, d2, r1, r2;
    mbedtls_mpi k, m;
    long dec_cases = 0, dec_bad = 0, dec_valid = 0, mul_cases = 0, mul_bad = 0;
    long pre_cases = 0, pre_bad = 0, g_cases = 0, g_bad = 0;
    p2mr_p521_pre_t *pre = NULL;
    mbedtls_ecp_point_init(&q);
    mbedtls_ecp_point_init(&d1);
    mbedtls_ecp_point_init(&d2);
    mbedtls_ecp_point_init(&r1);
    mbedtls_ecp_point_init(&r2);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&m);
    for (long j = 0; j < rounds; j++) {
        /* a point: k*G for a random k, or G itself */
        unsigned char enc[1 + 2 * 66], xb[66];
        size_t len = 0;
        if (j % 10 == 0) {
            mbedtls_ecp_copy(&q, &grp->G);
        } else {
            rand_bits(&k, 521);
            mbedtls_mpi_mod_mpi(&k, &k, &grp->N);
            if (mbedtls_mpi_cmp_int(&k, 0) == 0) {
                mbedtls_mpi_lset(&k, 7);
            }
            mbedtls_ecp_mul((mbedtls_ecp_group *)grp, &q, &k, &grp->G, fixed_rng, NULL);
        }
        mbedtls_ecp_point_write_binary(grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, enc,
                                       sizeof(enc));
        p2mr_p521_pre_free(pre);
        if (p2mr_p521_pre_new(&pre, grp, &q) != 0) {
            pre_bad++;
            printf("precomputation failed: case %ld\n", j);
        }
        /* decoding: the point's X, then a random X (about half have a point), and
         * edges */
        for (int t = 0; t < 3; t++) {
            if (t == 0) {
                memcpy(xb, enc + 1, 66);
            } else if (t == 1) {
                for (int i = 0; i < 66; i++) {
                    xb[i] = (unsigned char)rnd();
                }
                xb[0] &= j % 7 == 0 ? 0xff : 0x01; /* sometimes above 2^521 */
            } else {
                /* 0, 1, p - 1, p, p + 1, and 2^528 - 1 */
                static const int EDGE[] = {0, 1, -1, 0, 1, 99};
                const int e = (int)(j % 6);
                memset(xb, 0, 66);
                if (e >= 2 && e <= 4) {
                    xb[0] = 0x01;
                    memset(xb + 1, 0xff, 65);
                    if (e == 2) {
                        xb[65] = 0xfe;
                    } else if (e == 4) {
                        xb[65] = 0x00;
                        xb[0] = 0x02; /* 2^521 = p + 1 */
                        memset(xb + 1, 0, 65);
                    }
                } else if (e == 5) {
                    memset(xb, 0xff, 66);
                } else {
                    xb[65] = (unsigned char)EDGE[e];
                }
            }
            unsigned char c[67];
            c[0] = 0x02;
            memcpy(c + 1, xb, 66);
            int e1 = p2mr_p521_decode_even(grp, xb, &d1);
            int e2 = mbedtls_ecp_point_read_binary(grp, &d2, c, sizeof(c));
            if (e2 == 0) {
                e2 = mbedtls_ecp_check_pubkey(grp, &d2);
            }
            dec_cases++;
            dec_valid += e2 == 0;
            if ((e1 == 0) != (e2 == 0) ||
                (e1 == 0 && mbedtls_ecp_point_cmp(&d1, &d2) != 0)) {
                dec_bad++;
                if (dec_bad < 5) {
                    printf("decoding mismatch: case %ld kind %d (%d %d)\n", j, t, e1, e2);
                }
            }
        }
        /* m * Q: random m and edges, including 0 and n, which both refuse */
        for (int t = 0; t < 3; t++) {
            const int e = (int)((j * 3 + t) % 26);
            if (e < 12) {
                rand_bits(&m, e < 4 ? (size_t)(rnd() % 521) + 1 : 521);
                mbedtls_mpi_mod_mpi(&m, &m, &grp->N);
            } else if (e < 18) {
                static const int SMALL[] = {1, 2, 3, 15, 16, 17};
                mbedtls_mpi_lset(&m, SMALL[e - 12]);
            } else if (e == 18) {
                mbedtls_mpi_sub_int(&m, &grp->N, 1 + (mbedtls_mpi_sint)(rnd() % 40));
            } else if (e == 19) {
                mbedtls_mpi_lset(&m, 1);
                mbedtls_mpi_shift_l(&m, (size_t)(rnd() % 521));
            } else if (e == 20) {
                mbedtls_mpi_copy(&m, &grp->N);
                mbedtls_mpi_shift_r(&m, 1);
            } else if (e == 21) {
                mbedtls_mpi_lset(&m, 0);
            } else if (e == 22) {
                mbedtls_mpi_copy(&m, &grp->N);
            } else if (e < 25) {
                /* 2^b, 2^b - 1, and 2^b + 1 around where the scalars are split */
                static const int SPLIT[] = {130, 131, 132, 260, 261, 262, 392, 393, 394};
                mbedtls_mpi_lset(&m, 1);
                mbedtls_mpi_shift_l(&m, (size_t)SPLIT[rnd() % 9]);
                mbedtls_mpi_add_int(&m, &m, (mbedtls_mpi_sint)(rnd() % 3) - 1);
            } else {
                mbedtls_mpi_lset(&m, 1);
                mbedtls_mpi_shift_l(&m, (size_t)(rnd() % 520) + 1);
                mbedtls_mpi_sub_int(&m, &m, 1); /* all ones */
            }
            int e1 = p2mr_p521_mul_public(grp, &r1, &m, &q);
            int e2 = mbedtls_ecp_mul((mbedtls_ecp_group *)grp, &r2, &m, &q, fixed_rng, NULL);
            mul_cases++;
            if ((e1 == 0) != (e2 == 0) || (e1 == 0 && mbedtls_ecp_point_cmp(&r1, &r2) != 0)) {
                mul_bad++;
                if (mul_bad < 5) {
                    printf("e*P mismatch: case %ld kind %d (%d %d)\n", j, e, e1, e2);
                }
            }
            /* the same with the precomputed multiples of Q and 2^261 Q */
            if (pre != NULL) {
                e1 = p2mr_p521_mul_public_pre(grp, &r1, &m, pre);
                pre_cases++;
                if ((e1 == 0) != (e2 == 0) ||
                    (e1 == 0 && mbedtls_ecp_point_cmp(&r1, &r2) != 0)) {
                    pre_bad++;
                    if (pre_bad < 5) {
                        printf("precomputed m*P mismatch: case %ld kind %d (%d %d)\n", j, e,
                               e1, e2);
                    }
                }
            }
            /* m * G with the fixed table */
            e1 = p2mr_p521_mul_g_public(grp, &r1, &m);
            e2 = mbedtls_ecp_mul((mbedtls_ecp_group *)grp, &r2, &m, &grp->G, fixed_rng, NULL);
            g_cases++;
            if ((e1 == 0) != (e2 == 0) || (e1 == 0 && mbedtls_ecp_point_cmp(&r1, &r2) != 0)) {
                g_bad++;
                if (g_bad < 5) {
                    printf("m*G mismatch: case %ld kind %d (%d %d)\n", j, e, e1, e2);
                }
            }
        }
    }
    printf("(decoding: %ld valid points)\n", dec_valid);
    p2mr_p521_pre_free(pre);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_point_free(&d1);
    mbedtls_ecp_point_free(&d2);
    mbedtls_ecp_point_free(&r1);
    mbedtls_ecp_point_free(&r2);
    mbedtls_mpi_free(&k);
    mbedtls_mpi_free(&m);
    int failed = report("decoding (public)", dec_cases, dec_bad);
    failed |= report("m*P (public)", mul_cases, mul_bad);
    failed |= report("m*P precomputed (public)", pre_cases, pre_bad);
    failed |= report("m*G (public)", g_cases, g_bad);
    return failed;
}

static void to_fe(fe_t *r, const mbedtls_mpi *x);

/* The fixed table of multiples of G against mbedTLS's points */
static int check_g_table(const mbedtls_ecp_group *grp) {
    mbedtls_mpi m;
    mbedtls_ecp_point want;
    long cases = 0, bad = 0;
    mbedtls_mpi_init(&m);
    mbedtls_ecp_point_init(&want);
    for (int j = 0; j < 4; j++) {
        for (int k = 0; k < 8; k++) {
            mbedtls_mpi_lset(&m, 2 * k + 1);
            mbedtls_mpi_shift_l(&m, (size_t)(131 * j));
            mbedtls_ecp_mul((mbedtls_ecp_group *)grp, &want, &m, &grp->G, fixed_rng, NULL);
            fe_t x, y;
            to_fe(&x, &want.X);
            to_fe(&y, &want.Y);
            cases++;
            bad += !fe_equal(&x, &G_TABLE[j][k].x) || !fe_equal(&y, &G_TABLE[j][k].y);
        }
    }
    mbedtls_mpi_free(&m);
    mbedtls_ecp_point_free(&want);
    return report("table of multiples of G", cases, bad);
}

/* fe_t from a number below p, and back */
static void to_fe(fe_t *r, const mbedtls_mpi *x) {
    memset(r, 0, sizeof(*r));
    mbedtls_mpi_write_binary_le(x, (unsigned char *)r->v, sizeof(r->v));
}

static void from_fe(mbedtls_mpi *x, const fe_t *a) {
    mbedtls_mpi_read_binary_le(x, (const unsigned char *)a->v, sizeof(a->v));
}

/* A field element: an edge value or a random one */
static void field_value(mbedtls_mpi *x, const mbedtls_mpi *P, const mbedtls_mpi *other) {
    const int kind = (int)(rnd() % 12);
    if (kind == 0) {
        mbedtls_mpi_lset(x, (mbedtls_mpi_sint)(rnd() % 3));
    } else if (kind == 1) {
        mbedtls_mpi_sub_int(x, P, 1 + (mbedtls_mpi_sint)(rnd() % 3));
    } else if (kind == 2) {
        mbedtls_mpi_lset(x, 1);
        mbedtls_mpi_shift_l(x, 520);
        mbedtls_mpi_add_int(x, x, (mbedtls_mpi_sint)(rnd() % 3) - 1);
    } else if (kind == 3 && other != NULL) { /* sums near p, p - 1, and p + 1 */
        mbedtls_mpi_sub_mpi(x, P, other);
        mbedtls_mpi_add_int(x, x, (mbedtls_mpi_sint)(rnd() % 3) - 1);
        mbedtls_mpi_mod_mpi(x, x, P);
    } else if (kind == 4 && other != NULL) { /* equal, for differences of 0 */
        mbedtls_mpi_copy(x, other);
    } else {
        rand_bits(x, 521);
        mbedtls_mpi_mod_mpi(x, x, P);
    }
}

/* The field operations and the point additions' special cases of the public-data code */
static int check_field_ops(long rounds, const mbedtls_ecp_group *grp) {
    mbedtls_mpi a, b, want, got;
    long cases = 0, bad = 0;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&want);
    mbedtls_mpi_init(&got);
    for (long j = 0; j < rounds * 20; j++) {
        field_value(&a, &grp->P, NULL);
        field_value(&b, &grp->P, &a);
        fe_t fa, fb, fr;
        to_fe(&fa, &a);
        to_fe(&fb, &b);
        for (int op = 0; op < 5; op++) {
            switch (op) {
                case 0:
                    fe_add(&fr, &fa, &fb);
                    mbedtls_mpi_add_mpi(&want, &a, &b);
                    break;
                case 1:
                    fe_sub(&fr, &fa, &fb);
                    mbedtls_mpi_sub_mpi(&want, &a, &b);
                    break;
                case 2:
                    fe_mul(&fr, &fa, &fb);
                    __real_mbedtls_mpi_mul_mpi(&want, &a, &b);
                    break;
                case 3:
                    fe_sqr(&fr, &fa);
                    __real_mbedtls_mpi_mul_mpi(&want, &a, &a);
                    break;
                default:
                    if (mbedtls_mpi_cmp_int(&a, 0) == 0) {
                        continue;
                    }
                    fe_inv(&fr, &fa);
                    __real_mbedtls_mpi_gcd_modinv_odd(NULL, &want, &a, &grp->P);
                    break;
            }
            mbedtls_mpi_mod_mpi(&want, &want, &grp->P);
            from_fe(&got, &fr);
            cases++;
            if (mbedtls_mpi_cmp_mpi(&got, &want) != 0) {
                bad++;
                if (bad < 5) {
                    printf("field op %d mismatch: case %ld\n", op, j);
                }
            }
        }
    }
    int failed = report("field operations (public)", cases, bad);
    /* p + q with q affine: p at infinity, p = q (doubling), p = -q (infinity), with p in
     * Jacobian coordinates scaled by a random z */
    cases = bad = 0;
    mbedtls_ecp_point q, w;
    mbedtls_ecp_point_init(&q);
    mbedtls_ecp_point_init(&w);
    for (long j = 0; j < rounds; j++) {
        rand_bits(&a, 521);
        mbedtls_mpi_mod_mpi(&a, &a, &grp->N);
        mbedtls_mpi_add_int(&a, &a, 1);
        mbedtls_ecp_mul((mbedtls_ecp_group *)grp, &q, &a, &grp->G, fixed_rng, NULL);
        aff_t qa;
        to_fe(&qa.x, &q.X);
        to_fe(&qa.y, &q.Y);
        fe_t z, z2, z3;
        field_value(&b, &grp->P, NULL);
        if (mbedtls_mpi_cmp_int(&b, 0) == 0) {
            mbedtls_mpi_lset(&b, 5);
        }
        to_fe(&z, &b);
        fe_sqr(&z2, &z);
        fe_mul(&z3, &z2, &z);
        jac_t pj;
        fe_mul(&pj.x, &qa.x, &z2);
        fe_mul(&pj.y, &qa.y, &z3);
        pj.z = z;
        for (int t = 0; t < 3; t++) {
            jac_t r;
            aff_t ra;
            int ok;
            if (t == 0) { /* infinity + q = q */
                jac_t inf = {FE_ONE, FE_ONE, FE_ZERO};
                jac_add_affine(&r, &inf, &qa);
                ok = jac_to_affine_many(&ra, &r, 1) == 0 && fe_equal(&ra.x, &qa.x) &&
                     fe_equal(&ra.y, &qa.y);
            } else if (t == 1) { /* q + q = 2q */
                jac_add_affine(&r, &pj, &qa);
                mbedtls_mpi_lset(&b, 2);
                mbedtls_ecp_mul((mbedtls_ecp_group *)grp, &w, &b, &q, fixed_rng, NULL);
                fe_t wx, wy;
                to_fe(&wx, &w.X);
                to_fe(&wy, &w.Y);
                ok = jac_to_affine_many(&ra, &r, 1) == 0 && fe_equal(&ra.x, &wx) &&
                     fe_equal(&ra.y, &wy);
            } else { /* q + (-q) = infinity */
                aff_t neg = qa;
                fe_sub(&neg.y, &FE_ZERO, &qa.y);
                jac_add_affine(&r, &pj, &neg);
                ok = fe_is_zero(&r.z);
            }
            cases++;
            bad += !ok;
        }
    }
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_point_free(&w);
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&want);
    mbedtls_mpi_free(&got);
    failed |= report("point addition special cases", cases, bad);
    return failed;
}

int main(int argc, char **argv) {
    const long rounds = argc > 1 ? atol(argv[1]) : 1000;
    mbedtls_ecp_group fast, plain;
    mbedtls_ecp_group_init(&fast);
    mbedtls_ecp_group_init(&plain);
    if (p2mr_p521_group_load(&fast) != 0 ||
        mbedtls_ecp_group_load(&plain, MBEDTLS_ECP_DP_SECP521R1) != 0 ||
        fast.modp == plain.modp) {
        printf("group load failed\n");
        return 1;
    }
    int failed = 0;
    failed |= check_inversion(rounds, &plain);
    failed |= check_multiplication(rounds, &plain);
    failed |= check_assignment(rounds);
    failed |= check_reduction(rounds, &fast, &plain);
    failed |= check_field_ops(rounds, &plain);
    failed |= check_g_table(&plain);
    failed |= check_public(rounds / 2, &fast);
    mbedtls_ecp_group_free(&fast);
    mbedtls_ecp_group_free(&plain);
    printf(failed ? "MISMATCHES\n" : "all equal\n");
    return failed;
}
