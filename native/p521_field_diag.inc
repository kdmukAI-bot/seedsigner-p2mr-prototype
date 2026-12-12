/*
 * Diagnostics for p521_field.c on the ESP32 (P2MR_P521_DIAG), included at its end: every
 * routine against mbedTLS's own on the board, the cycles of both, and with
 * P2MR_P521_PROF (which needs more --wrap options, see CMakeLists.txt) the cycles that
 * one k*G and one e*P spend in each big-number function that ecp.c calls.
 */
#include <stdio.h>

#include <mbedtls/sha512.h>

#include "esp_cpu.h"

int mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi *G, mbedtls_mpi *I, const mbedtls_mpi *A,
                               const mbedtls_mpi *N);
void mbedtls_mpi_core_mul(mbedtls_mpi_uint *X, const mbedtls_mpi_uint *A, size_t A_limbs,
                          const mbedtls_mpi_uint *B, size_t B_limbs);

#define NOW() esp_cpu_get_cycle_count()

/* x = a deterministic value of `bytes` bytes from (tag, i) */
static void diag_value(mbedtls_mpi *x, char tag, int i, size_t bytes) {
    unsigned char in[4] = {(unsigned char)tag, (unsigned char)i, (unsigned char)(i >> 8), 0};
    unsigned char buf[128];
    mbedtls_sha512(in, sizeof(in), buf, 0);
    in[3] = 1;
    mbedtls_sha512(in, sizeof(in), buf + 64, 0);
    mbedtls_mpi_read_binary(x, buf, bytes);
}

#ifdef P2MR_P521_PROF
enum {
    PR_ADD = PR_OWN, PR_SUB, PR_SUBA, PR_CMP, PR_CMPI, PR_COPY, PR_LSET, PR_SHL, PR_MULI,
    PR_FREE, PR_INIT, PR_N
};
static const char *const s_prof_name[PR_N] = {
    "inv", "mul_mpi", "safe_cond_assign", "modp", "add_mpi", "sub_mpi", "sub_abs",
    "cmp_mpi", "cmp_int", "copy", "lset", "shift_l", "mul_int", "free", "init"};
static int s_prof_on;
static uint32_t s_prof_cyc[PR_N], s_prof_cnt[PR_N];

static uint32_t prof_now(void) {
    return esp_cpu_get_cycle_count();
}

static void prof_add(int which, uint32_t start) {
    if (s_prof_on) {
        s_prof_cyc[which] += esp_cpu_get_cycle_count() - start;
        s_prof_cnt[which]++;
    }
}

#define PASS(which, type, name, params, args) \
    type __real_##name params;                \
    type __wrap_##name params {               \
        const uint32_t t0 = prof_now();       \
        type r = __real_##name args;          \
        prof_add(which, t0);                  \
        return r;                             \
    }
PASS(PR_ADD, int, mbedtls_mpi_add_mpi, (mbedtls_mpi * X, const mbedtls_mpi *A, const mbedtls_mpi *B), (X, A, B))
PASS(PR_SUB, int, mbedtls_mpi_sub_mpi, (mbedtls_mpi * X, const mbedtls_mpi *A, const mbedtls_mpi *B), (X, A, B))
PASS(PR_SUBA, int, mbedtls_mpi_sub_abs, (mbedtls_mpi * X, const mbedtls_mpi *A, const mbedtls_mpi *B), (X, A, B))
PASS(PR_CMP, int, mbedtls_mpi_cmp_mpi, (const mbedtls_mpi *X, const mbedtls_mpi *Y), (X, Y))
PASS(PR_CMPI, int, mbedtls_mpi_cmp_int, (const mbedtls_mpi *X, mbedtls_mpi_sint z), (X, z))
PASS(PR_COPY, int, mbedtls_mpi_copy, (mbedtls_mpi * X, const mbedtls_mpi *Y), (X, Y))
PASS(PR_LSET, int, mbedtls_mpi_lset, (mbedtls_mpi * X, mbedtls_mpi_sint z), (X, z))
PASS(PR_SHL, int, mbedtls_mpi_shift_l, (mbedtls_mpi * X, size_t count), (X, count))
PASS(PR_MULI, int, mbedtls_mpi_mul_int, (mbedtls_mpi * X, const mbedtls_mpi *A, mbedtls_mpi_uint b), (X, A, b))
void __real_mbedtls_mpi_free(mbedtls_mpi *X);
void __wrap_mbedtls_mpi_free(mbedtls_mpi *X) {
    const uint32_t t0 = prof_now();
    __real_mbedtls_mpi_free(X);
    prof_add(PR_FREE, t0);
}
void __real_mbedtls_mpi_init(mbedtls_mpi *X);
void __wrap_mbedtls_mpi_init(mbedtls_mpi *X) {
    const uint32_t t0 = prof_now();
    __real_mbedtls_mpi_init(X);
    prof_add(PR_INIT, t0);
}

static int diag_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        out[i] = (unsigned char)(i * 151 + 7);
    }
    return 0;
}

static void diag_profile(const char *name, mbedtls_ecp_group *grp, const mbedtls_mpi *m,
                         const mbedtls_ecp_point *P) {
    mbedtls_ecp_point R;
    mbedtls_ecp_point_init(&R);
    memset(s_prof_cyc, 0, sizeof(s_prof_cyc));
    memset(s_prof_cnt, 0, sizeof(s_prof_cnt));
    s_prof_on = 1;
    const uint32_t t0 = NOW();
    const int ret = mbedtls_ecp_mul(grp, &R, m, P, diag_rng, NULL);
    const uint32_t total = NOW() - t0;
    s_prof_on = 0;
    printf("#INFO x521 prof %s ret=%d total=%lu\n", name, ret, (unsigned long)total);
    for (int i = 0; i < PR_N; i++) {
        if (s_prof_cnt[i]) {
            printf("#INFO x521 prof %s %-16s calls %5lu cycles %8lu each %5lu\n", name,
                   s_prof_name[i], (unsigned long)s_prof_cnt[i], (unsigned long)s_prof_cyc[i],
                   (unsigned long)(s_prof_cyc[i] / s_prof_cnt[i]));
        }
    }
    mbedtls_ecp_point_free(&R);
}
#endif

/* dst = an exact copy of src: value, sign, and limb count */
static void diag_clone(mbedtls_mpi *dst, const mbedtls_mpi *src) {
    mbedtls_mpi_free(dst);
    mbedtls_mpi_init(dst);
    mbedtls_mpi_grow(dst, src->n);
    memcpy(dst->p, src->p, src->n * sizeof(mbedtls_mpi_uint));
    dst->s = src->s;
}

/* Cycles of one multiplication by `mul` of 17-limb numbers into a 34-limb output, as in
 * ecp.c: kind 0 distinct, 1 the output is the first operand, 2 a square */
static uint32_t diag_mul_cycles(int (*mul)(mbedtls_mpi *, const mbedtls_mpi *, const mbedtls_mpi *),
                                int kind) {
    mbedtls_mpi a, b, x;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x);
    uint32_t total = 0;
    for (int k = 0; k < 50; k++) {
        diag_value(&a, 'u', k, 65);
        diag_value(&b, 'v', k, 65);
        mbedtls_mpi_grow(&a, 34);
        mbedtls_mpi_grow(&b, 34);
        mbedtls_mpi_grow(&x, 34);
        const uint32_t t0 = NOW();
        if (kind == 0) {
            mul(&x, &a, &b);
        } else if (kind == 1) {
            mul(&a, &a, &b);
        } else {
            mul(&x, &a, &a);
        }
        total += NOW() - t0;
    }
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&x);
    return total / 50;
}

/* Mirrors ecp_modp() with a given grp->modp */
static int diag_ecp_modp(mbedtls_mpi *N, const mbedtls_mpi *P, int (*modp)(mbedtls_mpi *)) {
    int ret = modp(N);
    while (ret == 0 && N->s < 0 && mbedtls_mpi_cmp_int(N, 0) != 0) {
        ret = mbedtls_mpi_add_mpi(N, N, P);
    }
    while (ret == 0 && mbedtls_mpi_cmp_mpi(N, P) >= 0) {
        ret = mbedtls_mpi_sub_abs(N, N, P);
    }
    return ret;
}

void p2mr_p521_diag(void) {
    mbedtls_ecp_group grp;
    mbedtls_mpi a, b, x1, x2, t;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    mbedtls_mpi_init(&t);
    if (p2mr_p521_group_load(&grp) != 0) {
        printf("#INFO x521 group load failed\n");
        return;
    }

    /* Inversion modulo p and n: edge values and random ones */
    int count = 0, bad = 0;
    uint32_t c_mine = 0, c_lib = 0;
    for (int which = 0; which < 2; which++) {
        const mbedtls_mpi *N = which ? &grp.N : &grp.P;
        for (int j = 0; j < 40; j++) {
            if (j == 0) {
                mbedtls_mpi_lset(&a, 1);
            } else if (j == 1) {
                mbedtls_mpi_lset(&a, 2);
            } else if (j == 2) {
                mbedtls_mpi_sub_int(&a, N, 1);
            } else if (j == 3) {
                mbedtls_mpi_sub_int(&a, N, 2);
            } else if (j == 4) {
                mbedtls_mpi_lset(&a, 1);
                mbedtls_mpi_shift_l(&a, 520);
            } else {
                diag_value(&a, 'i', j + 100 * which, 66);
                mbedtls_mpi_mod_mpi(&a, &a, N);
            }
            uint32_t t0 = NOW();
            int e1 = mbedtls_mpi_gcd_modinv_odd(NULL, &x1, &a, N);
            uint32_t t1 = NOW();
            int e2 = __real_mbedtls_mpi_gcd_modinv_odd(NULL, &x2, &a, N);
            uint32_t t2 = NOW();
            c_mine += t1 - t0;
            c_lib += t2 - t1;
            count++;
            bad += e1 != 0 || e2 != 0 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0;
        }
    }
    printf("#INFO x521 inv cases %d bad %d cycles %lu mbedtls %lu\n", count, bad,
           (unsigned long)(c_mine / count), (unsigned long)(c_lib / count));

    /* Products and squares, aliased, signed, and short operands */
    count = bad = 0;
    uint32_t c_sq = 0, c_sq_lib = 0, c_al = 0, c_al_lib = 0;
    c_mine = c_lib = 0;
    for (int j = 0; j < 64; j++) {
        diag_value(&a, 'a', j, j < 48 ? 66 : 1 + j % 40);
        diag_value(&b, 'b', j, j < 48 ? 66 : 1 + (j * 7) % 66);
        mbedtls_mpi_mod_mpi(&a, &a, &grp.P);
        mbedtls_mpi_mod_mpi(&b, &b, &grp.P);
        if (j == 1) {
            mbedtls_mpi_sub_int(&a, &grp.P, 1);
            mbedtls_mpi_sub_int(&b, &grp.P, 1);
        } else if (j == 2) {
            mbedtls_mpi_lset(&b, 0);
        } else if (j == 3) {
            mbedtls_mpi_copy(&a, &grp.P);
            mbedtls_mpi_add_int(&b, &grp.P, 1);
        }
        if (j % 5 == 4) {
            a.s = -1;
        }
        uint32_t t0 = NOW();
        int e1 = mbedtls_mpi_mul_mpi(&x1, &a, &b);
        uint32_t t1 = NOW();
        int e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &b);
        uint32_t t2 = NOW();
        c_mine += t1 - t0;
        c_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
        t0 = NOW();
        e1 = mbedtls_mpi_mul_mpi(&x1, &a, &a);
        t1 = NOW();
        e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &a);
        t2 = NOW();
        c_sq += t1 - t0;
        c_sq_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
        mbedtls_mpi_copy(&x1, &a);
        mbedtls_mpi_copy(&x2, &a);
        t0 = NOW();
        e1 = mbedtls_mpi_mul_mpi(&x1, &x1, &b);
        t1 = NOW();
        e2 = __real_mbedtls_mpi_mul_mpi(&x2, &x2, &b);
        t2 = NOW();
        c_al += t1 - t0;
        c_al_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
        count += 3;
    }
    printf("#INFO x521 mul cases %d bad %d cycles mul %lu (mbedtls %lu) sqr %lu (%lu) "
           "aliased %lu (%lu)\n",
           count, bad, (unsigned long)(c_mine / 64), (unsigned long)(c_lib / 64),
           (unsigned long)(c_sq / 64), (unsigned long)(c_sq_lib / 64),
           (unsigned long)(c_al / 64), (unsigned long)(c_al_lib / 64));
    {
        /* the 17 x 17 products alone */
        uint32_t ra[FL], rb[FL], r1[2 * FL], r2[2 * FL];
        diag_value(&a, 'r', 1, 68);
        diag_value(&b, 'r', 2, 68);
        mbedtls_mpi_write_binary_le(&a, (unsigned char *)ra, sizeof(ra));
        mbedtls_mpi_write_binary_le(&b, (unsigned char *)rb, sizeof(rb));
        uint32_t t0 = NOW();
        for (int k = 0; k < 100; k++) {
            mul_17(r1, ra, rb);
        }
        uint32_t t1 = NOW();
        for (int k = 0; k < 100; k++) {
            mbedtls_mpi_core_mul(r2, ra, FL, rb, FL);
        }
        uint32_t t2 = NOW();
        int same = memcmp(r1, r2, sizeof(r1)) == 0;
        for (int k = 0; k < 100; k++) {
            sqr_17(r1, ra);
        }
        uint32_t t3 = NOW();
        mbedtls_mpi_core_mul(r2, ra, FL, ra, FL);
        same &= memcmp(r1, r2, sizeof(r1)) == 0;
        printf("#INFO x521 raw same %d mul_17 %lu core_mul %lu sqr_17 %lu\n", same,
               (unsigned long)((t1 - t0) / 100), (unsigned long)((t2 - t1) / 100),
               (unsigned long)((t3 - t2) / 100));
        printf("#INFO x521 mul17 distinct %lu (mbedtls %lu) aliased %lu (%lu) square %lu (%lu)\n",
               (unsigned long)diag_mul_cycles(__wrap_mbedtls_mpi_mul_mpi, 0),
               (unsigned long)diag_mul_cycles(__real_mbedtls_mpi_mul_mpi, 0),
               (unsigned long)diag_mul_cycles(__wrap_mbedtls_mpi_mul_mpi, 1),
               (unsigned long)diag_mul_cycles(__real_mbedtls_mpi_mul_mpi, 1),
               (unsigned long)diag_mul_cycles(__wrap_mbedtls_mpi_mul_mpi, 2),
               (unsigned long)diag_mul_cycles(__real_mbedtls_mpi_mul_mpi, 2));
    }
    {
        /* the table lookup's assignments: 17-limb numbers, as in ecp.c */
        mbedtls_mpi y;
        mbedtls_mpi_init(&y);
        diag_value(&x1, 'c', 1, 66);
        diag_value(&y, 'c', 2, 66);
        mbedtls_mpi_grow(&x1, 17);
        mbedtls_mpi_grow(&y, 17);
        uint32_t t0 = NOW();
        for (int k = 0; k < 100; k++) {
            __wrap_mbedtls_mpi_safe_cond_assign(&x1, &y, (unsigned char)(k == 50));
        }
        uint32_t t1 = NOW();
        for (int k = 0; k < 100; k++) {
            __real_mbedtls_mpi_safe_cond_assign(&x1, &y, (unsigned char)(k == 50));
        }
        uint32_t t2 = NOW();
        printf("#INFO x521 csel17 %lu mbedtls %lu\n", (unsigned long)((t1 - t0) / 100),
               (unsigned long)((t2 - t1) / 100));
        mbedtls_mpi_free(&y);
    }

    /* Conditional assignment */
    count = bad = 0;
    c_mine = c_lib = 0;
    for (int j = 0; j < 48; j++) {
        diag_value(&x1, 'x', j, 1 + j % 66);
        diag_value(&t, 'y', j, j < 24 ? 66 : 1 + (j * 5) % 66);
        if (j % 3 == 1) {
            t.s = -1;
        }
        if (j % 4 == 2) {
            mbedtls_mpi_grow(&x1, 20);
        }
        diag_clone(&x2, &x1);
        const unsigned char assign = (unsigned char)(j % 3 == 0 ? 0 : j);
        uint32_t t0 = NOW();
        int e1 = mbedtls_mpi_safe_cond_assign(&x1, &t, assign);
        uint32_t t1 = NOW();
        int e2 = __real_mbedtls_mpi_safe_cond_assign(&x2, &t, assign);
        uint32_t t2 = NOW();
        c_mine += t1 - t0;
        c_lib += t2 - t1;
        count++;
        bad += e1 || e2 || x1.n != x2.n || x1.s != x2.s ||
               memcmp(x1.p, x2.p, x1.n * sizeof(uint32_t)) != 0;
    }
    printf("#INFO x521 csel cases %d bad %d cycles %lu mbedtls %lu\n", count, bad,
           (unsigned long)(c_mine / count), (unsigned long)(c_lib / count));

    /* Reduction, as ecp_modp() completes it */
    count = bad = 0;
    c_mine = c_lib = 0;
    for (int j = 0; j < 64 && s_mbedtls_modp != NULL; j++) {
        diag_value(&a, 'm', j, 66);
        diag_value(&b, 'n', j, 66);
        mbedtls_mpi_mod_mpi(&a, &a, &grp.P);
        mbedtls_mpi_mod_mpi(&b, &b, &grp.P);
        if (j == 1) {
            mbedtls_mpi_sub_int(&a, &grp.P, 1);
            mbedtls_mpi_copy(&b, &a);
        }
        if (j == 2) { /* 2^1042 - 1 */
            mbedtls_mpi_lset(&t, 1);
            mbedtls_mpi_shift_l(&t, 1042);
            mbedtls_mpi_sub_int(&t, &t, 1);
        } else if (j == 3) {
            mbedtls_mpi_copy(&t, &grp.P);
        } else if (j == 4) {
            mbedtls_mpi_add_int(&t, &grp.P, 1);
        } else if (j == 5) {
            mbedtls_mpi_lset(&t, 0);
            mbedtls_mpi_grow(&t, 34);
        } else if (j == 6) {
            mbedtls_mpi_lset(&t, 1);
            mbedtls_mpi_shift_l(&t, 521);
        } else {
            __real_mbedtls_mpi_mul_mpi(&t, &a, &b);
            if (j % 4 == 0) {
                mbedtls_mpi_grow(&t, 36);
            }
        }
        mbedtls_mpi_copy(&x1, &t);
        mbedtls_mpi_copy(&x2, &t);
        mbedtls_mpi_grow(&x2, x1.n);
        uint32_t t0 = NOW();
        int e1 = diag_ecp_modp(&x1, &grp.P, mod_p521);
        uint32_t t1 = NOW();
        int e2 = diag_ecp_modp(&x2, &grp.P, s_mbedtls_modp);
        uint32_t t2 = NOW();
        c_mine += t1 - t0;
        c_lib += t2 - t1;
        count++;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
    }
    printf("#INFO x521 modp cases %d bad %d cycles (with ecp_modp's checks) %lu mbedtls %lu\n",
           count, bad, (unsigned long)(c_mine / (count ? count : 1)),
           (unsigned long)(c_lib / (count ? count : 1)));

#ifdef P2MR_P521_PROF
    {
        mbedtls_ecp_point P;
        mbedtls_ecp_point_init(&P);
        diag_value(&a, 'k', 1, 66);
        mbedtls_mpi_mod_mpi(&a, &a, &grp.N);
        diag_profile("kG", &grp, &a, &grp.G);
        mbedtls_mpi_lset(&b, 3);
        mbedtls_ecp_mul(&grp, &P, &b, &grp.G, diag_rng, NULL);
        diag_profile("eP", &grp, &a, &P);
        mbedtls_ecp_point_free(&P);
    }
#endif
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&t);
    mbedtls_ecp_group_free(&grp);
}
