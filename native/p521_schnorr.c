/*
 * BIP-340 Schnorr signatures carried over to P-521 (secp521r1), as SHRINCSnet's node
 * defines them in doc/p2mr-pqc.md. No standard defines this scheme.
 *
 * The curve and big-number arithmetic is mbedTLS, which ESP-IDF already ships, with the
 * faster inversion, multiplication, table lookup, and reduction of p521_field.c. With
 * P2MR_DUAL_CORE (the ESP32), work that doesn't depend on the caller's next steps runs on
 * core 0 in the meantime: s·G and the point R must equal while verification computes e·P,
 * and the public key's point and its multiples while signing computes the nonce's point.
 * Elsewhere it runs in turn.
 */
#include "p2mr_signer.h"
#include "p521_field.h"

#include <mbedtls/bignum.h>
#include <mbedtls/ecp.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha512.h>
#include <string.h>

#ifdef P2MR_DUAL_CORE
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#endif

/* P2MR_P521_PROFILE (ESP32 only) prints where signing and verification spend their time,
 * in microseconds at 400 MHz */
#ifdef P2MR_P521_PROFILE
#include <stdio.h>
#include "esp_cpu.h"
#define STAMP(at) ((at) = esp_cpu_get_cycle_count())
static void print_profile(const char *name, const uint32_t *at, int count, uint32_t side) {
    printf("#P521 %s:", name);
    for (int i = 1; i < count; i++) {
        printf(" %lu", (unsigned long)((at[i] - at[i - 1]) / 400));
    }
    printf(" | core 0: %lu\n", (unsigned long)(side / 400));
}
#else
#define STAMP(at) ((void)0)
#endif

#define FIELD 66
#define HASH 64

/* Jumps to `cleanup` on an mbedTLS error, as MBEDTLS_MPI_CHK does */
#define CHECK(call)        \
    do {                   \
        if ((call) != 0) { \
            goto cleanup;  \
        }                  \
    } while (0)

/*
 * A function run on core 0 while the caller goes on, where there is a core 0 and a task
 * can start there. Otherwise side_job_finish() runs it on the caller's core, so the work
 * and its result are the same either way.
 */
typedef struct {
    int (*func)(void *arg);
    void *arg;
    int ret;
    int started;
    uint32_t cycles;
#ifdef P2MR_DUAL_CORE
    SemaphoreHandle_t finished;
#endif
} side_job_t;

#ifdef P2MR_DUAL_CORE
static void side_job_task(void *arg) {
    side_job_t *job = arg;
#ifdef P2MR_P521_PROFILE
    uint32_t start = esp_cpu_get_cycle_count();
#endif
    job->ret = job->func(job->arg);
#ifdef P2MR_P521_PROFILE
    job->cycles = esp_cpu_get_cycle_count() - start;
#endif
    xSemaphoreGive(job->finished);
    vTaskDelete(NULL);
}
#endif

static void side_job_start(side_job_t *job, int (*func)(void *arg), void *arg) {
    job->func = func;
    job->arg = arg;
    job->ret = P2MR_ERR_MATH;
#ifdef P2MR_DUAL_CORE
    /* Priority 1, as MicroPython's and the display's tasks: at the idle priority it would
     * get only half of the core, since ESP-IDF's idle task does not yield to tasks of its
     * own priority. mbedTLS's point arithmetic needs about 3 KB of stack, and the
     * precomputation of p521_field.c more. */
    job->finished = xSemaphoreCreateBinary();
    if (job->finished != NULL) {
        if (xTaskCreatePinnedToCore(side_job_task, "p2mr_p521", 8192, job, 1, NULL, 0) ==
            pdPASS) {
            job->started = 1;
        } else {
            vSemaphoreDelete(job->finished);
            job->finished = NULL;
        }
    }
#endif
}

/* The job's result, once it is done. With `run` 0, as after an error, it only waits for a
 * job that started on core 0, since that may still be using the caller's variables. */
static int side_job_finish(side_job_t *job, int run) {
#ifdef P2MR_DUAL_CORE
    if (job->started) {
        xSemaphoreTake(job->finished, portMAX_DELAY);
        vSemaphoreDelete(job->finished);
        job->finished = NULL;
        job->started = 0;
        job->func = NULL;
    }
#endif
    if (run && job->func != NULL) {
        job->ret = job->func(job->arg);
        job->func = NULL;
    }
    return job->ret;
}

/* SHA-512(SHA-512(tag) || SHA-512(tag) || ...), left open for the caller's updates */
static int tagged_start(mbedtls_sha512_context *ctx, const char *tag) {
    uint8_t tag_hash[HASH];
    int ret = mbedtls_sha512((const uint8_t *)tag, strlen(tag), tag_hash, 0);
    mbedtls_sha512_init(ctx);
    ret |= mbedtls_sha512_starts(ctx, 0);
    ret |= mbedtls_sha512_update(ctx, tag_hash, HASH);
    ret |= mbedtls_sha512_update(ctx, tag_hash, HASH);
    return ret;
}

static int challenge(const uint8_t r[FIELD], const uint8_t pubkey[FIELD], const uint8_t *msg,
                     size_t msg_len, mbedtls_mpi *e) {
    mbedtls_sha512_context ctx;
    uint8_t digest[HASH];
    int ret = tagged_start(&ctx, "P521Schnorr/challenge");
    ret |= mbedtls_sha512_update(&ctx, r, FIELD);
    ret |= mbedtls_sha512_update(&ctx, pubkey, FIELD);
    ret |= mbedtls_sha512_update(&ctx, msg, msg_len);
    ret |= mbedtls_sha512_finish(&ctx, digest);
    mbedtls_sha512_free(&ctx);
    /* The order is above 2^512, so the challenge needs no reduction */
    return ret != 0 ? ret : mbedtls_mpi_read_binary(e, digest, HASH);
}

/* point = scalar * G, as its X coordinate and whether Y is odd */
static int multiply_base(mbedtls_ecp_group *grp, const mbedtls_mpi *scalar, uint8_t x[FIELD],
                         int *y_is_odd) {
    mbedtls_ecp_point point;
    uint8_t encoded[1 + 2 * FIELD];
    size_t len = 0;
    mbedtls_ecp_point_init(&point);
    int ret = mbedtls_ecp_mul(grp, &point, scalar, &grp->G, p2mr_platform_random, NULL);
    if (ret == 0) {
        ret = mbedtls_ecp_point_write_binary(grp, &point, MBEDTLS_ECP_PF_UNCOMPRESSED, &len,
                                             encoded, sizeof(encoded));
    }
    if (ret == 0) {
        memcpy(x, encoded + 1, FIELD);
        *y_is_odd = encoded[sizeof(encoded) - 1] & 1;
    }
    mbedtls_ecp_point_free(&point);
    return ret;
}

static int load_seckey(const mbedtls_ecp_group *grp, const uint8_t seckey[FIELD],
                       mbedtls_mpi *d) {
    int ret = mbedtls_mpi_read_binary(d, seckey, FIELD);
    if (ret == 0 && (mbedtls_mpi_cmp_int(d, 0) <= 0 || mbedtls_mpi_cmp_mpi(d, &grp->N) >= 0)) {
        ret = P2MR_ERR_ARGUMENT;
    }
    return ret;
}

/* The public key's point: the X of its 66 bytes and an even Y, which is what a compressed
 * encoding with prefix 2 means. Fails if no such point is on the curve. Public data: the
 * variable-time decoding of p521_field.c, which gives mbedTLS's point. */
typedef struct {
    const uint8_t *pubkey;
    mbedtls_ecp_point *point;
} decode_job_t;

static int decode_pubkey(void *arg) {
    decode_job_t *job = arg;
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    int ret = p2mr_p521_group_load(&grp);
    if (ret == 0) {
        ret = p2mr_p521_decode_even(&grp, job->pubkey, job->point);
    }
    mbedtls_ecp_group_free(&grp);
    return ret;
}

/*
 * What verification can compute before it knows e·P, on core 0 meanwhile: s·G as
 * mbedtls_ecp_muladd() would compute it, with its shortcuts for 0 and 1, and the point
 * that R must equal, with the signature's r as X and an even Y. If r is the X of no
 * point, no R can match it, and the signature fails. s is public (half the signature):
 * the variable-time multiplication by G of p521_field.c.
 */
typedef struct {
    const mbedtls_mpi *s;
    mbedtls_ecp_point *sG;
    decode_job_t expected;
} verify_job_t;

static int multiply_g_and_decode_r(void *arg) {
    verify_job_t *job = arg;
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    int ret = p2mr_p521_group_load(&grp);
    if (ret == 0) {
        if (mbedtls_mpi_cmp_int(job->s, 0) == 0) {
            ret = mbedtls_ecp_set_zero(job->sG);
        } else if (mbedtls_mpi_cmp_int(job->s, 1) == 0) {
            ret = mbedtls_ecp_copy(job->sG, &grp.G);
        } else {
            ret = p2mr_p521_mul_g_public(&grp, job->sG, job->s);
        }
    }
    mbedtls_ecp_group_free(&grp);
    return ret != 0 ? ret : decode_pubkey(&job->expected);
}

/*
 * What signing does on core 0 while the caller computes the nonce's point: the public
 * key's point, then its multiples, which make e·P in the final verification faster
 */
typedef struct {
    decode_job_t decode;
    p2mr_p521_pre_t *pre;
} sign_job_t;

static int decode_and_precompute(void *arg) {
    sign_job_t *job = arg;
    int ret = decode_pubkey(&job->decode);
    if (ret == 0) {
        mbedtls_ecp_group grp;
        mbedtls_ecp_group_init(&grp);
        ret = p2mr_p521_group_load(&grp);
        if (ret == 0) {
            ret = p2mr_p521_pre_new(&job->pre, &grp, job->decode.point);
        }
        mbedtls_ecp_group_free(&grp);
    }
    return ret;
}

/* A point's affine coordinates as numbers. Fails for the point at infinity. */
static int coordinates(const mbedtls_ecp_group *grp, const mbedtls_ecp_point *point,
                       mbedtls_mpi *x, mbedtls_mpi *y) {
    uint8_t encoded[1 + 2 * FIELD];
    size_t len = 0;
    int ret = mbedtls_ecp_point_write_binary(grp, point, MBEDTLS_ECP_PF_UNCOMPRESSED, &len,
                                             encoded, sizeof(encoded));
    if (ret == 0 && len != sizeof(encoded)) {
        ret = P2MR_ERR_MATH;
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(x, encoded + 1, FIELD);
    }
    if (ret == 0) {
        ret = mbedtls_mpi_read_binary(y, encoded + 1 + FIELD, FIELD);
    }
    return ret;
}

/* x = a * b mod p */
static int mul_mod(mbedtls_mpi *x, const mbedtls_mpi *a, const mbedtls_mpi *b,
                   const mbedtls_mpi *p) {
    int ret = mbedtls_mpi_mul_mpi(x, a, b);
    return ret != 0 ? ret : mbedtls_mpi_mod_mpi(x, x, p);
}

/* x = a - b mod p */
static int sub_mod(mbedtls_mpi *x, const mbedtls_mpi *a, const mbedtls_mpi *b,
                   const mbedtls_mpi *p) {
    int ret = mbedtls_mpi_sub_mpi(x, a, b);
    return ret != 0 ? ret : mbedtls_mpi_mod_mpi(x, x, p);
}

/*
 * Whether A + B = C, for points A and B whose X coordinates differ, given as xy[] = {xA,
 * yA, xB, yB, xC, yC}. With λ = (yB - yA) / (xB - xA), the sum has X = λ² - xA - xB and
 * Y = λ(xA - X) - yA. Multiplied through by xB - xA, which is not zero, they need no
 * inversion (mbedTLS's takes about 13 ms on the ESP32-P4):
 *     (xC + xA + xB)(xB - xA)² = (yB - yA)²       holds exactly when xC is the sum's X,
 *     (yC + yA)(xB - xA) = (yB - yA)(xA - xC)     and then exactly when yC is its Y.
 * Verification's points are public, so this needs no constant-time arithmetic.
 */
static int sum_is(const mbedtls_mpi *p, const mbedtls_mpi xy[6], int *equal) {
    int ret = P2MR_ERR_MATH;
    mbedtls_mpi dx, dy, left, right;
    mbedtls_mpi_init(&dx);
    mbedtls_mpi_init(&dy);
    mbedtls_mpi_init(&left);
    mbedtls_mpi_init(&right);
    *equal = 0;

    CHECK(sub_mod(&dx, &xy[2], &xy[0], p));
    CHECK(sub_mod(&dy, &xy[3], &xy[1], p));
    CHECK(mbedtls_mpi_add_mpi(&left, &xy[4], &xy[0]));
    CHECK(mbedtls_mpi_add_mpi(&left, &left, &xy[2]));
    CHECK(mbedtls_mpi_mod_mpi(&left, &left, p));
    CHECK(mul_mod(&right, &dx, &dx, p));
    CHECK(mul_mod(&left, &left, &right, p));
    CHECK(mul_mod(&right, &dy, &dy, p));
    if (mbedtls_mpi_cmp_mpi(&left, &right) == 0) {
        CHECK(mbedtls_mpi_add_mpi(&left, &xy[5], &xy[1]));
        CHECK(mbedtls_mpi_mod_mpi(&left, &left, p));
        CHECK(mul_mod(&left, &left, &dx, p));
        CHECK(sub_mod(&right, &xy[0], &xy[4], p));
        CHECK(mul_mod(&right, &right, &dy, p));
        *equal = mbedtls_mpi_cmp_mpi(&left, &right) == 0;
    }
    ret = 0;

cleanup:
    mbedtls_mpi_free(&dx);
    mbedtls_mpi_free(&dy);
    mbedtls_mpi_free(&left);
    mbedtls_mpi_free(&right);
    return ret;
}

/*
 * Verification with the public key's point given, if the caller has already decoded it
 * from `pubkey` with decode_pubkey(), or NULL to decode it here, and the point's
 * multiples from p2mr_p521_pre_new(), or NULL
 */
static int verify(const uint8_t pubkey[FIELD], const mbedtls_ecp_point *decoded,
                  const p2mr_p521_pre_t *pre, const uint8_t *msg, size_t msg_len,
                  const uint8_t sig[2 * FIELD]) {
    int ret = P2MR_ERR_INVALID_SIGNATURE;
    int general, equal = 0;
    uint8_t encoded[1 + 2 * FIELD];
    size_t len = 0;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point own_point, R, sG, eP, expected;
    mbedtls_mpi r, s, e, x, one, xy[6];
    const mbedtls_ecp_point *P = decoded;
    decode_job_t decode = {.pubkey = pubkey, .point = &own_point};
    verify_job_t args = {.s = &s, .sG = &sG, .expected = {.pubkey = sig, .point = &expected}};
    side_job_t job = {0};
#ifdef P2MR_P521_PROFILE
    uint32_t at[5];
    STAMP(at[0]);
#endif
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&own_point);
    mbedtls_ecp_point_init(&R);
    mbedtls_ecp_point_init(&sG);
    mbedtls_ecp_point_init(&eP);
    mbedtls_ecp_point_init(&expected);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&x);
    mbedtls_mpi_init(&one);
    for (int i = 0; i < 6; i++) {
        mbedtls_mpi_init(&xy[i]);
    }

    CHECK(p2mr_p521_group_load(&grp));
    CHECK(mbedtls_mpi_read_binary(&x, pubkey, FIELD));
    CHECK(mbedtls_mpi_read_binary(&r, sig, FIELD));
    CHECK(mbedtls_mpi_read_binary(&s, sig + FIELD, FIELD));
    if (mbedtls_mpi_cmp_mpi(&x, &grp.P) >= 0 || mbedtls_mpi_cmp_mpi(&r, &grp.P) >= 0 ||
        mbedtls_mpi_cmp_mpi(&s, &grp.N) >= 0) {
        goto cleanup;
    }

    /* R = s * G - e * P must have X r and an even Y */
    side_job_start(&job, multiply_g_and_decode_r, &args);
    if (P == NULL) {
        CHECK(decode_pubkey(&decode));
        P = &own_point;
    }
#ifdef P2MR_P521_PROFILE
    STAMP(at[1]);
#endif
    CHECK(challenge(sig, pubkey, msg, msg_len, &e));
    CHECK(mbedtls_mpi_sub_mpi(&e, &grp.N, &e));
    /* e, P, and so e·P are public: the variable-time multiplication of p521_field.c */
    if (pre != NULL) {
        CHECK(p2mr_p521_mul_public_pre(&grp, &eP, &e, pre));
    } else {
        CHECK(p2mr_p521_mul_public(&grp, &eP, &e, P));
    }
#ifdef P2MR_P521_PROFILE
    STAMP(at[2]);
#endif
    CHECK(side_job_finish(&job, 1));
#ifdef P2MR_P521_PROFILE
    STAMP(at[3]);
#endif

    general = !mbedtls_ecp_is_zero(&sG) && !mbedtls_ecp_is_zero(&eP);
    if (general) {
        CHECK(coordinates(&grp, &sG, &xy[0], &xy[1]));
        CHECK(coordinates(&grp, &eP, &xy[2], &xy[3]));
        general = mbedtls_mpi_cmp_mpi(&xy[0], &xy[2]) != 0;
    }
    if (general) {
        /* Compare the sum with the point it must equal, rather than compute it */
        CHECK(coordinates(&grp, &expected, &xy[4], &xy[5]));
        CHECK(sum_is(&grp.P, xy, &equal));
    } else {
        /* A point at infinity, or two points with one X: let mbedTLS add them, which
         * handles doubling and infinity */
        if (mbedtls_ecp_is_zero(&sG)) {
            CHECK(mbedtls_ecp_copy(&R, &eP));
        } else {
            CHECK(mbedtls_mpi_lset(&one, 1));
            CHECK(mbedtls_ecp_muladd(&grp, &R, &one, &sG, &one, &eP));
        }
        if (mbedtls_ecp_is_zero(&R)) {
            goto cleanup;
        }
        CHECK(mbedtls_ecp_point_write_binary(&grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &len,
                                             encoded, sizeof(encoded)));
        equal = (encoded[sizeof(encoded) - 1] & 1) == 0 && memcmp(encoded + 1, sig, FIELD) == 0;
    }
    if (equal) {
        ret = 0;
    }
#ifdef P2MR_P521_PROFILE
    STAMP(at[4]);
    print_profile(decoded ? "verify: start, e*P, wait, check"
                          : "verify: decode, e*P, wait, check",
                  at, 5, job.cycles);
#endif

cleanup:
    side_job_finish(&job, 0);
    mbedtls_ecp_point_free(&own_point);
    mbedtls_ecp_point_free(&R);
    mbedtls_ecp_point_free(&sG);
    mbedtls_ecp_point_free(&eP);
    mbedtls_ecp_point_free(&expected);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&one);
    for (int i = 0; i < 6; i++) {
        mbedtls_mpi_free(&xy[i]);
    }
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_seckey(const uint8_t material[128], uint8_t seckey[P2MR_P521_SECKEY_SIZE]) {
    int ret = P2MR_ERR_MATH;
    mbedtls_ecp_group grp;
    mbedtls_mpi wide, order_minus_1;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&wide);
    mbedtls_mpi_init(&order_minus_1);

    CHECK(p2mr_p521_group_load(&grp));
    CHECK(mbedtls_mpi_sub_int(&order_minus_1, &grp.N, 1));
    CHECK(mbedtls_mpi_read_binary(&wide, material, 128));
    CHECK(mbedtls_mpi_mod_mpi(&wide, &wide, &order_minus_1));
    CHECK(mbedtls_mpi_add_int(&wide, &wide, 1));
    CHECK(mbedtls_mpi_write_binary(&wide, seckey, FIELD));
    ret = 0;

cleanup:
    mbedtls_mpi_free(&wide);
    mbedtls_mpi_free(&order_minus_1);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_pubkey(const uint8_t seckey[P2MR_P521_SECKEY_SIZE],
                     uint8_t pubkey[P2MR_P521_PUBKEY_SIZE]) {
    int ret = P2MR_ERR_MATH;
    int y_is_odd;
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
#ifdef P2MR_P521_DIAG
    static int diag_done;
    if (!diag_done) {
        diag_done = 1;
        p2mr_p521_diag();
    }
#endif

    CHECK(p2mr_p521_group_load(&grp));
    CHECK(load_seckey(&grp, seckey, &d));
    CHECK(multiply_base(&grp, &d, pubkey, &y_is_odd));
    ret = 0;

cleanup:
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_keypair(const uint8_t seckey[P2MR_P521_SECKEY_SIZE],
                      uint8_t keypair[P2MR_P521_KEYPAIR_SIZE]) {
    int ret = P2MR_ERR_MATH;
    int y_is_odd;
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);

    CHECK(p2mr_p521_group_load(&grp));
    CHECK(load_seckey(&grp, seckey, &d));
    CHECK(multiply_base(&grp, &d, keypair + FIELD, &y_is_odd));
    /* Signing uses the secret key whose point has an even Y */
    if (y_is_odd) {
        CHECK(mbedtls_mpi_sub_mpi(&d, &grp.N, &d));
    }
    CHECK(mbedtls_mpi_write_binary(&d, keypair, FIELD));
    ret = 0;

cleanup:
    if (ret != 0) {
        mbedtls_platform_zeroize(keypair, P2MR_P521_KEYPAIR_SIZE);
    }
    mbedtls_mpi_free(&d); /* mbedtls_mpi_free() wipes the number first */
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_sign_keypair(const uint8_t keypair[P2MR_P521_KEYPAIR_SIZE], const uint8_t *msg,
                           size_t msg_len, const uint8_t aux[32],
                           uint8_t sig[P2MR_P521_SIG_SIZE]) {
    int ret = P2MR_ERR_MATH;
    int y_is_odd;
    const uint8_t *pubkey = keypair + FIELD;
    uint8_t t[HASH], wide[2 * HASH];
    mbedtls_sha512_context ctx;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point P;
    mbedtls_mpi d, k, e, s;
    sign_job_t prep = {.decode = {.pubkey = pubkey, .point = &P}};
    side_job_t prep_job = {0};
#ifdef P2MR_P521_PROFILE
    uint32_t at[5];
    STAMP(at[0]);
#endif
    mbedtls_sha512_init(&ctx);
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&P);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&s);

    CHECK(p2mr_p521_group_load(&grp));
    /* The secret key as p2mr_p521_keypair() wrote it: whose point has an even Y */
    CHECK(load_seckey(&grp, keypair, &d));
    /* Verification at the end needs the public key's point and its multiples, which don't
     * depend on the nonce: compute them on core 0 in the meantime */
    side_job_start(&prep_job, decode_and_precompute, &prep);

    CHECK(tagged_start(&ctx, "P521Schnorr/aux"));
    CHECK(mbedtls_sha512_update(&ctx, keypair, FIELD));
    CHECK(mbedtls_sha512_update(&ctx, aux, 32));
    CHECK(mbedtls_sha512_finish(&ctx, t));

    /* The nonce is 1024 bits of hash output reduced modulo the 521-bit order. A single
     * 512-bit hash would leave its top 9 bits zero, and a bias like that is enough to
     * recover the key from a few dozen signatures (CVE-2024-31497). */
    for (uint8_t i = 0; i < 2; i++) {
        mbedtls_sha512_free(&ctx);
        CHECK(tagged_start(&ctx, "P521Schnorr/nonce"));
        CHECK(mbedtls_sha512_update(&ctx, &i, 1));
        CHECK(mbedtls_sha512_update(&ctx, t, HASH));
        CHECK(mbedtls_sha512_update(&ctx, pubkey, FIELD));
        CHECK(mbedtls_sha512_update(&ctx, msg, msg_len));
        CHECK(mbedtls_sha512_finish(&ctx, wide + i * HASH));
    }
    CHECK(mbedtls_mpi_read_binary(&k, wide, sizeof(wide)));
    CHECK(mbedtls_mpi_mod_mpi(&k, &k, &grp.N));
    if (mbedtls_mpi_cmp_int(&k, 0) == 0) {
        goto cleanup;
    }
#ifdef P2MR_P521_PROFILE
    STAMP(at[1]);
#endif

    CHECK(multiply_base(&grp, &k, sig, &y_is_odd));
    if (y_is_odd) {
        CHECK(mbedtls_mpi_sub_mpi(&k, &grp.N, &k));
    }
#ifdef P2MR_P521_PROFILE
    STAMP(at[2]);
#endif

    /* s = k + e * d mod n */
    CHECK(challenge(sig, pubkey, msg, msg_len, &e));
    CHECK(mbedtls_mpi_mul_mpi(&s, &e, &d));
    CHECK(mbedtls_mpi_add_mpi(&s, &s, &k));
    CHECK(mbedtls_mpi_mod_mpi(&s, &s, &grp.N));
    CHECK(mbedtls_mpi_write_binary(&s, sig + FIELD, FIELD));
#ifdef P2MR_P521_PROFILE
    STAMP(at[3]);
#endif

    /* Verification, which also checks that the keypair's two halves belong together. A
     * public key that doesn't decode fails it. */
    ret = side_job_finish(&prep_job, 1) == 0 ? verify(pubkey, &P, prep.pre, msg, msg_len, sig)
                                             : P2MR_ERR_INVALID_SIGNATURE;
#ifdef P2MR_P521_PROFILE
    STAMP(at[4]);
    print_profile("sign: nonce, R, s, verify", at, 5, prep_job.cycles);
#endif

cleanup:
    side_job_finish(&prep_job, 0);
    p2mr_p521_pre_free(prep.pre);
    if (ret != 0) {
        mbedtls_platform_zeroize(sig, P2MR_P521_SIG_SIZE);
    }
    mbedtls_platform_zeroize(t, sizeof(t));
    mbedtls_platform_zeroize(wide, sizeof(wide));
    mbedtls_sha512_free(&ctx);
    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&k);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_sign(const uint8_t seckey[P2MR_P521_SECKEY_SIZE], const uint8_t *msg,
                   size_t msg_len, const uint8_t aux[32], uint8_t sig[P2MR_P521_SIG_SIZE]) {
    uint8_t keypair[P2MR_P521_KEYPAIR_SIZE];
    int ret = p2mr_p521_keypair(seckey, keypair);
    if (ret == 0) {
        ret = p2mr_p521_sign_keypair(keypair, msg, msg_len, aux, sig);
    } else {
        mbedtls_platform_zeroize(sig, P2MR_P521_SIG_SIZE);
    }
    mbedtls_platform_zeroize(keypair, sizeof(keypair));
    return ret;
}

int p2mr_p521_verify(const uint8_t pubkey[P2MR_P521_PUBKEY_SIZE], const uint8_t *msg,
                     size_t msg_len, const uint8_t sig[P2MR_P521_SIG_SIZE]) {
    return verify(pubkey, NULL, NULL, msg, msg_len, sig);
}
