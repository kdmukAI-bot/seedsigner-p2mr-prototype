/*
 * BIP-340 Schnorr signatures carried over to P-521 (secp521r1), as SHRINCSnet's node
 * defines them in doc/p2mr-pqc.md. No standard defines this scheme.
 *
 * The curve and big-number arithmetic is mbedTLS, which ESP-IDF already ships.
 */
#include "p2mr_signer.h"

#include <mbedtls/bignum.h>
#include <mbedtls/ecp.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha512.h>
#include <string.h>

#define FIELD 66
#define HASH 64

/* Jumps to `cleanup` on an mbedTLS error, as MBEDTLS_MPI_CHK does */
#define CHECK(call)        \
    do {                   \
        if ((call) != 0) { \
            goto cleanup;  \
        }                  \
    } while (0)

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

int p2mr_p521_seckey(const uint8_t material[128], uint8_t seckey[P2MR_P521_SECKEY_SIZE]) {
    int ret = P2MR_ERR_MATH;
    mbedtls_ecp_group grp;
    mbedtls_mpi wide, order_minus_1;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&wide);
    mbedtls_mpi_init(&order_minus_1);

    CHECK(mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1));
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

    CHECK(mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1));
    CHECK(load_seckey(&grp, seckey, &d));
    CHECK(multiply_base(&grp, &d, pubkey, &y_is_odd));
    ret = 0;

cleanup:
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_sign(const uint8_t seckey[P2MR_P521_SECKEY_SIZE], const uint8_t *msg,
                   size_t msg_len, const uint8_t aux[32], uint8_t sig[P2MR_P521_SIG_SIZE]) {
    int ret = P2MR_ERR_MATH;
    int y_is_odd;
    uint8_t pubkey[FIELD], d_bytes[FIELD], t[HASH], wide[2 * HASH];
    mbedtls_sha512_context ctx;
    mbedtls_ecp_group grp;
    mbedtls_mpi d, k, e, s;
    mbedtls_sha512_init(&ctx);
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&s);

    CHECK(mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1));
    CHECK(load_seckey(&grp, seckey, &d));
    CHECK(multiply_base(&grp, &d, pubkey, &y_is_odd));
    if (y_is_odd) {
        CHECK(mbedtls_mpi_sub_mpi(&d, &grp.N, &d));
    }
    CHECK(mbedtls_mpi_write_binary(&d, d_bytes, FIELD));

    CHECK(tagged_start(&ctx, "P521Schnorr/aux"));
    CHECK(mbedtls_sha512_update(&ctx, d_bytes, FIELD));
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

    CHECK(multiply_base(&grp, &k, sig, &y_is_odd));
    if (y_is_odd) {
        CHECK(mbedtls_mpi_sub_mpi(&k, &grp.N, &k));
    }

    /* s = k + e * d mod n */
    CHECK(challenge(sig, pubkey, msg, msg_len, &e));
    CHECK(mbedtls_mpi_mul_mpi(&s, &e, &d));
    CHECK(mbedtls_mpi_add_mpi(&s, &s, &k));
    CHECK(mbedtls_mpi_mod_mpi(&s, &s, &grp.N));
    CHECK(mbedtls_mpi_write_binary(&s, sig + FIELD, FIELD));

    ret = p2mr_p521_verify(pubkey, msg, msg_len, sig);

cleanup:
    if (ret != 0) {
        mbedtls_platform_zeroize(sig, P2MR_P521_SIG_SIZE);
    }
    mbedtls_platform_zeroize(d_bytes, sizeof(d_bytes));
    mbedtls_platform_zeroize(t, sizeof(t));
    mbedtls_platform_zeroize(wide, sizeof(wide));
    mbedtls_sha512_free(&ctx);
    mbedtls_mpi_free(&d); /* mbedtls_mpi_free() wipes the number first */
    mbedtls_mpi_free(&k);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

int p2mr_p521_verify(const uint8_t pubkey[P2MR_P521_PUBKEY_SIZE], const uint8_t *msg,
                     size_t msg_len, const uint8_t sig[P2MR_P521_SIG_SIZE]) {
    int ret = P2MR_ERR_INVALID_SIGNATURE;
    uint8_t encoded[1 + 2 * FIELD];
    size_t len = 0;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point P, R;
    mbedtls_mpi r, s, e, x;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&P);
    mbedtls_ecp_point_init(&R);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&e);
    mbedtls_mpi_init(&x);

    CHECK(mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1));
    CHECK(mbedtls_mpi_read_binary(&x, pubkey, FIELD));
    CHECK(mbedtls_mpi_read_binary(&r, sig, FIELD));
    CHECK(mbedtls_mpi_read_binary(&s, sig + FIELD, FIELD));
    if (mbedtls_mpi_cmp_mpi(&x, &grp.P) >= 0 || mbedtls_mpi_cmp_mpi(&r, &grp.P) >= 0 ||
        mbedtls_mpi_cmp_mpi(&s, &grp.N) >= 0) {
        goto cleanup;
    }

    /* The public key is the point with this X and an even Y, which is what a compressed
     * encoding with prefix 2 means */
    encoded[0] = 0x02;
    memcpy(encoded + 1, pubkey, FIELD);
    CHECK(mbedtls_ecp_point_read_binary(&grp, &P, encoded, 1 + FIELD));
    CHECK(mbedtls_ecp_check_pubkey(&grp, &P));

    /* R = s * G - e * P */
    CHECK(challenge(sig, pubkey, msg, msg_len, &e));
    CHECK(mbedtls_mpi_sub_mpi(&e, &grp.N, &e));
    CHECK(mbedtls_ecp_muladd(&grp, &R, &s, &grp.G, &e, &P));
    if (mbedtls_ecp_is_zero(&R)) {
        goto cleanup;
    }
    CHECK(mbedtls_ecp_point_write_binary(&grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &len, encoded,
                                         sizeof(encoded)));
    if ((encoded[sizeof(encoded) - 1] & 1) == 0 && memcmp(encoded + 1, sig, FIELD) == 0) {
        ret = 0;
    }

cleanup:
    mbedtls_ecp_point_free(&P);
    mbedtls_ecp_point_free(&R);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&e);
    mbedtls_mpi_free(&x);
    mbedtls_ecp_group_free(&grp);
    return ret;
}
