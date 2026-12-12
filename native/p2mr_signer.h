/*
 * Signing for Pay-to-Merkle-Root (P2MR) outputs on SHRINCSnet: stateless SHRINCS
 * signatures, and BIP-340 style Schnorr signatures over P-521.
 *
 * PROTOTYPE for a test network. Do not use these keys or this code for anything of value.
 *
 * Plain C with no MicroPython, ESP-IDF, or Python types, so that one implementation backs
 * the desktop shared library (p2mr/native.py, through ctypes) and the MicroPython module
 * (mpy/modp2mr_signer.c).
 *
 * SHRINCS signing is stateless only. A stateful signature needs a counter that is never
 * reused, and the SHRINCS draft requires a signer that restores its key from a static
 * backup to use only the stateless path ("On Managing State"). This prototype restores
 * its keys from the seed phrase every session.
 */
#ifndef P2MR_SIGNER_H
#define P2MR_SIGNER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define P2MR_SHRINCS_SEED_SIZE 48
#define P2MR_SHRINCS_SECKEY_SIZE 82
#define P2MR_SHRINCS_PUBKEY_SIZE 48
#define P2MR_SHRINCS_SIG_SIZE 5777
/* The 512 leaves of the top one of the five stateless trees, 16 bytes each */
#define P2MR_SHRINCS_TOP_LEAVES_SIZE 8192

#define P2MR_P521_SECKEY_SIZE 66
#define P2MR_P521_PUBKEY_SIZE 66
#define P2MR_P521_SIG_SIZE 132
/* The secret key that signing uses, then the public key */
#define P2MR_P521_KEYPAIR_SIZE 132

/* Every function returns 0 on success, or one of these. */
#define P2MR_ERR_ARGUMENT (-1)
#define P2MR_ERR_MEMORY (-2)
#define P2MR_ERR_MATH (-3)
#define P2MR_ERR_INVALID_SIGNATURE (-4)

/* Progress of a SHRINCS signature, from 10 to 1000: called once for each percent. */
typedef void (*p2mr_progress_cb)(uint16_t permille, void *userdata);

/*
 * The draft's shrincs_keygen() for an unbalanced stateful tree of the given depth. The
 * secret key has the draft's 82-byte layout: sk_seed, sk_prf, pk_seed, sl_root, the shape
 * and depth bytes, and sf_root.
 *
 * The SHRINCS BIP forbids depth 0, so the prototype uses depth 1, the smallest stateful
 * tree, and never signs with it. Other depths are here so that the tests can reproduce
 * the draft's published key generation vectors.
 *
 * `top_leaves` is NULL, or gets P2MR_SHRINCS_TOP_LEAVES_SIZE bytes that make signing with
 * this key faster. Every signature needs these same leaves. They are not secret.
 */
int p2mr_shrincs_keygen(const uint8_t seed[P2MR_SHRINCS_SEED_SIZE], uint8_t depth,
                        uint8_t seckey[P2MR_SHRINCS_SECKEY_SIZE],
                        uint8_t pubkey[P2MR_SHRINCS_PUBKEY_SIZE], uint8_t *top_leaves);

/*
 * The draft's shrincs_sign() with no state counter. `ctx` is the context string, of up to
 * 255 bytes: empty in the PQC leaf version of P2MR, "bitcoin/tapscript" for HashCover's
 * OP_CHECKSHRINCS. `opt_rand` is 16 random bytes, or NULL for a deterministic signature.
 * `top_leaves` is what key generation gave for this key, or NULL to compute those leaves
 * again. The signature is the same either way. It is verified before this returns, and
 * wiped if that fails, as it does with the wrong leaves.
 */
int p2mr_shrincs_sign(const uint8_t seckey[P2MR_SHRINCS_SECKEY_SIZE], const uint8_t *msg,
                      size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *opt_rand, const uint8_t *top_leaves,
                      p2mr_progress_cb progress, void *userdata,
                      uint8_t sig[P2MR_SHRINCS_SIG_SIZE]);

/* Verifies stateless signatures only. A stateful signature is always invalid here. */
int p2mr_shrincs_verify(const uint8_t pubkey[P2MR_SHRINCS_PUBKEY_SIZE],
                        const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                        size_t ctx_len, const uint8_t *sig, size_t sig_len);

/*
 * The secret key for 128 bytes of uniform key material: that integer modulo n - 1, plus
 * 1. The material is far wider than the 521-bit order, so the bias is negligible.
 */
int p2mr_p521_seckey(const uint8_t material[128], uint8_t seckey[P2MR_P521_SECKEY_SIZE]);

/* The x-only public key: the X coordinate, 66 bytes, big-endian. */
int p2mr_p521_pubkey(const uint8_t seckey[P2MR_P521_SECKEY_SIZE],
                     uint8_t pubkey[P2MR_P521_PUBKEY_SIZE]);

/*
 * BIP-340 carried over to P-521, as the node's doc/p2mr-pqc.md defines it. `aux` is 32
 * random bytes, or zeros for a deterministic signature. The signature is verified before
 * this returns, and wiped if that fails.
 */
int p2mr_p521_sign(const uint8_t seckey[P2MR_P521_SECKEY_SIZE], const uint8_t *msg,
                   size_t msg_len, const uint8_t aux[32], uint8_t sig[P2MR_P521_SIG_SIZE]);

/*
 * What signing needs from a secret key: the secret key whose point has an even Y (the
 * key itself, or the order minus the key), then the x-only public key. It holds the
 * secret key, so it is as secret. Signing with it saves the multiplication that gives the
 * public key: p2mr_p521_sign_keypair() makes the same signature as p2mr_p521_sign(), in
 * less time.
 */
int p2mr_p521_keypair(const uint8_t seckey[P2MR_P521_SECKEY_SIZE],
                      uint8_t keypair[P2MR_P521_KEYPAIR_SIZE]);

/* p2mr_p521_sign() with a keypair. A keypair whose halves don't match fails verification,
 * so it signs nothing. */
int p2mr_p521_sign_keypair(const uint8_t keypair[P2MR_P521_KEYPAIR_SIZE], const uint8_t *msg,
                           size_t msg_len, const uint8_t aux[32],
                           uint8_t sig[P2MR_P521_SIG_SIZE]);

int p2mr_p521_verify(const uint8_t pubkey[P2MR_P521_PUBKEY_SIZE], const uint8_t *msg,
                     size_t msg_len, const uint8_t sig[P2MR_P521_SIG_SIZE]);

/*
 * Random bytes that mbedTLS uses to blind its point arithmetic. Each platform supplies
 * this: desktop/rng.c, or esp_rng.c on the ESP32. Returns 0 on success.
 */
int p2mr_platform_random(void *ctx, unsigned char *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif
