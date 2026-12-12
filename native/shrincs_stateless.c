/*
 * The stateless half of SHRINCS (draft BIP, SHRINCS/shrincs-bip at commit f6ec72bce483).
 *
 * The draft's stateless path is FIPS 205 SLH-DSA with its own parameter set, so signing
 * is slhdsa-c (slh_dsa/) plus a thin wrapper. The one piece slhdsa-c does not have is
 * sf_root, the root of the stateful tree: it is part of every public key, and stateless
 * signatures commit to it, even for a key that never signs statefully.
 */
#include "p2mr_signer.h"
#include "sha256_hold.h"

#include <mbedtls/platform_util.h>
#include <stdlib.h>
#include <string.h>

#include "slh_dsa/sha2_api.h"
#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"

#define N 16

/* The stateful tree's fixed root height, and its one-time signature parameters */
#define FXMSS_HEIGHT 255
#define WOTS_C_CHAINS 32
#define WOTS_C_STEPS 15

/* Address types of the stateful tree */
#define SF_WOTS_C_HASH 16
#define SF_WOTS_C_PK 17
#define SF_FXMSS_TREE 18
#define SF_WOTS_C_PRF 21

/* The first byte of a stateless signature, where a stateful one has its leaf height */
#define STATELESS_INDICATOR 0xff

/* Offsets in the 82-byte secret key */
#define SK_SEED 0
#define SK_PK_SEED 32
#define SK_SL_ROOT 48
#define SK_STRUCTURE 64
#define SK_SF_ROOT 66

static void get_params(slh_param_t *prm) {
    memcpy(prm, &slh_dsa_sha2_128s, sizeof(*prm));
    prm->alg_id = "SHRINCS-stateless";
    prm->h = 45;
    prm->d = 5;
    prm->hp = 9;
    prm->a = 13;
    prm->k = 10;
    prm->lg_w = 4;
    prm->m = 24; /* ceil(130 / 8) + ceil(36 / 8) + ceil(9 / 8) */
}

/*
 * Every tweaked hash of the stateful tree: SHA-256 of pk_seed, 48 zero bytes, a 22-byte
 * address, and the input, truncated to 16 bytes. `pk_state` has already absorbed the
 * first 64 bytes, which are the same in every call.
 */
static void tweaked_hash(const sha2_256_t *pk_state, uint8_t height, uint8_t index,
                         uint8_t type, uint8_t depth, uint32_t chain, uint32_t step,
                         const uint8_t *in, size_t in_len, uint8_t out[N]) {
    uint8_t adrs[22] = {0};
    adrs[0] = height;
    /* The low byte of a 64-bit index: unbalanced trees use only 0 and 1 */
    adrs[8] = index;
    adrs[9] = type;
    adrs[11] = depth; /* adrs[10] is the shape, 0 for an unbalanced tree */
    adrs[16] = (uint8_t)(chain >> 8);
    adrs[17] = (uint8_t)chain;
    adrs[21] = (uint8_t)step;

    sha2_256_t sha;
    uint8_t digest[32];
    sha2_256_copy(&sha, pk_state);
    sha2_256_update(&sha, adrs, sizeof(adrs));
    sha2_256_update(&sha, in, in_len);
    sha2_256_final(&sha, digest);
    memcpy(out, digest, N);
    mbedtls_platform_zeroize(&sha, sizeof(sha));
    mbedtls_platform_zeroize(digest, sizeof(digest));
}

/* wots_c_pubkey_gen(): the one-time public key at a leaf of the stateful tree */
static void wots_c_pubkey(const sha2_256_t *pk_state, const uint8_t sk_seed[N],
                          uint8_t height, uint8_t index, uint8_t depth, uint8_t out[N]) {
    uint8_t tips[WOTS_C_CHAINS * N];
    for (uint32_t chain = 0; chain < WOTS_C_CHAINS; chain++) {
        uint8_t *node = tips + chain * N;
        tweaked_hash(pk_state, height, index, SF_WOTS_C_PRF, depth, chain, 0, sk_seed, N, node);
        for (uint32_t step = 0; step < WOTS_C_STEPS; step++) {
            tweaked_hash(pk_state, height, index, SF_WOTS_C_HASH, 0, chain, step, node, N, node);
        }
    }
    tweaked_hash(pk_state, height, index, SF_WOTS_C_PK, 0, 0, 0, tips, sizeof(tips), out);
}

/*
 * fxmss_node() at the root of an unbalanced tree. That tree is a spine of left children
 * with one leaf hanging off the right of each level, so it folds up from the bottom.
 */
static void unbalanced_root(const uint8_t sk_seed[N], const uint8_t pk_seed[N],
                            uint8_t depth, uint8_t root[N]) {
    const uint8_t zeros[48] = {0};
    sha2_256_t pk_state;
    sha2_256_init(&pk_state);
    sha2_256_update(&pk_state, pk_seed, N);
    sha2_256_update(&pk_state, zeros, sizeof(zeros));

    uint8_t children[2 * N];
    wots_c_pubkey(&pk_state, sk_seed, FXMSS_HEIGHT - depth, 0, depth, children);
    for (int level = depth; level > 0; level--) {
        wots_c_pubkey(&pk_state, sk_seed, FXMSS_HEIGHT - level, 1, depth, children + N);
        tweaked_hash(&pk_state, FXMSS_HEIGHT - (level - 1), 0, SF_FXMSS_TREE, 0, 0, 0,
                     children, sizeof(children), children);
    }
    memcpy(root, children, N);
}

int p2mr_shrincs_keygen(const uint8_t seed[P2MR_SHRINCS_SEED_SIZE], uint8_t depth,
                        uint8_t seckey[P2MR_SHRINCS_SECKEY_SIZE],
                        uint8_t pubkey[P2MR_SHRINCS_PUBKEY_SIZE], uint8_t *top_leaves) {
    slh_param_t prm;
    uint8_t slh_pk[2 * N];
    get_params(&prm);

    /* Fills the first 64 bytes: sk_seed, sk_prf, pk_seed, sl_root */
    p2mr_sha256_hold();
    const int code = slh_keygen_internal(seckey, slh_pk, seed, seed + N, seed + 2 * N, &prm, top_leaves);
    if (code == 0) {
        unbalanced_root(seed, seed + 2 * N, depth, seckey + SK_SF_ROOT);
    }
    p2mr_sha256_release();
    if (code != 0) {
        return P2MR_ERR_MATH;
    }
    seckey[SK_STRUCTURE] = 0;
    seckey[SK_STRUCTURE + 1] = depth;

    memcpy(pubkey, seckey + SK_PK_SEED, 2 * N);
    memcpy(pubkey + 2 * N, seckey + SK_SF_ROOT, N);
    return 0;
}

typedef struct {
    p2mr_progress_cb callback;
    void *userdata;
} caller_progress_t;

/*
 * The caller may do anything in its callback, hashing included, so let go of the SHA
 * unit.
 */
static void on_progress(uint16_t permille, void *userdata) {
    const caller_progress_t *caller = userdata;
    p2mr_sha256_release();
    caller->callback(permille, caller->userdata);
    p2mr_sha256_hold();
}

int p2mr_shrincs_sign(const uint8_t seckey[P2MR_SHRINCS_SECKEY_SIZE], const uint8_t *msg,
                      size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *opt_rand, const uint8_t *top_leaves,
                      p2mr_progress_cb progress, void *userdata,
                      uint8_t sig[P2MR_SHRINCS_SIG_SIZE]) {
    if (ctx_len > 255 || (ctx == NULL && ctx_len != 0)) {
        return P2MR_ERR_ARGUMENT;
    }
    /* The stateless signature covers sf_root, which binds it to the whole public key */
    uint8_t *bound = malloc(N + msg_len);
    if (bound == NULL) {
        return P2MR_ERR_MEMORY;
    }
    memcpy(bound, seckey + SK_SF_ROOT, N);
    memcpy(bound + N, msg, msg_len);

    slh_param_t prm;
    get_params(&prm);
    sig[0] = STATELESS_INDICATOR;
    caller_progress_t caller = {progress, userdata};
    p2mr_sha256_hold();
    size_t written = slh_sign(sig + 1, bound, N + msg_len, ctx, ctx_len, seckey, opt_rand, &prm,
                              progress ? on_progress : NULL, &caller, top_leaves);
    p2mr_sha256_release();
    free(bound);

    /* A faulty hash-based signature can leak enough of the key to forge others, so
     * nothing leaves here unverified */
    uint8_t pubkey[P2MR_SHRINCS_PUBKEY_SIZE];
    memcpy(pubkey, seckey + SK_PK_SEED, 2 * N);
    memcpy(pubkey + 2 * N, seckey + SK_SF_ROOT, N);
    if (written != P2MR_SHRINCS_SIG_SIZE - 1 ||
        p2mr_shrincs_verify(pubkey, msg, msg_len, ctx, ctx_len, sig, P2MR_SHRINCS_SIG_SIZE) != 0) {
        mbedtls_platform_zeroize(sig, P2MR_SHRINCS_SIG_SIZE);
        return P2MR_ERR_INVALID_SIGNATURE;
    }
    return 0;
}

int p2mr_shrincs_verify(const uint8_t pubkey[P2MR_SHRINCS_PUBKEY_SIZE],
                        const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                        size_t ctx_len, const uint8_t *sig, size_t sig_len) {
    if (sig_len != P2MR_SHRINCS_SIG_SIZE || sig[0] != STATELESS_INDICATOR || ctx_len > 255) {
        return P2MR_ERR_INVALID_SIGNATURE;
    }
    uint8_t *bound = malloc(N + msg_len);
    if (bound == NULL) {
        return P2MR_ERR_MEMORY;
    }
    memcpy(bound, pubkey + 2 * N, N);
    if (msg_len > 0) {
        memcpy(bound + N, msg, msg_len);
    }
    slh_param_t prm;
    get_params(&prm);
    p2mr_sha256_hold();
    int valid = slh_verify(bound, N + msg_len, sig + 1, sig_len - 1, ctx, ctx_len, pubkey, &prm);
    p2mr_sha256_release();
    free(bound);
    return valid ? 0 : P2MR_ERR_INVALID_SIGNATURE;
}
