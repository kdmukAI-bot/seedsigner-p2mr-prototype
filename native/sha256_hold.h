#pragma once

/*
 * The ESP32 has one SHA unit, behind a lock. Taking the lock for every hash would cost a
 * large part of what the unit saves, so whoever calls into slh_dsa/ takes it first, and
 * holds it from start to finish. slh_dsa/ hashes without checking that the unit is held.
 *
 * Code that runs while the unit is held must not use SHA through mbedTLS, or take the
 * unit again: it would wait forever for the lock. Where slh_dsa/ hashes in software
 * (P2MR_HARDWARE_SHA256 not defined), these do nothing.
 */
#ifdef P2MR_HARDWARE_SHA256
#include <stdint.h>

void p2mr_sha256_hold(void);
void p2mr_sha256_release(void);

/*
 * `count` WOTS+ chains of n = 16 bytes on the SHA unit, for consecutive chain addresses
 * from the one in the addresses given: each chain's secret value (PRF of sk_seed), then
 * `steps` steps from hash address 0. `state` is the state after the 64 bytes of PK.seed
 * and zeros; prf_adrs and hash_adrs are the compressed 22-byte addresses for the secret
 * value and for the steps, with hash address 0. Writes count * 16 bytes to `out`.
 */
void p2mr_sha256_wots_chains(const uint32_t state[8], const uint8_t prf_adrs[22],
                             const uint8_t hash_adrs[22], const uint8_t sk_seed[16],
                             uint32_t count, uint32_t steps, uint8_t *out);

/* Two FORS leaves, tree indices `index` and `index + 1`: each one's secret value (PRF of
 * sk_seed) and its hash (F). prf_adrs and tree_adrs are the compressed addresses of the
 * PRF and of F for the first leaf. Writes 16 bytes to each of out_a and out_b. */
void p2mr_sha256_fors_leaves(const uint32_t state[8], const uint8_t prf_adrs[22],
                             const uint8_t tree_adrs[22], const uint8_t sk_seed[16],
                             uint32_t index, uint8_t *out_a, uint8_t *out_b);

/* SHA-256 of the 64 bytes that `state` covers, the 22-byte address, and in_len (16 or 32)
 * bytes of input, truncated to 16 bytes */
void p2mr_sha256_tweak16(const uint32_t state[8], const uint8_t adrs[22], const uint8_t *in,
                         uint32_t in_len, uint8_t *out);

/* The same for a longer input of any length, such as a WOTS+ public key's chain ends */
void p2mr_sha256_tl_long(const uint32_t state[8], const uint8_t adrs[22], const uint8_t *in,
                         uint32_t in_len, uint8_t *out);
#else
static inline void p2mr_sha256_hold(void) {}
static inline void p2mr_sha256_release(void) {}
#endif
