/*
 * SHRINCS hashes in the ESP32-P4's PIE, four at a time, for the second core while the
 * first holds the SHA unit (see sha256_pie.c). For n = 16 and lg_w = 4 only.
 *
 * Addresses are slhdsa-c's compressed 22-byte addresses (adrsc_22()). The functions take
 * the layer, tree, and key pair from the address given and set the rest themselves.
 */
#ifndef P2MR_SHA256_PIE_H
#define P2MR_SHA256_PIE_H

#include <stdint.h>

#define P2MR_PIE_WOTS_LEN 35 /* chains in a WOTS+ key: 32 message digits, 3 checksum */

/* Takes the one context there is (one signature at a time), with PK.seed's saved state
 * (sha2_256_t.s, big-endian words) and SK.seed. Call p2mr_pie_finish() when done. */
void p2mr_pie_start(const uint32_t pk_seed_state[8], const uint8_t sk_seed[16]);

/* Clears what the context and the PIE's registers hold. The calling task must have run
 * the PIE (only it can clear its registers). */
void p2mr_pie_finish(void);

/* The WOTS+ public keys (the XMSS leaves) of key pairs kp[0..3] of the tree that `adrs`
 * names */
void p2mr_pie_wots_leaves(const uint8_t adrs[22], const uint32_t kp[4], uint8_t *leaf[4]);

/* The SHRINCS draft's stateful WOTS+C public keys (the leaves of its stateful tree) at
 * four positions: height[l] and index[l] for each lane, and the PRF's key pair field
 * (the tree's shape and depth in its top half), as the draft's compressed address takes
 * them. Each leaf[l] gets 16 bytes. */
void p2mr_pie_wc_leaves(const uint8_t height[4], const uint32_t index[4], uint32_t prf_kp,
                        uint8_t *leaf[4]);

/* slhi_fors_node(): the root of the FORS subtree of height z (at most 12) with index idx,
 * of the FORS key pair that `adrs` names */
void p2mr_pie_fors_node(const uint8_t adrs[22], uint32_t idx, uint32_t z, uint8_t root[16]);

#endif
