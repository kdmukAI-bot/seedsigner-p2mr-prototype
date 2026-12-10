/*
 * slhdsa-c's sha2_256_compress() on the ESP32-P4's SHA unit. mbedTLS can't do this job:
 * slhdsa-c starts most of its hashes from a saved state, which mbedTLS has no call for.
 *
 * The unit hashes a block in far less time than it takes to move the block there: every
 * register access costs about 30 CPU cycles. So this skips ESP-IDF's driver, and writes only
 * the words of the block that differ from the previous block's. Most of them don't, because
 * a signature is mainly long chains of hashes that change five words at a time. It relies on
 * the unit leaving the block's registers as they are when it hashes, which we have tested,
 * but which Espressif does not document. (Every signature is verified before it is used.)
 *
 * `v` is eight state words and then a 64-byte block, all as big-endian bytes, which is also
 * the byte order of the unit's registers. The state is updated in place.
 */
#include <stdint.h>
#include <stdlib.h>

#include "hal/sha_ll.h"
#include "sha/sha_core.h"
#include "soc/hwcrypto_reg.h"

#include "sha256_hold.h"
#include "slh_dsa/sha2_api.h"

#define STATE_WORDS 8
#define BLOCK_WORDS 16

#define STATE_REGISTERS ((volatile uint32_t *)SHA_H_MEM)
#define BLOCK_REGISTERS ((volatile uint32_t *)SHA_M_MEM)

/* What the block's registers hold. Belongs to whoever holds the unit. */
static uint32_t s_block[BLOCK_WORDS];

static void clear_block(void) {
    for (int i = 0; i < BLOCK_WORDS; i++) {
        BLOCK_REGISTERS[i] = 0;
        s_block[i] = 0;
    }
}

void p2mr_sha256_hold(void) {
    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_256);
    /* Others may have used the unit since, and taking it resets it */
    clear_block();
}

void p2mr_sha256_release(void) {
    /* The last block may have had a secret in it */
    clear_block();
    esp_sha_release_hardware();
}

void sha2_256_compress(void *v) {
    uint32_t *state = v;
    const uint32_t *block = state + STATE_WORDS;

#pragma GCC unroll 8
    for (int i = 0; i < STATE_WORDS; i++) {
        STATE_REGISTERS[i] = state[i];
    }
#pragma GCC unroll 16
    for (int i = 0; i < BLOCK_WORDS; i++) {
        const uint32_t word = block[i];
        if (word != s_block[i]) {
            BLOCK_REGISTERS[i] = word;
            s_block[i] = word;
        }
    }
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) {
    }

    uint32_t any = 0;
#pragma GCC unroll 8
    for (int i = 0; i < STATE_WORDS; i++) {
        any |= state[i] = STATE_REGISTERS[i];
    }
    /* ESP-IDF's driver has this check too: all zeros means that the unit didn't run,
     * probably because someone is tampering with the chip */
    if (any == 0) {
        abort();
    }
}
