/*
 * slhdsa-c's sha2_256_compress() on the ESP32-P4's SHA unit. mbedTLS can't do this job:
 * slhdsa-c starts most of its hashes from a saved state, which mbedTLS has no call for.
 *
 * The unit hashes a block in far less time than it takes to move the block there: every
 * register access costs about 30 CPU cycles. So this skips ESP-IDF's driver, and writes
 * only the words of the block that differ from the previous block's. Most of them don't,
 * because a signature is mainly long chains of hashes that change five words at a time.
 * It relies on the unit leaving the block's registers as they are when it hashes, which
 * we have tested, but which Espressif does not document. (Every signature is verified
 * before it is used.)
 *
 * Stores to the unit are posted: the CPU goes on while each one takes about 25 cycles on
 * the bus. But a load from RAM waits until every store to the unit before it has
 * finished. So the code below loads what it needs from RAM first and then stores, rather
 * than alternating, which would leave the bus idle while each load waits. For the same
 * reason the registers are reached through base pointers that the compiler can't see
 * through (opaque()): with the fixed addresses written in, GCC builds each register's
 * address on its own and, short of registers in the chain loop, reloads them from the
 * stack.
 *
 * `v` is eight state words and then a 64-byte block, all as big-endian bytes, which is
 * also the byte order of the unit's registers. The state is updated in place.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

/* A register address the compiler can't see through, kept in one register */
static inline volatile uint32_t *opaque(uintptr_t a) {
    __asm__("" : "+r"(a));
    return (volatile uint32_t *)a;
}

/* h: the state registers, m: the block registers */
#define UNIT_REGS                                                                            \
    volatile uint32_t *const h = opaque(SHA_H_MEM);                                          \
    volatile uint32_t *const m = opaque(SHA_M_MEM)

#if defined(SHA_CONTINUE_REG) && defined(SHA_BUSY_REG)
/* The start and busy registers as offsets from the state registers */
#define CONTINUE_WORD ((int)(SHA_CONTINUE_REG - SHA_H_MEM) / 4)
#define BUSY_WORD ((int)(SHA_BUSY_REG - SHA_H_MEM) / 4)
static inline void start(volatile uint32_t *h) { h[CONTINUE_WORD] = 1; }
static inline void wait_idle(volatile uint32_t *h) {
    while (h[BUSY_WORD]) {
    }
}
#else
static inline void start(volatile uint32_t *h) {
    (void)h;
    sha_ll_continue_block(SHA2_256);
}
static inline void wait_idle(volatile uint32_t *h) {
    (void)h;
    while (sha_ll_busy()) {
    }
}
#endif

/* The 8 state words: all loaded, then all stored */
static inline void put_state(volatile uint32_t *h, const uint32_t *state) {
    const uint32_t s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
    const uint32_t s4 = state[4], s5 = state[5], s6 = state[6], s7 = state[7];
    h[0] = s0;
    h[1] = s1;
    h[2] = s2;
    h[3] = s3;
    h[4] = s4;
    h[5] = s5;
    h[6] = s6;
    h[7] = s7;
}

void sha2_256_compress(void *v) {
    UNIT_REGS;
    uint32_t *state = v;
    const uint32_t *block = state + STATE_WORDS;
    uint32_t words[BLOCK_WORDS];
    uint32_t changed = 0;

    /* Compare with what the registers hold before storing anything */
#pragma GCC unroll 16
    for (int i = 0; i < BLOCK_WORDS; i++) {
        words[i] = block[i];
        changed |= (uint32_t)(words[i] != s_block[i]) << i;
    }
    put_state(h, state);
#pragma GCC unroll 16
    for (int i = 0; i < BLOCK_WORDS; i++) {
        if (changed & (1u << i)) {
            m[i] = words[i];
            s_block[i] = words[i];
        }
    }
    start(h);
    wait_idle(h);

    uint32_t any = 0;
#pragma GCC unroll 8
    for (int i = 0; i < STATE_WORDS; i++) {
        any |= state[i] = h[i];
    }
    /* ESP-IDF's driver has this check too: all zeros means that the unit didn't run,
     * probably because someone is tampering with the chip */
    if (any == 0) {
        abort();
    }
}

/*
 * WOTS+ chains straight on the unit. Most of a signature's hashes are steps of these
 * chains, and each step is one block from the same saved state, whose block differs from
 * the previous step's in 5 words. Going through sha2_256_compress() for them costs about
 * twice as much as the register accesses themselves: the general function rebuilds and
 * compares the whole block, and reads back all 8 state words when the chain keeps 4.
 *
 * The unit takes in the block when it starts, so the next block's words can be written
 * while it hashes (tested on the ESP32-P4 over thousands of blocks; Espressif's manual
 * allows writing the next block during hashing). Two chains in turn use that: while the
 * unit hashes a step of one chain, the CPU writes the other chain's next block.
 *
 * The block of each hash is the 22-byte compressed address and a 16-byte value, after the
 * 64 bytes that the saved state covers, so the value starts two bytes into word 5:
 *
 *   words 0..3   the address up to its chain address
 *   word 4       the rest of the chain address, and the top half of the hash address (0)
 *   word 5       the bottom half of the hash address, and the value's first two bytes
 *   words 6..8   the value
 *   word 9       the value's last two bytes, and the padding byte 0x80
 *   words 10..15 zeros, then the length: 102 bytes
 */

#ifdef P2MR_PROFILE
#include "esp_cpu.h"
uint32_t p2mr_prof[3];
#endif

#define LENGTH_WORD 0x30030000u /* 816 bits, as the register holds it */

/* Stores a block word (the copy in s_block is RAM, which a store doesn't hold up) */
#define PUT(i, v)                       \
    do {                                \
        const uint32_t v_ = (v);        \
        m[i] = v_;                      \
        s_block[i] = v_;                \
    } while (0)

#define PUT_IF_CHANGED(i, v)            \
    do {                                \
        const uint32_t v_ = (v);        \
        if (s_block[i] != v_) {         \
            m[i] = v_;                  \
            s_block[i] = v_;            \
        }                               \
    } while (0)

static inline uint32_t load_word(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

/* Words 5 to 9 for hash address `step` and the value `x` */
static inline void put_value(volatile uint32_t *m, uint32_t step, const uint32_t x[4]) {
    PUT(5, ((step >> 8) & 0xff) | ((step & 0xff) << 8) | (x[0] << 16));
    PUT(6, (x[0] >> 16) | (x[1] << 16));
    PUT(7, (x[1] >> 16) | (x[2] << 16));
    PUT(8, (x[2] >> 16) | (x[3] << 16));
    PUT(9, (x[3] >> 16) | 0x00800000u);
}

/* The 16 bytes that the truncated hash keeps, with the all-zeros check */
static inline void read_value(volatile uint32_t *h, uint32_t x[4]) {
    x[0] = h[0];
    x[1] = h[1];
    x[2] = h[2];
    x[3] = h[3];
    if ((x[0] | x[1] | x[2] | x[3]) == 0) {
        abort();
    }
}

static void put_words(volatile uint32_t *m, const uint32_t w[4]) {
    PUT_IF_CHANGED(0, w[0]);
    PUT_IF_CHANGED(1, w[1]);
    PUT_IF_CHANGED(2, w[2]);
    PUT_IF_CHANGED(3, w[3]);
}

static void chain_one(const uint32_t *state, const uint32_t prf[4], const uint32_t hash[4],
                      uint32_t w4, const uint32_t sk[4], uint32_t steps, uint8_t *out) {
    UNIT_REGS;
    uint32_t x[4];
    put_state(h, state);
    put_words(m, prf);
    PUT_IF_CHANGED(4, w4);
    put_value(m, 0, sk);
    start(h);
    wait_idle(h);
    read_value(h, x);
    if (steps > 0) {
        put_words(m, hash);
    }
    for (uint32_t j = 0; j < steps; j++) {
        put_state(h, state);
        put_value(m, j, x);
        start(h);
        wait_idle(h);
        read_value(h, x);
    }
    memcpy(out, x, 16);
}

/* Chains a and b differ only in word 4. Each block is written while the unit hashes the
 * other chain's. */
static void chain_two(const uint32_t *state, const uint32_t prf[4], const uint32_t hash[4],
                      uint32_t w4a, uint32_t w4b, const uint32_t sk[4], uint32_t steps,
                      uint8_t *out_a, uint8_t *out_b) {
    UNIT_REGS;
    uint32_t a[4], b[4];
    put_state(h, state);
    put_words(m, prf);
    PUT(4, w4a);
    put_value(m, 0, sk);
    start(h);
    PUT(4, w4b); /* b's secret value differs from a's in word 4 alone */
    wait_idle(h);
    read_value(h, a);
    put_state(h, state);
    start(h);
    if (steps == 0) {
        wait_idle(h);
        read_value(h, b);
    } else {
        put_words(m, hash);
        PUT(4, w4a);
        put_value(m, 0, a);
        wait_idle(h);
        read_value(h, b);
        put_state(h, state);
        start(h);
        for (uint32_t j = 0; j < steps; j++) {
            const int more = j + 1 < steps;
            PUT(4, w4b);
            put_value(m, j, b);
            wait_idle(h);
            read_value(h, a);
            put_state(h, state);
            start(h);
            if (more) {
                PUT(4, w4a);
                put_value(m, j + 1, a);
            }
            wait_idle(h);
            read_value(h, b);
            if (more) {
                put_state(h, state);
                start(h);
            }
        }
    }
    memcpy(out_a, a, 16);
    memcpy(out_b, b, 16);
}

void p2mr_sha256_wots_chains(const uint32_t state[8], const uint8_t prf_adrs[22],
                             const uint8_t hash_adrs[22], const uint8_t sk_seed[16],
                             uint32_t count, uint32_t steps, uint8_t *out) {
#ifdef P2MR_PROFILE
    const uint32_t prof_c0 = esp_cpu_get_cycle_count();
#endif
    UNIT_REGS;
    (void)h;
    /* Both addresses have the same chain address (that of the first chain), and hash
     * address 0. Chains beyond the first only change bytes 16 and 17, in word 4. */
    const uint32_t first = ((uint32_t)hash_adrs[14] << 24) | ((uint32_t)hash_adrs[15] << 16) |
                           ((uint32_t)hash_adrs[16] << 8) | hash_adrs[17];
    if (((first + count - 1) >> 16) != (first >> 16)) {
        abort();
    }
    uint32_t prf[4], hash[4], sk[4];
    for (int i = 0; i < 4; i++) {
        prf[i] = load_word(prf_adrs + 4 * i);
        hash[i] = load_word(hash_adrs + 4 * i);
    }
    memcpy(sk, sk_seed, 16);
    const uint32_t w4_top = load_word(hash_adrs + 16) & 0xffff0000u;
#define W4(c) (w4_top | (((c) >> 8) & 0xff) | (((c) & 0xff) << 8))

    PUT_IF_CHANGED(10, 0);
    PUT_IF_CHANGED(11, 0);
    PUT_IF_CHANGED(12, 0);
    PUT_IF_CHANGED(13, 0);
    PUT_IF_CHANGED(14, 0);
    PUT_IF_CHANGED(15, LENGTH_WORD);

    uint32_t c = first;
    uint32_t left = count;
    while (left >= 2) {
        chain_two(state, prf, hash, W4(c), W4(c + 1), sk, steps, out, out + 16);
        out += 32;
        c += 2;
        left -= 2;
    }
    if (left) {
        chain_one(state, prf, hash, W4(c), sk, steps, out);
    }
#undef W4
#ifdef P2MR_PROFILE
    p2mr_prof[2] += esp_cpu_get_cycle_count() - prof_c0;
#endif
}

/*
 * Two FORS leaves, tree indices `index` and `index + 1`: for each, the secret value (PRF
 * of sk_seed) and then its hash (F). Each block is written while the unit hashes the
 * other leaf's, as chain_two() does for two WOTS+ chains. prf_adrs and tree_adrs are the
 * compressed addresses of the PRF and of F for the first leaf (tree height 0). A leaf's
 * tree index takes the address's last 4 bytes: its top half is in word 4 and its bottom
 * half in word 5, where a chain step has its hash address, so put_value() writes it.
 */
void p2mr_sha256_fors_leaves(const uint32_t state[8], const uint8_t prf_adrs[22],
                             const uint8_t tree_adrs[22], const uint8_t sk_seed[16],
                             uint32_t index, uint8_t *out_a, uint8_t *out_b) {
    UNIT_REGS;
    uint32_t prf[4], tree[4], sk[4], a[4], b[4];
    for (int i = 0; i < 4; i++) {
        prf[i] = load_word(prf_adrs + 4 * i);
        tree[i] = load_word(tree_adrs + 4 * i);
    }
    memcpy(sk, sk_seed, 16);
    const uint32_t w4_low = load_word(prf_adrs + 16) & 0xffffu;
#define W4(t) (w4_low | ((((t) >> 24) & 0xff) << 16) | ((((t) >> 16) & 0xff) << 24))
    const uint32_t w4a = W4(index), w4b = W4(index + 1);
#undef W4

    PUT_IF_CHANGED(10, 0);
    PUT_IF_CHANGED(11, 0);
    PUT_IF_CHANGED(12, 0);
    PUT_IF_CHANGED(13, 0);
    PUT_IF_CHANGED(14, 0);
    PUT_IF_CHANGED(15, LENGTH_WORD);

    /* The secret values: the second block differs from the first in words 4 and 5 */
    put_state(h, state);
    put_words(m, prf);
    PUT_IF_CHANGED(4, w4a);
    put_value(m, index, sk);
    start(h);
    if (w4b != w4a) {
        PUT(4, w4b);
    }
    PUT(5, (((index + 1) >> 8) & 0xff) | (((index + 1) & 0xff) << 8) | (sk[0] << 16));
    wait_idle(h);
    read_value(h, a);
    put_state(h, state);
    start(h);
    /* Their hashes */
    put_words(m, tree);
    if (w4b != w4a) {
        PUT(4, w4a);
    }
    put_value(m, index, a);
    wait_idle(h);
    read_value(h, b);
    put_state(h, state);
    start(h);
    if (w4b != w4a) {
        PUT(4, w4b);
    }
    put_value(m, index + 1, b);
    wait_idle(h);
    read_value(h, a);
    put_state(h, state);
    start(h);
    wait_idle(h);
    read_value(h, b);
    memcpy(out_a, a, 16);
    memcpy(out_b, b, 16);
}

/*
 * One tweaked hash that fits in a single block after the saved state: the 22-byte
 * compressed address and 16 or 32 bytes of input, truncated to 16 bytes. These are the
 * FORS hashes, the PRF, and the tree nodes. The block's words are built straight from the
 * address and the input, compared with what the registers hold, and only the words that
 * differ are written; only the 4 state words kept are read back.
 */
#define LENGTH_WORD_32 0xb0030000u /* 944 bits: 64 + 22 + 32 bytes */

void p2mr_sha256_tweak16(const uint32_t state[8], const uint8_t adrs[22], const uint8_t *in,
                         uint32_t in_len, uint8_t *out) {
#ifdef P2MR_PROFILE
    const uint32_t c0 = esp_cpu_get_cycle_count();
#endif
    UNIT_REGS;
    uint32_t x[8], w[BLOCK_WORDS];
    if (in_len != 16 && in_len != 32) {
        abort();
    }
    memcpy(x, in, in_len);
    w[0] = load_word(adrs);
    w[1] = load_word(adrs + 4);
    w[2] = load_word(adrs + 8);
    w[3] = load_word(adrs + 12);
    w[4] = load_word(adrs + 16);
    w[5] = adrs[20] | ((uint32_t)adrs[21] << 8) | (x[0] << 16);
    w[6] = (x[0] >> 16) | (x[1] << 16);
    w[7] = (x[1] >> 16) | (x[2] << 16);
    w[8] = (x[2] >> 16) | (x[3] << 16);
    if (in_len == 16) {
        w[9] = (x[3] >> 16) | 0x00800000u;
        w[10] = 0;
        w[11] = 0;
        w[12] = 0;
        w[13] = 0;
        w[15] = LENGTH_WORD;
    } else {
        w[9] = (x[3] >> 16) | (x[4] << 16);
        w[10] = (x[4] >> 16) | (x[5] << 16);
        w[11] = (x[5] >> 16) | (x[6] << 16);
        w[12] = (x[6] >> 16) | (x[7] << 16);
        w[13] = (x[7] >> 16) | 0x00800000u;
        w[15] = LENGTH_WORD_32;
    }
    w[14] = 0;
    /* Which words differ from what the registers hold, before storing anything */
    uint32_t changed = 0;
#pragma GCC unroll 16
    for (int i = 0; i < BLOCK_WORDS; i++) {
        changed |= (uint32_t)(w[i] != s_block[i]) << i;
    }
    put_state(h, state);
#pragma GCC unroll 16
    for (int i = 0; i < BLOCK_WORDS; i++) {
        if (changed & (1u << i)) {
            m[i] = w[i];
            s_block[i] = w[i];
        }
    }
    start(h);
    wait_idle(h);
    read_value(h, x);
    memcpy(out, x, 16);
#ifdef P2MR_PROFILE
    p2mr_prof[0] += esp_cpu_get_cycle_count() - c0;
    p2mr_prof[1]++;
#endif
}

/*
 * The same tweaked hash with a longer input, as for a WOTS+ public key (the 35 chain
 * ends: 10 blocks) and FORS's roots. sha2_256_compress() writes the 8 state words before
 * each block and reads them all back after it. Here the state stays in the unit from one
 * block to the next, and each block's words are written while the unit hashes the
 * previous block (the unit takes in the block when it starts). Only the last block's 4
 * words that the truncated hash keeps are read back.
 */
void p2mr_sha256_tl_long(const uint32_t state[8], const uint8_t adrs[22], const uint8_t *in,
                         uint32_t in_len, uint8_t *out) {
    UNIT_REGS;
    const uint32_t len = 22 + in_len; /* bytes after the 64 that `state` covers */
    const uint32_t blocks = (len + 9 + 63) / 64;
    const uint64_t bits = (uint64_t)(64 + len) * 8;
    uint32_t blk[BLOCK_WORDS];
    uint8_t *b = (uint8_t *)blk;

    put_state(h, state);
    for (uint32_t k = 0; k < blocks; k++) {
        /* Bytes 64k to 64k + 63 of the address, the input, 0x80, zeros, and the length */
        const uint32_t at = 64 * k;
        memset(blk, 0, sizeof(blk));
        if (at < 22) {
            memcpy(b, adrs, 22);
        }
        const uint32_t lo = at > 22 ? at : 22;
        const uint32_t hi = at + 64 < len ? at + 64 : len;
        if (lo < hi) {
            memcpy(b + (lo - at), in + (lo - 22), hi - lo);
        }
        if (len >= at && len < at + 64) {
            b[len - at] = 0x80;
        }
        if (k + 1 == blocks) {
            for (int i = 0; i < 8; i++) {
                b[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
            }
        }
        /* Eight words at a time into registers, then their stores */
        for (int g = 0; g < BLOCK_WORDS; g += 8) {
            uint32_t v[8];
            memcpy(v, blk + g, sizeof(v));
#pragma GCC unroll 8
            for (int i = 0; i < 8; i++) {
                PUT(g + i, v[i]);
            }
        }
        wait_idle(h);
        start(h);
    }
    wait_idle(h);
    uint32_t x[4];
    read_value(h, x);
    memcpy(out, x, 16);
}
