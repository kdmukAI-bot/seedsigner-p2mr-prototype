/*
 * SHRINCS hashes in the ESP32-P4's PIE, for the second core while the first holds the SHA
 * unit. sha256_pie.S (made by gen_sha256_pie.py) runs four SHA-256 compressions at once,
 * one per 32-bit lane of the PIE's 128-bit registers, in about 5,100 CPU cycles: 1,280
 * per hash, against 4,150 for slhdsa-c's plain C on this core. This file builds the four
 * lanes' blocks and keeps the work in fours: four WOTS+ keys (XMSS leaves) side by side,
 * and FORS subtrees four leaves or nodes at a time.
 *
 * Every hash here is one of slhdsa-c's tweaked hashes with n = 16: SHA-256 of PK.seed's
 * block (the saved state), the 22-byte compressed address, and the input, truncated to 16
 * bytes. The block holds the address in words 0 to 4 and the first half of word 5, then
 * the input, two bytes into word 5.
 *
 * Block words 0 to 3 are the address's layer, tree, type, and key pair, the same for
 * every hash of one type in a WOTS+ key or a FORS signature. So SHA-256's rounds 0 to 3,
 * which read only those words and PK.seed's state, are done once per key or signature and
 * type (prefix_state()), and the lanes start at round 4.
 *
 * Inside, hash values are kept as SHA-256 words (big-endian), as the lanes produce them.
 * One signature at a time: the context is static. p2mr_pie_finish() clears it.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sha256_pie.h"

void p2mr_sha4_compress(uint32_t st[32], uint32_t w[256], uint32_t ae[544]);
void p2mr_sha4_compress16(uint32_t out[16], const uint32_t h0[32], uint32_t w[256],
                          uint32_t ae[544]);
void p2mr_sha4_compress16_r4(uint32_t out[16], const uint32_t h0[32], const uint32_t st4[32],
                             uint32_t w[256], uint32_t ae[544]);
void p2mr_sha4_clear(void);

#ifdef ESP_PLATFORM
#include "freertos/FreeRTOS.h"
/* When another task on the same core takes over the PIE, ESP-IDF v5.5.5 saves this
 * task's PIE registers and puts them back later, but it leaves out q3 and puts the saved
 * SAR (the shift amount) into another register (pie_save_regs and pie_restore_regs in
 * FreeRTOS's portasm.S). So no task switch may happen in the middle of a compression:
 * interrupts are masked for each one, about 13 us. Between compressions the PIE's
 * registers hold nothing (the functions set them to zero before they return). */
#define PIE_CALL(call)                                                                       \
    do {                                                                                     \
        const UBaseType_t pie_mask = portSET_INTERRUPT_MASK_FROM_ISR();                      \
        call;                                                                                \
        portCLEAR_INTERRUPT_MASK_FROM_ISR(pie_mask);                                         \
    } while (0)
#else
#define PIE_CALL(call) call
#endif

#define LANES 4
#define CHUNK_HEIGHT 6 /* FORS leaves hashed per pass: 2^6 */
#define MAX_FORS_HEIGHT 12
#define WOTS_STEPS 15
#define TLEN_BYTES (22 + P2MR_PIE_WOTS_LEN * 16)  /* 582 */
#define TLEN_BLOCKS ((TLEN_BYTES + 9 + 63) / 64) /* 10 */

/* slhdsa-c's address types */
#define TYPE_WOTS_HASH 0
#define TYPE_WOTS_PK 1
#define TYPE_FORS_TREE 3
#define TYPE_WOTS_PRF 5
#define TYPE_FORS_PRF 6

/* A vector is one word for each lane: v[4 * i + lane] is word i of that lane */
static struct {
    uint32_t h0[8 * LANES];  /* PK.seed's state in every lane */
    uint32_t w[64 * LANES];  /* the block, then the message schedule */
    uint32_t ae[136 * LANES];
    uint32_t out[4 * LANES];
    uint32_t st[8 * LANES];
    /* The state after round 3 for two kinds of hash (PRF, and chain or tree), and block
     * words 0 to 3 that it was computed from */
    uint32_t st4[2][8 * LANES];
    uint32_t st4_words[2][4 * LANES];
    uint32_t sk[4];          /* SK.seed */
    uint32_t nodes[1 << CHUNK_HEIGHT][4];
    uint32_t roots[1 << (MAX_FORS_HEIGHT - CHUNK_HEIGHT)][4];
    uint8_t msg[LANES][TLEN_BLOCKS * 64];
} s_ctx __attribute__((aligned(16)));

static inline uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* The parts of an address that a batch keeps: words 0 and 1, and the last tree byte */
typedef struct {
    uint32_t w0, w1, tree7, kp;
} base_t;

static base_t base_of(const uint8_t adrs[22]) {
    base_t b = {be32(adrs), be32(adrs + 4), adrs[8], be32(adrs + 10)};
    return b;
}

/*
 * Words 0 to 8 of one lane's block: the address with this type, key pair, word 6 (chain
 * address or tree height), and word 7 (hash address or tree index), then the first 14
 * bytes of the input x (4 words).
 */
static inline void put_head(uint32_t *w, int lane, const base_t *b, uint32_t type,
                            uint32_t kp, uint32_t u6, uint32_t u7, const uint32_t *x) {
    w[0 * LANES + lane] = b->w0;
    w[1 * LANES + lane] = b->w1;
    w[2 * LANES + lane] = (b->tree7 << 24) | (type << 16) | (kp >> 16);
    w[3 * LANES + lane] = (kp << 16) | (u6 >> 16);
    w[4 * LANES + lane] = (u6 << 16) | (u7 >> 16);
    w[5 * LANES + lane] = (u7 << 16) | (x[0] >> 16);
    w[6 * LANES + lane] = (x[0] << 16) | (x[1] >> 16);
    w[7 * LANES + lane] = (x[1] << 16) | (x[2] >> 16);
    w[8 * LANES + lane] = (x[2] << 16) | (x[3] >> 16);
}

/* Words 9 to 15 for a 16-byte input */
static inline void put_tail16(uint32_t *w, int lane, const uint32_t *x) {
    w[9 * LANES + lane] = (x[3] << 16) | 0x8000u;
    w[10 * LANES + lane] = 0;
    w[11 * LANES + lane] = 0;
    w[12 * LANES + lane] = 0;
    w[13 * LANES + lane] = 0;
    w[14 * LANES + lane] = 0;
    w[15 * LANES + lane] = (64 + 22 + 16) * 8;
}

/* Words 9 to 15 for a 32-byte input */
static inline void put_tail32(uint32_t *w, int lane, const uint32_t *x) {
    w[9 * LANES + lane] = (x[3] << 16) | (x[4] >> 16);
    w[10 * LANES + lane] = (x[4] << 16) | (x[5] >> 16);
    w[11 * LANES + lane] = (x[5] << 16) | (x[6] >> 16);
    w[12 * LANES + lane] = (x[6] << 16) | (x[7] >> 16);
    w[13 * LANES + lane] = (x[7] << 16) | 0x8000u;
    w[14 * LANES + lane] = 0;
    w[15 * LANES + lane] = (64 + 22 + 32) * 8;
}

static inline void lane_out(int lane, uint32_t x[4]) {
    x[0] = s_ctx.out[0 * LANES + lane];
    x[1] = s_ctx.out[1 * LANES + lane];
    x[2] = s_ctx.out[2 * LANES + lane];
    x[3] = s_ctx.out[3 * LANES + lane];
}

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

/*
 * Makes s_ctx.st4[k] the state after SHA-256's rounds 0 to 3 in each lane, from PK.seed's
 * state and block words 0 to 3 as they are now in s_ctx.w. Kept while those words stay
 * the same (between FORS calls, all of a signature's hashes of one type).
 */
#define PRF 0
#define CHAIN 1

static void prefix_state(int k) {
    static const uint32_t k4[4] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5};
    if (memcmp(s_ctx.st4_words[k], s_ctx.w, sizeof(s_ctx.st4_words[k])) == 0) {
        return;
    }
    memcpy(s_ctx.st4_words[k], s_ctx.w, sizeof(s_ctx.st4_words[k]));
    uint32_t *st4 = s_ctx.st4[k];
    for (int l = 0; l < LANES; l++) {
        uint32_t v[8];
        for (int i = 0; i < 8; i++) {
            v[i] = s_ctx.h0[i * LANES + l];
        }
        for (int t = 0; t < 4; t++) {
            const uint32_t e = v[4], a = v[0];
            const uint32_t t1 = v[7] + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) +
                                ((e & v[5]) ^ (~e & v[6])) + k4[t] + s_ctx.w[t * LANES + l];
            const uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) +
                                ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
            v[7] = v[6];
            v[6] = v[5];
            v[5] = e;
            v[4] = v[3] + t1;
            v[3] = v[2];
            v[2] = v[1];
            v[1] = a;
            v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; i++) {
            st4[i * LANES + l] = v[i];
        }
    }
}

static inline void check_out(void) {
    /* As on the SHA unit: an all-zero result means that something went badly wrong */
    for (int l = 0; l < LANES; l++) {
        if ((s_ctx.out[l] | s_ctx.out[LANES + l] | s_ctx.out[2 * LANES + l] |
             s_ctx.out[3 * LANES + l]) == 0) {
            abort();
        }
    }
}

/* Four hashes whose block words 0 to 3 are those prefix_state(k) last saw */
static inline void hash16(int k) {
    PIE_CALL(p2mr_sha4_compress16_r4(s_ctx.out, s_ctx.h0, s_ctx.st4[k], s_ctx.w, s_ctx.ae));
    check_out();
}

void p2mr_pie_start(const uint32_t pk_seed_state[8], const uint8_t sk_seed[16]) {
    for (int i = 0; i < 8; i++) {
        const uint32_t v = __builtin_bswap32(pk_seed_state[i]);
        for (int l = 0; l < LANES; l++) {
            s_ctx.h0[i * LANES + l] = v;
        }
    }
    for (int i = 0; i < 4; i++) {
        s_ctx.sk[i] = be32(sk_seed + 4 * i);
    }
    /* No block starts with these words (the address's type is under 256), so the states
     * after round 3 are computed afresh for this PK.seed */
    memset(s_ctx.st4_words, 0xff, sizeof(s_ctx.st4_words));
}

void p2mr_pie_finish(void) {
    volatile uint8_t *p = (volatile uint8_t *)&s_ctx;
    for (size_t i = 0; i < sizeof(s_ctx); i++) {
        p[i] = 0;
    }
    p2mr_sha4_clear();
}

void p2mr_pie_wots_leaves(const uint8_t adrs[22], const uint32_t kp[4], uint8_t *leaf[4]) {
    const base_t b = base_of(adrs);
    uint32_t *w = s_ctx.w;
    uint32_t x[4];

    for (uint32_t c = 0; c < P2MR_PIE_WOTS_LEN; c++) {
        /* The chain's secret value: PRF of SK.seed */
        /* Words 0 to 3 are the same for every chain c and step h (put_head() puts only
         * their top halves, which are 0, there), so prefix_state() computes once per
         * key */
        for (int l = 0; l < LANES; l++) {
            put_head(w, l, &b, TYPE_WOTS_PRF, kp[l], c, 0, s_ctx.sk);
            put_tail16(w, l, s_ctx.sk);
        }
        prefix_state(PRF);
        hash16(PRF);
        for (uint32_t h = 0; h < WOTS_STEPS; h++) {
            for (int l = 0; l < LANES; l++) {
                lane_out(l, x);
                put_head(w, l, &b, TYPE_WOTS_HASH, kp[l], c, h, x);
                w[9 * LANES + l] = (x[3] << 16) | 0x8000u;
            }
            if (h == 0) {
                prefix_state(CHAIN);
            }
            hash16(CHAIN);
        }
        for (int l = 0; l < LANES; l++) {
            lane_out(l, x);
            uint8_t *m = s_ctx.msg[l] + 22 + 16 * c;
            put_be32(m, x[0]);
            put_be32(m + 4, x[1]);
            put_be32(m + 8, x[2]);
            put_be32(m + 12, x[3]);
        }
    }

    /* T_len over the 35 chain ends, with the WOTS_PK address */
    const uint32_t bits = (64 + TLEN_BYTES) * 8;
    for (int l = 0; l < LANES; l++) {
        uint8_t *m = s_ctx.msg[l];
        memcpy(m, adrs, 9);
        m[9] = TYPE_WOTS_PK;
        put_be32(m + 10, kp[l]);
        memset(m + 14, 0, 8);
        m[TLEN_BYTES] = 0x80;
        memset(m + TLEN_BYTES + 1, 0, TLEN_BLOCKS * 64 - TLEN_BYTES - 1 - 4);
        put_be32(m + TLEN_BLOCKS * 64 - 4, bits);
    }
    memcpy(s_ctx.st, s_ctx.h0, sizeof(s_ctx.st));
    for (int blk = 0; blk < TLEN_BLOCKS; blk++) {
        for (int l = 0; l < LANES; l++) {
            const uint8_t *m = s_ctx.msg[l] + 64 * blk;
            for (int i = 0; i < 16; i++) {
                w[i * LANES + l] = be32(m + 4 * i);
            }
        }
        PIE_CALL(p2mr_sha4_compress(s_ctx.st, w, s_ctx.ae));
    }
    for (int l = 0; l < LANES; l++) {
        uint32_t any = 0;
        for (int i = 0; i < 4; i++) {
            any |= s_ctx.st[i * LANES + l];
            put_be32(leaf[l] + 4 * i, s_ctx.st[i * LANES + l]);
        }
        if (any == 0) {
            abort();
        }
    }
}

/*
 * The SHRINCS draft's stateful WOTS+C keys (the leaves of a key's stateful tree), four at
 * a time: 32 chains of a PRF and 15 steps, then T over the 32 chain ends. The address has
 * SLH-DSA's layout, with the leaf's height where SLH-DSA has the layer and its index where
 * SLH-DSA has the tree, and the PRF's tree shape and depth in the top half of the key pair
 * field; so put_head() builds these blocks too, with a base for each lane.
 */
#define WC_LEN 32
#define WC_TLEN_BYTES (22 + WC_LEN * 16)                  /* 534 */
#define WC_TLEN_BLOCKS ((WC_TLEN_BYTES + 9 + 63) / 64)    /* 9 */
#define TYPE_WC_HASH 16
#define TYPE_WC_PK 17
#define TYPE_WC_PRF 21

void p2mr_pie_wc_leaves(const uint8_t height[4], const uint32_t index[4], uint32_t prf_kp,
                        uint8_t *leaf[4]) {
    uint32_t *w = s_ctx.w;
    uint32_t x[4];
    base_t b[LANES];

    for (int l = 0; l < LANES; l++) {
        b[l].w0 = (uint32_t)height[l] << 24;
        b[l].w1 = index[l] >> 8;
        b[l].tree7 = index[l] & 0xff;
        b[l].kp = 0;
    }
    for (uint32_t c = 0; c < WC_LEN; c++) {
        for (int l = 0; l < LANES; l++) {
            put_head(w, l, &b[l], TYPE_WC_PRF, prf_kp, c, 0, s_ctx.sk);
            put_tail16(w, l, s_ctx.sk);
        }
        prefix_state(PRF);
        hash16(PRF);
        for (uint32_t h = 0; h < WOTS_STEPS; h++) {
            for (int l = 0; l < LANES; l++) {
                lane_out(l, x);
                put_head(w, l, &b[l], TYPE_WC_HASH, 0, c, h, x);
                w[9 * LANES + l] = (x[3] << 16) | 0x8000u;
            }
            if (h == 0) {
                prefix_state(CHAIN);
            }
            hash16(CHAIN);
        }
        for (int l = 0; l < LANES; l++) {
            lane_out(l, x);
            uint8_t *m = s_ctx.msg[l] + 22 + 16 * c;
            put_be32(m, x[0]);
            put_be32(m + 4, x[1]);
            put_be32(m + 8, x[2]);
            put_be32(m + 12, x[3]);
        }
    }

    /* T over the 32 chain ends, with the PK type and the rest of the address zero */
    const uint32_t bits = (64 + WC_TLEN_BYTES) * 8;
    for (int l = 0; l < LANES; l++) {
        uint8_t *m = s_ctx.msg[l];
        put_be32(m, b[l].w0);
        put_be32(m + 4, b[l].w1);
        m[8] = (uint8_t)b[l].tree7;
        m[9] = TYPE_WC_PK;
        memset(m + 10, 0, 12);
        m[WC_TLEN_BYTES] = 0x80;
        memset(m + WC_TLEN_BYTES + 1, 0, WC_TLEN_BLOCKS * 64 - WC_TLEN_BYTES - 1 - 4);
        put_be32(m + WC_TLEN_BLOCKS * 64 - 4, bits);
    }
    memcpy(s_ctx.st, s_ctx.h0, sizeof(s_ctx.st));
    for (int blk = 0; blk < WC_TLEN_BLOCKS; blk++) {
        for (int l = 0; l < LANES; l++) {
            const uint8_t *m = s_ctx.msg[l] + 64 * blk;
            for (int i = 0; i < 16; i++) {
                w[i * LANES + l] = be32(m + 4 * i);
            }
        }
        PIE_CALL(p2mr_sha4_compress(s_ctx.st, w, s_ctx.ae));
    }
    for (int l = 0; l < LANES; l++) {
        uint32_t any = 0;
        for (int i = 0; i < 4; i++) {
            any |= s_ctx.st[i * LANES + l];
            put_be32(leaf[l] + 4 * i, s_ctx.st[i * LANES + l]);
        }
        if (any == 0) {
            abort();
        }
    }
}

/*
 * The nodes one level up: `count` nodes (a power of 2) of height `height`, the first with
 * index `first` at that height, become count / 2 nodes in place, four hashes at a time
 */
static void fors_level(const base_t *b, uint32_t (*nodes)[4], uint32_t count, uint32_t height,
                       uint32_t first) {
    uint32_t *w = s_ctx.w;
    const uint32_t parents = count / 2;
    for (uint32_t p = 0; p < parents; p += LANES) {
        for (int l = 0; l < LANES; l++) {
            /* Lanes past the end repeat the last node */
            const uint32_t q = p + l < parents ? p + l : parents - 1;
            uint32_t x[8];
            memcpy(x, nodes[2 * q], 16);
            memcpy(x + 4, nodes[2 * q + 1], 16);
            put_head(w, l, b, TYPE_FORS_TREE, b->kp, height + 1, (first >> 1) + q, x);
            put_tail32(w, l, x);
        }
        prefix_state(CHAIN);
        hash16(CHAIN);
        for (int l = 0; l < LANES && p + l < parents; l++) {
            lane_out(l, nodes[p + l]);
        }
    }
}

void p2mr_pie_fors_node(const uint8_t adrs[22], uint32_t idx, uint32_t z, uint8_t root[16]) {
    const base_t b = base_of(adrs);
    uint32_t *w = s_ctx.w;
    const uint32_t first = idx << z;
    const uint32_t c = z < CHUNK_HEIGHT ? z : CHUNK_HEIGHT;
    const uint32_t chunk = 1u << c;
    const uint32_t chunks = 1u << (z - c);

    if (z > MAX_FORS_HEIGHT) {
        abort();
    }
    for (uint32_t m = 0; m < chunks; m++) {
        const uint32_t start = first + (m << c);
        for (uint32_t g = 0; g < chunk; g += LANES) {
            uint32_t sk[LANES][4];
            /* The leaves' secret values: PRF of SK.seed */
            for (int l = 0; l < LANES; l++) {
                const uint32_t i = start + (g + l < chunk ? g + l : chunk - 1);
                put_head(w, l, &b, TYPE_FORS_PRF, b.kp, 0, i, s_ctx.sk);
                put_tail16(w, l, s_ctx.sk);
            }
            prefix_state(PRF);
            hash16(PRF);
            for (int l = 0; l < LANES; l++) {
                lane_out(l, sk[l]);
            }
            /* The leaves: F of the secret values */
            for (int l = 0; l < LANES; l++) {
                const uint32_t i = start + (g + l < chunk ? g + l : chunk - 1);
                put_head(w, l, &b, TYPE_FORS_TREE, b.kp, 0, i, sk[l]);
                w[9 * LANES + l] = (sk[l][3] << 16) | 0x8000u;
            }
            prefix_state(CHAIN);
            hash16(CHAIN);
            memset(sk, 0, sizeof(sk));
            for (int l = 0; l < LANES && g + l < chunk; l++) {
                lane_out(l, s_ctx.nodes[g + l]);
            }
        }
        uint32_t count = chunk, height = 0, at = start;
        while (count > 1) {
            fors_level(&b, s_ctx.nodes, count, height, at);
            count /= 2;
            height++;
            at >>= 1;
        }
        memcpy(s_ctx.roots[m], s_ctx.nodes[0], 16);
    }
    uint32_t count = chunks, height = c, at = first >> c;
    while (count > 1) {
        fors_level(&b, s_ctx.roots, count, height, at);
        count /= 2;
        height++;
        at >>= 1;
    }
    for (int i = 0; i < 4; i++) {
        put_be32(root + 4 * i, s_ctx.roots[0][i]);
    }
}
