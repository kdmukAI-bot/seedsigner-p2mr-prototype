/* Copied unchanged from pq-sig-bench (MIT, kdmukai),
 * harness/linux/x_slh/xs_sha256.c (2026-12-11). */
/*
 * Speed exploration: SHA-256 compression over native message words for x_slh/slh_fast.c.
 * With XSLH_BLOCKS_ASM, the OpenSSL ARM block function linked by the build's COMPRESS
 * option does the work (it takes big-endian message bytes, so the words are swapped
 * first); otherwise a portable C compression, used by the host build.
 */
#include <string.h>

#include "x_slh_impl.h"

#ifdef XSLH_BLOCKS_ASM
#include "sha256_block.h"

void xs_compress_words(uint32_t st[8], const uint32_t w[16])
{
    uint32_t b[16];
#pragma GCC unroll 16
    for (int i = 0; i < 16; i++) {
        b[i] = __builtin_bswap32(w[i]);
    }
    pqb_sha256_blocks(st, b, 1);
}

void xs_compress_blocks(uint32_t st[8], const uint8_t* p, size_t nb)
{
    pqb_sha256_blocks(st, p, nb);
}

#else

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

void xs_compress_words(uint32_t st[8], const uint32_t w[16])
{
    uint32_t W[64];
    memcpy(W, w, 64);
    for (int t = 16; t < 64; t++) {
        const uint32_t s0 = ROR(W[t - 15], 7) ^ ROR(W[t - 15], 18) ^ (W[t - 15] >> 3);
        const uint32_t s1 = ROR(W[t - 2], 17) ^ ROR(W[t - 2], 19) ^ (W[t - 2] >> 10);
        W[t] = W[t - 16] + s0 + W[t - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int t = 0; t < 64; t++) {
        const uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) +
                            K[t] + W[t];
        const uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
    st[4] += e;
    st[5] += f;
    st[6] += g;
    st[7] += h;
}

void xs_compress_blocks(uint32_t st[8], const uint8_t* p, size_t nb)
{
    for (size_t k = 0; k < nb; k++, p += 64) {
        uint32_t w[16];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
                   ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
        }
        xs_compress_words(st, w);
    }
}

#endif
