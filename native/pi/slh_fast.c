/*
 * The Raspberry Pi build's SLH-DSA signing and key generation, for the SHA2 parameter
 * sets with n = 16 and lg_w = 4 (SHRINCS's stateless path among them). They give the
 * same bytes as slhdsa-c's slh_sign() and slh_keygen_internal() and stand in for them:
 * the Pi build compiles slh_dsa/slh_dsa.c with -Dslh_sign=slh_sign_jade and
 * -Dslh_keygen_internal=slh_keygen_internal_jade, and this file calls those for any
 * other parameter set. Verification stays slhdsa-c's own.
 *
 * From pq-sig-bench (MIT, kdmukai), harness/linux/x_slh/slh_fast.c (2026-12-11), its
 * build for the Pi Zero W (XSLH=1 XCHAIN=arm XGPU=1, one thread). Changes from there:
 * - cut down to that build's code paths: no thread pool and no NEON code;
 * - progress for the caller's progress bar, counted in work done (below);
 * - the GPU hooks (P2MR_PI_GPU, xs_gpu.c) as in that build, and a desktop build without
 *   them (XCHAIN_C) for checking this file against the published vectors.
 *
 * Same outputs as FIPS 205 Algorithms 16 to 22 in slhdsa-c; what differs is the order of
 * the work:
 * - Each XMSS tree and each FORS tree is built whole, from its leaves, and reduced to its
 *   root while the authentication-path nodes are kept. slhdsa-c computes each
 *   authentication node's subtree on its own: the same work, less one leaf per tree.
 * - Each layer's XMSS root comes from that tree, not from the WOTS+ signature
 *   (xmss_PKFromSig), and the FORS roots likewise (fors_pkFromSig).
 * - The top layer's leaves come from the cache that slh_sign()'s top_leaves argument
 *   passes, as in slhdsa-c.
 * - Hash inputs are built as 32-bit message words over the PK.seed midstate, and the
 *   chain step runs specialized code (xs_chain_spec.c, xs_chain_arm.S).
 * - With P2MR_PI_GPU, the QPUs compute the FORS leaves and the WOTS+ chains of the
 *   hypertree's leaves while this thread builds the trees (xs_gpu.c). If the GPU is
 *   missing or fails, this thread computes them itself, with the same result.
 * - Key generation builds the top layer's tree the same way, with its leaves' chains on
 *   the QPUs, and saves the leaves for signing (slh_keygen_internal() below).
 *
 * Progress: the callback gets 10 to 1000, once for each percent, as slhdsa-c's progress
 * does in this repository (slh_dsa.c, slhi_progress()). The percentage is the work done
 * over the whole: every FORS leaf, WOTS+ leaf, tree node, and WOTS+ signature counts for
 * about the time it takes this thread, which depends on whether the QPUs took the job
 * (prog_weights()). Weights only shape the bar; the signature is the same either way.
 *
 * R and the message digest come from the parameter set's own prf_msg and h_msg.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/platform_util.h>

#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"
#include "slh_dsa/slh_var.h"

#include "x_slh_impl.h"

#if !defined(XCHAIN_ARM) && !defined(XCHAIN_C)
#error "slh_fast.c needs XCHAIN_ARM (the Pi) or XCHAIN_C (a desktop check)"
#endif

#define XS_LEN 35 /* WOTS+ chains for n = 16, lg_w = 4 */
#define XS_W1 15  /* steps per chain in a WOTS+ public key */

size_t slh_sign_jade(uint8_t* sig, const uint8_t* m, size_t m_sz, const uint8_t* ctx,
                     size_t ctx_sz, const uint8_t* sk, const uint8_t* addrnd,
                     const slh_param_t* prm, slh_progress_cb cb, void* ud,
                     const uint8_t* top_leaves);
int slh_keygen_internal_jade(uint8_t* sk, uint8_t* pk, const uint8_t* sk_seed,
                             const uint8_t* sk_prf, const uint8_t* pk_seed,
                             const slh_param_t* prm, uint8_t* top_leaves_out);

/* ADRS types (FIPS 205 section 4.2) */
enum { T_WOTS_HASH = 0, T_WOTS_PK = 1, T_TREE = 2, T_FORS_TREE = 3, T_FORS_ROOTS = 4,
       T_WOTS_PRF = 5, T_FORS_PRF = 6 };

/* ---- progress ---- */

/* One signature at a time, like the GPU state in xs_gpu.c */
static struct {
    slh_progress_cb cb;
    void* ud;
    uint32_t w_fors_leaf, w_wots_leaf, w_wots_sign; /* a tree node counts 1 */
    uint32_t done, total;
    uint32_t next;    /* the work at which the next percent is due */
    uint32_t percent; /* the last one reported */
} prog;

/*
 * Weights in one-block hashes of this thread's time. On its own, a FORS leaf is two
 * hashes and a WOTS+ leaf 35 PRFs, 525 chain steps, and 9 blocks of compression. With the
 * QPUs, a FORS leaf costs this thread almost nothing, and a WOTS+ leaf about 16 hashes:
 * its compression and the read of its 35 chain ends from GPU memory (from the Pi Zero W
 * measurements in pq-sig-bench, about 65 ms for 2,048 leaves at about 2 us per hash). A
 * WOTS+ signature is 35 PRFs and on average 7.5 steps per chain.
 */
static void prog_weights(int gpu)
{
    prog.w_fors_leaf = gpu ? 0 : 2;
    prog.w_wots_leaf = gpu ? 16 : XS_LEN * (1 + XS_W1) + 9;
    prog.w_wots_sign = XS_LEN + XS_LEN * XS_W1 / 2;
}

static void prog_report(void)
{
    uint32_t percent = (uint32_t)((uint64_t)prog.done * 100 / prog.total);
    if (percent > 100) {
        percent = 100;
    }
    /* Every percent, even when one piece of work covers several */
    while (prog.percent < percent) {
        prog.percent++;
        prog.cb((uint16_t)(prog.percent * 10), prog.ud);
    }
    prog.next = (uint32_t)(((uint64_t)(prog.percent + 1) * prog.total + 99) / 100);
}

static inline void prog_add(uint32_t work)
{
    prog.done += work;
    if (prog.cb && prog.done >= prog.next) {
        prog_report();
    }
}

/* The sum of everything that signing passes to prog_add() */
static uint32_t prog_total(const slh_param_t* prm, int top_cached)
{
    const uint32_t fors_tree = (prog.w_fors_leaf + 1) << prm->a; /* leaves and nodes */
    const uint32_t xmss_leaves = top_cached ? prm->d - 1 : prm->d;
    return prm->k * (fors_tree - 1) + prm->d * ((1u << prm->hp) - 1) +
           xmss_leaves * (prog.w_wots_leaf << prm->hp) + prm->d * prog.w_wots_sign;
}

/* ---- hashing ---- */

static inline uint32_t be32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void put_be32(uint8_t* p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void put_node(uint8_t* p, const uint32_t v[4])
{
    for (int i = 0; i < 4; i++) {
        put_be32(p + 4 * i, v[i]);
    }
}

static void get_node(uint32_t v[4], const uint8_t* p)
{
    for (int i = 0; i < 4; i++) {
        v[i] = be32(p + 4 * i);
    }
}

/* The first five message words of the second block: ADRSc's first 20 bytes. Word 5 holds
 * ADRSc's last two bytes (the low half of the hash address or tree index) in its upper
 * half. */
void xs_adrs_words(uint32_t w[5], uint32_t layer, uint64_t tree, uint32_t type, uint32_t kp,
                   uint32_t w6, uint32_t w7)
{
    w[0] = ((layer & 0xff) << 24) | (uint32_t)((tree >> 40) & 0xffffff);
    w[1] = (uint32_t)(tree >> 8);
    w[2] = ((uint32_t)(tree & 0xff) << 24) | ((type & 0xff) << 16) | (kp >> 16);
    w[3] = (kp << 16) | (w6 >> 16);
    w[4] = (w6 << 16) | (w7 >> 16);
}

/* The block of a 16-byte input (F and PRF) after the midstate */
static void blk16(uint32_t w[16], const uint32_t a[5], uint32_t w7, const uint32_t in[4])
{
    memcpy(w, a, 5 * sizeof(uint32_t));
    w[5] = (w7 << 16) | (in[0] >> 16);
    w[6] = (in[0] << 16) | (in[1] >> 16);
    w[7] = (in[1] << 16) | (in[2] >> 16);
    w[8] = (in[2] << 16) | (in[3] >> 16);
    w[9] = (in[3] << 16) | 0x8000;
    w[10] = w[11] = w[12] = w[13] = w[14] = 0;
    w[15] = (64 + 22 + 16) * 8;
}

/* The block of two 16-byte inputs (H) after the midstate; inlined for the reason that
 * node_block() gives */
static inline __attribute__((always_inline)) void
blk32(uint32_t w[16], const uint32_t a[5], uint32_t w7, const uint32_t l[4], const uint32_t r[4])
{
    const uint32_t p[8] = { l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3] };
    memcpy(w, a, 5 * sizeof(uint32_t));
    w[5] = (w7 << 16) | (p[0] >> 16);
    for (int i = 0; i < 7; i++) {
        w[6 + i] = (p[i] << 16) | (p[i + 1] >> 16);
    }
    w[13] = (p[7] << 16) | 0x8000;
    w[14] = 0;
    w[15] = (64 + 22 + 32) * 8;
}

/* One block over the midstate; the output is the first four state words */
static void hash_blk(const xs_ctx* c, const uint32_t w[16], uint32_t out[4])
{
    uint32_t st[8];
    memcpy(st, c->s0, sizeof(st));
    xs_compress_words(st, w);
    memcpy(out, st, 4 * sizeof(uint32_t));
}

/* Hash of a 16-byte input (F and PRF): one block over the midstate. */
void xs_hash16(const xs_ctx* c, const uint32_t a[5], uint32_t w7, const uint32_t in[4],
               uint32_t out[4])
{
    uint32_t w[16];
    blk16(w, a, w7, in);
    hash_blk(c, w, out);
}

/* The padded blocks of T_l's input after the midstate: ADRSc and m (mlen bytes, at most
 * XS_LEN * 16). Returns the block count. */
static size_t thash_buf(uint8_t buf[640], uint32_t layer, uint64_t tree, uint32_t type,
                        uint32_t kp, const uint8_t* m, size_t mlen)
{
    uint32_t a[5];
    xs_adrs_words(a, layer, tree, type, kp, 0, 0);
    for (int i = 0; i < 5; i++) {
        put_be32(buf + 4 * i, a[i]);
    }
    buf[20] = buf[21] = 0;
    memcpy(buf + 22, m, mlen);
    size_t len = 22 + mlen;
    const size_t nb = (len + 9 + 63) / 64;
    buf[len] = 0x80;
    memset(buf + len + 1, 0, nb * 64 - len - 1);
    const uint64_t bits = (uint64_t)(64 + len) * 8;
    put_be32(buf + nb * 64 - 8, (uint32_t)(bits >> 32));
    put_be32(buf + nb * 64 - 4, (uint32_t)bits);
    return nb;
}

/* T_l over m (mlen bytes, at most XS_LEN * 16), several blocks over the midstate. */
static void xs_thash(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t type,
                     uint32_t kp, const uint8_t* m, size_t mlen, uint32_t out[4])
{
    uint8_t buf[640] __attribute__((aligned(4)));
    uint32_t st[8];
    const size_t nb = thash_buf(buf, layer, tree, type, kp, m, mlen);
    memcpy(st, c->s0, sizeof(st));
    xs_compress_blocks(st, buf, nb);
    memcpy(out, st, 4 * sizeof(uint32_t));
}

/* PRF(PK.seed, SK.seed, ADRS) */
static void xs_prf(const xs_ctx* c, const uint32_t a[5], uint32_t w7, uint32_t out[4])
{
    xs_hash16(c, a, w7, c->sk_seed, out);
}

/* chain(X, i, s, PK.seed, ADRS): a[] already holds the chain's address (hash address
 * zero in its upper half, which stays zero for indices below 65,536). */
void xs_chain_generic(const xs_ctx* c, const uint32_t a[5], uint32_t x[4], uint32_t i,
                      uint32_t s)
{
    for (uint32_t j = i; j < i + s; j++) {
        xs_hash16(c, a, j, x, x);
    }
}

/* WOTS+ public key (compressed) of key pair kp: a tree leaf */
static void wots_leaf(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp,
                      uint32_t out[4])
{
    uint8_t pk[XS_LEN * 16];
#if XS_HAVE_LEAF_IMPL
    if (xs_wots_pk_impl(c, layer, tree, kp, pk)) {
        xs_thash(c, layer, tree, T_WOTS_PK, kp, pk, sizeof(pk), out);
        return;
    }
#endif
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
        uint32_t a[5];
        uint32_t x[4];
        xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp, ch, 0);
        xs_prf(c, a, 0, x);
        xs_adrs_words(a, layer, tree, T_WOTS_HASH, kp, ch, 0);
        xs_chain(c, a, x, 0, XS_W1);
        put_node(pk + 16 * ch, x);
    }
    xs_thash(c, layer, tree, T_WOTS_PK, kp, pk, sizeof(pk), out);
}

/* FORS leaves g0 to g0 + count - 1 (count at most 2^16 and g0 a multiple of it, so the
 * upper half of the tree index is the same for all). Both hashes of a leaf, PRF of
 * SK.seed and F of the result, have the block layout of a chain step, with the low half
 * of the tree index in the place of the hash address: they run as one-step chains over
 * two tables set up once. */
static void fors_leaves(const xs_ctx* c, uint64_t tree, uint32_t kp, uint32_t g0,
                        uint32_t count, uint32_t (*out)[4])
{
    uint32_t a[5];
    xs_chainpre pp, pf;
    xs_adrs_words(a, 0, tree, T_FORS_PRF, kp, 0, g0);
    xs_chainpre_init(&pp, c, a);
    xs_adrs_words(a, 0, tree, T_FORS_TREE, kp, 0, g0);
    xs_chainpre_init(&pf, c, a);
    for (uint32_t i = 0; i < count; i++) {
        const uint32_t g = (g0 + i) & 0xffff;
        memcpy(out[i], c->sk_seed, 16);
        xs_chain_pre(&pp, out[i], g, 1);
        xs_chain_pre(&pf, out[i], g, 1);
    }
}

/* ---- tree building ---- */

enum { K_XMSS, K_XMSS_CACHED, K_FORS };

typedef struct {
    const xs_ctx* c;
    int kind;
    uint32_t layer;
    uint64_t tree;
    uint32_t kp;          /* FORS: the key pair address (i_leaf) */
    unsigned height;      /* tree height: hp or a */
    unsigned ntrees;      /* 1, or k for FORS */
    const uint32_t* target; /* per tree: index of the leaf being signed */
    uint32_t (*auth)[16][4];    /* per tree, per height */
    const uint8_t* cache; /* K_XMSS_CACHED: the top layer's leaves */
} tree_job;

/* Inlined in each tree's inner loop: signing's FORS trees alone have about 80,000 nodes,
 * and a call for each cost signing 0.7% on the Pi Zero W */
static inline __attribute__((always_inline)) void
node_block(const tree_job* j, unsigned h, uint32_t index, const uint32_t l[4], const uint32_t r[4],
           uint32_t w[16])
{
    uint32_t a[5];
    if (j->kind == K_FORS) {
        xs_adrs_words(a, 0, j->tree, T_FORS_TREE, j->kp, h, index);
    } else {
        xs_adrs_words(a, j->layer, j->tree, T_TREE, 0, h, index);
    }
    blk32(w, a, index, l, r);
}

/* Reduce the 2^height leaves of tree t (nodes, first leaf first) to its root in nodes[0],
 * keeping the authentication-path node of each height. */
static void reduce(const tree_job* j, unsigned t, uint32_t (*nodes)[4])
{
    const uint32_t target = j->target[t];
    const uint32_t tree_off = (j->kind == K_FORS) ? (t << j->height) : 0;
    for (unsigned h = 0; h < j->height; h++) {
        const uint32_t count = 1u << (j->height - h);
        memcpy(j->auth[t][h], nodes[(target >> h) ^ 1], 16);
        for (uint32_t m = 0; m < count / 2; m++) {
            const uint32_t idx = (tree_off >> (h + 1)) + m;
            uint32_t w[16];
            node_block(j, h + 1, idx, nodes[2 * m], nodes[2 * m + 1], w);
            hash_blk(j->c, w, nodes[m]);
            prog_add(1);
        }
    }
}

/* Builds every tree of the job; roots: per tree */
static void build_trees(const tree_job* j, uint32_t (*roots)[4])
{
    const uint32_t count = 1u << j->height;
    uint32_t(*nodes)[4] = malloc(count * 16);
    if (!nodes) {
        abort();
    }
    for (unsigned t = 0; t < j->ntrees; t++) {
        if (j->kind == K_FORS) {
            const uint32_t g0 = t << j->height;
#ifdef P2MR_PI_GPU
            /* the QPUs' leaves, if they have them */
            if (!xs_fors_leaves_impl(j->tree, j->kp, g0, count, nodes))
#endif
                fors_leaves(j->c, j->tree, j->kp, g0, count, nodes);
            prog_add(count * prog.w_fors_leaf);
        } else {
            for (uint32_t leaf = 0; leaf < count; leaf++) {
                if (j->kind == K_XMSS_CACHED) {
                    get_node(nodes[leaf], j->cache + 16 * leaf);
                } else {
                    wots_leaf(j->c, j->layer, j->tree, leaf, nodes[leaf]);
                    prog_add(prog.w_wots_leaf);
                }
            }
        }
        reduce(j, t, nodes);
        memcpy(roots[t], nodes[0], 16);
    }
    free(nodes);
}

/* ---- signing ---- */

static void base_2b(uint32_t* v, const uint8_t* x, uint32_t b, size_t v_len)
{
    size_t j = 0;
    uint32_t l = 0;
    uint32_t t = 0;
    const uint32_t m = (1u << b) - 1;
    for (size_t i = 0; i < v_len; i++) {
        while (l < b) {
            t = (t << 8) + (uint32_t)x[j++];
            l += 8;
        }
        l -= b;
        v[i] = (t >> l) & m;
    }
}

/* WOTS+ signature of the 16-byte message m at key pair kp */
static void wots_sign(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp,
                      const uint8_t* m, uint8_t* sig)
{
    uint32_t vm[XS_LEN];
    uint8_t cs[2];
    base_2b(vm, m, 4, 32);
    uint32_t csum = 0;
    for (int i = 0; i < 32; i++) {
        csum += 15 - vm[i];
    }
    csum <<= 4;
    cs[0] = (uint8_t)(csum >> 8);
    cs[1] = (uint8_t)csum;
    base_2b(vm + 32, cs, 4, 3);
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
        uint32_t a[5];
        uint32_t x[4];
        xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp, ch, 0);
        xs_prf(c, a, 0, x);
        xs_adrs_words(a, layer, tree, T_WOTS_HASH, kp, ch, 0);
        xs_chain(c, a, x, 0, vm[ch]);
        put_node(sig + 16 * ch, x);
    }
    prog_add(prog.w_wots_sign);
}

static int fast_params(const slh_param_t* prm)
{
    return prm->n == 16 && prm->lg_w == 4 && prm->mk_var == slh_dsa_sha2_128s.mk_var &&
           prm->h_msg == slh_dsa_sha2_128s.h_msg && prm->prf_msg == slh_dsa_sha2_128s.prf_msg &&
           prm->hp >= 1 && prm->hp <= 16 && prm->a >= 1 && prm->a <= 16 && prm->k <= 35 &&
           prm->d >= 1 && prm->h == prm->d * prm->hp && prm->h - prm->hp <= 64;
}

void xs_ctx_init(xs_ctx* c, const uint8_t* sk)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    uint32_t w[16] = { 0 };
    get_node(c->sk_seed, sk);
    get_node(c->pk_seed, sk + 32);
    for (int i = 0; i < 4; i++) {
        w[i] = c->pk_seed[i];
    }
    memcpy(c->s0, iv, sizeof(iv));
    xs_compress_words(c->s0, w);
    xs_ctx_prepare(c);
}

size_t slh_sign(uint8_t* sig, const uint8_t* m, size_t m_sz, const uint8_t* ctx, size_t ctx_sz,
                const uint8_t* sk, const uint8_t* addrnd, const slh_param_t* prm,
                slh_progress_cb cb, void* ud, const uint8_t* top_leaves)
{
    if (!fast_params(prm) || ctx_sz > 255) {
        return slh_sign_jade(sig, m, m_sz, ctx, ctx_sz, sk, addrnd, prm, cb, ud, top_leaves);
    }
    const size_t n = 16;
    slh_var_t var;
    uint8_t digest[SLH_MAX_M] = { 0 };
    prm->mk_var(&var, NULL, sk, prm);
    const uint8_t* opt_rand = addrnd ? addrnd : var.pk_seed;
    prm->prf_msg(&var, sig, opt_rand, m, m_sz, ctx, ctx_sz);
    prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

    xs_ctx c;
    xs_ctx_init(&c, sk);

    /* split the digest (slhi_split_digest) */
    const size_t md_sz = (prm->k * prm->a + 7) / 8;
    const size_t i_tree_sz = (prm->h - prm->hp + 7) / 8;
    const size_t i_leaf_sz = (prm->hp + 7) / 8;
    uint64_t i_tree = 0;
    uint32_t i_leaf = 0;
    for (size_t i = 0; i < i_tree_sz; i++) {
        i_tree = (i_tree << 8) | digest[md_sz + i];
    }
    for (size_t i = 0; i < i_leaf_sz; i++) {
        i_leaf = (i_leaf << 8) | digest[md_sz + i_tree_sz + i];
    }
    if (prm->h - prm->hp != 64) {
        i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - 1;
    }
    i_leaf &= (1u << prm->hp) - 1;
    int gpu = 0;
#ifdef P2MR_PI_GPU
    gpu = xs_gpu_begin(&c, prm->d, prm->hp, i_tree, top_leaves != NULL, i_leaf, prm->k, prm->a);
#endif
    prog.cb = cb;
    prog.ud = ud;
    prog_weights(gpu);
    prog.done = prog.percent = 0;
    prog.total = prog_total(prm, top_leaves != NULL);
    prog.next = (prog.total + 99) / 100;

    /* FORS: k trees of height a, at layer 0, tree i_tree, key pair i_leaf */
    uint8_t* p = sig + n;
    uint32_t vi[35];
    uint32_t(*fors_auth)[16][4] = malloc(prm->k * sizeof(*fors_auth));
    uint32_t(*fors_roots)[4] = malloc(prm->k * 16);
    if (!fors_auth || !fors_roots) {
        abort();
    }
    base_2b(vi, digest, prm->a, prm->k);
    const tree_job fj = { &c, K_FORS, 0, i_tree, i_leaf, prm->a, prm->k, vi, fors_auth, NULL };
    build_trees(&fj, fors_roots);
    for (uint32_t i = 0; i < prm->k; i++) {
        uint32_t a[5];
        uint32_t skv[4];
        const uint32_t g = (i << prm->a) + vi[i];
        xs_adrs_words(a, 0, i_tree, T_FORS_PRF, i_leaf, 0, g);
        xs_prf(&c, a, g, skv);
        put_node(p, skv);
        p += n;
        for (uint32_t h = 0; h < prm->a; h++) {
            put_node(p, fors_auth[i][h]);
            p += n;
        }
    }
    uint8_t roots_bytes[35 * 16];
    for (uint32_t i = 0; i < prm->k; i++) {
        put_node(roots_bytes + 16 * i, fors_roots[i]);
    }
    uint32_t node[4];
    xs_thash(&c, 0, i_tree, T_FORS_ROOTS, i_leaf, roots_bytes, prm->k * n, node);
    free(fors_auth);
    free(fors_roots);

    /* hypertree */
    uint32_t layer_auth[1][16][4];
    for (uint32_t layer = 0; layer < prm->d; layer++) {
        uint8_t msg[16];
        put_node(msg, node);
        const int top = layer == prm->d - 1;
        const tree_job xj = { &c, (top && top_leaves) ? K_XMSS_CACHED : K_XMSS, layer, i_tree,
                              0, prm->hp, 1, &i_leaf, layer_auth, top_leaves };
        build_trees(&xj, &node);
        wots_sign(&c, layer, i_tree, i_leaf, msg, p);
        p += XS_LEN * n;
        for (uint32_t h = 0; h < prm->hp; h++) {
            put_node(p, layer_auth[0][h]);
            p += n;
        }
        i_leaf = (uint32_t)(i_tree & ((1u << prm->hp) - 1));
        i_tree >>= prm->hp;
    }
#ifdef P2MR_PI_GPU
    xs_gpu_end();
#endif
    mbedtls_platform_zeroize(&c, sizeof(c));
    mbedtls_platform_zeroize(&var, sizeof(var));
    prog.cb = NULL;
    return (size_t)(p - sig);
}

/* ---- key generation ---- */

/*
 * slh_keygen_internal() (FIPS 205 Algorithm 18): PK.root is the root of the top layer's
 * one tree. Its 2^hp WOTS+ leaves go to top_leaves_out when that is given, for
 * slh_sign()'s top_leaves. With P2MR_PI_GPU their chains come from the QPUs, a unit of
 * leaves at a time, and this thread compresses each leaf's chain ends as they come in.
 */
int slh_keygen_internal(uint8_t* sk, uint8_t* pk, const uint8_t* sk_seed, const uint8_t* sk_prf,
                        const uint8_t* pk_seed, const slh_param_t* prm, uint8_t* top_leaves_out)
{
    if (!fast_params(prm)) {
        return slh_keygen_internal_jade(sk, pk, sk_seed, sk_prf, pk_seed, prm, top_leaves_out);
    }
    const size_t n = 16;
    const uint32_t layer = prm->d - 1;
    const uint32_t count = 1u << prm->hp;
    uint32_t(*nodes)[4] = malloc(count * 16);
    if (!nodes) {
        return -1;
    }
    memcpy(sk, sk_seed, n);
    memcpy(sk + n, sk_prf, n);
    memcpy(sk + 2 * n, pk_seed, n);

    xs_ctx c;
    xs_ctx_init(&c, sk);
#ifdef P2MR_PI_GPU
    xs_gpu_begin_top(&c, layer, prm->hp);
#endif
    for (uint32_t leaf = 0; leaf < count; leaf++) {
        wots_leaf(&c, layer, 0, leaf, nodes[leaf]);
        if (top_leaves_out) {
            put_node(top_leaves_out + n * leaf, nodes[leaf]);
        }
    }
    /* the tree's nodes, height by height; no authentication path to keep */
    const tree_job j = { &c, K_XMSS, layer, 0, 0, prm->hp, 1, NULL, NULL, NULL };
    for (unsigned h = 0; h < prm->hp; h++) {
        for (uint32_t m = 0; m < count >> (h + 1); m++) {
            uint32_t w[16];
            node_block(&j, h + 1, m, nodes[2 * m], nodes[2 * m + 1], w);
            hash_blk(&c, w, nodes[m]);
        }
    }
#ifdef P2MR_PI_GPU
    xs_gpu_end();
#endif
    memcpy(pk, pk_seed, n);
    put_node(pk + n, nodes[0]);
    memcpy(sk + 3 * n, pk + n, n);
    mbedtls_platform_zeroize(&c, sizeof(c));
    free(nodes);
    return 0;
}
