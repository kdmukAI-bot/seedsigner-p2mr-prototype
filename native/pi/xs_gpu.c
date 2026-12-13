/*
 * The FORS leaves and the WOTS+ chains of the hypertree's leaves on the Raspberry Pi's
 * VideoCore IV QPUs, for slh_fast.c's signing and key generation. Built for the Pi Zero W
 * only (P2MR_PI_GPU).
 *
 * From pq-sig-bench (MIT, kdmukai), harness/linux/x_gpu/xs_gpu.c (2026-12-11), with that
 * file's Pi Zero W defaults fixed: the compact kernels, the FORS leaves on the QPUs in
 * chunks of one tree, no leaves kept back for the ARM, and the sleep before each poll.
 * Changes for the app:
 * - The GPU is opened at the start of each signature or key and released at its end, so
 *   it holds no GPU memory between them (the camera shares that memory), and an app that
 *   is killed between them leaks none.
 * - p2mr_gpu_last() tells whether the last signature's or key's QPU work was used.
 * - Key generation (xs_gpu_begin_top()): the WOTS+ chains of the top layer's leaves, the
 *   same job as signing's for one layer, without FORS (below).
 * - One job at a time: a call that finds another thread's job running gets 0 and works
 *   on the ARM, and only the thread that began a job gets its leaves.
 * - Settings from the environment: P2MR_GPU=0 signs and makes keys on the ARM alone,
 *   P2MR_GPU_STATS=1 prints each job's GPU timings to stderr, and P2MR_GPU_TEST_FAIL=<n>
 *   makes one launch fail, to test the fallback (100: the WOTS+ PRF launch; 0 to 7: that
 *   unit's chain launch, below; 200 and 201: the first FORS chunk's PRF and F launches;
 *   202: the middle chunk's F launch).
 *
 * At the start of slh_sign(), xs_gpu_begin() learns every layer's tree address (the
 * message digest fixes them all) and starts a helper thread, while the signing thread
 * goes on with FORS. The helper thread:
 *   1. per FORS tree, runs the fors1_c8 kernel twice over the tree's 2^a leaves: the PRF
 *      from SK.seed into a buffer of their own, then F over those values in place. Each
 *      lane derives its ADRS words and tree index from the uniforms and its lane number,
 *      so the ARM writes nothing per leaf. Each tree's leaves are published to
 *      build_trees() as soon as they are in. Meanwhile it writes the ADRS words W0..W4 of
 *      the chains (in slices) and four rows of SK.seed into GPU memory;
 *   2. runs the 1-step kernel over all chains with W2 XORed to ADRS type WOTS_PRF and
 *      SK.seed as every lane's input: the chains' start values (PRF outputs), left in GPU
 *      memory; then zeroes the SK.seed rows;
 *   3. per unit, runs the 15-step kernel from those start values (the chains' ends,
 *      written over the start values) and copies the ends to ARM memory. A unit is a
 *      run of leaves: a layer when signing, and an eighth of the top layer in key
 *      generation, so that the ARM compresses one unit's leaves while the QPUs compute
 *      the next.
 * slh_fast.c builds the FORS trees from the leaves that xs_fors_leaves_impl() gives, and
 * gets each WOTS+ leaf's 35 chain ends from xs_wots_pk_impl(), waiting until its unit is
 * in. The public-key compression, the tree nodes, and the WOTS+ signatures stay on the
 * ARM. If anything on the GPU side fails, those two return 0 and the ARM computes the
 * leaves itself, so the output never changes. Key generation runs steps 2 and 3 for the
 * top layer's 512 leaves, which signing then takes from the saved leaves.
 *
 * Secrets: SK.seed (four 64-byte rows, zeroed right after the PRF launch), the FORS
 * secret values (between a chunk's two launches, overwritten in place by the leaves), and
 * the chains' start values (WOTS+ secret keys, overwritten in place by the chains' public
 * ends) pass through GPU memory, the QPUs' TMU and L2 caches, their registers, and the
 * VPM. After a failure everything that may still hold them is zeroed. What the QPUs leave
 * in their registers, the VPM, and the caches stays there until the next GPU program
 * overwrites it. The VideoCore firmware already controls the whole chip, so no new party
 * sees these values.
 *
 * Sleep before each poll: on the Pi Zero W's one core, every poll of the done rows takes
 * the core from the signing thread, so the helper first sleeps through most of each
 * launch's expected time.
 */
#include <pthread.h>
#include <stdarg.h>
#include <time.h>

#include <mbedtls/platform_util.h>

/* Errors from x_gpu_mbox.h: the first one only, unless P2MR_GPU_STATS is set */
static void xg_err(const char* fmt, ...);
#define X_GPU_ERR(...) xg_err(__VA_ARGS__)

#include "x_gpu_mbox.h"
#include "x_gpu_sha_code.h"
#include "x_slh_impl.h"

#define XG_LEN 35
#define XG_MAX_LAYERS 8
#define XG_MAX_UNITS XG_MAX_LAYERS
/* Key generation's chain launches: each launch costs about 1 ms of mailbox call, but
 * smaller ones let the ARM compress leaves sooner. On the Pi Zero W (2026-12-13), one
 * key took 78.7 ms in 1 launch, 70.4 in 2, 67.5 in 4, and 66.7 in 8. */
#define XG_KEYGEN_UNITS 8
_Static_assert(XG_KEYGEN_UNITS <= XG_MAX_UNITS, "key generation has too many units");
#define XG_QPUS 12
#define XG_TIMEOUT_MS 700
#define XG_T_WOTS_HASH 0u
#define XG_T_FORS_TREE 3u
#define XG_T_WOTS_PRF 5u
#define XG_T_FORS_PRF 6u

/* GPU memory layout (offsets in bytes) */
#define XG_OFF_CODE1 0x00000
#define XG_OFF_CODE15 0x08000
#define XG_OFF_SB1 0x10000
#define XG_OFF_SB15 0x10400
#define XG_OFF_UNIF1 0x10800
#define XG_OFF_UNIF15 0x11000
#define XG_OFF_CTRL1 0x11800
#define XG_OFF_CTRL15 0x11900
#define XG_OFF_DONE 0x11A00
#define XG_OFF_SK 0x12000
#define XG_OFF_BUF 0x13000
/* After the WOTS+ buffers (G.off_fcode, 4 KB aligned): */
#define XG_FOFF_SB 0x1000
#define XG_FOFF_UNIF 0x1400 /* 128 bytes per QPU */
#define XG_FOFF_CTRL 0x1C00
#define XG_FOFF_BUF 0x2000

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int open; /* the GPU is open for this signature */
    int last; /* p2mr_gpu_last() */
    int err_shown;
    x_gpu_t g;
    uint32_t cap_groups; /* chain groups that ends and stage have room for */
    uint32_t off_w, off_prf;
    uint32_t off_fcode, off_fbuf;
    const struct kernel *k1, *k15, *kf;
    /* the current job */
    pthread_t th;
    pthread_t owner; /* the thread that began the job, the only one served */
    int running;
    int failed;     /* a launch failed: wots_leaf() computes the GPU's leaves itself */
    uint32_t ready; /* leaves whose ends are in ARM memory, counted over the layers */
    int stats;
    int test_fail; /* P2MR_GPU_TEST_FAIL, or -1 */
    xs_ctx c;
    uint32_t nlayers, hp, leaves, groups;
    uint32_t layer0; /* the ADRS layer of the job's first layer */
    /* Per layer: its first leaf, counted over the layers */
    uint32_t g0[XG_MAX_LAYERS + 1];
    uint64_t trees[XG_MAX_LAYERS];
    /* Per chain launch: its first leaf, counted over the layers (multiples of 16) */
    uint32_t nunits;
    uint32_t u0[XG_MAX_UNITS + 1];
    uint32_t (*ends)[4];
    uint32_t* stage;
    /* FORS leaves on the QPUs for this signature */
    int fors;
    uint64_t fors_tree;
    uint32_t fors_kp, fors_n, fors_groups;
    uint32_t fors_chunk; /* groups per pair of FORS launches */
    uint32_t fors_ready; /* FORS leaves in, from the first */
    double t_begin, t_open, t_write, t_prf, t_chain, t_read, t_done, t_wait, t_launch, t_fors;
    /* the current launch's group steps and kind (0: one step, 1: 15), and per kind the
     * fewest seconds per group step measured so far */
    double work, rate[2];
    int kind;
} G = {.mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER};

static void xg_err(const char* fmt, ...)
{
    if (G.err_shown && !G.stats) {
        return;
    }
    G.err_shown = 1;
    va_list ap;
    va_start(ap, fmt);
    fputs("p2mr_signer GPU: ", stderr);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static double xg_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static const struct kernel* xg_kernel(const char* name)
{
    for (int i = 0; i < N_KERNELS; i++) {
        if (!strcmp(kernels[i].name, name)) {
            return &kernels[i];
        }
    }
    return NULL;
}

/* Opens the GPU for one signature, sized for `groups` groups of 16 chains and `fgroups`
 * groups of 16 FORS leaves, and writes the kernels. */
static int xg_open(uint32_t groups, uint32_t fgroups)
{
    G.k1 = xg_kernel("chain1_c8");
    G.k15 = xg_kernel("chain15_c8");
    G.kf = xg_kernel("fors1_c8");
    if (!G.k1 || !G.k15 || !G.kf || G.k1->insns * 8 > XG_OFF_CODE15 - XG_OFF_CODE1 ||
        G.k15->insns * 8 > XG_OFF_SB1 - XG_OFF_CODE15 || G.k1->nunif * 4 > 0x400 ||
        G.k15->nunif * 4 > 0x400 || G.kf->insns * 8 > XG_FOFF_SB ||
        G.kf->nunif * 4 > XG_FOFF_UNIF - XG_FOFF_SB) {
        return 0;
    }
    G.off_w = XG_OFF_BUF;
    G.off_prf = G.off_w + groups * 5 * 64;
    uint32_t size = (G.off_prf + groups * 4 * 64 + 4095) & ~4095u;
    G.off_fcode = size;
    G.off_fbuf = size + XG_FOFF_BUF;
    size = (G.off_fbuf + fgroups * 4 * 64 + 4095) & ~4095u;
    /* ARM-side buffers for the chain ends: kept from one signature to the next */
    if (groups > G.cap_groups) {
        free(G.ends);
        free(G.stage);
        G.ends = malloc((size_t)groups * 16 * 16);
        G.stage = aligned_alloc(64, (size_t)groups * 4 * 64);
        G.cap_groups = G.ends && G.stage ? groups : 0;
    }
    if (!G.cap_groups || x_gpu_open(&G.g, size)) {
        return 0;
    }
    volatile uint32_t* m = G.g.arm;
    for (int i = 0; i < 2 * G.k1->insns; i++) {
        m[XG_OFF_CODE1 / 4 + i] = G.k1->code[i];
    }
    for (int i = 0; i < 2 * G.k15->insns; i++) {
        m[XG_OFF_CODE15 / 4 + i] = G.k15->code[i];
    }
    for (int i = 0; i < G.k1->nunif; i++) {
        m[XG_OFF_SB1 / 4 + i] = G.k1->unif[i];
    }
    for (int i = 0; i < G.k15->nunif; i++) {
        m[XG_OFF_SB15 / 4 + i] = G.k15->unif[i];
    }
    for (int i = 0; i < 2 * G.kf->insns; i++) {
        m[G.off_fcode / 4 + i] = G.kf->code[i];
    }
    for (int i = 0; i < G.kf->nunif; i++) {
        m[(G.off_fcode + XG_FOFF_SB) / 4 + i] = G.kf->unif[i];
    }
    G.open = 1;
    return 1;
}

/* Starts one launch over groups g_first .. g_first + count - 1 (count >= 12) on 12 QPUs.
 * The firmware's execute call usually returns before the programs finish; xg_wait()
 * waits for every QPU's done row. */
static int xg_start(uint32_t off_code, uint32_t off_sb, uint32_t off_unif, uint32_t off_ctrl,
                    uint32_t off_m, uint32_t m_stride, uint32_t w2xor, uint32_t g_first,
                    uint32_t count)
{
    volatile uint32_t* m = G.g.arm;
    const uint32_t bus = G.g.bus;
    uint32_t g0 = g_first;
    for (uint32_t q = 0; q < XG_QPUS; q++) {
        const uint32_t ng = count * (q + 1) / XG_QPUS - count * q / XG_QPUS;
        volatile uint32_t* u = m + (off_unif + 64 * q) / 4;
        u[0] = bus + G.off_w + g0 * 5 * 64;
        u[1] = bus + off_m + g0 * m_stride;
        u[2] = m_stride;
        u[3] = bus + G.off_prf + g0 * 4 * 64;
        u[4] = ng;
        u[5] = bus + off_sb;
        u[6] = w2xor;
        for (int k = 0; k < 8; k++) {
            u[7 + k] = G.c.s0[k];
        }
        u[15] = bus + XG_OFF_DONE + 64 * q;
        m[(XG_OFF_DONE + 64 * q) / 4] = 0;
        m[off_ctrl / 4 + 2 * q] = bus + off_unif + 64 * q;
        m[off_ctrl / 4 + 2 * q + 1] = bus + off_code;
        g0 += ng;
    }
    G.kind = off_code == XG_OFF_CODE15 && G.k15->steps > 1;
    G.work = (double)count * (G.kind ? G.k15->steps : G.k1->steps);
    G.t_launch = xg_now();
    return x_gpu_execute(&G.g, XG_QPUS, bus + off_ctrl, 0, XG_TIMEOUT_MS) == 0;
}

/* Starts one FORS launch on 12 QPUs over groups g_first .. g_first + count - 1 of the
 * signature's FORS leaves (count >= 12): start values at off_m (group stride m_stride),
 * leaves (or PRF outputs) to the FORS buffer, ADRS type FORS_TREE XORed with w2xor. */
static int xg_start_fors(uint32_t off_m, uint32_t m_stride, uint32_t w2xor, uint32_t g_first,
                         uint32_t count)
{
    volatile uint32_t* m = G.g.arm;
    const uint32_t bus = G.g.bus;
    const uint32_t off_unif = G.off_fcode + XG_FOFF_UNIF, off_ctrl = G.off_fcode + XG_FOFF_CTRL;
    uint32_t a[5];
    xs_adrs_words(a, 0, G.fors_tree, XG_T_FORS_TREE, G.fors_kp, 0, 0);
    uint32_t g0 = g_first;
    for (uint32_t q = 0; q < XG_QPUS; q++) {
        const uint32_t ng = count * (q + 1) / XG_QPUS - count * q / XG_QPUS;
        volatile uint32_t* u = m + (off_unif + 128 * q) / 4;
        u[0] = g0 * 16; /* the tree index of this QPU's first lane */
        u[1] = bus + off_m + g0 * m_stride;
        u[2] = m_stride;
        u[3] = bus + G.off_fbuf + g0 * 4 * 64;
        u[4] = ng;
        u[5] = bus + G.off_fcode + XG_FOFF_SB;
        u[6] = w2xor;
        for (int k = 0; k < 8; k++) {
            u[7 + k] = 0; /* read and ignored: the compact kernel takes H from the step
                           * uniform block */
        }
        u[15] = bus + XG_OFF_DONE + 64 * q;
        for (int k = 0; k < 4; k++) {
            u[16 + k] = a[k];
        }
        m[(XG_OFF_DONE + 64 * q) / 4] = 0;
        m[off_ctrl / 4 + 2 * q] = bus + off_unif + 128 * q;
        m[off_ctrl / 4 + 2 * q + 1] = bus + G.off_fcode;
        g0 += ng;
    }
    G.kind = 0;
    G.work = count;
    G.t_launch = xg_now();
    return x_gpu_execute(&G.g, XG_QPUS, bus + off_ctrl, 0, XG_TIMEOUT_MS) == 0;
}

/* Waits for every QPU's done row. It first sleeps through most of the launch's expected
 * time (its group steps at the fastest rate seen for its kind of launch), so on one core
 * the helper wakes the signing thread less often. The fastest rate, not the last: a
 * completion seen late (the helper not scheduled, a slow mailbox call) must not lengthen
 * the next sleep, or the delays feed on themselves. */
static int xg_wait(void)
{
    volatile uint32_t* m = G.g.arm;
    const uint32_t bus = G.g.bus;
    const double rate = G.rate[G.kind];
    if (rate > 0) {
        const double left = G.t_launch + 0.85 * rate * G.work - xg_now();
        if (left > 0.0005) {
            const struct timespec ts = {0, (long)(left * 1e9)};
            nanosleep(&ts, NULL);
        }
    }
    for (;;) {
        int pending = 0;
        for (uint32_t q = 0; q < XG_QPUS; q++) {
            if (m[(XG_OFF_DONE + 64 * q) / 4] != bus + XG_OFF_DONE + 64 * q) {
                pending = 1;
            }
        }
        if (!pending) {
            const double r = (xg_now() - G.t_launch) / G.work;
            if (G.rate[G.kind] <= 0 || r < G.rate[G.kind]) {
                G.rate[G.kind] = r;
            }
            return 1;
        }
        if (xg_now() - G.t_launch > 0.9) {
            return 0;
        }
        const struct timespec ts = {0, 200000};
        nanosleep(&ts, NULL);
    }
}

/* Copies the ends of groups g_first .. g_first + count - 1 into G.ends, chain-major. */
static void xg_read(uint32_t g_first, uint32_t count)
{
    x_gpu_copy_in(G.stage + g_first * 64, G.g.arm + G.off_prf / 4 + g_first * 64,
                  (size_t)count * 64);
    for (uint32_t gi = g_first; gi < g_first + count; gi++) {
        for (int w = 0; w < 4; w++) {
            for (int l = 0; l < 16; l++) {
                G.ends[gi * 16 + l][w] = G.stage[gi * 64 + w * 16 + l];
            }
        }
    }
}

/* Writes the ADRS words W0..W4 of the chains (type WOTS_HASH, hash address 0) for groups
 * up to `to`, in the order of the leaves (layer, then key pair), resuming where the last
 * call stopped. */
typedef struct {
    uint32_t gi, layer, kp, ch;
} xg_adrs_pos;

static void xg_write_adrs(xg_adrs_pos* p, uint32_t to)
{
    volatile uint32_t* m = G.g.arm;
    for (; p->gi < to && p->gi < G.groups; p->gi++) {
        volatile uint32_t* d = m + (G.off_w + p->gi * 5 * 64) / 4;
        for (uint32_t l = 0; l < 16; l++) {
            uint32_t a[5] = {0, 0, 0, 0, 0};
            if (p->layer < G.nlayers) {
                xs_adrs_words(a, G.layer0 + p->layer, G.trees[p->layer], XG_T_WOTS_HASH, p->kp,
                              p->ch, 0);
            }
            for (int r = 0; r < 5; r++) {
                d[r * 16 + l] = a[r];
            }
            if (++p->ch == XG_LEN) {
                p->ch = 0;
                if (++p->kp >= G.leaves) {
                    p->layer++;
                    p->kp = 0;
                }
            }
        }
    }
}

static void* xg_job(void* arg)
{
    (void)arg;
    volatile uint32_t* m = G.g.arm;
    const double t0 = xg_now();
    int ok = 1;
    /* SK.seed rows (the PRF launches' start values) and the midstate in the step uniform
     * blocks of the compact kernels */
    for (int r = 0; r < 4; r++) {
        for (int l = 0; l < 16; l++) {
            m[(XG_OFF_SK + r * 64) / 4 + l] = G.c.sk_seed[r];
        }
    }
    const struct kernel* ks[3] = {G.k1, G.k15, G.kf};
    const uint32_t sbs[3] = {XG_OFF_SB1, XG_OFF_SB15, G.off_fcode + XG_FOFF_SB};
    for (int k = 0; k < (G.fors ? 3 : 2); k++) {
        for (int i = 0; i < ks[k]->nunif; i++) {
            const int hk = ks[k]->hmap[i];
            if (hk >= 0) {
                m[sbs[k] / 4 + i] = hk == 8 ? G.c.s0[1] ^ G.c.s0[2] : G.c.s0[hk];
            }
        }
    }
    /* FORS, tree by tree: the PRF launch, then F over its outputs in place (the leaves
     * replace the FORS secret values), each tree published to build_trees() as soon as
     * its leaves are in. The chains' ADRS words are written in slices while the launches
     * run. */
    xg_adrs_pos ap = {0, 0, 0, 0};
    if (G.fors) {
        const uint32_t nc = (G.fors_groups + G.fors_chunk - 1) / G.fors_chunk;
        uint32_t slice = (G.groups + 2 * nc - 1) / (2 * nc);
        for (uint32_t ci = 0; ci < nc && ok; ci++) {
            const uint32_t g_first = ci * G.fors_chunk;
            const uint32_t cnt = G.fors_groups - g_first < G.fors_chunk
                                     ? G.fors_groups - g_first
                                     : G.fors_chunk;
            ok = !(G.test_fail == 200 && ci == 0) &&
                 xg_start_fors(XG_OFF_SK, 0, (XG_T_FORS_PRF ^ XG_T_FORS_TREE) << 16, g_first,
                               cnt);
            xg_write_adrs(&ap, ap.gi + slice);
            ok = ok && xg_wait();
            ok = ok && !(G.test_fail == 201 && ci == 0) &&
                 !(G.test_fail == 202 && ci == nc / 2) &&
                 xg_start_fors(G.off_fbuf, 4 * 64, 0, g_first, cnt);
            xg_write_adrs(&ap, ap.gi + slice);
            ok = ok && xg_wait();
            pthread_mutex_lock(&G.mu);
            if (ok) {
                G.fors_ready = (g_first + cnt) * 16;
            } else {
                __atomic_store_n(&G.failed, 1, __ATOMIC_RELAXED);
            }
            pthread_cond_broadcast(&G.cv);
            pthread_mutex_unlock(&G.mu);
        }
        if (!ok) {
            /* FORS secret values may be left past the published leaves */
            for (uint32_t i = G.fors_ready * 4; i < G.fors_groups * 64; i++) {
                m[G.off_fbuf / 4 + i] = 0;
            }
        }
        G.t_fors = xg_now() - G.t_begin;
    }
    xg_write_adrs(&ap, G.groups);
    G.t_write = xg_now() - t0;
    const double t1 = xg_now();
    /* PRF for every chain: W2 ^ (WOTS_PRF << 16) turns type 0 into type 5; SK.seed in
     * every lane (group stride 0) */
    ok = ok && G.test_fail != 100 &&
         xg_start(XG_OFF_CODE1, XG_OFF_SB1, XG_OFF_UNIF1, XG_OFF_CTRL1, XG_OFF_SK, 0,
                  XG_T_WOTS_PRF << 16, 0, G.groups) &&
         xg_wait();
    for (int i = 0; i < 64; i++) {
        m[XG_OFF_SK / 4 + i] = 0;
    }
    const double t2 = xg_now();
    G.t_prf = t2 - t1;
    G.t_chain = G.t_read = 0;
    /* chains, one launch per unit, 15 steps from the PRF outputs: each group reads its
     * four rows before it writes its ends over them. The next unit's launch starts
     * before this unit's ends are copied out. */
    uint32_t s = 0;
    if (ok) {
        ok = (int)s != G.test_fail &&
             xg_start(XG_OFF_CODE15, XG_OFF_SB15, XG_OFF_UNIF15, XG_OFF_CTRL15, G.off_prf,
                      4 * 64, 0, G.u0[s] * XG_LEN / 16, (G.u0[s + 1] - G.u0[s]) * XG_LEN / 16);
    }
    while (ok && s < G.nunits) {
        const double a0 = xg_now();
        ok = xg_wait();
        const double a1 = xg_now();
        const uint32_t nx = s + 1;
        int next_ok = 1;
        if (ok && nx < G.nunits) {
            next_ok = (int)nx != G.test_fail &&
                      xg_start(XG_OFF_CODE15, XG_OFF_SB15, XG_OFF_UNIF15, XG_OFF_CTRL15,
                               G.off_prf, 4 * 64, 0, G.u0[nx] * XG_LEN / 16,
                               (G.u0[nx + 1] - G.u0[nx]) * XG_LEN / 16);
        }
        const double a2 = xg_now();
        if (ok) {
            xg_read(G.u0[s] * XG_LEN / 16, (G.u0[s + 1] - G.u0[s]) * XG_LEN / 16);
        }
        G.t_chain += a1 - a0;
        G.t_read += xg_now() - a2;
        pthread_mutex_lock(&G.mu);
        if (ok) {
            G.ready = G.u0[nx];
        }
        pthread_cond_broadcast(&G.cv);
        pthread_mutex_unlock(&G.mu);
        ok = ok && next_ok;
        s = nx;
    }
    if (!ok) {
        /* WOTS+ secret keys may be left: clear the start values */
        for (uint32_t i = 0; i < G.groups * 64; i++) {
            m[G.off_prf / 4 + i] = 0;
        }
        pthread_mutex_lock(&G.mu);
        __atomic_store_n(&G.failed, 1, __ATOMIC_RELAXED);
        pthread_cond_broadcast(&G.cv);
        pthread_mutex_unlock(&G.mu);
    }
    G.t_done = xg_now() - G.t_begin;
    return NULL;
}

/* Whether this call can start a job: the GPU is not turned off and no other thread's
 * job is running. Called with G.mu held. */
static int xg_may_begin(void)
{
    if (G.open) {
        return 0;
    }
    G.nlayers = 0;
    G.nunits = 0;
    G.fors = 0;
    G.running = 0;
    G.last = 0;
    G.stats = getenv("P2MR_GPU_STATS") != NULL;
    const char* on = getenv("P2MR_GPU");
    return !(on && atoi(on) == 0);
}

/* Opens the GPU for nl layers of `leaves` leaves and fgroups FORS groups, and starts the
 * helper thread. The caller has already set the job's layer addresses, units, and FORS
 * fields. Called with G.mu held; returns 1 when the QPUs took the job. */
static int xg_begin_job(const xs_ctx* c, uint32_t nl, uint32_t leaves, uint32_t fgroups)
{
    G.t_begin = xg_now();
    G.owner = pthread_self();
    /* x_gpu_open() cleans up after itself when it fails */
    if (!xg_open(nl * leaves * XG_LEN / 16, fgroups)) {
        G.open = 0;
        G.nlayers = 0;
        G.nunits = 0;
        G.fors = 0;
        return 0;
    }
    G.t_open = xg_now() - G.t_begin;
    for (uint32_t l = 0; l <= nl; l++) {
        G.g0[l] = l * leaves;
    }
    const char* tf = getenv("P2MR_GPU_TEST_FAIL");
    G.test_fail = tf ? atoi(tf) : -1;
    G.c = *c;
    G.leaves = leaves;
    G.groups = G.g0[nl] * XG_LEN / 16;
    G.nlayers = nl;
    G.ready = 0;
    G.failed = 0;
    G.t_wait = 0;
    G.t_fors = 0;
    G.running = pthread_create(&G.th, NULL, xg_job, NULL) == 0;
    if (!G.running) {
        G.nlayers = 0;
        G.nunits = 0;
        G.fors = 0;
        mbedtls_platform_zeroize(&G.c, sizeof(G.c));
        x_gpu_close(&G.g);
        G.open = 0;
    }
    return G.running;
}

/* Signing: the FORS leaves and the hypertree's leaves below the top layer (all of them
 * when top_cached is 0). Returns 1 when the QPUs took the job, 0 when the ARM does it
 * all. */
int xs_gpu_begin(const xs_ctx* c, uint32_t d, uint32_t hp, uint64_t i_tree, int top_cached,
                 uint32_t i_leaf, uint32_t k, uint32_t a)
{
    pthread_mutex_lock(&G.mu);
    const uint32_t nl = top_cached ? d - 1 : d;
    const uint32_t leaves = 1u << hp;
    /* FORS leaves: k 2^a of them, in groups of 16, at least one group per QPU, and in
     * chunks of one tree */
    const uint32_t fgroups = a >= 8 && a <= 16 && k <= 64 ? (k << a) / 16 : 0;
    if (!xg_may_begin() || d < 2 || nl < 1 || nl > XG_MAX_LAYERS || hp < 4 || hp > 12 ||
        fgroups < XG_QPUS) {
        pthread_mutex_unlock(&G.mu);
        return 0;
    }
    G.layer0 = 0;
    G.hp = hp;
    for (uint32_t l = 0; l < nl; l++) {
        G.trees[l] = hp * l >= 64 ? 0 : i_tree >> (hp * l);
    }
    /* one chain launch per layer */
    G.nunits = nl;
    for (uint32_t l = 0; l <= nl; l++) {
        G.u0[l] = l * leaves;
    }
    G.fors = 1;
    G.fors_tree = i_tree;
    G.fors_kp = i_leaf;
    G.fors_n = k << a;
    G.fors_groups = fgroups;
    G.fors_ready = 0;
    G.fors_chunk = (1u << a) / 16;
    const int ok = xg_begin_job(c, nl, leaves, fgroups);
    pthread_mutex_unlock(&G.mu);
    return ok;
}

/* Key generation: the 2^hp leaves of the top layer's one tree (tree address 0) at ADRS
 * layer `layer`, in XG_KEYGEN_UNITS chain launches. Returns 1 when the QPUs took the
 * job, 0 when the ARM does it all. */
int xs_gpu_begin_top(const xs_ctx* c, uint32_t layer, uint32_t hp)
{
    pthread_mutex_lock(&G.mu);
    const uint32_t leaves = 1u << hp;
    /* each unit a multiple of 16 leaves, so of 16 chains, and at least one group per
     * QPU */
    if (!xg_may_begin() || hp < 4 || hp > 12 || leaves % (16 * XG_KEYGEN_UNITS) != 0) {
        pthread_mutex_unlock(&G.mu);
        return 0;
    }
    G.layer0 = layer;
    G.hp = hp;
    G.trees[0] = 0;
    G.nunits = XG_KEYGEN_UNITS;
    for (uint32_t u = 0; u <= XG_KEYGEN_UNITS; u++) {
        G.u0[u] = u * (leaves / XG_KEYGEN_UNITS);
    }
    const int ok = xg_begin_job(c, 1, leaves, 0);
    pthread_mutex_unlock(&G.mu);
    return ok;
}

/* Whether the calling thread's job is the one running. Called with G.mu held. */
static int xg_mine(void)
{
    return G.open && pthread_equal(G.owner, pthread_self());
}

/* Whether any job is open, without the lock: the ARM-only path asks for every leaf. A
 * job that this thread began was opened before it asks, so 0 means none of its own. */
static int xg_any_open(void)
{
    return __atomic_load_n(&G.open, __ATOMIC_ACQUIRE);
}

int xs_fors_leaves_impl(uint64_t tree, uint32_t kp, uint32_t g0, uint32_t count,
                        uint32_t (*out)[4])
{
    if (!xg_any_open()) {
        return 0;
    }
    pthread_mutex_lock(&G.mu);
    if (!xg_mine() || !G.fors || G.fors_tree != tree || G.fors_kp != kp || g0 % 16 ||
        count % 16 || !count || g0 + count > G.fors_n) {
        pthread_mutex_unlock(&G.mu);
        return 0;
    }
    if (G.fors_ready < g0 + count && !G.failed) {
        const double w0 = xg_now();
        while (G.fors_ready < g0 + count && !G.failed) {
            pthread_cond_wait(&G.cv, &G.mu);
        }
        G.t_wait += xg_now() - w0;
    }
    const int ok = G.fors_ready >= g0 + count;
    pthread_mutex_unlock(&G.mu);
    if (!ok) {
        return 0;
    }
    /* the leaves of groups g0 / 16 on: 4 rows of 16 lanes per group */
    uint32_t* st = aligned_alloc(64, (size_t)count * 16);
    if (!st) {
        return 0;
    }
    x_gpu_copy_in(st, G.g.arm + G.off_fbuf / 4 + g0 * 4, (size_t)count * 4);
    for (uint32_t i = 0; i < count; i++) {
        for (int w = 0; w < 4; w++) {
            out[i][w] = st[(i / 16) * 64 + w * 16 + i % 16];
        }
    }
    free(st);
    return 1;
}

int xs_wots_pk_impl(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp, uint8_t* pk)
{
    (void)c;
    if (!xg_any_open()) {
        return 0;
    }
    pthread_mutex_lock(&G.mu);
    const uint32_t li = layer - G.layer0;
    if (!xg_mine() || layer < G.layer0 || li >= G.nlayers || G.trees[li] != tree ||
        kp >= G.leaves) {
        pthread_mutex_unlock(&G.mu);
        return 0;
    }
    const uint32_t leaf = G.g0[li] + kp;
    if (!G.failed && G.ready <= leaf) {
        const double w0 = xg_now();
        while (!G.failed && G.ready <= leaf) {
            pthread_cond_wait(&G.cv, &G.mu);
        }
        G.t_wait += xg_now() - w0;
    }
    const int ok = !G.failed;
    pthread_mutex_unlock(&G.mu);
    if (!ok) {
        return 0;
    }
    const uint32_t base = leaf * XG_LEN;
    for (uint32_t ch = 0; ch < XG_LEN; ch++) {
        for (int w = 0; w < 4; w++) {
            const uint32_t v = G.ends[base + ch][w];
            pk[16 * ch + 4 * w] = (uint8_t)(v >> 24);
            pk[16 * ch + 4 * w + 1] = (uint8_t)(v >> 16);
            pk[16 * ch + 4 * w + 2] = (uint8_t)(v >> 8);
            pk[16 * ch + 4 * w + 3] = (uint8_t)v;
        }
    }
    return 1;
}

void xs_gpu_end(void)
{
    pthread_mutex_lock(&G.mu);
    const int mine = xg_mine();
    pthread_mutex_unlock(&G.mu);
    if (!mine) {
        return;
    }
    if (G.running) {
        pthread_join(G.th, NULL);
        G.running = 0;
        G.last = G.failed ? 2 : 1;
    }
    pthread_mutex_lock(&G.mu);
    /* After a clean run every secret in the buffer has been overwritten (SK.seed rows
     * zeroed, FORS secret values and WOTS+ secret keys replaced in place by public
     * values), so only a failed run pays for zeroing the 3.8 MB */
    const double z0 = xg_now();
    x_gpu_close_zero(&G.g, G.last != 1);
    G.open = 0;
    if (G.stats) {
        fprintf(stderr,
                "p2mr_signer GPU (%s): open %.2f ms, FORS leaves in %.2f ms, ADRS written "
                "%.2f ms after open, PRF launch %.2f ms, chain launches %.2f ms, reads %.2f "
                "ms, QPUs done %.2f ms and %s %.2f ms after begin, ARM waited %.2f ms, close "
                "%.2f ms, %s\n",
                G.fors ? "signature" : "key", G.t_open * 1e3, G.t_fors * 1e3,
                G.t_write * 1e3, G.t_prf * 1e3,
                G.t_chain * 1e3, G.t_read * 1e3, G.t_done * 1e3,
                G.fors ? "signature" : "key", (z0 - G.t_begin) * 1e3, G.t_wait * 1e3,
                (xg_now() - z0) * 1e3, G.failed ? "FAILED (ARM fallback)" : "ok");
    }
    G.nlayers = 0;
    G.nunits = 0;
    G.fors = 0;
    mbedtls_platform_zeroize(&G.c, sizeof(G.c));
    pthread_mutex_unlock(&G.mu);
}

/* Whether the last SHRINCS signature or key used the QPUs: 0 no (the ARM worked alone),
 * 1 yes, 2 they failed partway and the ARM finished the work. */
int p2mr_gpu_last(void)
{
    return G.last;
}
