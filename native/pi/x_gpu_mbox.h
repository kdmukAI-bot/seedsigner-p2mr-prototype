/*
 * VideoCore IV QPU access from user space on Raspberry Pi OS kernels with /dev/vcio
 * (the Pi Zero 2 W's SeedSigner OS image, and the Pi Zero W's dev kernel with
 * CONFIG_BCM_VCIO). Mailbox property calls through /dev/vcio, GPU memory from the
 * firmware's heap (gpu_mem), mapped through /dev/mem.
 *
 * From pq-sig-bench (MIT, kdmukai), harness/linux/x_gpu/x_gpu_mbox.h (2026-12-11).
 * Changes: errors go through X_GPU_ERR(), which the includer may define (xs_gpu.c prints
 * only the first one), and x_gpu_close() can leave the buffer unzeroed when the caller
 * has already cleared everything secret in it.
 *
 * Safety rules kept here:
 *  - GPU memory is allocated in the same bus alias as the ARM's own view of SDRAM, so the
 *    QPUs and the ARM agree on what memory holds without cache maintenance:
 *      0xC0000000 (BCM2837, Pi Zero 2 W: the ARM bypasses the VideoCore L2):
 *        MEM_FLAG_DIRECT, uncached; fixed for ARMv7 and later builds, as measured on
 *        the Pi Zero 2 W;
 *      0x80000000 (BCM2835, Pi Zero W: the ARM goes through the VideoCore L2):
 *        MEM_FLAG_COHERENT, so the QPUs' loads and stores go through the same L2.
 *        ARMv6 builds read the alias from the alias the kernel gives DMA masters
 *        (/proc/device-tree/soc/dma-ranges).
 *    With MEM_FLAG_DIRECT on the Pi Zero W, the QPUs would read and write SDRAM behind
 *    the L2 that the ARM's accesses go through. The ARM maps the block uncached either
 *    way (the page is not System RAM), and the lock result's alias is checked.
 *  - The physical range is checked to lie inside the firmware's own memory (the VC
 *    memory property, above the ARM's System RAM) before it is mapped, so a bad lock
 *    result can never map ARM RAM or a peripheral.
 *  - Every execute call carries a firmware timeout, kept well under the kernel's 1 s
 *    wait for a mailbox reply (rpi_firmware_transaction() waits HZ).
 *  - x_gpu_close() zeroes the buffer before it unlocks and frees it, then disables the
 *    QPUs (x_gpu_close_zero(g, 0) skips the zeroing).
 */
#ifndef X_GPU_MBOX_H
#define X_GPU_MBOX_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#define X_GPU_IOCTL_MBOX_PROPERTY _IOWR(100, 0, char *)
#define X_GPU_MEM_FLAG_DIRECT (1u << 2)
#define X_GPU_MEM_FLAG_COHERENT (2u << 2)
#define X_GPU_MEM_FLAG_ZERO (1u << 4)
#define X_GPU_BUS_TO_PHYS(x) ((x) & ~0xC0000000u)

#ifndef X_GPU_ERR
#define X_GPU_ERR(...) fprintf(stderr, __VA_ARGS__)
#endif

/* Data synchronization barrier: dsb from ARMv7 on; the CP15 operation on the ARM1176. */
#if defined(__ARM_ARCH) && __ARM_ARCH >= 7
#define X_GPU_DSB() __asm__ volatile("dsb" ::: "memory")
#else
#define X_GPU_DSB() __asm__ volatile("mcr p15, 0, %0, c7, c10, 4" ::"r"(0) : "memory")
#endif

typedef struct {
    int mb;
    int memfd;
    uint32_t handle;
    uint32_t bus;
    uint32_t size;
    volatile uint32_t *arm;
    int enabled;
    uint32_t alias; /* bus alias of the block: 0xC0000000 or 0x80000000 */
} x_gpu_t;

static int x_gpu_property(int mb, uint32_t tag, uint32_t *words, unsigned n_in,
                          unsigned n_out)
{
    uint32_t p[32];
    unsigned i = 0, k, nbuf = n_in > n_out ? n_in : n_out;
    p[i++] = 0;
    p[i++] = 0;
    p[i++] = tag;
    p[i++] = 4 * nbuf;
    p[i++] = 4 * n_in;
    for (k = 0; k < nbuf; k++)
        p[i++] = k < n_in ? words[k] : 0;
    p[i++] = 0;
    p[0] = i * 4;
    if (ioctl(mb, X_GPU_IOCTL_MBOX_PROPERTY, p) < 0) {
        X_GPU_ERR("mailbox tag 0x%x: ioctl failed: %s\n", tag, strerror(errno));
        return -1;
    }
    if (p[1] != 0x80000000u || !(p[4] & 0x80000000u)) {
        X_GPU_ERR("mailbox tag 0x%x: status 0x%08x, tag response 0x%08x\n", tag,
                p[1], p[4]);
        return -1;
    }
    for (k = 0; k < n_out; k++)
        words[k] = p[5 + k];
    return 0;
}

static int x_gpu_qpu_enable(int mb, uint32_t enable)
{
    uint32_t w[1] = {enable};
    if (x_gpu_property(mb, 0x30012, w, 1, 1))
        return -1;
    return (int)w[0];
}

/* Returns 0 on success, 0x80000000 on timeout, or -1 if the call itself failed. */
static long x_gpu_execute(x_gpu_t *g, uint32_t nqpu, uint32_t control_bus, uint32_t noflush,
                          uint32_t timeout_ms)
{
    uint32_t w[4] = {nqpu, control_bus, noflush, timeout_ms};
    X_GPU_DSB();
    if (x_gpu_property(g->mb, 0x30011, w, 4, 1))
        return -1;
    X_GPU_DSB();
    return (long)w[0];
}

/* Copies `words` words (a multiple of 16) from the uncached GPU mapping into ARM memory
 * in wide loads: 16-byte NEON loads where there is NEON (both pointers 16-byte aligned),
 * eight-register ldm and stm on the ARM1176 (both pointers 4-byte aligned). */
static void x_gpu_copy_in(uint32_t *dst, volatile const uint32_t *src, size_t words)
{
    const uint32_t *s = (const uint32_t *)src;
#if defined(__ARM_NEON)
    for (size_t i = 0; i < words; i += 16) {
        uint32x4_t a = vld1q_u32(s + i), b = vld1q_u32(s + i + 4);
        uint32x4_t c = vld1q_u32(s + i + 8), d = vld1q_u32(s + i + 12);
        vst1q_u32(dst + i, a);
        vst1q_u32(dst + i + 4, b);
        vst1q_u32(dst + i + 8, c);
        vst1q_u32(dst + i + 12, d);
    }
#elif defined(__arm__)
    for (size_t i = 0; i < words; i += 8) {
        __asm__ volatile("ldm %0, {r3, r4, r5, r6, r7, r8, r9, r10}\n\t"
                         "stm %1, {r3, r4, r5, r6, r7, r8, r9, r10}"
                         :
                         : "r"(s + i), "r"(dst + i)
                         : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "memory");
    }
#else
    for (size_t i = 0; i < words; i++)
        dst[i] = src[i];
#endif
}

/* The bus alias of the ARM's view of SDRAM: the first bus address of the SoC node's
 * dma-ranges. 0 if it cannot be read. */
static uint32_t x_gpu_dma_alias(void)
{
    unsigned char b[4];
    FILE *f = fopen("/proc/device-tree/soc/dma-ranges", "rb");
    uint32_t a = 0;
    if (!f)
        return 0;
    if (fread(b, 1, 4, f) == 4)
        a = ((uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]) &
            0xC0000000u;
    fclose(f);
    return a;
}

/* The firmware's memory (tag 0x00010006: base and size, physical). 0 on success. */
static int x_gpu_vc_mem(int mb, uint32_t *base, uint32_t *size)
{
    uint32_t w[2] = {0, 0};
    if (x_gpu_property(mb, 0x00010006, w, 0, 2))
        return -1;
    *base = w[0];
    *size = w[1];
    return 0;
}

/* Highest ARM RAM address + 1, from /proc/iomem's System RAM lines. */
static uint32_t x_gpu_arm_top(void)
{
    FILE *f = fopen("/proc/iomem", "r");
    char line[256];
    uint32_t top = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long a, b;
        if (line[0] != ' ' && strstr(line, "System RAM") &&
            sscanf(line, "%lx-%lx", &a, &b) == 2 && b + 1 > top)
            top = (uint32_t)(b + 1);
    }
    fclose(f);
    return top;
}

static void x_gpu_close_zero(x_gpu_t *g, int zero);
#define x_gpu_close(g) x_gpu_close_zero(g, 1)

static int x_gpu_open(x_gpu_t *g, uint32_t size)
{
    uint32_t w[3], phys, arm_top, vc_base = 0, vc_size = 0, flags;
    memset(g, 0, sizeof *g);
    g->mb = -1;
    g->memfd = -1;
    g->mb = open("/dev/vcio", O_RDWR);
    if (g->mb < 0) {
        X_GPU_ERR("/dev/vcio: %s\n", strerror(errno));
        return -1;
    }
    if (x_gpu_qpu_enable(g->mb, 1) != 0) {
        X_GPU_ERR("qpu enable failed\n");
        x_gpu_close(g);
        return -1;
    }
    g->enabled = 1;
#if defined(__ARM_ARCH) && __ARM_ARCH >= 7
    g->alias = 0xC0000000u;
#else
    g->alias = x_gpu_dma_alias();
#endif
    if (g->alias == 0xC0000000u) {
        flags = X_GPU_MEM_FLAG_DIRECT;
    } else if (g->alias == 0x80000000u) {
        flags = X_GPU_MEM_FLAG_COHERENT;
    } else {
        X_GPU_ERR("gpu mem: no allocation flag for the ARM's bus alias 0x%08x\n",
                g->alias);
        x_gpu_close(g);
        return -1;
    }
    if (x_gpu_vc_mem(g->mb, &vc_base, &vc_size) || vc_size == 0) {
        X_GPU_ERR("gpu mem: VC memory query failed\n");
        x_gpu_close(g);
        return -1;
    }
    w[0] = size;
    w[1] = 4096;
    w[2] = flags | X_GPU_MEM_FLAG_ZERO;
    if (x_gpu_property(g->mb, 0x3000c, w, 3, 1) || w[0] == 0) {
        X_GPU_ERR("gpu mem alloc of %u bytes failed\n", size);
        x_gpu_close(g);
        return -1;
    }
    g->handle = w[0];
    w[0] = g->handle;
    if (x_gpu_property(g->mb, 0x3000d, w, 1, 1) || w[0] == 0) {
        X_GPU_ERR("gpu mem lock failed\n");
        x_gpu_close(g);
        return -1;
    }
    g->bus = w[0];
    g->size = size;
    phys = X_GPU_BUS_TO_PHYS(g->bus);
    arm_top = x_gpu_arm_top();
    if ((g->bus & 0xC0000000u) != g->alias || arm_top == 0 || phys < arm_top ||
        phys < vc_base || (uint64_t)phys + size > (uint64_t)vc_base + vc_size) {
        fprintf(stderr,
                "gpu mem: unexpected bus address 0x%08x (alias 0x%08x, ARM RAM ends at "
                "0x%08x, VC memory 0x%08x + 0x%08x)\n",
                g->bus, g->alias, arm_top, vc_base, vc_size);
        x_gpu_close(g);
        return -1;
    }
    g->memfd = open("/dev/mem", O_RDWR | O_SYNC);
    if (g->memfd < 0) {
        X_GPU_ERR("/dev/mem: %s\n", strerror(errno));
        x_gpu_close(g);
        return -1;
    }
    g->arm = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, g->memfd, phys);
    if (g->arm == MAP_FAILED) {
        X_GPU_ERR("mmap: %s\n", strerror(errno));
        g->arm = NULL;
        x_gpu_close(g);
        return -1;
    }
    return 0;
}

/* Unmaps, unlocks, and frees the buffer, then disables the QPUs. zero: overwrite the
 * buffer first. */
static void x_gpu_close_zero(x_gpu_t *g, int zero)
{
    uint32_t w[1];
    if (g->arm) {
        for (uint32_t i = 0; zero && i < g->size / 4; i++)
            g->arm[i] = 0;
        X_GPU_DSB();
        munmap((void *)g->arm, g->size);
        g->arm = NULL;
    }
    if (g->memfd >= 0)
        close(g->memfd);
    g->memfd = -1;
    if (g->bus) {
        w[0] = g->handle;
        x_gpu_property(g->mb, 0x3000e, w, 1, 1);
        g->bus = 0;
    }
    if (g->handle) {
        w[0] = g->handle;
        x_gpu_property(g->mb, 0x3000f, w, 1, 1);
        g->handle = 0;
    }
    if (g->enabled) {
        x_gpu_qpu_enable(g->mb, 0);
        g->enabled = 0;
    }
    if (g->mb >= 0)
        close(g->mb);
    g->mb = -1;
}

#endif
