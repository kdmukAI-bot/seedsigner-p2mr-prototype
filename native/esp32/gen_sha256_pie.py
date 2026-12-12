"""
Writes native/esp32/sha256_pie.S: four SHA-256 compressions at once in the ESP32-P4's PIE
(its vector extension), one in each 32-bit lane of the 128-bit registers q0 to q7. The
second core uses it while the first drives the SHA unit.

    void p2mr_sha4_compress(uint32_t st[32], uint32_t w[256], uint32_t ae[544]);
    void p2mr_sha4_compress16(uint32_t out[16], const uint32_t h0[32], uint32_t w[256],
                              uint32_t ae[544]);
    void p2mr_sha4_clear(void);

    void p2mr_sha4_compress16_r4(uint32_t out[16], const uint32_t h0[32],
                                 const uint32_t st4[32], uint32_t w[256],
                                 uint32_t ae[544]);

A vector is four words, one per lane, 16 bytes. p2mr_sha4_compress() updates the state st
(8 vectors, the words a to h) in place. p2mr_sha4_compress16() starts from the state h0
and writes only the first 4 words of the result to out (a 16-byte hash in each lane).
p2mr_sha4_compress16_r4() does the same, but starts at round 4 from st4, the state after
rounds 0 to 3 (which depend only on h0 and block words 0 to 3, so the caller can compute
them once for many blocks that share those words); w must still hold all 16 words. w is
64 vectors: the caller puts the block's 16 words in the first 16, and the rest is scratch
for the message schedule. ae is scratch, 68 pairs of vectors. Words are SHA-256's own
values, not byte swapped. Every pointer must be 16-byte aligned. Both compressions leave
q0 to q7 at zero, and p2mr_sha4_clear() sets them to zero.

The assembler (ESP-IDF v5.5.5) only takes the saturating forms of the 32-bit add and left
shift, and only the dynamic rounding mode of the right shift, so those three are written
as words with the saturation bit clear and rounding mode 0. On the chip (revision v3.2)
the add and the left shift then wrap, and the right shift is logical.

Shift amounts come from the PIE's SAR register, which esp.movx.w.sar loads from a general
register. The PIE's instructions encode only x8 to x15 and x24 to x31 (the register
number's bit 3 is fixed at 1), so those 16 hold the pointers and the shift amounts: the
message schedule's 10 amounts and 5 pointers, then the rounds' 12 amounts and 4 pointers.

    python3 native/esp32/gen_sha256_pie.py
"""
import os

# The general registers the PIE can name
SCHED_AMOUNTS = [7, 25, 18, 14, 3, 17, 15, 19, 13, 10]
SCHED_REGS = ["a5", "s0", "s1", "s8", "s9", "s10", "s11", "t3", "t4", "t5"]
ROUND_AMOUNTS = [6, 26, 11, 21, 25, 7, 2, 30, 13, 19, 22, 10]
ROUND_REGS = ["a4", "a5", "s0", "s1", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"]
SREG = {}

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2]

out = []


def e(s):
    out.append("    " + s)


def sar(n):
    e(f"esp.movx.w.sar {SREG[n]}")


def vsr(d, s):
    e(f"VSR {d}, {s}")


def vsl(d, s):
    e(f"VSL {d}, {s}")


def add(d, x, y):
    e(f"VADD {d}, {x}, {y}")


def xor(d, x, y):
    e(f"esp.xorq q{d}, q{x}, q{y}")


def andq(d, x, y):
    e(f"esp.andq q{d}, q{x}, q{y}")


def vld(q, p, inc=16):
    e(f"esp.vld.128.ip q{q}, {p}, {inc}")


def vst(q, p, inc=16):
    e(f"esp.vst.128.ip q{q}, {p}, {inc}")


def vldbc(q, p):
    e(f"esp.vldbc.32.ip q{q}, {p}, 4")


def rot_xor(acc, scratch, src, rights, shift_right_only=()):
    """acc = XOR of ROTR(src, r) for r in rights, and SHR(src, s) for s in
    shift_right_only. The first part goes straight into acc."""
    parts = []
    for r in rights:
        parts.append(("r", r))
        parts.append(("l", 32 - r))
    for s in shift_right_only:
        parts.append(("r", s))
    first = True
    for kind, n in parts:
        sar(n)
        op = vsr if kind == "r" else vsl
        if first:
            op(acc, src)
            first = False
        else:
            op(scratch, src)
            xor(acc, acc, scratch)


def sigma_pair(acc1, acc2, scratch, src1, src2, rights, shr):
    """Small sigma of two inputs, one SAR load per shift amount."""
    parts = []
    for r in rights:
        parts.append(("r", r))
        parts.append(("l", 32 - r))
    parts.append(("r", shr))
    first = True
    for kind, n in parts:
        sar(n)
        op = vsr if kind == "r" else vsl
        if first:
            op(acc1, src1)
            op(acc2, src2)
            first = False
        else:
            op(scratch, src1)
            xor(acc1, acc1, scratch)
            op(scratch, src2)
            xor(acc2, acc2, scratch)


def gen_fn(name, mode):
    L = "1" if mode == "state" else "2"
    out.append(f"""
    .section .iram1.{name}, "ax"
    .align 4
    .global {name}
    .type {name}, @function
{name}:
    addi sp, sp, -32
    sw s0, 0(sp)
    sw s1, 4(sp)
    sw s8, 8(sp)
    sw s9, 12(sp)
    sw s10, 16(sp)
    sw s11, 20(sp)
""")
    if mode == "state":
        e("mv t0, a0")    # st
        e("mv t1, a1")    # w
        e("mv t2, a2")    # ae
    elif mode == "out16":
        e("mv a7, a0")    # out
        e("mv t0, a1")    # h0
        e("mv t1, a2")    # w
        e("mv t2, a3")    # ae
    else:
        e("mv a7, a0")    # out
        e("mv t0, a1")    # h0
        e("mv t6, a2")    # st4 (not a schedule register)
        e("mv t1, a3")    # w
        e("mv t2, a4")    # ae
    SREG.clear()
    SREG.update(zip(SCHED_AMOUNTS, SCHED_REGS))
    for n in SCHED_AMOUNTS:
        e(f"li {SREG[n]}, {n}")

    # Message schedule, two words at a time: W[t] and W[t+1]
    e("mv a0, t1")            # W[t-16]
    e("addi a1, t1, 16")      # W[t-15]
    e("addi a2, t1, 144")     # W[t-7]
    e("addi a3, t1, 224")     # W[t-2]
    e("addi a4, t1, 256")     # store: W[t]
    # A loop, not 24 copies: the fully unrolled code (20 KB) misses in the 16 KB L1
    # instruction cache and runs at half speed
    e("li a6, 6")
    out.append(f"{L}1:")
    for _ in range(4):
        vld(0, "a1")
        vld(1, "a1")
        sigma_pair(2, 3, 4, 0, 1, (7, 18), 3)
        vld(0, "a3")
        vld(1, "a3")
        sigma_pair(5, 6, 4, 0, 1, (17, 19), 10)
        add(2, 2, 5)
        add(3, 3, 6)
        vld(0, "a2")
        vld(1, "a2")
        vld(4, "a0")
        add(2, 2, 0)
        add(3, 3, 1)
        vld(5, "a0")
        add(2, 2, 4)
        add(3, 3, 5)
        vst(2, "a4")
        vst(3, "a4")
    e("addi a6, a6, -1")
    e(f"bnez a6, {L}1b")

    # Rounds. ae holds pairs (E[i], A[i]): round t reads h = E[t] and d = A[t], and writes
    # the new e and a to E[t + 4] and A[t + 4].
    # From round 4 the rounds start at the 4th entries of w, K, and ae
    r0 = 4 if mode == "out16r4" else 0
    e("mv a0, t6" if r0 else "mv a0, t0")
    a, b, c, d, ee, f, g, h = 0, 1, 2, 6, 3, 4, 5, 7
    for q in (a, b, c, d, ee, f, g, h):
        vld(q, "a0")
    e(f"addi a0, t2, {32 * r0}" if r0 else "mv a0, t2")
    for q in (h, d, g, c, f, b, ee, a):
        vst(q, "a0")
    SREG.clear()
    SREG.update(zip(ROUND_AMOUNTS, ROUND_REGS))
    for n in ROUND_AMOUNTS:
        e(f"li {SREG[n]}, {n}")
    if r0:
        e(f"addi a0, t1, {16 * r0}")    # W[t]
        e("la a1, p2mr_sha4_k")          # K[t]
        e(f"addi a1, a1, {4 * r0}")
        e(f"addi a2, t2, {32 * r0}")    # loads from ae
        e(f"addi a3, t2, {32 * r0 + 128}")  # stores to ae
    else:
        e("mv a0, t1")          # W[t]
        e("la a1, p2mr_sha4_k")      # K[t]
        e("mv a2, t2")          # loads from ae
        e("addi a3, t2, 128")   # stores to ae
    T0, T1 = 6, 7
    # Four rounds per pass: the registers' roles come back to where they started every
    # four rounds (a, b, c, and T0 rotate, as do e, f, g, and T1)
    e(f"li a6, {(64 - r0) // 4}")
    out.append(f"{L}2:")
    for t in range(4):
        # Ch(e, f, g) into T0; g's register is free afterwards
        xor(T0, f, g)
        andq(T0, T0, ee)
        xor(T0, T0, g)
        S = g
        rot_xor(S, T1, ee, (6, 11, 25))
        add(T0, T0, S)
        vld(S, "a2")        # h
        vldbc(T1, "a1")     # K[t]
        add(T0, T0, S)
        vld(S, "a0")        # W[t]
        add(T0, T0, T1)
        vld(T1, "a2")       # d
        add(T0, T0, S)      # T0 = T1 of the standard
        add(T1, T1, T0)     # new e
        vst(T1, "a3")
        # Maj(a, b, c) into c's register, S the scratch
        xor(S, a, b)
        andq(S, S, c)
        andq(c, a, b)
        xor(c, c, S)
        add(T0, T0, c)
        rot_xor(c, S, a, (2, 13, 22))
        add(T0, T0, c)      # new a
        vst(T0, "a3")
        a, b, c, ee, f, g, T0, T1 = T0, a, b, T1, ee, f, c, S
    e("addi a6, a6, -1")
    e(f"bnez a6, {L}2b")
    assert (a, b, c, ee, f, g, T0, T1) == (0, 1, 2, 3, 4, 5, 6, 7)

    if mode == "state":
        # The final state: a, b, c, e, f, g are in registers, d and h in ae[64]
        e("mv a4, t0")          # loads of st
        e("mv a5, t0")          # stores to st
        # free: T0, T1
        vld(T0, "a4")
        vld(T1, "a4")
        add(T0, T0, a)
        add(T1, T1, b)
        vst(T0, "a5")
        vst(T1, "a5")
        # a and b free now
        vld(a, "a4")            # st[2]
        vld(b, "a2")            # h = E[64]
        vld(T0, "a2")           # d = A[64]
        vld(T1, "a4")           # st[3]
        add(a, a, c)
        add(T1, T1, T0)
        vst(a, "a5")
        vst(T1, "a5")
        vld(a, "a4")            # st[4]
        vld(T0, "a4")           # st[5]
        vld(T1, "a4")           # st[6]
        vld(c, "a4")            # st[7]
        add(a, a, ee)
        add(T0, T0, f)
        add(T1, T1, g)
        add(c, c, b)
        vst(a, "a5")
        vst(T0, "a5")
        vst(T1, "a5")
        vst(c, "a5")

    else:
        # out = h0[0..3] + (a, b, c, d); d is in ae[64]
        e("mv a4, t0")      # loads of h0
        e("mv a5, a7")      # stores to out
        vld(T0, "a4")
        vld(T1, "a4")
        add(T0, T0, a)
        add(T1, T1, b)
        vst(T0, "a5")
        vst(T1, "a5")
        vld(a, "a4")        # h0[2]
        vld(T0, "a4")       # h0[3]
        e("addi a2, a2, 16")
        vld(b, "a2")        # d = A[64]
        add(a, a, c)
        add(T0, T0, b)
        vst(a, "a5")
        vst(T0, "a5")
    # Nothing of the hash stays in the registers, should ESP-IDF save them on a task
    # switch
    for q in range(8):
        e(f"esp.zero.q q{q}")
    out.append(f"""    lw s0, 0(sp)
    lw s1, 4(sp)
    lw s8, 8(sp)
    lw s9, 12(sp)
    lw s10, 16(sp)
    lw s11, 20(sp)
    addi sp, sp, 32
    ret
    .size {name}, . - {name}
""")



def gen():
    out.append("""/*
 * Generated by native/esp32/gen_sha256_pie.py: four SHA-256 compressions at once in the
 * ESP32-P4's PIE, one per 32-bit lane. See the script for the interface.
 */
    .macro VADD qd, qx, qy
    .word 0x0280a31b | (\\qx << 29) | (\\qy << 26) | (\\qd << 20)
    .endm
    .macro VSL qd, qy
    .word 0x8004201b | (\\qy << 26) | (\\qd << 10)
    .endm
    .macro VSR qd, qy
    .word 0x8014201b | (\\qy << 26) | (\\qd << 10)
    .endm

    .section .dram1.p2mr_sha4_k, "aw"
    .align 4
p2mr_sha4_k:""")
    for i in range(0, 64, 4):
        out.append("    .word " + ", ".join("0x%08x" % k for k in K[i:i + 4]))
    gen_fn("p2mr_sha4_compress", "state")
    gen_fn("p2mr_sha4_compress16", "out16")
    gen_fn("p2mr_sha4_compress16_r4", "out16r4")
    out.append("""
    .section .iram1.p2mr_sha4_clear, "ax"
    .align 4
    .global p2mr_sha4_clear
    .type p2mr_sha4_clear, @function
p2mr_sha4_clear:""")
    for q in range(8):
        e(f"esp.zero.q q{q}")
    out.append("""    ret
    .size p2mr_sha4_clear, . - p2mr_sha4_clear
""")


gen()
here = os.path.dirname(os.path.abspath(__file__))
open(os.path.join(here, "sha256_pie.S"), "w").write("\n".join(out))
