# Copied unchanged from pq-sig-bench (MIT, kdmukai),
# harness/linux/x_gpu/gen_sha.py (2026-12-11).
"""SHA-256 WOTS+ chain kernel for the VideoCore IV QPU, 16 chains per QPU program pass.

Each lane runs one chain of STEPS chain steps. A step is one SHA-256 compression from the
PK.seed midstate H of the SLH-DSA SHA2 block for F (n = 16):

    W0..W4   ADRSc bytes 0..19 (layer, tree, type, key pair, chain), fixed per chain
    W5       hash address j (ADRSc byte 21) << 16 | value bytes 0..1
    W6..W8   value bytes 2..13
    W9       value bytes 14..15 << 16 | 0x8000 (padding)
    W10..W14 0, W15 = 816 (102-byte message)

and the new value is the first four words of H + state. j starts at J0 and increments.

Memory layout per group of 16 chains, as 16-word rows (row r, lane l at row*64 + 4*l):
    W input      5 rows per group: W0..W4 (W2 is XORed with a uniform mask on load, so
                 one W buffer serves the WOTS+ PRF, ADRS type 5, and the chains, type 0)
    start values 4 rows: value words 0..3; the group stride is a uniform, so a stride of
                 0 gives every group the same start rows (SK.seed for the PRF)
    output       4 rows per group: end value
Uniforms per QPU: W input, start values, start-value group stride, output, number of
groups, step uniform block, W2 mask, H0..H7, done row. After its last group the
program stores one 16-word row holding the done row's own address there: the firmware's
execute call can return before the programs finish, so the ARM zeroes these rows before
a launch and polls them. The step uniform block (K and folded
constants, in program order) is re-read every step by rewriting the uniforms address.

FORS variant (fors1_c8, compact, one step): the ARM writes no W rows. Each lane's tree
index is g = G + lane, G being the first uniform (in the place of the W input address)
and growing by 16 per group; W0..W3 come from four more per-QPU uniforms after the done
row (W2 XORed with the mask once), W4 is g >> 16 (the tree height's low half is 0) and
the hash-address half of W5 is g's low 16 bits. One launch with the type FORS_PRF mask
and SK.seed as every lane's start value (stride 0) gives the FORS secret values; a second
with no mask, from those values, gives the leaves.

Register use and the round template are described in the comments below. The program
is simulated here against a Python model before it is written out.

    gen_sha.py <out dir>     writes x_gpu_sha_code.h with every kernel variant
"""
import os
import random
import sys

from qpu_asm import Asm, AsmError, Sim, _reg

M32 = 0xffffffff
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
WCONST = {10: 0, 11: 0, 12: 0, 13: 0, 14: 0, 15: 816}


def ror(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def sig0(x):
    return ror(x, 7) ^ ror(x, 18) ^ (x >> 3)


def sig1(x):
    return ror(x, 17) ^ ror(x, 19) ^ (x >> 10)


def compress(h, w):
    w = list(w)
    for t in range(16, 64):
        w.append((sig1(w[t - 2]) + w[t - 7] + sig0(w[t - 15]) + w[t - 16]) & M32)
    a, b, c, d, e, f, g, hh = h
    for t in range(64):
        s1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (hh + s1 + ch + K[t] + w[t]) & M32
        s0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
        mj = (a & b) ^ (a & c) ^ (b & c)
        hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + s0 + mj) & M32
    return [(x + y) & M32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


def chain_ref(h, w04, m, steps, j0, w2xor=0):
    m = list(m)
    w04 = list(w04)
    w04[2] ^= w2xor
    for s in range(steps):
        j = j0 + s
        blk = list(w04) + [
            (j << 16) | (m[0] >> 16), ((m[0] << 16) | (m[1] >> 16)) & M32,
            ((m[1] << 16) | (m[2] >> 16)) & M32, ((m[2] << 16) | (m[3] >> 16)) & M32,
            ((m[3] << 16) | 0x8000) & M32, 0, 0, 0, 0, 0, 816]
        m = compress(h, blk)[:4]
    return m


# ---- register map ---------------------------------------------------------------------
# File A: message window W[t mod 16], copies of e (EA), a (AA), a schedule temporary,
# the chain value M, pointers and counters.
W = ['ra%d' % i for i in range(16)]
EA = ['ra%d' % (16 + i) for i in range(4)]
AA, TA = 'ra20', 'ra21'
M = ['ra%d' % (22 + i) for i in range(4)]
IN, IN_M, STEPCTR, GROUPCTR, SBLK, LOOPCTR = 'ra26', 'ra27', 'ra28', 'ra29', 'ra30', 'ra31'
# File B: copies of e (EB) and a (AB), a ^ b of the last two rounds, schedule
# temporaries, the midstate H, the chain's fixed words W0..W4, H1 ^ H2, j << 16, 4 * lane.
EB = ['rb%d' % i for i in range(4)]
AB = ['rb%d' % (4 + i) for i in range(4)]
ABX = ['rb8', 'rb9']
TB1, TB2 = 'rb10', 'rb11'
H = ['rb%d' % (12 + i) for i in range(8)]
C = ['rb%d' % (20 + i) for i in range(5)]
HX12, RJ, LANE4 = 'rb25', 'rb26', 'rb27'
W2XOR, OUT, MSTRIDE, DONE = 'rb28', 'rb29', 'rb30', 'rb31'


def op(add=None, mul=None, unif=None):
    return dict(add=add, mul=mul, unif=unif)


def round_ops(t, wt):
    """One round, t, with e in r2 and a in r3 on entry and exit (for round t + 1).

    r0 collects T1, r1 and r3 are temporaries. The mul ALU copies e and a into the
    register files while the add ALU works: e to EA and EB (read later as f, g, h), a to
    AA (this round's rotations) and AB (read later as b and d). Maj uses
    b ^ ((a ^ b) & (b ^ c)), keeping a ^ b for the next round's b ^ c."""
    ea = lambda k: EA[k % 4]
    eb = lambda k: EB[k % 4]
    ab = lambda k: AB[k % 4]
    abx = lambda k: ABX[k % 2]
    ops = [
        op(add=('ror', 'r0', 'r2', 6), mul=('mov', eb(t), 'r2')),
        op(add=('ror', 'r1', 'r2', 11), mul=('mov', ea(t), 'r2')),
        op(add=('xor', 'r0', 'r0', 'r1'), mul=('mov', AA, 'r3')),
        op(add=('ror', 'r1', 'r2', -7), mul=('mov', ab(t), 'r3')),
        op(add=('xor', 'r0', 'r0', 'r1')),                      # Sigma1(e)
        op(add=('xor', 'r1', ea(t - 1), eb(t - 2))),            # f ^ g
        op(add=('and_', 'r1', 'r1', 'r2')),
        op(add=('xor', 'r1', 'r1', eb(t - 2))),                 # Ch
        op(add=('add', 'r0', 'r0', 'r1')),
        op(add=('add', 'r0', 'r0', ea(t - 3))),                 # + h
    ]
    if wt[0] == 'reg':
        ops += [op(add=('add', 'r1', wt[1], 'unif'), unif=K[t]),
                op(add=('add', 'r0', 'r0', 'r1'))]
    else:
        ops += [op(add=('add', 'r0', 'r0', 'unif'), unif=(K[t] + wt[1]) & M32)]
    ops += [
        op(add=('add', 'r2', ab(t - 3), 'r0')),                 # e' = d + T1
        op(add=('ror', 'r1', AA, 2)),
        op(add=('ror', 'r3', AA, 13)),
        op(add=('xor', 'r1', 'r1', 'r3')),
        op(add=('ror', 'r3', AA, -10)),
        op(add=('xor', 'r1', 'r1', 'r3')),                      # Sigma0(a)
        op(add=('xor', 'r3', AA, ab(t - 1))),                   # a ^ b
        op(add=('and_', 'r3', 'r3', abx(t - 1)), mul=('mov', abx(t), 'r3')),
        op(add=('xor', 'r3', 'r3', ab(t - 1))),                 # Maj
        op(add=('add', 'r1', 'r1', 'r3')),
        op(add=('add', 'r3', 'r0', 'r1')),                      # a' = T1 + T2
    ]
    return ops


def wloc(k):
    if k in WCONST:
        return ('const', WCONST[k])
    return ('reg', W[k % 16])


def sched_ops(n):
    """W[n] = sigma1(W[n-2]) + W[n-7] + sigma0(W[n-15]) + W[n-16] into W[n mod 16], with
    the fixed words W10..W15 folded in. Temporaries: TA (file A), TB1 and TB2 (file B)."""
    x, y, w7, w16 = wloc(n - 2), wloc(n - 15), wloc(n - 7), wloc(n - 16)
    ops = []
    const = 0
    terms = []
    if x[0] == 'const':
        const += sig1(x[1])
    else:
        ops += [op(add=('ror', TA, x[1], -15)), op(add=('ror', TB1, x[1], -13)),
                op(add=('xor', TA, TA, TB1)), op(add=('shr', TB1, x[1], 10)),
                op(add=('xor', TB2, TA, TB1))]
        terms.append((TB2, 'B'))
    if y[0] == 'const':
        const += sig0(y[1])
    else:
        ops += [op(add=('ror', TA, y[1], 7)), op(add=('ror', TB1, y[1], -14)),
                op(add=('xor', TA, TA, TB1)), op(add=('shr', TB1, y[1], 3)),
                op(add=('xor', TA, TA, TB1))]
        terms.append((TA, 'A'))
    for wv in (w7, w16):
        if wv[0] == 'const':
            const += wv[1]
        else:
            terms.append((wv[1], 'A'))
    const &= M32
    if const:
        terms.append(('unif', 'U'))
    dst = W[n % 16]
    if len(terms) == 1:
        t0 = terms[0]
        ops.append(op(add=('mov', dst, t0[0], None), unif=const if t0[1] == 'U' else None))
        return ops
    cur = terms[0]
    for idx, nxt in enumerate(terms[1:]):
        last = idx == len(terms) - 2
        target = dst if last else TB2
        if cur[1] == nxt[1] == 'A':
            ops.append(op(add=('mov', TB2, cur[0], None)))
            cur = (TB2, 'B')
        ops.append(op(add=('add', target, cur[0], nxt[0]),
                      unif=const if nxt[1] == 'U' else None))
        cur = (target, 'A' if last else 'B')
    return ops


def regs_of(o, which):
    out = set()
    for part in ('add', 'mul'):
        x = o.get(part)
        if not x:
            continue
        names = [x[1]] if which == 'w' else [s for s in x[2:] if isinstance(s, str)]
        for s in names:
            r = _reg(s)
            if r:
                out.add(r)
    return out


def merge(rops, sops):
    """Interleaves round and schedule ops, keeping each list's order, so that no op reads
    a register-file location written by the op just before it."""
    out = []
    i = j = 0
    prev = set()
    while i < len(rops) or j < len(sops):
        want_s = j < len(sops) and (i >= len(rops) or
                                     (j + 1) * (len(rops) + 1) <= (i + 1) * (len(sops) + 1))
        order = []
        if want_s:
            order.append(('S', sops[j]))
        if i < len(rops):
            order.append(('R', rops[i]))
        if not want_s and j < len(sops):
            order.append(('S', sops[j]))
        for kind, o in order:
            if not (regs_of(o, 'r') & prev):
                out.append(o)
                prev = regs_of(o, 'w')
                if kind == 'S':
                    j += 1
                else:
                    i += 1
                break
        else:
            out.append(op())
            prev = set()
    return out


def rounds_block(t0, t1, sched_upto):
    """Rounds t0..t1-1; round t also computes W[t+2] when 16 <= t+2 < sched_upto."""
    out = []
    for t in range(t0, t1):
        sops = sched_ops(t + 2) if 16 <= t + 2 < sched_upto else []
        out += merge(round_ops(t, wloc(t)), sops)
    return out


# ---- compact variant: the 64 rounds as eight passes of one 8-round body ----------------
# The whole step then fits the QPU instruction cache (4 KB). Round t computes W[t + 16]
# (the schedule runs ahead, so the last two passes compute words nobody reads). During
# the pass of rounds t0..t0+7, window position p holds W[t0 + p] (p = 0..23); after the
# pass every position moves down by eight. The sigma inputs (positions 1..8 and 14..21)
# must be in file A, since a small immediate takes file B's read port; the others are in
# file B, in the registers the full kernels use for H (H comes from the uniforms here).
A_POS = list(range(1, 9)) + list(range(14, 22))
B_POS = [0] + list(range(9, 14)) + [22, 23]
WPOS = {}
for _i, _p in enumerate(A_POS):
    WPOS[_p] = 'ra%d' % _i
for _i, _p in enumerate(B_POS):
    WPOS[_p] = 'rb%d' % (12 + _i)


def rfile(reg):
    return 'A' if reg.startswith('ra') else 'B'


def sched_fwd_ops(k):
    """Window position k + 16 = sigma1(p k+14) + p k+9 + sigma0(p k+1) + p k. Each add has
    one operand in each file."""
    x, w9, y, w0, dst = WPOS[k + 14], WPOS[k + 9], WPOS[k + 1], WPOS[k], WPOS[k + 16]
    ops = [op(add=('ror', TA, x, -15)), op(add=('ror', TB1, x, -13)),
           op(add=('xor', TA, TA, TB1)), op(add=('shr', TB1, x, 10)),
           op(add=('xor', TB2, TA, TB1)),                          # sigma1 in TB2
           op(add=('ror', TA, y, 7)), op(add=('ror', TB1, y, -14)),
           op(add=('xor', TA, TA, TB1)), op(add=('shr', TB1, y, 3)),
           op(add=('xor', TA, TA, TB1))]                           # sigma0 in TA
    c1 = TA if rfile(w9) == 'B' else TB1
    c2 = TA if rfile(w0) == 'B' else TB1
    ops += [op(add=('add', c1, TA, TB2)), op(add=('add', c2, c1, w9)),
            op(add=('add', dst, c2, w0))]
    return ops


def body_c8(t0):
    out = []
    for k in range(8):
        out += merge(round_ops(t0 + k, ('reg', WPOS[k])), sched_fwd_ops(k))
    return out


# The window shift, position i from position i + 8, as instructions of one or two moves
# (add ALU first): each pair reads one register of each file and writes one of each, and
# a source is read before (or in the same instruction as) its own overwrite.
SHIFT = [[(6, 14)], [(7, 15)], [(0, 8), (14, 22)], [(15, 23)], [(8, 16)]] + \
    [[(i, i + 8), (i + 8, i + 16)] for i in range(1, 6)]


def shift_insns():
    out = []
    for pair in SHIFT:
        add = ('mov', WPOS[pair[0][0]], WPOS[pair[0][1]], None)
        mul = ('mov', WPOS[pair[1][0]], WPOS[pair[1][1]]) if len(pair) > 1 else None
        out.append((add, mul))
    return out


def emit(a, ops, unifs):
    for o in ops:
        a.alu(add=o['add'], mul=o['mul'])
        if o['unif'] is not None:
            unifs.append(o['unif'])


def build(steps, j0, loop, compact=False, fors=False):
    """loop: rounds 32..63 as two passes of one 16-round body (smaller code). compact:
    all 64 rounds as eight passes of one 8-round body, H from the step uniform block
    (entries ('H', k) in the returned uniforms: k = 0..7 for H[k], 8 for H1 ^ H2). fors
    (compact only): the FORS leaf variant described at the top."""
    if fors and not compact:
        raise AsmError('the FORS variant is compact only')
    a = Asm()
    unifs = []
    # Prologue: per-QPU uniforms (the compact kernel reads H from the step block instead).
    for dst in (IN, IN_M, MSTRIDE, OUT, GROUPCTR, SBLK, W2XOR):
        a.alu(add=('mov', dst, 'unif', None))
    for k in range(8):
        a.alu(add=('mov', '-' if compact else H[k], 'unif', None))
    if compact:
        a.alu(add=('shl', LANE4, 'elem_num', 2))
        a.alu(add=('mov', DONE, 'unif', None))
        if fors:
            # W0..W3 of every lane, W2 with the mask applied
            for k in range(4):
                if k == 2:
                    a.alu(add=('mov', 'r0', 'unif', None))
                    a.alu(add=('xor', C[2], 'r0', W2XOR))
                else:
                    a.alu(add=('mov', C[k], 'unif', None))
    else:
        a.alu(add=('mov', DONE, 'unif', None))
        a.alu(add=('shl', LANE4, 'elem_num', 2))
        a.alu(add=('mov', 'r0', H[1], None))
        a.alu(add=('xor', HX12, 'r0', H[2]))

    # Group loop: load the 5 W rows and 4 start-value rows of this group's 16 chains
    # through TMU0 (r1 and r3 walk the two buffers), at most four requests in flight.
    # The FORS variant loads only the start values.
    a.label('group')
    if not fors:
        a.alu(add=('add', 'r1', IN, LANE4))
    a.alu(add=('add', 'r3', IN_M, LANE4))
    a.ldi('r2', 64)
    dests = M if fors else C + M
    srcs = ['r3'] * 4 if fors else ['r1'] * 5 + ['r3'] * 4

    def issue(k):
        a.alu(add=('add', srcs[k], srcs[k], 'r2'), mul=('mov', 'tmu0_s', srcs[k]))

    issued = 0
    for _ in range(4):
        issue(issued)
        issued += 1
    for w in range(len(dests)):
        a.nop(sig='ldtmu0')
        if w == 2 and not fors:
            a.alu(add=('xor', dests[w], 'r4', W2XOR))
        else:
            a.alu(add=('mov', dests[w], 'r4', None))
        if issued < len(dests):
            issue(issued)
            issued += 1
    a.ldi(STEPCTR, steps)
    if fors:
        # tree index g = G + lane: W4 = g >> 16, hash-address half g << 16
        a.alu(add=('mov', 'r0', 'elem_num', None))
        a.alu(add=('add', 'r0', 'r0', IN))
        a.alu(add=('shr', C[4], 'r0', -16))
        a.alu(add=('shl', RJ, 'r0', -16))
    else:
        a.ldi(RJ, j0 << 16)

    # Step loop.
    a.label('step')
    a.alu(add=('mov', 'unif_addr', SBLK, None))
    if compact:
        build_step_c8(a, unifs)
        return finish(a, unifs, compact, 16 if fors else 5 * 64)
    for k in range(5):
        a.alu(add=('mov', W[k], C[k], None))
    # Working variables from H: e in r2, a in r3, f g h in EA/EB, b c d in AB.
    a.alu(add=('mov', EB[3], H[5], None), mul=('mov', EA[3], H[5]))
    a.alu(add=('mov', EB[2], H[6], None), mul=('mov', EA[2], H[6]))
    a.alu(add=('mov', EA[1], H[7], None))
    a.alu(add=('mov', AB[3], H[1], None))
    a.alu(add=('mov', AB[2], H[2], None))
    a.alu(add=('mov', AB[1], H[3], None))
    a.alu(add=('mov', ABX[1], HX12, None))
    # Message words 5..9 from the chain value M and j.
    a.alu(add=('shr', 'r0', M[0], -16))
    a.alu(add=('or_', W[5], 'r0', RJ))
    for k in range(3):
        a.alu(add=('shl', 'r0', M[k], -16))
        a.alu(add=('shr', 'r1', M[k + 1], -16))
        a.alu(add=('or_', W[6 + k], 'r0', 'r1'))
    a.alu(add=('shl', 'r0', M[3], -16))
    a.ldi('r1', 0x8000)
    a.alu(add=('or_', W[9], 'r0', 'r1'))
    a.ldi('r1', 0x10000)
    a.alu(add=('add', RJ, RJ, 'r1'))
    a.alu(add=('mov', 'r3', H[0], None))
    a.alu(add=('mov', 'r2', H[4], None))

    if loop:
        emit(a, rounds_block(0, 32, 64), unifs)
        a.ldi(LOOPCTR, 2)
        a.label('r32')
        body = rounds_block(32, 48, 66)
        body2 = rounds_block(48, 64, 66)
        strip = lambda ops: [(o['add'], o['mul']) for o in ops]
        if strip(body) != strip(body2):
            raise AsmError('loop body differs between passes')
        emit(a, body, unifs)
        for o in body2:
            if o['unif'] is not None:
                unifs.append(o['unif'])
        a.alu(add=('sub', LOOPCTR, LOOPCTR, 1), sf=True)
        a.branch('allnz', 'r32')
        a.nop()
        a.nop()
        a.nop()
    else:
        emit(a, rounds_block(0, 64, 64), unifs)

    return finish(a, unifs, compact)


def build_step_c8(a, unifs):
    """The compact kernel's step, after the uniforms address is rewritten."""
    for k in range(5):
        a.alu(add=('mov', WPOS[k], C[k], None))
    # Message words 5..9 from the chain value M and j; words 10..15 are constants.
    a.alu(add=('shr', 'r0', M[0], -16))
    a.alu(add=('or_', WPOS[5], 'r0', RJ))
    for k in range(3):
        a.alu(add=('shl', 'r0', M[k], -16))
        a.alu(add=('shr', 'r1', M[k + 1], -16))
        a.alu(add=('or_', WPOS[6 + k], 'r0', 'r1'))
    a.alu(add=('shl', 'r0', M[3], -16))
    a.ldi('r1', 0x8000)
    a.alu(add=('or_', WPOS[9], 'r0', 'r1'))
    for k in range(10, 16):
        a.ldi(WPOS[k], WCONST[k])
    a.ldi('r1', 0x10000)
    a.alu(add=('add', RJ, RJ, 'r1'))
    # Working variables from H (uniforms): e in r2, a in r3, f g h in EA/EB, b c d in AB.
    for dst, dst_mul, k in ((EB[3], EA[3], 5), (EB[2], EA[2], 6), (EA[1], None, 7),
                            (AB[3], None, 1), (AB[2], None, 2), (AB[1], None, 3),
                            (ABX[1], None, 8), ('r3', None, 0), ('r2', None, 4)):
        a.alu(add=('mov', dst, 'unif', None),
              mul=('mov', dst_mul, 'unif') if dst_mul else None)
        unifs.append(('H', k))
    a.ldi(LOOPCTR, 8)
    a.label('r8')
    body = body_c8(0)
    strip = lambda ops: [(o['add'], o['mul']) for o in ops]
    for t0 in range(0, 64, 8):
        other = body_c8(t0)
        if strip(other) != strip(body):
            raise AsmError('8-round body differs between passes')
        unifs.extend(o['unif'] for o in other if o['unif'] is not None)
    for o in body:
        a.alu(add=o['add'], mul=o['mul'])
    a.alu(add=('sub', LOOPCTR, LOOPCTR, 1), sf=True)
    moves = shift_insns()
    for add, mul in moves[:-3]:
        a.alu(add=add, mul=mul)
    a.branch('allnz', 'r8')
    for add, mul in moves[-3:]:
        a.alu(add=add, mul=mul)
    # New chain value M = H + (a, b, c, d); the branch's delay slots finish it.
    a.alu(add=('add', M[0], 'r3', 'unif'))
    a.alu(add=('mov', 'r0', AB[63 % 4], None))
    a.alu(add=('add', M[1], 'r0', 'unif'))
    a.alu(add=('mov', 'r1', AB[62 % 4], None))
    a.alu(add=('sub', STEPCTR, STEPCTR, 1), sf=True)
    a.branch('allnz', 'step')
    a.alu(add=('add', M[2], 'r1', 'unif'))
    a.alu(add=('mov', 'r0', AB[61 % 4], None))
    a.alu(add=('add', M[3], 'r0', 'unif'))
    unifs.extend(('H', k) for k in range(4))


def finish(a, unifs, compact, in_step=5 * 64):
    """The step loop's end (full kernels), the group's store, the group loop, and the
    done row. in_step: the first uniform's growth per group (W rows, or the FORS tree
    index)."""
    if not compact:
        # New chain value M = H + (a, b, c, d); the branch's delay slots finish it.
        a.alu(add=('add', M[0], 'r3', H[0]))
        a.alu(add=('mov', 'r0', AB[63 % 4], None))
        a.alu(add=('add', M[1], 'r0', H[1]))
        a.alu(add=('mov', 'r1', AB[62 % 4], None))
        a.alu(add=('sub', STEPCTR, STEPCTR, 1), sf=True)
        a.branch('allnz', 'step')
        a.alu(add=('add', M[2], 'r1', H[2]))
        a.alu(add=('mov', 'r0', AB[61 % 4], None))
        a.alu(add=('add', M[3], 'r0', H[3]))

    # Store the group's end values: 4 VPM rows, then one VDW store, under the mutex.
    a.alu(add=('mov', '-', 'mutex', None))
    a.ldi('vw_setup', 0x00001a00)
    for k in range(4):
        a.alu(add=('mov', 'vpm', M[k], None))
    a.ldi('vw_setup', 0x80000000 | (4 << 23) | (16 << 16) | (1 << 14))
    a.ldi('vw_setup', 0xC0000000)
    a.alu(add=('mov', 'vw_addr', OUT, None))
    a.alu(add=('mov', '-', 'vw_wait', None))
    a.alu(add=('mov', 'mutex', 'r0', None))
    a.ldi('r0', in_step)
    a.alu(add=('add', IN, IN, 'r0'))
    a.alu(add=('add', IN_M, IN_M, MSTRIDE))
    a.ldi('r1', 4 * 64)
    a.alu(add=('add', OUT, OUT, 'r1'))
    a.alu(add=('sub', GROUPCTR, GROUPCTR, 1), sf=True)
    a.branch('allnz', 'group')
    a.nop()
    a.nop()
    a.nop()
    # Done row, after the last group's store has completed.
    a.alu(add=('mov', '-', 'mutex', None))
    a.ldi('vw_setup', 0x00001a00)
    a.alu(add=('mov', 'vpm', DONE, None))
    a.ldi('vw_setup', 0x80000000 | (1 << 23) | (16 << 16) | (1 << 14))
    a.alu(add=('mov', 'vw_addr', DONE, None))
    a.alu(add=('mov', '-', 'vw_wait', None))
    a.alu(add=('mov', 'mutex', 'r0', None))
    a.end()
    return a, unifs


def step_insns(a):
    lo, hi = a.labels['step'], None
    for pc, i in enumerate(a.insns):
        if i.kind == 'branch' and i.target == 'step':
            hi = pc + 4
    return hi - lo


def simulate(a, unifs, steps, j0, ngroups, seed, shared_m=False):
    rnd = random.Random(seed)
    mem = {}
    UB, SB, IB, MB, OB, DB = 0x100, 0x1000, 0x10000, 0x30000, 0x40000, 0x80000
    h = [rnd.getrandbits(32) for _ in range(8)]
    w2xor = rnd.getrandbits(32)
    mstride = 0 if shared_m else 4 * 64
    for k, v in enumerate([IB, MB, mstride, OB, ngroups, SB, w2xor] + h + [DB]):
        mem[UB + 4 * k] = v
    for k, v in enumerate(unifs):
        mem[SB + 4 * k] = v if isinstance(v, int) else (h[v[1]] if v[1] < 8 else h[1] ^ h[2])
    lanes = []
    for g in range(ngroups):
        for lane in range(16):
            w04 = [rnd.getrandbits(32) for _ in range(5)]
            if shared_m and g > 0:
                m = lanes[lane][1]
            else:
                m = [rnd.getrandbits(32) for _ in range(4)]
            lanes.append((w04, m))
            for r, v in enumerate(w04):
                mem[IB + g * 5 * 64 + r * 64 + 4 * lane] = v
            for r, v in enumerate(m):
                mem[MB + g * mstride + r * 64 + 4 * lane] = v
    s = Sim(a, mem, UB)
    s.run()
    bad = 0
    for idx, (w04, m) in enumerate(lanes):
        g, lane = divmod(idx, 16)
        got = [mem.get(OB + g * 4 * 64 + r * 64 + 4 * lane) for r in range(4)]
        if got != chain_ref(h, w04, m, steps, j0, w2xor):
            bad += 1
    if any(mem.get(DB + 4 * lane) != DB for lane in range(16)):
        raise AsmError('simulation: done row missing')
    if bad or s.host_int != 1:
        raise AsmError('simulation: %d of %d chains wrong, %d interrupts' %
                       (bad, len(lanes), s.host_int))
    return s.count


def simulate_fors(a, unifs, ngroups, seed, shared_m=False):
    """The FORS variant: tree indices from G = 0xffe8 on, so the simulated groups cross
    into W4 (g >> 16 = 1)."""
    rnd = random.Random(seed)
    mem = {}
    UB, SB, MB, OB, DB = 0x100, 0x1000, 0x30000, 0x40000, 0x80000
    G = 0xffe8
    h = [rnd.getrandbits(32) for _ in range(8)]
    c = [rnd.getrandbits(32) for _ in range(4)]
    w2xor = rnd.getrandbits(32)
    mstride = 0 if shared_m else 4 * 64
    for k, v in enumerate([G, MB, mstride, OB, ngroups, SB, w2xor] + h + [DB] + c):
        mem[UB + 4 * k] = v
    for k, v in enumerate(unifs):
        mem[SB + 4 * k] = v if isinstance(v, int) else (h[v[1]] if v[1] < 8 else h[1] ^ h[2])
    ms = []
    for g in range(ngroups):
        for lane in range(16):
            if shared_m and g > 0:
                m = ms[lane]
            else:
                m = [rnd.getrandbits(32) for _ in range(4)]
            ms.append(m)
            for r, v in enumerate(m):
                mem[MB + g * mstride + r * 64 + 4 * lane] = v
    s = Sim(a, mem, UB)
    s.run()
    bad = 0
    for idx, m in enumerate(ms):
        g, lane = divmod(idx, 16)
        ti = G + idx
        got = [mem.get(OB + g * 4 * 64 + r * 64 + 4 * lane) for r in range(4)]
        if got != chain_ref(h, c + [ti >> 16], m, 1, ti & 0xffff, w2xor):
            bad += 1
    if any(mem.get(DB + 4 * lane) != DB for lane in range(16)):
        raise AsmError('simulation: done row missing')
    if bad or s.host_int != 1:
        raise AsmError('simulation: %d of %d FORS leaves wrong, %d interrupts' %
                       (bad, len(ms), s.host_int))
    return s.count


VARIANTS = [
    # name, steps, j0, loop, compact, fors
    ('chain15', 15, 0, False, False, False),
    ('chain15_loop', 15, 0, True, False, False),
    ('chain1', 1, 0, False, False, False),
    ('chain15_c8', 15, 0, False, True, False),
    ('chain1_c8', 1, 0, False, True, False),
    ('fors1_c8', 1, 0, False, True, True),
]


def main():
    outdir = sys.argv[1]
    parts = ['/* Generated by gen_sha.py: SHA-256 WOTS+ chain kernels for the QPU. */\n',
             '#include <stdint.h>\n']
    table = []
    for name, steps, j0, loop, compact, fors in VARIANTS:
        a, unifs = build(steps, j0, loop, compact, fors)
        if fors:
            count = simulate_fors(a, unifs, 3, 4321)
            count += simulate_fors(a, unifs, 2, 77, shared_m=True)
        else:
            sim_steps = min(steps, 2)
            a_sim, u_sim = build(sim_steps, j0 + 3, loop, compact)
            count = simulate(a_sim, u_sim, sim_steps, j0 + 3, 2, 1234 + steps)
            count += simulate(a_sim, u_sim, sim_steps, j0 + 3, 3, 99 + steps, shared_m=True)
        n = len(a.insns)
        per_step = step_insns(a)
        print('%-14s %5d instructions (%6d bytes), %4d per step body, %3d uniforms per step, '
              'simulated %d instructions OK' % (name, n, 8 * n, per_step, len(unifs), count))
        parts.append(a.c_array('code_' + name))
        parts.append('static const uint32_t unif_%s[%d] = {%s};\n' % (
            name, len(unifs), ', '.join('0x%08x' % (v if isinstance(v, int) else 0)
                                        for v in unifs)))
        parts.append('static const int8_t hmap_%s[%d] = {%s};\n' % (
            name, len(unifs), ', '.join('-1' if isinstance(v, int) else str(v[1])
                                        for v in unifs)))
        table.append('    {"%s", %d, %d, %d, code_%s, %d, unif_%s, hmap_%s, %d},\n' % (
            name, steps, j0, loop, name, n, name, name, len(unifs)))
    parts.append('/* hmap: -1 for a constant step uniform, k = 0..7 for H[k], 8 for H1 ^ H2 */\n')
    parts.append('struct kernel { const char *name; int steps, j0, loop; const uint32_t *code; '
                 'int insns; const uint32_t *unif; const int8_t *hmap; int nunif; };\n')
    parts.append('static const struct kernel kernels[] = {\n' + ''.join(table) + '};\n')
    parts.append('#define N_KERNELS %d\n' % len(VARIANTS))
    with open(os.path.join(outdir, 'x_gpu_sha_code.h'), 'w') as f:
        f.write(''.join(parts))


if __name__ == '__main__':
    main()
