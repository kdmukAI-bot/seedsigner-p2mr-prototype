#!/usr/bin/env python3
# Copied unchanged from pq-sig-bench (MIT, kdmukai),
# harness/linux/x_slh/gen_chain_arm.py (2026-12-11).
"""
Speed exploration: generate xs_chain_arm.S, a WOTS+ chain for SLH-DSA with SHA-256 and
n = 16 (x_slh/slh_fast.c, XCHAIN=arm), in 32-bit ARM code that uses ARMv6 instructions
only, so the same file runs on the Pi Zero W's ARM1176 and the Pi Zero 2 W's Cortex-A53.

Every step of a chain hashes one block over the PK.seed midstate:

    word  0..4   ADRSc bytes 0..19          fixed for the chain
    word  5      hash address (low half), input bytes 0..1
    words 6..8   input bytes 2..13
    word  9      input bytes 14..15, 0x80, 0x00
    words 10..14 zero
    word  15     the length in bits, 816

so only words 5 to 9 change from step to step. Per chain, slh_fast.c's C code computes
the state after rounds 0 to 4 (whose message words are fixed) and, for each later
message word, the part of its schedule sum that depends only on fixed words. This code
then runs rounds 5 to 63 with those parts loaded from the per-chain table, skips every
schedule term that is zero or fixed, and folds fixed message words into the round
constant. Round 5, whose state is fixed apart from message word 5, takes two additions
(the table holds the rest of its new a and new e), and the fixed role h of rounds 6 to 8
is folded into their round constants. The round code follows OpenSSL's sha256-armv4.pl
(same register roles, Maj added one round late), fully unrolled.

    python3 gen_chain_arm.py > xs_chain_arm.S

The rule that sorts message words into zero, fixed, and changing is repeated in
slh_fast.c (xs_chainpre_init), which fills the table this code reads; the two must agree.
"""
import sys

ZERO, CONST, VAR = 0, 1, 2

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
    0xc67178f2,
]

FIRST = 5  # first round run per step


def classify():
    kind = [CONST] * 5 + [VAR] * 5 + [ZERO] * 5 + [CONST]
    var_terms = {}
    has_c = {}
    for t in range(16, 64):
        terms = [("w", t - 16), ("s0", t - 15), ("w", t - 7), ("s1", t - 2)]
        v = [(op, s) for op, s in terms if kind[s] == VAR]
        c = [(op, s) for op, s in terms if kind[s] == CONST]
        if v:
            kind.append(VAR)
            var_terms[t] = v
            has_c[t] = bool(c)
        else:
            kind.append(CONST)
    used_later = set()
    for t, v in var_terms.items():
        for _, s in v:
            used_later.add(s)
    return kind, var_terms, has_c, used_later


# Table layout of struct xs_chainpre (x_slh_impl.h): st5[8] at 0 (in register order
# r4..r11 for round 5), s0[4] at 32, P[64] at 48 (round constant plus fixed message word),
# C[64] at 304 (fixed part of a changing message word), R[12] at 560 (st5 with round 5's
# fixed parts folded into roles h and d, then a ^ b of round 5, then K[t] plus role h of
# rounds 6 to 8).
OFF_S0, OFF_P, OFF_C, OFF_R = 32, 48, 304, 560

REGS = ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"]
T0, T1, T3, T4, T2 = "r0", "r2", "r3", "r1", "r12"
XBASE = 0  # X[16] at sp
FRAME = 16 * 4  # then saved x pointer, j, steps
# Base register and offset of the table (gen_chain_mix.py moves it to the stack)
TB, TOFF = "lr", 0
# gen_chain_mix.py sets MARK to have each round's code start with a "@@R t" line
MARK = False


def xs(t):
    return f"[sp,#{XBASE + (t % 16) * 4}]"


def step_body(emit, kind, var_terms, has_c, used_later, loop_loads=True):
    """Emits one step, from loading x to storing it, with the table at [TB, #TOFF].
    With loop_loads, also loads j and the step count for the loop control."""
    emit(f"\tldr\tr12,[sp,#{FRAME}]\t\t@ x")
    emit(f"\tldr\tr1,[sp,#{FRAME + 4}]\t\t@ j")
    emit("\tldmia\tr12,{r4,r5,r6,r7}")
    emit(f"\tmov\t{T1},r4,lsr#16")
    emit(f"\torr\t{T1},{T1},r1,lsl#16\t@ X[5], kept for round 5")
    emit(f"\tstr\t{T1},{xs(5)}")
    emit("\tmov\tr0,r5,lsr#16")
    emit("\torr\tr0,r0,r4,lsl#16")
    emit(f"\tstr\tr0,{xs(6)}")
    emit("\tmov\tr0,r6,lsr#16")
    emit("\torr\tr0,r0,r5,lsl#16")
    emit(f"\tstr\tr0,{xs(7)}")
    emit("\tmov\tr0,r7,lsr#16")
    emit("\torr\tr0,r0,r6,lsl#16")
    emit(f"\tstr\tr0,{xs(8)}")
    emit("\tmov\tr0,r7,lsl#16")
    emit("\torr\tr0,r0,#0x8000")
    emit(f"\tstr\tr0,{xs(9)}")
    emit(f"\tadd\tr0,{TB},#{TOFF + OFF_R}")
    emit("\tldmia\tr0,{r4-r11}\t\t@ state after round 4, round 5 folded in")
    # Round 5 (FIRST): roles k use REGS[(k - 5) % 8], so h is r6 and d is r10; the table
    # holds all of their new values but message word 5, and a ^ b, which goes to T2 (the
    # b^c register of round 6 after the swap below). Maj is in the new a already.
    assert FIRST == 5
    emit(f"\tldr\t{T2},[{TB},#{TOFF + OFF_R + 32}]\t@ a^b of round 5")
    emit(f"\tldr\t{REGS[(7 - 6) % 8]},[{TB},#{TOFF + OFF_R + 36}]\t@ K[6] plus h of round 6")
    emit(f"\tadd\t{REGS[2]},{REGS[2]},{T1}\t\t\t@ round 5: new a")
    emit(f"\tadd\t{REGS[6]},{REGS[6]},{T1}\t\t\t@ round 5: new e")
    emit(f"\tldr\t{T1},{xs(6)}")
    t2, t3 = T3, T2

    def preload(tn):
        """Loads for round tn, placed in the previous round's tail."""
        if tn > 63:
            return
        if tn < 16:
            if kind[tn] == VAR:
                emit(f"\tldr\t{T1},{xs(tn)}\t\t@ X[{tn}]")
            return
        if kind[tn] != VAR:
            return
        ops = dict()
        for op, s in var_terms[tn]:
            ops.setdefault(op, []).append(s)
        if "s0" in ops:
            emit(f"\tldr\t{T1},{xs(ops['s0'][0])}\t\t@ X[{ops['s0'][0]}] for sigma0")
        elif "w" in ops:
            emit(f"\tldr\t{T1},{xs(ops['w'][0])}\t\t@ X[{ops['w'][0]}]")
        if "s1" in ops:
            emit(f"\tldr\t{T4},{xs(ops['s1'][0])}\t\t@ X[{ops['s1'][0]}] for sigma1")

    for t in range(FIRST + 1, 64):
        if MARK:
            emit(f"@@R {t}")
        a, b, c, d, e, f, g, h = [REGS[(k - t) % 8] for k in range(8)]
        var = kind[t] == VAR
        h_folded = t <= 8  # role h already holds K[t] plus h (from R)
        if t >= 16 and var:
            ops = dict()
            for op, s in var_terms[t]:
                ops.setdefault(op, []).append(s)
            ws = list(ops.get("w", []))
            # what the preload put in T1 and T4
            t1_holds = "s0" if "s0" in ops else ("w" if ws else None)
            if t1_holds == "w":
                first_w = ws.pop(0)
            have_s1 = "s1" in ops
            # sum goes to T1; sigma0 in T0, sigma1 in t2
            if t1_holds == "s0":
                emit(f"\tmov\t{T0},{T1},ror#7")
            emit(f"\tadd\t{a},{a},{t2}\t\t\t@ h+=Maj(a,b,c) from the past")
            if have_s1:
                emit(f"\tmov\t{t2},{T4},ror#17")
            if t1_holds == "s0":
                emit(f"\teor\t{T0},{T0},{T1},ror#18")
            if have_s1:
                emit(f"\teor\t{t2},{t2},{T4},ror#19")
            if t1_holds == "s0":
                emit(f"\teor\t{T0},{T0},{T1},lsr#3\t@ sigma0")
            # second loads: the remaining plain words
            pending = []
            if t1_holds == "s0" and ws:
                emit(f"\tldr\t{T1},{xs(ws[0])}\t\t@ X[{ws[0]}]")
                pending.append(("T1", ws.pop(0)))
            if have_s1:
                emit(f"\teor\t{t2},{t2},{T4},lsr#10\t@ sigma1")
            if ws:
                emit(f"\tldr\t{T4},{xs(ws[0])}\t\t@ X[{ws[0]}]")
                pending.append(("T4", ws.pop(0)))
            assert not ws
            # combine into T1. Cases by what T1 holds now.
            parts = []  # registers to add into the sum
            if t1_holds == "s0":
                parts.append(T0)
            if have_s1:
                parts.append(t2)
            t1_is_word = (t1_holds == "w") or any(p[0] == "T1" for p in pending)
            t4_is_word = any(p[0] == "T4" for p in pending)
            # first fold sigma terms together, then into T1; sigma0 alone sits in T0,
            # which Sigma1(e) below needs, so it goes into T1 first
            if len(parts) == 2:
                emit(f"\tadd\t{t2},{t2},{T0}")
                parts = [t2]
            if parts == [T0]:
                if t1_is_word:
                    emit(f"\tadd\t{T1},{T1},{T0}")
                else:
                    emit(f"\tmov\t{T1},{T0}")
                    t1_is_word = True
                parts = []
            emit(f"\teor\t{T0},{e},{e},ror#5")
            if parts:
                if t1_is_word:
                    emit(f"\tadd\t{T1},{T1},{parts[0]}")
                else:
                    emit(f"\tmov\t{T1},{parts[0]}")
                    t1_is_word = True
            emit(f"\teor\t{T0},{T0},{e},ror#19\t@ Sigma1(e)")
            if t4_is_word:
                if t1_is_word:
                    emit(f"\tadd\t{T1},{T1},{T4}")
                else:
                    emit(f"\tmov\t{T1},{T4}")
                    t1_is_word = True
            if has_c[t]:
                emit(f"\tldr\t{T4},[{TB},#{TOFF + OFF_C + 4 * t}]\t@ fixed part of X[{t}]")
            emit(f"\tldr\t{t2},[{TB},#{TOFF + OFF_P + 4 * t}]\t@ K[{t}]")
            if has_c[t]:
                emit(f"\tadd\t{T1},{T1},{T4}\t\t\t@ X[{t}]")
            emit(f"\tadd\t{h},{h},{T1}\t\t\t@ h+=X[i]")
            if t in used_later:
                emit(f"\tstr\t{T1},{xs(t)}")
        else:
            emit(f"\teor\t{T0},{e},{e},ror#5")
            if t != FIRST + 1:  # round 5's Maj is in its new a already
                emit(f"\tadd\t{a},{a},{t2}\t\t\t@ h+=Maj(a,b,c) from the past")
            emit(f"\teor\t{T0},{T0},{e},ror#19\t@ Sigma1(e)")
            if h_folded:
                emit(f"\tadd\t{h},{h},{T1}\t\t\t@ h+=X[i]")
            elif var:
                emit(f"\tldr\t{t2},[{TB},#{TOFF + OFF_P + 4 * t}]\t@ K[{t}]")
                emit(f"\tadd\t{h},{h},{T1}\t\t\t@ h+=X[i]")
            else:
                emit(f"\tldr\t{t2},[{TB},#{TOFF + OFF_P + 4 * t}]\t@ K[{t}]+X[{t}] (fixed)")
        emit(f"\teor\t{T1},{f},{g}")
        emit(f"\tadd\t{h},{h},{T0},ror#6\t@ h+=Sigma1(e)")
        emit(f"\tand\t{T1},{T1},{e}")
        if not h_folded:
            emit(f"\tadd\t{h},{h},{t2}\t\t\t@ h+=K")
        emit(f"\teor\t{T1},{T1},{g}\t\t\t@ Ch(e,f,g)")
        emit(f"\teor\t{T0},{a},{a},ror#11")
        emit(f"\tadd\t{h},{h},{T1}\t\t\t@ h+=Ch(e,f,g)")
        preload(t + 1)
        if t + 1 <= 8:
            # role h of the next round is g here, free once Ch is done
            emit(f"\tldr\t{g},[{TB},#{TOFF + OFF_R + 4 * (3 + t + 1)}]"
                 f"\t@ K[{t + 1}] plus h of round {t + 1}")
        emit(f"\teor\t{t2},{a},{b}\t\t\t@ a^b, b^c in next round")
        emit(f"\teor\t{T0},{T0},{a},ror#20\t@ Sigma0(a)")
        emit(f"\tand\t{t3},{t3},{t2}\t\t\t@ (b^c)&=(a^b)")
        if t != 63:  # the last new e is not part of the output
            emit(f"\tadd\t{d},{d},{h}\t\t\t@ d+=h")
        emit(f"\teor\t{t3},{t3},{b}\t\t\t@ Maj(a,b,c)")
        emit(f"\tadd\t{h},{h},{T0},ror#2\t@ h+=Sigma0(a)")
        t2, t3 = t3, t2

    # after round 63 the roles are back at REGS[0..7]; Maj of the last round is in t2
    if MARK:
        emit("@@END")
    emit(f"\tadd\tr4,r4,{t2}\t\t\t@ h+=Maj(a,b,c) from the past")
    emit(f"\tldr\tr0,[{TB},#{TOFF + OFF_S0}]")
    emit(f"\tldr\tr1,[{TB},#{TOFF + OFF_S0 + 4}]")
    emit(f"\tldr\tr2,[{TB},#{TOFF + OFF_S0 + 8}]")
    emit(f"\tldr\tr3,[{TB},#{TOFF + OFF_S0 + 12}]")
    emit(f"\tldr\tr12,[sp,#{FRAME}]\t\t@ x")
    emit("\tadd\tr4,r4,r0")
    emit("\tadd\tr5,r5,r1")
    emit("\tadd\tr6,r6,r2")
    emit("\tadd\tr7,r7,r3")
    if loop_loads:
        emit(f"\tldr\tr1,[sp,#{FRAME + 4}]\t\t@ j")
        emit(f"\tldr\tr2,[sp,#{FRAME + 8}]\t\t@ steps")
    emit("\tstmia\tr12,{r4,r5,r6,r7}")


def main():
    kind, var_terms, has_c, used_later = classify()
    out = []
    emit = out.append
    emit("@ Generated by gen_chain_arm.py; do not edit. See that file for what this does.")
    emit("@")
    emit("@ void xs_chain_arm(const struct xs_chainpre *pre, uint32_t x[4], uint32_t j,")
    emit("@                   uint32_t steps)")
    emit("@ Runs steps chain steps from hash address j; x holds the chain value as four")
    emit("@ big-endian words (native integers) and is updated in place.")
    emit("\t.text")
    emit("\t.syntax unified")
    emit("\t.arm")
    emit("\t.global\txs_chain_arm")
    emit("\t.type\txs_chain_arm,%function")
    emit("\t.align\t5")
    emit("xs_chain_arm:")
    emit("\tcmp\tr3,#0")
    emit("\tbxeq\tlr")
    emit("\tstmdb\tsp!,{r1,r2,r3,r4-r11,lr}")
    emit(f"\tsub\tsp,sp,#{FRAME}")
    emit("\tmov\tlr,r0\t\t\t@ the per-chain table")
    emit(".Lstep:")
    step_body(emit, kind, var_terms, has_c, used_later)
    emit("\tadd\tr1,r1,#1")
    emit("\tsubs\tr2,r2,#1")
    emit(f"\tstr\tr1,[sp,#{FRAME + 4}]")
    emit(f"\tstr\tr2,[sp,#{FRAME + 8}]")
    emit("\tbne\t.Lstep")
    emit(f"\tadd\tsp,sp,#{FRAME + 12}")
    emit("\tldmia\tsp!,{r4-r11,pc}")
    emit("\t.size\txs_chain_arm,.-xs_chain_arm")
    emit("\t.section\t.note.GNU-stack,\"\",%progbits")
    n = sum(1 for l in out if l.startswith("\t") and not l.startswith("\t."))
    sys.stdout.write("\n".join(out) + "\n")
    sys.stderr.write(f"{n} instructions; changing words: "
                     f"{[t for t in range(16, 64) if kind[t] == VAR]}\n")
    sys.stderr.write(f"fixed words: {[t for t in range(16, 64) if kind[t] == CONST]}\n")


if __name__ == "__main__":
    main()
