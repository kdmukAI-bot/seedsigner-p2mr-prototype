"""
SHRINCS keys and signatures for many pseudo-random seeds, messages, and randomness, on the
board and on the desktop (scripts/sign_compare.sh). Every line that starts with "=" has to
be the same on both: the desktop hashes in plain C, and the board on its SHA unit. Every
fourth signature is made without the saved leaves, so that the board computes the top tree
too. The keys have the wallet's tree depth, and every other signature is under HashCover's
context, as in its leaves.

Then P-521 for as many pseudo-random keys: the keypair, the signature from the secret key
and from the keypair, verification of that signature and of one with a bit flipped, and
(every fourth key) signing with a keypair whose halves don't match, which must fail.
"""
import gc
import sys

from embit import hashes

from p2mr import native
from p2mr.wallet import LEAF_VERSION__PQC, LEAF_VERSION__TAPSCRIPT, SHRINCS_CONTEXT, SHRINCS_TREE_DEPTH

CASES = int(sys.argv[1]) if len(sys.argv) > 1 else 24


def det(label, i):
    return hashes.sha256(b"sign_compare %s %d" % (label, i))


for i in range(CASES):
    gc.collect()
    seed = det(b"seed", i) + det(b"seed2", i)[:16]
    seckey, pubkey, leaves = native.shrincs_keygen(seed, SHRINCS_TREE_DEPTH)
    print("=", i, "key", hashes.sha256(pubkey + leaves).hex())
    msg = det(b"msg", i)
    rand = det(b"rand", i)[:16]
    ctx = SHRINCS_CONTEXT[LEAF_VERSION__TAPSCRIPT if i % 2 else LEAF_VERSION__PQC]
    sig = native.shrincs_sign(seckey, msg, rand, None, None if i % 4 == 3 else leaves, ctx)
    print("=", i, "sig", hashes.sha256(sig).hex(), bool(native.shrincs_verify(pubkey, msg, sig, ctx)))

for i in range(CASES):
    gc.collect()
    seckey = native.p521_seckey(b"".join(det(b"p521 key %d" % j, i) for j in range(4)))
    keypair = native.p521_keypair(seckey)
    msg = det(b"p521 msg", i)
    aux = det(b"p521 aux", i)
    sig = native.p521_sign(seckey, msg, aux)
    bad = bytearray(sig)
    bad[i * 7 % 132] ^= 1 << (i % 8)
    print(
        "=", i, "p521", hashes.sha256(keypair + sig).hex(), native.p521_pubkey(seckey) == keypair[66:],
        native.p521_sign_keypair(keypair, msg, aux) == sig, bool(native.p521_verify(keypair[66:], msg, sig)),
        bool(native.p521_verify(keypair[66:], msg, bytes(bad))),
    )
    if i % 4 == 0:
        other = native.p521_keypair(native.p521_seckey(det(b"p521 other", i) * 4))
        try:
            native.p521_sign_keypair(keypair[:66] + other[66:], msg, aux)
            print("=", i, "p521 mismatched keypair signed")
        except ValueError:
            print("=", i, "p521 mismatched keypair refused")
print("= done")
