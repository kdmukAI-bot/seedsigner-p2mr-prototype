"""
The native signer: the `p2mr_signer` module built into the firmware on MicroPython, or the
desktop shared library through ctypes on CPython. Both offer the functions below.

    shrincs_keygen(seed, depth) -> (seckey, pubkey, top_leaves)
    shrincs_sign(seckey, msg, opt_rand=None, progress=None, top_leaves=None, ctx=b"") -> signature
    shrincs_verify(pubkey, msg, sig, ctx=b"") -> bool
    p521_seckey(material) -> seckey
    p521_pubkey(seckey) -> pubkey
    p521_sign(seckey, msg, aux) -> signature
    p521_keypair(seckey) -> keypair
    p521_sign_keypair(keypair, msg, aux) -> signature
    p521_verify(pubkey, msg, sig) -> bool

`progress` is called once for each percent of a SHRINCS signature, with 10 to 1000.

`top_leaves` is 8 KB of public data that every signature of that key needs. Signing gives
the same signature without it, but has to compute it again, which takes longer.

A P-521 `keypair` is 132 bytes: the secret key that signing uses (the given one, or the
order minus it), then the public key. It is as secret as the secret key. Signing with it
gives the same signature as with the secret key, without computing the public key again.
"""
import sys

if sys.implementation.name == "micropython":
    from p2mr_signer import (  # noqa: F401
        p521_keypair,
        p521_pubkey,
        p521_seckey,
        p521_sign,
        p521_sign_keypair,
        p521_verify,
        shrincs_keygen,
        shrincs_sign,
        shrincs_verify,
    )
else:
    from p2mr._native_ctypes import (  # noqa: F401
        p521_keypair,
        p521_pubkey,
        p521_seckey,
        p521_sign,
        p521_sign_keypair,
        p521_verify,
        shrincs_keygen,
        shrincs_sign,
        shrincs_verify,
    )
