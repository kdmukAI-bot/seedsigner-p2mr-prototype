"""
The native signer: the `p2mr_signer` module built into the firmware on MicroPython, or the
desktop shared library through ctypes on CPython. Both offer the functions below.

    shrincs_keygen(seed, depth) -> (seckey, pubkey)
    shrincs_sign(seckey, msg, opt_rand=None, progress=None) -> signature
    shrincs_verify(pubkey, msg, sig, ctx=b"") -> bool
    p521_seckey(material) -> seckey
    p521_pubkey(seckey) -> pubkey
    p521_sign(seckey, msg, aux) -> signature
    p521_verify(pubkey, msg, sig) -> bool

`progress` is called once for each percent of a SHRINCS signature, with 10 to 1000.
"""
import sys

if sys.implementation.name == "micropython":
    from p2mr_signer import (  # noqa: F401
        p521_pubkey,
        p521_seckey,
        p521_sign,
        p521_verify,
        shrincs_keygen,
        shrincs_sign,
        shrincs_verify,
    )
else:
    from p2mr._native_ctypes import (  # noqa: F401
        p521_pubkey,
        p521_seckey,
        p521_sign,
        p521_verify,
        shrincs_keygen,
        shrincs_sign,
        shrincs_verify,
    )
