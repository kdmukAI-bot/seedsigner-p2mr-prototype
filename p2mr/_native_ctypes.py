"""CPython bindings for the desktop and Raspberry Pi Zero W builds of native/ (see
native/p2mr_signer.h)."""
import ctypes
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
# On the Raspberry Pi Zero W, scripts/deploy_pi.sh puts the library in this folder
_PATH = os.path.join(_HERE, "libp2mr_signer.so")
if not os.path.exists(_PATH):
    _PATH = os.path.join(_HERE, "..", "build", "desktop", "libp2mr_signer.so")
_lib = ctypes.CDLL(os.environ.get("P2MR_SIGNER_LIB", _PATH))

_PROGRESS = ctypes.CFUNCTYPE(None, ctypes.c_uint16, ctypes.c_void_p)
_BYTES = ctypes.c_char_p
_SIZE = ctypes.c_size_t

_lib.p2mr_shrincs_keygen.argtypes = [_BYTES, ctypes.c_uint8, _BYTES, _BYTES, _BYTES]
_lib.p2mr_shrincs_sign.argtypes = [
    _BYTES, _BYTES, _SIZE, _BYTES, _SIZE, _BYTES, _BYTES, _PROGRESS, ctypes.c_void_p, _BYTES
]
_lib.p2mr_shrincs_verify.argtypes = [_BYTES, _BYTES, _SIZE, _BYTES, _SIZE, _BYTES, _SIZE]
_lib.p2mr_p521_seckey.argtypes = [_BYTES, _BYTES]
_lib.p2mr_p521_pubkey.argtypes = [_BYTES, _BYTES]
_lib.p2mr_p521_sign.argtypes = [_BYTES, _BYTES, _SIZE, _BYTES, _BYTES]
_lib.p2mr_p521_verify.argtypes = [_BYTES, _BYTES, _SIZE, _BYTES]
_lib.p2mr_p521_keypair.argtypes = [_BYTES, _BYTES]
_lib.p2mr_p521_sign_keypair.argtypes = [_BYTES, _BYTES, _SIZE, _BYTES, _BYTES]


def _check_size(name, value, size):
    if len(value) != size:
        raise ValueError(f"{name} must be {size} bytes")


def _check_result(code):
    if code != 0:
        raise ValueError(f"p2mr_signer error {code}")


def shrincs_keygen(seed, depth):
    _check_size("seed", seed, 48)
    seckey = ctypes.create_string_buffer(82)
    pubkey = ctypes.create_string_buffer(48)
    top_leaves = ctypes.create_string_buffer(8192)
    _check_result(_lib.p2mr_shrincs_keygen(seed, depth, seckey, pubkey, top_leaves))
    return seckey.raw, pubkey.raw, top_leaves.raw


def shrincs_sign(seckey, msg, opt_rand=None, progress=None, top_leaves=None, ctx=b""):
    _check_size("seckey", seckey, 82)
    if opt_rand is not None:
        _check_size("opt_rand", opt_rand, 16)
    if top_leaves is not None:
        _check_size("top_leaves", top_leaves, 8192)
    callback = _PROGRESS(lambda permille, _: progress(permille)) if progress else _PROGRESS()
    sig = ctypes.create_string_buffer(5777)
    _check_result(
        _lib.p2mr_shrincs_sign(seckey, msg, len(msg), ctx, len(ctx), opt_rand, top_leaves, callback, None, sig)
    )
    return sig.raw


def shrincs_verify(pubkey, msg, sig, ctx=b""):
    _check_size("pubkey", pubkey, 48)
    return _lib.p2mr_shrincs_verify(pubkey, msg, len(msg), ctx, len(ctx), sig, len(sig)) == 0


def p521_seckey(material):
    _check_size("material", material, 128)
    seckey = ctypes.create_string_buffer(66)
    _check_result(_lib.p2mr_p521_seckey(material, seckey))
    return seckey.raw


def p521_pubkey(seckey):
    _check_size("seckey", seckey, 66)
    pubkey = ctypes.create_string_buffer(66)
    _check_result(_lib.p2mr_p521_pubkey(seckey, pubkey))
    return pubkey.raw


def p521_sign(seckey, msg, aux):
    _check_size("seckey", seckey, 66)
    _check_size("aux", aux, 32)
    sig = ctypes.create_string_buffer(132)
    _check_result(_lib.p2mr_p521_sign(seckey, msg, len(msg), aux, sig))
    return sig.raw


def p521_keypair(seckey):
    _check_size("seckey", seckey, 66)
    keypair = ctypes.create_string_buffer(132)
    _check_result(_lib.p2mr_p521_keypair(seckey, keypair))
    return keypair.raw


def p521_sign_keypair(keypair, msg, aux):
    _check_size("keypair", keypair, 132)
    _check_size("aux", aux, 32)
    sig = ctypes.create_string_buffer(132)
    _check_result(_lib.p2mr_p521_sign_keypair(keypair, msg, len(msg), aux, sig))
    return sig.raw


def p521_verify(pubkey, msg, sig):
    return len(pubkey) == 66 and len(sig) == 132 and _lib.p2mr_p521_verify(pubkey, msg, len(msg), sig) == 0
