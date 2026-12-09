"""
TEST ONLY. The stateful half of SHRINCS, written from the draft's text.

The draft publishes its test vectors only as the SHA-256 fingerprint of a whole file, and
those files mix stateful and stateless rows. This fills in the stateful rows, so that a
matching fingerprint proves the native signer's stateless rows byte for byte. It must never
be used to sign a transaction.
"""
import hashlib
import hmac

HEIGHT = 255
CONSTANT_SUM = 240  # 32 chains, each averaging half of 15 steps


def _address(height, index, kind, word1=0, word2=0, word3=0):
    return (
        height.to_bytes(1, "big")
        + index.to_bytes(8, "big")
        + bytes([kind])
        + word1.to_bytes(4, "big")
        + word2.to_bytes(4, "big")
        + word3.to_bytes(4, "big")
    )


def _hash(pk_seed, data):
    return hashlib.sha256(pk_seed + bytes(48) + data).digest()[:16]


def _chain(pk_seed, height, index, chain, node, start, stop):
    for step in range(start, stop):
        node = _hash(pk_seed, _address(height, index, 16, 0, chain, step) + node)
    return node


def _secret(sk_seed, pk_seed, height, index, structure, chain):
    word = (structure[0] << 24) + (structure[1] << 16)
    return _hash(pk_seed, _address(height, index, 21, word, chain) + sk_seed)


def _leaf(sk_seed, pk_seed, height, index, structure):
    tips = b"".join(
        _chain(pk_seed, height, index, i, _secret(sk_seed, pk_seed, height, index, structure, i), 0, 15)
        for i in range(32)
    )
    return _hash(pk_seed, _address(height, index, 17) + tips)


def node(sk_seed, pk_seed, height, index, structure):
    balanced, depth = structure
    if HEIGHT - height == depth or (not balanced and index == 1):
        return _leaf(sk_seed, pk_seed, height, index, structure)
    # The left spine of an unbalanced tree is up to 255 levels deep, within Python's limit
    left = node(sk_seed, pk_seed, height - 1, 2 * index, structure)
    right = node(sk_seed, pk_seed, height - 1, 2 * index + 1, structure)
    return _hash(pk_seed, _address(height, index, 18) + left + right)


def _position(structure, counter):
    """The (index, height) of the leaf that a state counter selects."""
    balanced, depth = structure
    if balanced:
        return counter, HEIGHT - depth
    return (0, HEIGHT - depth) if counter == depth else (1, HEIGHT - 1 - counter)


def sign(seckey, msg, counter):
    sk_seed, sk_prf, pk_seed, sl_root = (seckey[i : i + 16] for i in (0, 16, 32, 48))
    structure, sf_root = seckey[64:66], seckey[66:82]
    index, height = _position(structure, counter)
    depth = HEIGHT - height

    leaf = height.to_bytes(1, "big") + index.to_bytes(8, "big")
    bound = bytes(2) + sl_root + msg  # with an empty context
    r = hmac.new(sk_prf + b"\xff" * 48, pk_seed + leaf + bound, hashlib.sha256).digest()[:16]
    inner = hashlib.sha256(r + pk_seed + sf_root + leaf + bound).digest()
    digest = hashlib.sha256(r + pk_seed + inner + leaf).digest()

    for grind in range(2**16):
        suffix = grind.to_bytes(2, "big")
        candidate = _hash(pk_seed, _address(height, index, 22)[:10] + digest + bytes(8) + suffix)
        steps = [nibble for byte in candidate for nibble in (byte >> 4, byte & 15)]
        if sum(steps) == CONSTANT_SUM:
            break
    sig = suffix + b"".join(
        _chain(pk_seed, height, index, i, _secret(sk_seed, pk_seed, height, index, structure, i), 0, n)
        for i, n in enumerate(steps)
    )
    for level in range(depth):
        sig += node(sk_seed, pk_seed, height + level, (index >> level) ^ 1, structure)
    return bytes([height]) + r + index.to_bytes((min(depth, 64) + 7) // 8, "big") + sig
