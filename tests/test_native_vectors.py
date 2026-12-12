"""
The native signer against other people's test vectors (CPython only):

  * the SHRINCS draft's own vectors, shrincs-bip commit f6ec72bce483
  * the SHRINCSnet node's vectors, bitcoin-dev commit 1a04e67 (src/test/data)
"""
import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from p2mr import native  # noqa: E402
from tests import stateful_reference  # noqa: E402

# test_vectors/*.csv.fp in shrincs-bip
KEYGEN_FINGERPRINT = "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a"
SIGNATURES_FINGERPRINT = "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a"


def load(name):
    with open(os.path.join(ROOT, "tests", "data", name)) as f:
        return json.load(f)


def csv_fingerprint(rows):
    """The fingerprint of the file that Python's csv.writer makes of these rows."""
    return hashlib.sha256("".join(",".join(row) + "\r\n" for row in rows).encode()).hexdigest()


def derived_seed(tag):
    return (hashlib.sha256(tag + b"1").digest() + hashlib.sha256(tag + b"2").digest())[:48]


def keygen(tag, balanced, depth):
    seed = derived_seed(tag)
    seckey, pubkey, _ = native.shrincs_keygen(seed, depth)
    if balanced:
        # The native signer has no balanced trees: take everything else from it
        structure = bytes([1, depth])
        sf_root = stateful_reference.node(seed[:16], seed[32:48], 255, 0, structure)
        seckey = seckey[:64] + structure + sf_root
        pubkey = pubkey[:32] + sf_root
    return seed, seckey, pubkey


class TestShrincs(unittest.TestCase):
    def test_draft_keygen_fingerprint(self):
        rows = [["seed", "structure", "seckey", "pubkey"]]
        for tag, balanced, depth in (
            (b"bxmss-5", True, 5),
            (b"bxmss-8", True, 8),
            (b"uxmss-5", False, 5),
            (b"uxmss-6", False, 6),
            (b"uxmss-8", False, 8),
            (b"uxmss-255", False, 255),
        ):
            seed, seckey, pubkey = keygen(tag, balanced, depth)
            rows.append([seed.hex(), seckey[64:66].hex(), seckey.hex(), pubkey.hex()])
        self.assertEqual(csv_fingerprint(rows), KEYGEN_FINGERPRINT)

    def test_draft_signature_fingerprint(self):
        # The draft hard-codes these keys. This one is not any key of its keygen vectors.
        uxmss_6 = bytes.fromhex(
            "9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061759a6b5e090187b5"
            "ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96000608aaad9493ab2c607c3c3addfa746b6b"
        )
        self.assertEqual(native.shrincs_keygen(uxmss_6[:48], 6)[0], uxmss_6)
        bxmss_5 = keygen(b"bxmss-5", True, 5)[1]
        uxmss_255 = keygen(b"uxmss-255", False, 255)[1]
        msg = b"hello"
        rows = [["seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"]]
        for seckey, counter in (
            (uxmss_6, 0),
            (uxmss_6, 2),
            (bxmss_5, 22),
            (uxmss_6, None),
            (uxmss_255, 64),
            (uxmss_255, 254),
        ):
            if counter is None:
                sig = native.shrincs_sign(seckey, msg)
            else:
                sig = stateful_reference.sign(seckey, msg, counter)
            pubkey = seckey[32:64] + seckey[66:82]
            rows.append(
                [seckey.hex(), pubkey.hex(), msg.hex(), "", "", "" if counter is None else str(counter), sig.hex()]
            )
        self.assertEqual(csv_fingerprint(rows), SIGNATURES_FINGERPRINT)

    def test_node_vectors(self):
        stateless = 0
        for vec in load("shrincs_vectors.json"):
            pubkey, msg, ctx, sig = (bytes.fromhex(vec[k]) for k in ("pubkey", "msg", "ctx", "sig"))
            is_stateless = len(sig) == 5777 and sig[0] == 0xFF
            stateless += vec["valid"] and is_stateless
            # The native verifier knows only stateless signatures and rejects the rest
            expected = vec["valid"] and is_stateless
            self.assertEqual(native.shrincs_verify(pubkey, msg, sig, ctx), expected, vec["comment"])
        self.assertEqual(stateless, 7)

    def test_depth_zero(self):
        seckey, pubkey, _ = native.shrincs_keygen(bytes(range(48)), 0)
        self.assertEqual(seckey[64:66], bytes(2))
        self.assertEqual(
            seckey[66:], stateful_reference.node(seckey[:16], seckey[32:48], 255, 0, bytes(2))
        )
        steps = []
        sig = native.shrincs_sign(seckey, b"m" * 32, progress=steps.append)
        self.assertEqual(steps, list(range(10, 1001, 10)))
        self.assertTrue(native.shrincs_verify(pubkey, b"m" * 32, sig))
        self.assertFalse(native.shrincs_verify(pubkey, b"n" * 32, sig))
        randomized = native.shrincs_sign(seckey, b"m" * 32, opt_rand=b"r" * 16)
        self.assertNotEqual(sig, randomized)
        self.assertTrue(native.shrincs_verify(pubkey, b"m" * 32, randomized))

    def test_top_leaves(self):
        """The leaves from key generation save time, and change nothing else."""
        for i in range(4):
            seed = derived_seed(b"top leaves %d" % i)
            msg = hashlib.sha256(seed).digest()
            seckey, pubkey, top_leaves = native.shrincs_keygen(seed, 0)
            steps = []
            sig = native.shrincs_sign(seckey, msg, msg[:16], steps.append, top_leaves)
            self.assertEqual(sig, native.shrincs_sign(seckey, msg, msg[:16]))
            self.assertEqual(steps, list(range(10, 1001, 10)))

        # Wrong leaves must never give a signature: one wrong bit, and another key's
        # leaves
        wrong_bit = bytes([top_leaves[0] ^ 1]) + top_leaves[1:]
        other_key = native.shrincs_keygen(derived_seed(b"other"), 0)[2]
        for wrong in (wrong_bit, other_key):
            with self.assertRaises(ValueError):
                native.shrincs_sign(seckey, msg, msg[:16], None, wrong)
        with self.assertRaises(ValueError):
            native.shrincs_sign(seckey, msg, msg[:16], None, top_leaves[:-16])


class TestP521(unittest.TestCase):
    def test_node_vectors(self):
        valid = 0
        for vec in load("p521_schnorr_vectors.json"):
            pubkey, msg, sig = (bytes.fromhex(vec[k]) for k in ("pubkey", "msg", "sig"))
            self.assertEqual(native.p521_verify(pubkey, msg, sig), vec["valid"], vec["comment"])
            valid += vec["valid"]
        self.assertGreater(valid, 10)

    def test_signatures_match_the_node(self):
        """Signing is deterministic with zero aux, so ours must equal the node's bytes."""
        order = int(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
            "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16
        )
        matched = []
        for vec in load("p521_schnorr_vectors.json"):
            name = vec["comment"].split(",")[0]
            scalar = {"secret key 1": 1, "secret key n-1": order - 1, "secret key n - 1": order - 1}.get(name)
            if scalar is None or not vec["valid"]:
                continue
            seckey = scalar.to_bytes(66, "big")
            self.assertEqual(native.p521_pubkey(seckey).hex(), vec["pubkey"])
            self.assertEqual(native.p521_sign(seckey, bytes.fromhex(vec["msg"]), bytes(32)).hex(), vec["sig"], vec["comment"])
            matched.append(vec["comment"])
        self.assertGreaterEqual(len(matched), 3)

    def test_seckey_reduction(self):
        order_minus_1 = int(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
            "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408", 16
        )
        for material in (bytes(128), b"\xff" * 128, hashlib.sha512(b"a").digest() * 2):
            expected = int.from_bytes(material, "big") % order_minus_1 + 1
            self.assertEqual(int.from_bytes(native.p521_seckey(material), "big"), expected)

    def test_rejects_bad_secret_keys(self):
        for seckey in (bytes(66), b"\xff" * 66):
            with self.assertRaises(ValueError):
                native.p521_sign(seckey, b"m", bytes(32))
            with self.assertRaises(ValueError):
                native.p521_keypair(seckey)

    def test_keypair(self):
        """
        A keypair signs as its secret key does, and one whose halves differ signs nothing.
        """
        order = int(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
            "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16
        )
        keypairs, negated = [], set()
        for i in range(8):
            seckey = native.p521_seckey(hashlib.sha512(b"keypair %d" % i).digest() * 2)
            keypair = native.p521_keypair(seckey)
            self.assertEqual(keypair[66:], native.p521_pubkey(seckey))
            # The secret key itself, or the order minus it
            self.assertIn(int.from_bytes(keypair[:66], "big"), (int.from_bytes(seckey, "big"), order - int.from_bytes(seckey, "big")))
            msg, aux = hashlib.sha256(b"msg %d" % i).digest(), hashlib.sha256(b"aux %d" % i).digest()
            sig = native.p521_sign_keypair(keypair, msg, aux)
            self.assertEqual(sig, native.p521_sign(seckey, msg, aux))
            self.assertTrue(native.p521_verify(keypair[66:], msg, sig))
            keypairs.append(keypair)
            negated.add(keypair[:66] != seckey)
        # Among these eight keys, some have a point with an odd Y and some an even one
        self.assertEqual(negated, set([True, False]))
        for wrong in (keypairs[0][:66] + keypairs[1][66:], bytes(66) + keypairs[0][66:]):
            with self.assertRaises(ValueError):
                native.p521_sign_keypair(wrong, b"m", bytes(32))


if __name__ == "__main__":
    unittest.main()
