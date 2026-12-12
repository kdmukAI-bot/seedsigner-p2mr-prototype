"""
The P2MR addresses that a seed controls, and the keys behind them.

Every address has its own keys. None of them can be derived from an xpub, so the signer
has to export the keys of every address that the coordinator will use. An address is a
tree of two leaves, either of which can spend:

    PQC leaf (version 0xc2):  <0x01 || SHRINCS key> OP_CHECKSIG
    ECC leaf (version 0xc4):  <P-521 key> OP_CHECKSIG
"""
import hmac

from embit import bech32, hashes
from embit.networks import NETWORKS
from embit.script import Script

from p2mr import native

OP_2 = 0x52
OP_CHECKSIG = 0xAC

LEAF_VERSION__PQC = 0xC2
LEAF_VERSION__ECC = 0xC4
KEY_TYPE__SHRINCS = 0x01

SIGNATURE_TYPE__SHRINCS = "shrincs"
SIGNATURE_TYPE__P521 = "p521"

# The depth of the SHRINCS key's stateful tree. The depth is part of the public key, so
# changing it changes the address. A depth of zero has no stateful signatures, which rules
# out ever reusing one.
SHRINCS_TREE_DEPTH = 0

# The two kinds of address, numbered as in BIP-44
BRANCH__RECEIVE = 0
BRANCH__CHANGE = 1

# Each payment uses up one change address. More of them would make the export slower to
# derive and its QR code harder to scan.
EXPORT_PREFIX = "P2MR:"
EXPORTED_CHANGE_ADDRESSES = 3


def _hmac_sha512(key, msg):
    return hmac.new(key, msg, digestmod="sha512").digest()


def derive_key_material(seed_bytes, labels):
    """
    32 bytes of key material for a path of labels, as SLIP-21 derives symmetric keys.

    PROTOTYPE RULE: no standard says how to derive SHRINCS or P-521 keys from a BIP-39
    seed. This one uses hashing alone. With no secp256k1 anywhere in the path, breaking
    secp256k1 says nothing about these keys.
    """
    node = _hmac_sha512(b"Symmetric key seed", seed_bytes)
    for label in labels:
        node = _hmac_sha512(node[:32], b"\x00" + label)
    return node[32:]


def p2mr_address(script_pubkey, network):
    """The address of any output that embit can encode, and of P2MR outputs."""
    data = script_pubkey.data
    if len(data) == 34 and data[0] == OP_2 and data[1] == 32:
        return bech32.encode(NETWORKS[network]["bech32"], 2, data[2:])
    return script_pubkey.address(NETWORKS[network])


class P2MRLeaf:
    def __init__(self, signature_type, version, key):
        self.signature_type = signature_type
        self.version = version
        # The public key exactly as the script pushes it
        self.key = key
        self.script = bytes([len(key)]) + key + bytes([OP_CHECKSIG])
        self.hash = hashes.tagged_hash("TapLeaf", bytes([version, len(self.script)]) + self.script)
        # Set by the wallet, since it contains the hash of the other leaf
        self.control_block = None


class P2MRAddress:
    def __init__(self, seed_bytes, branch, index):
        """seed_bytes is the 64-byte BIP-39 seed."""
        self.branch = branch
        self.index = index
        path = [b"SeedSigner P2MR prototype"]
        if branch == BRANCH__CHANGE:
            path.append(b"change")
        path.append(str(index).encode())

        material = derive_key_material(seed_bytes, path + [b"SHRINCS"])
        shrincs_seed = _hmac_sha512(material, b"seed")[:48]
        # The leaves are part of every signature, so keeping them makes signing faster
        self._shrincs_seckey, self.shrincs_pubkey, self._shrincs_top_leaves = native.shrincs_keygen(
            shrincs_seed, SHRINCS_TREE_DEPTH
        )

        material = derive_key_material(seed_bytes, path + [b"P-521"])
        p521_seckey = native.p521_seckey(_hmac_sha512(material, b"0") + _hmac_sha512(material, b"1"))
        # The keypair ends with the public key, and signing with it saves computing that
        # again
        self._p521_keypair = native.p521_keypair(p521_seckey)
        self.p521_pubkey = self._p521_keypair[66:]

        pqc = P2MRLeaf(SIGNATURE_TYPE__SHRINCS, LEAF_VERSION__PQC, bytes([KEY_TYPE__SHRINCS]) + self.shrincs_pubkey)
        ecc = P2MRLeaf(SIGNATURE_TYPE__P521, LEAF_VERSION__ECC, self.p521_pubkey)
        pqc.control_block = bytes([pqc.version | 1]) + ecc.hash
        ecc.control_block = bytes([ecc.version | 1]) + pqc.hash
        self.leaves = [pqc, ecc]

        root = hashes.tagged_hash("TapBranch", min(pqc.hash, ecc.hash) + max(pqc.hash, ecc.hash))
        self.script_pubkey = Script(bytes([OP_2, 32]) + root)

    def leaf(self, signature_type):
        for leaf in self.leaves:
            if leaf.signature_type == signature_type:
                return leaf
        raise ValueError(signature_type)

    def encode(self, network="signet"):
        return p2mr_address(self.script_pubkey, network)

    def sign(self, signature_type, msg, rand, progress=None):
        """Signs a 32-byte signature hash. rand is 32 random bytes."""
        if signature_type == SIGNATURE_TYPE__SHRINCS:
            return native.shrincs_sign(self._shrincs_seckey, msg, rand[:16], progress, self._shrincs_top_leaves)
        return native.p521_sign_keypair(self._p521_keypair, msg, rand)


class P2MRWallet:
    def __init__(self, seed_bytes):
        self._seed_bytes = seed_bytes
        self._addresses = {}
        # Called before each derivation, which takes seconds on the ESP32
        self.on_derive = None

    def get(self, branch, index):
        """The address with that number. Each is derived once, when it's first needed."""
        if (branch, index) not in self._addresses:
            if self.on_derive:
                self.on_derive()
            self._addresses[(branch, index)] = P2MRAddress(self._seed_bytes, branch, index)
        return self._addresses[(branch, index)]

    def find(self, script_pubkey):
        """The address with that script, if it's among those derived so far."""
        for address in self._addresses.values():
            if address.script_pubkey == script_pubkey:
                return address
        return None

    def export(self):
        """
        What the coordinator needs to watch this wallet: the public keys of the first
        receive address and of the first few change addresses. Uppercase makes a smaller
        QR code.
        """
        addresses = [self.get(BRANCH__RECEIVE, 0)]
        addresses += [self.get(BRANCH__CHANGE, i) for i in range(EXPORTED_CHANGE_ADDRESSES)]
        return EXPORT_PREFIX + "/".join([(a.shrincs_pubkey + a.p521_pubkey).hex().upper() for a in addresses])
