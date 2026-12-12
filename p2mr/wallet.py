"""
The P2MR addresses that a seed controls, and the keys behind them.

Every address has its own keys. None of them can be derived from an xpub, so the signer
has to export the keys of every address that the coordinator will use. An address is a
tree of eight leaves, any of which can spend: every signature option of the Delving
Bitcoin design, and those of HashCover, the competing proposal that SHRINCSnet also runs.
S, P, and X are the address's SHRINCS, P-521, and x-only secp256k1 keys.

    Delving design, PQC leaf version (0xc2):
        SHRINCS                         <0x01 S> OP_CHECKSIG
        SHRINCS + P-521                 <0x03 S P> OP_CHECKSIG
        SHRINCS + P-521 + secp256k1     <0x07 S P X> OP_CHECKSIG
    Delving design, ECC leaf version (0xc4):
        P-521                           <P> OP_CHECKSIG
        P-521 + secp256k1               <P X> OP_CHECKSIG
    HashCover, tapscript leaf version (0xc0):
        SHRINCS                         <S> OP_CHECKSHRINCS
        SHRINCS + secp256k1             <X> OP_CHECKSIGVERIFY <S> OP_CHECKSHRINCS
        secp256k1                       <X> OP_CHECKSIG

The tree is balanced: every leaf is three levels down, so every spend carries the same
Merkle path and the sizes of the options compare directly.

The Delving design's hybrids are one key and one signature, its parts weakest first, each
part signing the signature hash and the parts before it. HashCover has no hybrid keys: its
hybrid is a script of two checks, and each signature signs the signature hash alone.

PROTOTYPE RULE: every leaf with a SHRINCS key uses the same one, and likewise for P-521
and secp256k1. Their signatures can't stand in for each other: each signs a message that
commits to its own leaf and key version, and SHRINCS signs under a context of its leaf
version's own.
"""
import hmac

from embit import bech32, compact, hashes
from embit.networks import NETWORKS
from embit.script import Script
from embit.util import secp256k1

from p2mr import native

OP_2 = 0x52
OP_PUSHDATA1 = 0x4C
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
# HashCover's bip-checkshrincs, in tapscript only
OP_CHECKSHRINCS = 0xD2

LEAF_VERSION__TAPSCRIPT = 0xC0
LEAF_VERSION__PQC = 0xC2
LEAF_VERSION__ECC = 0xC4

# The first byte of a key in the PQC leaf version: a bitmask of its schemes, 0x01 SHRINCS,
# 0x02 P-521, and 0x04 secp256k1. It is also the signature hash's key_version.
KEY_TYPE__SHRINCS = 0x01
KEY_TYPE__SHRINCS_P521 = 0x03
KEY_TYPE__SHRINCS_P521_SECP256K1 = 0x07
# The signature hash's key_version for a 98-byte key in the ECC leaf version (the same
# bitmask), and for HashCover's SHRINCS keys. Every other key's is 0.
KEY_VERSION__P521_SECP256K1 = 0x06
KEY_VERSION__HASHCOVER_SHRINCS = 0x03

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01

# The signature schemes, in the order that the signatures of a hybrid go: weakest first
SCHEME__SECP256K1 = "secp256k1"
SCHEME__P521 = "P-521"
SCHEME__SHRINCS = "SHRINCS"
SCHEMES = (SCHEME__SECP256K1, SCHEME__P521, SCHEME__SHRINCS)

# A stateless SHRINCS signature, and BIP-340 signatures on each curve. Every one of them
# always has this size.
SCHEME_SIGNATURE_SIZE = {
    SCHEME__SECP256K1: 64,
    SCHEME__P521: 132,
    SCHEME__SHRINCS: 5777,
}

# The signature options, one for each leaf, in the order that the signing screen offers
# them
SIGNATURE_TYPE__SHRINCS = "shrincs"
SIGNATURE_TYPE__SHRINCS_P521 = "shrincs_p521"
SIGNATURE_TYPE__SHRINCS_P521_SECP256K1 = "shrincs_p521_secp256k1"
SIGNATURE_TYPE__P521 = "p521"
SIGNATURE_TYPE__P521_SECP256K1 = "p521_secp256k1"
SIGNATURE_TYPE__HASHCOVER_SHRINCS = "hashcover_shrincs"
SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1 = "hashcover_shrincs_secp256k1"
SIGNATURE_TYPE__HASHCOVER_SECP256K1 = "hashcover_secp256k1"
SIGNATURE_TYPES = (
    SIGNATURE_TYPE__SHRINCS,
    SIGNATURE_TYPE__SHRINCS_P521,
    SIGNATURE_TYPE__SHRINCS_P521_SECP256K1,
    SIGNATURE_TYPE__P521,
    SIGNATURE_TYPE__P521_SECP256K1,
    SIGNATURE_TYPE__HASHCOVER_SHRINCS,
    SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1,
    SIGNATURE_TYPE__HASHCOVER_SECP256K1,
)

# What the screens call each option. The Delving design's go by their schemes alone, as
# the design has no name of its own. Names of schemes and proposals: not translated.
SIGNATURE_TYPE_NAMES = {
    SIGNATURE_TYPE__SHRINCS: "SHRINCS",
    SIGNATURE_TYPE__SHRINCS_P521: "SHRINCS + P-521",
    SIGNATURE_TYPE__SHRINCS_P521_SECP256K1: "SHRINCS + P-521 + secp256k1",
    SIGNATURE_TYPE__P521: "P-521",
    SIGNATURE_TYPE__P521_SECP256K1: "P-521 + secp256k1",
    SIGNATURE_TYPE__HASHCOVER_SHRINCS: "HashCover SHRINCS",
    SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1: "HashCover SHRINCS + secp256k1",
    SIGNATURE_TYPE__HASHCOVER_SECP256K1: "HashCover secp256k1",
}

# The SHRINCS context of each leaf version that has SHRINCS keys
SHRINCS_CONTEXT = {
    LEAF_VERSION__PQC: b"",
    LEAF_VERSION__TAPSCRIPT: b"bitcoin/tapscript",
}

# The depth of the SHRINCS key's stateful tree. The depth is part of the public key, so
# changing it changes the address. The SHRINCS BIP forbids depth 0; depth 1 is the
# smallest tree that it allows. The prototype never signs statefully, so the tree's two
# one-time keys stay unused.
SHRINCS_TREE_DEPTH = 1

SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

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
    seed. This one uses hashing alone, and derives the secp256k1 key the same way, beside
    the others. Breaking secp256k1 gives away the secp256k1 key alone: not the seed, and
    not the other keys.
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


def tap_branch(a, b):
    return hashes.tagged_hash("TapBranch", min(a, b) + max(a, b))


def push(data):
    """A script's push of up to 255 bytes."""
    if len(data) < OP_PUSHDATA1:
        return bytes([len(data)]) + data
    return bytes([OP_PUSHDATA1, len(data)]) + data


class WitnessItem:
    """
    One signature in a leaf's witness, and one signature field in the psbt.

    It joins the signatures of its schemes, weakest first. Each signs the signature hash
    and the signatures before it, then the hash type follows if it isn't SIGHASH_DEFAULT.
    """
    def __init__(self, key, key_version, schemes, hash_type=SIGHASH_DEFAULT, shrincs_context=b""):
        # The public key exactly as the script pushes it, which names the psbt field
        self.key = key
        self.key_version = key_version
        self.schemes = schemes
        self.hash_type = hash_type
        self.shrincs_context = shrincs_context
        self.size = sum(SCHEME_SIGNATURE_SIZE[s] for s in schemes) + (0 if hash_type == SIGHASH_DEFAULT else 1)


class P2MRLeaf:
    def __init__(self, signature_type, version, script, items):
        self.signature_type = signature_type
        self.version = version
        self.script = script
        # In the witness's order: the bottom of the stack first
        self.items = items
        self.hash = hashes.tagged_hash("TapLeaf", bytes([version]) + compact.to_bytes(len(script)) + script)
        # Set by the wallet, since it contains the hashes of the other leaves
        self.control_block = None

    @property
    def schemes(self):
        """Every scheme that signs for this leaf, weakest first."""
        return [s for s in SCHEMES if any(s in item.schemes for item in self.items)]

    @property
    def signature_size(self):
        """All of the leaf's signatures together, as they go in the witness."""
        return sum(item.size for item in self.items)


def pqc_leaf(signature_type, key_type, key, schemes):
    """A leaf of the PQC leaf version, whose key begins with its type."""
    key = bytes([key_type]) + key
    item = WitnessItem(key, key_type, schemes, SIGHASH_ALL)
    return P2MRLeaf(signature_type, LEAF_VERSION__PQC, push(key) + bytes([OP_CHECKSIG]), [item])


def merkle_root(leaves):
    """
    The root of a balanced tree of the leaves, whose number is a power of two. Sets each
    leaf's control block: its leaf version with bit 0 set, then the Merkle path from the
    leaf up to the root.
    """
    paths = [b""] * len(leaves)
    nodes = [(leaf.hash, [n]) for n, leaf in enumerate(leaves)]
    while len(nodes) > 1:
        parents = []
        for i in range(0, len(nodes), 2):
            (left, under_left), (right, under_right) = nodes[i], nodes[i + 1]
            for n in under_left:
                paths[n] += right
            for n in under_right:
                paths[n] += left
            parents.append((tap_branch(left, right), under_left + under_right))
        nodes = parents
    for leaf, path in zip(leaves, paths):
        leaf.control_block = bytes([leaf.version | 1]) + path
    return nodes[0][0]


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

        # 512 bits modulo the 256-bit order, plus 1: the bias is negligible
        material = derive_key_material(seed_bytes, path + [b"secp256k1"])
        number = int.from_bytes(_hmac_sha512(material, b"0"), "big") % (SECP256K1_ORDER - 1) + 1
        secp256k1_seckey = number.to_bytes(32, "big")
        self._secp256k1_keypair = secp256k1.keypair_create(secp256k1_seckey)
        point = secp256k1.ec_pubkey_create(secp256k1_seckey)
        # libsecp256k1's own form of the key, which its verification takes
        self._secp256k1_xonly = secp256k1.xonly_pubkey_from_pubkey(point)[0]
        self.secp256k1_pubkey = secp256k1.ec_pubkey_serialize(point, secp256k1.EC_COMPRESSED)[1:33]

        S, P, X = self.shrincs_pubkey, self.p521_pubkey, self.secp256k1_pubkey
        tapscript = SHRINCS_CONTEXT[LEAF_VERSION__TAPSCRIPT]
        hashcover_shrincs = WitnessItem(S, KEY_VERSION__HASHCOVER_SHRINCS, [SCHEME__SHRINCS], shrincs_context=tapscript)
        hashcover_secp256k1 = WitnessItem(X, 0, [SCHEME__SECP256K1])
        # The order of the signing screen's choices
        self.leaves = [
            pqc_leaf(SIGNATURE_TYPE__SHRINCS, KEY_TYPE__SHRINCS, S, [SCHEME__SHRINCS]),
            pqc_leaf(SIGNATURE_TYPE__SHRINCS_P521, KEY_TYPE__SHRINCS_P521, S + P, [SCHEME__P521, SCHEME__SHRINCS]),
            pqc_leaf(SIGNATURE_TYPE__SHRINCS_P521_SECP256K1, KEY_TYPE__SHRINCS_P521_SECP256K1, S + P + X, list(SCHEMES)),
            P2MRLeaf(
                SIGNATURE_TYPE__P521,
                LEAF_VERSION__ECC,
                push(P) + bytes([OP_CHECKSIG]),
                [WitnessItem(P, 0, [SCHEME__P521])],
            ),
            P2MRLeaf(
                SIGNATURE_TYPE__P521_SECP256K1,
                LEAF_VERSION__ECC,
                push(P + X) + bytes([OP_CHECKSIG]),
                [WitnessItem(P + X, KEY_VERSION__P521_SECP256K1, [SCHEME__SECP256K1, SCHEME__P521])],
            ),
            P2MRLeaf(
                SIGNATURE_TYPE__HASHCOVER_SHRINCS,
                LEAF_VERSION__TAPSCRIPT,
                push(S) + bytes([OP_CHECKSHRINCS]),
                [hashcover_shrincs],
            ),
            # As in HashCover's own example: secp256k1 is checked first, so its signature
            # is on top of the stack
            P2MRLeaf(
                SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1,
                LEAF_VERSION__TAPSCRIPT,
                push(X) + bytes([OP_CHECKSIGVERIFY]) + push(S) + bytes([OP_CHECKSHRINCS]),
                [hashcover_shrincs, hashcover_secp256k1],
            ),
            P2MRLeaf(
                SIGNATURE_TYPE__HASHCOVER_SECP256K1,
                LEAF_VERSION__TAPSCRIPT,
                push(X) + bytes([OP_CHECKSIG]),
                [hashcover_secp256k1],
            ),
        ]
        self.script_pubkey = Script(bytes([OP_2, 32]) + merkle_root(self.leaves))

    def leaf(self, signature_type):
        for leaf in self.leaves:
            if leaf.signature_type == signature_type:
                return leaf
        raise ValueError(signature_type)

    def encode(self, network="signet"):
        return p2mr_address(self.script_pubkey, network)

    def sign(self, scheme, msg, rand, shrincs_context=b"", progress=None):
        """
        One scheme's signature of msg: the 32-byte signature hash, then any signatures
        before this one. rand is 32 random bytes.
        """
        if scheme == SCHEME__SHRINCS:
            return native.shrincs_sign(
                self._shrincs_seckey, msg, rand[:16], progress, self._shrincs_top_leaves, shrincs_context
            )
        if scheme == SCHEME__P521:
            return native.p521_sign_keypair(self._p521_keypair, msg, rand)
        # Always first, so it signs the signature hash alone, as BIP-340 requires
        sig = secp256k1.schnorrsig_sign(msg, self._secp256k1_keypair, None, rand)
        # The other two signers verify their own signatures; libsecp256k1 doesn't
        if not secp256k1.schnorrsig_verify(sig, msg, self._secp256k1_xonly):
            raise ValueError("Invalid secp256k1 signature")
        return sig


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
        keys = [a.shrincs_pubkey + a.p521_pubkey + a.secp256k1_pubkey for a in addresses]
        return EXPORT_PREFIX + "/".join([k.hex().upper() for k in keys])
