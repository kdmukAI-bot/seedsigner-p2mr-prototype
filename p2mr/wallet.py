"""
The P2MR addresses that a seed controls, and the keys behind them.

Every address has its own keys. An address is a tree of eight leaves, any of which can
spend: every signature option of the Delving Bitcoin design, and those of HashCover, the
competing proposal that SHRINCSnet also runs. S, P, and X are the SHRINCS, P-521, and
x-only secp256k1 keys of the leaves that need a SHRINCS signature. P1, P2, X2, and X3
belong to one leaf each.

    Delving design, PQC leaf version (0xc2):
        SHRINCS                         <0x01 S> OP_CHECKSIG
        SHRINCS + P-521                 <0x03 S P> OP_CHECKSIG
        SHRINCS + P-521 + secp256k1     <0x07 S P X> OP_CHECKSIG
    Delving design, ECC leaf version (0xc4):
        P-521                           <P1> OP_CHECKSIG
        P-521 + secp256k1               <P2 X2> OP_CHECKSIG
    HashCover, tapscript leaf version (0xc0):
        SHRINCS                         <S> OP_CHECKSHRINCS
        SHRINCS + secp256k1             <X> OP_CHECKSIGVERIFY <S> OP_CHECKSHRINCS
        secp256k1                       <X3> OP_CHECKSIG

The tree is balanced: every leaf is three levels down, so every spend carries the same
Merkle path and the sizes of the options compare directly.

The Delving design's hybrids are one key and one signature, its parts weakest first, each
part signing the signature hash and the parts before it. HashCover has no hybrid keys: its
hybrid is a script of two checks, and each signature signs the signature hash alone.

PROTOTYPE RULE: a spend shows its leaf's script, and with it the leaf's keys. Three leaves
need no SHRINCS signature: P-521, P-521 + secp256k1, and HashCover secp256k1. Each of them
has keys that no other leaf uses. Suppose one of them shared a key with another leaf. A
spend through the other leaf would show that key, and someone who can break P-521 or
secp256k1 could then spend the same coins through the leaf without SHRINCS. The leaves that
need a SHRINCS signature share S, P, and X: showing those keys lets no one spend without
SHRINCS. No signature can stand in for another leaf's: each signs a message that commits to
its own leaf and key version, and SHRINCS signs under a context of its leaf version's own.

The coordinator gets only the addresses (export()). None of these keys can be derived from
an xpub, and a key that stays on the signer can't be attacked until a spend shows it.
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

# Each payment uses up one change address. More of them make the export slower: the signer
# derives each address's keys, and its SHRINCS key takes most of that time.
EXPORT_PREFIX = "P2MR:"
EXPORTED_CHANGE_ADDRESSES = 10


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


class ShrincsKey:
    """A SHRINCS key pair, from 32 bytes of key material."""
    scheme = SCHEME__SHRINCS

    def __init__(self, material):
        seed = _hmac_sha512(material, b"seed")[:48]
        # The leaves are part of every signature, so keeping them makes signing faster
        self._seckey, self.pubkey, self._top_leaves = native.shrincs_keygen(seed, SHRINCS_TREE_DEPTH)

    def sign(self, msg, rand, shrincs_context=b"", progress=None):
        """rand is 32 random bytes, here and in the other two kinds of key."""
        return native.shrincs_sign(self._seckey, msg, rand[:16], progress, self._top_leaves, shrincs_context)


class P521Key:
    """A P-521 key pair, from 32 bytes of key material."""
    scheme = SCHEME__P521

    def __init__(self, material):
        seckey = native.p521_seckey(_hmac_sha512(material, b"0") + _hmac_sha512(material, b"1"))
        # The keypair ends with the public key, and signing with it saves computing that
        # again
        self._keypair = native.p521_keypair(seckey)
        self.pubkey = self._keypair[66:]

    def sign(self, msg, rand, shrincs_context=b"", progress=None):
        return native.p521_sign_keypair(self._keypair, msg, rand)


class Secp256k1Key:
    """A secp256k1 key pair, from 32 bytes of key material. Its public key is x-only."""
    scheme = SCHEME__SECP256K1

    def __init__(self, material):
        # 512 bits modulo the 256-bit order, plus 1: the bias is negligible
        number = int.from_bytes(_hmac_sha512(material, b"0"), "big") % (SECP256K1_ORDER - 1) + 1
        seckey = number.to_bytes(32, "big")
        self._keypair = secp256k1.keypair_create(seckey)
        point = secp256k1.ec_pubkey_create(seckey)
        # libsecp256k1's own form of the key, which its verification takes
        self.xonly = secp256k1.xonly_pubkey_from_pubkey(point)[0]
        self.pubkey = secp256k1.ec_pubkey_serialize(point, secp256k1.EC_COMPRESSED)[1:33]

    def sign(self, msg, rand, shrincs_context=b"", progress=None):
        # Always first in a hybrid, so it signs the signature hash alone, as BIP-340 requires
        sig = secp256k1.schnorrsig_sign(msg, self._keypair, None, rand)
        # The other two signers verify their own signatures; libsecp256k1 doesn't
        if not secp256k1.schnorrsig_verify(sig, msg, self.xonly):
            raise ValueError("Invalid secp256k1 signature")
        return sig


class WitnessItem:
    """
    One signature in a leaf's witness, and one signature field in the psbt.

    It joins the signatures of its keys, weakest first. Each signs the signature hash and
    the signatures before it, then the hash type follows if it isn't SIGHASH_DEFAULT.
    """
    def __init__(self, key, key_version, signers, hash_type=SIGHASH_DEFAULT, shrincs_context=b""):
        # The public key exactly as the script pushes it, which names the psbt field
        self.key = key
        self.key_version = key_version
        # The key pairs that sign, one for each scheme, weakest first
        self.signers = signers
        self.schemes = [signer.scheme for signer in signers]
        self.hash_type = hash_type
        self.shrincs_context = shrincs_context
        self.size = sum(SCHEME_SIGNATURE_SIZE[s] for s in self.schemes) + (0 if hash_type == SIGHASH_DEFAULT else 1)

    def signer(self, scheme):
        """The key pair that makes this scheme's part of the signature."""
        for signer in self.signers:
            if signer.scheme == scheme:
                return signer
        raise ValueError(scheme)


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


def pqc_leaf(signature_type, key_type, keys):
    """
    A leaf of the PQC leaf version. Its key is the type, then the public keys strongest
    first; the signatures go the other way, weakest first.
    """
    key = bytes([key_type]) + b"".join(k.pubkey for k in keys)
    item = WitnessItem(key, key_type, list(reversed(keys)), SIGHASH_ALL)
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

        def material(*labels):
            return derive_key_material(seed_bytes, path + list(labels))

        # The keys of the leaves that need a SHRINCS signature
        S = self.shrincs_key = ShrincsKey(material(b"SHRINCS"))
        P = P521Key(material(b"P-521"))
        X = Secp256k1Key(material(b"secp256k1"))
        # A key of its own for each leaf that needs no SHRINCS signature: its leaf's name,
        # then its scheme's
        P1 = P521Key(material(SIGNATURE_TYPE__P521.encode(), b"P-521"))
        P2 = P521Key(material(SIGNATURE_TYPE__P521_SECP256K1.encode(), b"P-521"))
        X2 = Secp256k1Key(material(SIGNATURE_TYPE__P521_SECP256K1.encode(), b"secp256k1"))
        X3 = Secp256k1Key(material(SIGNATURE_TYPE__HASHCOVER_SECP256K1.encode(), b"secp256k1"))

        tapscript = SHRINCS_CONTEXT[LEAF_VERSION__TAPSCRIPT]
        hashcover_shrincs = WitnessItem(S.pubkey, KEY_VERSION__HASHCOVER_SHRINCS, [S], shrincs_context=tapscript)
        # The order of the signing screen's choices
        self.leaves = [
            pqc_leaf(SIGNATURE_TYPE__SHRINCS, KEY_TYPE__SHRINCS, [S]),
            pqc_leaf(SIGNATURE_TYPE__SHRINCS_P521, KEY_TYPE__SHRINCS_P521, [S, P]),
            pqc_leaf(SIGNATURE_TYPE__SHRINCS_P521_SECP256K1, KEY_TYPE__SHRINCS_P521_SECP256K1, [S, P, X]),
            P2MRLeaf(
                SIGNATURE_TYPE__P521,
                LEAF_VERSION__ECC,
                push(P1.pubkey) + bytes([OP_CHECKSIG]),
                [WitnessItem(P1.pubkey, 0, [P1])],
            ),
            P2MRLeaf(
                SIGNATURE_TYPE__P521_SECP256K1,
                LEAF_VERSION__ECC,
                push(P2.pubkey + X2.pubkey) + bytes([OP_CHECKSIG]),
                [WitnessItem(P2.pubkey + X2.pubkey, KEY_VERSION__P521_SECP256K1, [X2, P2])],
            ),
            P2MRLeaf(
                SIGNATURE_TYPE__HASHCOVER_SHRINCS,
                LEAF_VERSION__TAPSCRIPT,
                push(S.pubkey) + bytes([OP_CHECKSHRINCS]),
                [hashcover_shrincs],
            ),
            # As in HashCover's own example: secp256k1 is checked first, so its signature
            # is on top of the stack
            P2MRLeaf(
                SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1,
                LEAF_VERSION__TAPSCRIPT,
                push(X.pubkey) + bytes([OP_CHECKSIGVERIFY]) + push(S.pubkey) + bytes([OP_CHECKSHRINCS]),
                [hashcover_shrincs, WitnessItem(X.pubkey, 0, [X])],
            ),
            P2MRLeaf(
                SIGNATURE_TYPE__HASHCOVER_SECP256K1,
                LEAF_VERSION__TAPSCRIPT,
                push(X3.pubkey) + bytes([OP_CHECKSIG]),
                [WitnessItem(X3.pubkey, 0, [X3])],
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
        What the coordinator needs to watch this wallet and build its transactions: the
        first receive address and the first few change addresses, with no public keys.
        Each address is its tree's Merkle root, the 32 bytes after OP_2 in its output
        script, in hex: unlike an address's text, it names no network. Uppercase makes a
        smaller QR code.
        """
        addresses = [self.get(BRANCH__RECEIVE, 0)]
        addresses += [self.get(BRANCH__CHANGE, i) for i in range(EXPORTED_CHANGE_ADDRESSES)]
        return EXPORT_PREFIX + "/".join([a.script_pubkey.data[2:].hex().upper() for a in addresses])
