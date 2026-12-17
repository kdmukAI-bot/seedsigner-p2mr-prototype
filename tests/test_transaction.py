"""
Reviewing and signing psbts. Runs on CPython and on MicroPython (which has no unittest in
the firmware), so these are plain functions and the runner at the bottom calls each one.
"""
import json
import sys

sys.path.insert(0, ".")

from embit import compact, hashes  # noqa: E402
from embit.psbt import PSBT  # noqa: E402
from embit.script import Script  # noqa: E402
from embit.transaction import Transaction, TransactionInput, TransactionOutput  # noqa: E402

from embit.util import secp256k1  # noqa: E402

from p2mr import native, transaction  # noqa: E402
from p2mr.transaction import P2MRTransaction  # noqa: E402
from p2mr.wallet import (  # noqa: E402
    BRANCH__CHANGE,
    BRANCH__RECEIVE,
    SCHEME__P521,
    SCHEME__SECP256K1,
    SCHEME__SHRINCS,
    SCHEME_SIGNATURE_SIZE,
    SCHEMES,
    SHRINCS_CONTEXT,
    SIGNATURE_TYPE__HASHCOVER_SECP256K1,
    SIGNATURE_TYPE__HASHCOVER_SHRINCS,
    SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1,
    SIGNATURE_TYPE__P521,
    SIGNATURE_TYPE__P521_SECP256K1,
    SIGNATURE_TYPE__SHRINCS,
    SIGNATURE_TYPE__SHRINCS_P521,
    SIGNATURE_TYPE__SHRINCS_P521_SECP256K1,
    SIGNATURE_TYPES,
    P2MRWallet,
)

ALL_TYPES = list(SIGNATURE_TYPES)
ALL_LEAVES = tuple(range(len(ALL_TYPES)))

# "abandon" x11 + "about", no passphrase
SEED = bytes.fromhex(
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
    "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
)
ADDRESS = "tb1zftr5gv9rqup5v3azm8vcyejcwkyy7c5akdxeeekkqjgr0vr4w3ks3wha34"
DESTINATION = Script(b"\x00\x14" + b"\x07" * 20)
RECEIVE_0 = (BRANCH__RECEIVE, 0)
CHANGE_0 = (BRANCH__CHANGE, 0)
CHANGE_1 = (BRANCH__CHANGE, 1)

_wallets = {}


def wallet(seed=SEED):
    if seed not in _wallets:
        _wallets[seed] = P2MRWallet(seed)
    return _wallets[seed]


def other_wallet():
    return wallet(b"\x01" * 64)


def number(address):
    return {transaction.PSBT_ADDRESS_NUMBER: bytes([address.branch]) + address.index.to_bytes(4, "little")}


def make_psbt(amounts=(100000,), spend=40000, change=59000, leaves=ALL_LEAVES, inputs=(RECEIVE_0,), change_to=CHANGE_0):
    """The last of inputs (the addresses that are spent from) stands for any further ones."""
    owners = [wallet().get(*inputs[min(i, len(inputs) - 1)]) for i in range(len(amounts))]
    vin = [TransactionInput(bytes([i + 1]) * 32, i, sequence=0xFFFFFFFD) for i in range(len(amounts))]
    vout = [TransactionOutput(spend, DESTINATION)]
    if change:
        vout.append(TransactionOutput(change, wallet().get(*change_to).script_pubkey))
    psbt = PSBT(Transaction(version=2, vin=vin, vout=vout, locktime=0))
    if change:
        psbt.outputs[1].unknown = number(wallet().get(*change_to))
    for inp, amount, owner in zip(psbt.inputs, amounts, owners):
        inp.witness_utxo = TransactionOutput(amount, owner.script_pubkey)
        inp.unknown = number(owner)
        if leaves:
            offered = [ALL_TYPES[i] for i in leaves]
            inp.unknown[transaction.PSBT_SIGNATURE_TYPES] = transaction.signature_types_value(offered)
    # As the device gets it: parsed from bytes
    return PSBT.parse(psbt.serialize())


def raises(error, func, *args):
    try:
        func(*args)
    except error:
        return
    raise AssertionError("%s was not raised" % error.__name__)


def script_key(script):
    """The key of a script "<key> OP_CHECKSIG"."""
    return script[2:-1] if script[0] == 0x4C else script[1:-1]


def leaf_hash(version, script):
    return hashes.tagged_hash("TapLeaf", bytes([version]) + compact.to_bytes(len(script)) + script)


def secp256k1_verify(xonly, msg, sig):
    point = secp256k1.ec_pubkey_parse(b"\x02" + xonly)
    return secp256k1.schnorrsig_verify(sig, msg, secp256k1.xonly_pubkey_from_pubkey(point)[0])


def verify_parts(schemes, keys, msg, sig, shrincs_context=b""):
    """
    Checks the signatures of a hybrid, weakest first, each of msg and the signatures before
    it, as the node does. Returns what follows them: the hash type, if any.
    """
    signed = msg
    for scheme in schemes:
        part, sig = sig[: SCHEME_SIGNATURE_SIZE[scheme]], sig[SCHEME_SIGNATURE_SIZE[scheme] :]
        if scheme == SCHEME__SECP256K1:
            assert len(signed) == 32 and secp256k1_verify(keys[scheme], signed, part)
        elif scheme == SCHEME__P521:
            assert native.p521_verify(keys[scheme], signed, part)
        else:
            assert native.shrincs_verify(keys[scheme], signed, part, shrincs_context)
        signed += part
    return sig


def read_script_vector(comment):
    with open("tests/data/p2mr_script_vectors.json") as f:
        vec = [v for v in json.load(f) if v["comment"] == comment][0]
    tx = Transaction.parse(bytes.fromhex(vec["tx"]))
    prevout = TransactionOutput.parse(bytes.fromhex(vec["prevout"]))
    return vec, tx, prevout


def leaf_keys(address):
    """Each leaf's public keys, one for each scheme that signs for it."""
    return [[s.pubkey for item in leaf.items for s in item.signers] for leaf in address.leaves]


def test_addresses():
    assert wallet().get(*RECEIVE_0).encode() == ADDRESS, wallet().get(*RECEIVE_0).encode()
    numbers = [(branch, index) for branch in (BRANCH__RECEIVE, BRANCH__CHANGE) for index in range(3)]
    addresses = [wallet().get(*n) for n in numbers]
    assert len(set(a.encode() for a in addresses)) == 6
    # Seven keys in each address, and no address shares one with another
    keys = [key for a in addresses for keys in leaf_keys(a) for key in keys]
    assert len(set(keys)) == 6 * 7


def test_keys_of_each_leaf():
    """
    The leaves that need no SHRINCS signature share no key with any other leaf. The others
    share one key for each scheme.
    """
    keys = leaf_keys(wallet().get(*RECEIVE_0))
    without_shrincs = [3, 4, 7]
    for n in without_shrincs:
        others = [key for m, leaf in enumerate(keys) if m != n for key in leaf]
        assert not [key for key in keys[n] if key in others], ALL_TYPES[n]
    shared = set(key for n, leaf in enumerate(keys) if n not in without_shrincs for key in leaf)
    assert len(shared) == 3


def test_derives_only_what_it_needs():
    calls = []
    fresh = P2MRWallet(SEED)
    fresh.on_derive = lambda: calls.append(1)
    P2MRTransaction(make_psbt(amounts=(50000, 50000)), fresh)
    assert len(calls) == 2
    fresh.export()
    assert len(calls) == 11
    fresh.export()
    assert len(calls) == 11


def test_export():
    """
    The addresses' Merkle roots and no public keys. Every character has to fit a QR code's
    alphanumeric mode.
    """
    text = wallet().export()
    assert text.startswith("P2MR:") and len(text) == 719, len(text)
    assert all(c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:" for c in text)
    roots = [bytes.fromhex(part) for part in text[5:].split("/")]
    addresses = [wallet().get(*RECEIVE_0)] + [wallet().get(BRANCH__CHANGE, i) for i in range(10)]
    assert roots == [a.script_pubkey.data[2:] for a in addresses]
    for address in addresses:
        for keys in leaf_keys(address):
            assert not [key for key in keys if key.hex().upper() in text]


def test_sighash_matches_the_node():
    """The node accepts these signatures, so they have to verify against our hash."""
    # (comment, key_version, the schemes that the signature joins, the hash type)
    for comment, key_version, schemes, hash_type in (
        ("SHRINCS, stateless", 0x01, [SCHEME__SHRINCS], 1),
        ("hybrid, stateless: the largest signature", 0x03, [SCHEME__P521, SCHEME__SHRINCS], 1),
        ("hybrid secp256k1, stateless: the largest signature", 0x07, list(SCHEMES), 1),
        ("P-521", 0, [SCHEME__P521], 0),
        ("P-521, SIGHASH_ALL", 0, [SCHEME__P521], 1),
        ("P-521+secp256k1", 0x06, [SCHEME__SECP256K1, SCHEME__P521], 0),
        ("P-521+secp256k1, SIGHASH_ALL", 0x06, [SCHEME__SECP256K1, SCHEME__P521], 1),
    ):
        vec, tx, prevout = read_script_vector(comment)
        sig, script, control_block = tx.vin[0].witness.items
        msg = transaction.p2mr_sighash(
            tx,
            0,
            [prevout.value],
            [prevout.script_pubkey],
            leaf_hash(control_block[0] & 0xFE, script),
            key_version,
            hash_type,
        )
        key = script_key(script)
        if key_version & 1:  # the PQC leaf version: SHRINCS key, P-521 key, secp256k1 key
            assert key[0] == key_version
            keys = {SCHEME__SHRINCS: key[1:49], SCHEME__P521: key[49:115], SCHEME__SECP256K1: key[115:]}
        else:  # the ECC leaf version: P-521 key, secp256k1 key
            keys = {SCHEME__P521: key[:66], SCHEME__SECP256K1: key[66:]}
        rest = verify_parts(schemes, keys, msg, sig)
        assert rest == (bytes([hash_type]) if hash_type else b""), comment

    # HashCover: a stateless SHRINCS signature through OP_CHECKSHRINCS in a P2MR leaf, a
    # secp256k1 signature in a P2MR leaf, and HashCover's own hybrid script, in a Taproot
    # leaf. Its SHRINCS signature is stateful, which the prototype can't verify.
    with open("tests/data/hashcover_script_vectors.json") as f:
        vectors = json.load(f)
    for vec, item, key_version, script_shape in (
        (vectors[0], 0, 0x03, (b"\x30", 48, b"\xd2")),
        (vectors[1], 0, 0x00, (b"\x20", 32, b"\xac")),
        (vectors[2], 1, 0x00, (b"\x20", 32, b"\xad\x30")),
    ):
        tx = Transaction.parse(bytes.fromhex(vec["tx"]))
        prevouts = [TransactionOutput.parse(bytes.fromhex(p)) for p in vec["prevouts"]]
        witness = [bytes.fromhex(w) for w in vec["witness"]]
        script, control_block = witness[-2:]
        start, size, after = script_shape
        assert control_block[0] == 0xC1 and script.startswith(start) and script[1 + size :].startswith(after)
        key = script[1 : 1 + size]
        msg = transaction.p2mr_sighash(
            tx,
            vec["index"],
            [p.value for p in prevouts],
            [p.script_pubkey for p in prevouts],
            leaf_hash(0xC0, script),
            key_version,
            transaction.SIGHASH_DEFAULT,
        )
        sig = witness[item]
        if key_version:
            assert len(sig) == 5777
            assert native.shrincs_verify(key, msg, sig, SHRINCS_CONTEXT[0xC0])
            assert not native.shrincs_verify(key, msg, sig, b"")
        else:
            assert len(sig) == 64 and secp256k1_verify(key, msg, sig)


def test_leaves():
    """The scripts, and a tree whose control blocks lead to the address's root."""
    address = wallet().get(*RECEIVE_0)
    keys = leaf_keys(address)
    # Each leaf's keys, weakest first
    X, P, S = keys[2]
    (P1,), (X2, P2), (X3,) = keys[3], keys[4], keys[7]
    assert S == address.shrincs_key.pubkey
    assert [leaf.script for leaf in address.leaves] == [
        b"\x31\x01" + S + b"\xac",
        b"\x4c\x73\x03" + S + P + b"\xac",
        b"\x4c\x93\x07" + S + P + X + b"\xac",
        b"\x42" + P1 + b"\xac",
        b"\x4c\x62" + P2 + X2 + b"\xac",
        b"\x30" + S + b"\xd2",
        b"\x20" + X + b"\xad\x30" + S + b"\xd2",
        b"\x20" + X3 + b"\xac",
    ]
    assert [leaf.version for leaf in address.leaves] == [0xC2] * 3 + [0xC4] * 2 + [0xC0] * 3
    assert [leaf.signature_type for leaf in address.leaves] == ALL_TYPES
    for leaf in address.leaves:
        node = leaf.hash
        path = leaf.control_block[1:]
        assert leaf.control_block[0] == leaf.version | 1
        for i in range(0, len(path), 32):
            node = hashes.tagged_hash("TapBranch", min(node, path[i : i + 32]) + max(node, path[i : i + 32]))
        assert address.script_pubkey.data == b"\x52\x20" + node
    # A balanced tree: every leaf three levels down
    assert [len(leaf.control_block) for leaf in address.leaves] == [97] * 8


def test_signature_sizes():
    """Fixed for each type, so the review can show them, and the fee rate, before signing."""
    tx = P2MRTransaction(make_psbt(), wallet())
    sizes = [tx.signature_size(t) for t in ALL_TYPES]
    assert sizes == [5778, 5910, 5974, 132, 196, 5777, 5841, 64], sizes
    assert [tx.schemes(t) for t in ALL_TYPES] == [
        [SCHEME__SHRINCS],
        [SCHEME__P521, SCHEME__SHRINCS],
        [SCHEME__SECP256K1, SCHEME__P521, SCHEME__SHRINCS],
        [SCHEME__P521],
        [SCHEME__SECP256K1, SCHEME__P521],
        [SCHEME__SHRINCS],
        [SCHEME__SECP256K1, SCHEME__SHRINCS],
        [SCHEME__SECP256K1],
    ]


def test_review():
    tx = P2MRTransaction(make_psbt(), wallet())
    assert tx.input_amount == 100000
    assert tx.spend_amount == 40000
    assert tx.change_amount == 59000
    assert tx.fee == 1000
    assert tx.destinations == [(DESTINATION.address({"bech32": "tb"}), 40000)]
    assert tx.change == [(wallet().get(*CHANGE_0), 59000)]
    assert tx.signature_types == ALL_TYPES


def test_coordinator_with_one_address():
    """Without numbers, as from SHRINCSnet's own library: change returns to the same address."""
    psbt = make_psbt(change_to=RECEIVE_0)
    del psbt.inputs[0].unknown[transaction.PSBT_ADDRESS_NUMBER]
    del psbt.outputs[1].unknown[transaction.PSBT_ADDRESS_NUMBER]
    tx = P2MRTransaction(PSBT.parse(psbt.serialize()), P2MRWallet(SEED))
    assert [(a.branch, a.index, amount) for a, amount in tx.change] == [(BRANCH__RECEIVE, 0, 59000)]
    assert len(tx.destinations) == 1


def test_offered_types():
    for i, signature_type in enumerate(ALL_TYPES):
        assert P2MRTransaction(make_psbt(leaves=(i,)), wallet()).signature_types == [signature_type]
    assert P2MRTransaction(make_psbt(leaves=(3, 0)), wallet()).signature_types == [
        SIGNATURE_TYPE__SHRINCS,
        SIGNATURE_TYPE__P521,
    ]
    raises(transaction.P2MRNoSignatureTypeError, P2MRTransaction, make_psbt(leaves=()), wallet())
    # A type has to be offered on every input
    psbt = make_psbt(amounts=(50000, 50000))
    psbt.inputs[1].unknown[transaction.PSBT_SIGNATURE_TYPES] = transaction.signature_types_value(ALL_TYPES[1:])
    tx = P2MRTransaction(psbt, wallet())
    assert tx.signature_types == ALL_TYPES[1:]
    raises(transaction.P2MRNoSignatureTypeError, tx.sign, SIGNATURE_TYPE__SHRINCS)
    for value in (b"", b"\xff\xff"):
        psbt = make_psbt()
        psbt.inputs[0].unknown[transaction.PSBT_SIGNATURE_TYPES] = value
        raises(transaction.P2MRError, P2MRTransaction, psbt, wallet())
    # The coordinator has no scripts to offer. Any that a psbt has don't count as offers.
    psbt = make_psbt(leaves=(3,))
    for leaf in wallet().get(*RECEIVE_0).leaves:
        psbt.inputs[0].unknown[transaction.PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block] = leaf.script
    assert P2MRTransaction(psbt, wallet()).signature_types == [SIGNATURE_TYPE__P521]


def finish(tx, signed, signature_type):
    """
    Builds the final transaction as a coordinator would, from the leaf that the signer sent
    back, and checks each signature.
    """
    final = Transaction.parse(tx.tx.serialize())
    for i, inp in enumerate(signed.inputs):
        address = tx.wallet.find(tx.psbt.inputs[i].witness_utxo.script_pubkey)
        leaf = address.leaf(signature_type)
        # The leaf's script under its control block, then one field for each witness item.
        # MicroPython's dicts keep no order, so the fields can come in any.
        leaf_field = transaction.PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block
        fields = [transaction.PSBT_SIGNATURE_PREFIX + item.key + leaf.hash for item in leaf.items]
        assert sorted(inp.unknown) == sorted(fields + [leaf_field])
        assert inp.unknown[leaf_field] == leaf.script
        sigs = [inp.unknown[field] for field in fields]
        for item, sig in zip(leaf.items, sigs):
            assert len(sig) == item.size
            keys = dict((signer.scheme, signer.pubkey) for signer in item.signers)
            rest = verify_parts(item.schemes, keys, tx.sighash(i, leaf, item), sig, item.shrincs_context)
            assert rest == (bytes([item.hash_type]) if item.hash_type else b"")
        if signature_type == SIGNATURE_TYPE__HASHCOVER_SHRINCS:
            # The Delving design's SHRINCS leaf, with its own message and context, does not
            # take HashCover's signature
            other = address.leaf(SIGNATURE_TYPE__SHRINCS)
            S = address.shrincs_key.pubkey
            assert not native.shrincs_verify(S, tx.sighash(i, other, other.items[0]), sigs[0], b"")
        final.vin[i].witness.items = sigs + [inp.unknown[leaf_field], leaf_field[len(transaction.PSBT_LEAF_SCRIPT_PREFIX):]]
    return final


def test_sign():
    for signature_type in ALL_TYPES:
        for amounts in ((100000,), (50000, 30000, 20000)):
            psbt = make_psbt(amounts=amounts, inputs=(RECEIVE_0, CHANGE_0, CHANGE_1), change_to=(BRANCH__CHANGE, 2))
            tx = P2MRTransaction(psbt, wallet())
            signed = PSBT.parse(tx.sign(signature_type).serialize())
            assert signed.tx.txid() == tx.tx.txid()
            for inp in signed.inputs:
                assert inp.witness_utxo is None
            # Every input gets its own signatures
            prefix = transaction.PSBT_SIGNATURE_PREFIX
            sigs = [sig for inp in signed.inputs for key, sig in inp.unknown.items() if key.startswith(prefix)]
            assert len(set(sigs)) == len(sigs)
            final = finish(tx, signed, signature_type)
            # The size that the review screens use is exact
            weight = 3 * len(tx.tx.serialize()) + len(final.serialize())
            assert tx.vsize(signature_type) == (weight + 3) // 4


def test_progress():
    """Each scheme in turn for every input, and SHRINCS's progress across all of them."""
    shrincs = [(v, 1000) for v in range(5, 1001, 5)]
    for signature_type, expected in (
        (SIGNATURE_TYPE__SHRINCS, [(0, v) for v, _ in shrincs] + [(0, 1000)]),
        (SIGNATURE_TYPE__SHRINCS_P521_SECP256K1, [(0, 1000), (1, 1000)] + [(2, v) for v, _ in shrincs] + [(2, 1000)]),
        (SIGNATURE_TYPE__HASHCOVER_SHRINCS_SECP256K1, [(0, 1000)] + [(1, v) for v, _ in shrincs] + [(1, 1000)]),
        (SIGNATURE_TYPE__P521, [(0, 1000)]),
        (SIGNATURE_TYPE__P521_SECP256K1, [(0, 1000), (1, 1000)]),
    ):
        steps = []
        tx = P2MRTransaction(make_psbt(amounts=(50000, 50000)), wallet())
        tx.sign(signature_type, lambda step, permille: steps.append((step, permille)))
        assert steps == expected, (signature_type, steps)


def test_fee_rate():
    # 1 sat/vB for P-521. The same fee falls below the relay minimum for SHRINCS.
    size = P2MRTransaction(make_psbt(), wallet()).vsize(SIGNATURE_TYPE__P521)
    tx = P2MRTransaction(make_psbt(change=60000 - size), wallet())
    assert tx.fee_rate(SIGNATURE_TYPE__P521) == 1
    assert not tx.is_fee_too_low(SIGNATURE_TYPE__P521)
    tx = P2MRTransaction(make_psbt(change=60000 - 150), wallet())
    assert not tx.is_fee_too_low(SIGNATURE_TYPE__P521)
    assert tx.is_fee_too_low(SIGNATURE_TYPE__SHRINCS)


def test_refusals():
    # Another wallet's coin
    raises(transaction.P2MRNotOurInputError, P2MRTransaction, make_psbt(), other_wallet())

    # One of the inputs is another wallet's
    other = other_wallet().get(*RECEIVE_0)
    psbt = make_psbt(amounts=(50000, 50000))
    psbt.inputs[1].witness_utxo.script_pubkey = other.script_pubkey
    raises(transaction.P2MRNotOurInputError, P2MRTransaction, psbt, wallet())

    # An input under the number of another of our addresses
    psbt = make_psbt()
    psbt.inputs[0].unknown.update(number(wallet().get(*CHANGE_0)))
    raises(transaction.P2MRNotOurInputError, P2MRTransaction, psbt, wallet())

    # "Change" that goes to someone else, or to one of our addresses under another's number
    for script_pubkey in (other_wallet().get(*CHANGE_0).script_pubkey, wallet().get(*CHANGE_1).script_pubkey):
        psbt = make_psbt()
        psbt.outputs[1].script_pubkey = script_pubkey
        raises(transaction.P2MRNotOurChangeError, P2MRTransaction, PSBT.parse(psbt.serialize()), wallet())

    for value in (b"", b"\x01\x00\x00\x00", b"\x02\x00\x00\x00\x00"):
        psbt = make_psbt()
        psbt.outputs[1].unknown[transaction.PSBT_ADDRESS_NUMBER] = value
        raises(transaction.P2MRError, P2MRTransaction, psbt, wallet())

    psbt = make_psbt()
    psbt.inputs[0].witness_utxo = None
    raises(transaction.P2MRMissingAmountError, P2MRTransaction, psbt, wallet())

    for sighash_type in (0x02, 0x03, 0x81, 0x83):
        psbt = make_psbt()
        psbt.inputs[0].sighash_type = sighash_type
        raises(transaction.P2MRUnsupportedSighashError, P2MRTransaction, psbt, wallet())

    raises(transaction.P2MRNegativeFeeError, P2MRTransaction, make_psbt(change=60001), wallet())


def with_scripts(*scripts, value=0):
    """A psbt with an extra output for each script."""
    psbt = make_psbt()
    vout = psbt.tx.vout + [TransactionOutput(value, Script(script)) for script in scripts]
    longer = PSBT(Transaction(version=2, vin=psbt.tx.vin, vout=vout, locktime=0))
    for old, new in zip(psbt.inputs + psbt.outputs, longer.inputs + longer.outputs):
        new.unknown = old.unknown
    for old, new in zip(psbt.inputs, longer.inputs):
        new.witness_utxo = old.witness_utxo
    return PSBT.parse(longer.serialize())


def test_op_return():
    for data, push in ((b"h", b"\x01"), (b"h" * 75, b"\x4b"), (b"h" * 76, b"\x4c\x4c"), (b"\xff" * 255, b"\x4c\xff")):
        tx = P2MRTransaction(with_scripts(b"\x6a" + push + data), wallet())
        assert tx.op_return_data == data, tx.op_return_data
        assert not tx.has_scripts_without_address
        assert len(tx.destinations) == 1 and tx.fee == 1000
    tx = P2MRTransaction(make_psbt(), wallet())
    assert tx.op_return_data is None and not tx.has_scripts_without_address

    # With nothing else to pay, all of the coins would go to the fee
    psbt = make_psbt(change=0)
    psbt.outputs[0].script_pubkey = Script(b"\x6a\x02hi")
    psbt.outputs[0].value = 0
    raises(transaction.P2MRError, P2MRTransaction, PSBT.parse(psbt.serialize()), wallet())


def test_output_that_the_review_cannot_show():
    """Malformed or unusual OP_RETURN scripts, one that burns coins, and a second one."""
    for script in (
        b"\x6a", b"\x6a\x00", b"\x6a\x51", b"\x6a\x03hi", b"\x6a\x02hi\x02ho", b"\x6a\x4c", b"\x6a\x4c\x00",
        b"\x6a\x4c\x03hi", b"\x6a\x4d\x02\x00hi", b"\x6a\x4d" + b"h" * 77, b"\x51", b"",
    ):
        tx = P2MRTransaction(with_scripts(script), wallet())
        assert tx.has_scripts_without_address and tx.op_return_data is None, script
        assert tx.destinations[1] == ("script " + (script.hex() or ""), 0)
    tx = P2MRTransaction(with_scripts(b"\x6a\x02hi", value=600), wallet())
    assert tx.has_scripts_without_address and tx.op_return_data is None and tx.spend_amount == 40600
    tx = P2MRTransaction(with_scripts(b"\x6a\x02hi", b"\x6a\x02ho"), wallet())
    assert tx.has_scripts_without_address and tx.op_return_data == b"hi"


if __name__ == "__main__":
    for name, func in sorted(globals().items()):
        if name.startswith("test_"):
            func()
            print("ok", name)
