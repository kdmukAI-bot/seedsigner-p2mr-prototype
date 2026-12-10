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

from p2mr import native, transaction  # noqa: E402
from p2mr.transaction import P2MRTransaction  # noqa: E402
from p2mr.wallet import (  # noqa: E402
    BRANCH__CHANGE,
    BRANCH__RECEIVE,
    SIGNATURE_TYPE__P521,
    SIGNATURE_TYPE__SHRINCS,
    P2MRWallet,
)

# "abandon" x11 + "about", no passphrase
SEED = bytes.fromhex(
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
    "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
)
ADDRESS = "tb1zrmdh6zug86z2tvvg93uj5zlpw4vz2rw6plszfy4h846vjsmpnxls0m8k76"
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


def make_psbt(amounts=(100000,), spend=40000, change=59000, leaves=(0, 1), inputs=(RECEIVE_0,), change_to=CHANGE_0):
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
        for i in leaves:
            leaf = owner.leaves[i]
            inp.unknown[transaction.PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block] = leaf.script
    # As the device gets it: parsed from bytes
    return PSBT.parse(psbt.serialize())


def raises(error, func, *args):
    try:
        func(*args)
    except error:
        return
    raise AssertionError("%s was not raised" % error.__name__)


def read_script_vector(index):
    with open("tests/data/p2mr_script_vectors.json") as f:
        vec = json.load(f)[index]
    tx = Transaction.parse(bytes.fromhex(vec["tx"]))
    prevout = TransactionOutput.parse(bytes.fromhex(vec["prevout"]))
    return vec, tx, prevout


def test_addresses():
    assert wallet().get(*RECEIVE_0).encode() == ADDRESS, wallet().get(*RECEIVE_0).encode()
    numbers = [(branch, index) for branch in (BRANCH__RECEIVE, BRANCH__CHANGE) for index in range(3)]
    addresses = [wallet().get(*n) for n in numbers]
    assert len(set(a.encode() for a in addresses)) == 6
    assert len(set(a.shrincs_pubkey for a in addresses)) == 6
    assert len(set(a.p521_pubkey for a in addresses)) == 6


def test_derives_only_what_it_needs():
    calls = []
    fresh = P2MRWallet(SEED)
    fresh.on_derive = lambda: calls.append(1)
    P2MRTransaction(make_psbt(amounts=(50000, 50000)), fresh)
    assert len(calls) == 2
    fresh.export()
    assert len(calls) == 4
    fresh.export()
    assert len(calls) == 4


def test_export():
    """Every character has to fit a QR code's alphanumeric mode."""
    text = wallet().export()
    assert text.startswith("P2MR:") and len(text) == 920, len(text)
    assert all(c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:" for c in text)
    keys = [bytes.fromhex(part) for part in text[5:].split("/")]
    addresses = [wallet().get(*n) for n in (RECEIVE_0, CHANGE_0, CHANGE_1, (BRANCH__CHANGE, 2))]
    assert keys == [a.shrincs_pubkey + a.p521_pubkey for a in addresses]


def test_sighash_matches_the_node():
    """The node accepts these three signatures, so they have to verify against our hash."""
    for index, comment, hash_type in ((2, "SHRINCS, stateless", 1), (54, "P-521", 0), (55, "P-521, SIGHASH_ALL", 1)):
        vec, tx, prevout = read_script_vector(index)
        assert vec["comment"] == comment and vec["error"] is None
        sig, script, control_block = tx.vin[0].witness.items
        leaf_hash = hashes.tagged_hash(
            "TapLeaf", bytes([control_block[0] & 0xFE]) + compact.to_bytes(len(script)) + script
        )
        is_shrincs = comment.startswith("SHRINCS")
        msg = transaction.p2mr_sighash(
            tx, 0, [prevout.value], [prevout.script_pubkey], leaf_hash, 1 if is_shrincs else 0, hash_type
        )
        key = script[1:-1]
        if is_shrincs:
            assert native.shrincs_verify(key[1:], msg, sig[:-1], b"")
        else:
            assert native.p521_verify(key, msg, sig[:132])


def test_review():
    tx = P2MRTransaction(make_psbt(), wallet())
    assert tx.input_amount == 100000
    assert tx.spend_amount == 40000
    assert tx.change_amount == 59000
    assert tx.fee == 1000
    assert tx.destinations == [(DESTINATION.address({"bech32": "tb"}), 40000)]
    assert tx.change == [(wallet().get(*CHANGE_0), 59000)]
    assert tx.signature_types == [SIGNATURE_TYPE__SHRINCS, SIGNATURE_TYPE__P521]


def test_coordinator_with_one_address():
    """Without numbers, as from SHRINCSnet's own library: change returns to the same address."""
    psbt = make_psbt(change_to=RECEIVE_0)
    del psbt.inputs[0].unknown[transaction.PSBT_ADDRESS_NUMBER]
    del psbt.outputs[1].unknown[transaction.PSBT_ADDRESS_NUMBER]
    tx = P2MRTransaction(PSBT.parse(psbt.serialize()), P2MRWallet(SEED))
    assert [(a.branch, a.index, amount) for a, amount in tx.change] == [(BRANCH__RECEIVE, 0, 59000)]
    assert len(tx.destinations) == 1


def test_offered_types():
    assert P2MRTransaction(make_psbt(leaves=(0,)), wallet()).signature_types == [SIGNATURE_TYPE__SHRINCS]
    assert P2MRTransaction(make_psbt(leaves=(1,)), wallet()).signature_types == [SIGNATURE_TYPE__P521]
    raises(transaction.P2MRNoSignatureTypeError, P2MRTransaction, make_psbt(leaves=()), wallet())
    # A type has to be offered on every input
    psbt = make_psbt(amounts=(50000, 50000))
    leaf = wallet().get(*RECEIVE_0).leaves[0]
    del psbt.inputs[1].unknown[transaction.PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block]
    tx = P2MRTransaction(psbt, wallet())
    assert tx.signature_types == [SIGNATURE_TYPE__P521]
    raises(transaction.P2MRNoSignatureTypeError, tx.sign, SIGNATURE_TYPE__SHRINCS)


def finish(tx, signed, signature_type):
    """Builds the final transaction as a coordinator would, checking each signature."""
    final = Transaction.parse(tx.tx.serialize())
    for i, inp in enumerate(signed.inputs):
        address = tx.wallet.find(tx.psbt.inputs[i].witness_utxo.script_pubkey)
        leaf = address.leaf(signature_type)
        assert list(inp.unknown) == [transaction.PSBT_SIGNATURE_PREFIX + leaf.key + leaf.hash]
        sig = list(inp.unknown.values())[0]
        assert len(sig) == transaction.WITNESS_SIGNATURE_SIZE[signature_type]
        msg = tx.sighash(i, signature_type)
        if signature_type == SIGNATURE_TYPE__SHRINCS:
            assert sig[-1] == 1
            assert native.shrincs_verify(address.shrincs_pubkey, msg, sig[:-1], b"")
        else:
            assert native.p521_verify(address.p521_pubkey, msg, sig)
        final.vin[i].witness.items = [sig, leaf.script, leaf.control_block]
    return final


def test_sign():
    for signature_type in (SIGNATURE_TYPE__SHRINCS, SIGNATURE_TYPE__P521):
        for amounts in ((100000,), (50000, 30000, 20000)):
            psbt = make_psbt(amounts=amounts, inputs=(RECEIVE_0, CHANGE_0, CHANGE_1), change_to=(BRANCH__CHANGE, 2))
            tx = P2MRTransaction(psbt, wallet())
            signed = PSBT.parse(tx.sign(signature_type).serialize())
            assert signed.tx.txid() == tx.tx.txid()
            for inp in signed.inputs:
                assert inp.witness_utxo is None
            # Every input gets its own signature
            sigs = [list(inp.unknown.values())[0] for inp in signed.inputs]
            assert len(set(sigs)) == len(amounts)
            final = finish(tx, signed, signature_type)
            # The size that the review screens use is exact
            weight = 3 * len(tx.tx.serialize()) + len(final.serialize())
            assert tx.vsize(signature_type) == (weight + 3) // 4


def test_progress():
    steps = []
    P2MRTransaction(make_psbt(amounts=(50000, 50000)), wallet()).sign(SIGNATURE_TYPE__SHRINCS, steps.append)
    assert steps == list(range(5, 1001, 5)), steps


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

    # A script that is not ours, and our script under a control block that is not ours
    leaf = wallet().get(*RECEIVE_0).leaves[0]
    psbt = make_psbt()
    psbt.inputs[0].unknown[transaction.PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block] = other.leaves[0].script
    raises(transaction.P2MRUnexpectedLeafError, P2MRTransaction, psbt, wallet())
    psbt = make_psbt()
    psbt.inputs[0].unknown[transaction.PSBT_LEAF_SCRIPT_PREFIX + other.leaves[0].control_block] = leaf.script
    raises(transaction.P2MRUnexpectedLeafError, P2MRTransaction, psbt, wallet())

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
