"""
Runs on the board through its serial console (scripts/device_check.sh), and on the
desktop. Every line that starts with "=" has to be the same on both. The randomness is
fixed here only so that the signatures can be compared.
"""
import gc
import time

from embit import hashes
from embit.psbt import PSBT
from embit.script import Script
from embit.transaction import Transaction, TransactionInput, TransactionOutput

from p2mr import native, transaction
from p2mr.transaction import P2MRTransaction
from p2mr.wallet import (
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

try:
    now = time.ticks_ms
except AttributeError:
    now = lambda: int(time.time() * 1000)  # noqa: E731


def timed(name, func, *args):
    start = now()
    result = func(*args)
    print("  %s: %d ms" % (name, now() - start))
    return result


def stack_left():
    """The least free stack each task has ever had, where the firmware can report it."""
    try:
        import esp32

        for task in esp32.idf_task_info()[1]:
            if task[1] in ("mp_task", "main"):
                print("  stack never used by %s: %s bytes" % (task[1], task[5]))
    except (ImportError, AttributeError, IndexError) as e:
        print("  stack use not available:", repr(e))


gc.collect()
wallet = P2MRWallet(SEED)
address = timed("derive one address", wallet.get, BRANCH__RECEIVE, 0)
print("=", address.encode())
print("=", timed("derive the rest of the export", wallet.export))
change = wallet.get(BRANCH__CHANGE, 0)
stack_left()

psbt = PSBT(Transaction(
    version=2,
    vin=[TransactionInput(b"\x01" * 32, 0)],
    vout=[
        TransactionOutput(150000, Script(b"\x00\x14" + b"\x07" * 20)),
        TransactionOutput(48395, change.script_pubkey),
    ],
    locktime=0,
))
psbt.inputs[0].witness_utxo = TransactionOutput(200000, address.script_pubkey)
psbt.inputs[0].unknown = dict(
    (transaction.PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block, leaf.script) for leaf in address.leaves
)
tx = timed("review", P2MRTransaction, PSBT.parse(psbt.serialize()), wallet)
print("=", tx.fee, [(a.branch, a.index, amount) for a, amount in tx.change], tx.destinations, tx.signature_types)

calls = []
for kind in (SIGNATURE_TYPE__P521, SIGNATURE_TYPE__SHRINCS):
    msg = tx.sighash(0, kind)
    sig = timed("sign " + kind, address.sign, kind, msg, b"\x42" * 32, calls.append)
    print("=", kind, len(sig), hashes.sha256(sig).hex())
    if kind == SIGNATURE_TYPE__P521:
        ok = timed("verify " + kind, native.p521_verify, address.p521_pubkey, msg, sig)
    else:
        ok = timed("verify " + kind, native.shrincs_verify, address.shrincs_pubkey, msg, sig)
    print("=", kind, "valid:", bool(ok))
    stack_left()
print("  progress calls: %d, last %s" % (len(calls), calls[-1] if calls else None))

# The address keeps some of the work from deriving its key. Signing must not depend on it.
args = (address._shrincs_seckey, msg, b"\x42" * 16)
print("= same without the saved leaves:", timed("sign shrincs without them", native.shrincs_sign, *args) == sig)

# The real path, with the hardware's own randomness
first = tx.sign(SIGNATURE_TYPE__P521).serialize()
second = tx.sign(SIGNATURE_TYPE__P521).serialize()
print("= signed psbt %d bytes, fresh randomness each time: %s" % (len(first), first != second))
print("= done")
