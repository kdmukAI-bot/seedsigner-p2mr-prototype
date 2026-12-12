"""
The offline half of the prototype, as text in a terminal. It follows the order of the
proposed SeedSigner screens (see docs/ux-proposal.md), and runs on MicroPython or CPython.

    signer.py MNEMONIC_FILE address
    signer.py MNEMONIC_FILE export
    signer.py MNEMONIC_FILE sign UNSIGNED_PSBT SIGNED_PSBT [TYPE]

The last argument answers the signature type question, with one of p2mr/wallet.py's
SIGNATURE_TYPES (such as shrincs_p521). It is needed only when the psbt offers more than
one type.
"""
import os
import sys

from embit import bip39
from embit.psbt import PSBT

from p2mr.transaction import P2MRError, P2MRTransaction
from p2mr.wallet import BRANCH__CHANGE, BRANCH__RECEIVE, SCHEME__SHRINCS, SIGNATURE_TYPE_NAMES, P2MRWallet

NETWORK = os.getenv("P2MR_NETWORK") or "signet"
NAMES = SIGNATURE_TYPE_NAMES


def describe(tx, signature_type):
    text = "%s: %d-byte signature, %d vB, %.2f sat/vB" % (
        NAMES[signature_type],
        tx.signature_size(signature_type),
        tx.vsize(signature_type),
        tx.fee_rate(signature_type),
    )
    if tx.is_fee_too_low(signature_type):
        text += " (FEE TOO LOW: nodes will not relay this)"
    return text


def sign(wallet, unsigned_path, signed_path, choice):
    with open(unsigned_path, "rb") as f:
        tx = P2MRTransaction(PSBT.parse(f.read()), wallet, NETWORK)

    print("Spending    %d sats from %d input(s)" % (tx.input_amount, len(tx.tx.vin)))
    for address, amount in tx.destinations:
        print("Recipient   %d sats to %s" % (amount, address))
    for address, amount in tx.change:
        kind = "change" if address.branch == BRANCH__CHANGE else "receive"
        print("Change      %d sats to %s address #%d" % (amount, kind, address.index))
    if tx.op_return_data:
        try:
            print("OP_RETURN   " + tx.op_return_data.decode())
        except UnicodeError:
            print("OP_RETURN   hex " + tx.op_return_data.hex())
    print("Fee         %d sats" % tx.fee)

    if len(tx.signature_types) == 1:
        # The coordinator has made the choice
        signature_type = tx.signature_types[0]
        if choice not in (None, signature_type):
            print("The transaction offers only " + NAMES[signature_type])
            return 1
    else:
        # As on the device: the choice first, then the size and fee rate of the one chosen
        print("Sign with")
        for option in tx.signature_types:
            print("  %s (%s)" % (NAMES[option], option))
        if choice not in tx.signature_types:
            print("Choose one")
            return 1
        signature_type = choice
    print("Signing     " + describe(tx, signature_type))

    # As on the device: a checklist of the schemes, weakest first, and SHRINCS's progress
    schemes = tx.schemes(signature_type)
    shown = [0]

    def show_progress(step, permille):
        if schemes[step] == SCHEME__SHRINCS and permille // 100 > shown[0]:
            shown[0] = permille // 100
            print("  %s %d%%" % (schemes[step], 10 * shown[0]))
        elif schemes[step] != SCHEME__SHRINCS and permille == 1000:
            print("  %s done" % schemes[step])

    psbt = tx.sign(signature_type, show_progress)
    data = psbt.serialize()
    with open(signed_path, "wb") as f:
        f.write(data)
    print("Signed      %d byte psbt" % len(data))
    return 0


def main(args):
    if len(args) < 2 or (args[1] == "sign") != (len(args) in (4, 5)):
        print(__doc__)
        return 2
    with open(args[0]) as f:
        wallet = P2MRWallet(bip39.mnemonic_to_seed(f.read().strip()))
    if args[1] == "address":
        print(wallet.get(BRANCH__RECEIVE, 0).encode(NETWORK))
    elif args[1] == "export":
        print(wallet.export())
    elif args[1] == "sign":
        try:
            return sign(wallet, args[2], args[3], args[4] if len(args) == 5 else None)
        except P2MRError as e:
            print("Refused: %s %s" % (type(e).__name__, e))
            return 1
    return 0


sys.exit(main(sys.argv[1:]))
