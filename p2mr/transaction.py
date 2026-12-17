"""
Reviews and signs a psbt that spends from a P2MRWallet.

The psbt says which of the wallet's addresses each input and change output uses. The device
derives that address from the seed and rebuilds its whole script tree. The coordinator has
only the addresses, so the psbt names the signature options that it offers, and the signer
sends back the script and Merkle path of the leaf that it signs for. The signature hash
commits to the amount and script of every input (as BIP-341 does), so a lie about either one
makes the signature invalid rather than hiding a fee.
"""
import os

from embit import compact, hashes
from embit.psbt import PSBT

from p2mr.wallet import (
    BRANCH__CHANGE,
    BRANCH__RECEIVE,
    SCHEME__SHRINCS,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
    SIGNATURE_TYPES,
    p2mr_address,
)

# BIP-371 has no field for a control block without an internal key, so SHRINCSnet's
# software carries leaves and signatures in proprietary fields with the prefix "p2mr". A
# signature field is named by the public key as the script pushes it (a hybrid key whole)
# and the leaf hash. SHRINCSnet's software has no HashCover leaves yet: the prototype
# carries them in the same fields, one for each of a leaf's keys. The signer adds the leaf
# that it signs for to the signed psbt.
PSBT_LEAF_SCRIPT_PREFIX = b"\xfc\x04p2mr\x00"  # + control block -> leaf script
PSBT_SIGNATURE_PREFIX = b"\xfc\x04p2mr\x01"  # + public key + leaf hash -> signature

# PROTOTYPE FIELD, on inputs and change outputs: the number of the wallet's address, in the
# place of a BIP-32 path. One byte for the branch, then the index in 4 bytes, little-endian.
PSBT_ADDRESS_NUMBER = b"\xfc\x0aseedsigner\x00"

# PROTOTYPE FIELD, on inputs: the signature options that the coordinator offers. One byte,
# with a bit for each option in the order of SIGNATURE_TYPES: bit 0 for SHRINCS, bit 7 for
# HashCover secp256k1.
PSBT_SIGNATURE_TYPES = b"\xfc\x0aseedsigner\x01"

# Bitcoin Core's default minimum, in sats per 1000 vbytes. Nodes don't relay anything
# lower.
MIN_RELAY_FEE_RATE = 100


class P2MRError(Exception):
    """Base for the reasons to refuse a psbt."""


class P2MRNotOurInputError(P2MRError):
    """An input spends from some other address. Probably the wrong seed."""


class P2MRNotOurChangeError(P2MRError):
    """The psbt says an output is change, but the address isn't ours. Treat as an attack."""


class P2MRMissingAmountError(P2MRError):
    """An input doesn't include the output that it spends."""


class P2MRUnsupportedSighashError(P2MRError):
    """The psbt asks for a signature that doesn't commit to the whole transaction."""


class P2MRNegativeFeeError(P2MRError):
    """The outputs are worth more than the inputs."""


class P2MRNoSignatureTypeError(P2MRError):
    """No one signature type is offered on every input."""


def p2mr_sighash(tx, input_index, amounts, script_pubkeys, leaf_hash, key_version, hash_type):
    """
    BIP-342's signature hash for a script path spend that commits to everything
    (SIGHASH_DEFAULT or SIGHASH_ALL), with any key_version. embit's sighash_taproot()
    always has a key_version of zero.
    """
    h = hashes.tagged_hash_init("TapSighash", b"\x00")
    h.update(bytes([hash_type]))
    h.update(tx.version.to_bytes(4, "little"))
    h.update(tx.locktime.to_bytes(4, "little"))
    h.update(tx.hash_prevouts())
    h.update(tx.hash_amounts(amounts))
    h.update(tx.hash_script_pubkeys(script_pubkeys))
    h.update(tx.hash_sequence())
    h.update(tx.hash_outputs())
    h.update(b"\x02")  # a script path spend with no annex
    h.update(input_index.to_bytes(4, "little"))
    h.update(leaf_hash)
    h.update(bytes([key_version]))
    h.update(b"\xff\xff\xff\xff")  # no OP_CODESEPARATOR
    return h.digest()


def address_number(scope):
    """The (branch, index) that a psbt input or output claims, or None."""
    value = scope.unknown.get(PSBT_ADDRESS_NUMBER)
    if value is None:
        return None
    if len(value) != 5 or value[0] not in (BRANCH__RECEIVE, BRANCH__CHANGE):
        raise P2MRError("Malformed address number")
    return value[0], int.from_bytes(value[1:], "little")


def signature_types_value(signature_types):
    """The value of a PSBT_SIGNATURE_TYPES field that offers these options."""
    return bytes([sum(1 << n for n, t in enumerate(SIGNATURE_TYPES) if t in signature_types)])


def offered_signature_types(scope):
    """The signature options that a psbt input offers, in the wallet's order."""
    value = scope.unknown.get(PSBT_SIGNATURE_TYPES)
    if value is None:
        return []
    if len(value) != 1:
        raise P2MRError("Malformed signature types")
    return [t for n, t in enumerate(SIGNATURE_TYPES) if value[0] >> n & 1]


def op_return_data(script_pubkey):
    """
    The data in an OP_RETURN script, or None for any other script. Takes only the usual form,
    with one push (here of up to 255 bytes), so that the review shows all that the script has.
    """
    script = script_pubkey.data
    if script[:1] != b"\x6a":
        return None
    start = 3 if script[1:2] == b"\x4c" else 2  # OP_PUSHDATA1, or a size of up to 75
    data = script[start:]
    if not data or script[start - 1] != len(data) or (start == 2 and len(data) > 75):
        return None
    return data


class P2MRTransaction:
    def __init__(self, psbt, wallet, network="signet"):
        self.psbt = psbt
        self.wallet = wallet
        self.tx = psbt.tx

        self._verify_inputs()
        self.input_amount = sum(self._amounts)

        # Everything below is what the review screens show
        self.change = []  # (P2MRAddress, amount)
        self.destinations = []  # (address as text, amount)
        self.op_return_data = None
        self.has_scripts_without_address = False
        for i, out in enumerate(psbt.outputs):
            ours = self._verify_output(i, out)
            data = op_return_data(out.script_pubkey)
            if ours:
                self.change.append((ours, out.value))
            elif data and out.value == 0 and self.op_return_data is None:
                self.op_return_data = data
            else:
                try:
                    address = p2mr_address(out.script_pubkey, network)
                except ValueError:
                    # Also an OP_RETURN that burns coins, or a second one
                    # (MicroPython's b"".hex() is not a str)
                    address = "script " + (out.script_pubkey.data.hex() or "")
                    self.has_scripts_without_address = True
                self.destinations.append((address, out.value))
        if not self.change and not self.destinations:
            raise P2MRError("All of it would go to the fee")
        self.change_amount = sum(amount for _, amount in self.change)
        self.spend_amount = sum(amount for _, amount in self.destinations)
        self.fee = self.input_amount - self.change_amount - self.spend_amount
        if self.fee < 0:
            raise P2MRNegativeFeeError()

    def _verify_inputs(self):
        self._addresses = []  # the P2MRAddress that each input spends from
        self._amounts = []
        offered = None
        for i, inp in enumerate(self.psbt.inputs):
            utxo = inp.witness_utxo
            if utxo is None:
                raise P2MRMissingAmountError(f"Input {i}")
            # Other coordinators know of only one address
            address = self.wallet.get(*(address_number(inp) or (BRANCH__RECEIVE, 0)))
            if utxo.script_pubkey != address.script_pubkey:
                raise P2MRNotOurInputError(f"Input {i}")
            if inp.sighash_type not in (None, SIGHASH_DEFAULT, SIGHASH_ALL):
                raise P2MRUnsupportedSighashError(f"Input {i}")
            self._addresses.append(address)
            self._amounts.append(utxo.value)

            on_this_input = offered_signature_types(inp)
            offered = on_this_input if offered is None else [t for t in offered if t in on_this_input]

        # In the wallet's order. A coordinator that offers one leaf has made the choice;
        # if it offers more, the user has to.
        self.signature_types = offered or []
        if not self.signature_types:
            raise P2MRNoSignatureTypeError()

    def _verify_output(self, i, out):
        """The P2MRAddress that the output pays, or None if it's not change."""
        number = address_number(out)
        if number is None:
            return self.wallet.find(out.script_pubkey)
        address = self.wallet.get(*number)
        if out.script_pubkey != address.script_pubkey:
            raise P2MRNotOurChangeError(f"Output {i}")
        return address

    def _leaf(self, signature_type):
        """The leaf of that type. Every address's has the same sizes and schemes."""
        return self._addresses[0].leaf(signature_type)

    def signature_size(self, signature_type):
        """The size of one input's signatures, all of them together. Always the same."""
        return self._leaf(signature_type).signature_size

    def schemes(self, signature_type):
        """The schemes that sign, in the order that sign() runs them: weakest first."""
        return self._leaf(signature_type).schemes

    def vsize(self, signature_type):
        """
        The size of the finished transaction. Exact: every signature of every scheme has
        a fixed size, and the signature type decides the rest of the witness.
        """
        leaf = self._leaf(signature_type)
        stack = [item.size for item in leaf.items] + [len(leaf.script), len(leaf.control_block)]
        witness = len(compact.to_bytes(len(stack))) + sum(len(compact.to_bytes(size)) + size for size in stack)
        weight = 4 * len(self.tx.serialize()) + 2 + witness * len(self.tx.vin)
        return (weight + 3) // 4

    def fee_rate(self, signature_type):
        """In sats per vbyte."""
        return self.fee / self.vsize(signature_type)

    def is_fee_too_low(self, signature_type):
        """
        Whether nodes would refuse to relay the transaction. This is what happens to a fee
        meant for a P-521 signature when the user signs with SHRINCS instead.
        """
        return self.fee * 1000 < MIN_RELAY_FEE_RATE * self.vsize(signature_type)

    def sighash(self, input_index, leaf, item):
        return p2mr_sighash(
            self.tx,
            input_index,
            self._amounts,
            [address.script_pubkey for address in self._addresses],
            leaf.hash,
            item.key_version,
            item.hash_type,
        )

    def sign(self, signature_type, progress=None):
        """
        Signs every input. Returns a new psbt with the signatures, and the script and Merkle
        path (control block) of the leaf that each input spends through: the coordinator
        has only the addresses. It holds nothing else, to keep the QR code small.

        One scheme at a time, weakest first, for every input: a hybrid's later parts sign
        the earlier ones, which are all there by then. progress is called with the scheme's
        number in schemes() and a value from 0 to 1000: SHRINCS's across all of its
        signatures, and 1000 once each scheme is done.
        """
        if signature_type not in self.signature_types:
            raise P2MRNoSignatureTypeError(signature_type)
        leaves = [address.leaf(signature_type) for address in self._addresses]
        # For each input, each witness item's signature hash, then its signatures so far
        signed_parts = [[self.sighash(i, leaf, item) for item in leaf.items] for i, leaf in enumerate(leaves)]
        hash_size = len(signed_parts[0][0])

        for step, scheme in enumerate(self.schemes(signature_type)):
            jobs = []  # (input, item number)
            for i, leaf in enumerate(leaves):
                jobs += [(i, n) for n, item in enumerate(leaf.items) if scheme in item.schemes]
            for done, (i, n) in enumerate(jobs):
                on_progress = None
                if progress and scheme == SCHEME__SHRINCS:
                    on_progress = lambda permille, step=step, done=done, count=len(jobs): progress(  # noqa: E731
                        step, (1000 * done + permille) // count
                    )
                item = leaves[i].items[n]
                sig = item.signer(scheme).sign(signed_parts[i][n], os.urandom(32), item.shrincs_context, on_progress)
                signed_parts[i][n] += sig
            if progress:
                progress(step, 1000)

        signed = PSBT(self.tx)
        for i, leaf in enumerate(leaves):
            fields = {PSBT_LEAF_SCRIPT_PREFIX + leaf.control_block: leaf.script}
            for item, parts in zip(leaf.items, signed_parts[i]):
                sig = parts[hash_size:]
                if item.hash_type != SIGHASH_DEFAULT:
                    sig += bytes([item.hash_type])
                fields[PSBT_SIGNATURE_PREFIX + item.key + leaf.hash] = sig
            # embit gives every new input the same default dict, so assign a new one
            # rather than add to it
            signed.inputs[i].unknown = fields
        return signed
