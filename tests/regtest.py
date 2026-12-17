"""
The whole flow against the SHRINCSnet node's consensus and relay rules, on a private
regtest chain. Every container runs with no network.

    coordinator (Rust, watch-only) -> signer.py on MicroPython -> coordinator -> node

Needs scripts/build_desktop.sh and both Docker images (see the README). Run it with
PYTHONPATH=build/deps/embit/src from the project's root.

With a serial port as its argument, the app on that board signs instead of signer.py, and
the psbts travel both ways as the text of QR codes (tests/board.py). With pi:HOST, the app
on the Raspberry Pi Zero W at ssh host HOST does (tests/pi_board.py).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

from embit import bech32, bip39
from embit.psbt import PSBT
from embit.script import Script, Witness
from embit.transaction import Transaction, TransactionInput, TransactionOutput

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)

from p2mr.transaction import P2MRTransaction, op_return_data  # noqa: E402
from p2mr.wallet import SIGNATURE_TYPE_NAMES, SIGNATURE_TYPES, P2MRWallet  # noqa: E402

WORK = os.path.join(ROOT, "build", "regtest")
NODE = "p2mr-regtest"
MNEMONIC = "abandon " * 11 + "about"

# The signer's sizes, from the same seed, computed here with CPython
WALLET = P2MRWallet(bip39.mnemonic_to_seed(MNEMONIC))

# Anyone can spend this, so funding the wallet takes no signature: P2WSH of OP_TRUE
OP_TRUE = b"\x51"
FAUCET_SCRIPT = Script(b"\x00\x20" + hashlib.sha256(OP_TRUE).digest())
FAUCET_ADDRESS = bech32.encode("bcrt", 0, FAUCET_SCRIPT.data[2:])


board = None
if sys.argv[1:]:
    from board import Board, from_ur
    if sys.argv[1].startswith("pi:"):
        from pi_board import PiBoard
        board = PiBoard(sys.argv[1][3:])
    else:
        board = Board(sys.argv[1])


def run(*args, ok=True, env=None):
    result = subprocess.run(args, capture_output=True, text=True, cwd=WORK, env=env)
    if ok and result.returncode != 0:
        raise RuntimeError(f"{args}\n{result.stdout}\n{result.stderr}")
    return result.stdout.strip()


def cli(*args):
    out = run("docker", "exec", NODE, "bitcoin-cli", "-regtest", *map(str, args))
    try:
        return json.loads(out)
    except ValueError:
        return out


def coordinator(*args, wallet="wallet.txt"):
    user = f"{os.getuid()}:{os.getgid()}"
    return run(
        "docker", "run", "--rm", "--network", "none", "--user", user, "-v", f"{WORK}:/w", "-w", "/w",
        "p2mr-coordinator", "--wallet", wallet, "--network", "regtest", *args,
    )


def signer(*args, ok=True):
    env = dict(os.environ, P2MR_NETWORK="regtest")
    return run(os.path.join(ROOT, "scripts", "signer.sh"), "mnemonic.txt", *args, ok=ok, env=env)


def sign_on_board(unsigned, signed, choice):
    with open(os.path.join(WORK, unsigned), "rb") as f:
        frames, log = board.run_app(MNEMONIC, f.read(), choice, network="R")
    try:
        psbt = from_ur(frames)
    except RuntimeError:
        # What the device did instead
        print("\n".join(log))
        raise
    with open(os.path.join(WORK, signed), "wb") as f:
        f.write(psbt)
    return "\n".join(log)


def write(name, text):
    with open(os.path.join(WORK, name), "w") as f:
        f.write(text)


def fund(address, sats, mined=True):
    """Pays the wallet from a mature OP_TRUE coinbase."""
    block = cli("getblock", cli("getblockhash", fund.next_height), 2)
    fund.next_height += 1
    coinbase = block["tx"][0]
    value = round(coinbase["vout"][0]["value"] * 10**8)
    script = Script(bytes.fromhex(cli("validateaddress", address)["scriptPubKey"]))
    tx = Transaction(
        version=2,
        vin=[TransactionInput(bytes.fromhex(coinbase["txid"]), 0, witness=Witness([OP_TRUE]))],
        vout=[TransactionOutput(sats, script), TransactionOutput(value - sats - 1000, FAUCET_SCRIPT)],
    )
    name = f"funding-{fund.next_height}.hex"
    write(name, tx.serialize().hex())
    txid = cli("sendrawtransaction", tx.serialize().hex())
    if mined:
        mine(txid)
    return name


fund.next_height = 1


def mine(txid):
    block = cli("generatetoaddress", 1, FAUCET_ADDRESS)[0]
    assert txid in cli("getblock", block)["tx"], "not mined"


def tx_args(known):
    return [arg for name in known for arg in ("--tx", name)]


def sign_and_send(signature, choice=None, message=""):
    """
    Signs unsigned.psbt, finalizes it, and checks that the node refuses it with a changed
    byte and accepts it as it is. Returns the raw transaction and the node's decoding.
    """
    with open(os.path.join(WORK, "unsigned.psbt"), "rb") as f:
        planned = P2MRTransaction(PSBT.parse(f.read()), WALLET, "regtest")
    start = time.time()
    if board:
        review = sign_on_board("unsigned.psbt", "signed.psbt", choice)
    else:
        review = signer("sign", "unsigned.psbt", "signed.psbt", *([choice] if choice else []))
    print(review)
    # The board's log escapes any letters outside of ASCII
    assert (ascii(message)[1:-1] if board else message) in review
    assert ("psbt_op_return_screen" in review or "OP_RETURN" in review) == bool(message)
    print("signer time %.2f s" % (time.time() - start))
    summary = json.loads(coordinator("finalize", "unsigned.psbt", "signed.psbt", "final.hex"))
    print(summary)
    used = choice or signature
    assert summary["signatures"] == [used] * len(planned.tx.vin), summary
    with open(os.path.join(WORK, "final.hex")) as f:
        raw = f.read()

    # One changed byte in the first signature has to make the node refuse
    tx = Transaction.parse(bytes.fromhex(raw))
    sig = bytearray(tx.vin[0].witness.items[0])
    sig[40] ^= 1
    tx.vin[0].witness.items[0] = bytes(sig)
    refused = cli("testmempoolaccept", json.dumps([tx.serialize().hex()]))[0]
    assert not refused["allowed"], "the node accepted a bad signature"
    print("changed signature:", refused["reject-reason"])

    verdict = cli("testmempoolaccept", json.dumps([raw]))[0]
    assert verdict["allowed"], verdict
    txid = cli("sendrawtransaction", raw)
    mine(txid)
    print("accepted, relayed by policy, and mined:", txid)

    # The size that the signer showed before signing is the size that the node measures.
    # The coordinator's fee is for 1 sat/vB with the largest signature that it offered:
    # never short, and BDK rounds up each of three parts of the fee
    # (docs/knowledge/fee-rate-rounding.md).
    decoded = cli("decoderawtransaction", raw)
    assert decoded["vsize"] == planned.vsize(used), (decoded["vsize"], planned.vsize(used))
    if signature != "any":
        overpaid = planned.fee - decoded["vsize"]
        assert 0 <= overpaid <= 3, (planned.fee, decoded["vsize"])
    print("size as the signer predicted: %d vB, fee %d sats" % (decoded["vsize"], planned.fee))
    return raw, decoded


def spend(address, label, known, signature, choice=None, sats=150000, inputs=1, change=0, message="", spend_inputs=None):
    """
    known has the files of the transactions that the coordinator gets to see. inputs and
    change say how many inputs it should choose, and which change address; spend_inputs
    tells it how many to use. Returns the file of the new transaction.
    """
    print(f"\n=== {label}")
    extra = ["--message", message] if message else []
    extra += ["--inputs", str(spend_inputs)] if spend_inputs else []
    summary = coordinator("create", *tx_args(known), "--signature", signature, *extra, address, str(sats), "unsigned.psbt")
    print(summary)
    assert json.loads(summary)["change"]["index"] == change
    raw, decoded = sign_and_send(signature, choice, message)

    assert len(decoded["vin"]) == inputs, decoded["vin"]
    spent = set(
        cli("getrawtransaction", i["txid"], 1)["vout"][i["vout"]]["scriptPubKey"]["address"] for i in decoded["vin"]
    )
    op_returns = [out for out in decoded["vout"] if out["scriptPubKey"]["type"] == "nulldata"]
    written = [Script(bytes.fromhex(out["scriptPubKey"]["hex"])) for out in op_returns]
    assert [op_return_data(script) for script in written] == ([message.encode()] if message else []), op_returns
    paid = set(out["scriptPubKey"]["address"] for out in decoded["vout"] if out not in op_returns)
    assert len(paid) == 2 and not spent & paid, "change went back to an address that was spent from"
    name = f"spend-{decoded['txid'][:8]}.hex"
    write(name, raw)
    return name


def split(address, label, known, signature, choice=None, count=10):
    """Spends every coin into count coins at the receive address."""
    print(f"\n=== {label}")
    summary = json.loads(
        coordinator("split", *tx_args(known), "--signature", signature, "--count", str(count), "unsigned.psbt")
    )
    print(summary)
    assert len(summary["coins"]) == count and min(summary["coins"]) >= 2000, summary
    raw, decoded = sign_and_send(signature, choice)
    assert [out["scriptPubKey"]["address"] for out in decoded["vout"]] == [address] * count
    name = f"split-{decoded['txid'][:8]}.hex"
    write(name, raw)
    return name


def start():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    write("mnemonic.txt", MNEMONIC)
    stop()
    run("docker", "run", "-d", "--rm", "--name", NODE, "--network", "none", "p2mr-node",
        "bitcoind", "-regtest", "-testactivationheight=p2mr@1", "-testactivationheight=hashcover@1", "-listen=0",
        "-txindex")
    run("docker", "exec", NODE, "bitcoin-cli", "-regtest", "-rpcwait", "getblockcount")
    cli("generatetoaddress", 110, FAUCET_ADDRESS)


def stop():
    run("docker", "rm", "-f", NODE, ok=False)


def main():
    start()
    try:
        write("wallet.txt", signer("export"))
        address = signer("address")
        assert address == coordinator("address"), "the signer and the coordinator disagree"
        print("Address, the same from the signer and the coordinator:", address)

        for signature_type in SIGNATURE_TYPES:
            label = SIGNATURE_TYPE_NAMES[signature_type] + ", offered alone"
            spend(FAUCET_ADDRESS, label, [fund(address, 200000)], signature_type)
        spend(
            FAUCET_ADDRESS, "All offered, user picks SHRINCS, with a message", [fund(address, 200000)], "any",
            "shrincs", message="Olá from SeedSigner",
        )
        for choice in ("shrincs_p521_secp256k1", "hashcover_shrincs_secp256k1", "p521"):
            label = "All offered, user picks " + SIGNATURE_TYPE_NAMES[choice]
            spend(FAUCET_ADDRESS, label, [fund(address, 200000)], "any", choice)

        # Each scheme signs every input before the next scheme starts
        three = [fund(address, 60000) for _ in range(3)]
        spend(FAUCET_ADDRESS, "SHRINCS + P-521 + secp256k1, three inputs", three, "shrincs_p521_secp256k1", sats=170000, inputs=3)
        two = [fund(address, 100000), fund(address, 100000)]
        spend(FAUCET_ADDRESS, "HashCover SHRINCS + secp256k1, two inputs", two, "hashcover_shrincs_secp256k1", inputs=2)
        two = [fund(address, 100000), fund(address, 100000)]
        spend(FAUCET_ADDRESS, "P-521 + secp256k1, two inputs", two, "p521_secp256k1", inputs=2)

        # A deposit split into coins of random sizes, then payments with as many of them
        # as asked for
        known = [fund(address, 300000)]
        known.append(split(address, "Splits a deposit into 10 coins", known, "any", "hashcover_secp256k1"))
        known.append(spend(FAUCET_ADDRESS, "One of the coins", known, "any", "shrincs_p521", sats=1000, spend_inputs=1))
        known.append(
            spend(FAUCET_ADDRESS, "Four of the coins", known, "shrincs", sats=1000, inputs=4, change=1, spend_inputs=4)
        )
        print("\n=== More inputs than coins")
        try:
            coordinator("create", *tx_args(known), "--signature", "any", "--inputs", "20", FAUCET_ADDRESS, "1000", "x.psbt")
        except RuntimeError as e:
            assert "spend from 1 to" in str(e), e
            print("refused")
        else:
            raise AssertionError("the coordinator spent coins that it doesn't have")

        # One wallet's payments, each with its change at the next change address
        known = [fund(address, 400000)]
        known.append(spend(FAUCET_ADDRESS, "A payment with the longest message", known, "p521", message="Message!" * 10))
        known.append(spend(FAUCET_ADDRESS, "Spends the change", known, "hashcover_shrincs", change=1))
        known.append(fund(address, 90000))
        known.append(spend(FAUCET_ADDRESS, "Spends change and a receive", known, "p521_secp256k1", inputs=2, change=2))
        print("\n=== No change address left")
        # The same wallet with only its first three change addresses, which are all used
        with open(os.path.join(WORK, "wallet.txt")) as f:
            write("short-wallet.txt", "/".join(f.read().split("/")[:4]))
        refused = ["create", *tx_args(known), "--signature", "p521", FAUCET_ADDRESS, "1000", "unsigned.psbt"]
        try:
            coordinator(*refused, wallet="short-wallet.txt")
        except RuntimeError as e:
            assert "change addresses have been used" in str(e), e
            print("refused")
        else:
            raise AssertionError("the coordinator used a change address twice")
        print("\nAll transactions were accepted.")
    finally:
        stop()


if __name__ == "__main__":
    main()
