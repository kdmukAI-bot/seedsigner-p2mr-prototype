"""
The web page in a real browser, against SHRINCSnet's node on a private regtest chain:

    page's QR code -> signer.py on MicroPython -> video of its QR codes -> page -> node

The browser's camera is a video file made to look like a SeedSigner's screen held by hand:
tilted, blurred, grainy, and in a dark frame. An independent library (zbar) reads the page's
own QR codes. Nothing here touches the internet: the test answers in place of SHRINCSnet's
explorer, and fails if the page asks for anything else.

    PYTHONPATH=build/deps/embit/src .venv/bin/python tests/test_page.py [SCREENSHOT_DIR]
"""
import io
import json
import os
import re
import sys
import tempfile
import time
from urllib.parse import urlsplit

import numpy
from PIL import Image, ImageFilter
from playwright.sync_api import sync_playwright
from pyzbar import pyzbar

shots = sys.argv.pop(1) if sys.argv[1:] else None
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "scripts")]

import regtest  # noqa: E402
from board import from_ur, to_ur  # noqa: E402
from embit.psbt import PSBT  # noqa: E402
from embit.wordlists.bip39 import WORDLIST  # noqa: E402
from serve import ROOT, serve  # noqa: E402

PORT = 8451
URL = "https://localhost:%d/" % PORT


class Explorer:
    """Answers the page's requests to SHRINCSnet's explorer from the regtest node."""
    def __init__(self):
        self.requests = []
        self.fee_rate = 1
        self.is_slow = False    # to list spends that have no block yet
        self.hangs = False      # when asked about an address
        self.late = 0           # how many requests for a raw transaction come too early
        self.blocks = {}

    def transactions(self):
        for height in range(111, regtest.cli("getblockcount") + 1):
            if height not in self.blocks:
                self.blocks[height] = regtest.cli("getblock", regtest.cli("getblockhash", height), 2)["tx"]
            for tx in self.blocks[height]:
                yield tx, True
        for txid in regtest.cli("getrawmempool"):
            yield regtest.cli("getrawtransaction", txid, 1), False

    def history(self, address):
        found, ours = [], set()
        for tx, confirmed in self.transactions():
            pays = [(tx["txid"], out["n"]) for out in tx["vout"] if out["scriptPubKey"].get("address") == address]
            spends = [i for i in tx["vin"] if (i.get("txid"), i.get("vout")) in ours]
            ours.update(pays)
            if self.is_slow and spends and not confirmed:
                continue
            if pays or spends:
                found.insert(0, dict(txid=tx["txid"], status=dict(confirmed=confirmed)))
        return found

    def answer(self, method, path, query, body):
        if method == "POST" and path == "/tx":
            verdict = regtest.cli("testmempoolaccept", '["%s"]' % body)[0]
            if not verdict["allowed"]:
                return 400, verdict["reject-reason"]
            return 200, regtest.cli("sendrawtransaction", body)
        if path == "/v1/fees/recommended":
            if not self.fee_rate:
                return 503, "No fee rates"
            return 200, json.dumps(dict(fastestFee=self.fee_rate))
        kind, name, what = path.strip("/").split("/")
        if (kind, what) == ("address", "txs"):
            # Pages of two, to make the page ask for more
            txs = self.history(name)
            after = query.removeprefix("after_txid=")
            start = [tx["txid"] for tx in txs].index(after) + 1 if after else 0
            return 200, json.dumps(txs[start:start + 2])
        tx, confirmed = next((tx, confirmed) for tx, confirmed in self.transactions() if tx["txid"] == name)
        return 200, tx["hex"] if what == "hex" else json.dumps(dict(confirmed=confirmed))

    def handle(self, route, request):
        url = urlsplit(request.url)
        self.requests.append((request.method, url.path))
        if self.hangs and "/address/" in url.path:
            return
        if self.late and url.path.endswith("/hex"):
            self.late -= 1
            return route.fulfill(status=404, body="Transaction not found", headers={"Access-Control-Allow-Origin": "*"})
        status, text = self.answer(request.method, url.path.removeprefix("/api"), url.query, request.post_data)
        route.fulfill(status=status, body=text, headers={"Access-Control-Allow-Origin": "*"})


class Faucet:
    """Answers in place of SHRINCSnet's MCP server. The coins arrive without a block."""
    def __init__(self):
        self.is_empty = False
        self.txids = []

    def handle(self, route, request):
        headers = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Content-Type, Accept"}
        if request.method == "OPTIONS":
            return route.fulfill(status=204, headers=headers)
        call = request.post_data_json
        assert (call["method"], call["params"]["name"]) == ("tools/call", "faucet_claim")
        if self.is_empty:
            result = dict(isError=True, content=[dict(type="text", text="faucet: your IP claimed recently; try again in 9 min")])
        else:
            claim = call["params"]["arguments"]
            name = regtest.fund(claim["address"], claim["sats"], mined=False)
            with open(os.path.join(regtest.WORK, name)) as f:
                txid = regtest.Transaction.parse(bytes.fromhex(f.read())).txid().hex()
            self.txids.append(txid)
            result = dict(content=[dict(type="text", text=json.dumps(dict(txid=txid, sats=claim["sats"])))])
        route.fulfill(json=dict(jsonrpc="2.0", id=call["id"], result=result), headers=headers)


def film(path, texts):
    """A video of a 480-pixel-high screen showing these QR codes, about 6 a second."""
    import qrcode
    random = numpy.random.default_rng(1)
    with open(path, "wb") as f:
        for number, text in enumerate(texts):
            code = qrcode.QRCode(border=2, box_size=1, error_correction=qrcode.constants.ERROR_CORRECT_L)
            code.add_data(text)
            code.make()
            modules = code.get_image_size() if hasattr(code, "get_image_size") else code.modules_count + 4
            scale = 480 // modules
            small = Image.fromarray(numpy.where(numpy.array(code.get_matrix()), 25, 190).astype("uint8"))
            screen = Image.new("L", (800, 480), 8)
            symbol = small.resize((modules * scale,) * 2, Image.Resampling.NEAREST)
            screen.paste(symbol, ((800 - symbol.width) // 2, (480 - symbol.height) // 2))
            for shake in range(2):
                scene = Image.new("L", (1920, 1080), 70)
                device = screen.resize((1440, 864), Image.Resampling.BICUBIC)
                device = device.rotate(3 + 0.4 * shake, Image.Resampling.BICUBIC, expand=True, fillcolor=70)
                scene.paste(device, (200 + 3 * (number % 4), 60 + 2 * shake))
                scene = scene.filter(ImageFilter.GaussianBlur(1.6))
                pixels = numpy.array(scene) + random.normal(0, 7, (1080, 1920))
                frame = io.BytesIO()
                Image.fromarray(pixels.clip(0, 255).astype("uint8")).convert("RGB").save(frame, "JPEG", quality=85)
                f.write(frame.getvalue())


def read_page_qr(page):
    """
    Reads the animated QR code off the page until the psbt is whole. A psbt that offers all
    eight leaves on three inputs takes about 55 frames, and some of them pass between two
    snapshots.
    """
    seen = []
    for _ in range(300):
        image = Image.open(io.BytesIO(page.locator("#qr").screenshot()))
        for symbol in pyzbar.decode(image, symbols=[pyzbar.ZBarSymbol.QRCODE]):
            if symbol.data.decode() not in seen:
                seen.append(symbol.data.decode())
        try:
            return from_ur(seen)
        except RuntimeError:
            page.wait_for_timeout(120)
    raise AssertionError("the page's QR code could not be read")


def until(page, expression, seconds=20):
    """Playwright's own wait_for_function needs eval, which the page's policy forbids."""
    end = time.time() + seconds
    while not page.evaluate(expression):
        if time.time() > end:
            raise AssertionError("%s\nerror on the page: %s\ncamera: %s, %s" % (
                expression, page.text_content("#error"), page.text_content("#camera-note"), page.evaluate(
                    "(v => [v.videoWidth, v.currentTime, v.paused, v.readyState])(document.querySelector('#camera video'))")))
        page.wait_for_timeout(100)


def photo(page, name):
    if shots:
        page.wait_for_timeout(700)
        page.screenshot(path=os.path.join(shots, name + ".png"), full_page=True)


def signed_frames(psbt, choice):
    regtest_file = os.path.join(regtest.WORK, "page-unsigned.psbt")
    with open(regtest_file, "wb") as f:
        f.write(psbt)
    regtest.signer("sign", "page-unsigned.psbt", "page-signed.psbt", *([choice] if choice else []))
    with open(os.path.join(regtest.WORK, "page-signed.psbt"), "rb") as f:
        return to_ur(f.read(), 489, rounds=3)  # 489 is what the app uses on a 480-pixel-high screen


def check_random_addresses(page):
    """The node judges them, and the last one stays in the form to be paid."""
    seen = set([page.input_value("#recipient")])
    for _ in range(20):
        page.click("#new-address")
        address = page.input_value("#recipient")
        info = regtest.cli("validateaddress", address)
        assert info["isvalid"] and info["witness_version"] == 2 and len(info["witness_program"]) == 64, (address, info)
        seen.add(address)
    assert len(seen) == 21 and "" not in seen and page.is_visible("#random-note")
    print("   20 random addresses, all different and valid to the node")


def as_text(sats):
    return "{:,} sats".format(sats)


def node_fee(txid):
    """The node gives the fee of a mined transaction only from its block's undo data."""
    if txid in regtest.cli("getrawmempool"):
        return round(regtest.cli("getmempoolentry", txid)["fees"]["base"] * 10**8)
    return round(regtest.cli("getrawtransaction", txid, 2)["fee"] * 10**8)


def wait_for_balance(page, sats):
    until(page, "document.querySelector('#balance').textContent === '%s'" % as_text(sats))


def random_amount(page):
    """The amount in the form, which has to be in range and not the same as any before."""
    amount = int(page.input_value("#sats"))
    assert 10_000 <= amount <= 50_000 and amount not in random_amount.seen, (amount, random_amount.seen)
    random_amount.seen.append(amount)
    return amount


random_amount.seen = []


def read_key(page):
    """Reads the test key's SeedQR off the page, and gives the key to the signer."""
    image = Image.open(io.BytesIO(page.locator("#key-qr").screenshot()))
    digits = pyzbar.decode(image, symbols=[pyzbar.ZBarSymbol.QRCODE])[0].data.decode()
    words = " ".join(WORDLIST[int(digits[i:i + 4])] for i in range(0, 48, 4))
    assert len(digits) == 48 and words == page.text_content("#words")
    regtest.write("mnemonic.txt", words)


def page_split(page, before, mined=True):
    """
    A test key's first coin, split by the page itself without the SeedSigner: 10 coins at the
    receive address, through the HashCover secp256k1 leaf. Returns the balance after it and
    the split's txid. Without `mined`, the split stays in the mempool.
    """
    until(page, "document.querySelector('#inputs').max === '10'", 30)
    assert page.input_value("#inputs") == "1" and "has 10 coins" in page.inner_text("#inputs-note")
    assert page.inner_text("#send-title") == "Send" and not page.is_visible("#split-fields")
    receive = regtest.cli("validateaddress", page.inner_text("#address"))["scriptPubKey"]
    splits = []
    for txid in regtest.cli("getrawmempool"):
        tx = regtest.cli("getrawtransaction", txid, 1)
        if len(tx["vout"]) == 10 and set(out["scriptPubKey"]["hex"] for out in tx["vout"]) == set([receive]):
            splits.append(tx)
    (split,) = splits
    # The signature, the script <X> OP_CHECKSIG, and a control block for a 0xc0 leaf
    signature, script, control = split["vin"][0]["txinwitness"]
    assert len(signature) == 2 * 64 and script.startswith("20") and script.endswith("ac") and len(script) == 2 * 34
    assert control.startswith("c1"), control
    print("   split by the page into", sorted(round(out["value"] * 10**8) for out in split["vout"]))
    left = before - node_fee(split["txid"])
    wait_for_balance(page, left)
    if mined:
        regtest.mine(split["txid"])
    return left, split["txid"]


def sign_split(page, camera, choice, before):
    """
    A split that the SeedSigner signs: 10 coins at the receive address. Returns the balance
    after it.
    """
    assert page.inner_text("#send-title") == "Split into 10 coins" and page.is_visible("#split-fields")
    for field in ("#recipient-fields", "#amount-field", "#inputs-field", "#add-message"):
        assert not page.is_visible(field), field
    receive = bytes.fromhex(regtest.cli("validateaddress", page.inner_text("#address"))["scriptPubKey"])
    outputs = outputs_of(read_page_qr(page))
    assert len(outputs) == 10 and set(script for _, script in outputs) == set([receive]), outputs
    print("   split into", sorted(sats for sats, _ in outputs))
    txid = sign_and_send(page, camera, "split", choice, split=True, mined=False)
    left = before - node_fee(txid)
    wait_for_balance(page, left)
    # Back to payments, which spend 1 coin unless asked for more
    assert page.inner_text("#send-title") == "Send" and page.is_visible("#recipient-fields")
    assert not page.is_visible("#split-fields")
    until(page, "document.querySelector('#inputs').max === '10'")
    assert page.input_value("#inputs") == "1" and "has 10 coins" in page.inner_text("#inputs-note")
    regtest.mine(txid)
    return left


def quick_start(page, camera, explorer, faucet):
    print("== quick start")
    explorer.fee_rate, explorer.is_slow = 2, True
    page.reload()
    page.wait_for_selector("#quick:not([hidden])")
    assert page.is_visible("#connect") and not page.is_visible("#key")
    photo(page, "quick-before")
    start = time.time()
    page.click("#start-quick")
    # The form is there from the start, and what changes while the coins arrive counts
    page.wait_for_selector("#send:not([hidden])")
    assert not page.is_visible("#sign") and not page.is_visible("#create")
    page.click("#advanced summary")
    page.check("input[value=p521]")
    page.wait_for_selector("#sign:not([hidden])", timeout=30000)
    print("   from Start to the payment's QR code: %.1f s" % (time.time() - start))
    assert page.is_visible("#send") and not page.is_visible("#create") and not page.is_visible("#message")
    assert page.is_checked("input[value=p521]")
    follow_form(page, lambda: page.check("input[value=any]"))
    page.click("#advanced summary")
    photo(page, "quick-ready")
    read_key(page)
    assert page.inner_text("#address") == regtest.signer("address")
    # The split still waits for a block when the payment that spends its coins goes out
    left, split = page_split(page, 1_000_000, mined=False)
    # Neither more coins nor another split to offer
    assert not page.is_visible("#claim") and not page.is_visible("#split")

    # A payment from three of the coins, with a message
    psbt = follow_form(page, lambda: page.fill("#inputs", "3"))
    assert len(PSBT.parse(psbt).inputs) == 3
    page.click("#add-message summary")
    assert "empty boxes" in type_message(page, " Olá, SHRINCSnet \U0001f680 ")
    photo(page, "quick-message")
    amount = random_amount(page)
    assert split in regtest.cli("getrawmempool")
    txid = sign_and_send(page, camera, "quick", "shrincs_p521_secp256k1", message="Olá, SHRINCSnet \U0001f680")
    assert split in regtest.cli("getblock", regtest.cli("getbestblockhash"))["tx"]
    assert len(regtest.cli("getrawtransaction", txid, 1)["vin"]) == 3
    assert "\nInputs\n3\n" in page.inner_text("#summary")
    left -= amount + node_fee(txid)
    wait_for_balance(page, left)
    assert page.is_visible("#send")
    page.fill("#inputs", "1")
    balance = many_payments(page, camera, left)
    follow_fee_rate(page, explorer)
    explorer.is_slow = False
    find_coins_again(page, balance)

    print("== quick start, with a faucet that refuses")
    faucet.is_empty = True
    page.click("#start-over")
    page.click("#start-quick")
    page.wait_for_selector("#error:not([hidden])")
    print("  ", page.inner_text("#error"))
    assert page.is_visible("#faucet-note") and page.is_visible("#create") and not page.is_visible("#sign")
    # Another try at the faucet, and no coin to split
    until(page, "!document.querySelector('#claim').hidden")
    assert not page.is_visible("#split")
    photo(page, "quick-refused")


def without_address_lookups(page, camera, explorer):
    """As when SHRINCSnet's index is down, but its node and the rest of the explorer work."""
    print("== quick start, while address lookups hang")
    explorer.hangs, explorer.late = True, 2
    page.click("#start-over")
    start = time.time()
    page.click("#start-quick")
    page.wait_for_selector("#sign:not([hidden])", timeout=40000)
    print("   from Start to the payment's QR code: %.1f s" % (time.time() - start))
    assert page.is_visible("#incomplete")
    photo(page, "no-lookups")
    read_key(page)
    left, _ = page_split(page, 1_000_000)
    assert page.is_visible("#incomplete")
    amount = random_amount(page)
    txid = sign_and_send(page, camera, "quick", "shrincs")
    left -= amount + node_fee(txid)
    wait_for_balance(page, left)
    assert page.is_visible("#incomplete")
    # A reload knows as much, and the next payment uses the next change address
    page.reload()
    wait_for_balance(page, left)
    amount = random_amount(page)
    page.click("#create")
    page.wait_for_selector("#sign:not([hidden])")
    txid = sign_and_send(page, camera, "quick", "p521", change=1)
    left -= amount + node_fee(txid)
    wait_for_balance(page, left)
    explorer.hangs = False
    page.reload()
    wait_for_balance(page, left)
    assert not page.is_visible("#incomplete")


def test_key_step_by_step(page, camera):
    print("== a test key, with the wallet exported by the signer")
    page.click("#start-over")
    page.click("#make-key")
    page.wait_for_selector("#key:not([hidden])")
    assert page.is_visible("#connect") and not page.is_visible("#quick") and not page.is_visible("#wallet")
    read_key(page)
    photo(page, "test-key")
    page.reload()
    page.wait_for_selector("#key:not([hidden])")
    film(camera, [regtest.signer("export")] * 6)
    page.click("#scan-wallet")
    page.wait_for_selector("#wallet:not([hidden])", timeout=30000)
    assert page.inner_text("#address") == regtest.signer("address") and page.is_visible("#key")


def follow_form(page, change):
    """The transaction's QR code follows the form. Returns the new psbt."""
    before = read_page_qr(page)
    change()
    assert "stale" in page.get_attribute("#qr", "class") and page.is_disabled("#scan-signed")
    until(page, "!document.querySelector('#qr').classList.contains('stale')")
    assert page.is_enabled("#scan-signed") and not page.is_visible("#create") and not page.is_visible("#error")
    after = read_page_qr(page)
    assert after != before
    return after


def outputs_of(psbt):
    """Returns the sats and the script of each output."""
    return [(out.value, out.script_pubkey.data) for out in PSBT.parse(psbt).tx.vout]


def change_payment(page):
    """
    Each field, with the QR code on display. Returns the new recipient, a random one. The rest
    ends as it was.
    """
    paid, sats, rate = (page.input_value(field) for field in ("#recipient", "#sats", "#fee-rate"))
    psbt = follow_form(page, lambda: page.click("#new-address"))
    script = bytes.fromhex(regtest.cli("validateaddress", page.input_value("#recipient"))["scriptPubKey"])
    assert (int(sats), script) in outputs_of(psbt)
    script = bytes.fromhex(regtest.cli("validateaddress", paid)["scriptPubKey"])
    assert (int(sats), script) in outputs_of(follow_form(page, lambda: page.fill("#recipient", paid)))
    assert (12345, script) in outputs_of(follow_form(page, lambda: page.fill("#sats", "12345")))
    note = page.inner_text("#unsigned-note")
    follow_form(page, lambda: page.fill("#fee-rate", "7"))
    assert page.inner_text("#unsigned-note") != note
    follow_form(page, lambda: page.fill("#fee-rate", rate))

    # A payment that can't be made leaves nothing to scan, and the button to try again
    for field, value in (("#sats", "5"), ("#sats", "99000000"), ("#recipient", "bcrt1qnonsense")):
        before = page.input_value(field)
        page.fill(field, value)
        position = page.evaluate("scrollY")
        page.wait_for_selector("#error:not([hidden])")
        assert "stale" in page.get_attribute("#qr", "class") and page.is_disabled("#scan-signed")
        assert page.is_visible("#create") and page.evaluate("scrollY") == position
        print("   %s in the form: %s" % (value, page.inner_text("#error")))
        page.fill(field, before)
        until(page, "!document.querySelector('#qr').classList.contains('stale')")
        assert not page.is_visible("#create") and not page.is_visible("#error")
    assert (int(sats), script) in outputs_of(follow_form(page, lambda: page.fill("#sats", sats)))
    follow_form(page, lambda: page.click("#new-address"))
    return page.input_value("#recipient")


def type_message(page, message, fits=None):
    """The message stops at 80 bytes."""
    psbt = follow_form(page, lambda: page.fill("#message", message))
    fits = message.strip() if fits is None else fits
    assert page.input_value("#message").strip() == fits
    note = page.inner_text("#message-note")
    assert note.startswith("%d of 80 bytes." % len(fits.encode()) if fits else "Anyone can read it"), note
    assert fits.encode() in psbt
    return note


def reload_while_signing(page):
    """The same psbt and form come back, and the message can still change."""
    def form():
        values = [page.input_value(field) for field in ("#recipient", "#sats", "#fee-rate", "#message")]
        return values + [page.evaluate("document.querySelector('input[name=signature]:checked').value"),
                         page.is_visible("#random-note"), page.inner_text("#unsigned-note")]
    psbt, before = read_page_qr(page), form()
    for _ in range(2):
        page.reload()
        page.wait_for_selector("#sign:not([hidden])")
        assert read_page_qr(page) == psbt and form() == before, (before, form())
    print("   the transaction survives a reload")


def many_payments(page, camera, left):
    """
    A test key never runs out of change addresses. The page starts its wallet with three and
    makes more as they are used up. Each payment starts before the page has had time to
    refresh the balance after the last one. The first pays the lowest rate that the page
    allows, which the node has to relay.
    """
    print("== the same key, until it needs more change addresses than the page made")
    page.click("#advanced summary")
    page.check("input[value=p521]")
    for change in range(1, 5):
        lowest = change == 1
        if lowest:
            page.fill("#fee-rate", "0.1")
        page.click("#create")
        page.wait_for_selector("#sign:not([hidden])")
        amount = random_amount(page)
        txid = sign_and_send(page, camera, "p521", None, change=change, mined=False)
        left -= amount + node_fee(txid)
        if lowest:
            # BDK rounds up the fee for each part of the transaction on its own
            assert re.search(r"Fee\n\d+ sats \(0\.1\d sat/vB\)", page.inner_text("#summary")), page.inner_text("#summary")
            page.fill("#fee-rate", "")    # the next payment gets the explorer's rate
    wait_for_balance(page, left)
    # The explorer still doesn't list the last payments
    page.reload()
    wait_for_balance(page, left)
    return as_text(left)


def follow_fee_rate(page, explorer):
    """Each new payment gets the current rate, but a QR code on display and a typed rate stay."""
    def rate():
        return float(page.input_value("#fee-rate"))

    def create():
        page.click("#create")
        page.wait_for_selector("#sign:not([hidden])")
        return page.inner_text("#unsigned-note"), read_page_qr(page)

    def check_balance():
        page.click("#refresh")
        until(page, "document.querySelector('#refresh').disabled === false")

    print("== fee rates")
    usual = explorer.fee_rate
    assert rate() == usual and not page.is_visible("#sign")
    explorer.fee_rate = 48
    note, _ = create()
    # For 1,694.25 vB: the largest signatures, SHRINCS + P-521 + secp256k1
    assert rate() == 48 and note.startswith("Fee 81,324 sats."), note
    explorer.fee_rate = 97
    before = read_page_qr(page)
    check_balance()
    assert rate() == 48 and read_page_qr(page) == before
    # After a reload, the page still knows that nobody typed this rate
    page.reload()
    page.wait_for_selector("#sign:not([hidden])")
    check_balance()
    assert rate() == 48 and read_page_qr(page) == before
    # The form has a payment that can't be made, and then one that can: a new one
    sats = page.input_value("#sats")
    page.fill("#sats", "5")
    page.wait_for_selector("#create:not([hidden])")
    page.click("#create")
    until(page, "document.querySelector('#sign').hidden && !document.querySelector('#error').hidden")
    assert rate() == 97
    page.fill("#sats", sats)
    explorer.fee_rate = 120
    check_balance()
    assert rate() == 120
    # Without an answer, the last rate has to do
    explorer.fee_rate = None
    create()
    assert rate() == 120
    explorer.fee_rate = 50
    page.fill("#fee-rate", "2.1")
    until(page, "!document.querySelector('#qr').classList.contains('stale')")
    page.reload()
    page.wait_for_selector("#sign:not([hidden])")
    page.fill("#sats", "5")
    page.wait_for_selector("#create:not([hidden])")
    page.click("#create")
    until(page, "document.querySelector('#sign').hidden && !document.querySelector('#error').hidden")
    check_balance()
    assert rate() == 2.1
    page.fill("#fee-rate", "")
    page.fill("#sats", sats)
    explorer.fee_rate = usual
    check_balance()
    assert rate() == usual
    print("   each new payment follows the explorer, and a typed rate stays")


def find_coins_again(page, balance):
    """From nothing but the key and what the signer exports"""
    page.evaluate("localStorage.removeItem('p2mr-addresses')")
    page.reload()
    page.wait_for_selector("#connect:not([hidden])")
    page.locator("#paste summary").click()
    page.fill("#wallet-text", regtest.signer("export"))
    page.click("#load-wallet")
    until(page, "document.querySelector('#balance').textContent === '%s'" % balance)
    assert page.is_visible("#key")
    print("   the wallet's coins were found again:", balance)


def spend(page, camera, signature, change, choice=None):
    print("==", signature, choice or "")
    if signature == "shrincs":
        check_random_addresses(page)
    if signature == "p521":
        page.fill("#recipient", regtest.FAUCET_ADDRESS)
        assert not page.is_visible("#random-note")
    if signature == "any":
        page.click("#new-address")
    paid = page.input_value("#recipient")
    page.fill("#sats", "50000")
    if not page.is_visible("input[value=any]"):
        page.click("#advanced summary")
    page.check("input[value=%s]" % signature)
    message = ""
    if signature == "shrincs":
        # The longest one
        message = "Chancellor on brink of second bailout for banks, and then of a third bailout too"
        page.click("#add-message summary")
        page.fill("#message", "Written before the transaction")
        photo(page, "message")
    page.click("#create")
    page.wait_for_selector("#sign:not([hidden])")
    if message:
        assert b"Written before the transaction" in read_page_qr(page)
        assert "boxes" not in type_message(page, "é" * 41, "é" * 40)
        type_message(page, "\U0001f680" * 21, "\U0001f680" * 20)
        type_message(page, "")
        type_message(page, message + "!", message)
        # One letter at a time, with the QR code catching up in between
        page.fill("#message", "")
        page.locator("#message").press_sequentially(message, delay=20)
        until(page, "!document.querySelector('#qr').classList.contains('stale')")
        # It stays when the payment changes
        paid = change_payment(page)
        assert message.encode() in read_page_qr(page)
        page.reload()
        page.wait_for_selector("#sign:not([hidden])")
        type_message(page, "Typed right after a reload")
        type_message(page, message)
    reload_while_signing(page)
    txid = sign_and_send(page, camera, signature, choice, change=change, message=message)
    # The next payment gets a new random recipient, but one typed in stays.
    assert (page.input_value("#recipient") == paid) == (signature == "p521")
    assert page.input_value("#sats") == "50000"
    assert paid in page.inner_text("#summary")
    return txid


def sign_and_send(page, camera, signature, choice, balance=None, change=0, mined=True, message="", split=False):
    """Returns the txid."""
    print("  ", page.inner_text("#unsigned-note"))
    photo(page, "sign-" + signature)
    frames = signed_frames(read_page_qr(page), choice)
    film(camera, frames)
    start = time.time()
    page.click("#scan-signed")
    # A single QR code can be read, and the camera closed, between two of these checks.
    until(page, "document.querySelector('#camera video').videoWidth > 0 || !document.querySelector('#finish').hidden")
    photo(page, "camera-" + signature)
    until(page, "!document.querySelector('#finish').hidden", 60)
    print("   scanned in %.1f s" % (time.time() - start))
    print("  ", page.inner_text("#summary").replace("\n", " "))
    summary = page.inner_text("#summary")
    if split:
        assert "Coins\n10 at the receive address\n" in summary and "Change" not in summary, summary
    else:
        assert "sats to change address #%d\n" % change in summary, summary
    assert "\nMessage\n%s\n" % message in summary if message else "\nMessage\n" not in summary
    photo(page, "finish-" + signature)
    link = page.locator("#summary a")
    assert link.get_attribute("href") == "https://mempool.shrincsnet.com/tx/" + link.inner_text()
    page.click("#broadcast")
    page.wait_for_selector("#sent:not([hidden])")
    until(page, "document.querySelector('#refresh').disabled === false && !document.querySelector('#pending').hidden")
    print("  ", page.inner_text("#sent"), "|", page.inner_text("#balance"), "|", page.inner_text("#pending"))
    if balance:
        until(page, "document.querySelector('#balance').textContent === '%s'" % balance)
    txid = page.inner_text("#summary").split()[-1]
    outputs = [bytes.fromhex(out["scriptPubKey"]["hex"]) for out in regtest.cli("getrawtransaction", txid, 1)["vout"]]
    written = [script for script in outputs if script[:1] == b"\x6a"]
    assert len(written) == bool(message) and all(script.endswith(message.encode()) for script in written), written
    assert page.input_value("#message") == ""
    assert txid in regtest.cli("getrawmempool")
    if not mined:
        return txid
    regtest.mine(txid)
    until(page, "document.querySelector('#sent').textContent.startsWith('Confirmed')", 40)
    until(page, "document.querySelector('#pending').hidden")
    photo(page, "confirmed-" + signature)
    return txid


def main():
    if shots:
        os.makedirs(shots, exist_ok=True)
    work = tempfile.TemporaryDirectory()
    camera = os.path.join(work.name, "camera.mjpeg")
    regtest.start()
    try:
        serve(["127.0.0.1"], PORT, os.path.join(work.name, "cert"))
        film(camera, ["https://example.com/not-a-wallet"] * 6 + [regtest.signer("export")] * 6)
        with sync_playwright() as p:
            browser = p.chromium.launch(args=[
                "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
                "--use-file-for-fake-video-capture=" + camera,
            ])
            page = browser.new_page(ignore_https_errors=True, viewport=dict(width=430, height=900))
            problems = []
            page.on("console", lambda m: problems.append(m.text) if m.type in ("error", "warning") else None)
            page.on("pageerror", lambda e: problems.append(str(e)))
            explorer, faucet, elsewhere = Explorer(), Faucet(), []
            with open(os.path.join(ROOT, "web", "config.js")) as f:
                config = f.read().replace("'signet'", "'regtest'")
            page.route("**/*", lambda route, request: (elsewhere.append(request.url), route.abort()))
            page.route(URL + "**", lambda route: route.continue_())
            page.route(URL + "config.js", lambda route: route.fulfill(body=config, content_type="text/javascript"))
            page.route("https://mempool.shrincsnet.com/api/**", explorer.handle)
            page.route("https://mcp.shrincsnet.com/mcp", faucet.handle)
            page.goto(URL)
            page.wait_for_load_state("networkidle")
            photo(page, "start")

            page.click("#scan-wallet")
            page.wait_for_selector("#wallet:not([hidden])", timeout=30000)
            assert page.inner_text("#address") == regtest.signer("address")
            until(page, "document.querySelector('#balance').textContent === '0 sats'")
            address = page.inner_text("#address")
            assert page.get_attribute("#faucet", "href") == "https://faucet.shrincsnet.com/?address=" + address
            # An empty wallet can get coins, and has nothing to split
            assert page.is_visible("#claim") and not page.is_visible("#split")
            # The faucet's coin stays whole: the SeedSigner's wallet is not split unasked, but
            # it can be
            page.click("#claim")
            until(page, "document.querySelector('#balance').textContent === '1,000,000 sats'", 20)
            page.wait_for_selector("#claim:not([disabled])", state="attached")
            assert page.inner_text("#send-title") == "Send" and not page.is_visible("#sign")
            assert page.get_attribute("#inputs", "max") == "1" and len(faucet.txids) == 1
            assert not page.is_visible("#claim") and page.is_visible("#split")
            regtest.mine(faucet.txids[0])
            page.click("#refresh")
            until(page, "document.querySelector('#pending').hidden", 20)
            photo(page, "wallet")

            assert page.is_checked("input[value=any]")
            assert page.input_value("#inputs") == "1" and page.inner_text("#inputs-note") == "This wallet has 1 coin."
            left = 1_000_000 - 50_000 - node_fee(spend(page, camera, "shrincs", change=0))
            left -= 50_000 + node_fee(spend(page, camera, "p521", change=1))
            # The browser remembers the wallet
            page.reload()
            page.wait_for_selector("#wallet:not([hidden])")
            assert page.inner_text("#address") == address and not page.is_visible("#sign")
            wait_for_balance(page, left)

            # A split on request, back to the payment, and then a split that the SeedSigner
            # signs: this wallet's key is not one that the page made
            page.click("#split")
            page.wait_for_selector("#sign:not([hidden])")
            assert page.inner_text("#send-title") == "Split into 10 coins" and len(outputs_of(read_page_qr(page))) == 10
            page.click("#cancel-split")
            assert page.inner_text("#send-title") == "Send" and not page.is_visible("#sign") and page.is_visible("#create")
            page.click("#split")
            page.wait_for_selector("#sign:not([hidden])")
            left = sign_split(page, camera, "hashcover_secp256k1", left)

            assert not problems, problems

            # What the page should refuse
            page.fill("#recipient", "bcrt1qnonsense00000000000000000000")
            page.click("#create")
            page.wait_for_selector("#error:not([hidden])")
            print("bad address:", page.inner_text("#error"))
            page.fill("#recipient", regtest.FAUCET_ADDRESS)
            page.fill("#sats", "99000000")
            page.click("#create")
            until(page, "/nsufficient|enough/.test(document.querySelector('#error').textContent)")
            print("too much:", page.inner_text("#error"))
            photo(page, "error")

            spend(page, camera, "any", change=2, choice="hashcover_shrincs_secp256k1")
            # The same wallet with only its first three change addresses, which are all
            # used
            short = "/".join(regtest.signer("export").split("/")[:4])
            page.evaluate("localStorage.setItem('p2mr-addresses', %s)" % json.dumps(short))
            page.reload()
            page.wait_for_selector("#wallet:not([hidden])")
            page.click("#create")
            page.wait_for_selector("#error:not([hidden])")
            print("no change address left:", page.inner_text("#error"))
            assert "change addresses have been used" in page.inner_text("#error") and not page.is_visible("#sign")

            page.click("#start-over")
            page.locator("#paste summary").click()
            page.fill("#wallet-text", "wpkh(nonsense)")
            page.click("#load-wallet")
            until(page, "document.querySelector('#error').textContent.startsWith('That is not a P2MR wallet')")
            page.reload()
            page.wait_for_load_state("networkidle")
            assert page.is_visible("#connect") and not page.is_visible("#wallet")

            # A wallet that an older version of the page saved, which this one can't read:
            # "Start over" is the way out
            page.evaluate("localStorage.setItem('p2mr-addresses', 'P2MR:ABCD')")
            page.reload()
            page.wait_for_selector("#error:not([hidden])")
            assert "older version" in page.inner_text("#error") and page.is_visible("#start-over")
            assert not page.is_visible("#connect") and not page.is_visible("#wallet")
            page.click("#start-over")
            page.wait_for_selector("#quick:not([hidden])")
            assert page.evaluate("localStorage.getItem('p2mr-addresses')") is None
            assert not page.is_visible("#error") and not page.is_visible("#start-over")

            quick_start(page, camera, explorer, faucet)
            faucet.is_empty = False
            without_address_lookups(page, camera, explorer)
            test_key_step_by_step(page, camera)
            assert not elsewhere, elsewhere
            browser.close()
        print("The page works.")
    finally:
        regtest.stop()
        work.cleanup()


if __name__ == "__main__":
    main()
