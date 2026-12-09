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
        status, text = self.answer(request.method, url.path.removeprefix("/api"), url.query, request.post_data)
        route.fulfill(status=status, body=text, headers={"Access-Control-Allow-Origin": "*"})


class Faucet:
    """Answers in place of SHRINCSnet's MCP server. The coins arrive without a block."""
    def __init__(self):
        self.is_empty = False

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
            regtest.fund(claim["address"], claim["sats"], mined=False)
            result = dict(content=[dict(type="text", text="{}")])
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
    """Reads the animated QR code off the page until the psbt is whole."""
    seen = []
    for _ in range(60):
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


def read_key(page):
    """Reads the test key's SeedQR off the page, and gives the key to the signer."""
    image = Image.open(io.BytesIO(page.locator("#key-qr").screenshot()))
    digits = pyzbar.decode(image, symbols=[pyzbar.ZBarSymbol.QRCODE])[0].data.decode()
    words = " ".join(WORDLIST[int(digits[i:i + 4])] for i in range(0, 48, 4))
    assert len(digits) == 48 and words == page.text_content("#words")
    regtest.write("mnemonic.txt", words)


def quick_start(page, camera, explorer, faucet):
    print("== quick start")
    explorer.fee_rate, explorer.is_slow = 2, True
    page.reload()
    page.wait_for_selector("#quick:not([hidden])")
    assert page.is_visible("#connect") and not page.is_visible("#key")
    photo(page, "quick-before")
    start = time.time()
    page.click("#start-quick")
    page.wait_for_selector("#sign:not([hidden])")
    print("   from Start to the transaction's QR code: %.1f s" % (time.time() - start))
    assert not page.is_visible("#send") and page.is_visible("#edit")
    photo(page, "quick-ready")
    read_key(page)
    assert page.inner_text("#address") == regtest.signer("address")
    sign_and_send(page, camera, "quick", "p521", balance="946,791 sats")
    assert page.is_visible("#send") and page.inner_text("#balance") == "946,791 sats"
    balance = many_payments(page, camera)
    explorer.is_slow = False
    find_coins_again(page, balance)

    print("== quick start, with a faucet that refuses")
    faucet.is_empty = True
    page.click("#start-over")
    page.click("#start-quick")
    page.wait_for_selector("#error:not([hidden])")
    print("  ", page.inner_text("#error"))
    assert page.is_visible("#faucet-note") and page.is_visible("#send") and not page.is_visible("#sign")
    photo(page, "quick-refused")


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


def many_payments(page, camera):
    """
    A test key never runs out of change addresses, though the signer exports only three. Each
    payment starts before the page has had time to refresh the balance after the last one.
    """
    print("== the same key, until it needs more change addresses than the signer exports")
    page.check("input[value=p521]")
    for change in range(1, 5):
        page.click("#create")
        page.wait_for_selector("#sign:not([hidden])")
        balance = "{:,} sats".format(946_791 - change * 50_394)
        sign_and_send(page, camera, "p521", None, change=change, mined=False, balance=balance if change == 4 else None)
    return balance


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
    if signature == "either":
        page.click("#new-address")
    paid = page.input_value("#recipient")
    page.fill("#sats", "50000")
    page.check("input[value=%s]" % signature)
    page.click("#create")
    page.wait_for_selector("#sign:not([hidden])")
    sign_and_send(page, camera, signature, choice, change=change)
    # The next payment gets a new random recipient, but one typed in stays.
    assert (page.input_value("#recipient") == paid) == (signature == "p521")
    assert paid in page.inner_text("#summary")


def sign_and_send(page, camera, signature, choice, balance=None, change=0, mined=True):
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
    assert "sats to change address #%d\n" % change in page.inner_text("#summary")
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
    assert txid in regtest.cli("getrawmempool")
    if not mined:
        return
    regtest.mine(txid)
    until(page, "document.querySelector('#sent').textContent.startsWith('Confirmed')", 40)
    until(page, "document.querySelector('#pending').hidden")
    photo(page, "confirmed-" + signature)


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
            regtest.fund(address, 1_000_000)
            page.click("#refresh")
            until(page, "document.querySelector('#balance').textContent === '1,000,000 sats'", 20)
            photo(page, "wallet")

            spend(page, camera, "shrincs", change=0)
            spend(page, camera, "p521", change=1)
            # The browser remembers the wallet, but asks nobody about it until told to
            asked = len(explorer.requests)
            page.reload()
            page.wait_for_selector("#wallet:not([hidden])")
            page.wait_for_load_state("networkidle")
            assert page.inner_text("#address") == address and len(explorer.requests) == asked

            assert not problems, problems

            # A new recipient takes away the QR code that pays the old one
            page.click("#create")
            page.wait_for_selector("#sign:not([hidden])")
            page.click("#new-address")
            assert not page.is_visible("#sign")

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

            spend(page, camera, "either", change=2, choice="shrincs")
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

            quick_start(page, camera, explorer, faucet)
            test_key_step_by_step(page, camera)
            assert not elsewhere, elsewhere
            browser.close()
        print("The page works.")
    finally:
        regtest.stop()
        work.cleanup()


if __name__ == "__main__":
    main()
