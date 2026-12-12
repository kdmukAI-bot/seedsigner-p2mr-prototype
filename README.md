# SeedSigner P2MR prototype

Signs Pay-to-Merkle-Root (P2MR) transactions for [SHRINCSnet](https://shrincsnet.com), a
Bitcoin test network, from a SeedSigner-style offline signer. It supports stateless SHRINCS
signatures (post-quantum) and Schnorr signatures over P-521.

**For a test network only.** The signature schemes are drafts, the code is unreviewed, and
the way keys are derived will change.

It runs in three places:

- **On an ESP32-P4 board,** in SeedSigner's app and MicroPython firmware. It has signed
  SHRINCS and P-521 transactions that were mined on SHRINCSnet, with nothing but QR codes
  between the board and the wallet page.
- **On a Raspberry Pi Zero W,** in the same app on CPython, with SHRINCS signing on the
  Pi's GPU. It passes the regtest check with the app on the Pi as the signer.
- **On a desktop,** as text in a terminal, on the firmware's MicroPython version and with
  its embit, secp256k1, and hashlib code. Its transactions of both types were mined on
  SHRINCSnet itself.

[docs/ux-proposal.md](docs/ux-proposal.md) proposes the changes to SeedSigner's screens, and
[board-screens.png](docs/mockups/board-screens.png) shows them on the board.

## Parts

| Path | What it is |
|---|---|
| `native/` | The signer in plain C, its MicroPython module (`mpy/`), and the ESP-IDF component |
| `p2mr/` | Wallet, transaction review, and signing, in Python for MicroPython and CPython |
| `firmware/` | What changes in seedsigner-micropython-builder (`builder.patch`) and in seedsigner-raspi-lvgl (`raspi-lvgl.patch`) |
| `app/` | The SeedSigner app: the [`p2mr-prototype`](https://github.com/kdmukAI-bot/seedsigner/commits/p2mr-prototype) branch of kdmukAI-bot/seedsigner, at the commit in `scripts/make_app.sh`, which `scripts/fetch_deps.sh` clones. The P2MR screens are in `views/p2mr_views.py`. |
| `signer.py` | The offline signer as text in a terminal |
| `coordinator/` | The online half, in Rust: a watch-only wallet on SHRINCSnet's fork of BDK |
| `web/` | The wallet page: the online half as a static web page, which trades QR codes with the signer |
| `tests/regtest.py` | The whole flow against SHRINCSnet's node, on a private chain |
| `tests/board.py` | Drives the app on a board over its serial console |
| `native/pi/` | The Raspberry Pi Zero W's SHRINCS signing, on its GPU or its ARM |
| `tests/pi_board.py` | Drives the app on a Raspberry Pi Zero W over ssh |

`native/slh_dsa/` is a copy of slhdsa-c as Blockstream's jade-hbs has it (Apache-2.0, ISC,
or MIT), with two changes: it can hash on the ESP32's SHA unit, and it reports progress by the
hashes done instead of once for each layer. In `web/lib/`, `ssqr.js` and `vendor/` are
btc-datagen's QR library (MIT): its `site/ssqr.js` at commit 3ab958e, and the WebAssembly module
that its `tools/wasm/build.sh` makes. `coordinator.wasm` is built from `coordinator/`.

## Addresses

Every address has its own SHRINCS and P-521 keys, and the change from each payment goes to a
change address that has not been used before. There is no xpub for these keys, so two parts of
this are the prototype's own:

- **The export** has the public keys of the first receive address and of three change addresses,
  as `P2MR:` and then, for each address, the SHRINCS key and the P-521 key in hex, with `/`
  between addresses. It is 920 characters, which fits in one QR code.
- **A psbt field** on each input and change output says which address it uses (the proprietary
  prefix `seedsigner`, subtype 0, then one byte for receive or change and a 4-byte index). The
  signer derives that address from the seed and refuses the transaction if it doesn't match.

## Build and test

Needs git, gcc, make, Python 3, and Docker. `scripts/fetch_builder.sh` gets
[seedsigner-micropython-builder](https://github.com/kdmukAI-bot/seedsigner-micropython-builder)
and puts it beside this folder (or at `$BUILDER`).

```bash
scripts/fetch_builder.sh
scripts/fetch_deps.sh
scripts/build_desktop.sh
scripts/test.sh
make -C native field-check   # the P-521 field code against mbedTLS's own functions

docker build -t p2mr-node -f docker/node.Dockerfile docker
docker build -t p2mr-coordinator -f docker/coordinator.Dockerfile .
PYTHONPATH=build/deps/embit/src python3 tests/regtest.py
```

After a change in `build/firmware` or `build/pi/seedsigner-raspi-lvgl`,
`scripts/update_patches.sh` saves it to the patches. A change to the app is a commit on the
`p2mr-prototype` branch in `app/`; once the branch is pushed, the same script records the
commit in `scripts/make_app.sh`.

The app's own tests need the cUR library built for CPython; `tests/test_flows_p2mr.py` covers
the P2MR screens.

The node and the coordinator are other people's unreviewed code, so they run only in
containers. The regtest check gives those containers no network.

## The ESP32-P4 board

For the Waveshare ESP32-P4 Touch LCD 4.3 with chip revision v3.x. Flashing replaces what is
on the board.

GitHub builds the firmware for every change. To use that build, open the latest run of the
[ESP32-P4 firmware](https://github.com/kdmukAI-bot/seedsigner-p2mr-prototype/actions/workflows/firmware.yml)
workflow, download its artifact (this takes a GitHub account), unzip it, and run this in its
folder:

```bash
python3 -m venv .venv && .venv/bin/pip install esptool
.venv/bin/python -m esptool --chip esp32p4 --port /dev/serial/by-id/... write-flash @flash_args
```

To build it yourself, with rsync as well as the tools above:

```bash
PORT=/dev/serial/by-id/...
scripts/fetch_builder.sh
scripts/build_firmware.sh
scripts/flash.sh $PORT
```

The signer uses both of the chip's cores. `P2MR_CORES=1 scripts/build_firmware.sh` keeps all of
its work on MicroPython's core and leaves the other one to the display. Signing then takes longer:
about 2.1 s instead of 1.4 s with SHRINCS, and 94 ms instead of 53 ms with P-521.

This build starts with P2MR on and the Bitcoin network set to testnet; P2MR is not available on
mainnet. A seed's options have a "P2MR wallet" entry, and scanning a P2MR psbt starts the signing
flow.

To check a board without touching it, once it shows the main menu:

```bash
python3 -m venv .venv && .venv/bin/pip install pyserial pillow

# Keys and signatures, byte for byte against the desktop, with timings
scripts/device_check.sh $PORT .venv/bin/python

# More keys and signatures against the desktop's (24 cases); reset the board afterward
scripts/sign_compare.sh $PORT 24 .venv/bin/python

# The regtest check with the app on the board as the signer
PYTHONPATH=build/deps/embit/src .venv/bin/python tests/regtest.py $PORT

# One psbt, with a screenshot of every screen
PYTHONPATH=build/deps/embit/src .venv/bin/python tests/board.py $PORT unsigned.psbt signed.psbt shrincs shots/
```

These hand the app the text of the QR codes and press its buttons from a script. They do not
test the camera or the touch screen.

The signing times here and in `docs/ux-proposal.md` come from these scripts, which reset the
board before each boot's runs:

```bash
# Deriving an address, and SHRINCS signing with and without the progress bar (3 boots)
.venv/bin/python scripts/time_boots.py $PORT 3

# SHRINCS key generation and signing, without the progress bar
.venv/bin/python scripts/time_ops.py $PORT

# P-521, behind each screen the app can show while it signs (3 boots, 5 runs each)
.venv/bin/python scripts/time_p521.py $PORT 3
```

## The Raspberry Pi Zero W

For a Pi Zero W running a SeedSigner OS dev image whose kernel has `/dev/vcio`, with the
usual display and buttons. The app is the same as the ESP32-P4's, on CPython. SHRINCS signs on
the Pi's GPU (the VideoCore IV's QPUs), and on the ARM alone when the GPU is not there or
fails; both give the same signatures. In the app, SHRINCS takes about 0.38 s on the GPU with
the progress bar (2.9 s on the ARM alone), and P-521 about 56 ms.

SeedSigner OS builds the Pi Zero's kernel without the driver behind `/dev/vcio`. Turning on
`CONFIG_BRCM_CHAR_DRIVERS` and `CONFIG_BCM_VCIO` in seedsigner-os's
`opt/pi0/board/kernel.config` adds it; the
[benchmark report's note](https://github.com/kdmukAI-bot/post-quantum-signature-benchmarks/blob/main/docs/knowledge/pi-zero-w-videocore-qpu-access.md)
has the details.

```bash
scripts/fetch_builder.sh
scripts/fetch_deps.sh
scripts/build_pi.sh                       # the signer and the display module
scripts/deploy_pi.sh seedsigner           # the Pi's ssh host; restarts the app
scripts/deploy_pi.sh seedsigner --revert  # back to the image's own app
```

`scripts/build_pi.sh` needs
[seedsigner-raspi-lvgl](https://github.com/kdmukAI-bot/seedsigner-raspi-lvgl) beside this
folder and its SDK image (its `docker/build_sdk_image.sh`). The display module is
seedsigner-raspi-lvgl with `firmware/raspi-lvgl.patch`, built from the ESP32-P4 firmware's
screens. The deploy writes only under `/mnt/data/seedsigner`, where the image's `/start.sh`
looks for an app before it runs its own.

To check the Pi without touching it:

```bash
# Keys and signatures, byte for byte against the desktop (P2MR_GPU=0: the ARM alone)
scripts/pi_sign_compare.sh seedsigner 24

# The regtest check with the app on the Pi as the signer
PYTHONPATH=build/deps/embit/src .venv/bin/python tests/regtest.py pi:seedsigner

# Signing times in the app, with the screens it shows
.venv/bin/python scripts/pi_timing.py seedsigner
```

`native/pi/` comes from pq-sig-bench (MIT), except `openssl/sha256-armv4.S`, which is
OpenSSL's (Apache-2.0).

## The wallet page

A static page that takes a SeedSigner through a P2MR payment on SHRINCSnet. Any HTTPS host can
serve the `web/` folder.

- **Quick start:** the page makes a test key, gets coins from the faucet, and prepares a
  transaction. The SeedSigner scans the key and the transaction, and signs.
- **Step by step:** the SeedSigner exports its wallet, from a seed of its own or from a test key
  that the page made. The page gets only the public keys.

Either way, the page scans the signed transaction, checks it, and broadcasts it. Payments are for
a random amount (10,000 to 50,000 sats) and go to a random address, unless you enter others.
Nobody has the keys to a random address, so those coins are lost.

```bash
docker build -f docker/page.Dockerfile --output web/lib .   # makes web/lib/coordinator.wasm
scripts/web.sh          # serves it here and prints the addresses; `scripts/web.sh stop` ends it
```

- **Changes:** the payment can still change while its QR code is on display. The code follows.
- **Fee rate:** each new payment gets the rate that SHRINCSnet's explorer recommends for the next
  block, unless you enter another: anything from 0.1 sat/vB (SHRINCSnet's minimum) to 1,000,
  decimals included. Once its QR code is on display, the rate changes only if you change it.
- **Message:** a payment can carry a message of up to 80 bytes in an OP_RETURN output, for anyone
  to read. The SeedSigner shows it before signing, with empty boxes for emoji and other characters
  that its font doesn't have.
- **Camera:** browsers allow it only over HTTPS. `scripts/web.sh` uses a self-signed
  certificate, so the browser warns about it once. Safari on an iPhone may refuse the camera
  even so.
- **Change:** for a test key, the page makes as many change addresses as it needs. For any other
  seed, it has only the three that the SeedSigner exports, so it stops after three payments with
  change.
- **Network:** the browser talks to SHRINCSnet directly, so SHRINCSnet sees the wallet's addresses
  and the visitor's IP address. Whether that goes through a VPN is up to the visitor.
- **Address lookups:** SHRINCSnet's explorer gets these from a separate server. If that one is down,
  the page still works with the coins that it got from the faucet or sent in the same tab.
- **Faucet:** it takes no requests from other sites' pages, so the page asks SHRINCSnet's public
  MCP server to make the claim. The faucet limits how often each IP address can ask, and people
  on the same network or VPN server share that limit. A group can take turns with one test key.
- **Wallet code:** SHRINCSnet's library as WebAssembly. It gets random numbers from the page and
  has no other access to it or to the network.
- **Test keys:** `coordinator/src/keys.rs` repeats the derivation in `p2mr/wallet.py`. The two
  have to stay the same.

`tests/test_page.py` runs the page in a real browser against a private chain, with a video of
the signer's QR codes as the camera:

```bash
.venv/bin/pip install playwright pyzbar numpy qrcode && .venv/bin/playwright install chromium
PYTHONPATH=build/deps/embit/src .venv/bin/python tests/test_page.py
```

## Without a board or a browser

```bash
scripts/signer.sh mnemonic.txt export > wallet.txt
scripts/signer.sh mnemonic.txt sign unsigned.psbt signed.psbt
docker run --rm -v "$PWD:/w" -w /w p2mr-coordinator --wallet wallet.txt --help
```

## Limits

- One receive address for each wallet, and three change addresses in the export. A real wallet
  needs a way to get more of both.
- No stateful SHRINCS signatures, multisig, or keys that combine schemes (SHRINCS with P-521,
  or either with secp256k1).
- The app's branch also fixes two bugs that are not specific to P2MR, both on MicroPython, each
  in a commit of its own: `encode_qr.py` took every display to be 240 pixels high and split
  animated QR codes into far too many frames, and the OP_RETURN screen crashed.
