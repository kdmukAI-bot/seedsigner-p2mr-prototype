# SeedSigner P2MR prototype

Signs Pay-to-Merkle-Root (P2MR) transactions for [SHRINCSnet](https://shrincsnet.com), a
Bitcoin test network, from a SeedSigner-style offline signer. It supports stateless SHRINCS
signatures (post-quantum), Schnorr signatures over P-521 and secp256k1, and hybrids that
combine them. SHRINCSnet runs two competing proposals on one chain, and the signer offers the
signature options of both: those of the
[Delving Bitcoin design](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338),
and those of [HashCover](https://hashcover.org/)'s `OP_CHECKSHRINCS` in tapscript. Eight options
in all.

<p>
<img src="docs/screenshots/800x480/01-sign-with.png" alt="The Sign With list of signature options" width="48%">
<img src="docs/screenshots/800x480/13-signing-shrincs-p521-secp256k1-mid.png" alt="Signing with SHRINCS + P-521 + secp256k1: two check marks and a progress bar" width="48%">
</p>

Choosing a signature option, then signing with the SHRINCS + P-521 + secp256k1 hybrid, at the
ESP32-P4 board's 800x480. The two elliptic curve signatures finish almost at once, and SHRINCS
gets the progress bar.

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
| `native/pi/` | The Raspberry Pi Zero W's SHRINCS signing and key generation, on its GPU or its ARM |
| `tests/pi_board.py` | Drives the app on a Raspberry Pi Zero W over ssh |

[pq-sig-bench](https://github.com/kdmukAI-bot/pq-sig-bench) (MIT) holds the optimized code for
the ESP32-P4 and the Pi Zero W, so that anyone can reproduce its benchmark results. `native/`
takes its copies from there. `native/pq-sig-bench-files.txt` lists the files and the
pq-sig-bench commit they match. `scripts/check_pq_sig_bench.sh` compares them with a checkout of
pq-sig-bench and lists any later change there.

`native/slh_dsa/` is a copy of slhdsa-c as Blockstream's jade-hbs has it (Apache-2.0, ISC, or
MIT). The copy's changes run SLH-DSA on the ESP32-P4's SHA unit and vector unit, on both cores.
They also report progress by the hashes done instead of once for each layer. In `web/lib/`,
`ssqr.js` and `vendor/` are btc-datagen's QR library (MIT): its `site/ssqr.js` at commit
3ab958e, and the WebAssembly module made by its `tools/wasm/build.sh`. `coordinator.wasm` is
built from `coordinator/`.

## Addresses

Every address has its own keys. The change from each payment goes to a new change address. An
address is a tree of eight leaves, one for each signature option, and any one of them can spend.
S, P, and X are the SHRINCS, P-521, and x-only secp256k1 keys of the five leaves that need a
SHRINCS signature. P1, P2, X2, and X3 each belong to one leaf alone:

| Option | Leaf version | Script | Signatures in the witness |
|---|---|---|---|
| SHRINCS | `0xc2` | `<0x01 S> OP_CHECKSIG` | 5,778 bytes |
| SHRINCS + P-521 | `0xc2` | `<0x03 S P> OP_CHECKSIG` | 5,910 bytes |
| SHRINCS + P-521 + secp256k1 | `0xc2` | `<0x07 S P X> OP_CHECKSIG` | 5,974 bytes |
| P-521 | `0xc4` | `<P1> OP_CHECKSIG` | 132 bytes |
| P-521 + secp256k1 | `0xc4` | `<P2 X2> OP_CHECKSIG` | 196 bytes |
| HashCover SHRINCS | `0xc0` | `<S> OP_CHECKSHRINCS` | 5,777 bytes |
| HashCover SHRINCS + secp256k1 | `0xc0` | `<X> OP_CHECKSIGVERIFY <S> OP_CHECKSHRINCS` | 5,841 bytes, in two witness items |
| HashCover secp256k1 | `0xc0` | `<X3> OP_CHECKSIG` | 64 bytes |

The first five are the Delving design's, and have no name of their own; the last three are
HashCover's. A stateless SHRINCS signature is always 5,777 bytes, a P-521 one 132, and a
secp256k1 one 64, so each option's size is fixed: the signer shows the exact size and fee rate
before it signs. The `0xc2` leaf version adds a hash type byte, which it requires.

- **The Delving design's hybrids** are one key and one signature. The parts of the signature go
  weakest first, and each part signs the transaction and the parts before it.
- **HashCover has no hybrid keys.** Its hybrid is a script of two checks, and each signature
  signs the transaction alone.

The tree is balanced, with every leaf three levels down, so every option's spend carries the
same Merkle path and the options' sizes compare directly. S is at the SHRINCS BIP's smallest
allowed depth (1), and the signer signs with it only statelessly. No signature can stand in for
another option's: each signs a message that commits to its own leaf and key version, and
SHRINCS signs under a context of its leaf version's own.

The three leaves without SHRINCS have keys of their own because a spend shows its leaf's script,
and with it the leaf's keys. Suppose the P-521 leaf used P. A spend through a hybrid leaf would
then show P. Someone who can break P-521 could then spend the address's other coins through the
P-521 leaf, with no SHRINCS signature at all. Seeing S, P, or X gets no one past SHRINCS, so the
five leaves that need a SHRINCS signature share them.
[docs/knowledge/hashcover-signing.md](docs/knowledge/hashcover-signing.md) and
[docs/knowledge/hybrid-signatures.md](docs/knowledge/hybrid-signatures.md) have the details.

There is no xpub for these keys, so three parts of this are the prototype's own:

- **The export** has the first receive address and ten change addresses. It is `P2MR:` and then
  each address's Merkle root in hex, with `/` between them: 719 characters, which fit in one QR
  code. It has no public keys, and the coordinator can't derive any key or address from it. The
  coordinator knows the shape of every tree, so it can still work out each option's fee. Public
  keys would not give the coordinator any more addresses. Each address has a SHRINCS key of its
  own, and SHRINCS has no xpub, so the SeedSigner would have to send every one of those keys. A
  SHRINCS public key is also bigger than a root: 48 bytes against 32. Without public keys, the
  coordinator learns a leaf's keys only when a spend through that leaf reveals them. In return,
  the coordinator can't check that a root really comes from the tree it expects. The signer
  still catches a wrong root, because it derives each address from the seed.
- **A psbt field** on each input and change output says which address it uses (the proprietary
  prefix `seedsigner`, subtype 0, then one byte for receive or change and a 4-byte index). The
  signer derives that address from the seed and refuses the transaction if it doesn't match.
- **Another psbt field** on each input says which options the coordinator offers (subtype 1,
  then one byte with bit n set for the nth option in the table above). The signer adds the
  script of the leaf that it signed for, under the leaf's control block, in SHRINCSnet's field
  for leaf scripts. The coordinator builds the witness from them, once it has checked that the
  control block leads to the address's root. Until then, it has seen none of the leaf's keys.

## Signing on the SeedSigner

The wallet page offers either one option or all eight. With all eight, the SeedSigner lists them
by name and the user picks one. Next comes the approval screen, which shows the size of all of
the signatures that the transaction will carry (every part of a hybrid, on every input) and the
fee rate that the transaction pays with them.

While it signs, the SeedSigner shows a checklist of the schemes. A scheme signs every input before
the next one starts, the elliptic curves first: secp256k1 and P-521 take milliseconds and get
their check marks almost at once. SHRINCS comes last, with one progress bar for all of the inputs.

[docs/screenshots/800x480/](docs/screenshots/800x480/) has these screens at the ESP32-P4 board's
800x480, made with the desktop screenshot generator from the screen settings that the app sends.
Two sheets gather them: [the list and each option's approval
screen](docs/screenshots/800x480/00-sheet-choice-and-approval.png), and [each option's checklist
at the start, partway, and done](docs/screenshots/800x480/00-sheet-signing-checklists.png).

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
# Deriving an address with and without the spinner, the export behind the spinner, and
# SHRINCS signing with and without the progress bar (3 boots)
.venv/bin/python scripts/time_boots.py $PORT 3

# SHRINCS key generation and signing, without the progress bar, and the parts of an address
.venv/bin/python scripts/time_ops.py $PORT

# P-521, behind each screen the app can show while it signs (3 boots, 5 runs each)
.venv/bin/python scripts/time_p521.py $PORT 3
```

## The Raspberry Pi Zero W

For a Pi Zero W with the usual display and buttons. The app is the same as the ESP32-P4's, on
CPython. SHRINCS signs and makes keys on the Pi's GPU (the VideoCore IV's QPUs), and on the ARM
alone when the GPU is not there or fails; both give the same keys and signatures. In the app,
SHRINCS signing takes about 0.38 s on the GPU with the progress bar (2.9 s on the ARM alone),
and P-521 signing about 56 ms. An address takes about 0.2 s to derive, so the export's eleven
addresses take about 2.2 s
([docs/knowledge/pi-zero-w-gpu-key-generation.md](docs/knowledge/pi-zero-w-gpu-key-generation.md)).

GitHub builds a SeedSigner OS dev image with the prototype as its app whenever something that
goes into the image changes. To use that build, open the latest run of the
[Pi Zero W image](https://github.com/kdmukAI-bot/seedsigner-p2mr-prototype/actions/workflows/pi-image.yml)
workflow, download its artifact (this takes a GitHub account), unzip it, and write the `.img`
to a microSD card as for any SeedSigner OS image. Writing it replaces what is on the card.

It is a dev image: it has Wi-Fi, and an SSH server that takes root logins by password. It is
for testing only.

The image is SeedSigner OS's dev build for the Pi Zero, from seedsigner-os `ae9288f` (the
tree that seedsigner-raspi-lvgl publishes already built), with two kernel options that
SeedSigner OS leaves off: `CONFIG_BRCM_CHAR_DRIVERS` and `CONFIG_BCM_VCIO`. They add the
driver behind `/dev/vcio`, which the GPU signer needs; the
[benchmark report's note](https://github.com/kdmukAI-bot/post-quantum-signature-benchmarks/blob/main/docs/knowledge/pi-zero-w-videocore-qpu-access.md)
has the details.

To build the image yourself, with about 13 GB of free disk:

```bash
scripts/fetch_builder.sh
scripts/fetch_deps.sh
scripts/build_pi.sh          # the signer and the display module
scripts/build_pi_image.sh    # build/pi-image/seedsigner_os.p2mr-prototype.pi0-dev.img
```

To try a change on a Pi that already runs a dev image with `/dev/vcio`, without writing a new
card:

```bash
scripts/deploy_pi.sh seedsigner           # the Pi's ssh host; restarts the app
scripts/deploy_pi.sh seedsigner --revert  # back to the image's own app
```

`scripts/build_pi.sh` uses
[seedsigner-raspi-lvgl](https://github.com/kdmukAI-bot/seedsigner-raspi-lvgl) beside this
folder, and fetches it there if it's missing. The display module is seedsigner-raspi-lvgl with
`firmware/raspi-lvgl.patch`, built from the ESP32-P4 firmware's screens. The deploy writes
only under `/mnt/data/seedsigner`, where the image's `/start.sh` looks for an app before it
runs its own.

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

- **Quick start:** the page makes a test key, gets coins from the faucet, splits them into 10
  coins of random sizes, and prepares a payment. The SeedSigner scans the key and the payment,
  and signs.
- **Step by step:** the SeedSigner exports its wallet, from a seed of its own or from a test key
  that the page made. The page gets only the addresses and none of the keys.

Either way, the page scans the signed transaction, checks it, and broadcasts it. Payments are for
a random amount (10,000 to 50,000 sats) and go to a random address, unless you enter others.
Nobody has the keys to a random address, so those coins are lost.

```bash
docker build -f docker/page.Dockerfile --output web/lib .   # makes web/lib/coordinator.wasm
scripts/web.sh          # serves it here and prints the addresses; `scripts/web.sh stop` ends it
```

- **Changes:** the payment can still change while its QR code is on display. The code follows.
- **Signature:** by default, the page offers all eight options and lets the SeedSigner choose.
  The fee is then set for the largest option, SHRINCS + P-521 + secp256k1, and a smaller one
  pays a higher rate. The page can also offer one option only.
- **Coins:** a payment spends 1 coin by default, the largest, and up to all of the wallet's
  coins. A test key's first coin from the faucet is split into 10 coins at its receive
  address, to have several to spend at once: the page signs the split itself, with HashCover
  secp256k1 (the smallest signature, and the one scheme that the page can sign with), and
  broadcasts it. A SeedSigner's own wallet is never split unasked: "Split into 10 coins" makes
  the split as a transaction for the SeedSigner to sign like a payment. Payments are always
  the SeedSigner's. "Get test coins" shows only while the wallet is empty, and a test key's
  "Split into 10 coins" only if the page's own split didn't happen.
- **Fee rate:** each new payment gets the rate that SHRINCSnet's explorer recommends for the next
  block, unless you enter another: anything from 0.1 sat/vB (SHRINCSnet's minimum) to 1,000,
  decimals included. Once its QR code is on display, the rate changes only if you change it.
- **Message:** a payment can carry a message of up to 80 bytes in an OP_RETURN output, for anyone
  to read. The SeedSigner shows it before signing, with empty boxes for emoji and other characters
  that its font doesn't have.
- **Camera:** browsers allow it only over HTTPS. `scripts/web.sh` uses a self-signed
  certificate, so the browser warns about it once. Safari on an iPhone may refuse the camera
  even so.
- **Change:** for a test key, the page makes change addresses as it needs them, three at a time.
  For any other seed, it has only the ten that the SeedSigner exports, so it stops after ten
  payments with change.
- **Saved wallet:** the browser remembers the test key, the wallet, and a payment that waits for
  its signature, until "Start over". Addresses change between versions of the prototype, so a
  wallet that an older version saved may not open. The page then says so and offers only
  "Start over", which forgets it.
- **Network:** the browser talks to SHRINCSnet directly, so SHRINCSnet sees the wallet's addresses
  and the visitor's IP address. Whether that goes through a VPN is up to the visitor.
- **Address lookups:** SHRINCSnet's explorer gets these from a separate server. If that one is down,
  the page still works with the coins that it got from the faucet or sent in the same tab.
- **Faucet:** it takes no requests from other sites' pages, so the page asks SHRINCSnet's public
  MCP server to make the claim. The faucet limits how often each IP address can ask, and people
  on the same network or VPN server share that limit. A group can take turns with one test key.
- **Wallet code:** SHRINCSnet's library as WebAssembly. It gets random numbers from the page and
  has no other access to it or to the network. The library has no HashCover leaves yet, so its
  descriptors can't describe these addresses: the coordinator keeps the addresses and coins
  itself, and checks HashCover signatures with the library's SHRINCS and secp256k1 code. The
  library builds the transactions and checks the signatures of the Delving design's leaves.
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

- One receive address for each seed, plus ten change addresses in the export. A real design
  needs a way to get more of both.
- No stateful SHRINCS signatures or multisig.
- SHRINCSnet's software carries P2MR leaves and signatures in psbt fields of its own (the
  proprietary prefix `p2mr`). The prototype puts its HashCover leaves in the same fields, which
  SHRINCSnet's software doesn't read for leaves of version `0xc0`.
- The app's branch also fixes two bugs that are not specific to P2MR, both on MicroPython, each
  in a commit of its own: `encode_qr.py` took every display to be 240 pixels high and split
  animated QR codes into far too many frames, and the OP_RETURN screen crashed.
