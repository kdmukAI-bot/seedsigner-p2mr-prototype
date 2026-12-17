# SeedSigner screens for P2MR signing

What SeedSigner's screens need in order to sign with stateless SHRINCS or P-521. The mockups
come from SeedSigner's own LVGL screens at 800x480 (the 480x320 versions are beside them in
[mockups/](mockups/)). Amounts and sizes are from a transaction that the prototype signed
and the SHRINCSnet node accepted.

The prototype now has these screens in the real app. [Screenshots from the ESP32-P4
board](mockups/board-screens.png) show the whole flow.

## Where to choose the signature type

**On the final signing screen, with one button for each type that the transaction allows.**

![Signature choice](mockups/signature-choice.png)

- The final screen already takes a list of buttons, so a second button adds no new screen.
- When only one type is allowed, the screen looks as it does today, plus the type's name.
- A separate screen (B) adds a step to every transaction that allows both.

**The coordinator should normally make the choice, by offering only one type.** The type
decides the size of the transaction, and the coordinator sets the fee before SeedSigner sees
it:

| One input, two outputs | Transaction | Fee at 1 sat/vB | Signed psbt |
|---|---|---|---|
| P-521 | 197 vB | 198 sats | 388 bytes |
| SHRINCS, stateless | 1,605 vB | 1,605 sats | 6,019 bytes |

- Signing with SHRINCS on a fee meant for P-521 pays about an eighth of the intended rate.
- Signing with P-521 on a fee meant for SHRINCS overpays about eight times.
- So when both are allowed, the final screen shows the fee rate that each one would pay.
- If the user picks a type whose rate is below 0.1 sat/vB, which nodes refuse to relay by
  default, the Low Fee screen comes next, with "Go back" and "Sign anyway".

**The choice is also about security.** Spending with P-521 publishes the P-521 public key.
Any coins still at that address, change included, are then exposed to whoever can break
P-521. Spending with SHRINCS publishes only a hash of the P-521 key.

### Wallets that add secp256k1

**The choice stays between two types.** The proposal added secp256k1 on 8 December 2026 only
as an extra signature next to the others. There is no leaf that a secp256k1 signature alone
can spend:

| Leaf | Signatures it can require, all of them together |
|---|---|
| Post-quantum | SHRINCS; SHRINCS and P-521; or SHRINCS, P-521, and secp256k1 |
| Elliptic curve | P-521; or P-521 and secp256k1 |

- Which of these a leaf requires is fixed when the wallet is created, because it is part of
  the address. If SeedSigner supports more than one, the question belongs under "Export
  wallet", not on the signing screen.
- On the signing screen, only the names change: "Sign with P-521" becomes "Sign with P-521 +
  secp256k1".
- The extra signatures cost little. Calculated for one input: secp256k1 adds about 24 vB to
  a P-521 spend, and P-521 and secp256k1 together add about 74 vB to a SHRINCS spend.

The prototype supports only the single-signature form of each leaf.

## Other changes

![Other screens](mockups/other-screens.png)

In the app, the export and the address are together under one "P2MR wallet" entry, and the
warning sits on that menu.

| Today | With P2MR |
|---|---|
| Export an xpub | Export each address, because these keys have no xpub. The export has each address's Merkle root and none of its keys. One receive address and ten change addresses take 719 characters, which fit in one QR code. |
| Find the seed for a transaction by its fingerprint | These psbts carry no fingerprints. The user picks the seed, and SeedSigner finds out whether it fits by deriving the address. |
| Change is checked by its derivation path | The same screen, with "change address #0" and "Address verified!". The psbt gives the number of the address, and SeedSigner derives it and compares. |
| Address explorer, and a search when verifying an address | One receive address to show or compare. |
| "Signing..." | The type's name, as in "Signing with SHRINCS...". SHRINCS takes over a second for each input, so it gets the progress bar and percentage from QR scanning, for all inputs together. They replace the spinner, whose animation slows signing down. P-521 takes about 50 ms, so it shows the logo and text without the spinner. |
| Signed transaction as an animated QR code | No new screen, but SHRINCS needs many more frames (below). |
| Seed options | A "P2MR wallet" entry, with "Export wallet" and "Show address". |
| | An experimental setting, off by default, that works only on test networks. The prototype's build has it on and starts on testnet. |

Measured on the Waveshare ESP32-P4 Touch LCD 4.3, in the app:

| Step | Time |
|---|---|
| Derive the keys of one address, once for each address | 0.56 seconds |
| Derive everything in the export (eleven addresses) | 6.2 seconds |
| Sign one input with P-521 | 0.05 seconds |
| Sign one input with SHRINCS | 1.6 seconds |

SHRINCS runs on both cores and the chip's SHA unit, and takes 1.4 seconds without the
progress bar. A build for one core, which leaves the other core to the display, signs in
2.1 seconds without the bar.

Both derivations run behind the "Deriving keys..." spinner. Its animation slows them down.
On a still screen, an address takes 0.39 seconds.

QR frames for one input, calculated from SeedSigner's density table:

| Display height | Density | P-521 | SHRINCS |
|---|---|---|---|
| 480 | default (5 pixels per module) | 1 | 13 |
| 480 | 3 pixels per module | 1 | 4 |
| 320 | default (5 pixels per module) | 3 | 37 |
| 320 | 3 pixels per module | 1 | 10 |

Each further input adds about as many again. Writing the signed psbt to the SD card would
avoid the QR code for large transactions.

## Open questions for a real design

- **How does the coordinator get more addresses?** The SHRINCS authors' guide to
  [signature state](https://github.com/SHRINCS/shrincs-bip/blob/main/docs/state.md) advises
  a new address, with its own SHRINCS key, for each payment. But SHRINCS has no xpub, so a
  coordinator cannot make those addresses by itself. The prototype exports one batch, which
  runs out after ten payments. A real wallet could export larger batches through the SD card,
  or return the next change address along with each signed transaction. No standard covers
  this yet.
- **How does the export describe its tree?** In the prototype, the coordinator and the
  SeedSigner have the same eight-leaf tree written into their code. A real design might let
  people choose which signature types to include. The export would then have to describe the
  tree: each leaf's signature types and its depth. The coordinator needs both to work out
  fees and to know which options it can offer. BIP 388's wallet policies already split a
  descriptor into a template and a list of keys. A P2MR export could pair such a template
  with a list of addresses instead of keys.
- **How does the psbt name an address?** The prototype uses a field of its own where a normal
  psbt has the key's derivation path. That also needs a standard.
- **Key derivation.** No standard says how to derive these keys from a seed phrase. The
  prototype's rule is a placeholder, so wallets made with it will not carry over.
- **Wording.** "SHRINCS" and "P-521" mean nothing to most users. "Quantum-safe" and
  "Compact" might, if testing shows that people read them correctly.
