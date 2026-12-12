# How fee rates round, in the coordinator and in BDK

The wallet page and the coordinator's command line take a fee rate in sats per vbyte, with
decimals, from 0.1 to 1000. The fee they put in the psbt can come out a few sats above that
rate. Two separate roundings cause it, and both only ever round up, so the fee never falls
below the rate asked for and relay is never at risk.

## The coordinator: steps of 0.004 sat/vB

rust-bitcoin's `FeeRate` counts sats per 1,000 weight units, so it moves in steps of 1/250
sat per vbyte. `to_fee_rate` in `coordinator/src/lib.rs` first rounds the rate to the
nearest 1/1,000 sat per vbyte (Bitcoin Core's precision), so that a float's error can't tip
it into the next step, and then up to a whole step. A rate with one decimal, such as 2.1,
is a whole step and doesn't change; 0.25 becomes 0.252.

## BDK: each part of the fee rounds up on its own

BDK (`bdk_wallet`, and SHRINCSnet's fork of it that the coordinator uses) doesn't compute
the fee as the rate times the whole transaction's weight. It adds three products, and each
`FeeRate * Weight` rounds up to a whole sat:

- the fixed fields and the recipient's outputs, OP_RETURN included (`fee_rate *
  tx.weight()` in the wallet's `create_tx`);
- the selected inputs (`fee_rate * total_weight` in `coin_selection.rs`);
- the change output (`change_fee` in `decide_change`, in the same file).

Each part can add almost a sat, so a payment with change pays up to 3 sats more than the
rate times its weight. At whole-number rates the parts usually come out whole and nothing
shows. At low fractional rates it does: at 0.1 sat/vB, a one-input P-521 payment with
change pays 22 sats instead of 20, and the page and the SeedSigner both show 0.11 sat/vB.
`tests/test_page.py` expects those 22 sats.

To pay the exact rate, the coordinator would have to work out the fee itself and give it
to BDK as a fixed amount instead of a rate.
