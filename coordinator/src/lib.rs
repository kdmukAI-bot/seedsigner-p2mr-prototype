//! The online half of the prototype: a watch-only wallet. Its one exception is test keys
//! (keys.rs), which the web page can make for trying things out.
//!
//! It takes the public keys that the signer exports, builds unsigned psbts, and turns the
//! signed psbts that come back into transactions. It has no network access: the caller
//! hands over the raw transactions that involve the wallet. The command line (main.rs) and
//! the web page (wasm.rs) both use it.

use std::cmp::Reverse;
use std::str::FromStr;

use anyhow::{anyhow, bail, ensure, Context, Result};
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::psbt::raw::ProprietaryKey;
use bdk_wallet::bitcoin::script::PushBytesBuf;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, Psbt, ScriptBuf, Sequence, Transaction, Weight,
};
use bdk_wallet::error::CreateTxError;
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::p2mr::{self, MrLeafVersion};
use bdk_wallet::{KeychainKind, LocalOutput, Wallet};
use serde_json::{json, Value};

pub mod keys;
#[cfg(target_arch = "wasm32")]
mod wasm;

const EXPORT_PREFIX: &str = "P2MR:";
/// Fits on one screen of the ESP32-P4 board without scrolling. Nodes relay more.
const MAX_MESSAGE_BYTES: usize = 80;
/// In sats per vbyte, and the web page's limits too. SHRINCSnet relays down to 0.1.
const MIN_FEE_RATE: f64 = 0.1;
const MAX_FEE_RATE: f64 = 1000.0;
const UNREADABLE: &str = "That P2MR wallet can't be read. Is it complete?";

#[derive(Clone, Copy, PartialEq)]
pub enum Signature {
    /// Offer only the P-521 leaf, and budget the fee for it.
    P521,
    /// Offer only the SHRINCS leaf, and budget the fee for a stateless signature.
    Shrincs,
    /// Offer both leaves, and budget for SHRINCS so that either choice can be relayed.
    Either,
}

impl FromStr for Signature {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        Ok(match name {
            "p521" => Self::P521,
            "shrincs" => Self::Shrincs,
            "either" => Self::Either,
            _ => bail!("The signature type is p521, shrincs, or either."),
        })
    }
}

/// The wallet's addresses, each with its own keys.
pub struct Coordinator {
    /// One for each address: the receive address, and then the change addresses in order. A
    /// BDK wallet can't hold a list of addresses that have no xpub in common.
    wallets: Vec<Wallet>,
    network: Network,
    /// How many of the change addresses are used up. They are used in order.
    change_used: usize,
}

impl Coordinator {
    /// `export` is the text that the signer exports. `transactions` are raw transactions
    /// (hex) that pay the wallet or spend from it.
    pub fn new(export: &str, network: Network, transactions: &[String]) -> Result<Self> {
        let keys = export
            .trim()
            .strip_prefix(EXPORT_PREFIX)
            .context("That is not a P2MR wallet. It starts with P2MR:")?;
        let transactions = transactions
            .iter()
            .map(|hex| deserialize_hex::<Transaction>(hex.trim()))
            .collect::<Result<Vec<_>, _>>()
            .context("A transaction can't be read.")?;
        let mut wallets = Vec::new();
        for keys in keys.split('/') {
            let mut wallet = Wallet::create_single(descriptor(keys)?)
                .network(network)
                .create_wallet_no_persist()
                .context(UNREADABLE)?;
            wallet.apply_unconfirmed_txs(transactions.iter().map(|tx| (tx.clone(), 0)));
            wallets.push(wallet);
        }
        let is_paid = |wallet: &Wallet| {
            let script = script(wallet);
            transactions.iter().flat_map(|tx| &tx.output).any(|out| out.script_pubkey == script)
        };
        let change_used = wallets[1..].iter().rposition(is_paid).map_or(0, |last| last + 1);
        Ok(Self { wallets, network, change_used })
    }

    /// The receive address, and then the change addresses.
    pub fn addresses(&self) -> Vec<String> {
        self.wallets
            .iter()
            .map(|wallet| wallet.peek_address(KeychainKind::External, 0).to_string())
            .collect()
    }

    /// The balance, the coins, and the number of change addresses that are used up.
    pub fn status(&self) -> Value {
        let coins: Vec<LocalOutput> = self.wallets.iter().flat_map(Wallet::list_unspent).collect();
        json!({
            "sats": coins.iter().map(|coin| coin.txout.value.to_sat()).sum::<u64>(),
            "coins": coins.iter().map(|coin| json!({
                "outpoint": coin.outpoint.to_string(), "sats": coin.txout.value.to_sat(),
            })).collect::<Vec<_>>(),
            "change_used": self.change_used,
        })
    }

    /// An unsigned psbt and a summary of it. Its change goes to the next unused change
    /// address. `fee_rate` is in sats per vbyte and may have decimals. A `message` goes
    /// in an OP_RETURN output.
    pub fn create(
        &mut self,
        address: &str,
        sats: u64,
        fee_rate: f64,
        signature: Signature,
        message: Option<&str>,
    ) -> Result<(Psbt, Value)> {
        let address = Address::from_str(address)
            .and_then(|address| address.require_network(self.network))
            .context("That is not a valid address on this network.")?;
        let fee_rate = to_fee_rate(fee_rate)?;
        let message = message.filter(|text| !text.is_empty()).map(|text| {
            let size = text.len();
            ensure!(
                size <= MAX_MESSAGE_BYTES,
                "The message has {size} bytes. It can have up to {MAX_MESSAGE_BYTES}."
            );
            Ok(PushBytesBuf::try_from(text.as_bytes().to_vec())?)
        });
        let message = message.transpose()?;
        let change = self.wallets.get(1 + self.change_used).map(script).context(
            "All of this wallet's change addresses have been used. Start over with another key.",
        )?;

        let mut coins = Vec::new();
        for (number, wallet) in self.wallets.iter().enumerate() {
            let weight = witness_weight(wallet, signature)?;
            for coin in wallet.list_unspent() {
                let (outpoint, value) = (coin.outpoint, coin.txout.value);
                let mut input = wallet.get_psbt_input(coin, None, true)?;
                input.proprietary.insert(address_number_key(), address_number(number));
                coins.push((value, outpoint, input, weight));
            }
        }
        // Every input costs a signature, so use as few as possible
        coins.sort_by_key(|(value, ..)| Reverse(*value));

        let mut psbt = Err(anyhow!("This wallet has no coins yet."));
        for count in 1..=coins.len() {
            let mut builder = self.wallets[0].build_tx();
            builder
                .add_recipient(address.script_pubkey(), Amount::from_sat(sats))
                .drain_to(change.clone())
                .fee_rate(fee_rate)
                .only_witness_utxo()
                .manually_selected_only();
            if let Some(message) = &message {
                builder.add_data(message);
            }
            for (_, outpoint, input, weight) in &coins[..count] {
                let sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
                builder.add_foreign_utxo_with_sequence(*outpoint, input.clone(), *weight, sequence)?;
            }
            match builder.finish() {
                Err(error @ CreateTxError::CoinSelection(_)) => psbt = Err(error.into()),
                result => {
                    psbt = result.map_err(Into::into);
                    break;
                }
            }
        }
        let mut psbt = psbt?;
        match signature {
            Signature::P521 => keep_only(&mut psbt, MrLeafVersion::Ecc),
            Signature::Shrincs => keep_only(&mut psbt, MrLeafVersion::Pqc),
            Signature::Either => {}
        }

        let mut change_sats = 0;
        for (output, details) in psbt.unsigned_tx.output.iter().zip(&mut psbt.outputs) {
            if let Some(number) = self.wallets.iter().position(|w| script(w) == output.script_pubkey) {
                details.proprietary.insert(address_number_key(), address_number(number));
            }
            if output.script_pubkey == change {
                change_sats = output.value.to_sat();
            }
        }
        let summary = json!({
            "fee": psbt.fee()?.to_sat(),
            "change": {"index": self.change_used, "sats": change_sats},
        });
        Ok((psbt, summary))
    }

    /// Combines the signer's psbt with the one it was made from, and checks every
    /// signature. Returns the raw transaction (hex) and a summary of it.
    pub fn finalize(&self, unsigned: Psbt, signed: Psbt) -> Result<(String, Value)> {
        let mut psbt = unsigned;
        // Fails unless both are for the same transaction
        psbt.combine(signed)
            .context("The signed transaction is not the one on this page.")?;
        // Each wallet finishes its own inputs
        let mut is_complete = false;
        for wallet in &self.wallets {
            is_complete = is_complete || wallet.finalize_psbt(&mut psbt)?;
        }
        ensure!(is_complete, "A signature is missing.");
        let mut signatures = Vec::new();
        for index in 0..psbt.inputs.len() {
            let spend = p2mr::verify_finalized_psbt_input(&psbt, index)
                .map_err(|e| anyhow!("Input {index}: {e}"))?;
            signatures.push(match spend.leaf.leaf_version() {
                MrLeafVersion::Pqc => "shrincs",
                MrLeafVersion::Ecc => "p521",
            });
        }
        let fee = psbt.fee()?.to_sat();
        let tx = psbt.extract_tx()?;
        ensure!(
            tx.weight().to_wu() <= 400_000,
            "The transaction is too large to be relayed."
        );
        let summary = json!({
            "txid": tx.compute_txid().to_string(),
            "vsize": tx.vsize(),
            "fee": fee,
            "signatures": signatures,
        });
        Ok((serialize_hex(&tx), summary))
    }
}

/// FeeRate counts sats per 1,000 weight units: steps of 1/250 sat per vbyte. The rate
/// rounds to the nearest 1/1,000 sat per vbyte first (Bitcoin Core's precision), so that
/// float error can't tip it into the next step, and then up to a whole step, so that the
/// fee never falls short of the rate asked for. 2.1 sat/vB is exactly 525 sats per 1,000
/// weight units.
fn to_fee_rate(sat_per_vb: f64) -> Result<FeeRate> {
    ensure!(
        (MIN_FEE_RATE..=MAX_FEE_RATE).contains(&sat_per_vb),
        "Enter a fee rate from {MIN_FEE_RATE} to {MAX_FEE_RATE} sat/vB."
    );
    let sat_per_kvb = (sat_per_vb * 1000.0).round() as u64;
    Ok(FeeRate::from_sat_per_kwu(sat_per_kvb.div_ceil(4)))
}

/// The descriptor of one address in the export: a SHRINCS key (48 bytes) and a P-521 key (66
/// bytes), in hex.
fn descriptor(keys: &str) -> Result<String> {
    let keys = keys.to_ascii_lowercase();
    ensure!(keys.len() == 2 * (48 + 66) && keys.is_ascii(), UNREADABLE);
    let (shrincs, p521) = keys.split_at(2 * 48);
    Ok(format!("mr({{pk_mr(shrincs({shrincs})),pk_mr(p521({p521}))}})"))
}

fn script(wallet: &Wallet) -> ScriptBuf {
    wallet.peek_address(KeychainKind::External, 0).script_pubkey()
}

/// What spending one of the wallet's coins adds to the transaction's witness.
fn witness_weight(wallet: &Wallet, signature: Signature) -> Result<Weight> {
    let descriptor = wallet.public_descriptor(KeychainKind::External);
    match descriptor {
        Descriptor::Mr(mr) if signature == Signature::P521 => mr
            .weight_to_satisfy_with_keys(0, |key| key.leaf_version() == MrLeafVersion::Ecc)
            .context("The wallet has no P-521 key."),
        _ => Ok(descriptor.max_weight_to_satisfy()?),
    }
}

/// This prototype's own psbt field, which tells the signer which of its addresses an input
/// or output has. p2mr/transaction.py reads it.
fn address_number_key() -> ProprietaryKey {
    ProprietaryKey { prefix: b"seedsigner".to_vec(), subtype: 0, key: Vec::new() }
}

/// `number` counts through the export: the receive address, then the change addresses.
fn address_number(number: usize) -> Vec<u8> {
    let (branch, index) = if number == 0 { (0, 0) } else { (1, number as u32 - 1) };
    [&[branch], index.to_le_bytes().as_slice()].concat()
}

/// Removes the leaf that the fee was not budgeted for, which leaves the signer one choice.
fn keep_only(psbt: &mut Psbt, version: MrLeafVersion) {
    let version = match version {
        MrLeafVersion::Pqc => p2mr::P2MR_LEAF_PQC,
        MrLeafVersion::Ecc => p2mr::P2MR_LEAF_ECC,
    };
    for input in &mut psbt.inputs {
        // The key is the control block, whose first byte is the leaf version with bit 0 set
        input.proprietary.retain(|key, _| {
            key.prefix != p2mr::PSBT_P2MR_PREFIX
                || key.subtype != p2mr::PSBT_P2MR_LEAF_SCRIPT_SUBTYPE
                || key.key.first() == Some(&(version | 1))
        });
    }
}
