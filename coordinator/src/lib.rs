//! The online half of the prototype: a watch-only wallet. Its one exception is test keys
//! (keys.rs), which the web page can make for trying things out, and with which it signs
//! its own splits of their coins (sign_with_test_key).
//!
//! It takes the public keys that the signer exports, builds unsigned psbts, and turns the
//! signed psbts that come back into transactions. It has no network access: the caller
//! hands over the raw transactions that involve the wallet. The command line (main.rs) and
//! the web page (wasm.rs) both use it.
//!
//! Each address is a balanced P2MR tree of eight leaves, as p2mr/wallet.py describes: every
//! signature option of the Delving Bitcoin design (0xc2 and 0xc4 leaves) and of HashCover
//! (0xc0 leaves). SHRINCSnet's fork of BDK has no HashCover leaves, so its descriptors can't
//! describe these addresses. The coordinator keeps the addresses and their coins itself.
//! BDK builds each transaction from the coins it is handed, and checks the signatures in
//! the Delving design's leaves.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;

use anyhow::{anyhow, bail, ensure, Context, Result};
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::psbt::{self, raw::ProprietaryKey};
use bdk_wallet::bitcoin::script::PushBytesBuf;
use bdk_wallet::bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
use bip39::Mnemonic;
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Sequence, TapSighashType,
    Transaction, TxOut, Weight, Witness,
};
use bdk_wallet::error::CreateTxError;
use bdk_wallet::p2mr::{self, p521};
use bdk_wallet::shrincs::{self, scheme};
use bdk_wallet::Wallet;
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
/// The smallest coin that a split makes. Enough to pay for any signature at 1 sat/vB.
const MIN_SPLIT_SATS: u64 = 2_000;
const UNREADABLE: &str = "That P2MR wallet can't be read. Is it complete?";

const OP_PUSHDATA1: u8 = 0x4c;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
/// HashCover's bip-checkshrincs, in tapscript only
const OP_CHECKSHRINCS: u8 = 0xd2;
const LEAF_TAPSCRIPT: u8 = 0xc0;
/// The type byte of a key in the PQC leaf version: a bitmask of its schemes, 0x01 SHRINCS,
/// 0x02 P-521, and 0x04 secp256k1
const KEY_TYPE_SHRINCS: u8 = 0x01;
const KEY_TYPE_SHRINCS_P521: u8 = 0x03;
const KEY_TYPE_SHRINCS_P521_SECP256K1: u8 = 0x07;
/// The signature hash's key_version for HashCover's SHRINCS keys
const HASHCOVER_KEY_VERSION: u8 = 0x03;
/// The SHRINCS context of HashCover's signatures. The PQC leaf version's is empty.
const HASHCOVER_CONTEXT: &[u8] = b"bitcoin/tapscript";
const SECP256K1_KEY_SIZE: usize = 32;
const SECP256K1_SIGNATURE_SIZE: usize = 64;

/// The eight leaves of every address, one for each signature option, in the order of the
/// signer's choices.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Leaf {
    Shrincs,
    ShrincsP521,
    ShrincsP521Secp256k1,
    P521,
    P521Secp256k1,
    HashCoverShrincs,
    HashCoverShrincsSecp256k1,
    HashCoverSecp256k1,
}

impl Leaf {
    pub const ALL: [Leaf; 8] = [
        Leaf::Shrincs,
        Leaf::ShrincsP521,
        Leaf::ShrincsP521Secp256k1,
        Leaf::P521,
        Leaf::P521Secp256k1,
        Leaf::HashCoverShrincs,
        Leaf::HashCoverShrincsSecp256k1,
        Leaf::HashCoverSecp256k1,
    ];

    /// The signer's name for it, as in p2mr/wallet.py
    pub fn name(self) -> &'static str {
        match self {
            Leaf::Shrincs => "shrincs",
            Leaf::ShrincsP521 => "shrincs_p521",
            Leaf::ShrincsP521Secp256k1 => "shrincs_p521_secp256k1",
            Leaf::P521 => "p521",
            Leaf::P521Secp256k1 => "p521_secp256k1",
            Leaf::HashCoverShrincs => "hashcover_shrincs",
            Leaf::HashCoverShrincsSecp256k1 => "hashcover_shrincs_secp256k1",
            Leaf::HashCoverSecp256k1 => "hashcover_secp256k1",
        }
    }

    fn version(self) -> u8 {
        match self {
            Leaf::Shrincs | Leaf::ShrincsP521 | Leaf::ShrincsP521Secp256k1 => p2mr::P2MR_LEAF_PQC,
            Leaf::P521 | Leaf::P521Secp256k1 => p2mr::P2MR_LEAF_ECC,
            _ => LEAF_TAPSCRIPT,
        }
    }

    fn is_hashcover(self) -> bool {
        self.version() == LEAF_TAPSCRIPT
    }
}

/// Which leaves a psbt offers the signer, and so which signature its fee is budgeted for.
#[derive(Clone, Copy, PartialEq)]
pub enum Signature {
    /// Offer only this leaf.
    One(Leaf),
    /// Offer every leaf, and budget for the largest signature so that any choice can be
    /// relayed.
    Any,
}

impl Signature {
    fn leaves(self) -> Vec<Leaf> {
        match self {
            Signature::One(leaf) => vec![leaf],
            Signature::Any => Leaf::ALL.to_vec(),
        }
    }
}

impl FromStr for Signature {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        if name == "any" {
            return Ok(Self::Any);
        }
        let names: Vec<_> = Leaf::ALL.iter().map(|leaf| leaf.name()).collect();
        Leaf::ALL
            .into_iter()
            .find(|leaf| leaf.name() == name)
            .map(Self::One)
            .with_context(|| format!("The signature type is {}, or any.", names.join(", ")))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Scheme {
    Secp256k1,
    P521,
    Shrincs,
}

impl Scheme {
    /// Every signature that the signer makes has this size: SHRINCS's are stateless.
    fn signature_size(self) -> usize {
        match self {
            Scheme::Secp256k1 => SECP256K1_SIGNATURE_SIZE,
            Scheme::P521 => p2mr::P521_SIGNATURE_SIZE,
            Scheme::Shrincs => shrincs::STATELESS_SIGNATURE_SIZE,
        }
    }
}

/// One signature in a leaf's witness, and one signature field in the psbt.
struct Item {
    /// The public key exactly as the script pushes it, which names the psbt field
    key: Vec<u8>,
    /// The schemes whose signatures it joins, weakest first
    schemes: Vec<Scheme>,
    /// Whether a hash type byte follows: only in the PQC leaf version, which requires one
    hash_type_byte: bool,
}

impl Item {
    fn new(key: &[u8], schemes: &[Scheme], hash_type_byte: bool) -> Self {
        Item { key: key.to_vec(), schemes: schemes.to_vec(), hash_type_byte }
    }

    fn size(&self) -> usize {
        self.schemes.iter().map(|scheme| scheme.signature_size()).sum::<usize>() + self.hash_type_byte as usize
    }
}

/// A script's push of up to 255 bytes
fn push(data: &[u8]) -> Vec<u8> {
    match data.len() {
        size if size < OP_PUSHDATA1 as usize => [&[size as u8], data].concat(),
        size => [&[OP_PUSHDATA1, size as u8], data].concat(),
    }
}

/// One leaf of an address's tree.
struct LeafScript {
    leaf: Leaf,
    script: ScriptBuf,
    /// In the witness's order: the bottom of the stack first
    items: Vec<Item>,
    hash: TapLeafHash,
    /// The leaf version with bit 0 set, then the Merkle path up to the root
    control_block: Vec<u8>,
}

impl LeafScript {
    /// The leaf's script and signatures for the SHRINCS, P-521, and x-only secp256k1 keys.
    fn new(leaf: Leaf, s: &[u8], p: &[u8], x: &[u8]) -> Self {
        use Scheme::{P521 as P, Secp256k1 as X, Shrincs as S};
        let pqc = |key_type: u8, keys: &[&[u8]], schemes: &[Scheme]| {
            let key = [&[key_type], keys.concat().as_slice()].concat();
            ([push(&key), vec![OP_CHECKSIG]].concat(), vec![Item::new(&key, schemes, true)])
        };
        let (script, items) = match leaf {
            Leaf::Shrincs => pqc(KEY_TYPE_SHRINCS, &[s], &[S]),
            Leaf::ShrincsP521 => pqc(KEY_TYPE_SHRINCS_P521, &[s, p], &[P, S]),
            Leaf::ShrincsP521Secp256k1 => pqc(KEY_TYPE_SHRINCS_P521_SECP256K1, &[s, p, x], &[X, P, S]),
            Leaf::P521 => ([push(p), vec![OP_CHECKSIG]].concat(), vec![Item::new(p, &[P], false)]),
            Leaf::P521Secp256k1 => {
                let key = [p, x].concat();
                ([push(&key), vec![OP_CHECKSIG]].concat(), vec![Item::new(&key, &[X, P], false)])
            }
            Leaf::HashCoverShrincs => ([push(s), vec![OP_CHECKSHRINCS]].concat(), vec![Item::new(s, &[S], false)]),
            // As in HashCover's own example: secp256k1 is checked first, so its signature
            // is on top of the stack
            Leaf::HashCoverShrincsSecp256k1 => (
                [push(x), vec![OP_CHECKSIGVERIFY], push(s), vec![OP_CHECKSHRINCS]].concat(),
                vec![Item::new(s, &[S], false), Item::new(x, &[X], false)],
            ),
            Leaf::HashCoverSecp256k1 => ([push(x), vec![OP_CHECKSIG]].concat(), vec![Item::new(x, &[X], false)]),
        };
        let script = ScriptBuf::from_bytes(script);
        let version = LeafVersion::from_consensus(leaf.version()).expect("a valid leaf version");
        let hash = TapLeafHash::from_script(&script, version);
        LeafScript { leaf, script, items, hash, control_block: vec![leaf.version() | 1] }
    }

    /// The witness, with stand-ins of the right sizes for missing signatures.
    fn witness(&self, signatures: &[Vec<u8>]) -> Witness {
        let mut stack: Vec<Vec<u8>> = signatures.to_vec();
        if stack.is_empty() {
            stack = self.items.iter().map(|item| vec![0u8; item.size()]).collect();
        }
        stack.push(self.script.to_bytes());
        stack.push(self.control_block.clone());
        Witness::from_slice(&stack)
    }

    /// What spending through this leaf adds to an input's weight, past an empty witness:
    /// what BDK calls the satisfaction weight. Exact, since every signature has a fixed
    /// size.
    fn satisfaction_weight(&self) -> Weight {
        Weight::from_wu_usize(self.witness(&[]).size() - Witness::new().size())
    }
}

/// The root of a balanced tree of the leaves, whose number is a power of two. Adds the
/// Merkle path to each leaf's control block.
fn merkle_root(leaves: &mut [LeafScript]) -> TapNodeHash {
    let mut nodes: Vec<(TapNodeHash, Vec<usize>)> =
        leaves.iter().enumerate().map(|(n, leaf)| (TapNodeHash::from(leaf.hash), vec![n])).collect();
    while nodes.len() > 1 {
        let mut parents = Vec::new();
        for pair in nodes.chunks(2) {
            let [(left, under_left), (right, under_right)] = pair else { unreachable!("a power of two") };
            for n in under_left {
                leaves[*n].control_block.extend(right.as_byte_array());
            }
            for n in under_right {
                leaves[*n].control_block.extend(left.as_byte_array());
            }
            parents.push((TapNodeHash::from_node_hashes(*left, *right), [under_left.as_slice(), under_right].concat()));
        }
        nodes = parents;
    }
    nodes[0].0
}

/// One address of the export: a tree of eight leaves.
struct WalletAddress {
    shrincs_key: Vec<u8>,
    p521_key: Vec<u8>,
    leaves: Vec<LeafScript>,
    script_pubkey: ScriptBuf,
}

impl WalletAddress {
    /// `keys` is a SHRINCS key (48 bytes), a P-521 key (66 bytes), and an x-only secp256k1
    /// key (32 bytes), in hex.
    fn new(keys: &str) -> Result<Self> {
        let bytes = Vec::<u8>::from_hex(keys).context(UNREADABLE)?;
        ensure!(
            bytes.len() == shrincs::PUBLIC_KEY_SIZE + p2mr::P521_PUBLIC_KEY_SIZE + SECP256K1_KEY_SIZE,
            UNREADABLE
        );
        let (shrincs_key, rest) = bytes.split_at(shrincs::PUBLIC_KEY_SIZE);
        let (p521_key, secp256k1_key) = rest.split_at(p2mr::P521_PUBLIC_KEY_SIZE);
        scheme::PublicKey::from_slice(shrincs_key).map_err(|_| anyhow!(UNREADABLE))?;
        p521::PublicKey::from_slice(p521_key).map_err(|_| anyhow!(UNREADABLE))?;
        XOnlyPublicKey::from_slice(secp256k1_key).map_err(|_| anyhow!(UNREADABLE))?;

        let mut leaves: Vec<_> =
            Leaf::ALL.iter().map(|leaf| LeafScript::new(*leaf, shrincs_key, p521_key, secp256k1_key)).collect();
        let root = merkle_root(&mut leaves);
        Ok(WalletAddress {
            shrincs_key: shrincs_key.to_vec(),
            p521_key: p521_key.to_vec(),
            leaves,
            // OP_2, then a push of the root: witness version 2
            script_pubkey: ScriptBuf::from_bytes([&[0x52, 0x20], root.as_byte_array().as_slice()].concat()),
        })
    }

    fn leaf(&self, leaf: Leaf) -> &LeafScript {
        self.leaves.iter().find(|script| script.leaf == leaf).expect("every leaf is there")
    }

    /// The most that spending one coin can add, with any of these leaves.
    fn satisfaction_weight(&self, leaves: &[Leaf]) -> Weight {
        leaves.iter().map(|leaf| self.leaf(*leaf).satisfaction_weight()).max().unwrap_or(Weight::ZERO)
    }

    /// Two of the Delving design's leaves, as BDK's descriptors know them: enough for a
    /// wallet that only builds transactions from the coins it is handed.
    fn delving_descriptor(&self) -> String {
        let (shrincs, p521) = (hex(&self.shrincs_key), hex(&self.p521_key));
        format!("mr({{pk_mr(shrincs({shrincs})),pk_mr(p521({p521}))}})")
    }
}

/// A coin that one of the addresses holds.
struct Coin {
    txout: TxOut,
    /// Which address: its place in the export
    number: usize,
}

/// The wallet's addresses, each with its own keys.
pub struct Coordinator {
    /// The receive address, and then the change addresses in order
    addresses: Vec<WalletAddress>,
    coins: BTreeMap<OutPoint, Coin>,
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
        let addresses = keys.split('/').map(WalletAddress::new).collect::<Result<Vec<_>>>()?;

        // A coin is an output to one of the addresses that none of the transactions spends
        let spent: HashSet<OutPoint> =
            transactions.iter().flat_map(|tx| tx.input.iter().map(|input| input.previous_output)).collect();
        let mut coins = BTreeMap::new();
        let mut paid = vec![false; addresses.len()];
        for tx in &transactions {
            let txid = tx.compute_txid();
            for (vout, txout) in tx.output.iter().enumerate() {
                let Some(number) = addresses.iter().position(|a| a.script_pubkey == txout.script_pubkey) else {
                    continue;
                };
                paid[number] = true;
                let outpoint = OutPoint::new(txid, vout as u32);
                if !spent.contains(&outpoint) {
                    coins.insert(outpoint, Coin { txout: txout.clone(), number });
                }
            }
        }
        let change_used = paid[1..].iter().rposition(|paid| *paid).map_or(0, |last| last + 1);
        Ok(Self { addresses, coins, network, change_used })
    }

    /// The receive address, and then the change addresses.
    pub fn addresses(&self) -> Vec<String> {
        self.addresses
            .iter()
            .map(|address| {
                Address::from_script(&address.script_pubkey, self.network)
                    .expect("a witness program")
                    .to_string()
            })
            .collect()
    }

    /// The balance, the coins, and the number of change addresses that are used up.
    pub fn status(&self) -> Value {
        json!({
            "sats": self.coins.values().map(|coin| coin.txout.value.to_sat()).sum::<u64>(),
            "coins": self.coins.iter().map(|(outpoint, coin)| json!({
                "outpoint": outpoint.to_string(), "sats": coin.txout.value.to_sat(),
            })).collect::<Vec<_>>(),
            "change_used": self.change_used,
        })
    }

    /// An unsigned psbt and a summary of it. Its change goes to the next unused change
    /// address. `fee_rate` is in sats per vbyte and may have decimals. A `message` goes
    /// in an OP_RETURN output. `inputs` is how many coins to spend, the largest first; with
    /// None, as few as the payment needs.
    pub fn create(
        &mut self,
        address: &str,
        sats: u64,
        fee_rate: f64,
        signature: Signature,
        message: Option<&str>,
        inputs: Option<usize>,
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
        let change = self.addresses.get(1 + self.change_used).map(|a| a.script_pubkey.clone()).context(
            "All of this wallet's change addresses have been used. Start over with another key.",
        )?;

        let coins = self.inputs(&signature.leaves());
        ensure!(!coins.is_empty(), "This wallet has no coins yet.");
        let counts = match inputs {
            Some(count) => {
                ensure!(
                    (1..=coins.len()).contains(&count),
                    "This wallet has {} coins: spend from 1 to {} of them.",
                    coins.len(),
                    coins.len()
                );
                vec![count]
            }
            None => (1..=coins.len()).collect(),
        };
        let recipients = [(address.script_pubkey(), Amount::from_sat(sats))];
        let mut psbt = Err(anyhow!("This wallet has no coins yet."));
        for count in counts {
            match self.build(&coins[..count], &recipients, &change, fee_rate, message.as_ref()) {
                Err(CreateTxError::CoinSelection(_)) => {
                    let held: u64 = coins[..count].iter().map(|(_, input, _)| input.witness_utxo.as_ref().unwrap().value.to_sat()).sum();
                    psbt = Err(anyhow!(
                        "The {count} largest coins hold {held} sats: not enough for this payment and its fee. Spend more of them."
                    ));
                }
                result => {
                    psbt = result.map_err(Into::into);
                    break;
                }
            }
        }
        let mut psbt = psbt?;

        let change_sats = psbt
            .unsigned_tx
            .output
            .iter()
            .find(|output| output.script_pubkey == change)
            .map_or(0, |output| output.value.to_sat());
        let summary = json!({
            "fee": psbt.fee()?.to_sat(),
            "inputs": psbt.inputs.len(),
            "change": {"index": self.change_used, "sats": change_sats},
        });
        self.number_outputs(&mut psbt);
        Ok((psbt, summary))
    }

    /// An unsigned psbt that spends every coin into `count` coins of random sizes, all to
    /// the receive address, so that later payments can spend several inputs. It uses no
    /// change address.
    pub fn split(&mut self, count: usize, fee_rate: f64, signature: Signature) -> Result<(Psbt, Value)> {
        ensure!((2..=100).contains(&count), "Split into 2 to 100 coins.");
        let fee_rate = to_fee_rate(fee_rate)?;
        let receive = self.addresses[0].script_pubkey.clone();
        let coins = self.inputs(&signature.leaves());
        ensure!(!coins.is_empty(), "This wallet has no coins yet.");
        let total: u64 = coins.iter().map(|(_, input, _)| input.witness_utxo.as_ref().unwrap().value.to_sat()).sum();

        // The fee doesn't depend on the amounts: learn it with stand-ins first. The last
        // coin is the change output, which BDK takes the fee from.
        let stand_ins = vec![(receive.clone(), Amount::from_sat(MIN_SPLIT_SATS)); count - 1];
        let fee = self
            .build(&coins, &stand_ins, &receive, fee_rate, None)
            .map_err(|_| anyhow!("{total} sats are too few to split into {count} coins."))?
            .fee()?
            .to_sat();
        let spendable = total.saturating_sub(fee);
        ensure!(
            spendable >= MIN_SPLIT_SATS * count as u64,
            "{total} sats are too few to split into {count} coins."
        );

        // Each coin gets the smallest size, and a random share of the rest
        let mut random = vec![0u8; 2 * count];
        getrandom::getrandom(&mut random).map_err(|e| anyhow!("{e}"))?;
        let weights: Vec<u64> = random.chunks(2).map(|pair| 1 + u16::from_le_bytes([pair[0], pair[1]]) as u64).collect();
        let rest = spendable - MIN_SPLIT_SATS * count as u64;
        let total_weight: u64 = weights.iter().sum();
        let recipients: Vec<_> = weights[..count - 1]
            .iter()
            .map(|weight| {
                let share = (rest as u128 * *weight as u128 / total_weight as u128) as u64;
                (receive.clone(), Amount::from_sat(MIN_SPLIT_SATS + share))
            })
            .collect();
        let mut psbt = self.build(&coins, &recipients, &receive, fee_rate, None)?;
        let summary = json!({
            "fee": psbt.fee()?.to_sat(),
            "inputs": psbt.inputs.len(),
            "coins": psbt.unsigned_tx.output.iter().map(|output| output.value.to_sat()).collect::<Vec<_>>(),
        });
        self.number_outputs(&mut psbt);
        Ok((psbt, summary))
    }

    /// Every coin as a psbt input that offers these leaves and nothing else, with its
    /// satisfaction weight: the largest coins first.
    fn inputs(&self, leaves: &[Leaf]) -> Vec<(OutPoint, psbt::Input, Weight)> {
        let mut inputs: Vec<_> = self
            .coins
            .iter()
            .map(|(outpoint, coin)| {
                let owner = &self.addresses[coin.number];
                let mut input = psbt::Input { witness_utxo: Some(coin.txout.clone()), ..Default::default() };
                for leaf in leaves {
                    let leaf = owner.leaf(*leaf);
                    input.proprietary.insert(p2mr::psbt_leaf_script_key(&leaf.control_block), leaf.script.to_bytes());
                }
                input.proprietary.insert(address_number_key(), address_number(coin.number));
                (*outpoint, input, owner.satisfaction_weight(leaves))
            })
            .collect();
        inputs.sort_by_key(|(_, input, _)| Reverse(input.witness_utxo.as_ref().unwrap().value));
        inputs
    }

    /// A psbt that spends exactly these coins. Whatever the recipients and the fee leave
    /// goes to `drain`.
    fn build(
        &self,
        coins: &[(OutPoint, psbt::Input, Weight)],
        recipients: &[(ScriptBuf, Amount)],
        drain: &ScriptBuf,
        fee_rate: FeeRate,
        message: Option<&PushBytesBuf>,
    ) -> Result<Psbt, CreateTxError> {
        // BDK builds transactions only from a wallet. This one has no coins of its own: it
        // puts together the coins it is handed.
        let mut builder_wallet = Wallet::create_single(self.addresses[0].delving_descriptor())
            .network(self.network)
            .create_wallet_no_persist()
            .expect("a valid descriptor");
        let mut builder = builder_wallet.build_tx();
        builder
            .set_recipients(recipients.to_vec())
            .drain_to(drain.clone())
            .fee_rate(fee_rate)
            .only_witness_utxo()
            .manually_selected_only();
        if let Some(message) = message {
            builder.add_data(message);
        }
        for (outpoint, input, weight) in coins {
            let sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
            builder
                .add_foreign_utxo_with_sequence(*outpoint, input.clone(), *weight, sequence)
                .expect("a coin with its amount");
        }
        builder.finish()
    }

    /// Tells the signer which of its addresses each output pays, if any.
    fn number_outputs(&self, psbt: &mut Psbt) {
        for (output, details) in psbt.unsigned_tx.output.iter().zip(&mut psbt.outputs) {
            if let Some(number) = self.number_of(&output.script_pubkey) {
                details.proprietary.insert(address_number_key(), address_number(number));
            }
        }
    }

    /// Combines the signer's psbt with the one it was made from, and checks every
    /// signature. Returns the raw transaction (hex) and a summary of it.
    pub fn finalize(&self, unsigned: Psbt, signed: Psbt) -> Result<(String, Value)> {
        let mut psbt = unsigned;
        // Fails unless both are for the same transaction
        psbt.combine(signed)
            .context("The signed transaction is not the one on this page.")?;
        let prevouts = psbt
            .inputs
            .iter()
            .map(|input| input.witness_utxo.clone().context("An input has no amount."))
            .collect::<Result<Vec<_>>>()?;

        let mut signatures = Vec::new();
        for index in 0..psbt.inputs.len() {
            let owner = self
                .number_of(&prevouts[index].script_pubkey)
                .map(|number| &self.addresses[number])
                .with_context(|| format!("Input {index} does not spend from this wallet."))?;
            // The signer's signatures: fields whose keys are a public key and the leaf hash,
            // one for each of the leaf's witness items
            let fields: Vec<_> = psbt.inputs[index]
                .proprietary
                .iter()
                .filter(|(key, _)| key.prefix == p2mr::PSBT_P2MR_PREFIX && key.subtype == p2mr::PSBT_P2MR_SIG_SUBTYPE)
                .collect();
            let signed_leaves: Vec<(&LeafScript, Vec<Vec<u8>>)> = owner
                .leaves
                .iter()
                .filter_map(|leaf| {
                    let sigs = leaf.items.iter().map(|item| {
                        let key = [item.key.as_slice(), leaf.hash.as_byte_array()].concat();
                        fields.iter().find(|(field, _)| field.key == key).map(|(_, sig)| sig.to_vec())
                    });
                    Some((leaf, sigs.collect::<Option<Vec<_>>>()?))
                })
                .collect();
            let [(leaf, sigs)] = signed_leaves.as_slice() else {
                bail!("Input {index} needs the signatures of one spending script.");
            };
            ensure!(fields.len() == sigs.len(), "Input {index} has signatures that it doesn't need.");
            psbt.inputs[index].final_script_witness = Some(leaf.witness(sigs));

            if leaf.leaf.is_hashcover() {
                verify_hashcover(&psbt.unsigned_tx, index, &prevouts, leaf, sigs)
                    .with_context(|| format!("Input {index}"))?;
            } else {
                // SHRINCSnet's library checks the Delving design's leaves, hybrids included
                p2mr::verify_finalized_psbt_input(&psbt, index).map_err(|e| anyhow!("Input {index}: {e}"))?;
            }
            signatures.push(leaf.leaf.name());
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

    /// Signs every input through the HashCover secp256k1 leaf, with a test key that the web
    /// page made and so has: for the page's own transactions, such as splitting a test key's
    /// first coin. A SeedSigner's seed never reaches the page. HashCover secp256k1 has the
    /// smallest signature, and secp256k1 is the one scheme here that the page can sign with.
    pub fn sign_with_test_key(&self, unsigned: &Psbt, mnemonic: &Mnemonic) -> Result<Psbt> {
        let mut psbt = unsigned.clone();
        let prevouts = psbt
            .inputs
            .iter()
            .map(|input| input.witness_utxo.clone().context("An input has no amount."))
            .collect::<Result<Vec<_>>>()?;
        let secp = Secp256k1::new();
        for index in 0..psbt.inputs.len() {
            let number = self
                .number_of(&prevouts[index].script_pubkey)
                .with_context(|| format!("Input {index} does not spend from this wallet."))?;
            let leaf = self.addresses[number].leaf(Leaf::HashCoverSecp256k1);
            ensure!(
                psbt.inputs[index].proprietary.contains_key(&p2mr::psbt_leaf_script_key(&leaf.control_block)),
                "Input {index} doesn't offer HashCover secp256k1."
            );
            let keypair = keys::secp256k1_keypair(mnemonic, number)?;
            let key = &leaf.items[0].key;
            ensure!(keypair.x_only_public_key().0.serialize().as_slice() == key, "That test key is not this wallet's.");
            let sighash = shrincs::mux_sighash(
                &psbt.unsigned_tx,
                index,
                &Prevouts::All(&prevouts),
                leaf.hash,
                0,
                TapSighashType::Default,
            )
            .map_err(|e| anyhow!("{e}"))?;
            let mut aux = [0u8; 32];
            getrandom::getrandom(&mut aux).map_err(|e| anyhow!("{e}"))?;
            let sig = secp.sign_schnorr_with_aux_rand(&Message::from_digest(sighash.to_byte_array()), &keypair, &aux);
            let field = ProprietaryKey {
                prefix: p2mr::PSBT_P2MR_PREFIX.to_vec(),
                subtype: p2mr::PSBT_P2MR_SIG_SUBTYPE,
                key: [key.as_slice(), leaf.hash.as_byte_array()].concat(),
            };
            psbt.inputs[index].proprietary.insert(field, sig.serialize().to_vec());
        }
        Ok(psbt)
    }

    /// Which address has this script: its place in the export.
    fn number_of(&self, script_pubkey: &ScriptBuf) -> Option<usize> {
        self.addresses.iter().position(|address| &address.script_pubkey == script_pubkey)
    }
}

/// The signature and its hash type: one byte past `size` is a hash type other than
/// SIGHASH_DEFAULT, as in BIP 342.
fn split_hash_type(sig: &[u8], size: usize) -> Result<(&[u8], TapSighashType)> {
    Ok(match sig.len() {
        len if len == size => (sig, TapSighashType::Default),
        len if len == size + 1 && sig[size] != 0 => (&sig[..size], TapSighashType::from_consensus_u8(sig[size])?),
        _ => bail!("a signature has the wrong size"),
    })
}

/// Checks the signatures of a HashCover leaf. A SHRINCS signature through OP_CHECKSHRINCS
/// is checked as HashCover's bip-checkshrincs does: its first byte fixes its size, and it
/// signs BIP 342's signature hash with key_version 0x03, under the context
/// "bitcoin/tapscript". A secp256k1 signature is BIP 342's, with key_version 0.
fn verify_hashcover(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    leaf: &LeafScript,
    sigs: &[Vec<u8>],
) -> Result<()> {
    for (item, sig) in leaf.items.iter().zip(sigs) {
        match item.schemes[..] {
            [Scheme::Shrincs] => {
                let size = sig.first().map(|indicator| scheme::signature_len_from_indicator(*indicator));
                let (sig, sighash_type) = split_hash_type(sig, size.unwrap_or(0))?;
                let sighash =
                    shrincs::mux_sighash(tx, index, &Prevouts::All(prevouts), leaf.hash, HASHCOVER_KEY_VERSION, sighash_type)
                        .map_err(|e| anyhow!("{e}"))?;
                let key = scheme::PublicKey::from_slice(&item.key).map_err(|e| anyhow!("{e}"))?;
                ensure!(
                    scheme::verify(sighash.as_byte_array(), sig, HASHCOVER_CONTEXT, &key),
                    "the HashCover SHRINCS signature is invalid"
                );
            }
            [Scheme::Secp256k1] => {
                let (sig, sighash_type) = split_hash_type(sig, SECP256K1_SIGNATURE_SIZE)?;
                let sighash = shrincs::mux_sighash(tx, index, &Prevouts::All(prevouts), leaf.hash, 0, sighash_type)
                    .map_err(|e| anyhow!("{e}"))?;
                Secp256k1::verification_only()
                    .verify_schnorr(
                        &schnorr::Signature::from_slice(sig)?,
                        &Message::from_digest(sighash.to_byte_array()),
                        &XOnlyPublicKey::from_slice(&item.key)?,
                    )
                    .map_err(|_| anyhow!("the HashCover secp256k1 signature is invalid"))?;
            }
            _ => unreachable!("HashCover leaves have no hybrid keys"),
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
