//! Test keys: a new seed phrase, and the wallet that a SeedSigner derives from it.
//!
//! Only for trying things out with test coins. A wallet that matters starts on the signer,
//! and its seed phrase never reaches a computer.
//!
//! The derivation is the prototype's own rule and has to match p2mr/wallet.py.

use anyhow::{anyhow, Result};
use bdk_wallet::bitcoin::hashes::{sha512, Hash, HashEngine, Hmac, HmacEngine};
use bdk_wallet::bitcoin::hex::DisplayHex;
use bdk_wallet::bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bdk_wallet::{p2mr::p521, shrincs::scheme as shrincs};
use bip39::Mnemonic;
use crypto_bigint::{Encoding, NonZero, U1024, U512};

/// The same number as the signer exports.
pub const EXPORTED_CHANGE_ADDRESSES: usize = 3;

/// The first label of every address's keys
const ROOT: &[u8] = b"SeedSigner P2MR prototype";

/// The depth of each SHRINCS key's stateful tree, as in p2mr/wallet.py. The SHRINCS BIP
/// forbids depth 0, and depth 1 is the smallest tree that it allows. The prototype signs
/// only statelessly, so the tree's one-time keys stay unused.
const SHRINCS_TREE_DEPTH: u8 = 1;

/// The P-521 group order
const ORDER: U1024 = U1024::from_be_hex(concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000000001ff",
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa",
    "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
));

/// The secp256k1 group order
const SECP256K1_ORDER: U512 = U512::from_be_hex(concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
));

fn hmac(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut engine = HmacEngine::<sha512::Hash>::new(key);
    engine.input(message);
    Hmac::from_engine(engine).to_byte_array()
}

/// 32 bytes of key material for a path of labels, as SLIP-21 derives symmetric keys
fn key_material(seed: &[u8; 64], path: &[&[u8]], name: &[u8]) -> [u8; 32] {
    let mut node = hmac(b"Symmetric key seed", seed);
    for label in path.iter().copied().chain([name]) {
        node = hmac(&node[..32], &[b"\0", label].concat());
    }
    node[32..].try_into().unwrap()
}

/// The labels that lead to an address's keys. `number` counts through the export: the
/// receive address, then the change addresses.
fn address_path(number: usize) -> Vec<Vec<u8>> {
    match number {
        0 => vec![ROOT.to_vec(), b"0".to_vec()],
        _ => vec![ROOT.to_vec(), b"change".to_vec(), (number - 1).to_string().into_bytes()],
    }
}

/// What the signer's "Export wallet" shows for this seed phrase, with any number of change
/// addresses.
pub fn export(mnemonic: &Mnemonic, change_addresses: usize) -> Result<String> {
    let seed = mnemonic.to_seed_normalized("");
    let addresses = (0..=change_addresses)
        .map(|number| public_keys(&seed, &address_path(number)))
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("{}{}", crate::EXPORT_PREFIX, addresses.join("/")))
}

/// The secp256k1 key pair of one address, for the page's own signatures with a test key.
pub fn secp256k1_keypair(mnemonic: &Mnemonic, number: usize) -> Result<Keypair> {
    let secret = secp256k1_secret_key(&mnemonic.to_seed_normalized(""), &address_path(number))?;
    Ok(Keypair::from_secret_key(&Secp256k1::signing_only(), &secret))
}

/// 512 bits modulo the 256-bit order, plus 1: the bias is negligible
fn secp256k1_secret_key(seed: &[u8; 64], path: &[Vec<u8>]) -> Result<SecretKey> {
    let path: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
    let material = key_material(seed, &path, b"secp256k1");
    let wide = U512::from_be_slice(&hmac(&material, b"0"));
    let order_minus_1 = NonZero::new(SECP256K1_ORDER.wrapping_sub(&U512::ONE)).unwrap();
    let secret = wide.rem(&order_minus_1).wrapping_add(&U512::ONE).to_be_bytes();
    Ok(SecretKey::from_slice(&secret[64 - 32..])?)
}

/// The SHRINCS key, the P-521 key, and the x-only secp256k1 key of one address, as hex.
fn public_keys(seed: &[u8; 64], labels: &[Vec<u8>]) -> Result<String> {
    let path: Vec<&[u8]> = labels.iter().map(Vec::as_slice).collect();
    let path = path.as_slice();
    let material = key_material(seed, path, b"SHRINCS");
    let shrincs_seed: [u8; 48] = hmac(&material, b"seed")[..48].try_into()?;
    let (_, shrincs_key) = shrincs::keygen(&shrincs_seed, shrincs::Structure::unbalanced(SHRINCS_TREE_DEPTH))
        .map_err(|e| anyhow!("{e}"))?;

    let material = key_material(seed, path, b"P-521");
    let wide = U1024::from_be_slice(&[hmac(&material, b"0"), hmac(&material, b"1")].concat());
    let order_minus_1 = NonZero::new(ORDER.wrapping_sub(&U1024::ONE)).unwrap();
    let secret = wide.rem(&order_minus_1).wrapping_add(&U1024::ONE).to_be_bytes();
    let p521_key = p521::SecretKey::from_slice(&secret[128 - 66..])
        .map_err(|e| anyhow!("{e}"))?
        .public_key();

    let secp256k1_key = secp256k1_secret_key(seed, labels)?.x_only_public_key(&Secp256k1::signing_only()).0;

    Ok(format!(
        "{}{}{}",
        shrincs_key.to_bytes().to_upper_hex_string(),
        p521_key.to_bytes().to_upper_hex_string(),
        secp256k1_key.serialize().to_upper_hex_string()
    ))
}

/// The digits of a SeedQR: each word's place in the list, as four digits.
pub fn seed_qr(mnemonic: &Mnemonic) -> String {
    mnemonic.word_indices().map(|index| format!("{index:04}")).collect()
}
