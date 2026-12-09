//! Test keys: a new seed phrase, and the wallet that a SeedSigner derives from it.
//!
//! Only for trying things out with test coins. A wallet that matters starts on the signer,
//! and its seed phrase never reaches a computer.
//!
//! The derivation is the prototype's own rule and has to match p2mr/wallet.py.

use anyhow::{anyhow, Result};
use bdk_wallet::bitcoin::hashes::{sha512, Hash, HashEngine, Hmac, HmacEngine};
use bdk_wallet::bitcoin::hex::DisplayHex;
use bdk_wallet::{p2mr::p521, shrincs::scheme as shrincs};
use bip39::Mnemonic;
use crypto_bigint::{Encoding, NonZero, U1024};

/// The same number as the signer exports.
pub const EXPORTED_CHANGE_ADDRESSES: usize = 3;

/// The P-521 group order
const ORDER: U1024 = U1024::from_be_hex(concat!(
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000000000000000000000000000000000000000000000001ff",
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa",
    "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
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

/// What the signer's "Export wallet" shows for this seed phrase, with any number of change
/// addresses.
pub fn export(mnemonic: &Mnemonic, change_addresses: usize) -> Result<String> {
    let seed = mnemonic.to_seed_normalized("");
    let root: &[u8] = b"SeedSigner P2MR prototype";
    let mut addresses = vec![public_keys(&seed, &[root, b"0"])?];
    for index in 0..change_addresses {
        addresses.push(public_keys(&seed, &[root, b"change", index.to_string().as_bytes()])?);
    }
    Ok(format!("{}{}", crate::EXPORT_PREFIX, addresses.join("/")))
}

/// The SHRINCS key and the P-521 key of one address, as hex.
fn public_keys(seed: &[u8; 64], path: &[&[u8]]) -> Result<String> {
    let material = key_material(seed, path, b"SHRINCS");
    let shrincs_seed: [u8; 48] = hmac(&material, b"seed")[..48].try_into()?;
    // A tree depth of zero: no stateful signatures
    let (_, shrincs_key) = shrincs::keygen(&shrincs_seed, shrincs::Structure::unbalanced(0))
        .map_err(|e| anyhow!("{e}"))?;

    let material = key_material(seed, path, b"P-521");
    let wide = U1024::from_be_slice(&[hmac(&material, b"0"), hmac(&material, b"1")].concat());
    let order_minus_1 = NonZero::new(ORDER.wrapping_sub(&U1024::ONE)).unwrap();
    let secret = wide.rem(&order_minus_1).wrapping_add(&U1024::ONE).to_be_bytes();
    let p521_key = p521::SecretKey::from_slice(&secret[128 - 66..])
        .map_err(|e| anyhow!("{e}"))?
        .public_key();

    Ok(format!(
        "{}{}",
        shrincs_key.to_bytes().to_upper_hex_string(),
        p521_key.to_bytes().to_upper_hex_string()
    ))
}

/// The digits of a SeedQR: each word's place in the list, as four digits.
pub fn seed_qr(mnemonic: &Mnemonic) -> String {
    mnemonic.word_indices().map(|index| format!("{index:04}")).collect()
}
