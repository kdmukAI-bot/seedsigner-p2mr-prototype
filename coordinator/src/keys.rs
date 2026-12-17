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

use crate::{AddressKeys, Leaf, LeafKeys, Tree};

/// The page starts a test key's wallet with fewer change addresses than the signer
/// exports, since each takes a while to derive. It makes more as they are used up.
pub const TEST_KEY_CHANGE_ADDRESSES: usize = 3;

/// The first label of every address's keys
const ROOT: &[u8] = b"SeedSigner P2MR prototype";

/// The last label of each key: its scheme
const SHRINCS: &[u8] = b"SHRINCS";
const P521: &[u8] = b"P-521";
const SECP256K1: &[u8] = b"secp256k1";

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

/// The 32 bytes of key material for one key of an address, as SLIP-21 derives symmetric
/// keys. `number` counts through the export: the receive address, then the change
/// addresses. `leaf` is the leaf that has a key of its own, or None for the shared keys
/// of the leaves that need a SHRINCS signature.
fn key_material(seed: &[u8; 64], number: usize, leaf: Option<Leaf>, scheme: &[u8]) -> [u8; 32] {
    let mut labels: Vec<Vec<u8>> = match number {
        0 => vec![ROOT.to_vec(), b"0".to_vec()],
        _ => vec![ROOT.to_vec(), b"change".to_vec(), (number - 1).to_string().into_bytes()],
    };
    labels.extend(leaf.map(|leaf| leaf.name().as_bytes().to_vec()));
    labels.push(scheme.to_vec());
    let mut node = hmac(b"Symmetric key seed", seed);
    for label in labels {
        node = hmac(&node[..32], &[b"\0", label.as_slice()].concat());
    }
    node[32..].try_into().unwrap()
}

/// What the signer's "Export wallet" shows for this seed phrase, with any number of change
/// addresses: each address's Merkle root.
pub fn export(mnemonic: &Mnemonic, change_addresses: usize) -> Result<String> {
    let seed = mnemonic.to_seed_normalized("");
    let roots = (0..=change_addresses)
        .map(|number| {
            let tree = Tree::new(&keys_of(&seed, number)?);
            Ok(tree.script_pubkey.as_bytes()[2..].to_upper_hex_string())
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("{}{}", crate::EXPORT_PREFIX, roots.join("/")))
}

/// The public keys of one address.
pub(crate) fn address_keys(mnemonic: &Mnemonic, number: usize) -> Result<AddressKeys> {
    keys_of(&mnemonic.to_seed_normalized(""), number)
}

/// The key pair of one address's HashCover secp256k1 leaf, for the page's own signatures
/// with a test key.
pub(crate) fn hashcover_secp256k1_keypair(mnemonic: &Mnemonic, number: usize) -> Result<Keypair> {
    let seed = mnemonic.to_seed_normalized("");
    let secret = secp256k1_secret_key(&key_material(&seed, number, Some(Leaf::HashCoverSecp256k1), SECP256K1))?;
    Ok(Keypair::from_secret_key(&Secp256k1::signing_only(), &secret))
}

fn keys_of(seed: &[u8; 64], number: usize) -> Result<AddressKeys> {
    let material = |leaf, scheme| key_material(seed, number, leaf, scheme);
    let none = LeafKeys::default();
    Ok(AddressKeys {
        shared: LeafKeys {
            shrincs: shrincs_key(&material(None, SHRINCS))?,
            p521: p521_key(&material(None, P521))?,
            secp256k1: secp256k1_key(&material(None, SECP256K1))?,
        },
        p521: LeafKeys { p521: p521_key(&material(Some(Leaf::P521), P521))?, ..none.clone() },
        p521_secp256k1: LeafKeys {
            p521: p521_key(&material(Some(Leaf::P521Secp256k1), P521))?,
            secp256k1: secp256k1_key(&material(Some(Leaf::P521Secp256k1), SECP256K1))?,
            ..none.clone()
        },
        hashcover_secp256k1: LeafKeys {
            secp256k1: secp256k1_key(&material(Some(Leaf::HashCoverSecp256k1), SECP256K1))?,
            ..none
        },
    })
}

fn shrincs_key(material: &[u8; 32]) -> Result<Vec<u8>> {
    let seed: [u8; 48] = hmac(material, b"seed")[..48].try_into()?;
    let (_, key) =
        shrincs::keygen(&seed, shrincs::Structure::unbalanced(SHRINCS_TREE_DEPTH)).map_err(|e| anyhow!("{e}"))?;
    Ok(key.to_bytes().to_vec())
}

/// 1024 bits modulo the order minus 1, plus 1: the bias is negligible
fn p521_key(material: &[u8; 32]) -> Result<Vec<u8>> {
    let wide = U1024::from_be_slice(&[hmac(material, b"0"), hmac(material, b"1")].concat());
    let order_minus_1 = NonZero::new(ORDER.wrapping_sub(&U1024::ONE)).unwrap();
    let secret = wide.rem(&order_minus_1).wrapping_add(&U1024::ONE).to_be_bytes();
    let key = p521::SecretKey::from_slice(&secret[128 - 66..]).map_err(|e| anyhow!("{e}"))?.public_key();
    Ok(key.to_bytes().to_vec())
}

/// 512 bits modulo the order minus 1, plus 1: the bias is negligible
fn secp256k1_secret_key(material: &[u8; 32]) -> Result<SecretKey> {
    let wide = U512::from_be_slice(&hmac(material, b"0"));
    let order_minus_1 = NonZero::new(SECP256K1_ORDER.wrapping_sub(&U512::ONE)).unwrap();
    let secret = wide.rem(&order_minus_1).wrapping_add(&U512::ONE).to_be_bytes();
    Ok(SecretKey::from_slice(&secret[64 - 32..])?)
}

/// The x-only public key
fn secp256k1_key(material: &[u8; 32]) -> Result<Vec<u8>> {
    let key = secp256k1_secret_key(material)?.x_only_public_key(&Secp256k1::signing_only()).0;
    Ok(key.serialize().to_vec())
}

/// The digits of a SeedQR: each word's place in the list, as four digits.
pub fn seed_qr(mnemonic: &Mnemonic) -> String {
    mnemonic.word_indices().map(|index| format!("{index:04}")).collect()
}
