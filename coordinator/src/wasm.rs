//! The coordinator for web/coordinator.js: one function that takes a request as JSON and
//! returns an answer as JSON. Plain WebAssembly, with no generated JavaScript.

use std::slice;

use anyhow::{Context, Result};
use bdk_wallet::bitcoin::hex::{DisplayHex, FromHex};
use bdk_wallet::bitcoin::{Network, Psbt};
use bip39::Mnemonic;
use serde_json::{json, Value};

use crate::{keys, Coordinator};

#[link(wasm_import_module = "page")]
extern "C" {
    /// Fills memory with random bytes.
    fn random(pointer: *mut u8, length: usize);
}

fn fill_random(buffer: &mut [u8]) -> core::result::Result<(), getrandom::Error> {
    unsafe { random(buffer.as_mut_ptr(), buffer.len()) };
    Ok(())
}
getrandom::register_custom_getrandom!(fill_random);

/// Memory for a request. `call` frees it.
#[no_mangle]
pub extern "C" fn allocate(length: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; length].into_boxed_slice()) as *mut u8
}

/// Answers the request at `pointer`. The answer is its length (4 bytes, little-endian)
/// and then its text, and stays valid until `release`.
///
/// # Safety
/// `pointer` and `length` must come from one call to `allocate`.
#[no_mangle]
pub unsafe extern "C" fn call(pointer: *mut u8, length: usize) -> *mut u8 {
    let request = Box::from_raw(slice::from_raw_parts_mut(pointer, length));
    let answer = match answer(&request) {
        Ok(result) => json!({ "result": result }),
        Err(error) => json!({ "error": error.to_string() }),
    }
    .to_string();
    let mut bytes = (answer.len() as u32).to_le_bytes().to_vec();
    bytes.extend_from_slice(answer.as_bytes());
    Box::into_raw(bytes.into_boxed_slice()) as *mut u8
}

/// # Safety
/// `pointer` must come from `call`, once.
#[no_mangle]
pub unsafe extern "C" fn release(pointer: *mut u8) {
    let length = u32::from_le_bytes(slice::from_raw_parts(pointer, 4).try_into().unwrap());
    drop(Box::from_raw(slice::from_raw_parts_mut(pointer, 4 + length as usize)));
}

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    request[name].as_str().with_context(|| format!("{name} is missing"))
}

fn number(request: &Value, name: &str) -> Result<u64> {
    request[name].as_u64().with_context(|| format!("{name} is not a whole number"))
}

fn decimal(request: &Value, name: &str) -> Result<f64> {
    request[name].as_f64().with_context(|| format!("{name} is not a number"))
}

fn psbt(request: &Value, name: &str) -> Result<Psbt> {
    let bytes = Vec::<u8>::from_hex(text(request, name)?)?;
    Psbt::deserialize(&bytes).context("That transaction can't be read.")
}

fn key(mnemonic: Mnemonic, change_addresses: usize) -> Result<Value> {
    Ok(json!({
        "words": mnemonic.to_string(),
        "seed_qr": keys::seed_qr(&mnemonic),
        "wallet": keys::export(&mnemonic, change_addresses)?,
    }))
}

fn answer(request: &[u8]) -> Result<Value> {
    let request: Value = serde_json::from_slice(request)?;
    match text(&request, "action")? {
        "new_key" => {
            let mut entropy = [0u8; 16];
            fill_random(&mut entropy).map_err(|e| anyhow::anyhow!("{e}"))?;
            return key(Mnemonic::from_entropy(&entropy)?, keys::TEST_KEY_CHANGE_ADDRESSES);
        }
        "read_key" => {
            let count = request["change_addresses"].as_u64().map(|count| count as usize);
            let count = count.unwrap_or(keys::TEST_KEY_CHANGE_ADDRESSES);
            return key(text(&request, "words")?.parse()?, count);
        }
        _ => {}
    }
    let network: Network = text(&request, "network")?.parse()?;
    let transactions: Vec<String> = match &request["transactions"] {
        Value::Null => Vec::new(),
        list => serde_json::from_value(list.clone())?,
    };
    let mut coordinator = Coordinator::new(text(&request, "wallet")?, network, &transactions)?;

    Ok(match text(&request, "action")? {
        "addresses" => json!(coordinator.addresses()),
        "status" => coordinator.status(),
        "create" => {
            let (psbt, mut summary) = coordinator.create(
                text(&request, "address")?,
                number(&request, "sats")?,
                decimal(&request, "fee_rate")?,
                text(&request, "signature")?.parse()?,
                request["message"].as_str(),
                request["inputs"].as_u64().map(|count| count as usize),
            )?;
            summary["psbt"] = json!(psbt.serialize().to_lower_hex_string());
            summary
        }
        "split" => {
            let (psbt, mut summary) = coordinator.split(
                number(&request, "count")? as usize,
                decimal(&request, "fee_rate")?,
                text(&request, "signature")?.parse()?,
            )?;
            summary["psbt"] = json!(psbt.serialize().to_lower_hex_string());
            summary
        }
        "sign_with_test_key" => {
            let mnemonic: Mnemonic = text(&request, "words")?.parse()?;
            let signed = coordinator.sign_with_test_key(&psbt(&request, "unsigned")?, &mnemonic)?;
            json!({ "psbt": signed.serialize().to_lower_hex_string() })
        }
        "finalize" => {
            let (hex, mut summary) =
                coordinator.finalize(psbt(&request, "unsigned")?, psbt(&request, "signed")?)?;
            summary["hex"] = json!(hex);
            summary
        }
        action => anyhow::bail!("{action} is unknown"),
    })
}
