# Hybrid signatures: the Delving Bitcoin design against HashCover

A hybrid spend needs a signature from each of two or three schemes, so that it stays safe
as long as any one of them holds. SHRINCSnet runs two proposals that do this in different
ways, and the prototype signs both. S, P, and X below are an address's SHRINCS, P-521, and
x-only secp256k1 keys, and m is the BIP 342 signature hash.

## The Delving design: hybrid keys

A hybrid is one typed key and one signature, checked by one `OP_CHECKSIG`.

| Leaf | Key | Signature | `key_version` |
|---|---|---|---|
| `0xc2` | `0x03 ‖ S ‖ P` (115 bytes) | `P521(m) ‖ SHRINCS(m ‖ p) ‖ hash type` | `0x03` |
| `0xc2` | `0x07 ‖ S ‖ P ‖ X` (147 bytes) | `BIP340(m) ‖ P521(m ‖ k) ‖ SHRINCS(m ‖ k ‖ p) ‖ hash type` | `0x07` |
| `0xc4` | `P ‖ X` (98 bytes) | `BIP340(m) ‖ P521(m ‖ k)` | `0x06` |

k and p are the secp256k1 and P-521 parts before them. The key goes strongest first and the
signature weakest first, and each part signs m and every part before it. The `key_version`
in m is the key's type byte in the PQC leaf, and `0x06` for the ECC leaf's hybrid.

## HashCover: hybrid scripts

HashCover defines only `OP_CHECKSHRINCS` against a bare SHRINCS key. A hybrid is a script:

    <X> OP_CHECKSIGVERIFY <S> OP_CHECKSHRINCS

The witness is `[SHRINCS signature, secp256k1 signature, script, control block]`: the
secp256k1 signature is on top of the stack, for the check that runs first. Each signature
signs m alone, with its own `key_version` (0 for secp256k1, `0x03` for SHRINCS). A broken
secp256k1 can't steal from it, since the SHRINCS signature covers the whole transaction, but
it could swap in another valid secp256k1 signature: that changes the witness but not the
txid. The Delving design's chaining rules that out.

## Traps

- **Push sizes.** The 115-byte and 147-byte keys need `OP_PUSHDATA1`; a direct push stops at
  75 bytes. The 98-byte ECC key does too.
- **Relay limits on witness items.** SHRINCSnet relays items of up to 197 bytes in an ECC
  spend, which is the largest ECC hybrid signature with its hash type byte. In a tapscript
  that contains `OP_CHECKSHRINCS`, it relays items of up to 5,778 bytes.
- **One psbt signature field for each key, keyed by the key exactly as the script pushes
  it,** then the leaf hash, as in SHRINCSnet's rust-miniscript (`psbt_sig_key`). A Delving
  hybrid has one field, keyed by its whole typed key. HashCover's hybrid has two, one keyed
  by X and one by S.
- **Signing one scheme at a time across all inputs works.** A part depends only on its own
  input's m and the parts before it, so the signer can make every input's secp256k1 part,
  then every P-521 part, then every SHRINCS part. That's what lets the SeedSigner show one
  check mark per scheme and one progress bar for all of SHRINCS's signatures.
- **Sizes are fixed.** Stateless SHRINCS signatures are always 5,777 bytes, P-521 ones 132,
  and secp256k1 ones 64. Every option's witness, and so the transaction's vsize and fee
  rate, is known exactly before signing.
