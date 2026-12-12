# Signing for HashCover beside the Delving Bitcoin design

SHRINCSnet runs two proposals for SHRINCS signatures on one chain. The Delving Bitcoin design
puts typed SHRINCS keys in P2MR leaves of version `0xc2`. HashCover (bip-checkshrincs) adds
`OP_CHECKSHRINCS` (`0xd2`) to BIP 342 tapscript, which runs in leaves of version `0xc0`, in
Taproot and in P2MR. One SHRINCS key can serve both, but almost every detail of the signature
differs, and a mistake in any one of them gives a signature that the node refuses.

## What differs

| | Delving design, leaf `0xc2` | HashCover, leaf `0xc0` |
|---|---|---|
| Key in the script | 49 bytes: the type `0x01`, then the 48-byte key | the bare 48-byte key |
| `key_version` in the BIP 342 signature hash | the key's type, `0x01` | `0x03` |
| SHRINCS context | empty | `"bitcoin/tapscript"` |
| Hash type byte | always there; `SIGHASH_DEFAULT` (`0x00`) is not allowed | optional, as in BIP 342: none means `SIGHASH_DEFAULT` |
| A tree of one leaf | anyone can spend it | the leaf runs |

The signature hash is otherwise the same BIP 342 hash, with the leaf's own tapleaf hash. The
leaf hash, the `key_version`, and the context each keep a signature for one leaf from verifying
for the other, which `tests/test_transaction.py` checks.

`tests/data/hashcover_script_vectors.json` has three of the node's HashCover vectors: a
stateless SHRINCS spend of a P2MR `0xc0` leaf, a secp256k1 spend of one, and the
`<X> OP_CHECKSIGVERIFY <S> OP_CHECKSHRINCS` hybrid in Taproot. A signature hash that verifies
the first is right in every detail above. HashCover's hybrids are in
[hybrid-signatures.md](hybrid-signatures.md).

## Traps

- **SHRINCSnet's BDK fork has a constant named `TAPSCRIPT_CONTEXT`, and it is empty.** It is the
  context of the `0xc2` leaf version. HashCover's context is `"bitcoin/tapscript"`.
- **Its descriptors know only leaf versions `0xc2` and `0xc4`.** A tree with a `0xc0` leaf has an
  output script that no `mr()` descriptor gives, so a BDK wallet can't find the coins. Its
  `verify_p2mr_input` still checks spends of `0xc2` and `0xc4` leaves in such a tree: it checks
  the leaf against the output through the control block, whatever the other leaves are.
- **BDK's satisfaction weight for a coin it is handed is the witness's serialized size minus
  one byte.** Coin selection adds it to the weight of an input with an empty witness, which
  already counts the one byte that says the witness has no items.
- **Bitcoin Core relays tapscript witness items of up to 80 bytes.** A SHRINCS signature relays
  on SHRINCSnet only because of a policy of SHRINCSnet's own: items up to 5,778 bytes in a
  tapscript that contains `OP_CHECKSHRINCS*`. HashCover's draft keeps the 80-byte limit.
- **Regtest needs `-testactivationheight=hashcover@1`** as well as `p2mr@1`. A node on SHRINCSnet
  turns HashCover on at block 1850 by itself.
