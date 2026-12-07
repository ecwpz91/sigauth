# sigauth

Stateless Bitcoin Cash (BCH) primitives for building and signing P2PKH
transactions in Rust, ported from [libauth](https://github.com/bitauth/libauth).

- **CashAddress:** encode and decode for mainnet (`bitcoincash:`), testnet
  (`bchtest:`) and regtest (`bchreg:`), including token-aware (`z…`) types and
  non-standard prefixes. Also converts between addresses and P2PKH locking
  bytecode.
- **Keys:** WIF encode and decode, BIP39 mnemonic to seed, and BIP32 HD
  derivation from a seed, mnemonic or `xprv` along any path. The BCH BIP44
  path `m/44'/145'/0'/0/0` is provided as `BCH_DERIVATION_PATH`. Secrets are
  zeroized when dropped and redacted in `Debug` output.
- **Transactions:** serialization, CompactUint (varint) encoding, txids,
  dust thresholds, fee estimation, and a P2PKH builder. You pass in the UTXOs,
  payments, change script and fee rates; the builder adds change only when it
  would not be dust.
- **Signing:** the BIP143 `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`) signing
  serialization, and RFC 6979 low-S DER ECDSA signatures over secp256k1.
  Each signature is checked before it is returned.

All inputs are explicit: the crate reads no environment variables, files,
network connections or global state. The elliptic curve and hash math comes
from audited crates (`secp256k1`, `bip32`, `bip39`, `sha2`, `ripemd`).

## Example

```rust
use sigauth::{
    FeeRates, Network, OutPoint, PublicKeyFormat, TxOutput, Utxo,
    build_p2pkh_transaction, cash_address_to_p2pkh_locking_bytecode,
    derive_from_mnemonic, sign_p2pkh_transaction, BCH_DERIVATION_PATH,
};

let key = derive_from_mnemonic("<12 or 24 words>", "", BCH_DERIVATION_PATH)?;
println!("pay to {}", key.cash_address(Network::Mainnet));

let recipient = cash_address_to_p2pkh_locking_bytecode("bitcoincash:qp8s…")?;
let unsigned = build_p2pkh_transaction(
    &[Utxo { outpoint: OutPoint { txid, vout: 0 }, value: 100_000 }],
    &[TxOutput { value: 50_000, locking_bytecode: recipient.bytecode.to_vec() }],
    &key.p2pkh_locking_bytecode(), // change
    PublicKeyFormat::Compressed,
    FeeRates::STANDARD,            // 1 sat/byte, 546-sat P2PKH dust limit
)?;
let signed = sign_p2pkh_transaction(&unsigned, &key)?;
let raw_hex = signed.encode_hex(); // ready to broadcast
```

The crate-level docs (`cargo doc --open`) have a complete, runnable version
of this example.

To sign other script types, use `SighashCache` (or `sighash`) to get the
digest for each input, then `sign_digest`.

## Scope

`sigauth` does not fetch UTXOs, broadcast transactions or store keys; the
caller does all of that. It also does not support CashTokens outputs, P2SH
signing templates, or a script VM.

## Testing

```sh
cargo test -p sigauth
```

The tests run offline. They include libauth's test vectors for CashAddress
(including the `cashaddr.json` suite), WIF, BIP32, BIP39, transaction
encoding and txids, dust and fee rules, and a byte-for-byte match with a
signature libauth produced.

Building needs a C compiler, because `secp256k1` compiles libsecp256k1.
The minimum supported Rust version is 1.85.

## Credits

`sigauth` is a Rust port of parts of
[libauth](https://github.com/bitauth/libauth) by Jason Dreyzehner, used under
the MIT license. The module docs name the libauth source files each module
was ported from.

The test vectors come from libauth's test suite. That suite in turn draws on
the CashAddr specification, the BIP32 and BIP39 specifications, and Trezor's
[python-mnemonic](https://github.com/trezor/python-mnemonic) BIP39 vectors.

## License

[MIT](LICENSE). The license file also includes libauth's copyright and
license notice, which covers the ported portions.
