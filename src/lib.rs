//! `sigauth`: stateless Bitcoin Cash (BCH) address, key, transaction, and
//! signing primitives.
//!
//! The crate is a Rust port of the relevant parts of
//! [libauth](https://github.com/bitauth/libauth); each module's tests include
//! the test vectors from the matching libauth `*.spec.ts` file.
//!
//! | Module | Provides |
//! |---|---|
//! | [`cash_address`] | CashAddress encoding/decoding (including token-aware types), P2PKH locking bytecode conversion |
//! | [`keys`] | Private keys, WIF, BIP39 mnemonic seeds, BIP32 HD derivation |
//! | [`tx_builder`] | Transaction serialization, CompactUint, txids, dust thresholds, fees, P2PKH transaction building |
//! | [`sighash_forkid`] | BIP143 `SIGHASH_ALL \| SIGHASH_FORKID` (`0x41`) preimages and low-S DER ECDSA signing |
//!
//! Every function takes its network, keys, inputs, outputs, and fee rates as
//! arguments; nothing reads global state, the environment, the disk, or the
//! network. Elliptic curve and hash operations come from audited crates
//! (`secp256k1`, `bip32`, `bip39`, `sha2`, `ripemd`).
//!
//! # Scope
//!
//! `sigauth` covers plain-BCH P2PKH primitives only. CashTokens outputs and
//! spending CashTokens-bearing UTXOs, P2SH signing templates, and a script VM
//! are intentionally out of scope.
//!
//! # Example
//!
//! Derive a key, build a payment from a known UTXO, and sign it:
//!
//! ```
//! use sigauth::{
//!     FeeRates, Network, OutPoint, PublicKeyFormat, TxOutput, Utxo,
//!     build_p2pkh_transaction, cash_address_to_p2pkh_locking_bytecode,
//!     derive_from_mnemonic, sign_p2pkh_transaction, BCH_DERIVATION_PATH,
//! };
//!
//! let key = derive_from_mnemonic(
//!     "abandon abandon abandon abandon abandon abandon \
//!      abandon abandon abandon abandon abandon about",
//!     "",
//!     BCH_DERIVATION_PATH,
//! )?;
//! assert_eq!(
//!     key.cash_address(Network::Mainnet),
//!     "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6",
//! );
//!
//! let recipient = cash_address_to_p2pkh_locking_bytecode(
//!     "bitcoincash:qp8sfdhgjlq68hlzka9lcsxtcnvuvnd0xqxugfzzc5",
//! )?;
//! let utxo = Utxo {
//!     outpoint: OutPoint { txid: [0x11; 32], vout: 0 },
//!     value: 100_000,
//! };
//! let payment = TxOutput {
//!     value: 50_000,
//!     locking_bytecode: recipient.bytecode.to_vec(),
//! };
//!
//! let unsigned = build_p2pkh_transaction(
//!     &[utxo],
//!     &[payment],
//!     &key.p2pkh_locking_bytecode(), // change back to the same key
//!     PublicKeyFormat::Compressed,
//!     FeeRates::STANDARD,
//! )?;
//! let signed = sign_p2pkh_transaction(&unsigned, &key)?;
//!
//! assert_eq!(unsigned.fee, 226); // 1 input, 2 outputs at 1 sat/byte
//! assert!(signed.size() <= unsigned.estimated_size);
//! println!("{} {}", signed.txid_hex(), signed.encode_hex());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod cash_address;
pub mod keys;
pub mod sighash_forkid;
pub mod tx_builder;

pub use cash_address::{
    CashAddressError, CashAddressType, DecodedCashAddress, Network, P2pkhLockingBytecode,
    cash_address_to_p2pkh_locking_bytecode, decode_cash_address, encode_cash_address,
    encode_p2pkh_locking_bytecode, p2pkh_locking_bytecode_to_cash_address,
};
pub use keys::{
    BCH_DERIVATION_PATH, DecodedWif, KeyError, PrivateKey, WifNetwork, decode_wif,
    derive_from_mnemonic, derive_from_seed, derive_from_xprv, hash160, seed_from_mnemonic,
};
pub use secp256k1;
pub use sighash_forkid::{
    SIGHASH_ALL_FORKID, SighashCache, SighashError, p2pkh_unlocking_bytecode, sighash, sign_digest,
    sign_p2pkh_transaction, verify_signature,
};
pub use tx_builder::{
    FeeRates, OutPoint, PublicKeyFormat, Transaction, TxBuildError, TxInput, TxOutput,
    UnsignedTransaction, Utxo, build_p2pkh_transaction,
};
pub use zeroize::Zeroizing;
