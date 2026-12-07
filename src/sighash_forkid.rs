//! BCH signing serialization (BIP143 with `SIGHASH_FORKID`) for
//! `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`), and low-S DER ECDSA signing of
//! P2PKH inputs.
//!
//! Ported from [libauth](https://github.com/bitauth/libauth):
//! - `src/lib/vm/instruction-sets/common/signing-serialization.ts`
//!   (`encodeSigningSerializationBCH`, `hashPrevouts`, `hashSequence`,
//!   `hashOutputs`)
//! - `src/lib/compiler/compiler-bch/compiler-bch.ts`
//!   (`compilerOperationHelperComputeSignatureBCH`: sign `hash256` of the
//!   serialization, append the type byte)
//!
//! The preimage for input `i` is:
//!
//! | field          | size | content                                         |
//! |----------------|------|-------------------------------------------------|
//! | nVersion       | 4    | transaction version, LE                         |
//! | hashPrevouts   | 32   | `sha256d` of every input's outpoint             |
//! | hashSequence   | 32   | `sha256d` of every input's sequence number      |
//! | outpoint       | 36   | input `i`'s txid (internal order) and index     |
//! | scriptCode     | var  | CompactUint length, then the covered bytecode   |
//! | value          | 8    | value of the output being spent, LE             |
//! | nSequence      | 4    | input `i`'s sequence number, LE                 |
//! | hashOutputs    | 32   | `sha256d` of every serialized output            |
//! | nLocktime      | 4    | transaction locktime, LE                        |
//! | sighash type   | 4    | `0x41` then the 3-byte fork id `0`: `41000000`  |
//!
//! With `SIGHASH_ALL` and no `ANYONECANPAY`/`UTXOS` flags, libauth's
//! `hashUtxos` is empty, and the three hashes are the same for every input, so
//! [`SighashCache`] computes them once per transaction.
//!
//! **CashTokens are not supported:** BCH consensus (CHIP-2022-02) requires
//! serializing `outputTokenPrefix` immediately before `scriptCode` whenever the
//! spent UTXO carries CashTokens, even without `SIGHASH_UTXOS`. This module
//! omits `outputTokenPrefix` and must only be used to spend plain (non-token)
//! UTXOs.
//!
//! Signatures use libsecp256k1's default RFC6979 nonces (no extra entropy, no
//! low-R grinding), exactly as libauth's `signMessageHashDER`, so they are
//! deterministic and byte-identical to libauth's. libsecp256k1 always produces
//! low-S signatures; they are normalized again defensively and verified
//! before use.

use std::fmt;

use secp256k1::{Message, ecdsa};

use crate::keys::PrivateKey;
use crate::tx_builder::{Transaction, UnsignedTransaction, encode_compact_uint, sha256d};

/// Sign all outputs.
pub const SIGHASH_ALL: u8 = 0x01;
/// BCH replay protection flag; required on BCH.
pub const SIGHASH_FORKID: u8 = 0x40;
/// `SIGHASH_ALL | SIGHASH_FORKID`: the only type this module produces.
pub const SIGHASH_ALL_FORKID: u8 = SIGHASH_ALL | SIGHASH_FORKID;
/// BCH's fork id, placed in the upper 24 bits of the 4-byte sighash type.
const FORK_ID: [u8; 3] = [0, 0, 0];
/// Maximum byte length of a DER ECDSA signature plus its 1-byte sighash type
/// (72 bytes max for DER + 1 sighash byte; low-S signatures are at most 72
/// bytes including the sighash byte). Strictly below `0x4c` (`OP_PUSHDATA1`).
const MAX_P2PKH_SIGNATURE_LENGTH: usize = 73;

/// Errors from signing serialization and signing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SighashError {
    /// The input index is not in the transaction.
    InputIndexOutOfRange {
        /// The requested index.
        index: usize,
        /// Number of inputs.
        inputs: usize,
    },
    /// The number of input values does not match the number of inputs.
    InputValueCountMismatch {
        /// Number of inputs.
        inputs: usize,
        /// Number of values.
        values: usize,
    },
    /// A signature passed to [`p2pkh_unlocking_bytecode`] is empty or longer
    /// than 73 bytes.
    InvalidSignatureLength(usize),
    /// A serialized public key passed to [`p2pkh_unlocking_bytecode`] is
    /// neither 33 (compressed) nor 65 (uncompressed) bytes.
    InvalidPublicKeyLength(usize),
    /// A freshly produced signature did not verify (should never happen).
    SignatureVerificationFailed {
        /// Input index.
        index: usize,
    },
    /// The signed transaction is larger than
    /// [`UnsignedTransaction::estimated_size`], the size its fee was computed
    /// for. For an unmodified
    /// [`build_p2pkh_transaction`](crate::tx_builder::build_p2pkh_transaction)
    /// result this means it would pay less than the requested fee rate; it
    /// happens if the transaction was built for a compressed key but signed
    /// with an uncompressed one.
    SignedSizeExceedsEstimate {
        /// Signed size.
        size: usize,
        /// Size the fee was computed for.
        estimate: usize,
    },
}

impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use SighashError::*;
        match self {
            InputIndexOutOfRange { index, inputs } => {
                write!(f, "Input index {index} is out of range ({inputs} inputs).")
            }
            InputValueCountMismatch { inputs, values } => write!(
                f,
                "Expected one value per input: {inputs} inputs, {values} values."
            ),
            InvalidSignatureLength(len) => write!(
                f,
                "Invalid P2PKH signature length: {len} bytes (expected 1..={MAX_P2PKH_SIGNATURE_LENGTH})."
            ),
            InvalidPublicKeyLength(len) => write!(
                f,
                "Invalid P2PKH public key length: {len} bytes (expected 33 or 65)."
            ),
            SignatureVerificationFailed { index } => {
                write!(f, "The signature for input {index} failed verification.")
            }
            SignedSizeExceedsEstimate { size, estimate } => write!(
                f,
                "The signed transaction is {size} bytes, more than the {estimate} bytes its fee covers."
            ),
        }
    }
}

impl std::error::Error for SighashError {}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, SighashError>;

/// The per-transaction hashes for `SIGHASH_ALL | SIGHASH_FORKID`, computed
/// once and reused for every input.
///
/// Only plain (non-CashTokens) UTXOs and outputs are supported.
#[derive(Clone, Debug)]
pub struct SighashCache<'a> {
    tx: &'a Transaction,
    hash_prevouts: [u8; 32],
    hash_sequence: [u8; 32],
    hash_outputs: [u8; 32],
}

impl<'a> SighashCache<'a> {
    /// Compute `hashPrevouts`, `hashSequence` and `hashOutputs` for `tx`.
    pub fn new(tx: &'a Transaction) -> Self {
        let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
        let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
        for input in &tx.inputs {
            prevouts.extend(input.outpoint.txid.iter().rev());
            prevouts.extend_from_slice(&input.outpoint.vout.to_le_bytes());
            sequences.extend_from_slice(&input.sequence.to_le_bytes());
        }
        let outputs: Vec<u8> = tx.outputs.iter().flat_map(|o| o.encode()).collect();
        Self {
            tx,
            hash_prevouts: sha256d(&prevouts),
            hash_sequence: sha256d(&sequences),
            hash_outputs: sha256d(&outputs),
        }
    }

    /// `sha256d` of every input's outpoint.
    pub fn hash_prevouts(&self) -> &[u8; 32] {
        &self.hash_prevouts
    }

    /// `sha256d` of every input's sequence number.
    pub fn hash_sequence(&self) -> &[u8; 32] {
        &self.hash_sequence
    }

    /// `sha256d` of every serialized output.
    pub fn hash_outputs(&self) -> &[u8; 32] {
        &self.hash_outputs
    }

    /// The signing serialization (preimage) for `input_index`, covering
    /// `script_code` and the spent output's `value`.
    ///
    /// For P2PKH, `script_code` is the 25-byte locking bytecode being spent;
    /// for P2SH, the redeem script (after the last executed
    /// `OP_CODESEPARATOR`, if any).
    ///
    /// **CashTokens-bearing UTXOs are not supported:** this serialization
    /// omits `outputTokenPrefix` before `scriptCode`, so it is valid only for
    /// plain (non-token) UTXOs.
    pub fn preimage(&self, input_index: usize, script_code: &[u8], value: u64) -> Result<Vec<u8>> {
        let tx = self.tx;
        let input = tx
            .inputs
            .get(input_index)
            .ok_or(SighashError::InputIndexOutOfRange {
                index: input_index,
                inputs: tx.inputs.len(),
            })?;
        let mut out =
            Vec::with_capacity(4 + 32 + 32 + 36 + 9 + script_code.len() + 8 + 4 + 32 + 4 + 4);
        out.extend_from_slice(&tx.version.to_le_bytes());
        out.extend_from_slice(&self.hash_prevouts);
        out.extend_from_slice(&self.hash_sequence);
        out.extend(input.outpoint.txid.iter().rev());
        out.extend_from_slice(&input.outpoint.vout.to_le_bytes());
        encode_compact_uint(script_code.len() as u64, &mut out);
        out.extend_from_slice(script_code);
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&input.sequence.to_le_bytes());
        out.extend_from_slice(&self.hash_outputs);
        out.extend_from_slice(&tx.locktime.to_le_bytes());
        out.push(SIGHASH_ALL_FORKID);
        out.extend_from_slice(&FORK_ID);
        Ok(out)
    }

    /// The digest signed for `input_index`: `sha256d(preimage)`.
    pub fn digest(&self, input_index: usize, script_code: &[u8], value: u64) -> Result<[u8; 32]> {
        Ok(sha256d(&self.preimage(input_index, script_code, value)?))
    }
}

/// The signing serialization for one input (see [`SighashCache::preimage`]).
pub fn signing_serialization(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    value: u64,
) -> Result<Vec<u8>> {
    SighashCache::new(tx).preimage(input_index, script_code, value)
}

/// The sighash digest for one input (see [`SighashCache::digest`]).
pub fn sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    value: u64,
) -> Result<[u8; 32]> {
    SighashCache::new(tx).digest(input_index, script_code, value)
}

/// Sign `digest` with RFC6979 ECDSA and return the low-S DER signature
/// followed by the `0x41` sighash type byte, as pushed in unlocking bytecode.
pub fn sign_digest(digest: &[u8; 32], key: &PrivateKey) -> Vec<u8> {
    let mut signature = ecdsa::sign(Message::from_digest(*digest), key.secret_key());
    signature.normalize_s();
    let der = signature.serialize_der();
    let mut out = Vec::with_capacity(der.len() + 1);
    out.extend_from_slice(&der);
    out.push(SIGHASH_ALL_FORKID);
    out
}

/// Whether `signature` (DER plus sighash byte) is a valid `0x41` signature
/// of `digest` by `public_key`. Only low-S signatures are accepted.
pub fn verify_signature(
    signature: &[u8],
    digest: &[u8; 32],
    public_key: &secp256k1::PublicKey,
) -> bool {
    let Some((&SIGHASH_ALL_FORKID, der)) = signature.split_last() else {
        return false;
    };
    let Ok(sig) = ecdsa::Signature::from_der(der) else {
        return false;
    };
    let mut normalized = sig;
    normalized.normalize_s();
    normalized == sig && ecdsa::verify(&sig, Message::from_digest(*digest), public_key).is_ok()
}

/// P2PKH unlocking bytecode: `<signature> <public key>`.
///
/// Validates that `signature` is 1..=73 bytes (strictly below `0x4c`) and
/// `public_key` is 33 (compressed) or 65 (uncompressed) bytes so both are
/// minimally encoded as single-byte data pushes.
pub fn p2pkh_unlocking_bytecode(signature: &[u8], public_key: &[u8]) -> Result<Vec<u8>> {
    if signature.is_empty() || signature.len() > MAX_P2PKH_SIGNATURE_LENGTH {
        return Err(SighashError::InvalidSignatureLength(signature.len()));
    }
    if !matches!(public_key.len(), 33 | 65) {
        return Err(SighashError::InvalidPublicKeyLength(public_key.len()));
    }
    let mut out = Vec::with_capacity(2 + signature.len() + public_key.len());
    out.push(signature.len() as u8);
    out.extend_from_slice(signature);
    out.push(public_key.len() as u8);
    out.extend_from_slice(public_key);
    Ok(out)
}

/// Sign every input of `unsigned` (all plain-BCH P2PKH outputs of `key`,
/// without CashTokens) and return the signed transaction.
///
/// Each signature is verified against `key`'s public key and the input's
/// digest before it is used, and the signed size must not exceed
/// [`UnsignedTransaction::estimated_size`]
/// ([`SighashError::SignedSizeExceedsEstimate`] otherwise).
///
/// If `unsigned` is exactly what
/// [`build_p2pkh_transaction`](crate::tx_builder::build_p2pkh_transaction)
/// returned, that size check guarantees the signed transaction pays at least
/// the fee rate the builder was given. The signer does not know that rate and
/// does not recompute the fee from the input values and outputs, and the
/// fields of [`UnsignedTransaction`] are public: after any change to the
/// outputs, input values, `fee` or `estimated_size`, the guarantee no longer
/// holds.
///
/// Each input's scriptCode is derived from `key`; the signer never sees the
/// spent outputs' locking bytecode. If `key` does not own a spent output,
/// signing still succeeds, but the transaction is invalid on chain.
pub fn sign_p2pkh_transaction(
    unsigned: &UnsignedTransaction,
    key: &PrivateKey,
) -> Result<Transaction> {
    let tx = &unsigned.transaction;
    if unsigned.input_values.len() != tx.inputs.len() {
        return Err(SighashError::InputValueCountMismatch {
            inputs: tx.inputs.len(),
            values: unsigned.input_values.len(),
        });
    }
    let script_code = key.p2pkh_locking_bytecode();
    let public_key = key.public_key();
    let public_key_bytes = key.public_key_bytes();
    let cache = SighashCache::new(tx);

    let mut signed = tx.clone();
    for (index, (input, &value)) in signed
        .inputs
        .iter_mut()
        .zip(&unsigned.input_values)
        .enumerate()
    {
        let digest = cache.digest(index, &script_code, value)?;
        let signature = sign_digest(&digest, key);
        if !verify_signature(&signature, &digest, &public_key) {
            return Err(SighashError::SignatureVerificationFailed { index });
        }
        input.unlocking_bytecode = p2pkh_unlocking_bytecode(&signature, &public_key_bytes)?;
    }

    let size = signed.size();
    if size > unsigned.estimated_size {
        return Err(SighashError::SignedSizeExceedsEstimate {
            size,
            estimate: unsigned.estimated_size,
        });
    }
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cash_address::{Network, encode_p2pkh_locking_bytecode};
    use crate::keys::{self, PrivateKey};
    use crate::tx_builder::{
        FeeRates, OutPoint, PublicKeyFormat, STANDARD_FEE_RATE_SATS_PER_BYTE, TxInput, TxOutput,
        Utxo, build_p2pkh_transaction,
    };

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd-length hex: {s}");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn key(hex_key: &str) -> PrivateKey {
        let bytes: [u8; 32] = hex(hex_key).try_into().unwrap();
        PrivateKey::from_bytes(&bytes, true).unwrap()
    }

    /// libauth `privateKeyM0` (compiler-bch.e2e.spec.helper.ts).
    const PRIVATE_KEY_M0: &str = "f85d4bd8a03ca106c9deb47b791803dac7f0333809e3f1dd04d182e0aba6e553";

    /// libauth `createCompilationContextCommonTesting()`: version 0, one input
    /// spending outpoint 0x01..01:0 with sequence 0, one output of
    /// 0xffffffffffffffff satoshis with empty locking bytecode, locktime 0.
    /// The spent output's value is also 0xffffffffffffffff.
    fn libauth_testing_context() -> (Transaction, u64) {
        let tx = Transaction {
            version: 0,
            inputs: vec![TxInput {
                outpoint: OutPoint {
                    txid: [1; 32],
                    vout: 0,
                },
                unlocking_bytecode: vec![],
                sequence: 0,
            }],
            outputs: vec![TxOutput {
                value: u64::MAX,
                locking_bytecode: vec![],
            }],
            locktime: 0,
        };
        (tx, u64::MAX)
    }

    /// compiler-bch.e2e.signing-serialization-algorithms.spec.ts:
    /// "[BCH compiler] signing serialization algorithms - ECDSA all_outputs",
    /// `<a.ecdsa_signature.all_outputs> <a.public_key>` unlocking
    /// `OP_DUP OP_HASH160 <$(<a.public_key> OP_HASH160)> OP_EQUALVERIFY OP_CHECKSIG`.
    const LIBAUTH_ECDSA_ALL_OUTPUTS_UNLOCK: &str = "483045022100f129fea5cb875fe5f35e3b2cf919aaf2211340cb49de5253db1d0726cf5f3b7c0220747c59400a81473510883199f59a3f957adf0418dff9d1549ed985bf0b66c4af41210376ea9e36a75d2ecf9c93a0be76885e36f822529db22acfdc761c9b5b4544f5c5";

    #[test]
    fn reproduces_libauth_ecdsa_all_outputs_signature() {
        let a = key(PRIVATE_KEY_M0);
        assert_eq!(
            to_hex(&a.public_key_bytes()),
            "0376ea9e36a75d2ecf9c93a0be76885e36f822529db22acfdc761c9b5b4544f5c5"
        );
        // The covered bytecode is the compiled `lock` script.
        let script_code = a.p2pkh_locking_bytecode();
        assert_eq!(
            to_hex(&script_code),
            "76a91415d16c84669ab46059313bf0747e781f1d13936d88ac"
        );

        let (tx, value) = libauth_testing_context();
        let digest = sighash(&tx, 0, &script_code, value).unwrap();
        let signature = sign_digest(&digest, &a);
        let unlocking = p2pkh_unlocking_bytecode(&signature, &a.public_key_bytes()).unwrap();
        assert_eq!(to_hex(&unlocking), LIBAUTH_ECDSA_ALL_OUTPUTS_UNLOCK);

        // The same, through sign_p2pkh_transaction, as a full signed tx.
        let unsigned = UnsignedTransaction {
            transaction: tx.clone(),
            input_values: vec![value],
            fee: 0,
            change_index: None,
            estimated_size: usize::MAX,
        };
        let signed = sign_p2pkh_transaction(&unsigned, &a).unwrap();
        let expected_tx = [
            "00000000",                       // version 0
            "01",                             // 1 input
            &"01".repeat(32),                 // outpoint txid
            "00000000",                       // outpoint index
            "6b",                             // 107-byte unlocking bytecode
            LIBAUTH_ECDSA_ALL_OUTPUTS_UNLOCK, //
            "00000000",                       // sequence 0
            "01",                             // 1 output
            "ffffffffffffffff",               // value
            "00",                             // empty locking bytecode
            "00000000",                       // locktime
        ]
        .concat();
        assert_eq!(signed.encode_hex(), expected_tx);
    }

    #[test]
    fn preimage_layout() {
        let a = key(PRIVATE_KEY_M0);
        let script_code = a.p2pkh_locking_bytecode();
        let (tx, value) = libauth_testing_context();
        let cache = SighashCache::new(&tx);

        assert_eq!(
            cache.hash_prevouts(),
            &sha256d(&hex(&format!("{}00000000", "01".repeat(32))))
        );
        assert_eq!(cache.hash_sequence(), &sha256d(&hex("00000000")));
        assert_eq!(cache.hash_outputs(), &sha256d(&hex("ffffffffffffffff00")));

        let expected = [
            "00000000".to_owned(),                  // nVersion
            to_hex(cache.hash_prevouts()),          // hashPrevouts
            to_hex(cache.hash_sequence()),          // hashSequence
            format!("{}00000000", "01".repeat(32)), // outpoint
            format!("19{}", to_hex(&script_code)),  // scriptCode
            "ffffffffffffffff".to_owned(),          // value
            "00000000".to_owned(),                  // nSequence
            to_hex(cache.hash_outputs()),           // hashOutputs
            "00000000".to_owned(),                  // nLocktime
            "41000000".to_owned(),                  // sighash type
        ]
        .concat();
        assert_eq!(
            to_hex(&cache.preimage(0, &script_code, value).unwrap()),
            expected
        );
        assert_eq!(cache.preimage(0, &script_code, value).unwrap().len(), 182);
    }

    /// transaction-e2e.2-of-3.spec.ts: a libauth-signed transaction (txid
    /// c903aba4...) spending a P2SH20 2-of-3 multisig UTXO of 10,000 satoshis
    /// with two `ecdsa_signature.all_outputs` signatures (keys 1 and 3).
    #[test]
    fn verifies_libauth_signed_2_of_3_transaction() {
        let sig_key1 = "304402205e7d56c4e7854f9c672977d6606dd2f0af5494b8e61108e2a92fc920bf8049fc022065262675b0e1a3850d88bd3c56e0eb5fb463d9cdbe49f2f625da5c0f82c7653041";
        let sig_key3 = "304402200d167d5ed77fa169346d295f6fb742e80ae391f0ae086d42b99152bdb23edf4102202c8b85c2583b07b66485b88cacdd14f680bd3aa3f3f12e9f63bc02b4d1cc6d1541";
        let key1 = "0349c17cce8a460f013fdcd286f90f7b0330101d0f3ab4ced44a5a3db764e46588";
        let key2 = "02a438b1662aec9c35f85794600e1d2d3683a43cbb66307cf825fc4486b8469545";
        let key3 = "03d9fffac162e9e15aecbe4f937b951815ccb4f940c850fff9ee52fa70805ae7de";
        let redeem_script = format!("5221{key1}21{key2}21{key3}53ae");

        let unlocking = format!("0047{sig_key1}47{sig_key3}4c69{redeem_script}");
        let tx = Transaction {
            version: 2,
            inputs: vec![TxInput {
                outpoint: OutPoint {
                    txid: hex("3423be78a1976b4ae3516cda594577df004663ff24f1beb9d5bb63056b1b0a60")
                        .try_into()
                        .unwrap(),
                    vout: 1,
                },
                unlocking_bytecode: hex(&unlocking),
                sequence: 0,
            }],
            outputs: vec![TxOutput {
                value: 0,
                locking_bytecode: hex("6a0b68656c6c6f20776f726c64"),
            }],
            locktime: 0,
        };
        // The assembled transaction is byte-identical to libauth's.
        assert_eq!(
            tx.encode_hex(),
            "0200000001600a1b6b0563bbd5b9bef124ff634600df774559da6c51e34a6b97a178be233401000000fc0047304402205e7d56c4e7854f9c672977d6606dd2f0af5494b8e61108e2a92fc920bf8049fc022065262675b0e1a3850d88bd3c56e0eb5fb463d9cdbe49f2f625da5c0f82c765304147304402200d167d5ed77fa169346d295f6fb742e80ae391f0ae086d42b99152bdb23edf4102202c8b85c2583b07b66485b88cacdd14f680bd3aa3f3f12e9f63bc02b4d1cc6d15414c6952210349c17cce8a460f013fdcd286f90f7b0330101d0f3ab4ced44a5a3db764e465882102a438b1662aec9c35f85794600e1d2d3683a43cbb66307cf825fc4486b84695452103d9fffac162e9e15aecbe4f937b951815ccb4f940c850fff9ee52fa70805ae7de53ae000000000100000000000000000d6a0b68656c6c6f20776f726c6400000000"
        );
        assert_eq!(
            tx.txid_hex(),
            "c903aba46b4069e485b51292fd68eefdc95110fb95461b118c650fb454c34a9c"
        );

        // P2SH: the covered bytecode is the redeem script. The unlocking
        // bytecode is not part of the preimage, so the signed transaction
        // itself can be used.
        let digest = sighash(&tx, 0, &hex(&redeem_script), 10_000).unwrap();
        let pk = |h: &str| secp256k1::PublicKey::from_slice(&hex(h)).unwrap();
        assert!(verify_signature(&hex(sig_key1), &digest, &pk(key1)));
        assert!(verify_signature(&hex(sig_key3), &digest, &pk(key3)));
        assert!(!verify_signature(&hex(sig_key1), &digest, &pk(key2)));

        // The digest commits to the spent value and the script code.
        let wrong_value = sighash(&tx, 0, &hex(&redeem_script), 10_001).unwrap();
        assert!(!verify_signature(&hex(sig_key1), &wrong_value, &pk(key1)));
        let wrong_script = sighash(&tx, 0, &hex("51"), 10_000).unwrap();
        assert!(!verify_signature(&hex(sig_key1), &wrong_script, &pk(key1)));
    }

    #[test]
    fn verify_signature_rejects_bad_encodings() {
        let a = key(PRIVATE_KEY_M0);
        let digest = [7u8; 32];
        let sig = sign_digest(&digest, &a);
        assert!(verify_signature(&sig, &digest, &a.public_key()));

        // Wrong sighash byte, no sighash byte, empty.
        let mut wrong_type = sig.clone();
        *wrong_type.last_mut().unwrap() = SIGHASH_ALL;
        assert!(!verify_signature(&wrong_type, &digest, &a.public_key()));
        assert!(!verify_signature(
            &sig[..sig.len() - 1],
            &digest,
            &a.public_key()
        ));
        assert!(!verify_signature(&[], &digest, &a.public_key()));

        // High-S form of a valid signature is rejected.
        let der = &sig[..sig.len() - 1];
        let compact = ecdsa::Signature::from_der(der).unwrap().serialize_compact();
        let high_s = negate_s(&compact);
        let mut high = ecdsa::Signature::from_compact(&high_s)
            .unwrap()
            .serialize_der()
            .to_vec();
        high.push(SIGHASH_ALL_FORKID);
        assert!(!verify_signature(&high, &digest, &a.public_key()));
    }

    /// secp256k1 group order n, big-endian.
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    /// Replace s with n - s in a compact (r || s) signature.
    fn negate_s(compact: &[u8; 64]) -> [u8; 64] {
        let mut out = *compact;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(ORDER[i]) - i16::from(compact[32 + i]) - borrow;
            borrow = i16::from(d < 0);
            out[32 + i] = (d + 256 * borrow) as u8;
        }
        out
    }

    fn is_low_s(der: &[u8]) -> bool {
        // s <= n/2 = 7fffffff ffffffff ffffffff ffffffff 5d576e73 57a4501d dfe92f46 681b20a0
        let half: [u8; 32] = [
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46,
            0x68, 0x1b, 0x20, 0xa0,
        ];
        let compact = ecdsa::Signature::from_der(der).unwrap().serialize_compact();
        compact[32..] <= half[..]
    }

    #[test]
    fn signatures_are_low_s_der_and_deterministic() {
        let a = key(PRIVATE_KEY_M0);
        for i in 0u8..=255 {
            let digest = sha256d(&[i]);
            let sig = sign_digest(&digest, &a);
            let der = &sig[..sig.len() - 1];
            assert_eq!(sig.last(), Some(&SIGHASH_ALL_FORKID));
            assert!(is_low_s(der), "digest {i}");
            assert!(der.len() <= 71, "DER length {}", der.len());
            // Strict DER: parses and re-serializes identically.
            assert_eq!(
                &ecdsa::Signature::from_der(der).unwrap().serialize_der()[..],
                der
            );
            assert_eq!(sign_digest(&digest, &a), sig, "deterministic");
        }
    }

    // --- End to end: build -> sign -------------------------------------------

    const ABANDON_ABOUT: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn bch_key() -> PrivateKey {
        keys::derive_from_mnemonic(ABANDON_ABOUT, "", keys::BCH_DERIVATION_PATH).unwrap()
    }

    #[test]
    fn sign_built_p2pkh_transaction() {
        let key = bch_key();
        assert_eq!(
            key.cash_address(Network::Mainnet),
            "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
        );
        let utxos = [
            Utxo {
                outpoint: OutPoint {
                    txid: [0xaa; 32],
                    vout: 0,
                },
                value: 25_000,
            },
            Utxo {
                outpoint: OutPoint {
                    txid: [0xbb; 32],
                    vout: 3,
                },
                value: 40_000,
            },
            Utxo {
                outpoint: OutPoint {
                    txid: [0xcc; 32],
                    vout: 1,
                },
                value: 1_000,
            },
        ];
        let payments = [TxOutput {
            value: 50_000,
            locking_bytecode: encode_p2pkh_locking_bytecode(&[0x11; 20]).to_vec(),
        }];
        let unsigned = build_p2pkh_transaction(
            &utxos,
            &payments,
            &key.p2pkh_locking_bytecode(),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        let signed = sign_p2pkh_transaction(&unsigned, &key).unwrap();

        // Only the unlocking bytecode changed.
        assert_eq!(signed.outputs, unsigned.transaction.outputs);
        assert_eq!(signed.version, unsigned.transaction.version);
        for (s, u) in signed.inputs.iter().zip(&unsigned.transaction.inputs) {
            assert_eq!((s.outpoint, s.sequence), (u.outpoint, u.sequence));
        }

        // Every input carries <sig> <pubkey> that verifies against its own
        // sighash (which commits to that input's value).
        let cache = SighashCache::new(&unsigned.transaction);
        let public_key = key.public_key_bytes();
        for (i, input) in signed.inputs.iter().enumerate() {
            let u = &input.unlocking_bytecode;
            let sig_len = usize::from(u[0]);
            let sig = &u[1..1 + sig_len];
            assert_eq!(usize::from(u[1 + sig_len]), 33);
            assert_eq!(&u[2 + sig_len..], public_key.as_slice());
            let digest = cache
                .digest(i, &key.p2pkh_locking_bytecode(), utxos[i].value)
                .unwrap();
            assert!(
                verify_signature(sig, &digest, &key.public_key()),
                "input {i}"
            );
            assert!(is_low_s(&sig[..sig.len() - 1]));
        }

        // Fee rate is at least 1 sat/byte of the actual signed size.
        assert!(signed.size() <= unsigned.estimated_size);
        assert!(unsigned.fee >= signed.size() as u64 * STANDARD_FEE_RATE_SATS_PER_BYTE);

        // Deterministic.
        assert_eq!(sign_p2pkh_transaction(&unsigned, &key).unwrap(), signed);
    }

    #[test]
    fn sign_rejects_mismatched_inputs_and_key_format() {
        let key = bch_key();
        let utxos = [Utxo {
            outpoint: OutPoint {
                txid: [0xaa; 32],
                vout: 0,
            },
            value: 25_000,
        }];
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: encode_p2pkh_locking_bytecode(&[0x11; 20]).to_vec(),
        }];
        let unsigned = build_p2pkh_transaction(
            &utxos,
            &payments,
            &key.p2pkh_locking_bytecode(),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();

        let mut missing_value = unsigned.clone();
        missing_value.input_values.clear();
        assert_eq!(
            sign_p2pkh_transaction(&missing_value, &key),
            Err(SighashError::InputValueCountMismatch {
                inputs: 1,
                values: 0
            })
        );

        // Built for a compressed key, signed with an uncompressed one: the
        // 32 extra bytes would drop the fee rate below 1 sat/byte.
        let uncompressed = PrivateKey::new(*key.secret_key(), false);
        assert!(matches!(
            sign_p2pkh_transaction(&unsigned, &uncompressed),
            Err(SighashError::SignedSizeExceedsEstimate { .. })
        ));

        let (tx, value) = libauth_testing_context();
        assert_eq!(
            sighash(&tx, 1, &[], value),
            Err(SighashError::InputIndexOutOfRange {
                index: 1,
                inputs: 1
            })
        );
    }

    #[test]
    fn digest_differs_per_input() {
        let key = bch_key();
        let tx = Transaction {
            version: 2,
            inputs: (0..2)
                .map(|i| TxInput {
                    outpoint: OutPoint {
                        txid: [i; 32],
                        vout: 0,
                    },
                    unlocking_bytecode: vec![],
                    sequence: 0xffff_ffff,
                })
                .collect(),
            outputs: vec![TxOutput {
                value: 1000,
                locking_bytecode: key.p2pkh_locking_bytecode().to_vec(),
            }],
            locktime: 0,
        };
        let cache = SighashCache::new(&tx);
        let script = key.p2pkh_locking_bytecode();
        assert_ne!(
            cache.digest(0, &script, 5000).unwrap(),
            cache.digest(1, &script, 5000).unwrap()
        );
        // Unlocking bytecode is not covered.
        let mut filled = tx.clone();
        filled.inputs[0].unlocking_bytecode = vec![1, 2, 3];
        assert_eq!(
            sighash(&filled, 0, &script, 5000).unwrap(),
            cache.digest(0, &script, 5000).unwrap()
        );
    }

    #[test]
    fn p2pkh_unlocking_bytecode_validates_lengths() {
        let compressed_pk = [0x02u8; 33];
        let uncompressed_pk = [0x04u8; 65];
        let sig = [0x30u8; 72];

        let u_comp = p2pkh_unlocking_bytecode(&sig, &compressed_pk).unwrap();
        assert_eq!(u_comp.len(), 1 + 72 + 1 + 33);
        assert_eq!(u_comp[0], 72);
        assert_eq!(u_comp[73], 33);

        let u_uncomp = p2pkh_unlocking_bytecode(&[0x30u8; 73], &uncompressed_pk).unwrap();
        assert_eq!(u_uncomp.len(), 1 + 73 + 1 + 65);
        assert_eq!(u_uncomp[0], 73);
        assert_eq!(u_uncomp[74], 65);

        assert_eq!(
            p2pkh_unlocking_bytecode(&[], &compressed_pk),
            Err(SighashError::InvalidSignatureLength(0))
        );
        assert_eq!(
            p2pkh_unlocking_bytecode(&[0u8; 74], &compressed_pk),
            Err(SighashError::InvalidSignatureLength(74))
        );
        assert_eq!(
            p2pkh_unlocking_bytecode(&[0u8; 76], &compressed_pk),
            Err(SighashError::InvalidSignatureLength(76))
        );
        for bad_pk_len in [0, 32, 34, 64, 66, 76] {
            assert_eq!(
                p2pkh_unlocking_bytecode(&sig, &vec![0u8; bad_pk_len]),
                Err(SighashError::InvalidPublicKeyLength(bad_pk_len))
            );
        }
    }

    #[test]
    fn multi_input_multi_output_preimage_matches_bip143_layout() {
        let tx = Transaction {
            version: 2,
            inputs: vec![
                TxInput {
                    outpoint: OutPoint {
                        txid: hex(
                            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                        )
                        .try_into()
                        .unwrap(),
                        vout: 1,
                    },
                    unlocking_bytecode: vec![0xaa, 0xbb],
                    sequence: 0xffff_fffe,
                },
                TxInput {
                    outpoint: OutPoint {
                        txid: hex(
                            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
                        )
                        .try_into()
                        .unwrap(),
                        vout: 2,
                    },
                    unlocking_bytecode: vec![],
                    sequence: 0xffff_ffff,
                },
            ],
            outputs: vec![
                TxOutput {
                    value: 50_000,
                    locking_bytecode: encode_p2pkh_locking_bytecode(&[0x11; 20]).to_vec(),
                },
                TxOutput {
                    value: 25_000,
                    locking_bytecode: encode_p2pkh_locking_bytecode(&[0x22; 20]).to_vec(),
                },
            ],
            locktime: 700_000,
        };
        let cache = SighashCache::new(&tx);

        // Manually assemble BIP143 hashPrevouts, hashSequence, hashOutputs in
        // exact wire order (no varint counts).
        let expected_prevouts = sha256d(&hex(&[
            "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201",
            "01000000",
            "bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0afaeadacabaaa9a8a7a6a5a4a3a2a1a0",
            "02000000",
        ]
        .concat()));
        let expected_sequence = sha256d(&hex("feffffffffffffff"));
        let mut raw_outputs = Vec::new();
        raw_outputs.extend_from_slice(&tx.outputs[0].encode());
        raw_outputs.extend_from_slice(&tx.outputs[1].encode());
        let expected_outputs = sha256d(&raw_outputs);

        assert_eq!(cache.hash_prevouts(), &expected_prevouts);
        assert_eq!(cache.hash_sequence(), &expected_sequence);
        assert_eq!(cache.hash_outputs(), &expected_outputs);

        let script = encode_p2pkh_locking_bytecode(&[0x33; 20]);
        let preimage = cache.preimage(1, &script, 100_000).unwrap();
        let expected_preimage = [
            "02000000".to_owned(), // nVersion = 2
            to_hex(&expected_prevouts),
            to_hex(&expected_sequence),
            "bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0afaeadacabaaa9a8a7a6a5a4a3a2a1a002000000".to_owned(),
            format!("19{}", to_hex(&script)),
            to_hex(&100_000u64.to_le_bytes()),
            "ffffffff".to_owned(), // input 1 nSequence
            to_hex(&expected_outputs),
            to_hex(&700_000u32.to_le_bytes()), // nLocktime
            "41000000".to_owned(),             // SIGHASH_ALL | SIGHASH_FORKID
        ]
        .concat();
        assert_eq!(to_hex(&preimage), expected_preimage);
    }
}
