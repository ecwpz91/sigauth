//! BCH transaction serialization, CompactUint (varint) encoding, dust
//! thresholds, and fee calculation for P2PKH spends.
//!
//! Ported from [libauth](https://github.com/bitauth/libauth):
//! - `src/lib/message/transaction-encoding.ts` (`encodeTransactionCommon`;
//!   `src/lib/transaction/transaction.ts` re-exports the
//!   transaction generation API built on it)
//! - `src/lib/format/number.ts` (`bigIntToCompactUint`)
//! - `src/lib/vm/instruction-sets/common/instruction-sets-utils.ts`
//!   (`getMinimumFee`, `getDustThreshold`, `isDustOutput`,
//!   `isArbitraryDataOutput`)
//!
//! CashTokens output prefixes are not supported: every output is encoded as
//! `value || CompactUint(len) || locking_bytecode`.

use std::collections::HashSet;
use std::fmt;

use sha2::{Digest, Sha256};

/// The standard minimum relay fee rate on BCH: 1 satoshi per byte.
pub const STANDARD_FEE_RATE_SATS_PER_BYTE: u64 = 1;

/// The standard dust relay fee, in satoshis per 1000 bytes.
pub const DUST_RELAY_FEE_SATS_PER_KB: u64 = 1000;

/// Fee and dust parameters for [`build_p2pkh_transaction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeRates {
    /// Fee paid per byte of the (upper-bound) signed transaction size.
    pub fee_sats_per_byte: u64,
    /// Relay fee used by the dust rule, in satoshis per 1000 bytes.
    pub dust_relay_fee_sats_per_kb: u64,
}

impl FeeRates {
    /// The standard BCH relay policy: 1 sat/byte fees and a 1000 sat/kB dust
    /// relay fee (546-satoshi dust threshold for P2PKH outputs).
    pub const STANDARD: FeeRates = FeeRates {
        fee_sats_per_byte: STANDARD_FEE_RATE_SATS_PER_BYTE,
        dust_relay_fee_sats_per_kb: DUST_RELAY_FEE_SATS_PER_KB,
    };
}

impl Default for FeeRates {
    fn default() -> Self {
        FeeRates::STANDARD
    }
}

/// A spend is dust if it would cost more than 1/3 of its value in fees.
const DUST_FEE_MULTIPLE: u64 = 3;

/// Bytes per kilobyte, for fee-rate arithmetic.
const BYTES_PER_KB: u64 = 1000;

/// Size of the P2PKH input assumed by the dust rule: outpoint (36) +
/// unlocking length (1) + push of a 72-byte signature (73) + push of a
/// compressed public key (34) + sequence (4).
pub const DUST_P2PKH_INPUT_SIZE: usize = 148;

/// Largest unlocking bytecode for a P2PKH input with a compressed public key:
/// push of a low-S DER ECDSA signature plus sighash byte (1 + 72) and push of
/// the public key (1 + 33).
pub const P2PKH_UNLOCKING_SIZE_COMPRESSED: usize = 1 + 72 + 1 + 33;

/// As [`P2PKH_UNLOCKING_SIZE_COMPRESSED`], for a 65-byte uncompressed key.
pub const P2PKH_UNLOCKING_SIZE_UNCOMPRESSED: usize = 1 + 72 + 1 + 65;

/// Serialized size of an output paying to P2PKH: value (8) + length (1) + 25.
pub const P2PKH_OUTPUT_SIZE: usize = 8 + 1 + 25;

/// Maximum number of satoshis that can exist (21 million BCH).
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Transaction version used by [`build_p2pkh_transaction`].
pub const TX_VERSION: u32 = 2;

/// Sequence number used by [`build_p2pkh_transaction`] (final; no RBF on BCH).
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

const OUTPOINT_SIZE: usize = 32 + 4;
const OP_RETURN: u8 = 0x6a;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_16: u8 = 0x60;
/// CashTokens `PREFIX_TOKEN`: nodes parse a locking bytecode field that starts
/// with this byte as a token prefix (CHIP-2022-02-CashTokens).
const PREFIX_TOKEN: u8 = 0xef;

// ---------------------------------------------------------------------------
// CompactUint
// ---------------------------------------------------------------------------

/// Number of bytes [`encode_compact_uint`] writes for `value`.
pub const fn compact_uint_size(value: u64) -> usize {
    match value {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Append `value` as a minimally-encoded CompactUint (Satoshi's varint).
pub fn encode_compact_uint(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

/// [`compact_uint_size`] for a length.
fn len_prefix_size(len: usize) -> usize {
    compact_uint_size(len as u64)
}

// ---------------------------------------------------------------------------
// Transaction types and serialization
// ---------------------------------------------------------------------------

/// A reference to a transaction output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutPoint {
    /// The transaction id in display byte order, as node RPCs, indexers and
    /// explorers show it. Serialization reverses it.
    pub txid: [u8; 32],
    /// The output index.
    pub vout: u32,
}

/// A transaction input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInput {
    /// The output being spent.
    pub outpoint: OutPoint,
    /// The unlocking bytecode (empty until signed).
    pub unlocking_bytecode: Vec<u8>,
    /// The sequence number.
    pub sequence: u32,
}

impl TxInput {
    /// Serialized size in bytes (saturating).
    pub fn size(&self) -> usize {
        OUTPOINT_SIZE
            .saturating_add(len_prefix_size(self.unlocking_bytecode.len()))
            .saturating_add(self.unlocking_bytecode.len())
            .saturating_add(4)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend(self.outpoint.txid.iter().rev());
        out.extend_from_slice(&self.outpoint.vout.to_le_bytes());
        encode_compact_uint(self.unlocking_bytecode.len() as u64, out);
        out.extend_from_slice(&self.unlocking_bytecode);
        out.extend_from_slice(&self.sequence.to_le_bytes());
    }
}

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    /// Value in satoshis.
    pub value: u64,
    /// The locking bytecode, serialized verbatim.
    ///
    /// Nodes parse a locking bytecode field that starts with `0xef` as a
    /// CashTokens token prefix. This crate does not encode token prefixes, so
    /// [`build_p2pkh_transaction`] rejects payment and change bytecode that
    /// starts with `0xef`.
    pub locking_bytecode: Vec<u8>,
}

impl TxOutput {
    /// Serialized size in bytes (saturating).
    pub fn size(&self) -> usize {
        8usize
            .saturating_add(len_prefix_size(self.locking_bytecode.len()))
            .saturating_add(self.locking_bytecode.len())
    }

    /// Serialize (libauth `encodeTransactionOutput`, without token prefix).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size());
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        encode_compact_uint(self.locking_bytecode.len() as u64, out);
        out.extend_from_slice(&self.locking_bytecode);
    }
}

/// A BCH transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// Transaction version.
    pub version: u32,
    /// Inputs.
    pub inputs: Vec<TxInput>,
    /// Outputs.
    pub outputs: Vec<TxOutput>,
    /// Locktime.
    pub locktime: u32,
}

impl Transaction {
    /// Serialized size in bytes (saturating).
    pub fn size(&self) -> usize {
        let inputs_size = self
            .inputs
            .iter()
            .fold(0usize, |acc, i| acc.saturating_add(i.size()));
        let outputs_size = self
            .outputs
            .iter()
            .fold(0usize, |acc, o| acc.saturating_add(o.size()));
        4usize
            .saturating_add(len_prefix_size(self.inputs.len()))
            .saturating_add(inputs_size)
            .saturating_add(len_prefix_size(self.outputs.len()))
            .saturating_add(outputs_size)
            .saturating_add(4)
    }

    /// Serialize (libauth `encodeTransactionCommon`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size());
        out.extend_from_slice(&self.version.to_le_bytes());
        encode_compact_uint(self.inputs.len() as u64, &mut out);
        for input in &self.inputs {
            input.encode_into(&mut out);
        }
        encode_compact_uint(self.outputs.len() as u64, &mut out);
        for output in &self.outputs {
            output.encode_into(&mut out);
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
        out
    }

    /// Serialize as lower-case hex (the form `blockchain.transaction.broadcast`
    /// takes).
    pub fn encode_hex(&self) -> String {
        to_hex(&self.encode())
    }

    /// The transaction id in display order (libauth `hashTransactionUiOrder`).
    pub fn txid(&self) -> [u8; 32] {
        let mut hash = sha256d(&self.encode());
        hash.reverse();
        hash
    }

    /// The transaction id as hex (libauth `hashTransaction`).
    pub fn txid_hex(&self) -> String {
        to_hex(&self.txid())
    }
}

/// `SHA256(SHA256(data))`.
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(Sha256::digest(data)));
    out
}

fn to_hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

// ---------------------------------------------------------------------------
// Fees and dust
// ---------------------------------------------------------------------------

/// Minimum fee for `size` bytes at `fee_rate_sats_per_kb`, truncated, but at
/// least 1 satoshi for a non-empty size (libauth `getMinimumFee`).
pub const fn minimum_fee(size: u64, fee_rate_sats_per_kb: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    let truncated = size.saturating_mul(fee_rate_sats_per_kb) / BYTES_PER_KB;
    if truncated == 0 { 1 } else { truncated }
}

/// Fee for `size` bytes at `fee_sats_per_byte` (saturating).
pub const fn fee_for_size(size: usize, fee_sats_per_byte: u64) -> u64 {
    (size as u64).saturating_mul(fee_sats_per_byte)
}

/// Whether locking bytecode is `OP_RETURN` followed only by push operations
/// (libauth `isArbitraryDataOutput`). Such outputs are provably unspendable
/// and exempt from the dust rule.
pub fn is_arbitrary_data_output(locking_bytecode: &[u8]) -> bool {
    match locking_bytecode.split_first() {
        Some((&OP_RETURN, rest)) => is_push_only(rest),
        _ => false,
    }
}

/// Whether every instruction is a push (opcode <= `OP_16`). As in libauth's
/// `isPushOnly`, a truncated final push still counts as a push.
fn is_push_only(bytecode: &[u8]) -> bool {
    let mut i = 0;
    while i < bytecode.len() {
        let opcode = bytecode[i];
        if opcode > OP_16 {
            return false;
        }
        i += 1;
        let read_len = |i: usize, n: usize| -> Option<usize> {
            let bytes = bytecode.get(i..i + n)?;
            Some(
                bytes
                    .iter()
                    .rev()
                    .fold(0usize, |acc, &b| (acc << 8) | usize::from(b)),
            )
        };
        let (header, data) = match opcode {
            0x01..=0x4b => (0, Some(usize::from(opcode))),
            OP_PUSHDATA1 => (1, read_len(i, 1)),
            OP_PUSHDATA2 => (2, read_len(i, 2)),
            OP_PUSHDATA4 => (4, read_len(i, 4)),
            _ => (0, Some(0)),
        };
        match data {
            Some(len) => i = i.saturating_add(header).saturating_add(len),
            None => return true, // truncated length: malformed final push
        }
    }
    true
}

/// Minimum value for an output of `output_size` serialized bytes not to be
/// dust (libauth `getDustThresholdForLength`), saturating on overflow.
pub const fn dust_threshold_for_size(output_size: usize, dust_relay_fee_sats_per_kb: u64) -> u64 {
    let total_size = (output_size as u64).saturating_add(DUST_P2PKH_INPUT_SIZE as u64);
    DUST_FEE_MULTIPLE.saturating_mul(minimum_fee(total_size, dust_relay_fee_sats_per_kb))
}

/// Minimum value for `output` not to be dust at the standard relay fee
/// (libauth `getDustThreshold`). `546` for P2PKH.
pub fn dust_threshold(output: &TxOutput) -> u64 {
    dust_threshold_with_relay_fee(output, DUST_RELAY_FEE_SATS_PER_KB)
}

/// [`dust_threshold`] with a custom dust relay fee.
pub fn dust_threshold_with_relay_fee(output: &TxOutput, dust_relay_fee_sats_per_kb: u64) -> u64 {
    if is_arbitrary_data_output(&output.locking_bytecode) {
        return 0;
    }
    dust_threshold_for_size(output.size(), dust_relay_fee_sats_per_kb)
}

/// Whether `output` is dust at the standard relay fee (libauth `isDustOutput`).
pub fn is_dust(output: &TxOutput) -> bool {
    output.value < dust_threshold(output)
}

// ---------------------------------------------------------------------------
// P2PKH transaction building
// ---------------------------------------------------------------------------

/// How the spending key's public key is serialized; this sets the size of
/// each P2PKH unlocking bytecode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyFormat {
    /// 33-byte compressed public key (all BIP32-derived keys).
    Compressed,
    /// 65-byte uncompressed public key.
    Uncompressed,
}

impl PublicKeyFormat {
    /// Upper bound on the P2PKH unlocking bytecode size.
    pub const fn p2pkh_unlocking_size(self) -> usize {
        match self {
            PublicKeyFormat::Compressed => P2PKH_UNLOCKING_SIZE_COMPRESSED,
            PublicKeyFormat::Uncompressed => P2PKH_UNLOCKING_SIZE_UNCOMPRESSED,
        }
    }

    /// Upper bound on the serialized P2PKH input size (148 or 180 bytes).
    pub const fn p2pkh_input_size(self) -> usize {
        let unlocking = self.p2pkh_unlocking_size();
        OUTPOINT_SIZE + compact_uint_size(unlocking as u64) + unlocking + 4
    }
}

/// Upper bound on the size of a transaction spending `input_count` P2PKH
/// inputs to `outputs`, once signed (saturating). Signed transactions are
/// never larger, so a fee computed from this pays at least the fee rate it
/// was computed at.
pub fn estimate_p2pkh_transaction_size(
    input_count: usize,
    outputs: &[TxOutput],
    key_format: PublicKeyFormat,
) -> usize {
    let outputs_size = outputs
        .iter()
        .fold(0usize, |acc, o| acc.saturating_add(o.size()));
    4usize
        .saturating_add(len_prefix_size(input_count))
        .saturating_add(input_count.saturating_mul(key_format.p2pkh_input_size()))
        .saturating_add(len_prefix_size(outputs.len()))
        .saturating_add(outputs_size)
        .saturating_add(4)
}

/// An unspent plain-BCH P2PKH output owned by the signing key.
///
/// CashTokens-bearing UTXOs are **not** supported: this crate does not encode
/// CashTokens output prefixes or the BIP143 `outputTokenPrefix` signing
/// component. Do not pass UTXOs that hold CashTokens to
/// [`build_p2pkh_transaction`] or signing helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utxo {
    /// Where the output is.
    pub outpoint: OutPoint,
    /// Its value in satoshis (needed again for BIP143 signing).
    pub value: u64,
}

/// An unsigned transaction and the values needed to sign and report it.
///
/// The fields are public so callers can inspect them. The fee-rate guarantee
/// of [`sign_p2pkh_transaction`](crate::sighash_forkid::sign_p2pkh_transaction)
/// holds only for a value left exactly as [`build_p2pkh_transaction`]
/// returned it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedTransaction {
    /// The transaction, with empty unlocking bytecode.
    pub transaction: Transaction,
    /// Value of each input, in input order.
    pub input_values: Vec<u64>,
    /// Fee paid: inputs minus outputs.
    pub fee: u64,
    /// Index of the change output, if one was added.
    pub change_index: Option<usize>,
    /// Upper bound on the signed size the fee was computed from.
    pub estimated_size: usize,
}

/// Errors from [`build_p2pkh_transaction`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxBuildError {
    /// No UTXOs were provided.
    NoInputs,
    /// The transaction would have no outputs (no payments, and the change
    /// would be dust).
    NoOutputs,
    /// The same outpoint was provided twice.
    DuplicateInput(OutPoint),
    /// The change locking bytecode is empty, push-only, provably unspendable
    /// (starts with `OP_RETURN`), or starts with `0xef`, the CashTokens token
    /// prefix byte.
    InvalidChangeLockingBytecode,
    /// A payment's locking bytecode starts with `0xef`, the CashTokens token
    /// prefix byte. Nodes would parse it as a token prefix, and this crate does
    /// not support CashTokens outputs.
    TokenPrefixedPayment {
        /// Index into the payments.
        index: usize,
    },
    /// A payment output is below its dust threshold.
    DustOutput {
        /// Index into the payments.
        index: usize,
        /// The output's value.
        value: u64,
        /// Its dust threshold.
        threshold: u64,
    },
    /// A value or sum exceeds [`MAX_MONEY`].
    ValueOutOfRange,
    /// The inputs cannot cover the payments plus fee.
    InsufficientFunds {
        /// Sum of input values.
        available: u64,
        /// Sum of payments plus the fee without change.
        required: u64,
    },
}

impl fmt::Display for TxBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use TxBuildError::*;
        match self {
            NoInputs => f.write_str("Transaction has no inputs."),
            NoOutputs => f.write_str("Transaction has no outputs."),
            DuplicateInput(o) => write!(f, "Duplicate input: {}:{}.", to_hex(&o.txid), o.vout),
            InvalidChangeLockingBytecode => f.write_str(
                "Change locking bytecode must be non-empty, spendable (not OP_RETURN), not push-only, and must not start with the CashTokens prefix byte 0xef.",
            ),
            TokenPrefixedPayment { index } => write!(
                f,
                "Payment {index} locking bytecode starts with the CashTokens prefix byte 0xef; CashTokens outputs are not supported."
            ),
            DustOutput {
                index,
                value,
                threshold,
            } => write!(
                f,
                "Output {index} is dust: {value} satoshis is below the threshold of {threshold}."
            ),
            ValueOutOfRange => f.write_str("Value exceeds the maximum money supply."),
            InsufficientFunds {
                available,
                required,
            } => write!(
                f,
                "Insufficient funds: {available} satoshis available, {required} required."
            ),
        }
    }
}

impl std::error::Error for TxBuildError {}

fn checked_sum(values: impl IntoIterator<Item = u64>) -> Result<u64, TxBuildError> {
    values
        .into_iter()
        .try_fold(0u64, |acc, v| acc.checked_add(v))
        .filter(|&total| total <= MAX_MONEY)
        .ok_or(TxBuildError::ValueOutOfRange)
}

/// Build an unsigned transaction spending every `utxo` (all plain-BCH P2PKH
/// outputs without CashTokens, owned by a key serialized as `key_format`) to
/// `payments`, paying `fee_rates.fee_sats_per_byte` on the upper-bound signed
/// size.
///
/// - `change_locking_bytecode` must be non-empty, must not start with
///   `OP_RETURN` or with `0xef` (the CashTokens token prefix byte), and must
///   not be push-only. It is not otherwise validated: the caller is
///   responsible for passing a spendable script it controls.
/// - No payment's locking bytecode may start with `0xef`.
/// - Every payment must meet its dust threshold at
///   `fee_rates.dust_relay_fee_sats_per_kb`.
/// - Change goes to `change_locking_bytecode` only if `available` covers
///   `payments` plus the fee for the transaction with change and the remaining
///   change is positive and at least its dust threshold; otherwise it is left
///   to the fee.
/// - Inputs keep their order; outputs are the payments, then any change.
/// - Version 2, locktime 0, final sequence numbers.
pub fn build_p2pkh_transaction(
    utxos: &[Utxo],
    payments: &[TxOutput],
    change_locking_bytecode: &[u8],
    key_format: PublicKeyFormat,
    fee_rates: FeeRates,
) -> Result<UnsignedTransaction, TxBuildError> {
    let FeeRates {
        fee_sats_per_byte,
        dust_relay_fee_sats_per_kb,
    } = fee_rates;
    if utxos.is_empty() {
        return Err(TxBuildError::NoInputs);
    }
    if change_locking_bytecode.is_empty()
        || change_locking_bytecode[0] == OP_RETURN
        || change_locking_bytecode[0] == PREFIX_TOKEN
        || is_push_only(change_locking_bytecode)
    {
        return Err(TxBuildError::InvalidChangeLockingBytecode);
    }
    let mut seen = HashSet::with_capacity(utxos.len());
    for utxo in utxos {
        if !seen.insert(utxo.outpoint) {
            return Err(TxBuildError::DuplicateInput(utxo.outpoint));
        }
    }
    for (index, payment) in payments.iter().enumerate() {
        if payment.locking_bytecode.first() == Some(&PREFIX_TOKEN) {
            return Err(TxBuildError::TokenPrefixedPayment { index });
        }
        let threshold = dust_threshold_with_relay_fee(payment, dust_relay_fee_sats_per_kb);
        if payment.value < threshold {
            return Err(TxBuildError::DustOutput {
                index,
                value: payment.value,
                threshold,
            });
        }
    }

    let available = checked_sum(utxos.iter().map(|u| u.value))?;
    let paying = checked_sum(payments.iter().map(|p| p.value))?;

    let mut outputs = payments.to_vec();
    let size_without_change = estimate_p2pkh_transaction_size(utxos.len(), &outputs, key_format);
    let required = paying.saturating_add(fee_for_size(size_without_change, fee_sats_per_byte));
    if available < required {
        return Err(TxBuildError::InsufficientFunds {
            available,
            required,
        });
    }

    let change_output = TxOutput {
        value: 0,
        locking_bytecode: change_locking_bytecode.to_vec(),
    };
    outputs.push(change_output);
    let size_with_change = estimate_p2pkh_transaction_size(utxos.len(), &outputs, key_format);
    let change_threshold =
        dust_threshold_with_relay_fee(&outputs[outputs.len() - 1], dust_relay_fee_sats_per_kb);
    let required_with_change =
        paying.checked_add(fee_for_size(size_with_change, fee_sats_per_byte));

    let (change_index, estimated_size) = match required_with_change
        .and_then(|req| available.checked_sub(req))
        .filter(|&val| val > 0 && val >= change_threshold)
    {
        Some(change_value) => {
            let index = outputs.len() - 1;
            outputs[index].value = change_value;
            (Some(index), size_with_change)
        }
        None => {
            outputs.pop();
            (None, size_without_change)
        }
    };
    if outputs.is_empty() {
        return Err(TxBuildError::NoOutputs);
    }

    let total_out = paying + change_index.map_or(0, |i| outputs[i].value);
    let transaction = Transaction {
        version: TX_VERSION,
        inputs: utxos
            .iter()
            .map(|u| TxInput {
                outpoint: u.outpoint,
                unlocking_bytecode: Vec::new(),
                sequence: SEQUENCE_FINAL,
            })
            .collect(),
        outputs,
        locktime: 0,
    };
    Ok(UnsignedTransaction {
        transaction,
        input_values: utxos.iter().map(|u| u.value).collect(),
        fee: available - total_out,
        change_index,
        estimated_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd-length hex: {s}");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn txid(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    fn input(txid_hex: &str, vout: u32, unlocking: &str, sequence: u32) -> TxInput {
        TxInput {
            outpoint: OutPoint {
                txid: txid(txid_hex),
                vout,
            },
            unlocking_bytecode: hex(unlocking),
            sequence,
        }
    }

    fn output(value: u64, locking: &str) -> TxOutput {
        TxOutput {
            value,
            locking_bytecode: hex(locking),
        }
    }

    fn p2pkh(hash_byte: u8) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(&[hash_byte; 20]);
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    // --- format/number.spec.ts: CompactUint vectors (encode direction) -------

    #[test]
    fn compact_uint_vectors() {
        let vectors: &[(u64, &str)] = &[
            (0x00, "00"),
            (0x01, "01"),
            (0x12, "12"),
            (0x6a, "6a"),
            (0xfc, "fc"),
            (0x00fd, "fdfd00"),
            (0x00fe, "fdfe00"),
            (0x00ff, "fdff00"),
            (0x1111, "fd1111"),
            (0x3412, "fd1234"),
            (0xfffe, "fdfeff"),
            (0xffff, "fdffff"),
            (0x01_0000, "fe00000100"),
            (0x01_0001, "fe01000100"),
            (0x1111_1111, "fe11111111"),
            (0x7856_3412, "fe12345678"),
            (0xffff_ffff, "feffffffff"),
            (0x01_0000_0000, "ff0000000001000000"),
            (0x01_0000_0001, "ff0100000001000000"),
            (0x1111_1111_1111_1111, "ff1111111111111111"),
            (0xefcd_ab90_7856_3412, "ff1234567890abcdef"),
        ];
        for &(value, expected) in vectors {
            let mut out = Vec::new();
            encode_compact_uint(value, &mut out);
            assert_eq!(out, hex(expected), "{value:#x}");
            assert_eq!(compact_uint_size(value), out.len(), "{value:#x}");
        }
        let mut max = Vec::new();
        encode_compact_uint(u64::MAX, &mut max);
        assert_eq!(max, hex("ffffffffffffffffff"));
    }

    // --- message/transaction-encoding.spec.ts ---------------------------------

    fn libauth_tx() -> Transaction {
        Transaction {
            version: 1886435390,
            inputs: vec![
                input(
                    "1eca9d89dfe01a50627c0d1e8befbe005234aefee08dfec1a380009b46f9162d",
                    3,
                    "6a0065525365",
                    4294967295,
                ),
                input(
                    "fd1718e192d832ce48fca0508084186bdd410f6a0b5d9bd8ddab8b5e339a4ad1",
                    3,
                    "63acac0053520052",
                    4079810175,
                ),
                input(
                    "e023f2ebc7f212764f6e15556b26b586801a12503930e6d5ae0e184e06d930ad",
                    2,
                    "00",
                    4294967295,
                ),
                input(
                    "ba88ff9d44fd01d1c0c0a5b416e00e79b4824606a3a70f163159b5ce3aca7362",
                    1,
                    "5351ac526a",
                    1025685667,
                ),
            ],
            outputs: vec![
                output(73134625, "6552"),
                output(95890937, "5253516a656a53"),
                output(17344964, ""),
                output(19470773, "52525251516a"),
            ],
            locktime: 952780961,
        }
    }

    const LIBAUTH_TX_HEX: &str = "3eb87070042d16f9469b0080a3c1fe8de0feae345200beef8b1e0d7c62501ae0df899dca1e03000000066a0065525365ffffffffd14a9a335e8babddd89b5d0b6a0f41dd6b18848050a0fc48ce32d892e11817fd030000000863acac00535200527ff62cf3ad30d9064e180eaed5e6303950121a8086b5266b55156e4f7612f2c7ebf223e0020000000100ffffffff6273ca3aceb55931160fa7a3064682b4790ee016b4a5c0c0d101fd449dff88ba01000000055351ac526aa3b8223d0421f25b0400000000026552f92db70500000000075253516a656a53c4a908010000000000b5192901000000000652525251516aa148ca38";

    #[test]
    fn encode_transaction() {
        let tx = libauth_tx();
        assert_eq!(tx.encode(), hex(LIBAUTH_TX_HEX));
        assert_eq!(tx.encode_hex(), LIBAUTH_TX_HEX);
        assert_eq!(tx.size(), LIBAUTH_TX_HEX.len() / 2);
    }

    #[test]
    fn hash_transaction() {
        let tx = libauth_tx();
        assert_eq!(
            tx.txid_hex(),
            "67adfe4f2b374e770584d2d0beb8eacc7b29287a47d2ffe511fa81f48e0ec4fb"
        );
        let mut p2p = tx.txid();
        p2p.reverse();
        assert_eq!(p2p, sha256d(&tx.encode()));

        // Hal Finney's transaction (block 170), also in libauth's spec.
        let hal = Transaction {
            version: 1,
            inputs: vec![input(
                "0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9",
                0,
                "47304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901",
                0xffff_ffff,
            )],
            outputs: vec![
                output(
                    1_000_000_000,
                    "4104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac",
                ),
                output(
                    4_000_000_000,
                    "410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac",
                ),
            ],
            locktime: 0,
        };
        assert_eq!(
            hal.encode_hex(),
            "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000"
        );
        assert_eq!(
            hal.txid_hex(),
            "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
        );
    }

    /// transaction-e2e.p2pkh.spec.ts: a signed P2PKH spend to an OP_RETURN.
    #[test]
    fn encode_signed_p2pkh_transaction() {
        let tx = Transaction {
            version: 2,
            inputs: vec![input(
                "68127de83d2ab77d7f5fd8d2ac6181d94473c0cbb2d0776084bf28884f6ecd77",
                1,
                "41f87a1dc0fb4a30443fdfcc678e713d99cffb963bd52b497377e81abe2cc2b5ac6e9837fab0a23f4d05fd06b80e7673a68bfa8d2f66b7ec5537e88696d7bae1b841210376ea9e36a75d2ecf9c93a0be76885e36f822529db22acfdc761c9b5b4544f5c5",
                0,
            )],
            outputs: vec![output(0, "6a0b68656c6c6f20776f726c64")],
            locktime: 0,
        };
        assert_eq!(
            tx.encode_hex(),
            "020000000177cd6e4f8828bf846077d0b2cbc07344d98161acd2d85f7f7db72a3de87d1268010000006441f87a1dc0fb4a30443fdfcc678e713d99cffb963bd52b497377e81abe2cc2b5ac6e9837fab0a23f4d05fd06b80e7673a68bfa8d2f66b7ec5537e88696d7bae1b841210376ea9e36a75d2ecf9c93a0be76885e36f822529db22acfdc761c9b5b4544f5c5000000000100000000000000000d6a0b68656c6c6f20776f726c6400000000"
        );
        // A real signed P2PKH spend never exceeds the size estimate.
        assert!(
            tx.size()
                <= estimate_p2pkh_transaction_size(1, &tx.outputs, PublicKeyFormat::Compressed)
        );
        // OP_RETURN data output: zero-value is not dust.
        assert!(!is_dust(&tx.outputs[0]));
    }

    // --- Dust (instruction-sets-utils.ts) --------------------------------------

    #[test]
    fn minimum_fee_matches_libauth() {
        assert_eq!(minimum_fee(0, 1000), 0);
        assert_eq!(minimum_fee(1, 1000), 1);
        assert_eq!(minimum_fee(182, 1000), 182);
        // Truncates, but never to zero.
        assert_eq!(minimum_fee(1, 1), 1);
        assert_eq!(minimum_fee(1999, 1), 1);
        assert_eq!(minimum_fee(2000, 1), 2);
    }

    #[test]
    fn dust_thresholds() {
        // libauth doc: P2PKH output (34 bytes) -> (34 + 148) * 3 = 546.
        let p2pkh_out = TxOutput {
            value: 546,
            locking_bytecode: p2pkh(1),
        };
        assert_eq!(p2pkh_out.size(), P2PKH_OUTPUT_SIZE);
        assert_eq!(dust_threshold(&p2pkh_out), 546);
        assert!(!is_dust(&p2pkh_out));
        assert!(is_dust(&TxOutput {
            value: 545,
            ..p2pkh_out.clone()
        }));

        // P2SH20 (32 bytes) -> 540; P2SH32 (44 bytes) -> 576.
        assert_eq!(
            dust_threshold(&output(0, "a91474f209f6ea907e2ea48f74fae05782ae8a66525787")),
            540
        );
        let mut p2sh32 = vec![0xaa, 0x20];
        p2sh32.extend_from_slice(&[0; 32]);
        p2sh32.push(0x87);
        assert_eq!(
            dust_threshold(&TxOutput {
                value: 0,
                locking_bytecode: p2sh32
            }),
            576
        );

        // Custom relay fee.
        assert_eq!(dust_threshold_with_relay_fee(&p2pkh_out, 3000), 1638);
    }

    #[test]
    fn arbitrary_data_outputs() {
        assert!(is_arbitrary_data_output(&hex("6a")));
        assert!(is_arbitrary_data_output(&hex("6a0b68656c6c6f20776f726c64")));
        assert!(is_arbitrary_data_output(&hex("6a00515f60")));
        assert!(is_arbitrary_data_output(&hex("6a4c0201024d0100ff")));
        // Truncated final push still counts as push-only (as in libauth).
        assert!(is_arbitrary_data_output(&hex("6a0b6865")));
        assert!(is_arbitrary_data_output(&hex("6a4d01")));
        // A non-push opcode after OP_RETURN.
        assert!(!is_arbitrary_data_output(&hex("6a76")));
        assert!(!is_arbitrary_data_output(&hex("6a01ff61")));
        // The pushed byte 0x61 is data, not an opcode.
        assert!(is_arbitrary_data_output(&hex("6a0161")));
        // Not starting with OP_RETURN.
        assert!(!is_arbitrary_data_output(&hex("")));
        assert!(!is_arbitrary_data_output(&p2pkh(0)));

        // Non-push-only OP_RETURN is subject to dust: (8 + 1 + 2 + 148) * 3.
        assert_eq!(dust_threshold(&output(0, "6a76")), 477);
    }

    // --- Fee estimation at 1 sat/byte ------------------------------------------

    #[test]
    fn p2pkh_input_sizes() {
        assert_eq!(PublicKeyFormat::Compressed.p2pkh_input_size(), 148);
        assert_eq!(
            PublicKeyFormat::Compressed.p2pkh_input_size(),
            DUST_P2PKH_INPUT_SIZE
        );
        assert_eq!(PublicKeyFormat::Uncompressed.p2pkh_input_size(), 180);
    }

    #[test]
    fn well_known_p2pkh_sizes() {
        let one = [TxOutput {
            value: 1000,
            locking_bytecode: p2pkh(1),
        }];
        let two = [
            one[0].clone(),
            TxOutput {
                value: 1000,
                locking_bytecode: p2pkh(2),
            },
        ];
        let c = PublicKeyFormat::Compressed;
        assert_eq!(estimate_p2pkh_transaction_size(1, &one, c), 192);
        assert_eq!(estimate_p2pkh_transaction_size(1, &two, c), 226);
        assert_eq!(estimate_p2pkh_transaction_size(2, &two, c), 374);
        assert_eq!(fee_for_size(226, 1), 226);
        assert_eq!(fee_for_size(226, 3), 678);
        assert_eq!(fee_for_size(usize::MAX, u64::MAX), u64::MAX);
        // 253 inputs need a 3-byte input count.
        assert_eq!(
            estimate_p2pkh_transaction_size(253, &one, c)
                - estimate_p2pkh_transaction_size(252, &one, c),
            148 + 2
        );
    }

    fn utxo(byte: u8, vout: u32, value: u64) -> Utxo {
        Utxo {
            outpoint: OutPoint {
                txid: [byte; 32],
                vout,
            },
            value,
        }
    }

    /// Fill each input with a maximum-size P2PKH unlocking bytecode.
    fn fill_max_unlocking(tx: &mut Transaction, format: PublicKeyFormat) {
        for input in &mut tx.inputs {
            input.unlocking_bytecode = vec![0; format.p2pkh_unlocking_size()];
        }
    }

    #[test]
    fn build_with_change() {
        let change = p2pkh(0xcc);
        let payments = [TxOutput {
            value: 50_000,
            locking_bytecode: p2pkh(1),
        }];
        let utxos = [utxo(1, 0, 30_000), utxo(2, 1, 40_000)];
        let built = build_p2pkh_transaction(
            &utxos,
            &payments,
            &change,
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();

        // 2 inputs, 2 outputs: 4 + 1 + 296 + 1 + 68 + 4 = 374 bytes, 374 sats.
        assert_eq!(built.estimated_size, 374);
        assert_eq!(built.fee, 374);
        assert_eq!(built.change_index, Some(1));
        assert_eq!(built.transaction.outputs[1].value, 70_000 - 50_000 - 374);
        assert_eq!(built.transaction.outputs[1].locking_bytecode, change);
        assert_eq!(built.input_values, [30_000, 40_000]);
        assert_eq!(built.transaction.version, 2);
        assert_eq!(built.transaction.locktime, 0);
        assert!(
            built
                .transaction
                .inputs
                .iter()
                .all(|i| i.sequence == SEQUENCE_FINAL)
        );
        assert_eq!(built.transaction.inputs[1].outpoint, utxos[1].outpoint);

        // Once signed at the maximum size, the fee is exactly 1 sat/byte.
        let mut signed = built.transaction.clone();
        fill_max_unlocking(&mut signed, PublicKeyFormat::Compressed);
        assert_eq!(signed.size(), built.estimated_size);
        assert_eq!(built.fee, fee_for_size(signed.size(), 1));
    }

    #[test]
    fn build_with_custom_fee_rates() {
        let change = p2pkh(0xcc);
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: p2pkh(1),
        }];
        let utxos = [utxo(1, 0, 100_000)];
        let c = PublicKeyFormat::Compressed;
        assert_eq!(FeeRates::default(), FeeRates::STANDARD);

        // 1 input, 2 outputs: 226 bytes at 2 sat/byte.
        let rates = FeeRates {
            fee_sats_per_byte: 2,
            dust_relay_fee_sats_per_kb: DUST_RELAY_FEE_SATS_PER_KB,
        };
        let built = build_p2pkh_transaction(&utxos, &payments, &change, c, rates).unwrap();
        assert_eq!(built.estimated_size, 226);
        assert_eq!(built.fee, 452);
        assert_eq!(built.transaction.outputs[1].value, 100_000 - 10_000 - 452);

        // A zero fee rate is allowed (e.g. regtest); everything else is change.
        let rates = FeeRates {
            fee_sats_per_byte: 0,
            dust_relay_fee_sats_per_kb: DUST_RELAY_FEE_SATS_PER_KB,
        };
        let built = build_p2pkh_transaction(&utxos, &payments, &change, c, rates).unwrap();
        assert_eq!(built.fee, 0);
        assert_eq!(built.transaction.outputs[1].value, 90_000);

        // A 3000 sat/kB dust relay fee raises the P2PKH threshold to 1638.
        let rates = FeeRates {
            fee_sats_per_byte: 1,
            dust_relay_fee_sats_per_kb: 3000,
        };
        let pay = |value| {
            [TxOutput {
                value,
                locking_bytecode: p2pkh(1),
            }]
        };
        assert_eq!(
            build_p2pkh_transaction(&utxos, &pay(1637), &change, c, rates),
            Err(TxBuildError::DustOutput {
                index: 0,
                value: 1637,
                threshold: 1638,
            })
        );
        assert!(build_p2pkh_transaction(&utxos, &pay(1638), &change, c, rates).is_ok());

        // An absurd fee rate saturates rather than overflowing.
        let rates = FeeRates {
            fee_sats_per_byte: u64::MAX,
            dust_relay_fee_sats_per_kb: DUST_RELAY_FEE_SATS_PER_KB,
        };
        assert!(matches!(
            build_p2pkh_transaction(&utxos, &payments, &change, c, rates),
            Err(TxBuildError::InsufficientFunds {
                required: u64::MAX,
                ..
            })
        ));
    }

    #[test]
    fn build_drops_dust_change_into_fee() {
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: p2pkh(1),
        }];
        // Without change: 192 bytes. With change: 226 bytes.
        // Change would be 10_000 + 192 + 500 - 10_000 - 226 = 466 < 546.
        let utxos = [utxo(1, 0, 10_000 + 192 + 500)];
        let built = build_p2pkh_transaction(
            &utxos,
            &payments,
            &p2pkh(0xcc),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        assert_eq!(built.change_index, None);
        assert_eq!(built.transaction.outputs.len(), 1);
        assert_eq!(built.estimated_size, 192);
        assert_eq!(built.fee, 192 + 500);

        // Exactly enough for a 546-sat change output.
        let utxos = [utxo(1, 0, 10_000 + 226 + 546)];
        let built = build_p2pkh_transaction(
            &utxos,
            &payments,
            &p2pkh(0xcc),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        assert_eq!(built.change_index, Some(1));
        assert_eq!(built.transaction.outputs[1].value, 546);
        assert_eq!(built.fee, 226);
    }

    #[test]
    fn build_exact_amount_no_change() {
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: p2pkh(1),
        }];
        let built = build_p2pkh_transaction(
            &[utxo(1, 0, 10_192)],
            &payments,
            &p2pkh(0xcc),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        assert_eq!(built.fee, 192);
        assert_eq!(built.change_index, None);
    }

    #[test]
    fn build_sweep_to_change() {
        let built = build_p2pkh_transaction(
            &[utxo(1, 0, 100_000), utxo(2, 0, 5_000)],
            &[],
            &p2pkh(0xcc),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        // 2 inputs, 1 output: 4 + 1 + 296 + 1 + 34 + 4 = 340.
        assert_eq!(built.fee, 340);
        assert_eq!(built.change_index, Some(0));
        assert_eq!(built.transaction.outputs[0].value, 105_000 - 340);
    }

    #[test]
    fn build_uncompressed_key_uses_larger_inputs() {
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: p2pkh(1),
        }];
        let built = build_p2pkh_transaction(
            &[utxo(1, 0, 20_000)],
            &payments,
            &p2pkh(0xcc),
            PublicKeyFormat::Uncompressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        assert_eq!(built.estimated_size, 226 + 32);
        let mut signed = built.transaction.clone();
        fill_max_unlocking(&mut signed, PublicKeyFormat::Uncompressed);
        assert_eq!(signed.size(), built.estimated_size);
        assert_eq!(built.fee, fee_for_size(signed.size(), 1));
    }

    #[test]
    fn build_errors() {
        let c = PublicKeyFormat::Compressed;
        let change = p2pkh(0xcc);
        let pay = |value| {
            [TxOutput {
                value,
                locking_bytecode: p2pkh(1),
            }]
        };

        assert_eq!(
            build_p2pkh_transaction(&[], &pay(1000), &change, c, FeeRates::STANDARD),
            Err(TxBuildError::NoInputs)
        );

        let u = utxo(1, 0, 10_000);
        assert_eq!(
            build_p2pkh_transaction(&[u, u], &pay(1000), &change, c, FeeRates::STANDARD),
            Err(TxBuildError::DuplicateInput(u.outpoint))
        );

        assert_eq!(
            build_p2pkh_transaction(&[u], &pay(545), &change, c, FeeRates::STANDARD),
            Err(TxBuildError::DustOutput {
                index: 0,
                value: 545,
                threshold: 546
            })
        );

        // 10_000 available; 9_900 + 192 fee required.
        assert_eq!(
            build_p2pkh_transaction(&[u], &pay(9_900), &change, c, FeeRates::STANDARD),
            Err(TxBuildError::InsufficientFunds {
                available: 10_000,
                required: 10_092
            })
        );

        // Sweep where the change would be dust: nothing to send.
        assert_eq!(
            build_p2pkh_transaction(&[utxo(1, 0, 700)], &[], &change, c, FeeRates::STANDARD),
            Err(TxBuildError::NoOutputs)
        );

        // Overflow and MAX_MONEY.
        assert_eq!(
            build_p2pkh_transaction(
                &[utxo(1, 0, u64::MAX), utxo(2, 0, 1)],
                &pay(1000),
                &change,
                c,
                FeeRates::STANDARD,
            ),
            Err(TxBuildError::ValueOutOfRange)
        );
        assert_eq!(
            build_p2pkh_transaction(
                &[utxo(1, 0, MAX_MONEY + 1)],
                &pay(1000),
                &change,
                c,
                FeeRates::STANDARD
            ),
            Err(TxBuildError::ValueOutOfRange)
        );
    }

    #[test]
    fn build_allows_op_return_payment() {
        let payments = [
            TxOutput {
                value: 1000,
                locking_bytecode: p2pkh(1),
            },
            output(0, "6a0b68656c6c6f20776f726c64"),
        ];
        let built = build_p2pkh_transaction(
            &[utxo(1, 0, 10_000)],
            &payments,
            &p2pkh(0xcc),
            PublicKeyFormat::Compressed,
            FeeRates::STANDARD,
        )
        .unwrap();
        assert_eq!(built.change_index, Some(2));
        let mut signed = built.transaction.clone();
        fill_max_unlocking(&mut signed, PublicKeyFormat::Compressed);
        assert_eq!(built.fee, fee_for_size(signed.size(), 1));
    }

    #[test]
    fn build_rejects_invalid_change_locking_bytecode() {
        let c = PublicKeyFormat::Compressed;
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: p2pkh(1),
        }];
        // Test both exact-spend (where change_value would underflow) and surplus.
        for available in [10_192u64, 50_000] {
            for bad_change in [
                hex(""),                           // empty (anyone-can-spend)
                hex("6a"),                         // bare OP_RETURN
                hex("6a0b68656c6c6f20776f726c64"), // push-only OP_RETURN
                hex("6a76"),                       // OP_RETURN + non-push
                hex("00"),                         // push-only OP_0
                hex("51"),                         // push-only OP_1 (anyone-can-spend)
                hex("01ff"),                       // push-only data
            ] {
                assert_eq!(
                    build_p2pkh_transaction(
                        &[utxo(1, 0, available)],
                        &payments,
                        &bad_change,
                        c,
                        FeeRates::STANDARD,
                    ),
                    Err(TxBuildError::InvalidChangeLockingBytecode),
                    "available={available}, change={bad_change:x?}"
                );
            }
        }
    }

    #[test]
    fn build_rejects_cashtokens_prefix_byte() {
        let c = PublicKeyFormat::Compressed;
        let payment = |value, locking_bytecode| TxOutput {
            value,
            locking_bytecode,
        };
        let token_prefixed = [&[PREFIX_TOKEN][..], &p2pkh(0xcc)[..]].concat();

        // Change: a bare prefix byte, and P2PKH behind a prefix byte.
        for bad_change in [vec![PREFIX_TOKEN], token_prefixed.clone()] {
            for available in [10_192u64, 50_000] {
                assert_eq!(
                    build_p2pkh_transaction(
                        &[utxo(1, 0, available)],
                        &[payment(10_000, p2pkh(1))],
                        &bad_change,
                        c,
                        FeeRates::STANDARD,
                    ),
                    Err(TxBuildError::InvalidChangeLockingBytecode),
                    "available={available}, change={bad_change:x?}"
                );
            }
        }

        // Payments: reported by index, and before the dust check.
        let err = build_p2pkh_transaction(
            &[utxo(1, 0, 50_000)],
            &[payment(10_000, p2pkh(1)), payment(10_000, token_prefixed)],
            &p2pkh(0xcc),
            c,
            FeeRates::STANDARD,
        )
        .unwrap_err();
        assert_eq!(err, TxBuildError::TokenPrefixedPayment { index: 1 });
        assert_eq!(
            err.to_string(),
            "Payment 1 locking bytecode starts with the CashTokens prefix byte 0xef; CashTokens outputs are not supported."
        );
        assert_eq!(
            build_p2pkh_transaction(
                &[utxo(1, 0, 50_000)],
                &[payment(0, vec![PREFIX_TOKEN])],
                &p2pkh(0xcc),
                c,
                FeeRates::STANDARD,
            ),
            Err(TxBuildError::TokenPrefixedPayment { index: 0 })
        );

        // 0xef anywhere but the first byte is ordinary data.
        let built = build_p2pkh_transaction(
            &[utxo(1, 0, 50_000)],
            &[payment(10_000, p2pkh(PREFIX_TOKEN))],
            &p2pkh(PREFIX_TOKEN),
            c,
            FeeRates::STANDARD,
        )
        .unwrap();
        assert_eq!(built.change_index, Some(1));
    }

    #[test]
    fn build_zero_fee_exact_spend_omits_zero_change() {
        let payments = [TxOutput {
            value: 10_000,
            locking_bytecode: p2pkh(1),
        }];
        let rates = FeeRates {
            fee_sats_per_byte: 0,
            dust_relay_fee_sats_per_kb: 0,
        };
        let built = build_p2pkh_transaction(
            &[utxo(1, 0, 10_000)],
            &payments,
            &p2pkh(0xcc),
            PublicKeyFormat::Compressed,
            rates,
        )
        .unwrap();
        assert_eq!(built.change_index, None);
        assert_eq!(built.transaction.outputs.len(), 1);
        assert_eq!(built.fee, 0);
    }

    #[test]
    fn size_and_dust_helpers_saturate_instead_of_overflowing() {
        assert_eq!(
            estimate_p2pkh_transaction_size(usize::MAX, &[], PublicKeyFormat::Compressed),
            usize::MAX
        );
        assert_eq!(
            estimate_p2pkh_transaction_size(usize::MAX, &[], PublicKeyFormat::Uncompressed),
            usize::MAX
        );
        assert!(dust_threshold_for_size(usize::MAX, DUST_RELAY_FEE_SATS_PER_KB) > 0);
        assert_eq!(
            dust_threshold_for_size(usize::MAX, u64::MAX),
            u64::MAX / 1000 * 3
        );
    }
}
