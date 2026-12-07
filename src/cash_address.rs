//! CashAddress encoding and decoding, plus P2PKH locking bytecode conversion.
//!
//! Ported from [libauth](https://github.com/bitauth/libauth):
//! - `src/lib/address/cash-address.ts`
//! - `src/lib/address/locking-bytecode.ts` (P2PKH subset)
//!
//! A CashAddress is `prefix:payload`, where the payload is base32 (using the
//! bech32 character set) encoding of `version_byte || hash`, followed by a
//! 40-bit BCH checksum computed over the lower 5 bits of each prefix character,
//! a zero separator, and the payload words.
//!
//! The checksum is *not* the BIP173 bech32 checksum (different generator,
//! length, and prefix expansion), so it is implemented here rather than via the
//! `bech32` crate. It is pure bit manipulation; no elliptic curve math.
//!
//! Like libauth, decoding lower-cases the whole input before parsing, so
//! upper-case addresses are accepted.

use std::fmt;

/// The bech32 character set, indexed by 5-bit value.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Generator coefficients for the CashAddress 40-bit BCH code.
const GENERATORS: [u64; 5] = [
    0x98_f2bc_8e61,
    0x79_b76d_99e2,
    0xf3_3e5f_b3c4,
    0xae_2eab_e2a8,
    0x1e_4f43_e470,
];

/// Number of 5-bit words in the checksum.
const CHECKSUM_WORDS: usize = 8;

const VERSION_RESERVED_BIT_MASK: u8 = 0b1000_0000;
const VERSION_TYPE_BITS_SHIFT: u8 = 3;
const VERSION_TYPE_BITS_MASK: u8 = 0b1111;
const VERSION_LENGTH_BITS_MASK: u8 = 0b111;

/// Payload lengths (in bytes) that a CashAddress version byte can express,
/// indexed by the version byte's 3 length bits.
const SUPPORTED_LENGTHS: [usize; 8] = [20, 24, 28, 32, 40, 48, 56, 64];

/// Length of P2PKH locking bytecode: `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`.
pub const P2PKH_LOCKING_BYTECODE_LENGTH: usize = 25;

const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_PUSHBYTES_20: u8 = 0x14;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_CHECKSIG: u8 = 0xac;

/// Standard CashAddress version bytes (libauth `CashAddressVersionByte`).
pub mod version_byte {
    /// P2PKH, 20-byte payload.
    pub const P2PKH: u8 = 0b0000_0000;
    /// P2SH, 20-byte payload.
    pub const P2SH20: u8 = 0b0000_1000;
    /// P2SH, 32-byte payload.
    pub const P2SH32: u8 = 0b0000_1011;
    /// P2PKH with token support, 20-byte payload.
    pub const P2PKH_WITH_TOKENS: u8 = 0b0001_0000;
    /// P2SH with token support, 20-byte payload.
    pub const P2SH20_WITH_TOKENS: u8 = 0b0001_1000;
    /// P2SH with token support, 32-byte payload.
    pub const P2SH32_WITH_TOKENS: u8 = 0b0001_1011;
}

/// A Bitcoin Cash network, identified by its CashAddress prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    /// `bitcoincash`
    Mainnet,
    /// `bchtest`
    Testnet,
    /// `bchreg`
    Regtest,
}

impl Network {
    /// All networks, in the order libauth tries them when decoding an address
    /// that has no prefix.
    pub const ALL: [Network; 3] = [Network::Mainnet, Network::Testnet, Network::Regtest];

    /// The CashAddress prefix for this network.
    pub const fn prefix(self) -> &'static str {
        match self {
            Network::Mainnet => "bitcoincash",
            Network::Testnet => "bchtest",
            Network::Regtest => "bchreg",
        }
    }

    /// Look up a network by its (lower-case) CashAddress prefix.
    pub fn from_prefix(prefix: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.prefix() == prefix)
    }
}

/// A standardized CashAddress type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CashAddressType {
    /// Pay to Public Key Hash (type bits `0`).
    P2pkh,
    /// Pay to Script Hash (type bits `1`).
    P2sh,
    /// P2PKH with CashTokens support (type bits `2`).
    P2pkhWithTokens,
    /// P2SH with CashTokens support (type bits `3`).
    P2shWithTokens,
}

impl CashAddressType {
    /// The 4 type bits used in the version byte.
    pub const fn type_bits(self) -> u8 {
        match self {
            CashAddressType::P2pkh => 0,
            CashAddressType::P2sh => 1,
            CashAddressType::P2pkhWithTokens => 2,
            CashAddressType::P2shWithTokens => 3,
        }
    }

    /// The standardized type for some type bits, if any.
    pub const fn from_type_bits(type_bits: u8) -> Option<Self> {
        match type_bits {
            0 => Some(CashAddressType::P2pkh),
            1 => Some(CashAddressType::P2sh),
            2 => Some(CashAddressType::P2pkhWithTokens),
            3 => Some(CashAddressType::P2shWithTokens),
            _ => None,
        }
    }
}

/// Why 5-bit words could not be converted back to bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaddingError {
    /// 5 or more bits were left over: an entire extra word of padding.
    HasDisallowedPadding,
    /// The leftover padding bits were not all zero.
    RequiresDisallowedPadding,
}

impl fmt::Display for PaddingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PaddingError::HasDisallowedPadding => {
                "Encountered padding when padding was disallowed."
            }
            PaddingError::RequiresDisallowedPadding => {
                "Encoding requires padding while padding is disallowed."
            }
        })
    }
}

/// CashAddress encoding, decoding, and conversion errors.
///
/// Where libauth has an equivalent error, `Display` produces libauth's exact
/// message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CashAddressError {
    /// The prefix is empty or contains characters other than ASCII lower-case
    /// letters and digits.
    InvalidPrefix(String),
    /// No version byte can express a payload of this many bytes.
    UnsupportedPayloadLength(usize),
    /// Type bits must fit in 4 bits (0..=15).
    InvalidTypeBits(u8),
    /// The address is not of the form `prefix:payload`.
    InvalidFormat(String),
    /// The payload contains characters outside the bech32 character set
    /// (unique, in order of first appearance).
    InvalidCharacters(Vec<char>),
    /// The checksum does not match.
    InvalidChecksum,
    /// The payload words do not regroup cleanly into bytes.
    ImproperPadding(PaddingError),
    /// The version byte has its reserved high bit set.
    ReservedBit,
    /// The payload length differs from the length the version byte declares.
    MismatchedPayloadLength {
        /// Length declared by the version byte.
        expected: usize,
        /// Length of the decoded payload.
        actual: usize,
    },
    /// The type bits are not a standardized CashAddress type.
    UnknownAddressType(u8),
    /// The prefix is not `bitcoincash`, `bchtest` or `bchreg`.
    UnknownNetworkPrefix(String),
    /// The address decoded, but is not a P2PKH address.
    NotP2pkhAddress(CashAddressType),
    /// A P2PKH address whose payload is not a 20-byte hash.
    InvalidP2pkhPayloadLength(usize),
    /// The locking bytecode is not P2PKH.
    NotP2pkhLockingBytecode,
}

impl fmt::Display for CashAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use CashAddressError::*;
        match self {
            InvalidPrefix(prefix) => write!(
                f,
                "CashAddress encoding error: the prefix must be one or more lower-case ASCII letters or digits. Prefix: \"{prefix}\"."
            ),
            UnsupportedPayloadLength(len) => write!(
                f,
                "CashAddress encoding error: a payload of this length can not be encoded as a valid CashAddress. Payload length: {len}."
            ),
            InvalidTypeBits(bits) => write!(
                f,
                "CashAddress encoding error: type bits must be 15 or less. Type bits: {bits}."
            ),
            InvalidFormat(address) => write!(
                f,
                "CashAddress decoding error: CashAddresses should be of the form \"prefix:payload\". Provided address: \"{address}\"."
            ),
            InvalidCharacters(chars) => {
                let list: Vec<String> = chars.iter().map(char::to_string).collect();
                write!(
                    f,
                    "CashAddress decoding error: the payload contains unexpected characters. Invalid characters: {}.",
                    list.join(", ")
                )
            }
            InvalidChecksum => f.write_str(
                "CashAddress decoding error: invalid checksum - please review the address for errors.",
            ),
            ImproperPadding(reason) => write!(
                f,
                "CashAddress decoding error: the payload is improperly padded. {reason}"
            ),
            ReservedBit => f.write_str(
                "CashAddress decoding error: unknown CashAddress version, reserved bit set.",
            ),
            MismatchedPayloadLength { expected, actual } => write!(
                f,
                "CashAddress decoding error: mismatched payload length for specified address version. Version byte indicated a byte length of {expected}, but the payload is {actual} bytes."
            ),
            UnknownAddressType(bits) => write!(
                f,
                "CashAddress decoding error: unknown CashAddress type. Type bit value: {bits}."
            ),
            UnknownNetworkPrefix(prefix) => write!(
                f,
                "CashAddress decoding error: unknown network prefix. Prefix: \"{prefix}\"."
            ),
            NotP2pkhAddress(ty) => write!(
                f,
                "CashAddress conversion error: expected a P2PKH address, found {ty:?}."
            ),
            InvalidP2pkhPayloadLength(len) => write!(
                f,
                "CashAddress conversion error: a P2PKH payload must be 20 bytes. Payload length: {len}."
            ),
            NotP2pkhLockingBytecode => f.write_str(
                "CashAddress encoding error: the locking bytecode is not P2PKH.",
            ),
        }
    }
}

impl std::error::Error for CashAddressError {}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, CashAddressError>;

// ---------------------------------------------------------------------------
// Version byte
// ---------------------------------------------------------------------------

/// Information carried by a version byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionByteInfo {
    /// The 4 type bits.
    pub type_bits: u8,
    /// Payload length in bytes.
    pub length: usize,
}

/// Encode a version byte from type bits (0..=15) and a supported payload
/// length (20, 24, 28, 32, 40, 48, 56 or 64).
pub fn encode_version_byte(type_bits: u8, length: usize) -> Result<u8> {
    if type_bits > VERSION_TYPE_BITS_MASK {
        return Err(CashAddressError::InvalidTypeBits(type_bits));
    }
    let length_bits = SUPPORTED_LENGTHS
        .iter()
        .position(|&l| l == length)
        .ok_or(CashAddressError::UnsupportedPayloadLength(length))?;
    // `position` < 8, so this cast is lossless.
    Ok((type_bits << VERSION_TYPE_BITS_SHIFT) | length_bits as u8)
}

/// Decode a version byte, rejecting one with the reserved bit set.
pub fn decode_version_byte(version: u8) -> Result<VersionByteInfo> {
    if version & VERSION_RESERVED_BIT_MASK != 0 {
        return Err(CashAddressError::ReservedBit);
    }
    Ok(VersionByteInfo {
        type_bits: (version >> VERSION_TYPE_BITS_SHIFT) & VERSION_TYPE_BITS_MASK,
        length: SUPPORTED_LENGTHS[usize::from(version & VERSION_LENGTH_BITS_MASK)],
    })
}

// ---------------------------------------------------------------------------
// Checksum and base32 primitives
// ---------------------------------------------------------------------------

/// The lower 5 bits of each prefix character, as used in the checksum.
fn mask_prefix(prefix: &str) -> impl Iterator<Item = u8> + '_ {
    prefix.bytes().map(|b| b & 0b1_1111)
}

/// The CashAddress BCH-code polynomial modulus over 5-bit words.
fn polymod(words: impl IntoIterator<Item = u8>) -> u64 {
    let mut c: u64 = 1;
    for d in words {
        let c0 = (c >> 35) as u8;
        c = ((c & 0x07_ffff_ffff) << 5) ^ u64::from(d);
        for (i, g) in GENERATORS.iter().enumerate() {
            if c0 & (1 << i) != 0 {
                c ^= g;
            }
        }
    }
    c ^ 1
}

fn checksum_input<'a>(prefix: &'a str, words: &'a [u8]) -> impl Iterator<Item = u8> + 'a {
    mask_prefix(prefix)
        .chain(std::iter::once(0))
        .chain(words.iter().copied())
}

/// Regroup bytes into 5-bit words, zero-padding the final word.
fn bytes_to_words(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = ((acc << 8) | u32::from(b)) & 0xffff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0b1_1111) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 0b1_1111) as u8);
    }
    out
}

/// Regroup 5-bit words into bytes, rejecting any non-zero or excess padding.
fn words_to_bytes(words: &[u8]) -> std::result::Result<Vec<u8>, PaddingError> {
    let mut out = Vec::with_capacity(words.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &w in words {
        acc = ((acc << 5) | u32::from(w)) & 0xffff;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 {
        return Err(PaddingError::HasDisallowedPadding);
    }
    if (acc << (8 - bits)) & 0xff != 0 {
        return Err(PaddingError::RequiresDisallowedPadding);
    }
    Ok(out)
}

fn charset_index(c: u8) -> Option<u8> {
    CHARSET.iter().position(|&x| x == c).map(|i| i as u8)
}

fn is_valid_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Format level: arbitrary prefix and version byte
// ---------------------------------------------------------------------------

/// A decoded CashAddress at the format level: any prefix and version byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedCashAddressFormat {
    /// The (lower-case) prefix.
    pub prefix: String,
    /// The raw version byte.
    pub version: u8,
    /// The payload (hash) bytes.
    pub payload: Vec<u8>,
}

/// Encode a CashAddress with any prefix, version byte and payload. The payload
/// length is not checked against the version byte.
///
/// libauth's `excessiveVersion` error cannot occur here: `version` is a `u8`.
pub fn encode_cash_address_format(prefix: &str, version: u8, payload: &[u8]) -> Result<String> {
    if !is_valid_prefix(prefix) {
        return Err(CashAddressError::InvalidPrefix(prefix.to_owned()));
    }
    let mut data = Vec::with_capacity(payload.len() + 1);
    data.push(version);
    data.extend_from_slice(payload);
    let words = bytes_to_words(&data);

    let checksum = polymod(checksum_input(prefix, &words).chain([0; CHECKSUM_WORDS]));

    let mut address = String::with_capacity(prefix.len() + 1 + words.len() + CHECKSUM_WORDS);
    address.push_str(prefix);
    address.push(':');
    address.extend(words.iter().map(|&w| CHARSET[usize::from(w)] as char));
    address.extend((0..CHECKSUM_WORDS).map(|i| {
        let w = (checksum >> (5 * (CHECKSUM_WORDS - 1 - i))) & 0b1_1111;
        CHARSET[w as usize] as char
    }));
    Ok(address)
}

/// Decode a CashAddress at the format level, checking only the encoding and
/// checksum (not the version byte).
pub fn decode_cash_address_format(address: &str) -> Result<DecodedCashAddressFormat> {
    let lower = address.to_ascii_lowercase();
    let invalid_format = || CashAddressError::InvalidFormat(address.to_owned());

    let mut parts = lower.split(':');
    let (prefix, payload) = match (parts.next(), parts.next(), parts.next()) {
        (Some(p), Some(d), None) if !p.is_empty() && !d.is_empty() => (p, d),
        _ => return Err(invalid_format()),
    };

    let mut invalid: Vec<char> = Vec::new();
    for c in payload.chars() {
        let in_charset = u8::try_from(c).ok().and_then(charset_index).is_some();
        if !in_charset && !invalid.contains(&c) {
            invalid.push(c);
        }
    }
    if !invalid.is_empty() {
        return Err(CashAddressError::InvalidCharacters(invalid));
    }
    // libauth does not restrict the prefix; this crate does, because masking
    // non-ASCII bytes would compute a different checksum than libauth's
    // UTF-16 based masking.
    if !is_valid_prefix(prefix) {
        return Err(invalid_format());
    }

    // Every byte is in the charset (checked above).
    let words: Vec<u8> = payload.bytes().filter_map(charset_index).collect();

    if polymod(checksum_input(prefix, &words)) != 0 {
        return Err(CashAddressError::InvalidChecksum);
    }

    let data_words = &words[..words.len().saturating_sub(CHECKSUM_WORDS)];
    let data = words_to_bytes(data_words).map_err(CashAddressError::ImproperPadding)?;
    let (&version, payload) = data.split_first().ok_or_else(invalid_format)?;

    Ok(DecodedCashAddressFormat {
        prefix: prefix.to_owned(),
        version,
        payload: payload.to_vec(),
    })
}

/// Decode a CashAddress with no prefix by trying each of `prefixes` in turn.
/// Returns the first result whose checksum is valid, or
/// [`CashAddressError::InvalidChecksum`] if none is.
pub fn decode_cash_address_format_without_prefix_from(
    address: &str,
    prefixes: &[&str],
) -> Result<DecodedCashAddressFormat> {
    for prefix in prefixes {
        match decode_cash_address_format(&format!("{prefix}:{address}")) {
            Err(CashAddressError::InvalidChecksum) => continue,
            other => return other,
        }
    }
    Err(CashAddressError::InvalidChecksum)
}

/// Decode a CashAddress with no prefix by trying the mainnet, testnet and
/// regtest prefixes in that order.
pub fn decode_cash_address_format_without_prefix(
    address: &str,
) -> Result<DecodedCashAddressFormat> {
    let prefixes = Network::ALL.map(Network::prefix);
    decode_cash_address_format_without_prefix_from(address, &prefixes)
}

// ---------------------------------------------------------------------------
// Non-standard: any prefix, any type bits, validated length
// ---------------------------------------------------------------------------

/// A decoded CashAddress with any prefix and any type bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedCashAddressNonStandard {
    /// The (lower-case) prefix.
    pub prefix: String,
    /// The 4 type bits from the version byte.
    pub type_bits: u8,
    /// The payload (hash) bytes.
    pub payload: Vec<u8>,
}

/// Encode a CashAddress with any prefix and type bits (0..=15).
pub fn encode_cash_address_non_standard(
    prefix: &str,
    type_bits: u8,
    payload: &[u8],
) -> Result<String> {
    let version = encode_version_byte(type_bits, payload.len())?;
    encode_cash_address_format(prefix, version, payload)
}

/// Decode a CashAddress, validating the version byte and payload length but
/// accepting any prefix and type bits.
pub fn decode_cash_address_non_standard(address: &str) -> Result<DecodedCashAddressNonStandard> {
    let decoded = decode_cash_address_format(address)?;
    let info = decode_version_byte(decoded.version)?;
    if decoded.payload.len() != info.length {
        return Err(CashAddressError::MismatchedPayloadLength {
            expected: info.length,
            actual: decoded.payload.len(),
        });
    }
    Ok(DecodedCashAddressNonStandard {
        prefix: decoded.prefix,
        type_bits: info.type_bits,
        payload: decoded.payload,
    })
}

// ---------------------------------------------------------------------------
// Standard: known network, standardized type
// ---------------------------------------------------------------------------

/// A decoded standard CashAddress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedCashAddress {
    /// The network the prefix identifies.
    pub network: Network,
    /// The address type.
    pub address_type: CashAddressType,
    /// The payload (hash) bytes.
    pub payload: Vec<u8>,
}

/// Encode a standard CashAddress for `network`.
pub fn encode_cash_address(
    network: Network,
    address_type: CashAddressType,
    payload: &[u8],
) -> Result<String> {
    encode_cash_address_non_standard(network.prefix(), address_type.type_bits(), payload)
}

/// Decode a standard CashAddress. The prefix must be `bitcoincash`, `bchtest`
/// or `bchreg`, and the type bits must be a standardized type.
///
/// libauth's `decodeCashAddress` accepts any prefix; this one also maps the
/// prefix to a [`Network`] and rejects unknown ones (checked last, so every
/// other error is reported as libauth reports it).
pub fn decode_cash_address(address: &str) -> Result<DecodedCashAddress> {
    let decoded = decode_cash_address_non_standard(address)?;
    let address_type = CashAddressType::from_type_bits(decoded.type_bits)
        .ok_or(CashAddressError::UnknownAddressType(decoded.type_bits))?;
    let network = Network::from_prefix(&decoded.prefix)
        .ok_or_else(|| CashAddressError::UnknownNetworkPrefix(decoded.prefix.clone()))?;
    Ok(DecodedCashAddress {
        network,
        address_type,
        payload: decoded.payload,
    })
}

// ---------------------------------------------------------------------------
// P2PKH locking bytecode
// ---------------------------------------------------------------------------

/// Encode P2PKH locking bytecode for a 20-byte public key hash:
/// `OP_DUP OP_HASH160 OP_PUSHBYTES_20 <hash> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn encode_p2pkh_locking_bytecode(
    public_key_hash: &[u8; 20],
) -> [u8; P2PKH_LOCKING_BYTECODE_LENGTH] {
    let mut out = [0u8; P2PKH_LOCKING_BYTECODE_LENGTH];
    out[0] = OP_DUP;
    out[1] = OP_HASH160;
    out[2] = OP_PUSHBYTES_20;
    out[3..23].copy_from_slice(public_key_hash);
    out[23] = OP_EQUALVERIFY;
    out[24] = OP_CHECKSIG;
    out
}

/// The public key hash in P2PKH locking bytecode, or `None` if the bytecode
/// is not exactly the P2PKH pattern.
pub fn p2pkh_public_key_hash(bytecode: &[u8]) -> Option<[u8; 20]> {
    match bytecode {
        [
            OP_DUP,
            OP_HASH160,
            OP_PUSHBYTES_20,
            hash @ ..,
            OP_EQUALVERIFY,
            OP_CHECKSIG,
        ] => <[u8; 20]>::try_from(hash).ok(),
        _ => None,
    }
}

/// Encode P2PKH locking bytecode as a CashAddress. With `token_support`, the
/// token-aware P2PKH type (`z...` on mainnet) is used.
pub fn p2pkh_locking_bytecode_to_cash_address(
    bytecode: &[u8],
    network: Network,
    token_support: bool,
) -> Result<String> {
    let hash = p2pkh_public_key_hash(bytecode).ok_or(CashAddressError::NotP2pkhLockingBytecode)?;
    let address_type = if token_support {
        CashAddressType::P2pkhWithTokens
    } else {
        CashAddressType::P2pkh
    };
    encode_cash_address(network, address_type, &hash)
}

/// P2PKH locking bytecode decoded from a CashAddress.
///
/// Note that `token_support: true` (`z...`) only reflects the CashAddress type
/// bit; CashTokens output prefixes and spending token-bearing UTXOs are not
/// supported by [`crate::tx_builder`] or [`crate::sighash_forkid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pkhLockingBytecode {
    /// The network the address belongs to.
    pub network: Network,
    /// Whether the address was the token-aware P2PKH type.
    pub token_support: bool,
    /// The locking bytecode.
    pub bytecode: [u8; P2PKH_LOCKING_BYTECODE_LENGTH],
}

/// Decode a P2PKH CashAddress (plain or token-aware) into its locking
/// bytecode. Any other address type is an error.
pub fn cash_address_to_p2pkh_locking_bytecode(address: &str) -> Result<P2pkhLockingBytecode> {
    let decoded = decode_cash_address(address)?;
    let token_support = match decoded.address_type {
        CashAddressType::P2pkh => false,
        CashAddressType::P2pkhWithTokens => true,
        other => return Err(CashAddressError::NotP2pkhAddress(other)),
    };
    let hash = <[u8; 20]>::try_from(decoded.payload.as_slice())
        .map_err(|_| CashAddressError::InvalidP2pkhPayloadLength(decoded.payload.len()))?;
    Ok(P2pkhLockingBytecode {
        network: decoded.network,
        token_support,
        bytecode: encode_p2pkh_locking_bytecode(&hash),
    })
}

// ---------------------------------------------------------------------------
// Tests: ported from libauth cash-address.spec.ts, fixtures/cashaddr.json and
// locking-bytecode.spec.ts.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use CashAddressError as E;

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd-length hex: {s}");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    fn hash20(s: &str) -> [u8; 20] {
        hex(s).try_into().expect("20 bytes")
    }

    const PAYLOAD_20: &str = "15d16c84669ab46059313bf0747e781f1d13936d";
    const PAYLOAD_32: &str = "978306aa4e02fd06e251b38d2e961f78f4af2ea6524a3e4531126776276a6af1";
    const BITAUTH_ADDRESS: &str =
        "bitauth:qwtcxp42fcp06phz2xec6t5krau0ftew5efy50j9xyfxwa38df40zp58z6t5w";
    const TESTNET_P2PKH: &str = "bchtest:qq2azmyyv6dtgczexyalqar70q036yund53jvfde0x";
    const MAINNET_P2PKH: &str = "bitcoincash:qq2azmyyv6dtgczexyalqar70q036yund54qgw0wg6";
    const MAINNET_P2PKH_TOKENS: &str = "bitcoincash:zq2azmyyv6dtgczexyalqar70q036yund5j2mspghf";
    const REGTEST_P2PKH: &str = "bchreg:qq2azmyyv6dtgczexyalqar70q036yund5tw6gw2vq";

    // --- cash-address.spec.ts: maskCashAddressPrefix -----------------------

    #[test]
    fn mask_cash_address_prefix() {
        let masked: Vec<u8> = mask_prefix("bitcoincash").collect();
        assert_eq!(masked, [2, 9, 20, 3, 15, 9, 14, 3, 1, 19, 8]);
    }

    // --- encodeCashAddressVersionByte ---------------------------------------

    #[test]
    fn encode_cash_address_version_byte() {
        use CashAddressType::*;
        let v = |bits, len| encode_version_byte(bits, len).unwrap();
        assert_eq!(v(P2pkh.type_bits(), 20), version_byte::P2PKH);
        assert_eq!(v(0, 20), version_byte::P2PKH);
        assert_eq!(v(P2sh.type_bits(), 20), version_byte::P2SH20);
        assert_eq!(v(1, 20), version_byte::P2SH20);
        assert_eq!(v(P2sh.type_bits(), 32), version_byte::P2SH32);
        assert_eq!(
            v(P2pkhWithTokens.type_bits(), 20),
            version_byte::P2PKH_WITH_TOKENS
        );
        assert_eq!(
            v(P2shWithTokens.type_bits(), 20),
            version_byte::P2SH20_WITH_TOKENS
        );
        assert_eq!(
            v(P2shWithTokens.type_bits(), 32),
            version_byte::P2SH32_WITH_TOKENS
        );

        assert_eq!(encode_version_byte(16, 20), Err(E::InvalidTypeBits(16)));
        assert_eq!(
            encode_version_byte(0, 21),
            Err(E::UnsupportedPayloadLength(21))
        );
    }

    // --- decodeCashAddressVersionByte ---------------------------------------

    #[test]
    fn decode_cash_address_version_byte() {
        let info = |type_bits, length| Ok(VersionByteInfo { type_bits, length });
        assert_eq!(decode_version_byte(version_byte::P2PKH), info(0, 20));
        assert_eq!(decode_version_byte(version_byte::P2SH20), info(1, 20));
        assert_eq!(decode_version_byte(version_byte::P2SH32), info(1, 32));
        assert_eq!(decode_version_byte(0b1000_0000), Err(E::ReservedBit));
        assert_eq!(
            decode_version_byte(version_byte::P2PKH_WITH_TOKENS),
            info(2, 20)
        );
        assert_eq!(
            decode_version_byte(version_byte::P2SH20_WITH_TOKENS),
            info(3, 20)
        );
        assert_eq!(
            decode_version_byte(version_byte::P2SH32_WITH_TOKENS),
            info(3, 32)
        );
        assert_eq!(decode_version_byte(0b0100_0011), info(8, 32));
        assert_eq!(decode_version_byte(0b0111_1111), info(15, 64));
    }

    // --- encodeCashAddressFormat: works --------------------------------------

    #[test]
    fn encode_cash_address_format_works() {
        let version = encode_version_byte(0, 32).unwrap();
        assert_eq!(
            encode_cash_address_format("bitauth", version, &hex(PAYLOAD_32)).unwrap(),
            BITAUTH_ADDRESS
        );
        // libauth's `version: 256` case is unrepresentable: `version` is a u8.

        // Prefix validation (not in libauth).
        assert_eq!(
            encode_cash_address_format("", 0, &hex(PAYLOAD_20)),
            Err(E::InvalidPrefix(String::new()))
        );
        assert_eq!(
            encode_cash_address_format("BitcoinCash", 0, &hex(PAYLOAD_20)),
            Err(E::InvalidPrefix("BitcoinCash".into()))
        );
        assert_eq!(
            encode_cash_address_format("a:b", 0, &hex(PAYLOAD_20)),
            Err(E::InvalidPrefix("a:b".into()))
        );
    }

    // --- encodeCashAddress: works --------------------------------------------

    #[test]
    fn encode_cash_address_works() {
        use CashAddressType::*;
        let payload = hex(PAYLOAD_20);
        assert_eq!(
            encode_cash_address(Network::Testnet, P2pkh, &payload).unwrap(),
            TESTNET_P2PKH
        );
        assert_eq!(
            encode_cash_address(Network::Mainnet, P2pkh, &payload).unwrap(),
            MAINNET_P2PKH
        );
        assert_eq!(
            encode_cash_address(Network::Mainnet, P2pkhWithTokens, &payload).unwrap(),
            MAINNET_P2PKH_TOKENS
        );
        assert_eq!(
            encode_cash_address(Network::Regtest, P2pkh, &payload).unwrap(),
            REGTEST_P2PKH
        );

        let err = encode_cash_address(Network::Mainnet, P2sh, &hex("97")).unwrap_err();
        assert_eq!(err, E::UnsupportedPayloadLength(1));
        assert_eq!(
            err.to_string(),
            "CashAddress encoding error: a payload of this length can not be encoded as a valid CashAddress. Payload length: 1."
        );
    }

    // --- encodeCashAddressNonStandard: works ---------------------------------

    #[test]
    fn encode_cash_address_non_standard_works() {
        let payload = hex(PAYLOAD_20);
        assert_eq!(
            encode_cash_address_non_standard(
                "bchtest",
                CashAddressType::P2pkh.type_bits(),
                &payload
            )
            .unwrap(),
            TESTNET_P2PKH
        );
        assert_eq!(
            encode_cash_address_non_standard("bchtest", 0, &payload).unwrap(),
            TESTNET_P2PKH
        );
        assert_eq!(
            encode_cash_address_non_standard("bchtest", 1, &hex("97")),
            Err(E::UnsupportedPayloadLength(1))
        );
    }

    // --- decodeCashAddress, decodeCashAddressFormat: works -------------------

    #[test]
    fn decode_cash_address_works() {
        let payload = hex(PAYLOAD_20);
        let expect = |network| DecodedCashAddress {
            network,
            address_type: CashAddressType::P2pkh,
            payload: payload.clone(),
        };
        assert_eq!(
            decode_cash_address(TESTNET_P2PKH).unwrap(),
            expect(Network::Testnet)
        );
        assert_eq!(
            decode_cash_address(MAINNET_P2PKH).unwrap(),
            expect(Network::Mainnet)
        );
        assert_eq!(
            decode_cash_address(REGTEST_P2PKH).unwrap(),
            expect(Network::Regtest)
        );
        assert_eq!(
            decode_cash_address(MAINNET_P2PKH_TOKENS).unwrap(),
            DecodedCashAddress {
                network: Network::Mainnet,
                address_type: CashAddressType::P2pkhWithTokens,
                payload: payload.clone(),
            }
        );

        assert_eq!(
            decode_cash_address_format(BITAUTH_ADDRESS).unwrap(),
            DecodedCashAddressFormat {
                prefix: "bitauth".into(),
                version: encode_version_byte(0, 32).unwrap(),
                payload: hex(PAYLOAD_32),
            }
        );
    }

    #[test]
    fn decode_cash_address_errors() {
        let no_prefix = ":qwtcxp42fcp06phz2xec6t5krau0ftew5efy50j9xyfxwa38df40zp58z6t5w";
        let err = decode_cash_address_format(no_prefix).unwrap_err();
        assert_eq!(err, E::InvalidFormat(no_prefix.into()));
        assert_eq!(
            err.to_string(),
            format!(
                "CashAddress decoding error: CashAddresses should be of the form \"prefix:payload\". Provided address: \"{no_prefix}\"."
            )
        );

        let broken = E::InvalidCharacters(vec!['b', 'o']);
        assert_eq!(decode_cash_address("prefix:broken").unwrap_err(), broken);
        assert_eq!(
            decode_cash_address_format("prefix:broken").unwrap_err(),
            broken
        );
        assert_eq!(
            broken.to_string(),
            "CashAddress decoding error: the payload contains unexpected characters. Invalid characters: b, o."
        );

        // cspell: disable-next-line
        let err = decode_cash_address_format("verybroken:lll30n6j98m5").unwrap_err();
        assert_eq!(
            err,
            E::ImproperPadding(PaddingError::RequiresDisallowedPadding)
        );
        assert_eq!(
            err.to_string(),
            "CashAddress decoding error: the payload is improperly padded. Encoding requires padding while padding is disallowed."
        );

        // cspell: disable-next-line
        let err = decode_cash_address_format("bchtest:testnetaddress4d6njnut").unwrap_err();
        assert_eq!(err, E::ImproperPadding(PaddingError::HasDisallowedPadding));
        assert_eq!(
            err.to_string(),
            "CashAddress decoding error: the payload is improperly padded. Encountered padding when padding was disallowed."
        );

        let err =
            decode_cash_address("bchreg:555555555555555555555555555555555555555555555udxmlmrz")
                .unwrap_err();
        assert_eq!(err, E::ReservedBit);
        assert_eq!(
            err.to_string(),
            "CashAddress decoding error: unknown CashAddress version, reserved bit set."
        );

        let err = decode_cash_address("bitcoincash:qu2azmyyv6dtgczexyalqar70q036yund53an46hf6")
            .unwrap_err();
        assert_eq!(
            err,
            E::MismatchedPayloadLength {
                expected: 64,
                actual: 20
            }
        );
        assert_eq!(
            err.to_string(),
            "CashAddress decoding error: mismatched payload length for specified address version. Version byte indicated a byte length of 64, but the payload is 20 bytes."
        );
    }

    #[test]
    fn decode_cash_address_rejects_bad_checksum_and_unknown_types() {
        // Last character changed.
        assert_eq!(
            decode_cash_address("bitcoincash:qq2azmyyv6dtgczexyalqar70q036yund54qgw0wg7"),
            Err(E::InvalidChecksum)
        );
        // Valid on mainnet, so the checksum fails under the testnet prefix.
        assert_eq!(
            decode_cash_address("bchtest:qq2azmyyv6dtgczexyalqar70q036yund54qgw0wg6"),
            Err(E::InvalidChecksum)
        );
        // Type bits 15 from the fixture: valid format, not a standard type.
        assert_eq!(
            decode_cash_address("prefix:0r6m7j9njldwwzlg9v7v53unlr4jkmx6ey3qnjwsrf"),
            Err(E::UnknownAddressType(15))
        );
        // Standard type, but not a known network.
        assert_eq!(
            decode_cash_address("pref:pr6m7j9njldwwzlg9v7v53unlr4jkmx6ey65nvtks5"),
            Err(E::UnknownNetworkPrefix("pref".into()))
        );
        assert!(matches!(
            decode_cash_address("bitcoincash:qq2:x"),
            Err(E::InvalidFormat(_))
        ));
        assert!(matches!(
            decode_cash_address(MAINNET_P2PKH.split(':').nth(1).unwrap()),
            Err(E::InvalidFormat(_))
        ));
    }

    #[test]
    fn decode_accepts_upper_case_like_libauth() {
        let upper = MAINNET_P2PKH.to_ascii_uppercase();
        assert_eq!(
            decode_cash_address(&upper).unwrap().payload,
            hex(PAYLOAD_20)
        );
    }

    // --- CashAddress test vectors (fixtures/cashaddr.json) -------------------

    /// `(cashaddr, type bits, payload hex)` from libauth
    /// `src/lib/address/fixtures/cashaddr.json`.
    #[rustfmt::skip]
    const CASHADDR_VECTORS: &[(&str, u8, &str)] = &[
        ("bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2", 0, "f5bf48b397dae70be82b3cca4793f8eb2b6cdac9"),
        ("bitcoincash:zr6m7j9njldwwzlg9v7v53unlr4jkmx6eycnjehshe", 2, "f5bf48b397dae70be82b3cca4793f8eb2b6cdac9"),
        ("bchtest:pr6m7j9njldwwzlg9v7v53unlr4jkmx6eyvwc0uz5t", 1, "f5bf48b397dae70be82b3cca4793f8eb2b6cdac9"),
        ("pref:pr6m7j9njldwwzlg9v7v53unlr4jkmx6ey65nvtks5", 1, "f5bf48b397dae70be82b3cca4793f8eb2b6cdac9"),
        ("prefix:0r6m7j9njldwwzlg9v7v53unlr4jkmx6ey3qnjwsrf", 15, "f5bf48b397dae70be82b3cca4793f8eb2b6cdac9"),
        ("bitcoincash:qr7fzmep8g7h7ymfxy74lgc0v950j3r2959lhtxxsl", 0, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("bitcoincash:zr7fzmep8g7h7ymfxy74lgc0v950j3r295z4y4gq0v", 2, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("bchtest:qr7fzmep8g7h7ymfxy74lgc0v950j3r295pdnvy3hr", 0, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("bchtest:zr7fzmep8g7h7ymfxy74lgc0v950j3r295x8qj2hgs", 2, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("bchreg:qr7fzmep8g7h7ymfxy74lgc0v950j3r295m39d8z59", 0, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("bchreg:zr7fzmep8g7h7ymfxy74lgc0v950j3r295umknfytk", 2, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("prefix:qr7fzmep8g7h7ymfxy74lgc0v950j3r295fu6e430r", 0, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("prefix:zr7fzmep8g7h7ymfxy74lgc0v950j3r295wkf8mhss", 2, "fc916f213a3d7f1369313d5fa30f6168f9446a2d"),
        ("bitcoincash:qpagr634w55t4wp56ftxx53xukhqgl24yse53qxdge", 0, "7a81ea357528bab834d256635226e5ae047d5524"),
        ("bitcoincash:zpagr634w55t4wp56ftxx53xukhqgl24ys77z7gth2", 2, "7a81ea357528bab834d256635226e5ae047d5524"),
        ("bitcoincash:qq9l9e2dgkx0hp43qm3c3h252e9euugrfc6vlt3r9e", 0, "0bf2e54d458cfb86b106e388dd54564b9e71034e"),
        ("bitcoincash:zq9l9e2dgkx0hp43qm3c3h252e9euugrfcaxv4l962", 2, "0bf2e54d458cfb86b106e388dd54564b9e71034e"),
        ("bitcoincash:qre24q38ghy6k3pegpyvtxahu8q8hqmxmqqn28z85p", 0, "f2aa822745c9ab44394048c59bb7e1c07b8366d8"),
        ("bitcoincash:zre24q38ghy6k3pegpyvtxahu8q8hqmxmq8eeevptj", 2, "f2aa822745c9ab44394048c59bb7e1c07b8366d8"),
        ("bitcoincash:qz7xc0vl85nck65ffrsx5wvewjznp9lflgktxc5878", 0, "bc6c3d9f3d278b6a8948e06a399974853097e9fa"),
        ("bitcoincash:zz7xc0vl85nck65ffrsx5wvewjznp9lflg3p4x6pp5", 2, "bc6c3d9f3d278b6a8948e06a399974853097e9fa"),
        ("bitcoincash:ppawqn2h74a4t50phuza84kdp3794pq3ccvm92p8sh", 1, "7ae04d57f57b55d1e1bf05d3d6cd0c7c5a8411c6"),
        ("bitcoincash:rpawqn2h74a4t50phuza84kdp3794pq3cct3k50p0y", 3, "7ae04d57f57b55d1e1bf05d3d6cd0c7c5a8411c6"),
        ("bitcoincash:pqv53dwyatxse2xh7nnlqhyr6ryjgfdtagkd4vc388", 1, "1948b5c4eacd0ca8d7f4e7f05c83d0c92425abea"),
        ("bitcoincash:rqv53dwyatxse2xh7nnlqhyr6ryjgfdtag38xjkhc5", 3, "1948b5c4eacd0ca8d7f4e7f05c83d0c92425abea"),
        ("bitcoincash:prseh0a4aejjcewhc665wjqhppgwrz2lw5txgn666a", 1, "e19bbfb5ee652c65d7c6b54748170850e1895f75"),
        ("bitcoincash:rrseh0a4aejjcewhc665wjqhppgwrz2lw5vvmd5u9w", 3, "e19bbfb5ee652c65d7c6b54748170850e1895f75"),
        ("bitcoincash:pzltaslh7xnrsxeqm7qtvh0v53n3gfk0v5wwf6d7j4", 1, "bebec3f7f1a6381b20df80b65deca4671426cf65"),
        ("bitcoincash:rzltaslh7xnrsxeqm7qtvh0v53n3gfk0v5fy6yrcdx", 3, "bebec3f7f1a6381b20df80b65deca4671426cf65"),
        ("bitcoincash:pvqqqqqqqqqqqqqqqqqqqqqqzg69v7ysqqqqqqqqqqqqqqqqqqqqqpkp7fqn0", 1, "0000000000000000000000000000123456789000000000000000000000000000"),
        ("bitcoincash:rvqqqqqqqqqqqqqqqqqqqqqqzg69v7ysqqqqqqqqqqqqqqqqqqqqqn9alsp2y", 3, "0000000000000000000000000000123456789000000000000000000000000000"),
        ("bitcoincash:pdzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3jh2p5nn", 1, "4444444444444444444444444444444444444444444444444444444444444444"),
        ("bitcoincash:rdzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygrpttc42c", 3, "4444444444444444444444444444444444444444444444444444444444444444"),
        ("bitcoincash:pwyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsh3sujgcr", 1, "8888888888888888888888888888888888888888888888888888888888888888"),
        ("bitcoincash:rwyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9zvatfpg", 3, "8888888888888888888888888888888888888888888888888888888888888888"),
        ("bitcoincash:p0xvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvcm6gz4t77", 1, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
        ("bitcoincash:r0xvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvcff5rv284", 3, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
        ("bitcoincash:p0llllllllllllllllllllllllllllllllllllllllllllllllll7x3vthu35", 1, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ("bitcoincash:r0llllllllllllllllllllllllllllllllllllllllllllllllll75zs2wagl", 3, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ("bitcoincash:q9adhakpwzztepkpwp5z0dq62m6u5v5xtyj7j3h2ws4mr9g0", 0, "7adbf6c17084bc86c1706827b41a56f5ca32865925e946ea"),
        ("bchtest:p9adhakpwzztepkpwp5z0dq62m6u5v5xtyj7j3h2u94tsynr", 1, "7adbf6c17084bc86c1706827b41a56f5ca32865925e946ea"),
        ("pref:p9adhakpwzztepkpwp5z0dq62m6u5v5xtyj7j3h2khlwwk5v", 1, "7adbf6c17084bc86c1706827b41a56f5ca32865925e946ea"),
        ("prefix:09adhakpwzztepkpwp5z0dq62m6u5v5xtyj7j3h2p29kc2lp", 15, "7adbf6c17084bc86c1706827b41a56f5ca32865925e946ea"),
        ("bitcoincash:qgagf7w02x4wnz3mkwnchut2vxphjzccwxgjvvjmlsxqwkcw59jxxuz", 0, "3a84f9cf51aae98a3bb3a78bf16a6183790b18719126325bfc0c075b"),
        ("bchtest:pgagf7w02x4wnz3mkwnchut2vxphjzccwxgjvvjmlsxqwkcvs7md7wt", 1, "3a84f9cf51aae98a3bb3a78bf16a6183790b18719126325bfc0c075b"),
        ("pref:pgagf7w02x4wnz3mkwnchut2vxphjzccwxgjvvjmlsxqwkcrsr6gzkn", 1, "3a84f9cf51aae98a3bb3a78bf16a6183790b18719126325bfc0c075b"),
        ("prefix:0gagf7w02x4wnz3mkwnchut2vxphjzccwxgjvvjmlsxqwkc5djw8s9g", 15, "3a84f9cf51aae98a3bb3a78bf16a6183790b18719126325bfc0c075b"),
        ("bitcoincash:qvch8mmxy0rtfrlarg7ucrxxfzds5pamg73h7370aa87d80gyhqxq5nlegake", 0, "3173ef6623c6b48ffd1a3dcc0cc6489b0a07bb47a37f47cfef4fe69de825c060"),
        ("bchtest:pvch8mmxy0rtfrlarg7ucrxxfzds5pamg73h7370aa87d80gyhqxq7fqng6m6", 1, "3173ef6623c6b48ffd1a3dcc0cc6489b0a07bb47a37f47cfef4fe69de825c060"),
        ("pref:pvch8mmxy0rtfrlarg7ucrxxfzds5pamg73h7370aa87d80gyhqxq4k9m7qf9", 1, "3173ef6623c6b48ffd1a3dcc0cc6489b0a07bb47a37f47cfef4fe69de825c060"),
        ("prefix:0vch8mmxy0rtfrlarg7ucrxxfzds5pamg73h7370aa87d80gyhqxqsh6jgp6w", 15, "3173ef6623c6b48ffd1a3dcc0cc6489b0a07bb47a37f47cfef4fe69de825c060"),
        ("bitcoincash:qnq8zwpj8cq05n7pytfmskuk9r4gzzel8qtsvwz79zdskftrzxtar994cgutavfklv39gr3uvz", 0, "c07138323e00fa4fc122d3b85b9628ea810b3f381706385e289b0b25631197d194b5c238beb136fb"),
        ("bchtest:pnq8zwpj8cq05n7pytfmskuk9r4gzzel8qtsvwz79zdskftrzxtar994cgutavfklvmgm6ynej", 1, "c07138323e00fa4fc122d3b85b9628ea810b3f381706385e289b0b25631197d194b5c238beb136fb"),
        ("pref:pnq8zwpj8cq05n7pytfmskuk9r4gzzel8qtsvwz79zdskftrzxtar994cgutavfklv0vx5z0w3", 1, "c07138323e00fa4fc122d3b85b9628ea810b3f381706385e289b0b25631197d194b5c238beb136fb"),
        ("prefix:0nq8zwpj8cq05n7pytfmskuk9r4gzzel8qtsvwz79zdskftrzxtar994cgutavfklvwsvctzqy", 15, "c07138323e00fa4fc122d3b85b9628ea810b3f381706385e289b0b25631197d194b5c238beb136fb"),
        ("bitcoincash:qh3krj5607v3qlqh5c3wq3lrw3wnuxw0sp8dv0zugrrt5a3kj6ucysfz8kxwv2k53krr7n933jfsunqex2w82sl", 0, "e361ca9a7f99107c17a622e047e3745d3e19cf804ed63c5c40c6ba763696b98241223d8ce62ad48d863f4cb18c930e4c"),
        ("bchtest:ph3krj5607v3qlqh5c3wq3lrw3wnuxw0sp8dv0zugrrt5a3kj6ucysfz8kxwv2k53krr7n933jfsunqnzf7mt6x", 1, "e361ca9a7f99107c17a622e047e3745d3e19cf804ed63c5c40c6ba763696b98241223d8ce62ad48d863f4cb18c930e4c"),
        ("pref:ph3krj5607v3qlqh5c3wq3lrw3wnuxw0sp8dv0zugrrt5a3kj6ucysfz8kxwv2k53krr7n933jfsunqjntdfcwg", 1, "e361ca9a7f99107c17a622e047e3745d3e19cf804ed63c5c40c6ba763696b98241223d8ce62ad48d863f4cb18c930e4c"),
        ("prefix:0h3krj5607v3qlqh5c3wq3lrw3wnuxw0sp8dv0zugrrt5a3kj6ucysfz8kxwv2k53krr7n933jfsunqakcssnmn", 15, "e361ca9a7f99107c17a622e047e3745d3e19cf804ed63c5c40c6ba763696b98241223d8ce62ad48d863f4cb18c930e4c"),
        ("bitcoincash:qmvl5lzvdm6km38lgga64ek5jhdl7e3aqd9895wu04fvhlnare5937w4ywkq57juxsrhvw8ym5d8qx7sz7zz0zvcypqscw8jd03f", 0, "d9fa7c4c6ef56dc4ff423baae6d495dbff663d034a72d1dc7d52cbfe7d1e6858f9d523ac0a7a5c34077638e4dd1a701bd017842789982041"),
        ("bchtest:pmvl5lzvdm6km38lgga64ek5jhdl7e3aqd9895wu04fvhlnare5937w4ywkq57juxsrhvw8ym5d8qx7sz7zz0zvcypqs6kgdsg2g", 1, "d9fa7c4c6ef56dc4ff423baae6d495dbff663d034a72d1dc7d52cbfe7d1e6858f9d523ac0a7a5c34077638e4dd1a701bd017842789982041"),
        ("pref:pmvl5lzvdm6km38lgga64ek5jhdl7e3aqd9895wu04fvhlnare5937w4ywkq57juxsrhvw8ym5d8qx7sz7zz0zvcypqsammyqffl", 1, "d9fa7c4c6ef56dc4ff423baae6d495dbff663d034a72d1dc7d52cbfe7d1e6858f9d523ac0a7a5c34077638e4dd1a701bd017842789982041"),
        ("prefix:0mvl5lzvdm6km38lgga64ek5jhdl7e3aqd9895wu04fvhlnare5937w4ywkq57juxsrhvw8ym5d8qx7sz7zz0zvcypqsgjrqpnw8", 15, "d9fa7c4c6ef56dc4ff423baae6d495dbff663d034a72d1dc7d52cbfe7d1e6858f9d523ac0a7a5c34077638e4dd1a701bd017842789982041"),
        ("bitcoincash:qlg0x333p4238k0qrc5ej7rzfw5g8e4a4r6vvzyrcy8j3s5k0en7calvclhw46hudk5flttj6ydvjc0pv3nchp52amk97tqa5zygg96mtky5sv5w", 0, "d0f346310d5513d9e01e299978624ba883e6bda8f4c60883c10f28c2967e67ec77ecc7eeeaeafc6da89fad72d11ac961e164678b868aeeec5f2c1da08884175b"),
        ("bchtest:plg0x333p4238k0qrc5ej7rzfw5g8e4a4r6vvzyrcy8j3s5k0en7calvclhw46hudk5flttj6ydvjc0pv3nchp52amk97tqa5zygg96mc773cwez", 1, "d0f346310d5513d9e01e299978624ba883e6bda8f4c60883c10f28c2967e67ec77ecc7eeeaeafc6da89fad72d11ac961e164678b868aeeec5f2c1da08884175b"),
        ("pref:plg0x333p4238k0qrc5ej7rzfw5g8e4a4r6vvzyrcy8j3s5k0en7calvclhw46hudk5flttj6ydvjc0pv3nchp52amk97tqa5zygg96mg7pj3lh8", 1, "d0f346310d5513d9e01e299978624ba883e6bda8f4c60883c10f28c2967e67ec77ecc7eeeaeafc6da89fad72d11ac961e164678b868aeeec5f2c1da08884175b"),
        ("prefix:0lg0x333p4238k0qrc5ej7rzfw5g8e4a4r6vvzyrcy8j3s5k0en7calvclhw46hudk5flttj6ydvjc0pv3nchp52amk97tqa5zygg96ms92w6845", 15, "d0f346310d5513d9e01e299978624ba883e6bda8f4c60883c10f28c2967e67ec77ecc7eeeaeafc6da89fad72d11ac961e164678b868aeeec5f2c1da08884175b"),
    ];

    #[test]
    fn cash_address_test_vectors() {
        assert_eq!(CASHADDR_VECTORS.len(), 67);
        for &(cashaddr, type_bits, payload_hex) in CASHADDR_VECTORS {
            let payload = hex(payload_hex);
            let prefix = cashaddr.split(':').next().unwrap();
            let version = encode_version_byte(type_bits, payload.len()).unwrap();
            assert_eq!(
                encode_cash_address_format(prefix, version, &payload).unwrap(),
                cashaddr,
                "encode {cashaddr}"
            );
            assert_eq!(
                decode_cash_address_non_standard(cashaddr).unwrap(),
                DecodedCashAddressNonStandard {
                    prefix: prefix.to_owned(),
                    type_bits,
                    payload,
                },
                "decode {cashaddr}"
            );
        }
    }

    // --- decodeCashAddressWithoutPrefix --------------------------------------

    #[test]
    fn decode_cash_address_without_prefix() {
        let payload = hex(PAYLOAD_20);
        let expect = |prefix: &str| DecodedCashAddressFormat {
            prefix: prefix.into(),
            version: 0,
            payload: payload.clone(),
        };
        assert_eq!(
            decode_cash_address_format_without_prefix("qq2azmyyv6dtgczexyalqar70q036yund53jvfde0x"),
            Ok(expect("bchtest"))
        );
        assert_eq!(
            decode_cash_address_format_without_prefix("qq2azmyyv6dtgczexyalqar70q036yund54qgw0wg6"),
            Ok(expect("bitcoincash"))
        );
        assert_eq!(
            decode_cash_address_format_without_prefix("qq2azmyyv6dtgczexyalqar70q036yund5tw6gw2vq"),
            Ok(expect("bchreg"))
        );
        assert_eq!(
            decode_cash_address_format_without_prefix_from(
                "qwtcxp42fcp06phz2xec6t5krau0ftew5efy50j9xyfxwa38df40zp58z6t5w",
                &["bitauth"],
            ),
            Ok(DecodedCashAddressFormat {
                prefix: "bitauth".into(),
                version: encode_version_byte(0, 32).unwrap(),
                payload: hex(PAYLOAD_32),
            })
        );
        assert_eq!(
            // cspell: disable-next-line
            decode_cash_address_format_without_prefix_from("qwtcxp42fcp06phz", &["bitauth"]),
            Err(E::InvalidChecksum)
        );
    }

    // --- [fast-check] round trips, as deterministic pseudo-random loops ------

    /// xorshift64*: deterministic, dependency-free test input generator.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| self.next() as u8).collect()
        }
        /// 1 to 50 lower-case letters, like libauth's `lowercaseLetter` arbitrary.
        fn prefix(&mut self) -> String {
            let len = 1 + self.below(50) as usize;
            (0..len)
                .map(|_| (b'a' + self.below(26) as u8) as char)
                .collect()
        }
    }

    const ROUND_TRIP_CASES: usize = 100;

    #[test]
    fn round_trip_format() {
        let mut rng = Rng(0x5eed_0001);
        for &len in &SUPPORTED_LENGTHS {
            for _ in 0..ROUND_TRIP_CASES {
                let prefix = rng.prefix();
                let version = rng.next() as u8;
                let payload = rng.bytes(len);
                let address = encode_cash_address_format(&prefix, version, &payload).unwrap();
                assert_eq!(
                    decode_cash_address_format(&address).unwrap(),
                    DecodedCashAddressFormat {
                        prefix,
                        version,
                        payload
                    }
                );
            }
        }
    }

    #[test]
    fn round_trip_non_standard() {
        let mut rng = Rng(0x5eed_0002);
        for &len in &SUPPORTED_LENGTHS {
            for _ in 0..ROUND_TRIP_CASES {
                let prefix = rng.prefix();
                let type_bits = rng.below(16) as u8;
                let payload = rng.bytes(len);
                let address =
                    encode_cash_address_non_standard(&prefix, type_bits, &payload).unwrap();
                assert_eq!(
                    decode_cash_address_non_standard(&address).unwrap(),
                    DecodedCashAddressNonStandard {
                        prefix,
                        type_bits,
                        payload
                    }
                );
            }
        }
    }

    #[test]
    fn round_trip_standard() {
        use CashAddressType::*;
        let types = [P2pkh, P2sh, P2pkhWithTokens, P2shWithTokens];
        let mut rng = Rng(0x5eed_0003);
        for &len in &SUPPORTED_LENGTHS {
            for _ in 0..ROUND_TRIP_CASES {
                let network = Network::ALL[rng.below(3) as usize];
                let address_type = types[rng.below(4) as usize];
                let payload = rng.bytes(len);
                let address = encode_cash_address(network, address_type, &payload).unwrap();
                assert_eq!(
                    decode_cash_address(&address).unwrap(),
                    DecodedCashAddress {
                        network,
                        address_type,
                        payload
                    }
                );
            }
        }
    }

    // --- locking-bytecode.spec.ts: P2PKH -------------------------------------

    #[test]
    fn locking_bytecode_to_address_contents_p2pkh() {
        let p2pkh = hex("76a91465a16059864a2fdbc7c99a4723a8395bc6f188eb88ac");
        let hash = hash20("65a16059864a2fdbc7c99a4723a8395bc6f188eb");
        assert_eq!(p2pkh_public_key_hash(&p2pkh), Some(hash));
        assert_eq!(
            encode_p2pkh_locking_bytecode(&hash).as_slice(),
            p2pkh.as_slice()
        );
    }

    #[test]
    fn locking_bytecode_not_p2pkh() {
        // "almostP2pkh": right opcodes, wrong push length.
        assert_eq!(p2pkh_public_key_hash(&hex("76a9010088ac")), None);
        // P2SH20.
        assert_eq!(
            p2pkh_public_key_hash(&hex("a91474f209f6ea907e2ea48f74fae05782ae8a66525787")),
            None
        );
        // Genesis coinbase P2PK (libauth: noTypeBitsValueStandardizedForP2pk).
        let p2pk = hex(
            "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac",
        );
        assert_eq!(
            p2pkh_locking_bytecode_to_cash_address(&p2pk, Network::Mainnet, false),
            Err(E::NotP2pkhLockingBytecode)
        );
        // P2PKH with a trailing byte.
        let mut long = hex("76a91465a16059864a2fdbc7c99a4723a8395bc6f188eb88ac");
        long.push(0);
        assert_eq!(p2pkh_public_key_hash(&long), None);
    }

    #[test]
    fn cash_address_to_locking_bytecode_round_trip_p2pkh() {
        let p2pkh = hex("76a914fc916f213a3d7f1369313d5fa30f6168f9446a2d88ac");
        let address = "bitcoincash:qr7fzmep8g7h7ymfxy74lgc0v950j3r2959lhtxxsl";
        let token_address = "bitcoincash:zr7fzmep8g7h7ymfxy74lgc0v950j3r295z4y4gq0v";

        assert_eq!(
            p2pkh_locking_bytecode_to_cash_address(&p2pkh, Network::Mainnet, false).unwrap(),
            address
        );
        assert_eq!(
            p2pkh_locking_bytecode_to_cash_address(&p2pkh, Network::Mainnet, true).unwrap(),
            token_address
        );
        assert_eq!(
            cash_address_to_p2pkh_locking_bytecode(address).unwrap(),
            P2pkhLockingBytecode {
                network: Network::Mainnet,
                token_support: false,
                bytecode: p2pkh.clone().try_into().unwrap(),
            }
        );
        assert_eq!(
            cash_address_to_p2pkh_locking_bytecode(token_address).unwrap(),
            P2pkhLockingBytecode {
                network: Network::Mainnet,
                token_support: true,
                bytecode: p2pkh.try_into().unwrap(),
            }
        );
    }

    /// `cashVectors` from locking-bytecode.spec.ts (P2PKH entries).
    #[test]
    fn cash_vectors_p2pkh() {
        let vectors = [
            (
                "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
                "76a91476a04053bda0a88bda5177b86a15c3b29f55987388ac",
            ),
            (
                "bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy",
                "76a914cb481232299cd5743151ac4b2d63ae198e7bb0a988ac",
            ),
            (
                "bitcoincash:qqq3728yw0y47sqn6l2na30mcw6zm78dzqre909m2r",
                "76a914011f28e473c95f4013d7d53ec5fbc3b42df8ed1088ac",
            ),
        ];
        for (address, bytecode_hex) in vectors {
            let bytecode = hex(bytecode_hex);
            let decoded = cash_address_to_p2pkh_locking_bytecode(address).unwrap();
            assert_eq!(decoded.network, Network::Mainnet);
            assert!(!decoded.token_support);
            assert_eq!(
                decoded.bytecode.as_slice(),
                bytecode.as_slice(),
                "{address}"
            );
            assert_eq!(
                p2pkh_locking_bytecode_to_cash_address(&bytecode, Network::Mainnet, false).unwrap(),
                address
            );
        }
    }

    /// `cashVectors` P2SH entries: valid addresses, but not P2PKH.
    #[test]
    fn cash_vectors_p2sh_are_rejected() {
        for address in [
            "bitcoincash:ppm2qsznhks23z7629mms6s4cwef74vcwvn0h829pq",
            "bitcoincash:pr95sy3j9xwd2ap32xkykttr4cvcu7as4yc93ky28e",
            "bitcoincash:pqq3728yw0y47sqn6l2na30mcw6zm78dzq5ucqzc37",
        ] {
            assert_eq!(
                cash_address_to_p2pkh_locking_bytecode(address),
                Err(E::NotP2pkhAddress(CashAddressType::P2sh))
            );
        }
    }

    #[test]
    fn testnet_p2pkh_locking_bytecode() {
        let hash = hash20(PAYLOAD_20);
        let bytecode = encode_p2pkh_locking_bytecode(&hash);
        assert_eq!(
            p2pkh_locking_bytecode_to_cash_address(&bytecode, Network::Testnet, false).unwrap(),
            TESTNET_P2PKH
        );
        assert_eq!(
            cash_address_to_p2pkh_locking_bytecode(TESTNET_P2PKH).unwrap(),
            P2pkhLockingBytecode {
                network: Network::Testnet,
                token_support: false,
                bytecode,
            }
        );
    }

    #[test]
    fn p2pkh_type_with_non_20_byte_payload_is_rejected() {
        let address =
            encode_cash_address(Network::Mainnet, CashAddressType::P2pkh, &[7; 32]).unwrap();
        assert_eq!(
            cash_address_to_p2pkh_locking_bytecode(&address),
            Err(E::InvalidP2pkhPayloadLength(32))
        );
    }
}
