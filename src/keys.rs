//! Private keys: WIF decoding/encoding, BIP39 mnemonic seeds, and BIP32 HD
//! derivation (including the BCH BIP44 path `m/44'/145'/0'/0/0` as
//! [`BCH_DERIVATION_PATH`]).
//!
//! Ported from [libauth](https://github.com/bitauth/libauth):
//! - `src/lib/key/wallet-import-format.ts`
//! - `src/lib/key/hd-key.ts`
//! - `src/lib/key/bip39.ts`
//!
//! Elliptic curve operations use the `secp256k1` crate (libsecp256k1). BIP32
//! derivation uses the `bip32` crate with its `secp256k1-ffi` backend, and
//! BIP39 seed derivation uses the `bip39` crate.
//!
//! # Best-effort secret zeroization
//!
//! Erasure is **best effort**. What this module does:
//! - Seeds and WIF strings are returned in [`Zeroizing`]. The payload and
//!   secret-byte buffers inside [`PrivateKey::to_wif`], and the decoded
//!   payload inside [`decode_wif`], are also wrapped in [`Zeroizing`].
//! - [`PrivateKey`] erases its `SecretKey` on drop with
//!   `SecretKey::non_secure_erase` (a volatile overwrite followed by a
//!   compiler fence). So does the private `ZeroizingSecretKey` wrapper that
//!   holds each intermediate BIP32 secret key during derivation.
//! - `ZeroizingSecretKey::derive_child` zeroizes the tweak byte array that
//!   `bip32` passes to it.
//! - `bip39::Mnemonic` is built with its `zeroize` feature, so it is zeroized
//!   on drop.
//! - `Debug` output and [`KeyError`] messages never contain secret material.
//!
//! What is **not** guaranteed to be erased:
//! - Scratch data inside `bip32`, including the HMAC-SHA512 outputs of
//!   `ExtendedPrivateKey::new` (the master secret key and chain code) and of
//!   its default `derive_tweak` (each child tweak and chain code), `bip32`'s
//!   own copy of each tweak, the parent secret bytes it hashes for hardened
//!   derivation, and chain codes (`ExtendedPrivateKey` has no `Drop`).
//! - The `secp256k1::Scalar` built from the tweak in `derive_child`.
//! - Scratch data inside `bip39` (the normalized copy of a mnemonic or
//!   passphrase that was not already NFKD, and PBKDF2's HMAC state) and
//!   inside `bs58` (encode and decode buffers).
//! - Transient copies of `Copy` values such as `SecretKey`, `Scalar` and
//!   `[u8; 32]` that the compiler leaves on the stack or in registers across
//!   moves and FFI calls, and any copy a caller takes through
//!   [`PrivateKey::secret_key`].

use std::fmt;
use std::str::FromStr;

use bip32::{DerivationPath, ExtendedKey, ExtendedPrivateKey, Prefix};
use ripemd::Ripemd160;
use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::cash_address::{self, Network, P2PKH_LOCKING_BYTECODE_LENGTH};

/// The BIP44 path for the first receiving address of the first BCH account:
/// purpose 44', coin type 145' (Bitcoin Cash), account 0', external chain 0,
/// address index 0.
pub const BCH_DERIVATION_PATH: &str = "m/44'/145'/0'/0/0";

/// WIF version byte for mainnet keys.
const WIF_VERSION_MAINNET: u8 = 0x80;
/// WIF version byte for testnet (and regtest) keys.
const WIF_VERSION_TESTNET: u8 = 0xef;
/// Suffix marking a WIF key whose public key is serialized compressed.
const WIF_COMPRESSED_FLAG: u8 = 0x01;
const SECRET_KEY_LENGTH: usize = 32;

/// Holds an intermediate BIP32 secret key during derivation and erases it on
/// drop with `SecretKey::non_secure_erase`. Its `derive_child` also zeroizes
/// the tweak byte array that `bip32` passes in. The copies `bip32` makes
/// itself (HMAC outputs, its own tweak copy, chain codes) are not erased; see
/// the module docs.
struct ZeroizingSecretKey(SecretKey);

impl Drop for ZeroizingSecretKey {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

impl bip32::PrivateKey for ZeroizingSecretKey {
    type PublicKey = PublicKey;

    fn from_bytes(bytes: &bip32::PrivateKeyBytes) -> bip32::Result<Self> {
        Ok(Self(SecretKey::from_secret_bytes(*bytes)?))
    }

    fn to_bytes(&self) -> bip32::PrivateKeyBytes {
        self.0.to_secret_bytes()
    }

    fn derive_child(&self, mut bytes: bip32::PrivateKeyBytes) -> bip32::Result<Self> {
        let scalar = secp256k1::Scalar::from_be_bytes(bytes);
        bytes.zeroize();
        let scalar = scalar?;
        Ok(Self(self.0.add_tweak(&scalar)?))
    }

    fn public_key(&self) -> Self::PublicKey {
        PublicKey::from_secret_key(&self.0)
    }
}

/// An extended private key backed by libsecp256k1. Its secret key is erased
/// on drop; its chain code is not.
type XPrv = ExtendedPrivateKey<ZeroizingSecretKey>;

/// Errors from key decoding and derivation. Messages never include secret
/// material (WIF strings, mnemonics, seeds or key bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The WIF string is not valid Base58.
    WifBase58,
    /// The WIF string's Base58Check checksum is wrong or missing.
    WifChecksum,
    /// The WIF version byte is neither mainnet (`0x80`) nor testnet (`0xef`).
    UnknownWifVersion(u8),
    /// The WIF payload is neither 32 (uncompressed) nor 33 (compressed) bytes.
    InvalidWifLength(usize),
    /// A 33-byte WIF payload must end in `0x01`.
    InvalidWifCompressionFlag(u8),
    /// The key is zero or not less than the secp256k1 group order.
    InvalidSecretKey,
    /// The mnemonic is not a valid English BIP39 mnemonic.
    InvalidMnemonic(String),
    /// BIP32 seeds must be 16, 32 or 64 bytes.
    InvalidSeedLength(usize),
    /// The derivation path could not be parsed.
    InvalidDerivationPath(String),
    /// The extended private key string could not be decoded.
    InvalidExtendedPrivateKey,
    /// An absolute (`m/...`) path can only be applied to a root (depth 0)
    /// extended key.
    NonRootExtendedKey {
        /// Depth of the provided extended key.
        depth: u8,
    },
    /// Child key derivation failed (probability below 2^-127 per step).
    Derivation,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use KeyError::*;
        match self {
            WifBase58 => f.write_str("WIF decoding error: the key is not valid Base58."),
            WifChecksum => f.write_str("WIF decoding error: invalid Base58Check checksum."),
            UnknownWifVersion(v) => write!(
                f,
                "WIF decoding error: unknown version byte 0x{v:02x} (expected 0x80 or 0xef)."
            ),
            InvalidWifLength(len) => write!(
                f,
                "The WIF private key payload is not the correct length. Payload length: {len}."
            ),
            InvalidWifCompressionFlag(b) => write!(
                f,
                "WIF decoding error: a 33-byte payload must end in 0x01, found 0x{b:02x}."
            ),
            InvalidSecretKey => {
                f.write_str("Invalid private key: zero or not less than the secp256k1 order.")
            }
            InvalidMnemonic(reason) => write!(f, "Invalid BIP39 mnemonic: {reason}."),
            InvalidSeedLength(len) => write!(
                f,
                "Invalid BIP32 seed length: {len} bytes (expected 16, 32 or 64)."
            ),
            InvalidDerivationPath(path) => write!(f, "Invalid derivation path: \"{path}\"."),
            InvalidExtendedPrivateKey => f.write_str("Invalid extended private key."),
            NonRootExtendedKey { depth } => write!(
                f,
                "An absolute derivation path requires a root extended key, but this key has depth {depth}."
            ),
            Derivation => f.write_str("BIP32 child key derivation failed."),
        }
    }
}

impl std::error::Error for KeyError {}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, KeyError>;

/// The network a WIF key is encoded for. Regtest uses the testnet version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WifNetwork {
    /// Version byte `0x80`.
    Mainnet,
    /// Version byte `0xef` (testnet and regtest).
    Testnet,
}

impl WifNetwork {
    /// The WIF version byte.
    pub const fn version_byte(self) -> u8 {
        match self {
            WifNetwork::Mainnet => WIF_VERSION_MAINNET,
            WifNetwork::Testnet => WIF_VERSION_TESTNET,
        }
    }

    /// The WIF network used for keys on a CashAddress network.
    pub const fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => WifNetwork::Mainnet,
            Network::Testnet | Network::Regtest => WifNetwork::Testnet,
        }
    }
}

/// `RIPEMD160(SHA256(data))`.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&Ripemd160::digest(sha));
    out
}

/// A secp256k1 private key and whether its public key is serialized
/// compressed (33 bytes) or uncompressed (65 bytes).
///
/// The compression flag matters: P2PKH commits to the hash of the serialized
/// public key, so the two forms have different addresses.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKey {
    secret: SecretKey,
    compressed: bool,
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("secret", &"<redacted>")
            .field("compressed", &self.compressed)
            .finish()
    }
}

impl PrivateKey {
    /// Wrap a secp256k1 secret key.
    pub fn new(secret: SecretKey, compressed: bool) -> Self {
        Self { secret, compressed }
    }

    /// Build a key from 32 big-endian bytes.
    ///
    /// Taking a reference avoids forcing callers holding a [`Zeroizing`]
    /// buffer to copy it out before calling.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LENGTH], compressed: bool) -> Result<Self> {
        let secret =
            SecretKey::from_secret_bytes(*bytes).map_err(|_| KeyError::InvalidSecretKey)?;
        Ok(Self::new(secret, compressed))
    }

    /// The secp256k1 secret key.
    ///
    /// Note that [`secp256k1::SecretKey`] is `Copy` and does not erase itself
    /// on drop; avoid copying it out unnecessarily.
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret
    }

    /// Whether the public key is serialized compressed.
    pub fn is_compressed(&self) -> bool {
        self.compressed
    }

    /// The secp256k1 public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_secret_key(&self.secret)
    }

    /// The serialized public key: 33 bytes if compressed, else 65.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        let pk = self.public_key();
        if self.compressed {
            pk.serialize().to_vec()
        } else {
            pk.serialize_uncompressed().to_vec()
        }
    }

    /// `HASH160` of the serialized public key (the P2PKH payload).
    pub fn public_key_hash(&self) -> [u8; 20] {
        let pk = self.public_key();
        if self.compressed {
            hash160(&pk.serialize())
        } else {
            hash160(&pk.serialize_uncompressed())
        }
    }

    /// The P2PKH locking bytecode paying to this key.
    pub fn p2pkh_locking_bytecode(&self) -> [u8; P2PKH_LOCKING_BYTECODE_LENGTH] {
        cash_address::encode_p2pkh_locking_bytecode(&self.public_key_hash())
    }

    /// The P2PKH CashAddress for this key on `network`.
    pub fn cash_address(&self, network: Network) -> String {
        cash_address::encode_cash_address(
            network,
            cash_address::CashAddressType::P2pkh,
            &self.public_key_hash(),
        )
        .expect("a 20-byte P2PKH payload always encodes")
    }

    /// Encode as WIF.
    pub fn to_wif(&self, network: WifNetwork) -> Zeroizing<String> {
        let mut payload = Zeroizing::new(Vec::with_capacity(2 + SECRET_KEY_LENGTH));
        let secret_bytes = Zeroizing::new(self.secret.to_secret_bytes());
        payload.push(network.version_byte());
        payload.extend_from_slice(secret_bytes.as_slice());
        if self.compressed {
            payload.push(WIF_COMPRESSED_FLAG);
        }
        Zeroizing::new(bs58::encode(payload.as_slice()).with_check().into_string())
    }
}

/// A decoded WIF private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedWif {
    /// The private key, with the WIF's compression flag.
    pub key: PrivateKey,
    /// The network the WIF was encoded for.
    pub network: WifNetwork,
}

/// Decode a WIF private key.
///
/// Stricter than libauth's `decodePrivateKeyWif`, which treats any non-mainnet
/// version as testnet and does not check the payload length or flag byte.
pub fn decode_wif(wif: &str) -> Result<DecodedWif> {
    let decoded = Zeroizing::new(bs58::decode(wif).with_check(None).into_vec().map_err(
        |e| match e {
            bs58::decode::Error::InvalidChecksum { .. } | bs58::decode::Error::NoChecksum => {
                KeyError::WifChecksum
            }
            _ => KeyError::WifBase58,
        },
    )?);
    let (&version, payload) = decoded.split_first().ok_or(KeyError::InvalidWifLength(0))?;
    let network = match version {
        WIF_VERSION_MAINNET => WifNetwork::Mainnet,
        WIF_VERSION_TESTNET => WifNetwork::Testnet,
        other => return Err(KeyError::UnknownWifVersion(other)),
    };
    let (secret, compressed) = match payload.len() {
        SECRET_KEY_LENGTH => (payload, false),
        33 => match payload[SECRET_KEY_LENGTH] {
            WIF_COMPRESSED_FLAG => (&payload[..SECRET_KEY_LENGTH], true),
            flag => return Err(KeyError::InvalidWifCompressionFlag(flag)),
        },
        len => return Err(KeyError::InvalidWifLength(len)),
    };
    let secret_bytes: &[u8; SECRET_KEY_LENGTH] = secret
        .try_into()
        .expect("WIF payload length already validated to 32 bytes");
    Ok(DecodedWif {
        key: PrivateKey::from_bytes(secret_bytes, compressed)?,
        network,
    })
}

/// Derive the 64-byte BIP39 seed from an English mnemonic and passphrase
/// (use `""` for none). Both are NFKD-normalized before stretching.
pub fn seed_from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>> {
    let mnemonic =
        bip39::Mnemonic::parse(mnemonic).map_err(|e| KeyError::InvalidMnemonic(e.to_string()))?;
    Ok(Zeroizing::new(mnemonic.to_seed(passphrase)))
}

fn parse_path(path: &str) -> Result<DerivationPath> {
    DerivationPath::from_str(path).map_err(|_| KeyError::InvalidDerivationPath(path.to_owned()))
}

fn derive_xprv(seed: &[u8], path: &str) -> Result<XPrv> {
    if ![16, 32, 64].contains(&seed.len()) {
        return Err(KeyError::InvalidSeedLength(seed.len()));
    }
    let path = parse_path(path)?;
    XPrv::derive_from_path(seed, &path).map_err(|_| KeyError::Derivation)
}

fn derive_children(mut xprv: XPrv, path: &DerivationPath) -> Result<XPrv> {
    for child in path.iter() {
        xprv = xprv.derive_child(child).map_err(|_| KeyError::Derivation)?;
    }
    Ok(xprv)
}

/// Derive the private key at `path` (e.g. [`BCH_DERIVATION_PATH`]) from a
/// BIP32 seed. HD keys are always compressed.
pub fn derive_from_seed(seed: &[u8], path: &str) -> Result<PrivateKey> {
    let xprv = derive_xprv(seed, path)?;
    Ok(PrivateKey::new(xprv.private_key().0, true))
}

/// Derive the key at [`BCH_DERIVATION_PATH`] from a BIP32 seed.
pub fn derive_bch_key_from_seed(seed: &[u8]) -> Result<PrivateKey> {
    derive_from_seed(seed, BCH_DERIVATION_PATH)
}

/// Derive the private key at `path` from an English BIP39 mnemonic.
pub fn derive_from_mnemonic(mnemonic: &str, passphrase: &str, path: &str) -> Result<PrivateKey> {
    let seed = seed_from_mnemonic(mnemonic, passphrase)?;
    derive_from_seed(seed.as_slice(), path)
}

/// Derive the private key at absolute `path` from a root (depth 0) extended
/// private key (`xprv` or `tprv`).
///
/// Enforces strict BIP32 root invariants: the version must be mainnet `xprv`
/// (`0x0488ade4`) or testnet `tprv` (`0x04358394`), depth must be `0`, parent
/// fingerprint must be `0x00000000`, and child number must be `0`.
pub fn derive_from_xprv(xprv: &str, path: &str) -> Result<PrivateKey> {
    let ext = ExtendedKey::from_str(xprv).map_err(|_| KeyError::InvalidExtendedPrivateKey)?;
    if ext.prefix != Prefix::XPRV && ext.prefix != Prefix::TPRV {
        return Err(KeyError::InvalidExtendedPrivateKey);
    }
    let root = XPrv::try_from(ext).map_err(|_| KeyError::InvalidExtendedPrivateKey)?;
    let attrs = root.attrs();
    if attrs.depth != 0 {
        return Err(KeyError::NonRootExtendedKey { depth: attrs.depth });
    }
    if attrs.parent_fingerprint != [0u8; 4] || attrs.child_number.0 != 0 {
        return Err(KeyError::InvalidExtendedPrivateKey);
    }
    let derived = derive_children(root, &parse_path(path)?)?;
    Ok(PrivateKey::new(derived.private_key().0, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip32::Prefix;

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

    fn wif_from_payload(payload: &[u8]) -> String {
        bs58::encode(payload).with_check().into_string()
    }

    // --- wallet-import-format.spec.ts -----------------------------------------

    #[test]
    fn decode_wif_pass_through_errors() {
        // libauth: "not a key" fails on the space character.
        assert_eq!(decode_wif("not a key"), Err(KeyError::WifBase58));
    }

    /// `(network, compressed, wif, private key hex)` from libauth.
    const WIF_VECTORS: &[(WifNetwork, bool, &str, &str)] = &[
        (
            WifNetwork::Mainnet,
            true,
            "L1RrrnXkcKut5DEMwtDthjwRcTTwED36thyL1DebVrKuwvohjMNi",
            "7d998b45c219a1e38e99e7cbd312ef67f77a455a9b50c730c27f02c6f730dfb4",
        ),
        (
            WifNetwork::Mainnet,
            true,
            "KwV9KAfwbwt51veZWNscRTeZs9CKpojyu1MsPnaKTF5kz69H1UN2",
            "07f0803fc5399e773555ab1e8939907e9badacc17ca129e67a2f5f2ff84351dd",
        ),
        (
            WifNetwork::Testnet,
            true,
            "cTpB4YiyKiBcPxnefsDpbnDxFDffjqJob8wGCEDXxgQ7zQoMXJdH",
            "b9f4892c9e8282028fea1d2667c4dc5213564d41fc5783896a0d843fc15089f3",
        ),
        (
            WifNetwork::Mainnet,
            false,
            "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe6E3AgLr",
            "eddbdc1168f1daeadbd3e44c1e3f8f5a284c2029f78ad26af98583a499de5b19",
        ),
        (
            WifNetwork::Testnet,
            false,
            "9213qJab2HNEpMpYNBa7wHGFKKbkDn24jpANDs2huN3yi4J11ko",
            "36cb93b9ab1bdabf7fb9f2c04f1b9cc879933530ae7842398eef5a63a56800c2",
        ),
    ];

    #[test]
    fn wif_vectors() {
        for &(network, compressed, wif, key_hex) in WIF_VECTORS {
            let key_bytes: [u8; 32] = hex(key_hex).try_into().unwrap();
            let key = PrivateKey::from_bytes(&key_bytes, compressed).unwrap();
            assert_eq!(key.to_wif(network).as_str(), wif, "encode {wif}");
            let decoded = decode_wif(wif).unwrap();
            assert_eq!(decoded.network, network, "network {wif}");
            assert_eq!(decoded.key.is_compressed(), compressed, "compressed {wif}");
            assert_eq!(to_hex(&decoded.key.secret_key().to_secret_bytes()), key_hex);
            assert_eq!(
                decoded.key.public_key_bytes().len(),
                if compressed { 33 } else { 65 }
            );
        }
    }

    #[test]
    fn decode_wif_rejects_malformed_payloads() {
        let key = hex("7d998b45c219a1e38e99e7cbd312ef67f77a455a9b50c730c27f02c6f730dfb4");
        let with = |version: u8, tail: &[u8]| {
            let mut p = vec![version];
            p.extend_from_slice(&key);
            p.extend_from_slice(tail);
            wif_from_payload(&p)
        };

        // Last character changed: checksum fails.
        let mut bad = WIF_VECTORS[0].2.to_owned();
        bad.pop();
        bad.push('j');
        assert_eq!(decode_wif(&bad), Err(KeyError::WifChecksum));

        assert_eq!(
            decode_wif(&with(0x00, &[1])),
            Err(KeyError::UnknownWifVersion(0x00))
        );
        assert_eq!(
            decode_wif(&with(0x80, &[2])),
            Err(KeyError::InvalidWifCompressionFlag(2))
        );
        assert_eq!(
            decode_wif(&with(0x80, &[1, 0])),
            Err(KeyError::InvalidWifLength(34))
        );
        assert_eq!(
            decode_wif(&wif_from_payload(&[0x80; 32])),
            Err(KeyError::InvalidWifLength(31))
        );

        let mut zero = vec![0x80];
        zero.extend_from_slice(&[0; 32]);
        zero.push(1);
        assert_eq!(
            decode_wif(&wif_from_payload(&zero)),
            Err(KeyError::InvalidSecretKey)
        );

        // Group order n is out of range.
        let mut order = vec![0x80];
        order.extend(hex(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        ));
        assert_eq!(
            decode_wif(&wif_from_payload(&order)),
            Err(KeyError::InvalidSecretKey)
        );
    }

    #[test]
    fn debug_output_redacts_secret() {
        let decoded = decode_wif(WIF_VECTORS[0].2).unwrap();
        let debug = format!("{decoded:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(WIF_VECTORS[0].3));
        assert!(!debug.contains("7d998b"));
    }

    // --- hd-key.spec.ts: BIP32 test vectors ------------------------------------

    /// `(seed hex, path, xprv, xpub)`: BIP32 test vectors 1-4 as in libauth.
    #[rustfmt::skip]
    const BIP32_VECTORS: &[(&str, &str, &str, &str)] = &[
        ("000102030405060708090a0b0c0d0e0f", "m",
         "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
         "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"),
        ("000102030405060708090a0b0c0d0e0f", "m/0'",
         "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
         "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"),
        ("000102030405060708090a0b0c0d0e0f", "m/0'/1",
         "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
         "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"),
        ("000102030405060708090a0b0c0d0e0f", "m/0'/1/2'",
         "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
         "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"),
        ("000102030405060708090a0b0c0d0e0f", "m/0'/1/2'/2",
         "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
         "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"),
        ("000102030405060708090a0b0c0d0e0f", "m/0'/1/2'/2/1000000000",
         "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
         "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"),
        ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m",
         "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
         "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"),
        ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0",
         "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
         "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"),
        ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'",
         "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
         "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a"),
        ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1",
         "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
         "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"),
        ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1/2147483646'",
         "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
         "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"),
        ("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1/2147483646'/2",
         "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
         "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"),
        ("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "m",
         "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
         "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13"),
        ("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "m/0'",
         "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
         "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"),
        ("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "m",
         "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
         "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa"),
        ("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "m/0'",
         "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
         "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m"),
        ("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "m/0'/1'",
         "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
         "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt"),
    ];

    #[test]
    fn bip32_vectors() {
        assert_eq!(BIP32_VECTORS.len(), 17);
        for &(seed_hex, path, expected_xprv, expected_xpub) in BIP32_VECTORS {
            let seed = hex(seed_hex);
            let xprv = derive_xprv(&seed, path).unwrap();
            assert_eq!(
                xprv.to_string(Prefix::XPRV).as_str(),
                expected_xprv,
                "xprv {path}"
            );
            assert_eq!(
                xprv.public_key().to_string(Prefix::XPUB),
                expected_xpub,
                "xpub {path}"
            );

            let key = derive_from_seed(&seed, path).unwrap();
            assert!(key.is_compressed());
            assert_eq!(key.secret_key(), &xprv.private_key().0);
            assert_eq!(key.public_key_bytes(), xprv.public_key().to_bytes());

            // Decoding the xprv and re-deriving from the root gives the same key.
            if path == "m" {
                assert_eq!(derive_from_xprv(expected_xprv, "m").unwrap(), key);
            }
        }
    }

    #[test]
    fn derive_from_root_xprv_matches_seed_derivation() {
        let root = BIP32_VECTORS[0].2;
        let seed = hex(BIP32_VECTORS[0].0);
        for path in ["m/0'/1", "m/0'/1/2'/2/1000000000", BCH_DERIVATION_PATH] {
            assert_eq!(
                derive_from_xprv(root, path).unwrap(),
                derive_from_seed(&seed, path).unwrap(),
                "{path}"
            );
        }
    }

    #[test]
    fn derivation_errors() {
        let seed = hex(BIP32_VECTORS[0].0);
        // libauth: deriveHdPath(..., 'm/bad/1') -> invalidAbsoluteDerivationPath.
        assert_eq!(
            derive_from_seed(&seed, "m/bad/1"),
            Err(KeyError::InvalidDerivationPath("m/bad/1".into()))
        );
        // libauth: 'm/0/4294967296/0' is out of range.
        assert_eq!(
            derive_from_seed(&seed, "m/0/4294967296/0"),
            Err(KeyError::InvalidDerivationPath("m/0/4294967296/0".into()))
        );
        // libauth: an absolute path from a depth-1 node is an error.
        assert_eq!(
            derive_from_xprv(BIP32_VECTORS[1].2, "m/0'/1"),
            Err(KeyError::NonRootExtendedKey { depth: 1 })
        );
        assert_eq!(
            derive_from_xprv("xprv1234", "m"),
            Err(KeyError::InvalidExtendedPrivateKey)
        );
        assert_eq!(
            derive_from_seed(&[0; 15], "m"),
            Err(KeyError::InvalidSeedLength(15))
        );
        assert_eq!(
            derive_from_seed(&[0; 33], "m"),
            Err(KeyError::InvalidSeedLength(33))
        );
    }

    #[test]
    fn derive_from_xprv_enforces_bip32_vector_5_and_prefix_rules() {
        // BIP32 invalid vectors #5.0-#5.15 from libauth hd-key.spec.ts.
        const INVALID_VECTORS: &[(&str, &str)] = &[
            (
                "#5.0 pubkey version / prv key mismatch",
                "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
            ),
            (
                "#5.1 prv missing 0x00 padding",
                "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
            ),
            (
                "#5.2 invalid pubkey prefix 04",
                "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
            ),
            (
                "#5.3 prv with prefix 04",
                "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
            ),
            (
                "#5.4 invalid pubkey prefix 01",
                "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
            ),
            (
                "#5.5 prv with prefix 01",
                "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
            ),
            (
                "#5.6 zero depth with non-zero parent fingerprint",
                "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
            ),
            (
                "#5.7 xpub zero depth with non-zero parent fingerprint",
                "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
            ),
            (
                "#5.8 zero depth with non-zero child index",
                "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
            ),
            (
                "#5.9 xpub zero depth with non-zero child index",
                "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
            ),
            (
                "#5.10 unknown extended key version",
                "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
            ),
            (
                "#5.11 unknown extended key version",
                "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
            ),
            (
                "#5.12 private key 0 not in 1..n-1",
                "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
            ),
            (
                "#5.13 private key n not in 1..n-1",
                "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
            ),
            (
                "#5.14 invalid pubkey",
                "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
            ),
            (
                "#5.15 invalid checksum",
                "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
            ),
        ];
        for &(label, key_str) in INVALID_VECTORS {
            assert_eq!(
                derive_from_xprv(key_str, "m"),
                Err(KeyError::InvalidExtendedPrivateKey),
                "{label}"
            );
        }

        // Non-BCH SLIP-132 prefixes (yprv/zprv) are rejected even when structurally valid.
        let seed = hex(BIP32_VECTORS[0].0);
        let root = derive_xprv(&seed, "m").unwrap();
        for disallowed in [Prefix::YPRV, Prefix::ZPRV, Prefix::XPUB, Prefix::TPUB] {
            let encoded = root.to_string(disallowed);
            assert_eq!(
                derive_from_xprv(encoded.as_str(), "m"),
                Err(KeyError::InvalidExtendedPrivateKey),
                "prefix {disallowed}"
            );
        }

        // Standard testnet tprv (libauth hd-key.spec.ts) is accepted and matches xprv.
        let libauth_xprv = "xprv9s21ZrQH143K2JbpEjGU94NcdKSASB7LuXvJCTsxuENcGN1nVG7QjMnBZ6zZNcJaiJogsRaLaYFFjs48qt4Fg7y1GnmrchQt1zFNu6QVnta";
        let libauth_tprv = "tprv8ZgxMBicQKsPd7qLuJ7yJhzbwSrNfh9MF5qR4tJRPCs63xksUdTAF79dUHADNygu5kLTsXC6jtq4Cibsy6QCVBEboRzAH48vw5zoLkJTuso";
        assert_eq!(
            derive_from_xprv(libauth_tprv, BCH_DERIVATION_PATH).unwrap(),
            derive_from_xprv(libauth_xprv, BCH_DERIVATION_PATH).unwrap()
        );
    }

    // --- bip39.spec.ts: seed and master key vectors ----------------------------

    const TREZOR_ENGLISH: &[(&str, &str, &str)] = &[
        (
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
            "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF",
        ),
        (
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
            "xprv9s21ZrQH143K2gA81bYFHqU68xz1cX2APaSq5tt6MFSLeXnCKV1RVUJt9FWNTbrrryem4ZckN8k4Ls1H6nwdvDTvnV7zEXs2HgPezuVccsq",
        ),
        (
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
            "xprv9s21ZrQH143K2shfP28KM3nr5Ap1SXjz8gc2rAqqMEynmjt6o1qboCDpxckqXavCwdnYds6yBHZGKHv7ef2eTXy461PXUjBFQg6PrwY4Gzq",
        ),
        (
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
            "xprv9s21ZrQH143K2V4oox4M8Zmhi2Fjx5XK4Lf7GKRvPSgydU3mjZuKGCTg7UPiBUD7ydVPvSLtg9hjp7MQTYsW67rZHAXeccqYqrsx8LcXnyd",
        ),
        (
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
            "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa",
            "xprv9s21ZrQH143K3mEDrypcZ2usWqFgzKB6jBBx9B6GfC7fu26X6hPRzVjzkqkPvDqp6g5eypdk6cyhGnBngbjeHTe4LsuLG1cCmKJka5SMkmU",
        ),
        (
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
            "f2b94508732bcbacbcc020faefecfc89feafa6649a5491b8c952cede496c214a0c7b3c392d168748f2d4a612bada0753b52a1c7ac53c1e93abd5c6320b9e95dd",
            "xprv9s21ZrQH143K3Lv9MZLj16np5GzLe7tDKQfVusBni7toqJGcnKRtHSxUwbKUyUWiwpK55g1DUSsw76TF1T93VT4gz4wt5RM23pkaQLnvBh7",
        ),
        (
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
            "107d7c02a5aa6f38c58083ff74f04c607c2d2c0ecc55501dadd72d025b751bc27fe913ffb796f841c49b1d33b610cf0e91d3aa239027f5e99fe4ce9e5088cd65",
            "xprv9s21ZrQH143K3VPCbxbUtpkh9pRG371UCLDz3BjceqP1jz7XZsQ5EnNkYAEkfeZp62cDNj13ZTEVG1TEro9sZ9grfRmcYWLBhCocViKEJae",
        ),
        (
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
            "0cd6e5d827bb62eb8fc1e262254223817fd068a74b5b449cc2f667c3f1f985a76379b43348d952e2265b4cd129090758b3e3c2c49103b5051aac2eaeb890a528",
            "xprv9s21ZrQH143K36Ao5jHRVhFGDbLP6FCx8BEEmpru77ef3bmA928BxsqvVM27WnvvyfWywiFN8K6yToqMaGYfzS6Db1EHAXT5TuyCLBXUfdm",
        ),
        (
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
            "xprv9s21ZrQH143K32qBagUJAMU2LsHg3ka7jqMcV98Y7gVeVyNStwYS3U7yVVoDZ4btbRNf4h6ibWpY22iRmXq35qgLs79f312g2kj5539ebPM",
        ),
        (
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87",
            "xprv9s21ZrQH143K3Y1sd2XVu9wtqxJRvybCfAetjUrMMco6r3v9qZTBeXiBZkS8JxWbcGJZyio8TrZtm6pkbzG8SYt1sxwNLh3Wx7to5pgiVFU",
        ),
        (
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
            "c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f",
            "xprv9s21ZrQH143K3CSnQNYC3MqAAqHwxeTLhDbhF43A4ss4ciWNmCY9zQGvAKUSqVUf2vPHBTSE1rB2pg4avopqSiLVzXEU8KziNnVPauTqLRo",
        ),
        (
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
            "xprv9s21ZrQH143K2WFF16X85T2QCpndrGwx6GueB72Zf3AHwHJaknRXNF37ZmDrtHrrLSHvbuRejXcnYxoZKvRquTPyp2JiNG3XcjQyzSEgqCB",
        ),
        (
            "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
            "274ddc525802f7c828d8ef7ddbcdc5304e87ac3535913611fbbfa986d0c9e5476c91689f9c8a54fd55bd38606aa6a8595ad213d4c9c9f9aca3fb217069a41028",
            "xprv9s21ZrQH143K2oZ9stBYpoaZ2ktHj7jLz7iMqpgg1En8kKFTXJHsjxry1JbKH19YrDTicVwKPehFKTbmaxgVEc5TpHdS1aYhB2s9aFJBeJH",
        ),
        (
            "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog",
            "628c3827a8823298ee685db84f55caa34b5cc195a778e52d45f59bcf75aba68e4d7590e101dc414bc1bbd5737666fbbef35d1f1903953b66624f910feef245ac",
            "xprv9s21ZrQH143K3uT8eQowUjsxrmsA9YUuQQK1RLqFufzybxD6DH6gPY7NjJ5G3EPHjsWDrs9iivSbmvjc9DQJbJGatfa9pv4MZ3wjr8qWPAK",
        ),
        (
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
            "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440",
            "xprv9s21ZrQH143K2XTAhys3pMNcGn261Fi5Ta2Pw8PwaVPhg3D8DWkzWQwjTJfskj8ofb81i9NP2cUNKxwjueJHHMQAnxtivTA75uUFqPFeWzk",
        ),
        (
            "scheme spot photo card baby mountain device kick cradle pact join borrow",
            "ea725895aaae8d4c1cf682c1bfd2d358d52ed9f0f0591131b559e2724bb234fca05aa9c02c57407e04ee9dc3b454aa63fbff483a8b11de949624b9f1831a9612",
            "xprv9s21ZrQH143K3FperxDp8vFsFycKCRcJGAFmcV7umQmcnMZaLtZRt13QJDsoS5F6oYT6BB4sS6zmTmyQAEkJKxJ7yByDNtRe5asP2jFGhT6",
        ),
        (
            "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave",
            "fd579828af3da1d32544ce4db5c73d53fc8acc4ddb1e3b251a31179cdb71e853c56d2fcb11aed39898ce6c34b10b5382772db8796e52837b54468aeb312cfc3d",
            "xprv9s21ZrQH143K3R1SfVZZLtVbXEB9ryVxmVtVMsMwmEyEvgXN6Q84LKkLRmf4ST6QrLeBm3jQsb9gx1uo23TS7vo3vAkZGZz71uuLCcywUkt",
        ),
        (
            "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside",
            "72be8e052fc4919d2adf28d5306b5474b0069df35b02303de8c1729c9538dbb6fc2d731d5f832193cd9fb6aeecbc469594a70e3dd50811b5067f3b88b28c3e8d",
            "xprv9s21ZrQH143K2WNnKmssvZYM96VAr47iHUQUTUyUXH3sAGNjhJANddnhw3i3y3pBbRAVk5M5qUGFr4rHbEWwXgX4qrvrceifCYQJbbFDems",
        ),
        (
            "cat swing flag economy stadium alone churn speed unique patch report train",
            "deb5f45449e615feff5640f2e49f933ff51895de3b4381832b3139941c57b59205a42480c52175b6efcffaa58a2503887c1e8b363a707256bdd2b587b46541f5",
            "xprv9s21ZrQH143K4G28omGMogEoYgDQuigBo8AFHAGDaJdqQ99QKMQ5J6fYTMfANTJy6xBmhvsNZ1CJzRZ64PWbnTFUn6CDV2FxoMDLXdk95DQ",
        ),
        (
            "light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access",
            "4cbdff1ca2db800fd61cae72a57475fdc6bab03e441fd63f96dabd1f183ef5b782925f00105f318309a7e9c3ea6967c7801e46c8a58082674c860a37b93eda02",
            "xprv9s21ZrQH143K3wtsvY8L2aZyxkiWULZH4vyQE5XkHTXkmx8gHo6RUEfH3Jyr6NwkJhvano7Xb2o6UqFKWHVo5scE31SGDCAUsgVhiUuUDyh",
        ),
        (
            "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform",
            "26e975ec644423f4a4c4f4215ef09b4bd7ef924e85d1d17c4cf3f136c2863cf6df0a475045652c57eb5fb41513ca2a2d67722b77e954b4b3fc11f7590449191d",
            "xprv9s21ZrQH143K3rEfqSM4QZRVmiMuSWY9wugscmaCjYja3SbUD3KPEB1a7QXJoajyR2T1SiXU7rFVRXMV9XdYVSZe7JoUXdP4SRHTxsT1nzm",
        ),
        (
            "vessel ladder alter error federal sibling chat ability sun glass valve picture",
            "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f",
            "xprv9s21ZrQH143K2QWV9Wn8Vvs6jbqfF1YbTCdURQW9dLFKDovpKaKrqS3SEWsXCu6ZNky9PSAENg6c9AQYHcg4PjopRGGKmdD313ZHszymnps",
        ),
        (
            "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump",
            "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1ceedf4f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b069e88",
            "xprv9s21ZrQH143K4aERa2bq7559eMCCEs2QmmqVjUuzfy5eAeDX4mqZffkYwpzGQRE2YEEeLVRoH4CSHxianrFaVnMN2RYaPUZJhJx8S5j6puX",
        ),
        (
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
            "xprv9s21ZrQH143K39rnQJknpH1WEPFJrzmAqqasiDcVrNuk926oizzJDDQkdiTvNPr2FYDYzWgiMiC63YmfPAa2oPyNB23r2g7d1yiK6WpqaQS",
        ),
    ];
    const LIBAUTH_EXTENDED_ENGLISH: &[(&str, &str, &str, &str, &str)] = &[
        (
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
            "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu",
            "f828a4cc65453fd7f822c757979f569f54fd2c54adfb590b0109c4c51e8585f8d11c5915d541df19a669e6693e2065c1d5dabff6b039609422778fef006feff5",
            "xprv9s21ZrQH143K3tvbYdhyVxtm4R4WHg8fZLFKPEcZA34L9MCbqJwUpcJxMfFAeseQzSgzZXFsuX44M5cc2zxXAeZXHLwcwrJSLQT3YFEquYR",
        ),
        (
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "878386efb78845b3355bd15ea4d39ef97d179cb712b77d5c12b6be415fffeffe5f377ba02bf3f8544ab800b955e51fbff09828f682052a20faa6addbbddfb096",
            "xprv9s21ZrQH143K2x4gnzRB1eZDq92Uuvy9CXbvgQGdvykXZ9mkkot6LBjzDpgaAfvzkuxJe9JKJXQ38VoPutxvACA5MsyoBs5UyQ4HZKGshGs",
            "0199495e71f9e7f40b52febf82dcb1a6c342e9178a5e8cfea4204cf6b2071e89345ab83e8a5f0ea3ae59025e5e2e8dd2c965752541912f28ead8a33ff7dd11dd",
            "xprv9s21ZrQH143K3Guzoek3TnBRfxUCXoXN7YcrZtxKnYN3YnkCtmssFiNjEeBcZ1e3h4kj7dDqqsP4yVjRbH5LiAsgsGQp2UH16oRYNxzZpsi",
        ),
        (
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            "77d6be9708c8218738934f84bbbb78a2e048ca007746cb764f0673e4b1812d176bbb173e1a291f31cf633f1d0bad7d3cf071c30e98cd0688b5bcce65ecaceb36",
            "xprv9s21ZrQH143K44Ed4QRTf937zLBakERjDRwqdMirEN9K5GjGedDM4zZSzCTuKSfTRw6b9c6AfNpnLi5ZA6ZWpQ1cmmt86pq8AE2yqeTB6Xm",
            "9bcbf2efccd0c4b37a113ba76ba4a020bf83c1b82f842639fb7e90633ec0bb3ed7788c3132f44e2ee4995ce5f1fb08f10c9259f76292f1bc71d9513a628f4a56",
            "xprv9s21ZrQH143K2DNTwFbiTjSjqEBo9y65s4nZbusRt1452ZXaeGcP6dYZ7tKfstYJjrNwRHGGya7ADmeuGDWBMkWJZji2mo3SRozaNBKHZfj",
        ),
        (
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            "b6a6d8921942dd9806607ebc2750416b289adea669198769f2e15ed926c3aa92bf88ece232317b4ea463e84b0fcd3b53577812ee449ccc448eb45e6f544e25b6",
            "xprv9s21ZrQH143K2PfMvkNViFc1fgumGqBew45JD8SxA59Jc5M66n3diqb92JjvaR61zT9P89Grys12kdtV4EFVo6tMwER7U2hcUmZ9VfMYPLC",
            "14080b9702918200616011c5e4e161920e769267425b2105c84c2c962ee6bdaca82193e0c28cf003c1393426e99e0b3690a158d0370ff1b929d00caf584abe23",
            "xprv9s21ZrQH143K4SbyRRnWJi9vadRNRbw1UFGMYVpPWZdB787CjG4K1vqwMh2nYFjtzYRycy9uwibsXrxN6T5afHVXFqHtiA9civwuQQTnBLA",
        ),
        (
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
            "4975bb3d1faf5308c86a30893ee903a976296609db223fd717e227da5a813a34dc1428b71c84a787fc51f3b9f9dc28e9459f48c08bd9578e9d1b170f2d7ea506",
            "xprv9s21ZrQH143K48UaviLRexBBQSB7EmGa5J9hjUf91xP9RSr2e9BrBZ67ks4jLKuXXSzw1gYXmX9vtbYBcANxztsb2yWCQXYyEBtrv88EXDw",
            "abec95f6b08e2df2e630923f3bb783dbdec7961cb7678f994026298c3c24bd7b9a2a2cafc33680e4024e143400f79c1b6c15588e285b65429e90ec0b3715c986",
            "xprv9s21ZrQH143K2fFKPGwQWoXpcf3KqtrypMyTv6hYNSbnAcUf9TdrbvKgVHbAMMgkDxEfQHM5fHvbj9JrnNRhTV1t2SwrANnVUZJZRcE9MSz",
        ),
        (
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
            "b059400ce0f55498a5527667e77048bb482ff6daa16c37b4b9e8af70c85b3f4df588004f19812a1a027c9a51e5e94259a560268e91cd10e206451a129826e740",
            "xprv9s21ZrQH143K4Vgw4mbHCunAxHVRuR1irqSiqXVGpSuca7rczLU2w6hiPkA1HW7GEUZTNtsFJrwggFJZNGRhmRP1e6y8BYH98xMnYDavzB4",
            "5610aac604ec47e9dc40024be1bd3947e2a66af0493e5ebf3df2049d5f1bb38644d805d6d77d10ba8d657a7e7b8d621e435b3754a676e0b6f8072e78c29e0051",
            "xprv9s21ZrQH143K4bQoagPT9rRF4ZgcFmNV1sUEJ9tcyVuuyG86U4RapbNSdcG4f3yNFsgbpYpBrsm2ST9qcP6Bq5oxaqH9iYhwhGxR8tpts4K",
        ),
        (
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
            "04d5f77103510c41d610f7f5fb3f0badc77c377090815cee808ea5d2f264fdfabf7c7ded4be6d4c6d7cdb021ba4c777b0b7e57ca8aa6de15aeb9905dba674d66",
            "xprv9s21ZrQH143K2Z2MAexszKEd4vm8bHh9vdxreb2KFq2deUv57Xd8winRtRaRFAvbixr43BhviFF9mSQ2TyGHuwKKRAmeVc17wxFKEbrvKh2",
            "f19d11ae0a3c6e84130ab32452ed1112359c6fbb262ded4be818245e0452eb276f2244ea61897f89fa921423f74928f9e01efef5de05c1fa9f285fcfe22f692f",
            "xprv9s21ZrQH143K2nL7kLEiLWEUb7ATXp871HUBceTgbqMVkWTK4aCPYu1ofipa6Sxdj3E9CoQjE87eboUM2bMS6pXt76WV2cfs2yWg4oVksA7",
        ),
        (
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
            "d2911131a6dda23ac4441d1b66e2113ec6324354523acfa20899a2dcb3087849264e91f8ec5d75355f0f617be15369ffa13c3d18c8156b97cd2618ac693f759f",
            "xprv9s21ZrQH143K4MVHZvjndvSoH1tHuM6Uf6BTiPMX9Ni2Dj5iqxtMGycnUi9T9tUUckPJnuwGrRf3MVVD5cvSF4svqfHNdKg1SSkvjSMBgxb",
            "d772d0e98d5cb7fde2d2fa4ebb5a1bf4d8e71412f25b4b2457b5096fead445d4e2fc6d1b26335c3fa92fd581c9dbe07379fe7a6b4a97a97c47b000d5701fd71a",
            "xprv9s21ZrQH143K3aurDMsXVWHG2CYekU1WYnxJLj1a3LKRktTGLbFRn77nJUx77DV2eg4XNZdzBmU49LVJJCEiymPRMPHz8HcQn9XLt1aqpNw",
        ),
        (
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840",
            "xprv9s21ZrQH143K4VHfAaPWRTm4aoHAZhJHunsZZTQptR82FSTZRjBGXBP8kQKHrUVUE8vMM2Z3h7UoG9x9XCt9FHQ1t1nHU7zQDqrEszAg28q",
            "161ff64d1b2efdd9c85b814df2645b72acd537747571b7bb86fdf7d2b3b8ae666a300b06c86a335d29a2225245cd7f836f5f00bc527ddf768a32e95be1efdd74",
            "xprv9s21ZrQH143K4V76MmbDjU257x9R2oEMtzFSoUbmtX6vF5i2iUwGF8gHdKV4DmZ2yNwbVVyx9dW7iBKBuakR9Z5xtXPGLf6FgyJC7oxum9B",
        ),
        (
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            "761914478ebf6fe16185749372e91549361af22b386de46322cf8b1ba7e92e80c4af05196f742be1e63aab603899842ddadf4e7248d8e43870a4b6ff9bf16324",
            "xprv9s21ZrQH143K4Az8C4dShiQm8vTkWHw4M1FmzeW7zJWWiXGbXbt4AFCMnPpoZL3r1MbMJX269yKRzd1uRb6j8Vxq8BFiCWssGtspW7Yxz7J",
            "4f6a3bb8c5e2780ab0d3578d7a37b349c342c4c468c66c63d1b1b5a18fcf0169772010652e76314581b409f7fad9658a59b1d2d27d7c23304c915cd43480baeb",
            "xprv9s21ZrQH143K2PpVYNY9PirfoP58AfxxfEuqpJV1cyR7JM2d13bD2pQh6WC4f1uBbR3j5bUZSQVwfuKaacKi5SmaLwQH6rZj5gJMLgqWLGc",
        ),
        (
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
            "848bbe19cad445e46f35fd3d1a89463583ac2b60b5eb4cfcf955731775a5d9e17a81a71613fed83f1ae27b408478fdec2bbc75b5161d1937aa7cdf4ad686ef5f",
            "xprv9s21ZrQH143K3iJNbWM7JeraBZf6a4zC99owVcZKFRAq6kVKcpg2q29TXcpMeiyxSRkNwFxGdku1A5TmWZMr71Dp6rs4NYPwvVZWJmnhXZQ",
            "71d9ee441c9b3f1baaeabe9c740e34482bef3cb7d0cff4ba7a2d9aafdea0bdacbd1e45fc077e47ec4f23b6643dd7cc4feec9e03c4304799221a3e6dd4212026e",
            "xprv9s21ZrQH143K327rgsWaUrSw96pmDMUCfTwqEcvug6v7cExnmeCKx8Lf6qjV7Rzag2q7TKMXZciwmbkSrT2nhXACDxhDoeFzHNRHm9VWHcU",
        ),
        (
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            "e28a37058c7f5112ec9e16a3437cf363a2572d70b6ceb3b6965447623d620f14d06bb321a26b33ec15fcd84a3b5ddfd5520e230c924c87aaa0d559749e044fef",
            "xprv9s21ZrQH143K2GsJn6WxP71Mnxxf4X48Sjwzyb6KqjGzp3CyHaQxEFjdukez1nhkf6U6zc4GgJVHUHJ5Jn2F8JLCdQCnjSS8XwMDqm4npwa",
            "0b480753476556f81f6a1d919fca6a89cdcb310400271a1530e416b632f73f33f56536f7aa470e81dbdb1450e5a607588110d944021de71a5d018225f91829e6",
            "xprv9s21ZrQH143K2NEgkgbS9fbw9MhDhRDxasVyx97S4ivor3GDrakY8Pu3RKHxN52xcQGsgxjpLjTFV3mMvjXHyr5NgKKtLBFQm4Rbcofy3B2",
        ),
        (
            "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
            "e2f88a043776c828063d4c3c97173944d32cf847a925b6e40b0b8bd0b4bead3ba734bdda5250d4698b310a71c9934e1a48e562315ce22bf85f89459df0e73a6c",
            "xprv9s21ZrQH143K2vwt95G9vjWpa1o7izT4HqJFiKSdSeUAaYGz6zfW28ipAPB5eJqKccqFHU2BxGCvhQkVY7hMRdwDrHvsqe1GbkMCWPB9GGm",
            "9eece0efc7eca94b92fda229a30c4f934a8311ba55a0e177e80ca3da8536c34561bb7bbb571b02dfbbe021d13e9b1f0b996c7bc2a23794f0ffb53d2afdc3a455",
            "xprv9s21ZrQH143K4KrCr7uAXmKLhHYnRdsqvBhH4V8ryaaBmmk2vBsYqvVin23eFMHsYE5tFN6bbxETMPq821sQUqHcDV5Sckoo3iyMm5h2rZB",
        ),
        (
            "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog",
            "31736b4f31612ece84404c74a5d3b938a092480eb89c11b81491f1a3657eb2fe50024610fbe814df55913a87ef741020fcf076a75a29aea0aba638126ba4c8bb",
            "xprv9s21ZrQH143K3iQQGmeRFG1W51Z3Ay5Rre84yapj8yuFRJYDUfD5HBWTFqV3p1kgkHR2u8opVj8AtZtgm6SBLnSLXiAAaUfcR7zjSj59eT3",
            "11225bde6276734394634d3ea1614ff762907f2ea335b1aa284024e4bf107fc6e4b72db0c4ba8f1e3c5986840130cd02024d3977894a5e1b6d8de4613e08a259",
            "xprv9s21ZrQH143K2eJNMWwkTzqTTHZw3vWztRq81bLYg6MEhvgmds4g4m7ipQ4QML7zZcVrYvF7qiyg1wBEWYN1KF812hNNL1SL8v3H87kb2aY",
        ),
        (
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
            "17e4b5661796eeff8904550f8572289317ece7c1cc1316469f8f4c986c1ffd7b9f4c3aeac3e1713ffc21fa33707d09d57a2ece358d72111ef7c7658e7b33f2d5",
            "xprv9s21ZrQH143K2GkCPw791LqAr4t86cdAMr5KBLZpYFJHVwwfGaJFw9SZmcwB1yRa4frhhNUGhz3LXJeRVjPamiN4o25ij4tmwVBWXtA6MTx",
            "2dd98b44a9e33449ff5c8a3cd4485dc9a7aab95db6a8345aed7f0966d53a401d3d68326c3411f138d06ad0b67fdf78f264248f3b76ea6c715dce3ea7a7659b62",
            "xprv9s21ZrQH143K3ydFxoNJ9kHi43vaeAPFn3QRdebix8F6ibfVMCesXev9wXGFiWmeAYBV8CAZmeX5pLMD9QGZCxsbM75g1c1MH1t5PMbfmhD",
        ),
        (
            "scheme spot photo card baby mountain device kick cradle pact join borrow",
            "00e1e39a39e23735adab690d0ffbefda6cacc063b4a5fcc605de060bd370adc54c94370d966b9a3fae5ed16bd58a02224cbefca4146a083951b70be2a2ce3dcc",
            "xprv9s21ZrQH143K2suBbFp7kn3RMQmGZjUqePpEd5Byx1DqFJRWNdqFrXMJGRcBtxu9zYw974W3d8YbHUPGFfnFghaY3cgXMM1bgkqrSpUpnFy",
            "5dfcb5083649dd3adb6c102b3a21c59987000fc6af8b66b593ac2f46d2b58d0ca665f1425ff15c6ab5784dde8f0e1f9264e6e9a43e634c254f5075a4b4ca1e96",
            "xprv9s21ZrQH143K4XHBM9hEz75em1LBNUYGX1BamBqk2yGsywezZkcRzcpvyT5xWLbScbDMu5ee4hBRZN7vTc8VU9DU4Xi8cTvSpn8U5JqS9fL",
        ),
        (
            "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave",
            "e893fc34fa2a78ceaaea78c246b69257ad283fa538d88f3c4520beb618a2062b8ec4920ed1793fff6ad443523ed18c03da433004d0a1e9497e194621607bc9e2",
            "xprv9s21ZrQH143K3Rq4g5KhyZyKBhg9sWbhvDQmYXpFnB5Lq4zNiQVDexEoNAVuMhHBuF6JwaQeFs2YxvudoYhcgPMTixq63g6ukUcgTbM9y83",
            "ac1c2a7bcd3babeed49230c995494e43d793596f910121058cc2ce195a918ddf46df5e7e4254d594e933da16d72a2924a18a010af1c547889c1530b42fc77727",
            "xprv9s21ZrQH143K2pRMgXyYJv5JpnY6TCWpMHFrdmkxVm67pZsYGYiXj2mKFmJAhwyrRsBYqyHsFQh7BTqsDYgS4szZZUgSdEUzMNf5MFKLc7K",
        ),
        (
            "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside",
            "3e066d7dee2dbf8fcd3fe240a3975658ca118a8f6f4ca81cf99104944604b05a5090a79d99e545704b914ca0397fedb82fd00fd6a72098703709c891a065ee49",
            "xprv9s21ZrQH143K3gwvGvpNybNnKgucYunYCveFYLo6VSZAXnddMzk4FGmGt9eT8YyQ841i7Vt6VSYotTtby5QuB2QJraw2ta1GSaaZFWGizET",
            "fa798530dd3c97a2d14d3297921751b03d33014d4536ce291c3c0a70a0b45e56423d9956f0359c7be089e92a002bd48945c1555dcf1ce3a63c1fc7eb2e9e72ba",
            "xprv9s21ZrQH143K43unbBDr5is1U5LDuanPmKfQyQM1519xBvJjMVxbDb8xHEVsnweUpbMfymfYHaTX2fFiaa4jzSFPEo63C6nE1V1vjmd5wCJ",
        ),
        (
            "cat swing flag economy stadium alone churn speed unique patch report train",
            "7ea73b3a398f8a71f7dde589d972b0358d3fa8b9e91317ecc544e42752b1bb251a1926b1f4c69eec0a80c0396aa0f7df29f7d73411d3106eba539f3d584fcdf8",
            "xprv9s21ZrQH143K2AtEH5vXQTtJQdUVC1mwSKcGt3BMvKQDV5vgWNjAHYc9Kt7qw5CZCX2AXzprnVXurCCqPRiDkCamD4feECNCiYT4FNNmWBk",
            "7b2b8bea1254933cf29dcafd115cd8851df7ad13b61c17256a2a80b3b30c35cde3306c43956e6fc1025264cac61fa4d2a662526fabbd570d67f403e0e79d948d",
            "xprv9s21ZrQH143K39ieDTUxmzYASamLUcZeXHJkEfABbVcvAgKUbVJBEXzXgqoG4qLx9dJJCTtt6Up9vHxUAu3YZoZpSmyUb4C6BCdjsdbyZ8C",
        ),
        (
            "light rule cinnamon wrap drastic word pride squirrel upgrade then income fatal apart sustain crack supply proud access",
            "d0ca8861283a7124515e825b7a06de8e0ad0dd5ac7888013efe6e3c300d4745bbd2c729f3355d769d23718579e7b735999a8f0b38e22b5bff45c9085af449056",
            "xprv9s21ZrQH143K38sXphyFNo98r6a7W6qQXzm7e2k1Xk8ttAcPxvFd8WDyM2WMqabevL3fHke8MrpKXDJS412sh3AzK3YGpxKeu2aLki4VT7c",
            "dc4ee7251972c17d306fed1ece461c71249948f866b572c0fab8cefff7ddba007a89159c3ce8f94f8f8779d1394d98df2c55a4f908957b7328b7ba968778c6b9",
            "xprv9s21ZrQH143K3nPToxkLvUsdsPi81huBqoMTuJnxGeBpMVbVFPfExGosB9878Qri4vR1Jz93xXkVdV5zeCvHbGs525K8MSUygv4UwG14ABu",
        ),
        (
            "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform",
            "fc795be0c3f18c50dddb34e72179dc597d64055497ecc1e69e2e56a5409651bc139aae8070d4df0ea14d8d2a518a9a00bb1cc6e92e053fe34051f6821df9164c",
            "xprv9s21ZrQH143K2Jkd9X2AWpbhNL6yLzVmDxr8F24GXpxAGnkFELJduv1KinexqDctfGBmf6gwrejTQ4QzYZGw6o9RRjpBveREQvytc4JSkPk",
            "f20be000f7194f2974ea05867b83fbefa9aefa4eec7ef6dd123c9ffdadd5f3b76be9aa5e9d87f39dcca1a6a7bdd8dea6c67d1dc00c846c884cce16a95cd453f5",
            "xprv9s21ZrQH143K3N9QVE92huBo2cPZfSJwWLtZoqJpyg74iBm6bWwcoK9tpPnGGt4rgFLa18g7KcjWS9FDapT5ssZjYZRBWx818hgPH3hHHBo",
        ),
        (
            "vessel ladder alter error federal sibling chat ability sun glass valve picture",
            "e2d7f9a462875c1325f44f321392edc8eaafebf1547c89d72d10b41b4ee23af3fb0ab010f39f5cbea3b3aa671161b58262b6a508bcbe2d34ee272a942534d45f",
            "xprv9s21ZrQH143K4HQ2EdzttnLzhVt7gkEHcrBWw8WZBiCuXzp37KcocvU9uKazS2qSqSVDp1e9d5F1PMyMs5dTGxSamJWXeMfEmyKGxtMGzKU",
            "c09a8c75d43fb65a5bcbde6eb29dedd03426f68eff616d95468ffc27252dea18ac15400b5db9dad6ff6393b5880bf17d6c14fddb46231365c349d059d592859f",
            "xprv9s21ZrQH143K4TRN1ERxJrATfCLAfNKv6qWV3D4AApQuChUQiq8MX8v9f3QPNvgZTpXK8cJNRBKsyLeJt5iyDCt2wrMEoQY4FedC8HsvaQs",
        ),
        (
            "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump",
            "a555426999448df9022c3afc2ed0e4aebff3a0ac37d8a395f81412e14994efc960ed168d39a80478e0467a3d5cfc134fef2767c1d3a27f18e3afeb11bfc8e6ad",
            "xprv9s21ZrQH143K4ZQvNzA7Loca2W4jZJEp4y17EDDLY59hYBrK51KrGW3sPtC1BHKgyfqjR3JoY8cX3VMtHZAcjhzE1HB13zmyR2Vs7xXaq2T",
            "33b12ca7e0d556c4a30c59eac876c7d49215d1566fda08d49ae58316bbdf2332e2aa7306210261fb5ad9dfb7038e3ed53ad9d7bd2903acee995054359902bc35",
            "xprv9s21ZrQH143K4LbgB1pxtbJu4MBSvjPnpQCK6YoVM4itJbFP4GCtm9ftDyagpFcrPXZAgo3VEDTj31kXA53tWDxsL1y83en3e3sWr9MjbND",
        ),
        (
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            "b873212f885ccffbf4692afcb84bc2e55886de2dfa07d90f5c3c239abc31c0a6ce047e30fd8bf6a281e71389aa82d73df74c7bbfb3b06b4639a5cee775cccd3c",
            "xprv9s21ZrQH143K3vkVeVcLG5PeVoexN6hpu9r4mS2j3uVeZo7vBrRNGHENDZXwYBgbQ5eMvHCX9YRL8V7aykC7a4UNkvJCuBacLRHwsdMGhNF",
            "2ddb32867718b8fd1e3c241146e3b65bb3cdcc275fc7c3a3554debe30fb1e6371327cadc4f53fb8a26e94eb341ffd885876007dce345fc28468f5d0bb84e6705",
            "xprv9s21ZrQH143K4MTqc3ZJhbPra2GVrAZX8P9HfWXkjghiFZMjXsXn21XYNUMsRPf92oxGJUnk9UV2SaBxyCchS4BbAxYwoPFJbUBxFNrH5gW",
        ),
    ];

    #[test]
    fn bip39_trezor_english_vectors() {
        assert_eq!(TREZOR_ENGLISH.len(), 24);
        for &(mnemonic, seed_hex, master_xprv) in TREZOR_ENGLISH {
            let seed = seed_from_mnemonic(mnemonic, "TREZOR").unwrap();
            assert_eq!(to_hex(seed.as_slice()), seed_hex, "{mnemonic}");
            let xprv = derive_xprv(seed.as_slice(), "m").unwrap();
            assert_eq!(
                xprv.to_string(Prefix::XPRV).as_str(),
                master_xprv,
                "{mnemonic}"
            );
        }
    }

    #[test]
    fn bip39_libauth_extended_english_vectors() {
        assert_eq!(LIBAUTH_EXTENDED_ENGLISH.len(), 24);
        for &(mnemonic, seed_hex, hd_key, seed_pass_hex, hd_key_pass) in LIBAUTH_EXTENDED_ENGLISH {
            for (passphrase, expected_seed, expected_xprv) in [
                ("", seed_hex, hd_key),
                ("Libauth", seed_pass_hex, hd_key_pass),
            ] {
                let seed = seed_from_mnemonic(mnemonic, passphrase).unwrap();
                assert_eq!(
                    to_hex(seed.as_slice()),
                    expected_seed,
                    "{mnemonic} / {passphrase:?}"
                );
                let xprv = derive_xprv(seed.as_slice(), "m").unwrap();
                assert_eq!(xprv.to_string(Prefix::XPRV).as_str(), expected_xprv);
            }
        }
    }

    #[test]
    fn invalid_mnemonics_are_rejected() {
        // Valid words, bad checksum.
        let bad_checksum = ["abandon"; 12].join(" ");
        assert!(matches!(
            seed_from_mnemonic(&bad_checksum, ""),
            Err(KeyError::InvalidMnemonic(_))
        ));
        // Unknown word: the error must not echo the mnemonic.
        let err = seed_from_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zzzzz", "")
            .unwrap_err();
        assert!(!err.to_string().contains("zzzzz"), "{err}");
        // Wrong word count.
        assert!(matches!(
            seed_from_mnemonic("abandon about", ""),
            Err(KeyError::InvalidMnemonic(_))
        ));
    }

    #[test]
    fn bip39_nfkd_normalizes_non_ascii_passphrases() {
        // Angstrom sign (U+212B), NFC Latin A with ring above (U+00C5), and
        // NFD/NFKD A + combining ring above (U+0041 U+030A) all normalize to
        // the same NFKD form.
        let expected_aring = "019774cdb6f854dab6a78c8bef5d549e8272174624f2ea98b662c9cdab91940b4a58d9882d275087afaeaa42dae3a28d04d4a1774cbac8fc6e45e9bf8b79168c";
        for passphrase in ["\u{212b}", "\u{00c5}", "A\u{030a}"] {
            let seed = seed_from_mnemonic(ABANDON_ABOUT, passphrase).unwrap();
            assert_eq!(to_hex(seed.as_slice()), expected_aring, "{passphrase:?}");
        }

        // NFC vs NFD accented characters.
        let expected_cafe = "af8bbd2566df7b69d926f2b09dfdbd75db6c994a3399b2cc65f928d63e3fd4e61218ee0d15f8c810be4d45e66d47b43c15a5cc753976b1666912377ff7ae9818";
        assert_eq!(
            to_hex(
                seed_from_mnemonic(ABANDON_ABOUT, "caf\u{00e9}")
                    .unwrap()
                    .as_slice()
            ),
            expected_cafe
        );
        assert_eq!(
            to_hex(
                seed_from_mnemonic(ABANDON_ABOUT, "cafe\u{0301}")
                    .unwrap()
                    .as_slice()
            ),
            expected_cafe
        );

        // Compatibility decomposition (NFKD, not merely NFD): U+FB01 ("ﬁ") == "fi".
        let expected_fi = "6f8c92074395505f20fb58dee916a71167cca6b574bcfb870fbbd086931f51a7e1d812948405326fbe13783e989776629a0eb5c4e28468991c79a2e4a56f17d8";
        assert_eq!(
            to_hex(
                seed_from_mnemonic(ABANDON_ABOUT, "\u{fb01}")
                    .unwrap()
                    .as_slice()
            ),
            expected_fi
        );
        assert_eq!(
            to_hex(seed_from_mnemonic(ABANDON_ABOUT, "fi").unwrap().as_slice()),
            expected_fi
        );
    }

    // --- BCH BIP44 path: m/44'/145'/0'/0/i --------------------------------------
    //
    // libauth has no m/44'/145' vectors. These expected values were computed
    // by an independent pure-Python BIP39/BIP32 implementation (stdlib only),
    // which itself reproduces BIP32 test vector #1, and whose BIP39 seed for
    // this mnemonic matches libauth's bip39.extended-vectors.json. The
    // mainnet address for m/44'/145'/0'/0/0 is the widely published one for
    // this mnemonic.

    const ABANDON_ABOUT: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    struct BchVector {
        passphrase: &'static str,
        path: &'static str,
        xprv: &'static str,
        xpub: &'static str,
        private_key: &'static str,
        public_key: &'static str,
        hash160: &'static str,
        wif: &'static str,
        wif_testnet: &'static str,
    }

    const BCH_VECTORS: &[BchVector] = &[
        BchVector {
            passphrase: "",
            path: "m/44'/145'/0'",
            xprv: "xprv9xywTsqYa9uDLdJs8QpXf7xwRWgPw4rq5FtkcShsDoZTqfNQjVQ3dDCdyedXX3FqB18U8e8PfVMeFqkhzPGseKVMDjGe5rPdiUXMxy7BQNJ",
            xpub: "xpub6ByHsPNSQXTWZ7PLESMY2FufyYWtLXagSUpMQq7Un96SiThZH2iJB1X7pwviH1WtKVeDP6K8d6xxFzzoaFzF3s8BKCZx8oEDdDkNnp4owAZ",
            private_key: "cb6fa3b5826ae1135956a48ff9db7f59a00181150c58428fe2131aa31f3b408a",
            public_key: "03f5d6ed4d10e9f9dfd26bd8799e4951e327d4a8d9a36e70fe71fe0cc5963545d5",
            hash160: "cba3794d0b872da0e85ed39dedb79eb87e81a89b",
            wif: "L43AU9gnXSu95RadXWbPykerwvqjHhRniFMhFwUcWyLTFoKeyv8C",
            wif_testnet: "cUQ9w4gdxWbQEs3tuvQXM59vaA98x9XUnHWANMw825zTWYPVFJHu",
        },
        BchVector {
            passphrase: "",
            path: "m/44'/145'/0'/0/0",
            xprv: "xprvA31Dr37JBMSNGJ3RCimRdpuXS2GiuasjruYnu6BDdVhTD1xB5rBCw32pvtBes58UCS21fm99pXfNRVBNh4oia9n6SbGoJ196pFZTS8qqvms",
            xpub: "xpub6FzaFYeC1izfUn7tJkJRzxrFz47DK3bbE8UPhUaqBqES5pHKdPVTUqMJnALA2sy4tAUNofeWUVEydbS8TXYp89mdwfXw3NG4sUNmZ9bEh6R",
            private_key: "28e9c4f61f735a059af93e0d9aca0b640126c827975841ad83723ccef295e659",
            public_key: "02bbe7dbcdf8b2261530a867df7180b17a90b482f74f2736b8a30d3f756e42e217",
            hash160: "086a977c7dad32a56996af2ce90a727238d48998",
            wif: "KxbEv3FeYig2afQp7QEA9R3gwqdTBFwAJJ6Ma7j1SkmZoxC9bAXZ",
            wif_testnet: "cNxENxFVynNHk6t5Vp3HWjYka4vrqi2rNLEpgYBWwsRa4hEx8Uj8",
        },
        BchVector {
            passphrase: "",
            path: "m/44'/145'/0'/0/1",
            xprv: "xprvA31Dr37JBMSNJmKc5PpwV1mYd7m3xgF47HE6bG1C35URRgysDY45HR2fGKSN8TosXwtrJoiDpq5yTKAK8nV3sr4YuggwMmSErVS57ZfnG4o",
            xpub: "xpub6FzaFYeC1izfXFQ5BRMwr9iHB9bYN8xuUW9hPeQobR1QJVK1m5NKqDM97Zx8suL9JHgr2NYLYSPnzcQ9U6hdgVzvTbERSXVGNu4GikAwTj5",
            private_key: "a7140cd08d7fcd9cbc65ce5d09459b7f4ff99c861129d6436e06ffe8e45ae4dc",
            public_key: "0262f8bf1ab1d25111c569da0133c30f8b3fa411e2f8af2565d3f0111cb34ae7f6",
            hash160: "4f04b6e897c1a3dfe2b74bfc40cbc4d9c64daf30",
            wif: "L2pVLGemH51g7BCgofKYxKJJThh1GBbwfNMCje2WjDBQwRqaKau5",
            wif_testnet: "cTBUoBeci8hwGcfxC58gKdoN5vzQvdhdjQVfr4V2EKqRCAukjEga",
        },
        BchVector {
            passphrase: "TREZOR",
            path: "m/44'/145'/0'",
            xprv: "xprv9zEmMTGgtQHNVWDmJH8DQ8xhUHcK63aMWhnq66ZxPBEMubcULq9o5ohF8a1XRoZxcGGmrC6rRPizQw8ZbKJSuHC8c4nEuUXK8PhRqYrPmzj",
            xpub: "xpub6DE7kxoaimqfhzJEQJfDmGuS2KSoVWJCsviRtUyZwWmLnPwctNU3dc1iyrNKoGggd4bjCc93MesXJxu74NUwD81g8jvLugVYBe41KD5fMrU",
            private_key: "06f9b2d91192185ae1a74b2fb8a89448122320f237939d37f278482ce6f028a6",
            public_key: "02b5e387874faf7ca942bc1f5ebdb0af1e59d7141946427d5be15be7caf2e73042",
            hash160: "c6d64878b7e07060df494adbf5fe00db75f9ebba",
            wif: "KwTGcw4G3pK2sXKctPdBYDm7YuJTtHqfTJyw4tcSo7ZRkndXSKwv",
            wif_testnet: "cMpG5r47Ut1J2xntGoSJuYGBB8bsYjwMXM8QBK4xJEDS1Xc7ATyT",
        },
        BchVector {
            passphrase: "TREZOR",
            path: "m/44'/145'/0'/0/0",
            xprv: "xprvA3xAnpRzdEtEH7dazLdq4J6KVhJqYsbk61LcLveP1nHBXJaDv28d48598rUaQBTqbME1c1r9k7rB1xNfxQkRGt4kjmUtn9V8qjijzyZeiYM",
            xpub: "xpub6GwXCKxtTcSXVbi46NAqRS343j9KxLKbTEGD9K3za7pAQ6uNTZSsbvPcz8uYhK1R1oy6fWzuzd23CQ4rqAn59gik1KqRSHE7iPb4tqN27y6",
            private_key: "c9016b149cd16c060d9f28ab4a33d05feb2dbab374a35ebf43973f621facdd1a",
            public_key: "038163d6616b0bf48780ef88b747d3fe23f4fb7c080ae3e76c9d414d58bfea7f4c",
            hash160: "76b75a76c3c49b3e4766b3a09c64ce8153b727a4",
            wif: "L3xSSLxqCYv4ncXRr4zdZhfcZq1ELsJ8NJGrz79PeWvEQd6TPezk",
            wif_testnet: "cUKRuFxgdccKx3zhEUokw2AgC4Je1KPpSLRL6Xbu9daEfNCEjmqE",
        },
        BchVector {
            passphrase: "TREZOR",
            path: "m/44'/145'/0'/0/1",
            xprv: "xprvA3xAnpRzdEtELPUEwEKxUGDLWHxy3toeDGL5oieG2XaJqSojAx8vYifYD9wxjvcagtKktqjoQN1k3JX5q3FQVM1qXBf9gRHcW2Ghuyvhmw4",
            xpub: "xpub6GwXCKxtTcSXYsYi3FrxqQA54KoTTMXVaVFgc73sas7HiF8siVTB6Wz24Tukvg9AkfCaPjHnum12deXK8XAdfAejsNh13GmUTcSxWBj2RKq",
            private_key: "6faeda655956d657bda671c70ccdd02601943747dd388d7af135f0f9e410fdaf",
            public_key: "03f1c1cefd82f24baf19f2b2b19fcda314bf412ee4cca9ba65c545dcd056e4422a",
            hash160: "aa0ad84e6a71156650e84407f381363ba449e4dd",
            wif: "KzxopdNAc9qGYHZ6bTShf4Cm3REM8FUoC5z8MtivYNGPebj5Mkpn",
            wif_testnet: "cRKoHYN23DXXhj2MysFq2NhpfeXknhaVG88bUKBS3UvPuLq96i3c",
        },
    ];

    #[test]
    fn bch_bip44_vectors() {
        for v in BCH_VECTORS {
            let seed = seed_from_mnemonic(ABANDON_ABOUT, v.passphrase).unwrap();
            let xprv = derive_xprv(seed.as_slice(), v.path).unwrap();
            assert_eq!(xprv.to_string(Prefix::XPRV).as_str(), v.xprv, "{}", v.path);
            assert_eq!(
                xprv.public_key().to_string(Prefix::XPUB),
                v.xpub,
                "{}",
                v.path
            );

            let key = derive_from_mnemonic(ABANDON_ABOUT, v.passphrase, v.path).unwrap();
            assert_eq!(to_hex(&key.secret_key().to_secret_bytes()), v.private_key);
            assert_eq!(to_hex(&key.public_key_bytes()), v.public_key);
            assert_eq!(to_hex(&key.public_key_hash()), v.hash160);
            assert_eq!(key.to_wif(WifNetwork::Mainnet).as_str(), v.wif);
            assert_eq!(key.to_wif(WifNetwork::Testnet).as_str(), v.wif_testnet);

            // WIF round trip back to the same key.
            assert_eq!(decode_wif(v.wif).unwrap().key, key);
        }
    }

    #[test]
    fn bch_default_path_address() {
        let seed = seed_from_mnemonic(ABANDON_ABOUT, "").unwrap();
        let key = derive_bch_key_from_seed(seed.as_slice()).unwrap();
        assert_eq!(
            key.cash_address(Network::Mainnet),
            "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
        );
        assert_eq!(
            cash_address::cash_address_to_p2pkh_locking_bytecode(
                &key.cash_address(Network::Testnet)
            )
            .unwrap()
            .bytecode,
            key.p2pkh_locking_bytecode()
        );
        assert_eq!(
            to_hex(&key.p2pkh_locking_bytecode()),
            "76a914086a977c7dad32a56996af2ce90a727238d4899888ac"
        );
    }

    #[test]
    fn uncompressed_key_has_different_address() {
        let decoded = decode_wif("5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe6E3AgLr").unwrap();
        let uncompressed = decoded.key;
        let compressed = PrivateKey::new(*uncompressed.secret_key(), true);
        assert_eq!(uncompressed.public_key_bytes()[0], 0x04);
        assert_ne!(uncompressed.public_key_hash(), compressed.public_key_hash());
    }

    #[test]
    fn hash160_known_value() {
        // HASH160 of the BIP32 vector #1 master public key; its first 4 bytes
        // are the m/0' parent fingerprint (3442193e).
        let pk = hex("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2");
        assert_eq!(to_hex(&hash160(&pk)[..4]), "3442193e");
    }
}
