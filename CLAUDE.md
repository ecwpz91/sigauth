# Project: sigauth

## Purpose
Standalone, stateless Bitcoin Cash (BCH) cryptographic, address, and transaction signing library crate modeled on `@bitauth/libauth`.
Designed to be MIT-licensed, extracted into its own repository, and reused across unrelated projects with no coupling to any application.

Reference TypeScript implementation and test vectors live at `../libauth/src/lib/` (read-only oracle).

## Architectural Boundaries
- **Pure library only:** `sigauth` provides deterministic functions and data structures for BCH addresses, keys/WIF/HD derivation, raw transaction serialization, and `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`) preimage hashing & `secp256k1` signing.
- **Zero app or service baggage:** No application-specific names or identifiers, order/refund/ledger logic, environment variable readers, config files, HTTP servers (`axum`), async runtimes (`tokio`), TLS clients (`rustls`), or disk/database persistence.
- **Explicit inputs:** Public APIs take explicit arguments (e.g., network/prefix, keys, inputs, outputs, fee/change parameters) rather than relying on global state or app-specific defaults.
- **Lean dependencies:** Only include cryptographic, encoding, serialization, and testing crates needed by the library modules.

## Verification & Quality Rules
- Every module must have unit tests (`cargo test -p sigauth`) verified against test vectors from `../libauth/src/lib/**/*.spec.ts` where applicable.
- Rely on audited crates (`secp256k1`, `sha2`, `ripemd`, `bip32`, `bip39`, etc.) rather than custom elliptic curve or hash math.
- Keep `LICENSE` (MIT) and `README.md` focused purely on `sigauth` as a general-purpose BCH signing library.