# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial public release preparation: MIT license, contribution and security
  policies, and a runnable [`examples/`](examples) package.
- `SecureBytes`: a page-locked (`mlock`), zero-on-release (`memset_s`) buffer
  for secret material. `Secp256k1PrivateKey` (and therefore all derived keys),
  `Mnemonic.entropy`, and the BIP-39 seed are now backed by it, with
  `withSecretBytes` / `Mnemonic.secureSeed()` accessors that avoid copying
  secrets into unmanaged `Data`. Constant-time comparison for secret scalars.

### Security
- Fixed a force-unwrap in the PSKT finalizer that let a malicious partially
  signed transaction crash a co-signer (`Data(hexString:)!` → now throws).

## [0.1.0] - 2026-07-06

First public release.

### Added
- Pure-Swift Kaspa SDK for iOS 16+ / macOS 13+ with a single third-party
  dependency (`swift-secp256k1`).
- Hashing: keyed BLAKE2b-256, BLAKE3, RIPEMD-160, and Kaspa domain hashers.
- Identity: BIP-39 mnemonics, BIP-32 CKD, `kprv`/`kpub` extended keys,
  Kaspa bech32 addresses, and HD derivation (receive/change, watch-only).
- Transactions: v0 and v1 (Toccata) models, TransactionID/Hash, BIP-143-like
  sighash, Schnorr/ECDSA signing, KIP-9 mass, and v1 compute budgets.
- Script: full opcode table with a builder and standard templates; a complete
  script interpreter that passes the rusty-kaspa reference corpus.
- Node connectivity: wRPC-JSON WebSocket client with subscriptions and a REST
  fallback for transaction history.
- Wallet: UTXO tracking, coin selection, fee/mass-aware sending, gap-limit
  address discovery, transaction history, KRC-20 support, and a Kasplex
  indexer client.
- Covenants: Toccata covenant bindings, a generic covenant toolkit, and a
  spending-limit / whitelist / time-lock vault built on KIP-10 introspection.
- PSKT: partially-signed transactions for multisig and offline signing.
- Storage: Secure-Enclave-wrapped key storage in the Keychain.

[Unreleased]: https://github.com/pichukov/swifty-kaspa/compare/0.1.0...HEAD
[0.1.0]: https://github.com/pichukov/swifty-kaspa/releases/tag/0.1.0
