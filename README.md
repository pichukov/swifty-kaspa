# SwiftyKaspa

[![Swift](https://img.shields.io/badge/Swift-6.1-orange.svg)](https://swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-iOS%2016%2B%20%7C%20macOS%2013%2B-blue.svg)](https://developer.apple.com)
[![SwiftPM](https://img.shields.io/badge/SwiftPM-compatible-brightgreen.svg)](https://swift.org/package-manager)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A **pure-Swift** Kaspa SDK for iOS 16+ / macOS 13+. No Rust, no WASM, no C FFI to Kaspa code — the wallet core of [rusty-kaspa](https://github.com/kaspanet/rusty-kaspa) (v2.0.1, post-Crescendo / post-Toccata) reimplemented as native Swift and validated byte-for-byte against its golden test vectors.

The only third-party dependency is [`swift-secp256k1`](https://github.com/21-DOT-DEV/swift-secp256k1) (Swift bindings to Bitcoin Core's `libsecp256k1`). BLAKE2b, BLAKE3, RIPEMD-160, the Kaspa bech32 codec, BIP-39 / BIP-32, transaction serialization (v0 **and** v1/Toccata), sighash, KIP-9 mass, and a full script interpreter are all implemented in-package.

> ⚠️ **Alpha software handling real funds.** SwiftyKaspa is validated against rusty-kaspa's golden vectors and a live mainnet node, but it has not had an independent third-party audit. Review the [security notes](#security) before using it with mainnet value, and test on `testnet-10` first.

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [Examples](#examples)
- [Modules](#modules)
- [Feature overview](#feature-overview)
- [Correctness](#correctness)
- [Security](#security)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Installation

### Swift Package Manager

Add the package to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/pichukov/swifty-kaspa.git", from: "0.1.0")
]
```

Then add the product(s) you need to your target. The `SwiftyKaspa` umbrella re-exports every module:

```swift
.target(
    name: "MyApp",
    dependencies: [
        .product(name: "SwiftyKaspa", package: "swifty-kaspa")
    ]
)
```

Prefer smaller binaries? Depend only on the modules you use, e.g. `KaspaKeys`, `KaspaWallet`, `KaspaRPC` — see the [module table](#modules).

### Xcode

**File ▸ Add Package Dependencies…**, enter `https://github.com/pichukov/swifty-kaspa.git`, and add the `SwiftyKaspa` library to your app target.

## Quick start

```swift
import SwiftyKaspa

// 1. Create a wallet from a fresh recovery phrase.
let mnemonic = Mnemonic.random(.words24)
let rpc = KaspaRpcClient(url: URL(string: "wss://<node-host>/kaspa/mainnet/wrpc/json")!)
let wallet = try KaspaWallet.from(mnemonic: mnemonic, network: .mainnet, rpc: rpc)

// 2. Connect and read state.
try await rpc.connect()
let address = try await wallet.receiveAddress()          // kaspa:qq…
try await wallet.refreshUtxos()
print("balance:", KaspaUnit.kasString(fromSompi: await wallet.balance))

// 3. Send.
let destination = try Address(string: "kaspa:qz7ulu4c…")
let amount = try KaspaUnit.sompi(fromKas: 1.5)
let txid = try await wallet.send(to: destination, amount: amount)

// 4. Live events (Kaspa runs at 10 blocks/sec — coalesce your UI updates).
try await wallet.streamUtxoChanges()

// 5. Store the seed behind Secure Enclave + biometrics (iOS/macOS device).
let store = SecureKeyStore()
try store.storeSecret(mnemonic.seed(), label: "main", requireBiometrics: true)
```

> **Public nodes:** you need a wRPC-JSON WebSocket endpoint. Run your own `kaspad`, or use a community node (`wss://<host>/kaspa/mainnet/wrpc/json`). Prefer `wss://` for anything non-local.

## Examples

Runnable, self-verifying examples live in [`examples/`](examples) as a standalone SwiftPM package:

```bash
cd examples
swift run CreateWallet          # generate a mnemonic and derive addresses (offline)
swift run OfflineTransaction    # build + sign a payment, verify it with the script engine (offline)
swift run SpendingLimitVault    # a consensus-enforced per-tx spend cap (offline)

# Live (needs a node):
KASPA_NODE_URL=wss://<host>/kaspa/mainnet/wrpc/json swift run CheckBalance kaspa:qz…
```

The three offline examples require no network and print `✓` when they self-verify. See [`examples/README.md`](examples/README.md) for the full list and the Secure Enclave snippet.

## Modules

| Module | Contents |
|---|---|
| `KaspaCore` | Hex, little-endian byte writers/readers (u64-LE length prefixes), `Hash32`, `Sompi`, networks |
| `KaspaHashing` | Pure-Swift keyed BLAKE2b-256 **and BLAKE3**, Kaspa domain hashers (`TransactionSigningHash`, `TransactionV1Id`, `PayloadDigest`, …) |
| `KaspaCrypto` | secp256k1 Schnorr (BIP-340) + ECDSA, BIP-32 tweaks, pure-Swift RIPEMD-160 |
| `KaspaAddress` | `kaspa:` addresses — custom bech32 (64-bit polymod, 8-symbol checksum) |
| `KaspaBip32` | BIP-39 mnemonics (12/24 words), BIP-32 CKD, `kprv`/`kpub` extended keys, Base58Check |
| `KaspaKeys` | Kaspa HD derivation `m/44'\|45'/111111'/…`, receive/change generators, watch-only |
| `KaspaScript` | Full opcode table (incl. Toccata covenant/introspection/`OpZkPrecompile`), script builder, P2PK/P2SH/multisig templates |
| `KaspaTransaction` | Tx model (v0 + v1), TransactionID/Hash (BLAKE2b/BLAKE3), covenant bindings + `CovenantID`, BIP-143-like sighash, Schnorr/ECDSA signing, KIP-9 mass + v1 compute budgets |
| `KaspaScriptEngine` | Full script interpreter (rusty `txscript` port): all opcodes incl. Toccata introspection/covenants, script-unit metering, P2SH, CLTV/CSV — passes the complete ~1800-row reference corpus; compute-budget measurement for v1 inputs |
| `KaspaPSKT` | Partially Signed Kaspa Transactions — role state machine, `PSKT`/`PSKB` hex, multisig co-signing, v1 covenants + compute budgets |
| `KaspaRPC` | wRPC-JSON WebSocket client (`URLSessionWebSocketTask`) with subscriptions, REST fallback incl. paged transaction history |
| `KaspaWallet` | Accounts, UTXO set, coin selection, fee/mass-aware transaction builder, send pipeline, gap-limit address discovery with persisted account metadata, transaction history, covenant + spending-limit vault builders, KRC-20 (all 9 ops) + Kasplex indexer client |
| `KaspaStore` | Secure-Enclave-wrapped key storage (P-256 envelope → Keychain, biometric-gated) |
| `KaspaCovenantKit` | Generic Toccata covenant toolkit — fixed-width param layouts, script/witness builders for stateful on-chain covenants |
| `SwiftyKaspa` | Umbrella module that re-exports all of the above |

## Feature overview

- **HD wallets** — BIP-39 mnemonics, BIP-32/44 derivation, receive/change chains, watch-only accounts from a `kpub`.
- **Addresses** — Kaspa bech32 encode/decode for P2PK (Schnorr), P2PK-ECDSA, and P2SH.
- **Transactions** — build, sign (Schnorr/ECDSA), and serialize both v0 and v1 (Toccata) transactions with KIP-9 mass and v1 compute budgets handled for you.
- **Node connectivity** — wRPC-JSON over WebSocket with subscriptions (UTXO changes, DAA score, …) and a REST fallback for transaction history.
- **Script engine** — a full local interpreter for pre-validating spends before broadcast; passes the entire rusty-kaspa reference corpus.
- **Covenants** — Toccata covenant bindings plus a spending-limit / whitelist / time-lock **vault** built on KIP-10 introspection opcodes (see the [`SpendingLimitVault`](examples/Sources/SpendingLimitVault) example).
- **PSKT** — partially-signed transactions for multisig and offline-signing workflows.
- **KRC-20** — build/sign/recognize commit-reveal inscriptions; balances via the Kasplex indexer.
- **Key storage** — Secure Enclave P-256 envelope wrapping an encrypted seed in the Keychain, optionally biometric-gated.

## Correctness

Every cryptographic layer is validated against golden vectors extracted from rusty-kaspa v2.0.1's own test suites, plus live checks:

- BLAKE2b domain hashes: 30 vectors (`crypto/hashes`) + RFC 7693 / official KAT
- BLAKE3: official BLAKE3-team vectors (unkeyed, keyed, XOF, all tree boundaries) + rusty `PayloadDigest` domain vectors
- Addresses: all `crypto/addresses` codec vectors incl. corruption cases
- BIP-32/39: standard vector 1, Trezor vectors, and Kaspa's `kprv`/`kpub`/`ktrv`/`ktub` vectors
- HD derivation: 60 golden addresses (mainnet receive/change + kaspatest)
- Transaction ID/hash: all 14 `hashing/tx.rs` vectors — v0 BLAKE2b and v1 BLAKE3
- Sighash: all v0 `NoAction` vectors plus the v1 vector, every `SigHashType`
- Script engine: the complete rusty-kaspa reference corpus (`script_tests.json` + `script_tests_covenants.json`, ~1800 rows) with exact error-kind parity, plus real Schnorr/ECDSA/multisig spends
- KIP-9 storage mass: all `test_storage_mass` asserts
- RPC: wire format captured from and tested against a live v2.0.1 mainnet node

```bash
swift test                       # 267 tests, offline
KASPA_LIVE_TESTS=1 swift test    # + live mainnet integration (node + explorer API)
```

## Security

SwiftyKaspa handles private keys and seeds. Please read these before shipping:

- **No configuration ships secrets.** There are no hardcoded keys, seeds, or credentials. The only default endpoints are well-known public Kaspa infrastructure (`api.kaspa.org`, `api.kasplex.org`) used as opt-in fallbacks; you always pass your own node URL to `KaspaRpcClient`.
- **Randomness is CSPRNG-only.** Entropy, Schnorr aux-rand, and all key generation use `SecRandomCopyBytes` / CryptoKit. No `arc4random`/`Int.random` in any key or nonce path.
- **Transport.** Prefer `wss://` for remote nodes; a plain `ws://` remote endpoint exposes which addresses you query and is open to tampering. Loopback (`ws://127.0.0.1`) is fine.
- **Key material lifetime.** Private keys and derived seeds are held in `SecureBytes` — page-locked (`mlock`) buffers that are zeroed (`memset_s`) when released — so they don't linger in freed memory or swap. The residual exposure is the BIP-39 mnemonic **phrase** (a Swift `String`, which can't be reliably wiped) and any `Data` you copy out via `rawBytes`/`seed()`; prefer the `withSecretBytes`/`secureSeed()` accessors and keep secrets short-lived. Use `SecureKeyStore` for at-rest storage.
- **At-rest storage.** `KaspaStore` uses a Secure-Enclave P-256 envelope (ECIES: ephemeral P-256 + HKDF-SHA256 + AES-GCM) around the encrypted seed, stored device-bound (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, non-syncing) and optionally gated by biometrics. On devices without a Secure Enclave (simulator/CI) it falls back to a software wrapping key in the Keychain — do not rely on the fallback for production secrets.
- **Local validation is advisory.** The `KaspaScriptEngine` mirrors consensus rules for pre-flight checks, but the **node remains the authority**. `OpZkPrecompile` proof verification is delegated to the node by design.

Found a vulnerability? See [`SECURITY.md`](SECURITY.md) for responsible disclosure.

## Scope notes

- Both transaction versions are supported: **v0** (standard payments, BLAKE2b ids, sig-op counts) and **v1** (Toccata: BLAKE3 ids, covenant bindings, compute budgets).
- KRC-20 is an off-chain meta-protocol: the SDK builds/signs/recognizes commit-reveal inscriptions, while balances come from the Kasplex indexer (`KasplexClient`).
- Wallet storage uses a native Keychain/Secure-Enclave format, not rusty-kaspa's Borsh `.wallet` file format.
- The spending-limit vault caps a *single* transaction; an attacker with the key can chain withdrawals, so it is damage limitation, not a rate limit. The rule is documented inline in `VaultRule`.

## Development

```bash
swift build
swift test                       # offline
KASPA_LIVE_TESTS=1 swift test    # + live mainnet integration
```

Requires Swift 6.1+ (Xcode 16+). The package uses the Swift 6 language mode with strict concurrency.

## Contributing

Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md). In short: keep changes validated against rusty-kaspa vectors where applicable, add tests, and run `swift test` before opening a PR.

## License

SwiftyKaspa is released under the [MIT License](LICENSE).

It is an independent reimplementation and is not affiliated with or endorsed by the Kaspa project or the rusty-kaspa maintainers.
