# SwiftyKaspa Examples

A standalone SwiftPM package of runnable examples. It depends on the SDK in
the parent directory by path, so it always builds against your local checkout.

```bash
cd examples
swift build
```

## Offline examples (no node, self-verifying)

| Command | What it shows |
|---|---|
| `swift run CreateWallet` | Generate a BIP-39 mnemonic, derive the HD account, and print receive/change addresses and the watch-only `kpub`. |
| `swift run OfflineTransaction` | Build a fee/mass-aware payment against a fabricated UTXO, sign it, and **verify every input with the script engine** — the same check a node performs. |
| `swift run SpendingLimitVault` | Compile a `VaultRule.withdrawLimit` into a P2SH covenant, derive the vault address, prove a compliant withdrawal passes the script engine, and show an over-limit withdrawal is rejected. |

These print `✓` lines and exit 0 when they succeed. Nothing leaves your machine.

## Live examples (require a node)

Set a wRPC-JSON WebSocket endpoint. Prefer `wss://` for remote nodes.

```bash
# Balance of a single address:
KASPA_NODE_URL=wss://<host>/kaspa/mainnet/wrpc/json \
  swift run CheckBalance kaspa:qz…

# Balance of a restored HD wallet:
KASPA_NODE_URL=… KASPA_MNEMONIC="word word …" swift run CheckBalance

# Send (dry-run unless KASPA_CONFIRM=yes). This spends real funds — test on testnet first.
KASPA_NODE_URL=… \
KASPA_MNEMONIC="word word …" \
KASPA_SEND_TO=kaspa:qz… \
KASPA_SEND_KAS=1.5 \
KASPA_CONFIRM=yes \
  swift run SendTransaction
```

`SendTransaction` connects and reports what it *would* send unless
`KASPA_CONFIRM=yes` is set, so you can dry-run safely.

## Secure Enclave storage (device-only)

`SecureKeyStore` uses the Secure Enclave and Keychain, which need a signed app
with the right entitlements — it does not run from a plain command-line tool.
Use it inside your iOS/macOS app:

```swift
import SwiftyKaspa

let store = SecureKeyStore()

// Store the seed, gated by Face ID / Touch ID.
try store.storeSecret(mnemonic.seed(), label: "main", requireBiometrics: true)

// Later — prompts for biometrics if required.
let seed = try store.loadSecret(label: "main")
let wallet = try KaspaWallet.from(
    mnemonic: try Mnemonic(entropy: /* … */ Data()),
    network: .mainnet,
    rpc: rpc
)

// Housekeeping.
print(store.hasSecret(label: "main"))   // true
store.deleteSecret(label: "main")
```
