// CreateWallet — generate a mnemonic and derive Kaspa addresses (offline).
//
// Demonstrates the identity layer end to end without touching the network:
//   BIP-39 mnemonic → BIP-32 seed → HD account → receive/change addresses.
//
// Run:  swift run CreateWallet

import Foundation
import SwiftyKaspa

// 1. Generate a fresh 24-word recovery phrase from the system CSPRNG.
//    Use `.words12` for a 128-bit phrase. Back this up securely — anyone
//    with the phrase controls the funds.
let mnemonic = Mnemonic.random(.words24)
print("Recovery phrase (\(mnemonic.wordCount.rawValue) words):")
print("  \(mnemonic.phrase)\n")

// 2. Derive the master key from the mnemonic seed. An optional BIP-39
//    passphrase ("25th word") can be supplied here.
let seed = mnemonic.seed(passphrase: "")
let master = try ExtendedPrivateKey(seed: seed)

// 3. Build an HD account (m/44'/111111'/0') on mainnet.
let network: NetworkType = .mainnet
let account = try WalletAccount(masterKey: master, network: network, accountIndex: 0)

// 4. Derive the first few receive and change addresses.
print("First 3 receive addresses (\(network)):")
for address in try account.addresses(.receive, range: 0..<3) {
    print("  \(address.address)")
}

print("\nFirst 3 change addresses:")
for address in try account.addresses(.change, range: 0..<3) {
    print("  \(address.address)")
}

// 5. The account-level public key ("kpub…") can be exported to create a
//    watch-only wallet that can derive addresses and read balances but
//    cannot spend.
print("\nAccount public key (share for watch-only):")
print("  \(account.derivation.accountPublicKey.serialized(.kpub))")

print("\n✓ Wallet created offline — no network calls were made.")
