// SpendingLimitVault — a consensus-enforced per-withdrawal spending cap.
//
// We compile a `VaultRule.withdrawLimit` into a P2SH redeem script using
// Kaspa's KIP-10 introspection opcodes. Once funds sit on the vault address,
// EVERY node enforces the cap — no wallet, including this one, can move more
// than the limit in a single transaction. This is the covenant-style
// "spending limit" primitive.
//
// The example is fully offline and self-verifying: it derives the vault
// address, builds a compliant withdrawal and proves it passes the script
// engine, then shows that an over-limit withdrawal is rejected up front.
//
// Run:  swift run SpendingLimitVault

import Foundation
import SwiftyKaspa

let network: NetworkType = .mainnet
let prefix = AddressPrefix(networkType: network)

// 1. The vault owner's key. The x-only public key is baked into the rule so
//    only the owner can authorize (capped) withdrawals.
let ownerKey = Secp256k1PrivateKey.random()
let ownerXOnly = Data(ownerKey.publicKey.xOnlyBytes)

// 2. Define the rule: at most 5 KAS may leave the vault per transaction.
let limit = try KaspaUnit.sompi(fromKas: 5)
let rule = VaultRule.withdrawLimit(maxPerWithdrawal: limit)

// 3. Derive the vault's stable P2SH address. Send funds here to protect them.
let vaultAddress = try VaultScripts.address(rule: rule, ownerKey: ownerXOnly, prefix: prefix)
let vaultSpk = try VaultScripts.scriptPublicKey(rule: rule, ownerKey: ownerXOnly)
print("Vault address (cap \(KaspaUnit.kasString(fromSompi: limit)) KAS / tx):")
print("  \(vaultAddress.address)\n")

// 4. Fabricate 20 KAS of vault funds (in practice: wallet.refreshUtxos()).
let vaultUtxo = WalletUtxo(
    outpoint: TransactionOutpoint(
        transactionId: try Hash32(hexString: String(repeating: "22", count: 32)),
        index: 0
    ),
    entry: UtxoEntry(amount: try KaspaUnit.sompi(fromKas: 20), scriptPublicKey: vaultSpk),
    address: vaultAddress
)

// 5. A destination for the withdrawal.
let destinationKey = Secp256k1PrivateKey.random()
let destination = try Address(
    prefix: prefix,
    version: .pubKey,
    payload: Data(destinationKey.publicKey.xOnlyBytes)
)

let vaultBuilder = VaultTransactionBuilder(feeRate: 1.0)

// 6a. A compliant withdrawal of exactly the cap (5 KAS). Change returns to
//     the vault, keeping the remaining balance protected.
var withdrawal = try vaultBuilder.buildWithdrawal(
    rule: rule,
    ownerKey: ownerXOnly,
    vaultUtxos: [vaultUtxo],
    destination: destination,
    amount: limit
)
try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: ownerKey)

print("Compliant withdrawal of \(KaspaUnit.kasString(fromSompi: limit)) KAS:")
print("  outputs: \(withdrawal.transaction.outputs.count) (destination + change back to vault)")
print("  change:  \(KaspaUnit.kasString(fromSompi: withdrawal.changeAmount)) KAS stays in the vault")
print("  fee:     \(KaspaUnit.kasString(fromSompi: withdrawal.fee)) KAS")

// Verify the script engine accepts it — the same check a node runs.
for index in withdrawal.transaction.inputs.indices {
    let engine = try ScriptEngine(
        tx: withdrawal.transaction,
        inputIndex: index,
        utxos: withdrawal.utxos
    )
    try engine.execute()
}
print("  ✓ accepted by the script engine\n")

// 6b. Attempt to exceed the cap (10 KAS). The builder validates the rule
//     locally and refuses — and even if a crafted tx were submitted, the
//     network would reject it.
let overLimit = try KaspaUnit.sompi(fromKas: 10)
do {
    _ = try vaultBuilder.buildWithdrawal(
        rule: rule,
        ownerKey: ownerXOnly,
        vaultUtxos: [vaultUtxo],
        destination: destination,
        amount: overLimit
    )
    print("✗ over-limit withdrawal was unexpectedly allowed")
} catch {
    print("Over-limit withdrawal of \(KaspaUnit.kasString(fromSompi: overLimit)) KAS:")
    print("  ✓ rejected: \(error)")
}

print("\n✓ Spending limit enforced by the redeem script (offline demo).")
