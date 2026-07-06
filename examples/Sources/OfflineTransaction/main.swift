// OfflineTransaction — build and sign a payment, then verify it locally.
//
// No node is required: we fabricate a UTXO we own, build a change-returning
// payment with the fee/mass-aware `TransactionBuilder`, sign it, and then
// run every input through the `ScriptEngine` to prove the signatures satisfy
// the scripts — exactly the check a node performs before accepting a tx.
//
// Run:  swift run OfflineTransaction

import Foundation
import SwiftyKaspa

let network: NetworkType = .mainnet
let prefix = AddressPrefix(networkType: network)

// 1. A key we control, and its standard Schnorr (P2PK) address.
let ownerKey = Secp256k1PrivateKey.random()
let ownerAddress = try Address(
    prefix: prefix,
    version: .pubKey,
    payload: Data(ownerKey.publicKey.xOnlyBytes)
)
let ownerSpk = try StandardScripts.payToAddress(ownerAddress)

// 2. A fabricated UTXO worth 10 KAS locked to our address. On a real wallet
//    these come from `wallet.refreshUtxos()`.
let fundingAmount = try KaspaUnit.sompi(fromKas: 10)
let utxo = WalletUtxo(
    outpoint: TransactionOutpoint(
        transactionId: try Hash32(hexString: String(repeating: "11", count: 32)),
        index: 0
    ),
    entry: UtxoEntry(amount: fundingAmount, scriptPublicKey: ownerSpk),
    address: ownerAddress
)

// 3. Pay 2.5 KAS to someone else; change returns to our own address.
let recipientKey = Secp256k1PrivateKey.random()
let recipient = try Address(
    prefix: prefix,
    version: .pubKey,
    payload: Data(recipientKey.publicKey.xOnlyBytes)
)
let sendAmount = try KaspaUnit.sompi(fromKas: 2.5)

let builder = TransactionBuilder(feeRate: 1.0)
var built = try builder.build(
    payments: [.init(address: recipient, amount: sendAmount)],
    available: [utxo],
    changeAddress: ownerAddress
)

print("Built transaction:")
print("  inputs:  \(built.transaction.inputs.count)")
print("  outputs: \(built.transaction.outputs.count)")
print("  send:    \(KaspaUnit.kasString(fromSompi: sendAmount)) KAS → \(recipient.address)")
print("  change:  \(KaspaUnit.kasString(fromSompi: built.changeAmount)) KAS")
print("  fee:     \(KaspaUnit.kasString(fromSompi: built.fee)) KAS")
print("  mass:    \(built.mass) grams\n")

// 4. Sign every input with our key.
try TransactionSigner.sign(&built.transaction, utxos: built.utxos, privateKeys: [ownerKey])

// 5. Verify locally: execute each input's script the way a node would.
for index in built.transaction.inputs.indices {
    let engine = try ScriptEngine(
        tx: built.transaction,
        inputIndex: index,
        utxos: built.utxos
    )
    try engine.execute()
    print("✓ input \(index) signature valid")
}

let txid = try built.transaction.id().hexString
print("\n✓ Transaction \(txid) is fully signed and self-verified offline.")
