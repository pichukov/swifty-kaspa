// SendTransaction — restore a wallet and broadcast a real payment (live).
//
// This spends real funds. It only broadcasts when KASPA_CONFIRM=yes is set;
// otherwise it connects, syncs UTXOs and reports what it would send.
//
//   KASPA_NODE_URL=wss://<host>/kaspa/mainnet/wrpc/json \
//   KASPA_MNEMONIC="word word …" \
//   KASPA_SEND_TO=kaspa:qz… \
//   KASPA_SEND_KAS=1.5 \
//   KASPA_CONFIRM=yes \
//     swift run SendTransaction

import Foundation
import SwiftyKaspa

let env = ProcessInfo.processInfo.environment

guard let urlString = env["KASPA_NODE_URL"], let url = URL(string: urlString),
      let phrase = env["KASPA_MNEMONIC"],
      let toString = env["KASPA_SEND_TO"],
      let kasString = env["KASPA_SEND_KAS"], let kas = Decimal(string: kasString)
else {
    print("Required environment: KASPA_NODE_URL, KASPA_MNEMONIC, KASPA_SEND_TO, KASPA_SEND_KAS")
    print("Add KASPA_CONFIRM=yes to actually broadcast. See the header for an example.")
    exit(0)
}

let mnemonic = try Mnemonic(phrase: phrase)
let destination = try Address(string: toString)
let amount = try KaspaUnit.sompi(fromKas: kas)

// Infer the network from the destination address prefix.
let network: NetworkType
switch destination.prefix {
case .mainnet: network = .mainnet
case .testnet: network = .testnet
case .simnet: network = .simnet
case .devnet: network = .devnet
case .custom: network = .mainnet
}

let rpc = KaspaRpcClient(url: url)
try await rpc.connect()

let wallet = try KaspaWallet.from(mnemonic: mnemonic, network: network, rpc: rpc)
try await wallet.refreshUtxos()

let balance = await wallet.balance
print("Wallet balance: \(KaspaUnit.kasString(fromSompi: balance)) KAS")
print("Sending:        \(KaspaUnit.kasString(fromSompi: amount)) KAS → \(destination.address)")

guard env["KASPA_CONFIRM"] == "yes" else {
    print("\nDry run — set KASPA_CONFIRM=yes to broadcast. Nothing was sent.")
    await rpc.disconnect()
    exit(0)
}

let txid = try await wallet.send(to: destination, amount: amount)
print("\n✓ Broadcast. Transaction id: \(txid)")
await rpc.disconnect()
