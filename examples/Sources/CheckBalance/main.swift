// CheckBalance — connect to a Kaspa node and read balances (live).
//
// Requires a wRPC-JSON WebSocket endpoint. Point it at your own node or a
// public one:
//
//   KASPA_NODE_URL=wss://<host>/kaspa/mainnet/wrpc/json \
//     swift run CheckBalance kaspa:qz…
//
// With a mnemonic it restores an HD wallet, discovers used addresses, and
// prints the total balance instead:
//
//   KASPA_NODE_URL=… KASPA_MNEMONIC="word word …" swift run CheckBalance

import Foundation
import SwiftyKaspa

guard let urlString = ProcessInfo.processInfo.environment["KASPA_NODE_URL"],
      let url = URL(string: urlString)
else {
    print("Set KASPA_NODE_URL to a wRPC-JSON endpoint, e.g.")
    print("  KASPA_NODE_URL=wss://<host>/kaspa/mainnet/wrpc/json swift run CheckBalance kaspa:qz…")
    exit(0)
}

// Warn (don't block) on non-TLS remote endpoints — ws:// leaks which
// addresses you query and is open to tampering. Loopback is fine.
if url.scheme == "ws", let host = url.host, host != "127.0.0.1", host != "localhost" {
    print("⚠️  \(url.scheme!):// is not encrypted — prefer wss:// for remote nodes.\n")
}

let rpc = KaspaRpcClient(url: url)
try await rpc.connect()
defer { Task { await rpc.disconnect() } }

let info = try await rpc.serverInfo()
print("Connected. Node synced: \(info.isSynced), version: \(info.serverVersion)\n")

let env = ProcessInfo.processInfo.environment
if let phrase = env["KASPA_MNEMONIC"] {
    // Wallet mode: restore, discover addresses, sum the balance.
    let mnemonic = try Mnemonic(phrase: phrase)
    let wallet = try KaspaWallet.from(mnemonic: mnemonic, network: .mainnet, rpc: rpc)
    try await wallet.refreshUtxos()
    let receive = try await wallet.receiveAddress()
    let balance = await wallet.balance
    print("Receive address: \(receive.address)")
    print("Balance:         \(KaspaUnit.kasString(fromSompi: balance)) KAS")
} else if CommandLine.arguments.count > 1 {
    // Address mode: query a single address.
    let address = CommandLine.arguments[1]
    let balance = try await rpc.balance(address: address)
    print("Address: \(address)")
    print("Balance: \(KaspaUnit.kasString(fromSompi: balance)) KAS")
} else {
    print("Pass a kaspa: address argument, or set KASPA_MNEMONIC to use wallet mode.")
}
