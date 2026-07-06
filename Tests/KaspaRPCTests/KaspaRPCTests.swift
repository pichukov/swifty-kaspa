import Foundation
import KaspaCore
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaRPC

/// Wire-format tests against JSON frames captured from a live
/// rusty-kaspa v2.0.1 mainnet node.
struct WrpcEnvelopeTests {
    @Test func classifiesSuccessResponse() throws {
        let frame = Data(#"{"id":2,"method":"getServerInfo","params":{"hasUtxoIndex":true,"isSynced":true,"networkId":"mainnet","rpcApiRevision":0,"rpcApiVersion":1,"serverVersion":"2.0.1","virtualDaaScore":476071091}}"#.utf8)
        guard case .response(let id, let params) = try WrpcEnvelope.classify(frame) else {
            Issue.record("expected response")
            return
        }
        #expect(id == 2)
        let info = try JSONDecoder().decode(GetServerInfoResponse.self, from: params)
        #expect(info.serverVersion == "2.0.1")
        #expect(info.networkId == "mainnet")
        #expect(info.hasUtxoIndex)
        #expect(info.rpcApiVersion == 1)
    }

    @Test func classifiesErrorResponse() throws {
        let frame = Data(#"{"id":4,"method":"subscribe","error":{"code":0,"message":"request deserialization error","data":null}}"#.utf8)
        guard case .failure(let id, let error) = try WrpcEnvelope.classify(frame) else {
            Issue.record("expected failure")
            return
        }
        #expect(id == 4)
        #expect(error.message == "request deserialization error")
    }

    @Test func classifiesNotification() throws {
        let frame = Data(#"{"method":"virtualDaaScoreChangedNotification","params":{"VirtualDaaScoreChanged":{"virtualDaaScore":476073849}}}"#.utf8)
        guard case .notification(let method, let params) = try WrpcEnvelope.classify(frame) else {
            Issue.record("expected notification")
            return
        }
        guard case .virtualDaaScoreChanged(let score) = KaspaNotification.parse(method: method, params: params) else {
            Issue.record("expected daa score notification")
            return
        }
        #expect(score == 476_073_849)
    }

    @Test func encodesRequestFrame() throws {
        let frame = WrpcEnvelope.encodeRequest(
            id: 7, method: "getBalanceByAddress",
            paramsJSON: Data(#"{"address":"kaspa:qq"}"#.utf8)
        )
        let object = try JSONSerialization.jsonObject(with: frame) as? [String: Any]
        #expect(object?["id"] as? Int == 7)
        #expect(object?["method"] as? String == "getBalanceByAddress")
        #expect((object?["params"] as? [String: Any])?["address"] as? String == "kaspa:qq")
    }

    @Test func subscriptionScopesEncodePascalCase() throws {
        let daa = try JSONSerialization.jsonObject(with: SubscriptionScope.virtualDaaScoreChanged.wireJSON) as? [String: Any]
        #expect(daa?.keys.contains("VirtualDaaScoreChanged") == true)

        let utxo = SubscriptionScope.utxosChanged(addresses: ["kaspa:qq"]).wireObject
        let inner = utxo["UtxosChanged"] as? [String: Any]
        #expect(inner?["addresses"] as? [String] == ["kaspa:qq"])
    }
}

struct RpcModelTests {
    /// Live-captured fee estimate payload.
    @Test func decodesFeeEstimate() throws {
        let json = Data(#"{"priorityBucket":{"feerate":100.0,"estimatedSeconds":0.002},"normalBuckets":[{"feerate":100.0,"estimatedSeconds":0.002}],"lowBuckets":[{"feerate":1.0,"estimatedSeconds":0.9}]}"#.utf8)
        let estimate = try JSONDecoder().decode(RpcFeeEstimate.self, from: json)
        #expect(estimate.lowestFeerate == 1.0)
        #expect(estimate.priorityBucket.feerate == 100.0)
    }

    /// SPK hex form captured live: version 0 BE + script.
    @Test func decodesUtxoEntry() throws {
        let json = Data(#"{"address":"kaspa:qzvedczjpmg0eeg32ly2ztqa3kuz0yvq2qu72rqpl7ddujg8jnezq5rp5etye","outpoint":{"transactionId":"97b17bd5fc45cc877cf36ca19dba358088676a9b52e32f80d2810f4a20df618c","index":0},"utxoEntry":{"amount":259565436,"scriptPublicKey":"0000209996e0520ed0fce51157c8a12c1d8db82791805039e50c01ff9ade490794f220ac","blockDaaScore":476071091,"isCoinbase":true}}"#.utf8)
        let entry = try JSONDecoder().decode(RpcUtxosByAddressesEntry.self, from: json)
        let utxo = try entry.utxoEntry.utxoEntry()
        #expect(utxo.amount == 259_565_436)
        #expect(utxo.scriptPublicKey.version == 0)
        #expect(utxo.scriptPublicKey.script.count == 34)
        #expect(ScriptClass.classify(utxo.scriptPublicKey) != .nonStandard)
    }

    @Test func encodesTransactionForSubmit() throws {
        var tx = Transaction(
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 1),
                    signatureScript: Data([0x41]) + Data(repeating: 7, count: 65),
                    sequence: 0,
                    sigOpCount: 1
                ),
            ],
            outputs: [
                TransactionOutput(value: 1000, scriptPublicKey: ScriptPublicKey(script: Data([0xac]))),
            ]
        )
        tx.mass = 2036

        let encoded = try JSONEncoder().encode(RpcTransaction(tx))
        let object = try JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        #expect(object?["version"] as? Int == 0)
        #expect(object?["subnetworkId"] as? String == String(repeating: "00", count: 20))
        #expect(object?["mass"] as? Int == 2036)
        #expect(object?["storageMass"] as? Int == 2036)

        let inputs = object?["inputs"] as? [[String: Any]]
        #expect(inputs?.first?["sigOpCount"] as? Int == 1)
        #expect(inputs?.first?["computeBudget"] as? Int == 0)
        #expect(inputs?.first?["sequence"] as? Int == 0)

        let outputs = object?["outputs"] as? [[String: Any]]
        #expect(outputs?.first?["value"] as? Int == 1000)
        #expect(outputs?.first?["scriptPublicKey"] as? String == "0000ac")
    }
}

/// Live tests against public infrastructure. Enabled only with
/// `KASPA_LIVE_TESTS=1` in the environment.
struct LiveNetworkTests {
    static let liveEnabled = ProcessInfo.processInfo.environment["KASPA_LIVE_TESTS"] == "1"
    static let publicNode = URL(string: "wss://kate.kaspa.red/kaspa/mainnet/wrpc/json")!

    @Test(.enabled(if: liveEnabled)) func wrpcRoundTrip() async throws {
        let client = KaspaRpcClient(url: Self.publicNode)
        try await client.connect()
        defer { Task { await client.disconnect() } }

        let info = try await client.serverInfo()
        #expect(info.isSynced)
        #expect(info.networkId == "mainnet")

        let balance = try await client.balance(address: "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf")
        #expect(balance >= 0)

        let estimate = try await client.feeEstimate()
        #expect(estimate.priorityBucket.feerate >= 1)
    }

    @Test(.enabled(if: liveEnabled), .timeLimit(.minutes(1))) func daaScoreSubscription() async throws {
        let client = KaspaRpcClient(url: Self.publicNode)
        try await client.connect()
        defer { Task { await client.disconnect() } }

        let stream = await client.notifications()
        try await client.subscribe(.virtualDaaScoreChanged)

        var scores: [UInt64] = []
        for await notification in stream {
            if case .virtualDaaScoreChanged(let score) = notification {
                scores.append(score)
                if scores.count >= 3 { break }
            }
        }
        #expect(scores.count == 3)
        #expect(scores[2] >= scores[0])
    }

    /// The wallet's live-update scope: `UtxosChanged` for a specific
    /// address must subscribe cleanly and leave the socket healthy (an
    /// actual event needs on-chain funds movement, so only the subscription
    /// handshake is asserted here — the push pipeline itself is covered by
    /// `daaScoreSubscription`).
    @Test(.enabled(if: liveEnabled), .timeLimit(.minutes(1))) func utxosChangedSubscription() async throws {
        let client = KaspaRpcClient(url: Self.publicNode)
        try await client.connect()
        defer { Task { await client.disconnect() } }

        try await client.subscribe(.utxosChanged(addresses: [
            "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf"
        ]))
        // Socket must remain fully operational after the subscription.
        try await client.ping()
        let info = try await client.serverInfo()
        #expect(info.isSynced)
        try await client.unsubscribe(.utxosChanged(addresses: [
            "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf"
        ]))
    }

    @Test(.enabled(if: liveEnabled)) func restFallback() async throws {
        let rest = KaspaRestClient()
        let balance = try await rest.balance(address: "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf")
        #expect(balance >= 0)
        let estimate = try await rest.feeEstimate()
        #expect(estimate.priorityBucket.feerate >= 1)
    }
}

/// The wire shape of a pushed `UtxosChanged` notification, mirroring rusty
/// `UtxosChangedNotification` serde (camelCase; added/removed both carry
/// full utxo entries via `utxo_set_into_rpc`). A decode failure here would
/// silently degrade to `.raw` and kill live wallet updates.
struct UtxosChangedNotificationParsingTests {
    @Test func parsesUtxosChangedFrame() throws {
        let frame = Data("""
        {"method":"utxosChangedNotification","params":{"UtxosChanged":{\
        "added":[{"address":"kaspa:qpfurqz222d37d4u0we6kyzaw3p45xdf0v5wwecalvquxmtjr4zc6aul3pycc",\
        "outpoint":{"transactionId":"9c053a88d04accda18905041a85a86b0240213cb5befad5f12d999dca66bd112","index":0},\
        "utxoEntry":{"amount":20000000,"scriptPublicKey":"202c0b0a4c1f84e31b7234adb319ae970b6943592f0eae5e8513fcc476d0d211a5ac",\
        "blockDaaScore":474847810,"isCoinbase":false}}],\
        "removed":[{"address":"kaspa:qpfurqz222d37d4u0we6kyzaw3p45xdf0v5wwecalvquxmtjr4zc6aul3pycc",\
        "outpoint":{"transactionId":"3846bf8ab38449e0af9eedd788546c42f7d170eaa2523a5ea30a74f479aec0c2","index":1},\
        "utxoEntry":{"amount":74747856232,"scriptPublicKey":"20a9ba64964fdfd326fdb8e0eceeb8e03b55db8cbed8890f2d7fb8cd58e642fbc1ac",\
        "blockDaaScore":474850000,"isCoinbase":false}}]}}}
        """.utf8)

        guard case .notification(let method, let params) = try WrpcEnvelope.classify(frame) else {
            Issue.record("expected notification envelope")
            return
        }
        let parsed = KaspaNotification.parse(method: method, params: params)
        guard case .utxosChanged(let added, let removed) = parsed else {
            Issue.record("expected utxosChanged, got \(parsed)")
            return
        }
        #expect(added.count == 1)
        #expect(added[0].utxoEntry.amount == 20_000_000)
        #expect(added[0].address?.hasSuffix("aul3pycc") == true)
        #expect(removed.count == 1)
        #expect(removed[0].utxoEntry.amount == 74_747_856_232)
    }
}
