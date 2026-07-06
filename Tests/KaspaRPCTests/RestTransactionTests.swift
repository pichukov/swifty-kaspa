import Foundation
import Testing
@testable import KaspaRPC

/// Decoding of explorer-API transactions. The fixture is a live response
/// captured from `api.kaspa.org` `full-transactions-page` with
/// `resolve_previous_outpoints=light` (note the string-typed `mass`,
/// `sig_op_count`, and `previous_outpoint_index`).
struct RestTransactionTests {
    static let sampleJSON = """
    [{
        "subnetwork_id": "0000000000000000000000000000000000000000",
        "transaction_id": "2de30034c236ebc4d0c6beeb8b78add2d39f699fb943f5a132de793f462c3d23",
        "hash": "d9afa75de3d866d17a13aff94e36a15255457af13db0704f8f6083a7bed756a4",
        "mass": "2036",
        "payload": null,
        "block_hash": ["01d7c8598b742b5c12f887bd4a63551199fcbc460e5434a105f536f7038ff930"],
        "block_time": 1772543921441,
        "version": 0,
        "is_accepted": true,
        "accepting_block_hash": "5a11f83b3df99197f128562a48ae91c5208d50e2aa42733d8f4f5edce8bc13cf",
        "accepting_block_blue_score": 369401244,
        "accepting_block_time": 1772543907465,
        "inputs": [{
            "transaction_id": "2de30034c236ebc4d0c6beeb8b78add2d39f699fb943f5a132de793f462c3d23",
            "index": 0,
            "previous_outpoint_hash": "6d8242f50e61154b9532fe04ab1b1bfd9196c70b11669ff1c0c1224aab7e61b0",
            "previous_outpoint_index": "1",
            "previous_outpoint_address": "kaspa:qr85gz7hvp76mtws6p236uv5xxdk57dzfe4p06ues0rlqhtqy3rtqqx7eeq3u",
            "previous_outpoint_amount": 50960108648,
            "signature_script": "4184514ad2cf1e89aed3f6befb9aba67b046ccf7a1cb6a0f7dda092db25d2d7235cd9e89fa4bbffa762ce81e5aef2882cb492b7b2274c83cce1607de4fe01cbfb201",
            "sig_op_count": "1",
            "compute_budget": null,
            "covenant_id": null
        }],
        "outputs": [{
            "transaction_id": "2de30034c236ebc4d0c6beeb8b78add2d39f699fb943f5a132de793f462c3d23",
            "index": 0,
            "amount": 39800000000,
            "script_public_key": "202c0b0a4c1f84e31b7234adb319ae970b6943592f0eae5e8513fcc476d0d211a5ac",
            "script_public_key_address": "kaspa:qqkqkzjvr7zwxxmjxjkmxxdwju9kjs6e9u82uh59z07vgaks6gg62v8707g73",
            "script_public_key_type": "pubkey",
            "covenant_authorizing_input": null,
            "covenant_id": null
        }, {
            "transaction_id": "2de30034c236ebc4d0c6beeb8b78add2d39f699fb943f5a132de793f462c3d23",
            "index": 1,
            "amount": 11160106612,
            "script_public_key": "20cf440bd7607dadadd0d0551d7194319b6a79a24e6a17eb9983c7f05d602446b0ac",
            "script_public_key_address": "kaspa:qr85gz7hvp76mtws6p236uv5xxdk57dzfe4p06ues0rlqhtqy3rtqqx7eeq3u",
            "script_public_key_type": "pubkey",
            "covenant_authorizing_input": null,
            "covenant_id": null
        }]
    }]
    """

    static func sampleTransactions() throws -> [RestTransaction] {
        try JSONDecoder().decode([RestTransaction].self, from: Data(sampleJSON.utf8))
    }

    @Test func decodesLiveCapturedShape() throws {
        let transactions = try Self.sampleTransactions()
        let tx = try #require(transactions.first)

        #expect(tx.transactionId == "2de30034c236ebc4d0c6beeb8b78add2d39f699fb943f5a132de793f462c3d23")
        #expect(tx.mass?.value == 2036) // string-typed in JSON
        #expect(tx.blockTime == 1_772_543_921_441)
        #expect(tx.isAccepted == true)
        #expect(tx.acceptingBlockBlueScore == 369_401_244)
        #expect(tx.payload == nil)

        let input = try #require(tx.inputs?.first)
        #expect(input.previousOutpointIndex?.value == 1) // string-typed
        #expect(input.previousOutpointAmount == 50_960_108_648)
        #expect(input.sigOpCount?.value == 1)
        #expect(input.computeBudget == nil)

        let output = try #require(tx.outputs?.first)
        #expect(output.amount == 39_800_000_000)
        #expect(output.scriptPublicKeyAddress?.hasPrefix("kaspa:qqkqk") == true)
        #expect(output.scriptPublicKeyType == "pubkey")
    }

    @Test func restUInt64AcceptsNumbersAndStrings() throws {
        struct Wrapper: Decodable { let value: RestUInt64 }
        let fromNumber = try JSONDecoder().decode(Wrapper.self, from: Data(#"{"value": 42}"#.utf8))
        let fromString = try JSONDecoder().decode(Wrapper.self, from: Data(#"{"value": "42"}"#.utf8))
        #expect(fromNumber.value.value == 42)
        #expect(fromString.value.value == 42)
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(Wrapper.self, from: Data(#"{"value": "abc"}"#.utf8))
        }
    }

    static let liveEnabled = ProcessInfo.processInfo.environment["KASPA_LIVE_TESTS"] == "1"

    @Test(.enabled(if: liveEnabled), .timeLimit(.minutes(1)))
    func liveTransactionHistoryPage() async throws {
        let client = KaspaRestClient()
        let address = "kaspa:qqkqkzjvr7zwxxmjxjkmxxdwju9kjs6e9u82uh59z07vgaks6gg62v8707g73"

        let page = try await client.transactions(address: address, limit: 5)
        #expect(page.transactions.isEmpty == false)
        #expect(page.transactions.allSatisfy { $0.transactionId.count == 64 })

        let count = try await client.transactionCount(address: address)
        #expect(count > 0)

        let first = try #require(page.transactions.first)
        let fetched = try await client.transaction(id: first.transactionId)
        #expect(fetched.transactionId == first.transactionId)
    }
}
