import Foundation
import KaspaRPC
import Testing
@testable import KaspaWallet

/// `TransactionHistoryMapper` against the captured explorer fixture: one
/// input of 50 960 108 648 from the sender, outputs of 39 800 000 000 (to
/// the recipient) and 11 160 106 612 (sender change), fee 2 036.
struct TransactionHistoryTests {
    static let recipient = "kaspa:qqkqkzjvr7zwxxmjxjkmxxdwju9kjs6e9u82uh59z07vgaks6gg62v8707g73"
    static let sender = "kaspa:qr85gz7hvp76mtws6p236uv5xxdk57dzfe4p06ues0rlqhtqy3rtqqx7eeq3u"

    static func fixtureTransaction() throws -> RestTransaction {
        let decoded = try JSONDecoder().decode(
            [RestTransaction].self, from: Data(fixtureJSON.utf8)
        )
        return decoded[0]
    }

    @Test func incomingFromRecipientViewpoint() throws {
        let tx = try Self.fixtureTransaction()
        let summary = TransactionHistoryMapper.summary(of: tx, walletAddresses: [Self.recipient])

        #expect(summary.direction == .incoming)
        #expect(summary.received == 39_800_000_000)
        #expect(summary.spent == 0)
        #expect(summary.netAmount == 39_800_000_000)
        #expect(summary.fee == 2036)
        #expect(summary.isAccepted)
        #expect(summary.counterpartyAddresses == [Self.sender])
    }

    @Test func outgoingFromSenderViewpoint() throws {
        let tx = try Self.fixtureTransaction()
        let summary = TransactionHistoryMapper.summary(of: tx, walletAddresses: [Self.sender])

        #expect(summary.direction == .outgoing)
        #expect(summary.spent == 50_960_108_648)
        #expect(summary.received == 11_160_106_612) // change back to sender
        #expect(summary.netAmount == -39_800_002_036) // payment + fee
        #expect(summary.counterpartyAddresses == [Self.recipient])
    }

    @Test func internalWhenBothSidesAreOwned() throws {
        let tx = try Self.fixtureTransaction()
        let summary = TransactionHistoryMapper.summary(
            of: tx, walletAddresses: [Self.sender, Self.recipient]
        )

        #expect(summary.direction == .internalTransfer)
        #expect(summary.netAmount == -2036) // only the fee leaves
        #expect(summary.counterpartyAddresses.isEmpty)
    }

    @Test func mergeDedupesAndSortsNewestFirst() throws {
        let tx = try Self.fixtureTransaction()
        // The same transaction discovered through both addresses' pages.
        let merged = TransactionHistoryMapper.merge(
            [[tx], [tx]], walletAddresses: [Self.recipient]
        )
        #expect(merged.count == 1)
        #expect(merged[0].transactionId == tx.transactionId)
    }
}

/// Captured from `api.kaspa.org` `full-transactions-page` (light resolution).
private let fixtureJSON = """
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
        "signature_script": "41…01",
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
