import Foundation
import KaspaCore
import KaspaScript
import Testing
@testable import KaspaTransaction

struct CovenantTests {
    /// Cross-check vector generated independently with Python's
    /// `hashlib.blake2b(data, digest_size=32, key=b"CovenantID")` over the
    /// serialization defined by rusty-kaspa
    /// `consensus/core/src/hashing/covenant_id.rs`:
    /// `txid ‖ index(u32) ‖ count(u64) ‖ (index(u32) ‖ value(u64) ‖
    /// spk_version(u16) ‖ len(u64) ‖ script)*`, all little-endian.
    @Test func covenantIdCrossCheck() throws {
        let outpoint = TransactionOutpoint(
            transactionId: try Hash32(Data(repeating: 0x11, count: 32)),
            index: 5
        )
        let outputA = TransactionOutput(
            value: 1564,
            scriptPublicKey: ScriptPublicKey(version: 7, script: Data([1, 2, 3, 4, 5]))
        )
        let outputB = TransactionOutput(
            value: 42,
            scriptPublicKey: ScriptPublicKey(
                version: 0,
                script: Data([0xaa, 0x20]) + Data(repeating: 0x22, count: 32) + Data([0x87])
            )
        )

        let id = covenantId(genesisOutpoint: outpoint, authOutputs: [(1, outputA), (3, outputB)])
        #expect(id.hexString == "419150f1a6243c6772f3f107e326a35f903e92a38588eeaad701269e9c04a345")
    }

    @Test func covenantIdExcludesTheBindingItself() throws {
        // The bound outputs' own covenant fields must not enter the id
        // (avoids self-reference) — rusty hashes value/spk only.
        let outpoint = TransactionOutpoint(transactionId: .zero, index: 0)
        var output = TransactionOutput(
            value: 100,
            scriptPublicKey: ScriptPublicKey(version: 0, script: Data([0x51]))
        )
        let bare = covenantId(genesisOutpoint: outpoint, authOutputs: [(0, output)])
        output.covenant = CovenantBinding(authorizingInput: 0, covenantId: .zero)
        let bound = covenantId(genesisOutpoint: outpoint, authOutputs: [(0, output)])
        #expect(bare == bound)
    }
}
