import Foundation
import KaspaCore
import KaspaScript
import Testing
@testable import KaspaTransaction

/// Golden vectors from rusty-kaspa v2.0.1
/// `consensus/core/src/hashing/tx.rs` `test_transaction_hashing`
/// (v0 tests #1–#9 BLAKE2b; v1 tests #10–#14 BLAKE3).
struct TxHashingGoldenVectorTests {
    static let sharedInput = TransactionInput(
        previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 2),
        signatureScript: Data([1, 2]),
        sequence: 7,
        sigOpCount: 5
    )

    static let sharedOutput = TransactionOutput(
        value: 1564,
        scriptPublicKey: ScriptPublicKey(version: 7, script: Data([1, 2, 3, 4, 5]))
    )

    static func namedInput() throws -> TransactionInput {
        TransactionInput(
            previousOutpoint: TransactionOutpoint(
                transactionId: try Hash32(hexString: "59b3d6dc6cdc660c389c3fdb5704c48c598d279cdf1bab54182db586a4c95dd5"),
                index: 2
            ),
            signatureScript: Data([1, 2]),
            sequence: 7,
            sigOpCount: 5
        )
    }

    @Test func test1EmptyTransaction() throws {
        let tx = Transaction(inputs: [], outputs: [])
        #expect(try tx.id().hexString == "2c18d5e59ca8fc4c23d9560da3bf738a8f40935c11c162017fbf2c907b7e665c")
        #expect(tx.hash().hexString == "c9e29784564c269ce2faaffd3487cb4684383018ace11133de082dce4bb88b0b")
    }

    @Test func test2SingleInput() throws {
        let tx = Transaction(inputs: [Self.sharedInput], outputs: [])
        #expect(try tx.id().hexString == "b2d65ae36e123eb73f253176d7234a57656b84d0d60b9fc746ab0d0f085c9cc7")
        #expect(tx.hash().hexString == "7d9f7cfdd77f236a41895ac5cdda2fa42f7122964ba995fdfacebce54efad7e8")
    }

    @Test func test3InputAndOutput() throws {
        let tx = Transaction(inputs: [Self.sharedInput], outputs: [Self.sharedOutput])
        #expect(try tx.id().hexString == "67289b12146d1b5ef384332137399791a5cfe89506ff31688b0d95ae821d0a0c")
        #expect(tx.hash().hexString == "492279c0ed5018aa00b0b2d42c1c42350285f2e689236a81829edaf818e30fdb")
    }

    @Test func test4LockTimeAndGas() throws {
        let tx = Transaction(
            inputs: [Self.sharedInput], outputs: [Self.sharedOutput], lockTime: 54, gas: 3
        )
        #expect(try tx.id().hexString == "7cd34b788d7d230970d4bfd955c34c5abc49e3bcdd5adb03a77bb71d05554401")
        #expect(tx.hash().hexString == "de319664ee9f4197e89be0d0e08b2b6cac110efc2cf107de1fbc6bd2ce29d545")
    }

    @Test func test5NamedOutpoint() throws {
        let tx = Transaction(
            inputs: [try Self.namedInput()], outputs: [Self.sharedOutput], lockTime: 54, gas: 3
        )
        #expect(try tx.id().hexString == "c9dd78e818445f617a28348d6db752142e2fab440effa58140ad2773e638b628")
        #expect(tx.hash().hexString == "1be9978bcab9424f15adac6fca0a64c3f56344a7cd0ec92a225496e19a0d122c")
    }

    @Test func test6CoinbaseSubnetwork() throws {
        let tx = Transaction(
            inputs: [], outputs: [Self.sharedOutput], lockTime: 54, subnetworkId: .coinbase, gas: 3
        )
        #expect(try tx.id().hexString == "2578783ec93c3a02414a228e10b1b5af298623254775f972f97df08d4ec28c8f")
        #expect(tx.hash().hexString == "dffa96c75ef9d17520991fc6d88813531e230488e75b65f65ce958f2d54d2451")
    }

    @Test func test7RegistrySubnetwork() throws {
        let tx = Transaction(
            inputs: [try Self.namedInput()], outputs: [Self.sharedOutput], lockTime: 54,
            subnetworkId: .registry, gas: 3
        )
        #expect(try tx.id().hexString == "3f6cea6d7ac8f6b2f86209fa748ea0ef5a1d5d380d43b79e77d52e770bb9a7b9")
        #expect(tx.hash().hexString == "9abf01c6c312dd984ff19c23bec85e8678e6ea34041fe3c5de52fd9344adac63")
    }

    @Test func test8PayloadAffectsIdAndHash() throws {
        let tx = Transaction(
            inputs: [try Self.namedInput()], outputs: [Self.sharedOutput], lockTime: 54,
            subnetworkId: .registry, gas: 3, payload: Data([1, 2, 3])
        )
        #expect(try tx.id().hexString == "4acda997dfb31c6518224c9ac00d0777fc7cbecdab461be3c0816b1cba19a056")
        #expect(tx.hash().hexString == "f0bb137ed71a91445ddf9224c76f755153a296eeb4fdc29b8393ddd81bf34ce6")
    }

    @Test func test9MassAffectsOnlyHash() throws {
        let tx = Transaction(
            inputs: [try Self.namedInput()], outputs: [Self.sharedOutput], lockTime: 54,
            subnetworkId: .registry, gas: 3, payload: Data([1, 2, 3]), mass: 5
        )
        // Same id as test #8 — mass is excluded from the id…
        #expect(try tx.id().hexString == "4acda997dfb31c6518224c9ac00d0777fc7cbecdab461be3c0816b1cba19a056")
        // …but committed by the hash.
        #expect(tx.hash().hexString == "ced89bbf642cda42d29d9518d16e35cbbf85d10e1ab106b7dc2e0a821308ac91")
    }

    @Test func test10VersionAffectsIdAndHash() throws {
        // Same fields as test #8 but version 1 → BLAKE3 id path.
        let tx = Transaction(
            version: 1, inputs: [try Self.namedInput()], outputs: [Self.sharedOutput], lockTime: 54,
            subnetworkId: .registry, gas: 3, payload: Data([1, 2, 3])
        )
        #expect(try tx.id().hexString == "a08a500b21be3e692c080b14e399fcfa2cfa01b25c08f2f8e7414d1c116e8d18")
        #expect(tx.hash().hexString == "773f5582d847a1c48947eb4e6e6ac569f90f0f9d979b4c939b72ef008f025e02")
    }

    /// v1 base transaction for tests #11–#14: one default-outpoint input.
    static func v1Transaction(computeBudget: UInt16 = 0, sigOpCount: UInt8 = 0) -> Transaction {
        Transaction(
            version: 1,
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0),
                    signatureScript: Data(),
                    sequence: 0,
                    sigOpCount: sigOpCount,
                    computeBudget: computeBudget
                )
            ],
            outputs: []
        )
    }

    static let sharedV1Id = "5978e7aa1a9ba8fdf12dae6aa39aa198a91985e91192b291e207d4d6246349e6"

    @Test func test11And12ComputeBudgetAffectsOnlyHash() throws {
        let a = Self.v1Transaction(computeBudget: 111)
        #expect(try a.id().hexString == Self.sharedV1Id)
        #expect(a.hash().hexString == "c41c18964aab2abe309a79de3dcf0353eee216e29ab83448cbec0c4c5792056c")

        let b = Self.v1Transaction(computeBudget: 222)
        #expect(try b.id().hexString == Self.sharedV1Id)
        #expect(b.hash().hexString == "415dfbc5b38e5805e20831d43a49bc770f4f591b00964ac922d108f6a224c590")
    }

    @Test func test13And14SigOpCountIgnoredForV1() throws {
        // v1 has no sig-op-count field; both id and hash ignore it entirely
        // (the hash equals a v1 tx with compute budget 0).
        let c = Self.v1Transaction(sigOpCount: 111)
        let d = Self.v1Transaction(sigOpCount: 222)
        #expect(try c.id().hexString == Self.sharedV1Id)
        #expect(try d.id().hexString == Self.sharedV1Id)
        #expect(c.hash().hexString == "55724643b090b9a1c1b9b93b03ffac9cb1bd913a1cf0605a36509322af825864")
        #expect(d.hash() == c.hash())
    }

    @Test func zeroPayloadDigestMatchesEmptyPayloadHash() {
        // rusty-kaspa `test_zero_payload_digest`.
        #expect(TxHashing.payloadDigest(Data()) == TxHashing.zeroPayloadDigest)
        #expect(
            TxHashing.zeroPayloadDigest.hexString
                == "9c0ca2acb45e92ffe6ceb4ae29188b35c82d9676cdd3ce067fd6ccc30a9c4a38"
        )
    }

    @Test func unknownVersionIsRejected() {
        let tx = Transaction(version: 2, inputs: [], outputs: [])
        #expect(throws: KaspaError.self) { try tx.id() }
    }

    @Test func covenantBindingAffectsV1Id() throws {
        // Not a rusty golden vector; locks in that the covenant bytes enter
        // the v1 id serialization (bool + u16 + 32-byte id).
        var tx = Self.v1Transaction()
        tx.outputs = [Self.sharedOutput]
        let bare = try tx.id()
        tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: .zero)
        #expect(try tx.id() != bare)
    }
}
