import Foundation
import KaspaCore
import KaspaCrypto
import KaspaScript
import Testing
@testable import KaspaTransaction

/// Golden vectors from rusty-kaspa v2.0.1
/// `consensus/core/src/hashing/sighash.rs` `test_signature_hash`
/// (the `NoAction` v0 vectors).
struct SighashGoldenVectorTests {
    static func nativeTx() throws -> (tx: Transaction, utxos: [UtxoEntry]) {
        let prevTxId = try Hash32(hexString: "880eb9819a31821d9d2399e2f35e2433b72637e393d71ecc9b8d0250f49153c3")
        let spk1 = ScriptPublicKey(
            version: 0,
            script: Data(hexString: "208325613d2eeaf7176ac6c670b13c0043156c427438ed72d74b7800862ad884e8ac")!
        )
        let spk2 = ScriptPublicKey(
            version: 0,
            script: Data(hexString: "20fcef4c106cf11135bbd70f02a726a92162d2fb8b22f0469126f800862ad884e8ac")!
        )

        let tx = Transaction(
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: prevTxId, index: 0),
                    sequence: 0, sigOpCount: 0
                ),
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: prevTxId, index: 1),
                    sequence: 1, sigOpCount: 0
                ),
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: prevTxId, index: 2),
                    sequence: 2, sigOpCount: 0
                ),
            ],
            outputs: [
                TransactionOutput(value: 300, scriptPublicKey: spk2),
                TransactionOutput(value: 300, scriptPublicKey: spk1),
            ],
            lockTime: 1_615_462_089_000
        )
        let utxos = [
            UtxoEntry(amount: 100, scriptPublicKey: spk1),
            UtxoEntry(amount: 200, scriptPublicKey: spk2),
            UtxoEntry(amount: 300, scriptPublicKey: spk2),
        ]
        return (tx, utxos)
    }

    static func subnetworkTx() throws -> (tx: Transaction, utxos: [UtxoEntry]) {
        var (tx, utxos) = try nativeTx()
        tx.subnetworkId = try SubnetworkId(Data([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        tx.gas = 250
        tx.payload = Data([10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20])
        return (tx, utxos)
    }

    static let nativeVectors: [(name: String, hashType: SigHashType, inputIndex: Int, expected: String)] = [
        ("native-all-0", .all, 0,
         "03b7ac6927b2b67100734c3cc313ff8c2e8b3ce3e746d46dd660b706a916b1f5"),
        ("native-all-anyonecanpay-0", .allAnyoneCanPay, 0,
         "24821e466e53ff8e5fa93257cb17bb06131a48be4ef282e87f59d2bdc9afebc2"),
        ("native-none-0", .none, 0,
         "38ce4bc93cf9116d2e377b33ff8449c665b7b5e2f2e65303c543b9afdaa4bbba"),
        ("native-none-anyonecanpay-0", .noneAnyoneCanPay, 0,
         "06aa9f4239491e07bb2b6bda6b0657b921aeae51e193d2c5bf9e81439cfeafa0"),
        ("native-single-0", .single, 0,
         "44a0b407ff7b239d447743dd503f7ad23db5b2ee4d25279bd3dffaf6b474e005"),
        ("native-single-2-no-corresponding-output", .single, 2,
         "022ad967192f39d8d5895d243e025ec14cc7a79708c5e364894d4eff3cecb1b0"),
        ("native-single-anyonecanpay-0", .singleAnyoneCanPay, 0,
         "43b20aba775050cf9ba8d5e48fc7ed2dc6c071d23f30382aea58b7c59cfb8ed7"),
        ("native-single-anyonecanpay-2-no-corresponding-output", .singleAnyoneCanPay, 2,
         "846689131fb08b77f83af1d3901076732ef09d3f8fdff945be89aa4300562e5f"),
    ]

    @Test(arguments: nativeVectors)
    func nativeSighashes(_ vector: (name: String, hashType: SigHashType, inputIndex: Int, expected: String)) throws {
        let (tx, utxos) = try Self.nativeTx()
        let sighash = try Sighash.schnorrSignatureHash(
            tx: tx, inputIndex: vector.inputIndex, hashType: vector.hashType, utxos: utxos
        )
        #expect(sighash.hexString == vector.expected, "\(vector.name)")
    }

    /// `native-v1-all-0`: the v1 sighash drops the sig-op-count commitments
    /// and ignores compute budgets entirely — all four rusty variants
    /// (modify-sigopcount/compute-budget 0/1) share this digest.
    @Test func v1Sighash() throws {
        var (tx, utxos) = try Self.nativeTx()
        tx.version = 1
        for (index, budget) in [UInt16(11), 22, 33].enumerated() {
            tx.inputs[index].sigOpCount = 0
            tx.inputs[index].computeBudget = budget
        }
        let expected = "5b2657524be672e019897646b56da3d192b453d78ae5e6e5c07f029a69f5f075"
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos)
        #expect(sighash.hexString == expected)

        // Budgets and sig-op counts must not move the v1 sighash.
        tx.inputs[0].computeBudget = 999
        tx.inputs[1].sigOpCount = 77
        let modified = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos)
        #expect(modified.hexString == expected)
    }

    @Test func covenantBindingAffectsV1Sighash() throws {
        var (tx, utxos) = try Self.nativeTx()
        tx.version = 1
        let base = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos)
        tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: .zero)
        let bound = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos)
        #expect(base != bound)
    }

    @Test func subnetworkSighash() throws {
        let (tx, utxos) = try Self.subnetworkTx()
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos)
        #expect(sighash.hexString == "b2f421c933eb7e1a91f1d9e1efa3f120fe419326c0dbac487752189522550e0c")
    }

    @Test func cachedAndUncachedAgree() throws {
        let (tx, utxos) = try Self.nativeTx()
        var cache = SighashCache()
        for index in 0..<3 {
            let cached = try Sighash.schnorrSignatureHash(
                tx: tx, inputIndex: index, hashType: .all, utxos: utxos, cache: &cache
            )
            let uncached = try Sighash.schnorrSignatureHash(
                tx: tx, inputIndex: index, hashType: .all, utxos: utxos
            )
            #expect(cached == uncached)
        }
    }

    @Test func ecdsaSighashWrapsSchnorr() throws {
        let (tx, utxos) = try Self.nativeTx()
        var cache = SighashCache()
        let schnorr = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos)
        let ecdsa = try Sighash.ecdsaSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos, cache: &cache)
        #expect(ecdsa != schnorr)
        // Deterministic: recomputing gives the same value.
        var cache2 = SighashCache()
        #expect(try Sighash.ecdsaSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: utxos, cache: &cache2) == ecdsa)
    }

    @Test func sigHashTypeValidity() {
        #expect(SigHashType.all.isStandard)
        #expect(SigHashType.singleAnyoneCanPay.isStandard)
        #expect(SigHashType(rawValue: 0).isStandard == false)
        #expect(SigHashType(rawValue: 3).isStandard == false)
        #expect(SigHashType.allAnyoneCanPay.isAnyoneCanPay)
        #expect(SigHashType.single.isSingle)
        #expect(SigHashType.singleAnyoneCanPay.isSingle)
    }
}

struct SigningTests {
    @Test func endToEndSignAndVerify() throws {
        // Build a 1-in 1-out tx paying from a P2PK UTXO we control.
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
        let utxo = UtxoEntry(amount: 10_000_000, scriptPublicKey: spk)

        var tx = Transaction(
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0),
                    sequence: TxConstants.sequenceFinal
                ),
            ],
            outputs: [
                TransactionOutput(value: 9_990_000, scriptPublicKey: spk),
            ]
        )

        try TransactionSigner.sign(&tx, utxos: [utxo], privateKeys: [key])

        // Signature script layout: OpData65 ‖ sig(64) ‖ SIGHASH_ALL.
        let sigScript = tx.inputs[0].signatureScript
        #expect(sigScript.count == 66)
        #expect(sigScript.first == 0x41)
        #expect(sigScript.last == SigHashType.all.rawValue)
        #expect(tx.inputs[0].sigOpCount == 1)

        // The embedded signature must verify against the recomputed sighash.
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: [utxo])
        let signature = sigScript.dropFirst().dropLast()
        #expect(key.publicKey.schnorrVerify(signature: Data(signature), digest: sighash))
    }

    @Test func signRejectsUnknownUtxo() throws {
        let key = Secp256k1PrivateKey.random()
        let otherKey = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(otherKey.publicKey.xOnlyBytes))
        var tx = Transaction(
            inputs: [TransactionInput(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0))],
            outputs: []
        )
        #expect(throws: KaspaError.self) {
            try TransactionSigner.sign(
                &tx, utxos: [UtxoEntry(amount: 1, scriptPublicKey: spk)], privateKeys: [key]
            )
        }
    }

    @Test func messageSigningRoundTrip() throws {
        let key = Secp256k1PrivateKey.random()
        let message = Data("Hello Kaspa!".utf8)
        let signature = try MessageSigner.sign(message: message, privateKey: key)
        #expect(MessageSigner.verify(message: message, signature: signature, xOnlyPublicKey: Data(key.publicKey.xOnlyBytes)))
        #expect(MessageSigner.verify(message: Data("tampered".utf8), signature: signature, xOnlyPublicKey: Data(key.publicKey.xOnlyBytes)) == false)
    }
}
