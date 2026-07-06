import Foundation
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaScriptEngine

/// Behaviors the reference corpus cannot exercise (it uses synthetic keys):
/// real Schnorr/ECDSA spends, P2SH multisig, metering, covenant contexts.
struct ScriptEngineTests {
    static func fundedTransaction(
        scriptPublicKey: ScriptPublicKey,
        version: UInt16 = 0
    ) -> (tx: Transaction, utxos: [UtxoEntry]) {
        let tx = Transaction(
            version: version,
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0),
                    sequence: 0,
                    sigOpCount: 1
                )
            ],
            outputs: [TransactionOutput(value: 90_000, scriptPublicKey: scriptPublicKey)]
        )
        let utxos = [UtxoEntry(amount: 100_000, scriptPublicKey: scriptPublicKey)]
        return (tx, utxos)
    }

    @Test func schnorrP2pkSpendVerifies() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: key.publicKey.xOnlyBytes)
        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk)
        var cache = SighashCache()
        try TransactionSigner.signInputSchnorr(&tx, inputIndex: 0, utxos: utxos, privateKey: key, cache: &cache)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        try engine.execute()
        #expect(engine.usedSigOps == 1)
    }

    @Test func schnorrP2pkWrongKeyFails() throws {
        let key = Secp256k1PrivateKey.random()
        let other = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: key.publicKey.xOnlyBytes)
        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk)
        var cache = SighashCache()
        try TransactionSigner.signInputSchnorr(&tx, inputIndex: 0, utxos: utxos, privateKey: other, cache: &cache)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        #expect(throws: ScriptError.evalFalse) { try engine.execute() }
    }

    @Test func ecdsaP2pkSpendVerifies() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKeyECDSA(compressedKey: key.publicKey.compressedBytes)
        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk)
        var cache = SighashCache()
        try TransactionSigner.signInputEcdsa(&tx, inputIndex: 0, utxos: utxos, privateKey: key, cache: &cache)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        try engine.execute()
    }

    @Test func p2shMultisigTwoOfThree() throws {
        let keys = (0..<3).map { _ in Secp256k1PrivateKey.random() }
        let redeem = try StandardScripts.multisigRedeemScript(
            xOnlyKeys: keys.map(\.publicKey.xOnlyBytes), required: 2
        )
        let spk = StandardScripts.payToScriptHash(redeemScript: redeem)
        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk)

        // Multisig sighash commits to the redeem script's sig-op count.
        tx.inputs[0].sigOpCount = 3
        let digest = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, utxos: utxos)
        let signatures = try keys.prefix(2).map { key in
            try key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        }
        tx.inputs[0].signatureScript = try StandardScripts.payToScriptHashSignatureScript(
            redeemScript: redeem, signatureItems: signatures
        )

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        try engine.execute()
        #expect(engine.usedSigOps == 2)
    }

    @Test func invalidXOnlyKeyIsPubkeyFormatError() throws {
        // A 32-byte value that is not a valid x-coordinate (≥ field prime)
        // must error like rusty's XOnlyPublicKey::from_slice — not verify
        // to false.
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(repeating: 0xff, count: 32))
        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk)
        var cache = SighashCache()
        try TransactionSigner.signInputSchnorr(&tx, inputIndex: 0, utxos: utxos, privateKey: key, cache: &cache)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        #expect(throws: ScriptError.invalidPubkey) { try engine.execute() }
    }

    @Test func checkSigFromStackVerifiesArbitraryMessage() throws {
        let key = Secp256k1PrivateKey.random()
        let message = Hash32(unchecked: Data(repeating: 7, count: 32))
        let signature = try key.schnorrSign(message)

        // Stack order (bottom→top): signature, message hash, public key.
        var builder = ScriptBuilder()
        try builder.addData(signature)
        try builder.addData(message.bytes)
        try builder.addData(key.publicKey.xOnlyBytes)
        builder.addOp(Op.checkSigFromStack)

        let engine = ScriptEngine(
            script: builder.drain(), flags: EngineFlags(covenantsEnabled: true)
        )
        try engine.execute()
    }

    @Test func scriptUnitsBudgetIsEnforced() throws {
        // A computed push (DUP) charges 1 unit/byte post-Toccata.
        var builder = ScriptBuilder()
        try builder.addData(Data(repeating: 1, count: 100))
        builder.addOp(Op.dup)
        builder.addOp(Op.equal)
        let script = builder.drain()

        let generous = ScriptEngine(
            script: script, flags: EngineFlags(covenantsEnabled: true), scriptUnitsLimit: 1000
        )
        try generous.execute()

        let starved = ScriptEngine(
            script: script, flags: EngineFlags(covenantsEnabled: true), scriptUnitsLimit: 50
        )
        #expect {
            try starved.execute()
        } throws: { error in
            if case ScriptError.exceededScriptUnits = error { return true }
            return false
        }
    }

    @Test func literalPushesDoNotConsumeBudget() throws {
        var builder = ScriptBuilder()
        try builder.addData(Data(repeating: 1, count: 200))
        builder.addOp(Op.drop)
        builder.addOp(Op.true)
        // Limit far below the pushed byte count: literals must stay free.
        let engine = ScriptEngine(
            script: builder.drain(), flags: EngineFlags(covenantsEnabled: true), scriptUnitsLimit: 10
        )
        try engine.execute()
    }

    @Test func unknownSpkVersionIsAcceptedWithoutExecution() throws {
        let spk = ScriptPublicKey(version: 1, script: Data([Op.return]))
        let (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk)
        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        try engine.execute() // would throw EarlyReturn if executed
    }

    @Test func introspectionReadsTransactionFields() throws {
        // SPK: check the input amount (100 000) and output count (1).
        var builder = ScriptBuilder()
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.txInputAmount)
        try builder.addI64(100_000)
        builder.addOp(Op.numEqualVerify)
        builder.addOp(Op.txOutputCount)
        try builder.addI64(1)
        builder.addOp(Op.numEqual)

        let spk = ScriptPublicKey(version: 0, script: builder.drain())
        let (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk, version: 1)
        let engine = try ScriptEngine(
            tx: tx, inputIndex: 0, utxos: utxos, flags: EngineFlags(covenantsEnabled: true)
        )
        try engine.execute()
    }

    @Test func covenantContextExposesContinuationOutputs() throws {
        let id = Hash32(unchecked: Data(repeating: 9, count: 32))
        let spkScript = ScriptBuilder()
        var spk = ScriptPublicKey(version: 0, script: spkScript.script)

        // SPK checks: input 0 authorizes exactly one output, at index 0.
        var builder = ScriptBuilder()
        try builder.addI64(0)
        builder.addOp(Op.authOutputCount)
        try builder.addI64(1)
        builder.addOp(Op.numEqualVerify)
        try builder.addI64(0)
        try builder.addI64(0)
        builder.addOp(Op.authOutputIdx)
        try builder.addI64(0)
        builder.addOp(Op.numEqual)
        spk = ScriptPublicKey(version: 0, script: builder.drain())

        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk, version: 1)
        utxos = [
            UtxoEntry(
                amount: 100_000, scriptPublicKey: spk, covenantId: id
            )
        ]
        tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: id)

        let engine = try ScriptEngine(
            tx: tx, inputIndex: 0, utxos: utxos, flags: EngineFlags(covenantsEnabled: true)
        )
        try engine.execute()
    }

    @Test func genesisCovenantValidation() throws {
        let spk = ScriptPublicKey(version: 0, script: Data([Op.true]))
        var (tx, utxos) = Self.fundedTransaction(scriptPublicKey: spk, version: 1)

        // Correct genesis id validates; a wrong one is rejected.
        let correct = covenantId(
            genesisOutpoint: tx.inputs[0].previousOutpoint,
            authOutputs: [(0, tx.outputs[0])]
        )
        tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: correct)
        _ = try CovenantsContext(tx: tx, utxos: utxos)

        tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: .zero)
        #expect(throws: ScriptError.wrongGenesisCovenantId(authorizingInput: 0)) {
            _ = try CovenantsContext(tx: tx, utxos: utxos)
        }
    }

    @Test func isUnspendableDetectsOpReturn() {
        #expect(ScriptEngine.isUnspendable(Data([Op.return])))
        #expect(ScriptEngine.isUnspendable(Data([0x4c])) == true) // malformed push
        #expect(ScriptEngine.isUnspendable(Data([Op.true])) == false)
    }

    // MARK: Number codec (rusty data_stack.rs test_serialize/deserialize)

    @Test func scriptNumberRoundTrips() throws {
        let cases: [(Int64, [UInt8])] = [
            (0, []),
            (1, [1]),
            (-1, [0x81]),
            (127, [0x7f]),
            (-127, [0xff]),
            (128, [0x80, 0x00]),
            (-128, [0x80, 0x80]),
            (32767, [0xff, 0x7f]),
            (-32767, [0xff, 0xff]),
            (2_147_483_647, [0xff, 0xff, 0xff, 0x7f]),
            (9_223_372_036_854_775_807, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]),
            (-9_223_372_036_854_775_807, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ]
        for (value, encoding) in cases {
            let serialized = try ScriptNumber.serialize(value)
            let deserialized = try ScriptNumber.deserializeInt64(encoding, enforceMinimal: true)
            #expect(serialized == encoding, "\(value)")
            #expect(deserialized == value, "\(value)")
        }
    }

    @Test func scriptNumberRejectsNonMinimal() {
        #expect(throws: ScriptError.self) {
            try ScriptNumber.deserializeInt64([0x01, 0x00], enforceMinimal: true)
        }
        // Relaxed post-Toccata decoding accepts it.
        let relaxed = try? ScriptNumber.deserializeInt64([0x01, 0x00], enforceMinimal: false)
        #expect(relaxed == 1)
    }

    @Test func int64MinIsNotSerializable() {
        #expect(throws: ScriptError.self) { try ScriptNumber.serialize(Int64.min) }
    }
}
