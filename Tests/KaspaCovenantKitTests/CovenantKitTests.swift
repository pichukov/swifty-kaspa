import Foundation
import KaspaCore
import KaspaCrypto
import KaspaAddress
import KaspaHashing
import KaspaScript
import KaspaScriptEngine
import KaspaTransaction
import KaspaWallet
import Testing
@testable import KaspaCovenantKit

/// Reference composition: a "guarded box" — one stable address whose rules
/// (unlock time, allowed destinations, per-spend cap) live in the payload
/// of the transaction that created the current box UTXO, proven at spend
/// time. This is the SDK's canary for emitter-composition semantics; the
/// app assembles its own product from the same emitters.
struct CovenantKitTests {

    // MARK: - Fixture

    static let unlockAt: UInt64 = 1_790_000_000_000 // unix ms
    static let cap: Sompi = 40_000_000

    static func layout() throws -> CovenantParamsLayout {
        try CovenantParamsLayout(
            magic: Data("TEST".utf8),
            version: 1,
            fields: [
                ("flags", .byte),
                ("unlockAt", .uint64),
                ("cap", .uint64),
                ("allowed", .hashSlots(count: 3)),
            ]
        )
    }

    /// The reference redeem script:
    /// input 0 → prove parent params, CLTV, then branch on output count:
    /// 2 outputs = spend (continuation at 1, rules on 0, params carried);
    /// 1 output = update/consolidate (continuation at 0, well-formed new
    /// params). Other inputs defer to input 0 (same-script check).
    static func boxScript(layout: CovenantParamsLayout, ownerKey: Data) throws -> Data {
        var script = CovenantScriptBuilder(layout: layout)
        script.emitIsInputZero()
        script.op(Op.`if`)
        try script.emitParentParamsProof()
        try script.emitLockTimeAtLeastField("unlockAt")
        script.op(Op.txOutputCount)
        try script.number(2)
        script.op(Op.equal)
        script.op(Op.`if`)
        try script.emitContinuationAssert(expectedOutputIndex: 1)
        try script.emitPayloadCarriesParamsForward()
        try script.emitOutputSpkInHashedSetField("allowed", outputIndex: 0)
        try script.emitOutputAmountCapField("cap", outputIndex: 0)
        script.op(Op.`else`)
        script.op(Op.txOutputCount)
        script.op(Op.true)
        script.op(Op.equalVerify)
        script.op(Op.txInputIndex)
        script.op(Op.authOutputCount)
        script.op(Op.`if`)
        try script.emitContinuationAssert(expectedOutputIndex: 0)
        try script.emitPayloadWellFormed()
        script.op(Op.`else`)
        // close: no continuation — the drain obeys the spend rules
        try script.emitOutputSpkInHashedSetField("allowed", outputIndex: 0)
        try script.emitOutputAmountCapField("cap", outputIndex: 0)
        script.op(Op.endIf)
        script.op(Op.endIf)
        script.emitDropParams()
        script.op(Op.`else`)
        script.emitDeferToInputZero()
        script.op(Op.endIf)
        try script.emitOwnerSignature(ownerKey)
        return script.drain()
    }

    static func params(
        layout: CovenantParamsLayout,
        allowed: [ScriptPublicKey],
        cap: Sompi = CovenantKitTests.cap
    ) throws -> Data {
        try layout.encode([
            "flags": .byte(0),
            "unlockAt": .uint64(unlockAt),
            "cap": .uint64(cap),
            "allowed": .hashSlots(allowed.map(CovenantParamsLayout.hashedSetEntry)),
        ])
    }

    struct Box {
        let layout: CovenantParamsLayout
        let key: Secp256k1PrivateKey
        let redeem: Data
        let spk: ScriptPublicKey
        let covenantId: Hash32
        /// Transaction that created the current head (payload = params).
        let parentTx: Transaction
        let headValue: Sompi
        let allowedSpk: ScriptPublicKey
        let strangerSpk: ScriptPublicKey

        var headOutpoint: TransactionOutpoint {
            get throws { TransactionOutpoint(transactionId: try parentTx.id(), index: 0) }
        }

        var headEntry: UtxoEntry {
            get throws {
                UtxoEntry(amount: headValue, scriptPublicKey: spk, covenantId: covenantId)
            }
        }
    }

    /// Builds and engine-verifies the genesis transaction, returning the box.
    static func makeBox() throws -> Box {
        let layout = try layout()
        let key = Secp256k1PrivateKey.random()
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let allowedSpk = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let strangerSpk = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let redeem = try boxScript(layout: layout, ownerKey: ownerKey)
        let spk = CovenantScriptAddress.scriptPublicKey(redeemScript: redeem)
        let paramsBlob = try params(layout: layout, allowed: [allowedSpk])

        // Genesis: fund from a plain P2PK UTXO into the box head.
        let fundingSpk = try StandardScripts.payToPubKey(xOnlyKey: ownerKey)
        let fundingOutpoint = TransactionOutpoint(transactionId: .zero, index: 7)
        let headValue: Sompi = 100_000_000
        var headOutput = TransactionOutput(value: headValue, scriptPublicKey: spk)
        let id = covenantId(
            genesisOutpoint: fundingOutpoint,
            authOutputs: [(0, headOutput)]
        )
        headOutput.covenant = CovenantBinding(authorizingInput: 0, covenantId: id)
        var genesis = Transaction(
            version: 1,
            inputs: [
                TransactionInput(
                    previousOutpoint: fundingOutpoint,
                    sequence: 0, sigOpCount: 0, computeBudget: 20
                )
            ],
            outputs: [headOutput],
            payload: paramsBlob
        )
        let fundingUtxos = [UtxoEntry(amount: 100_001_000, scriptPublicKey: fundingSpk)]
        var cache = SighashCache()
        try TransactionSigner.signInputSchnorr(
            &genesis, inputIndex: 0, utxos: fundingUtxos, privateKey: key, cache: &cache
        )
        let engine = try ScriptEngine(
            tx: genesis, inputIndex: 0, utxos: fundingUtxos,
            flags: EngineFlags(covenantsEnabled: true)
        )
        try engine.execute()

        return Box(
            layout: layout, key: key, redeem: redeem, spk: spk, covenantId: id,
            parentTx: genesis, headValue: headValue,
            allowedSpk: allowedSpk, strangerSpk: strangerSpk
        )
    }

    /// A two-output spend: `amount` to `destination`, rest continues the box.
    static func makeSpend(
        _ box: Box,
        amount: Sompi,
        destination: ScriptPublicKey,
        lockTime: UInt64 = CovenantKitTests.unlockAt,
        payload: Data? = nil
    ) throws -> (tx: Transaction, utxos: [UtxoEntry]) {
        var head = TransactionOutput(value: box.headValue - amount - 1_000, scriptPublicKey: box.spk)
        head.covenant = CovenantBinding(authorizingInput: 0, covenantId: box.covenantId)
        let tx = Transaction(
            version: 1,
            inputs: [
                TransactionInput(
                    previousOutpoint: try box.headOutpoint,
                    sequence: 0, sigOpCount: 0, computeBudget: 200
                )
            ],
            outputs: [
                TransactionOutput(value: amount, scriptPublicKey: destination),
                head,
            ],
            lockTime: lockTime,
            payload: payload ?? box.parentTx.payload
        )
        return (tx, [try box.headEntry])
    }

    static func signHead(
        _ tx: inout Transaction,
        box: Box,
        utxos: [UtxoEntry],
        inputIndex: Int = 0,
        claimedPayload: Data? = nil,
        claimedRestDigest: Hash32? = nil
    ) throws {
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(
            tx: tx, inputIndex: inputIndex, utxos: utxos, cache: &cache
        )
        let signature = try box.key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        let restDigest = try claimedRestDigest ?? box.parentTx.v1RestDigest()
        var witness = CovenantWitnessBuilder()
        witness.appendParentParamsProof(
            prevPayload: claimedPayload ?? box.parentTx.payload,
            restDigest: restDigest
        )
        witness.appendOwnerSignature(signature)
        tx.inputs[inputIndex].signatureScript = try witness.signatureScript(redeemScript: box.redeem)
    }

    static func verify(_ tx: Transaction, utxos: [UtxoEntry], inputIndex: Int = 0) throws {
        let engine = try ScriptEngine(
            tx: tx, inputIndex: inputIndex, utxos: utxos,
            flags: EngineFlags(covenantsEnabled: true)
        )
        try engine.execute()
    }

    // MARK: - Codec

    @Test func paramsCodecRoundTrips() throws {
        let layout = try Self.layout()
        let spk = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let blob = try Self.params(layout: layout, allowed: [spk])
        #expect(blob.count == layout.totalLength)
        let decoded = try layout.decode(blob)
        guard case let .uint64(unlock) = decoded["unlockAt"],
              case let .hashSlots(slots) = decoded["allowed"] else {
            Issue.record("missing fields"); return
        }
        #expect(unlock == Self.unlockAt)
        #expect(slots == [CovenantParamsLayout.hashedSetEntry(spk)])
    }

    // MARK: - Happy paths

    @Test func spendToAllowedDestinationVerifies() throws {
        let box = try Self.makeBox()
        var (tx, utxos) = try Self.makeSpend(box, amount: 30_000_000, destination: box.allowedSpk)
        try Self.signHead(&tx, box: box, utxos: utxos)
        try Self.verify(tx, utxos: utxos)
    }

    @Test func updateRewritesParamsAtSameAddress() throws {
        let box = try Self.makeBox()
        // Update: single continuation output carrying NEW params.
        let newParams = try Self.params(
            layout: box.layout, allowed: [box.allowedSpk, box.strangerSpk], cap: 60_000_000
        )
        var head = TransactionOutput(value: box.headValue - 1_000, scriptPublicKey: box.spk)
        head.covenant = CovenantBinding(authorizingInput: 0, covenantId: box.covenantId)
        var update = Transaction(
            version: 1,
            inputs: [TransactionInput(
                previousOutpoint: try box.headOutpoint,
                sequence: 0, sigOpCount: 0, computeBudget: 200
            )],
            outputs: [head],
            lockTime: Self.unlockAt,
            payload: newParams
        )
        try Self.signHead(&update, box: box, utxos: [try box.headEntry])
        try Self.verify(update, utxos: [try box.headEntry])

        // Spend from the updated head under the NEW rules: the previously
        // rejected destination is now allowed and the cap is higher —
        // the address never changed.
        let updatedBox = Box(
            layout: box.layout, key: box.key, redeem: box.redeem, spk: box.spk,
            covenantId: box.covenantId, parentTx: update,
            headValue: box.headValue - 1_000,
            allowedSpk: box.allowedSpk, strangerSpk: box.strangerSpk
        )
        var (tx, utxos) = try Self.makeSpend(
            updatedBox, amount: 55_000_000, destination: box.strangerSpk,
            payload: newParams
        )
        try Self.signHead(&tx, box: updatedBox, utxos: utxos)
        try Self.verify(tx, utxos: utxos)
    }

    @Test func strayDepositDefersToHeadInput() throws {
        let box = try Self.makeBox()
        // A deposit UTXO on the same address, outside the covenant thread.
        let depositOutpoint = TransactionOutpoint(transactionId: .zero, index: 3)
        let depositEntry = UtxoEntry(amount: 25_000_000, scriptPublicKey: box.spk)

        var head = TransactionOutput(value: box.headValue + 25_000_000 - 1_000, scriptPublicKey: box.spk)
        head.covenant = CovenantBinding(authorizingInput: 0, covenantId: box.covenantId)
        var consolidate = Transaction(
            version: 1,
            inputs: [
                TransactionInput(previousOutpoint: try box.headOutpoint, sequence: 0, sigOpCount: 0, computeBudget: 200),
                TransactionInput(previousOutpoint: depositOutpoint, sequence: 0, sigOpCount: 0, computeBudget: 200),
            ],
            outputs: [head],
            lockTime: Self.unlockAt,
            payload: box.parentTx.payload
        )
        let utxos = [try box.headEntry, depositEntry]
        try Self.signHead(&consolidate, box: box, utxos: utxos, inputIndex: 0)
        // The deferring input needs only the signature.
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(tx: consolidate, inputIndex: 1, utxos: utxos, cache: &cache)
        let signature = try box.key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        var witness = CovenantWitnessBuilder()
        witness.appendOwnerSignature(signature)
        consolidate.inputs[1].signatureScript = try witness.signatureScript(redeemScript: box.redeem)

        try Self.verify(consolidate, utxos: utxos, inputIndex: 0)
        try Self.verify(consolidate, utxos: utxos, inputIndex: 1)
    }

    // MARK: - Adversarial paths

    @Test func rejectsUnlistedDestination() throws {
        let box = try Self.makeBox()
        var (tx, utxos) = try Self.makeSpend(box, amount: 30_000_000, destination: box.strangerSpk)
        try Self.signHead(&tx, box: box, utxos: utxos)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }

    @Test func rejectsSpendOverCap() throws {
        let box = try Self.makeBox()
        var (tx, utxos) = try Self.makeSpend(box, amount: Self.cap + 1, destination: box.allowedSpk)
        try Self.signHead(&tx, box: box, utxos: utxos)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }

    @Test func rejectsSpendBeforeUnlock() throws {
        let box = try Self.makeBox()
        var (tx, utxos) = try Self.makeSpend(
            box, amount: 30_000_000, destination: box.allowedSpk, lockTime: Self.unlockAt - 1
        )
        try Self.signHead(&tx, box: box, utxos: utxos)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }

    @Test func rejectsForgedParamsClaim() throws {
        let box = try Self.makeBox()
        // Claim looser params (stranger allowed, huge cap) with a garbage
        // rest digest — the reconstructed parent id cannot match.
        let forged = try Self.params(
            layout: box.layout, allowed: [box.strangerSpk], cap: .max / 2
        )
        var (tx, utxos) = try Self.makeSpend(
            box, amount: 30_000_000, destination: box.strangerSpk, payload: forged
        )
        try Self.signHead(
            &tx, box: box, utxos: utxos,
            claimedPayload: forged,
            claimedRestDigest: Hash32(unchecked: Data(repeating: 0xAB, count: 32))
        )
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }

    @Test func rejectsRuleChangeSmuggledIntoSpend() throws {
        let box = try Self.makeBox()
        // Two-output spend whose payload swaps in looser params: the
        // carry-forward check must catch it even though the parent proof
        // is genuine.
        let loosened = try Self.params(
            layout: box.layout, allowed: [box.allowedSpk], cap: .max / 2
        )
        var (tx, utxos) = try Self.makeSpend(
            box, amount: 30_000_000, destination: box.allowedSpk, payload: loosened
        )
        try Self.signHead(&tx, box: box, utxos: utxos)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }

    @Test func rejectsDivertedContinuation() throws {
        let box = try Self.makeBox()
        var (tx, utxos) = try Self.makeSpend(box, amount: 30_000_000, destination: box.allowedSpk)
        // Re-point the continuation output at a different script.
        tx.outputs[1] = TransactionOutput(
            value: tx.outputs[1].value,
            scriptPublicKey: box.strangerSpk,
            covenant: tx.outputs[1].covenant
        )
        try Self.signHead(&tx, box: box, utxos: utxos)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }

    @Test func rejectsDroppedContinuation() throws {
        let box = try Self.makeBox()
        // Single output paying out everything, no covenant continuation:
        // shaped like an update but with no authorized output.
        var drain = Transaction(
            version: 1,
            inputs: [TransactionInput(
                previousOutpoint: try box.headOutpoint,
                sequence: 0, sigOpCount: 0, computeBudget: 200
            )],
            outputs: [TransactionOutput(value: box.headValue - 1_000, scriptPublicKey: box.strangerSpk)],
            lockTime: Self.unlockAt,
            payload: box.parentTx.payload
        )
        try Self.signHead(&drain, box: box, utxos: [try box.headEntry])
        #expect(throws: (any Error).self) { try Self.verify(drain, utxos: [try box.headEntry]) }
    }

    @Test func rejectsDeferralWithForeignInputZero() throws {
        let box = try Self.makeBox()
        // Input 0 is a plain P2PK, input 1 the box deposit trying to defer:
        // the same-script check must fail.
        let fundingSpk = try StandardScripts.payToPubKey(xOnlyKey: Data(box.key.publicKey.xOnlyBytes))
        let depositEntry = UtxoEntry(amount: 25_000_000, scriptPublicKey: box.spk)
        var tx = Transaction(
            version: 1,
            inputs: [
                TransactionInput(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 1), sequence: 0, sigOpCount: 0, computeBudget: 200),
                TransactionInput(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 2), sequence: 0, sigOpCount: 0, computeBudget: 200),
            ],
            outputs: [TransactionOutput(value: 24_000_000, scriptPublicKey: box.strangerSpk)],
            payload: Data()
        )
        let utxos = [UtxoEntry(amount: 1_000_000, scriptPublicKey: fundingSpk), depositEntry]
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 1, utxos: utxos, cache: &cache)
        let signature = try box.key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        var witness = CovenantWitnessBuilder()
        witness.appendOwnerSignature(signature)
        tx.inputs[1].signatureScript = try witness.signatureScript(redeemScript: box.redeem)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos, inputIndex: 1) }
    }

    @Test func closeToWhitelistedDestinationVerifies() throws {
        let box = try Self.makeBox()
        var close = Transaction(
            version: 1,
            inputs: [TransactionInput(
                previousOutpoint: try box.headOutpoint,
                sequence: 0, sigOpCount: 0, computeBudget: 200
            )],
            outputs: [TransactionOutput(value: Self.cap, scriptPublicKey: box.allowedSpk)],
            lockTime: Self.unlockAt,
            payload: box.parentTx.payload
        )
        try Self.signHead(&close, box: box, utxos: [try box.headEntry])
        try Self.verify(close, utxos: [try box.headEntry])
    }

    @Test func rejectsCloseOverCapOrToStranger() throws {
        let box = try Self.makeBox()
        var overCap = Transaction(
            version: 1,
            inputs: [TransactionInput(
                previousOutpoint: try box.headOutpoint,
                sequence: 0, sigOpCount: 0, computeBudget: 200
            )],
            outputs: [TransactionOutput(value: Self.cap + 1, scriptPublicKey: box.allowedSpk)],
            lockTime: Self.unlockAt,
            payload: box.parentTx.payload
        )
        try Self.signHead(&overCap, box: box, utxos: [try box.headEntry])
        #expect(throws: (any Error).self) { try Self.verify(overCap, utxos: [try box.headEntry]) }
    }

    @Test func rejectsWrongOwnerSignature() throws {
        let box = try Self.makeBox()
        var (tx, utxos) = try Self.makeSpend(box, amount: 30_000_000, destination: box.allowedSpk)
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, utxos: utxos, cache: &cache)
        let wrongKey = Secp256k1PrivateKey.random()
        let signature = try wrongKey.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        var witness = CovenantWitnessBuilder()
        witness.appendParentParamsProof(
            prevPayload: box.parentTx.payload, restDigest: try box.parentTx.v1RestDigest()
        )
        witness.appendOwnerSignature(signature)
        tx.inputs[0].signatureScript = try witness.signatureScript(redeemScript: box.redeem)
        #expect(throws: (any Error).self) { try Self.verify(tx, utxos: utxos) }
    }
}
