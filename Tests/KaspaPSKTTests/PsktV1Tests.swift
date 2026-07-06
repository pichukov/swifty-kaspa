import Foundation
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaPSKT

/// Toccata (v1) PSKT flows: covenant outputs, compute budgets, BLAKE3 ids.
struct PsktV1Tests {
    @Test func v1CovenantFlowEndToEnd() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
        let outpoint = TransactionOutpoint(transactionId: .zero, index: 0)
        let utxo = UtxoEntry(amount: 100_000_000, scriptPublicKey: spk)

        // Genesis covenant id over the single bound output.
        let boundOutput = TransactionOutput(value: 99_000_000, scriptPublicKey: spk)
        let binding = CovenantBinding(
            authorizingInput: 0,
            covenantId: covenantId(genesisOutpoint: outpoint, authOutputs: [(0, boundOutput)])
        )

        let signed = try Pskt<PsktRole.Creator>()
            .txVersion(TxConstants.versionToccata)
            .constructor()
            .input(previousOutpoint: outpoint, utxoEntry: utxo, computeBudget: 10)
            .output(amount: 99_000_000, scriptPublicKey: spk, covenant: binding)
            .signer()
            .sign(with: key)

        let tx = try signed.finalizer().finalize().extractor().extractTransaction()
        #expect(tx.version == 1)
        #expect(tx.inputs[0].computeBudget == 10)
        #expect(tx.outputs[0].covenant == binding)

        // v1 id path (BLAKE3) and the signature must both hold.
        #expect(try tx.id().hexString.count == 64)
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: [utxo])
        let signature = Data(tx.inputs[0].signatureScript.dropFirst().dropLast())
        #expect(key.publicKey.schnorrVerify(signature: signature, digest: sighash))
    }

    @Test func v1FieldsSurviveSerialization() throws {
        let spk = ScriptPublicKey(version: 0, script: Data([Op.true]))
        let covenant = CovenantBinding(
            authorizingInput: 3,
            covenantId: Hash32(unchecked: Data(repeating: 7, count: 32))
        )
        let utxo = UtxoEntry(
            amount: 5,
            scriptPublicKey: spk,
            covenantId: Hash32(unchecked: Data(repeating: 9, count: 32))
        )
        let pskt = Pskt<PsktRole.Creator>()
            .txVersion(1)
            .constructor()
            .input(
                previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 1),
                utxoEntry: utxo,
                computeBudget: 42
            )
            .output(amount: 5, scriptPublicKey: spk, covenant: covenant)

        let restored = try Pskt<PsktRole.Constructor>.deserialize(try pskt.serialized())
        #expect(restored.inner.global.txVersion == 1)
        #expect(restored.inner.inputs[0].computeBudget == 42)
        #expect(try restored.inner.inputs[0].utxoEntry?.utxoEntry().covenantId?.bytes.first == 9)
        #expect(try restored.inner.outputs[0].covenant?.binding() == covenant)

        let tx = try restored.unsignedTransaction()
        #expect(tx.inputs[0].computeBudget == 42)
        #expect(tx.outputs[0].covenant == covenant)
    }

    @Test func computeBudgetIsAdjustableWithoutInvalidatingSignatures() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
        let utxo = UtxoEntry(amount: 100_000_000, scriptPublicKey: spk)

        // Budget set through the Updater BEFORE signing…
        let base = Pskt<PsktRole.Creator>()
            .txVersion(1)
            .constructor()
            .input(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0), utxoEntry: utxo)
            .output(amount: 99_000_000, scriptPublicKey: spk)
        let budgeted = try base.updater().computeBudget(25, atInput: 0)
        let tx = try budgeted.signer().sign(with: key)
            .finalizer().finalize().extractor().extractTransaction()

        // …must produce the same sighash as budget 0: the budget is
        // excluded from both the sighash and the id.
        var variant = tx
        variant.inputs[0].computeBudget = 999
        let original = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: [utxo])
        let changed = try Sighash.schnorrSignatureHash(tx: variant, inputIndex: 0, hashType: .all, utxos: [utxo])
        #expect(original == changed)
        #expect(try tx.id() == variant.id())
        #expect(tx.hash() != variant.hash()) // the hash does commit to it
    }

    @Test func v0PsktsRemainDecodableWithoutNewFields() throws {
        // A pre-v1 PSKT payload (no computeBudget/covenant keys) must load.
        let legacy = """
        {"global":{"version":1,"txVersion":0,"inputsModifiable":false,"outputsModifiable":false,\
        "inputCount":1,"outputCount":1},"inputs":[{"previousOutpoint":{"transactionId":\
        "0000000000000000000000000000000000000000000000000000000000000000","index":0},\
        "partialSigs":{},"sighashType":1,"bip32Derivations":{}}],"outputs":[{"amount":5,\
        "scriptPublicKey":"000051"}]}
        """
        let serialized = "PSKT" + Data(legacy.utf8).hexString
        let restored = try Pskt<PsktRole.Signer>.deserialize(serialized)
        #expect(restored.inner.inputs[0].computeBudget == nil)
        #expect(restored.inner.outputs[0].covenant == nil)
        let tx = try restored.unsignedTransaction()
        #expect(tx.inputs[0].computeBudget == 0)
        #expect(tx.outputs[0].covenant == nil)
    }
}
