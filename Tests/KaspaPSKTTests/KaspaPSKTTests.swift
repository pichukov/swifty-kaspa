import Foundation
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaPSKT

struct PsktRoundTripTests {
    @Test func serializationRoundTrip() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
        let pskt = Pskt<PsktRole.Creator>()
            .constructor()
            .input(
                previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0),
                utxoEntry: UtxoEntry(amount: 100_000_000, scriptPublicKey: spk)
            )
            .output(amount: 99_000_000, scriptPublicKey: spk)

        let serialized = try pskt.serialized()
        #expect(serialized.hasPrefix("PSKT"))

        let restored = try Pskt<PsktRole.Constructor>.deserialize(serialized)
        #expect(restored.inner.inputs.count == 1)
        #expect(restored.inner.outputs.count == 1)
        #expect(restored.inner.global.inputCount == 1)

        #expect(throws: KaspaError.self) {
            try Pskt<PsktRole.Constructor>.deserialize("NOPE1234")
        }
    }

    @Test func singleSigFlow() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
        let utxo = UtxoEntry(amount: 100_000_000, scriptPublicKey: spk)

        let signed = try Pskt<PsktRole.Creator>()
            .constructor()
            .input(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0), utxoEntry: utxo)
            .output(amount: 99_000_000, scriptPublicKey: spk)
            .signer()
            .sign(with: key)

        #expect(signed.inner.inputs[0].partialSigs.count == 1)

        let tx = try signed.finalizer().finalize().extractor().extractTransaction()
        #expect(tx.inputs[0].signatureScript.count == 66)
        #expect(tx.inputs[0].signatureScript.first == 0x41)

        // Verify against the recomputed sighash.
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: [utxo])
        let signature = Data(tx.inputs[0].signatureScript.dropFirst().dropLast())
        #expect(key.publicKey.schnorrVerify(signature: signature, digest: sighash))
    }

    @Test func twoOfThreeMultisigFlow() throws {
        // Three cosigners, 2-of-2 signing round via Combiner.
        let keys = [Secp256k1PrivateKey.random(), Secp256k1PrivateKey.random(), Secp256k1PrivateKey.random()]
        let xOnlyKeys = keys.map { Data($0.publicKey.xOnlyBytes) }
        let redeem = try StandardScripts.multisigRedeemScript(xOnlyKeys: xOnlyKeys, required: 2)
        let p2sh = StandardScripts.payToScriptHash(redeemScript: redeem)
        let utxo = UtxoEntry(amount: 500_000_000, scriptPublicKey: p2sh)
        let payTo = try StandardScripts.payToPubKey(xOnlyKey: xOnlyKeys[0])

        let base = Pskt<PsktRole.Creator>()
            .constructor()
            .input(
                previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 3),
                utxoEntry: utxo,
                redeemScript: redeem,
                sigOpCount: 2 // committed in the sighash; fixed before signing
            )
            .output(amount: 499_000_000, scriptPublicKey: payTo)
            .signer()

        // Cosigners sign independently (e.g. from a serialized hand-off).
        let signedByFirst = try base.sign(with: keys[0])
        let handOff = try Pskt<PsktRole.Signer>.deserialize(try base.serialized())
        let signedBySecond = try handOff.sign(with: keys[1])

        let combined = try signedByFirst.combiner().combining(with: signedBySecond)
        #expect(combined.inner.inputs[0].partialSigs.count == 2)

        let tx = try combined.finalizer().finalize().extractor().extractTransaction()
        #expect(tx.inputs[0].sigOpCount == 2)

        // scriptSig = two 65-byte pushes (sig 64 + type 1) + redeem push.
        let scriptSig = tx.inputs[0].signatureScript
        #expect(scriptSig.first == 0x41) // OpData65

        // Both embedded signatures must verify against the sighash.
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: [utxo])
        for key in keys.prefix(2) {
            let sigsVerify = combined.inner.inputs[0].partialSigs.values.contains { hex in
                guard let sig = Data(hexString: hex) else { return false }
                return key.publicKey.schnorrVerify(signature: sig, digest: sighash)
            }
            #expect(sigsVerify, "cosigner signature must verify")
        }
    }

    @Test func finalizeWithoutSignaturesFails() throws {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
        let pskt = Pskt<PsktRole.Creator>()
            .constructor()
            .input(
                previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0),
                utxoEntry: UtxoEntry(amount: 1_000_000, scriptPublicKey: spk)
            )
            .output(amount: 900_000, scriptPublicKey: spk)
            .signer()
            .finalizer()
        #expect(throws: KaspaError.self) { try pskt.finalize() }
    }

    @Test func bundleRoundTrip() throws {
        let inner = Pskt<PsktRole.Creator>().constructor().inner
        let bundle = PsktBundle([inner, inner])
        let serialized = try bundle.serialized()
        #expect(serialized.hasPrefix("PSKB"))
        let restored = try PsktBundle.deserialize(serialized)
        #expect(restored.transactions.count == 2)
    }
}
