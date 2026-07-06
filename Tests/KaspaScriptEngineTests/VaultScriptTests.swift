import Foundation
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaScriptEngine

/// Proof-of-concept "vault" scripts: P2SH redeem scripts that constrain
/// spending beyond a plain signature — a time lock (CLTV) and a destination
/// whitelist (KIP-10 output introspection). These validate the exact script
/// patterns a wallet vault feature would put on-chain.
struct VaultScriptTests {

    /// `version ‖ script` — the byte form introspection opcodes push for a
    /// ScriptPublicKey (rusty `OpTxOutputSpk`).
    private static func spkBytes(_ spk: ScriptPublicKey) -> Data {
        Data([UInt8(spk.version >> 8), UInt8(truncatingIfNeeded: spk.version)]) + spk.script
    }

    private static func p2shSpend(
        redeemScript: Data,
        outputs: [TransactionOutput],
        lockTime: UInt64 = 0,
        vaultAmount: Sompi = 100_000_000
    ) -> (tx: Transaction, utxos: [UtxoEntry]) {
        let vaultSpk = StandardScripts.payToScriptHash(redeemScript: redeemScript)
        let tx = Transaction(
            version: 0,
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0),
                    sequence: 0, // non-final, so lockTime is honored
                    sigOpCount: 1
                )
            ],
            outputs: outputs,
            lockTime: lockTime
        )
        let utxos = [UtxoEntry(amount: vaultAmount, scriptPublicKey: vaultSpk)]
        return (tx, utxos)
    }

    private static func signP2sh(
        _ tx: inout Transaction,
        utxos: [UtxoEntry],
        redeemScript: Data,
        key: Secp256k1PrivateKey
    ) throws {
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, utxos: utxos, cache: &cache)
        let signature = try key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        tx.inputs[0].signatureScript = try StandardScripts.payToScriptHashSignatureScript(
            redeemScript: redeemScript,
            signatureItems: [signature]
        )
    }

    // MARK: - Time-lock vault (hodl until a DAA score / timestamp)

    /// `<unlock> OP_CHECKLOCKTIMEVERIFY <ownerKey> OP_CHECKSIG`
    ///
    /// No OP_DROP after CLTV: Kaspa's CLTV pops its operand (rusty
    /// `pop_raw`), unlike Bitcoin's peek-only variant.
    private static func timeLockRedeemScript(unlock: UInt64, ownerKey: Data) throws -> Data {
        var builder = ScriptBuilder()
        try builder.addLockTime(unlock)
        builder.addOp(Op.checkLockTimeVerify)
        try builder.addData(ownerKey)
        builder.addOp(Op.checkSig)
        return builder.drain()
    }

    @Test func timeLockVaultSpendsAfterUnlock() throws {
        let key = Secp256k1PrivateKey.random()
        let unlockDaaScore: UInt64 = 120_000_000
        let redeem = try Self.timeLockRedeemScript(
            unlock: unlockDaaScore, ownerKey: Data(key.publicKey.xOnlyBytes)
        )
        let destination = try StandardScripts.payToPubKey(xOnlyKey: key.publicKey.xOnlyBytes)
        var (tx, utxos) = Self.p2shSpend(
            redeemScript: redeem,
            outputs: [TransactionOutput(value: 99_000_000, scriptPublicKey: destination)],
            lockTime: unlockDaaScore // node accepts this tx only once the DAA score is reached
        )
        try Self.signP2sh(&tx, utxos: utxos, redeemScript: redeem, key: key)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        try engine.execute()
    }

    @Test func timeLockVaultRejectsEarlySpend() throws {
        let key = Secp256k1PrivateKey.random()
        let unlockDaaScore: UInt64 = 120_000_000
        let redeem = try Self.timeLockRedeemScript(
            unlock: unlockDaaScore, ownerKey: Data(key.publicKey.xOnlyBytes)
        )
        let destination = try StandardScripts.payToPubKey(xOnlyKey: key.publicKey.xOnlyBytes)
        var (tx, utxos) = Self.p2shSpend(
            redeemScript: redeem,
            outputs: [TransactionOutput(value: 99_000_000, scriptPublicKey: destination)],
            lockTime: unlockDaaScore - 1
        )
        try Self.signP2sh(&tx, utxos: utxos, redeemScript: redeem, key: key)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        #expect(throws: (any Error).self) { try engine.execute() }
    }

    // MARK: - Whitelist vault (spendable only to approved destinations)

    /// Requires exactly one output, paying one of the whitelisted SPKs:
    ///
    /// `OP_TXOUTPUTCOUNT OP_1 OP_EQUALVERIFY`
    /// `OP_0 OP_TXOUTPUTSPK OP_DUP <spkA> OP_EQUAL OP_SWAP <spkB> OP_EQUAL OP_BOOLOR OP_VERIFY`
    /// `<ownerKey> OP_CHECKSIG`
    private static func whitelistRedeemScript(
        allowed: [ScriptPublicKey],
        ownerKey: Data
    ) throws -> Data {
        precondition(allowed.count == 2, "PoC covers a two-address whitelist")
        var builder = ScriptBuilder()
        builder.addOp(Op.txOutputCount)
        builder.addOp(Op.true)
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.false) // output index 0
        builder.addOp(Op.txOutputSpk)
        builder.addOp(Op.dup)
        try builder.addData(spkBytes(allowed[0]))
        builder.addOp(Op.equal)
        builder.addOp(Op.swap)
        try builder.addData(spkBytes(allowed[1]))
        builder.addOp(Op.equal)
        builder.addOp(Op.boolOr)
        builder.addOp(Op.verify)
        try builder.addData(ownerKey)
        builder.addOp(Op.checkSig)
        return builder.drain()
    }

    @Test func whitelistVaultAllowsApprovedDestinations() throws {
        let key = Secp256k1PrivateKey.random()
        let allowedA = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let allowedB = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let redeem = try Self.whitelistRedeemScript(
            allowed: [allowedA, allowedB], ownerKey: Data(key.publicKey.xOnlyBytes)
        )

        for destination in [allowedA, allowedB] {
            var (tx, utxos) = Self.p2shSpend(
                redeemScript: redeem,
                outputs: [TransactionOutput(value: 99_000_000, scriptPublicKey: destination)]
            )
            try Self.signP2sh(&tx, utxos: utxos, redeemScript: redeem, key: key)
            let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
            try engine.execute()
        }
    }

    @Test func whitelistVaultRejectsUnknownDestination() throws {
        let key = Secp256k1PrivateKey.random()
        let allowedA = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let allowedB = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let stranger = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let redeem = try Self.whitelistRedeemScript(
            allowed: [allowedA, allowedB], ownerKey: Data(key.publicKey.xOnlyBytes)
        )
        var (tx, utxos) = Self.p2shSpend(
            redeemScript: redeem,
            outputs: [TransactionOutput(value: 99_000_000, scriptPublicKey: stranger)]
        )
        try Self.signP2sh(&tx, utxos: utxos, redeemScript: redeem, key: key)

        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        #expect(throws: (any Error).self) { try engine.execute() }
    }

    // MARK: - Whitelist vault with change back to itself

    /// Two outputs: output 0 to the (single) whitelisted SPK, output 1 back
    /// to the vault's own SPK — discovered at runtime via `OP_TXINPUTSPK`,
    /// which sidesteps the script-can't-contain-its-own-hash problem.
    private static func whitelistWithChangeRedeemScript(
        allowed: ScriptPublicKey,
        ownerKey: Data
    ) throws -> Data {
        var builder = ScriptBuilder()
        builder.addOp(Op.txOutputCount)
        try builder.addI64(2)
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.false) // output 0 → whitelisted destination
        builder.addOp(Op.txOutputSpk)
        try builder.addData(spkBytes(allowed))
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.true) // output 1 → the vault itself
        builder.addOp(Op.txOutputSpk)
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.txInputSpk)
        builder.addOp(Op.equalVerify)
        try builder.addData(ownerKey)
        builder.addOp(Op.checkSig)
        return builder.drain()
    }

    @Test func whitelistVaultReturnsChangeToItself() throws {
        let key = Secp256k1PrivateKey.random()
        let allowed = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let redeem = try Self.whitelistWithChangeRedeemScript(
            allowed: allowed, ownerKey: Data(key.publicKey.xOnlyBytes)
        )
        let vaultSpk = StandardScripts.payToScriptHash(redeemScript: redeem)

        var (tx, utxos) = Self.p2shSpend(
            redeemScript: redeem,
            outputs: [
                TransactionOutput(value: 30_000_000, scriptPublicKey: allowed),
                TransactionOutput(value: 69_000_000, scriptPublicKey: vaultSpk)
            ]
        )
        try Self.signP2sh(&tx, utxos: utxos, redeemScript: redeem, key: key)
        let engine = try ScriptEngine(tx: tx, inputIndex: 0, utxos: utxos)
        try engine.execute()

        // Diverting the change breaks the covenant.
        let stranger = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        var (badTx, badUtxos) = Self.p2shSpend(
            redeemScript: redeem,
            outputs: [
                TransactionOutput(value: 30_000_000, scriptPublicKey: allowed),
                TransactionOutput(value: 69_000_000, scriptPublicKey: stranger)
            ]
        )
        try Self.signP2sh(&badTx, utxos: badUtxos, redeemScript: redeem, key: key)
        let badEngine = try ScriptEngine(tx: badTx, inputIndex: 0, utxos: badUtxos)
        #expect(throws: (any Error).self) { try badEngine.execute() }
    }
}
