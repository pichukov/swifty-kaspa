import Foundation
import KaspaCore
import KaspaCrypto
import KaspaAddress
import KaspaHashing
import KaspaScript
import KaspaTransaction

// MARK: - Vault Rule

/// A consensus-enforced spending restriction. The rule is compiled into a
/// P2SH redeem script; once funds sit on the vault address every Kaspa node
/// enforces the rule — no wallet, including this one, can bypass it.
public enum VaultRule: Sendable, Hashable {
    /// Funds are unspendable until the given lock time. Values below
    /// `TxConstants.lockTimeThreshold` are DAA scores, values at or above
    /// it UNIX **millisecond** timestamps.
    case timeLock(unlockAt: UInt64)

    /// Funds may only be sent to one of the listed destinations. A second
    /// output is permitted only if it pays back to the vault itself
    /// (change). Limited to ``VaultScripts/maxWhitelistEntries`` entries by
    /// the 520-byte redeem-script push limit.
    case whitelist(destinations: [Address])

    /// Each withdrawal may move at most `maxPerWithdrawal` sompi out; a
    /// second output is permitted only if it pays back to the vault
    /// (change). Note: this caps single transactions — an attacker holding
    /// the key can chain withdrawals, so it is damage limitation, not a
    /// rate limit.
    case withdrawLimit(maxPerWithdrawal: Sompi)
}

// MARK: - Vault Scripts

/// Redeem-script builders and address derivation for ``VaultRule``.
///
/// KIP-10 introspection opcodes (`OpTxOutputSpk`, `OpTxOutputAmount`,
/// `OpTxInputSpk`, counts) are used for the whitelist and limit rules —
/// active on mainnet since Crescendo, no Toccata covenant mode required.
public enum VaultScripts {

    /// Whitelist capacity that keeps the redeem script within the 520-byte
    /// P2SH push limit (each entry costs ~40 script bytes).
    public static let maxWhitelistEntries = 11

    /// `version ‖ script` — the byte form KIP-10 introspection opcodes push
    /// for a ScriptPublicKey.
    public static func spkBytes(_ spk: ScriptPublicKey) -> Data {
        Data([UInt8(spk.version >> 8), UInt8(truncatingIfNeeded: spk.version)]) + spk.script
    }

    /// Compiles a ``VaultRule`` into a P2SH redeem script gated by the owner key.
    ///
    /// The rule opcodes run first (net-zero, `…VERIFY` style), then a terminal
    /// `CHECKSIG` against the owner key; the whitelist and withdraw-limit rules
    /// also enforce a change-to-self guard on any second output.
    ///
    /// - Parameters:
    ///   - rule: The spending restriction to enforce.
    ///   - xOnlyKey: The owner's 32-byte x-only public key.
    /// - Returns: The redeem script bytes.
    /// - Throws: ``KaspaError/malformed(_:)`` if the key is not 32 bytes or the
    ///   rule parameters are invalid (empty/oversized whitelist, non-positive
    ///   or overflowing withdraw limit).
    public static func redeemScript(rule: VaultRule, ownerKey xOnlyKey: Data) throws -> Data {
        guard xOnlyKey.count == 32 else {
            throw KaspaError.malformed("vault owner key must be a 32-byte x-only public key")
        }
        var builder = ScriptBuilder()
        switch rule {
        case .timeLock(let unlockAt):
            // Kaspa's CLTV pops its operand (unlike Bitcoin) — no OP_DROP.
            try builder.addLockTime(unlockAt)
            builder.addOp(Op.checkLockTimeVerify)

        case .whitelist(let destinations):
            guard destinations.isEmpty == false else {
                throw KaspaError.malformed("whitelist vault needs at least one destination")
            }
            guard destinations.count <= maxWhitelistEntries else {
                throw KaspaError.malformed(
                    "whitelist supports at most \(maxWhitelistEntries) destinations"
                )
            }
            try appendChangeToSelfGuard(&builder)
            // Output 0's SPK must equal one of the whitelisted SPKs.
            builder.addOp(Op.false)
            builder.addOp(Op.txOutputSpk)
            let spks = try destinations.map { try StandardScripts.payToAddress($0) }
            for spk in spks.dropLast() {
                builder.addOp(Op.dup)
                try builder.addData(spkBytes(spk))
                builder.addOp(Op.equal)
                builder.addOp(Op.swap)
            }
            try builder.addData(spkBytes(spks[spks.count - 1]))
            builder.addOp(Op.equal)
            for _ in 0..<(spks.count - 1) {
                builder.addOp(Op.boolOr)
            }
            builder.addOp(Op.verify)

        case .withdrawLimit(let maxPerWithdrawal):
            guard maxPerWithdrawal > 0, maxPerWithdrawal <= Sompi(Int64.max) else {
                throw KaspaError.malformed("invalid withdraw limit")
            }
            try appendChangeToSelfGuard(&builder)
            // Output 0's amount must not exceed the cap.
            builder.addOp(Op.false)
            builder.addOp(Op.txOutputAmount)
            try builder.addI64(Int64(maxPerWithdrawal))
            builder.addOp(Op.lessThanOrEqual)
            builder.addOp(Op.verify)
        }
        try builder.addData(xOnlyKey)
        builder.addOp(Op.checkSig)
        return builder.drain()
    }

    /// Allows exactly one or two outputs; with two, output 1 must pay back
    /// to this vault's own SPK (read at runtime via `OpTxInputSpk`, which
    /// sidesteps the script-can't-contain-its-own-hash problem).
    private static func appendChangeToSelfGuard(_ builder: inout ScriptBuilder) throws {
        builder.addOp(Op.txOutputCount)
        builder.addOp(Op.true)
        builder.addOp(Op.equal)
        builder.addOp(Op.notIf)
        builder.addOp(Op.txOutputCount)
        try builder.addI64(2)
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.true)
        builder.addOp(Op.txOutputSpk)
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.txInputSpk)
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.endIf)
    }

    /// The pay-to-script-hash ``ScriptPublicKey`` for a vault rule and owner key.
    public static func scriptPublicKey(rule: VaultRule, ownerKey: Data) throws -> ScriptPublicKey {
        StandardScripts.payToScriptHash(redeemScript: try redeemScript(rule: rule, ownerKey: ownerKey))
    }

    /// The vault's P2SH address for a rule and owner key on the given network.
    ///
    /// - Parameters:
    ///   - rule: The spending restriction to enforce.
    ///   - ownerKey: The owner's 32-byte x-only public key.
    ///   - prefix: The network address prefix.
    /// - Returns: The pay-to-script-hash vault ``Address``.
    public static func address(
        rule: VaultRule,
        ownerKey: Data,
        prefix: AddressPrefix
    ) throws -> Address {
        let redeem = try redeemScript(rule: rule, ownerKey: ownerKey)
        return try Address(prefix: prefix, version: .scriptHash, payload: Blake2b.hash256(redeem))
    }
}

// MARK: - Withdrawal Builder

/// Builds and signs withdrawals from a vault, shaping outputs so the redeem
/// script is satisfied (destination first, change back to the vault second).
public struct VaultTransactionBuilder: Sendable {

    /// A built (optionally signed) withdrawal from a vault.
    public struct Withdrawal: Sendable {
        /// The withdrawal transaction (signature scripts filled in by ``sign(_:rule:ownerKey:)``).
        public var transaction: Transaction
        /// UTXO entries parallel to `transaction.inputs`, for signing.
        public let utxos: [UtxoEntry]
        /// Fee paid, in sompi (includes any absorbed dust change).
        public let fee: Sompi
        /// Change returned to the vault, in sompi (0 if none).
        public let changeAmount: Sompi
    }

    /// KIP-9 mass calculator used for compute and storage mass.
    public let massCalculator: MassCalculator
    /// Fee rate in sompi per gram (from `getFeeEstimate`; ≥ 1).
    public let feeRate: Double

    /// Change below this is sacrificed to the fee rather than creating a
    /// KIP-9-infeasible output (matches `TransactionBuilder.absorbLimit`).
    public static let absorbLimit: Sompi = 2_000_000

    /// Creates a withdrawal builder with a mass calculator and fee rate.
    public init(massCalculator: MassCalculator = MassCalculator(), feeRate: Double = 1) {
        self.massCalculator = massCalculator
        self.feeRate = feeRate
    }

    /// Withdraw `amount` (nil → everything) from the vault to `destination`.
    ///
    /// Validates the rule locally first so callers get a friendly error
    /// instead of a node rejection: whitelist membership, withdraw cap,
    /// and — for time locks — sets the transaction lock time to the unlock
    /// value (the network then refuses the transaction until that moment).
    public func buildWithdrawal(
        rule: VaultRule,
        ownerKey: Data,
        vaultUtxos: [WalletUtxo],
        destination: Address,
        amount: Sompi?
    ) throws -> Withdrawal {
        guard vaultUtxos.isEmpty == false else {
            throw KaspaError.malformed("vault has no funds")
        }
        let redeem = try VaultScripts.redeemScript(rule: rule, ownerKey: ownerKey)
        let vaultSpk = StandardScripts.payToScriptHash(redeemScript: redeem)
        let destinationSpk = try StandardScripts.payToAddress(destination)
        let total = vaultUtxos.reduce(Sompi(0)) { $0 + $1.amount }

        var lockTime: UInt64 = 0
        switch rule {
        case .timeLock(let unlockAt):
            lockTime = unlockAt
        case .whitelist(let destinations):
            let allowed = try destinations.map { try StandardScripts.payToAddress($0).script }
            guard allowed.contains(destinationSpk.script) else {
                throw KaspaError.malformed("destination is not on the vault's whitelist")
            }
        case .withdrawLimit(let maxPerWithdrawal):
            if let amount, amount > maxPerWithdrawal {
                throw KaspaError.malformed(
                    "withdrawal exceeds the vault's per-withdrawal limit of \(maxPerWithdrawal) sompi"
                )
            }
        }

        // Placeholder signature script for exact mass estimation:
        // push(64B schnorr sig + hashtype) + push(redeem script).
        let sigScriptSize = 66 + Self.pushSize(redeem.count)
        let placeholder = Data(repeating: 0, count: sigScriptSize)

        var fee: Sompi = 0
        for _ in 0..<25 {
            let withdrawAmount: Sompi
            if let amount {
                withdrawAmount = amount
            } else {
                guard total > fee else {
                    throw KaspaError.malformed("vault balance does not cover the fee")
                }
                withdrawAmount = total - fee
            }
            guard withdrawAmount > 0 else {
                throw KaspaError.malformed("withdrawal amount must be positive")
            }
            guard total >= withdrawAmount + fee else {
                throw KaspaError.malformed("vault balance does not cover amount plus fee")
            }
            if case .withdrawLimit(let cap) = rule, withdrawAmount > cap {
                throw KaspaError.malformed(
                    "withdrawal exceeds the vault's per-withdrawal limit of \(cap) sompi"
                )
            }

            var change = total - withdrawAmount - fee
            var absorbed: Sompi = 0
            if change > 0, change <= Self.absorbLimit {
                absorbed = change
                change = 0
            }

            var outputs = [TransactionOutput(value: withdrawAmount, scriptPublicKey: destinationSpk)]
            if change > 0 {
                outputs.append(TransactionOutput(value: change, scriptPublicKey: vaultSpk))
            }
            let inputs = vaultUtxos.map {
                TransactionInput(
                    previousOutpoint: $0.outpoint,
                    signatureScript: placeholder,
                    sequence: 0, // non-final so CLTV / lockTime applies
                    sigOpCount: 1
                )
            }
            var tx = Transaction(version: 0, inputs: inputs, outputs: outputs, lockTime: lockTime)
            let utxos = vaultUtxos.map(\.entry)

            guard let storageMass = massCalculator.storageMass(tx, utxos: utxos) else {
                throw KaspaError.malformed("transaction mass overflow")
            }
            let computeMass = massCalculator.computeMass(tx)
            let feeMass = max(computeMass, storageMass)
            guard feeMass <= MassCalculator.maxStandardMass else {
                throw KaspaError.malformed(
                    "transaction mass \(feeMass) exceeds the standard limit — consolidate the vault first"
                )
            }
            let requiredFee = MassCalculator.requiredFee(
                computeMass: computeMass, transactionMass: feeMass, feeRate: feeRate
            )
            if fee + absorbed >= requiredFee {
                tx.mass = storageMass
                return Withdrawal(
                    transaction: tx, utxos: utxos, fee: fee + absorbed, changeAmount: change
                )
            }
            fee = requiredFee
        }
        throw KaspaError.malformed("fee estimation did not converge")
    }

    /// Sign every input of a built withdrawal with the vault owner's key.
    public static func sign(
        _ withdrawal: inout Withdrawal,
        rule: VaultRule,
        ownerKey key: Secp256k1PrivateKey
    ) throws {
        let redeem = try VaultScripts.redeemScript(
            rule: rule, ownerKey: Data(key.publicKey.xOnlyBytes)
        )
        var cache = SighashCache()
        for index in withdrawal.transaction.inputs.indices {
            let digest = try Sighash.schnorrSignatureHash(
                tx: withdrawal.transaction,
                inputIndex: index,
                utxos: withdrawal.utxos,
                cache: &cache
            )
            let signature = try key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
            withdrawal.transaction.inputs[index].signatureScript =
                try StandardScripts.payToScriptHashSignatureScript(
                    redeemScript: redeem,
                    signatureItems: [signature]
                )
        }
    }

    private static func pushSize(_ dataCount: Int) -> Int {
        switch dataCount {
        case ...75: dataCount + 1
        case ...255: dataCount + 2
        default: dataCount + 3
        }
    }
}
