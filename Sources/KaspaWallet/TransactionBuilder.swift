import Foundation
import KaspaAddress
import KaspaCore
import KaspaScript
import KaspaTransaction

/// A spendable UTXO tracked by the wallet.
public struct WalletUtxo: Sendable, Hashable {
    /// The outpoint (funding transaction id + output index) this UTXO spends.
    public let outpoint: TransactionOutpoint
    /// The UTXO entry: amount, locking script, block DAA score, coinbase flag.
    public let entry: UtxoEntry
    /// The owning address, when known.
    public let address: Address?

    /// Creates a wallet UTXO from an outpoint and its entry.
    public init(outpoint: TransactionOutpoint, entry: UtxoEntry, address: Address? = nil) {
        self.outpoint = outpoint
        self.entry = entry
        self.address = address
    }

    /// The UTXO's value in sompi.
    public var amount: Sompi { entry.amount }
}

/// Simple largest-first coin selection.
public enum CoinSelection {
    /// Selects UTXOs (largest first) until `target` is covered.
    /// Returns nil if the total available is insufficient.
    public static func largestFirst(from utxos: [WalletUtxo], target: Sompi) -> [WalletUtxo]? {
        var selected: [WalletUtxo] = []
        var total: Sompi = 0
        for utxo in utxos.sorted(by: { $0.amount > $1.amount }) {
            selected.append(utxo)
            total += utxo.amount
            if total >= target { return selected }
        }
        return nil
    }
}

/// Builds unsigned payment transactions with fee and KIP-9 mass handling.
///
/// The fee is found iteratively: transaction size (and thus compute mass)
/// depends on the number of inputs, and storage mass depends on the actual
/// output values, so selection → mass → fee is repeated until stable.
public struct TransactionBuilder: Sendable {
    /// A payment target.
    public struct Payment: Sendable {
        /// The destination address.
        public let address: Address
        /// The amount to pay, in sompi.
        public let amount: Sompi

        /// Creates a payment target.
        public init(address: Address, amount: Sompi) {
            self.address = address
            self.amount = amount
        }
    }

    /// The result of building an unsigned transaction.
    public struct BuiltTransaction: Sendable {
        /// Unsigned transaction (empty signature scripts, sigOpCount 1).
        public var transaction: Transaction
        /// UTXO entries parallel to `transaction.inputs`, for signing.
        public let utxos: [UtxoEntry]
        /// Fee actually paid, in sompi (includes any absorbed dust change).
        public let fee: Sompi
        /// Change amount returned to the change address, in sompi (0 if none).
        public let changeAmount: Sompi
        /// Fee/limit mass of the transaction: `max(compute, storage)` (KIP-9).
        public let mass: UInt64
    }

    /// KIP-9 mass calculator used for compute and storage mass.
    public let massCalculator: MassCalculator
    /// Fee rate in sompi per gram (from `getFeeEstimate`; ≥ 1).
    public let feeRate: Double
    /// Signature script size estimate per input: `OpData65 + sig(64) + type(1)`.
    private static let standardSignatureScriptSize = 66

    /// Creates a builder with a mass calculator and fee rate.
    ///
    /// - Parameters:
    ///   - massCalculator: KIP-9 mass calculator; defaults to mainnet parameters.
    ///   - feeRate: Sompi per gram; clamped to a minimum of 1.
    public init(massCalculator: MassCalculator = .mainnet, feeRate: Double = 1.0) {
        self.massCalculator = massCalculator
        self.feeRate = max(feeRate, 1.0)
    }

    /// Builds an unsigned transaction paying `payments`, sending change to
    /// `changeAddress`. Change below the marginal cost of spending it later
    /// is folded into the fee instead of creating a dust output.
    public func build(
        payments: [Payment],
        available: [WalletUtxo],
        changeAddress: Address
    ) throws -> BuiltTransaction {
        guard payments.isEmpty == false else {
            throw KaspaError.malformed("no payment outputs")
        }
        let sendTotal = payments.reduce(Sompi(0)) { $0 + $1.amount }
        guard payments.allSatisfy({ $0.amount > 0 }) else {
            throw KaspaError.malformed("payment amounts must be positive")
        }

        // Change below this is folded into the fee rather than creating a
        // storage-mass-heavy output (KIP-9: an output of value v costs
        // C/v grams; tiny change alone can exceed the standard mass limit).
        let foldThreshold: Sompi = 100_000 // 0.001 KAS
        // KIP-9 makes change outputs below ~0.0125 KAS heavier than the
        // whole standard mass budget. When keeping the change would make
        // the transaction unsendable, change up to this bound is sacrificed
        // to the fee instead (mirrors the rusty generator's
        // absorb-change-to-fees disposition, capped so at most 0.02 KAS is
        // ever given up).
        let absorbLimit: Sompi = 2_000_000 // 0.02 KAS

        var fee: Sompi = 0
        // Iterate: selection depends on fee, fee depends on selection.
        for _ in 0..<25 {
            guard let selected = CoinSelection.largestFirst(from: available, target: sendTotal + fee) else {
                throw KaspaError.malformed("insufficient funds: need \(sendTotal + fee) sompi")
            }
            let inputTotal = selected.reduce(Sompi(0)) { $0 + $1.amount }
            var change = inputTotal - sendTotal - fee
            var effectiveFee = fee
            if change > 0, change < foldThreshold {
                effectiveFee += change
                change = 0
            }

            func candidate(change: Sompi) throws -> (tx: Transaction, utxos: [UtxoEntry], computeMass: UInt64, feeMass: UInt64) {
                let (tx, utxos) = try assemble(
                    payments: payments, selected: selected, change: change, changeAddress: changeAddress
                )
                guard let storageMass = massCalculator.storageMass(tx, utxos: utxos) else {
                    throw KaspaError.malformed("transaction mass overflow")
                }
                // Fee/limit mass is max(compute, storage); the tx `mass`
                // field must commit to the storage mass exactly (consensus
                // `check_mass_commitment`).
                let computeMass = massCalculator.computeMass(tx)
                return (tx, utxos, computeMass, max(computeMass, storageMass))
            }

            var built = try candidate(change: change)
            if built.feeMass > MassCalculator.maxStandardMass, change > 0, change <= absorbLimit {
                // A small change output is what pushes the mass over the
                // limit — give it up to the fee and rebuild without it.
                effectiveFee += change
                change = 0
                built = try candidate(change: 0)
            }
            guard built.feeMass <= MassCalculator.maxStandardMass else {
                throw KaspaError.malformed(
                    "transaction mass \(built.feeMass) exceeds standard limit \(MassCalculator.maxStandardMass) — KIP-9 makes outputs below ~0.1 KAS (including change) too heavy for a standard transaction; send a larger amount, or an amount that doesn't leave tiny change"
                )
            }

            let requiredFee = MassCalculator.requiredFee(
                computeMass: built.computeMass, transactionMass: built.feeMass, feeRate: feeRate
            )
            if fee >= requiredFee {
                var tx = built.tx
                tx.mass = massCalculator.storageMass(tx, utxos: built.utxos) ?? 0
                return BuiltTransaction(
                    transaction: tx, utxos: built.utxos, fee: effectiveFee, changeAmount: change, mass: built.feeMass
                )
            }
            fee = requiredFee
        }
        throw KaspaError.malformed("fee estimation did not converge")
    }

    /// Builds a **send-all** transaction: every available UTXO is spent
    /// into a single output of `total − fee` (no change). Because all
    /// inputs are consumed and only one large output is created, the KIP-9
    /// storage mass is minimal — send-all works even for balances below the
    /// usual minimum-send threshold.
    public func buildSendAll(
        to destination: Address,
        available: [WalletUtxo]
    ) throws -> BuiltTransaction {
        guard available.isEmpty == false else {
            throw KaspaError.malformed("no UTXOs available to send")
        }
        let total = available.reduce(Sompi(0)) { $0 + $1.amount }

        var fee: Sompi = 0
        for _ in 0..<25 {
            guard total > fee else {
                throw KaspaError.malformed("balance \(total) sompi does not cover the fee \(fee)")
            }
            let amount = total - fee
            let payment = Payment(address: destination, amount: amount)
            var (tx, utxos) = try assemble(
                payments: [payment], selected: available, change: 0, changeAddress: destination
            )
            guard let storageMass = massCalculator.storageMass(tx, utxos: utxos) else {
                throw KaspaError.malformed("transaction mass overflow")
            }
            let computeMass = massCalculator.computeMass(tx)
            let feeMass = max(computeMass, storageMass)
            guard feeMass <= MassCalculator.maxStandardMass else {
                throw KaspaError.malformed(
                    "transaction mass \(feeMass) exceeds standard limit \(MassCalculator.maxStandardMass) — too many UTXOs for one transaction; consolidate first"
                )
            }

            let requiredFee = MassCalculator.requiredFee(
                computeMass: computeMass, transactionMass: feeMass, feeRate: feeRate
            )
            if fee >= requiredFee {
                tx.mass = storageMass
                return BuiltTransaction(
                    transaction: tx, utxos: utxos, fee: fee, changeAmount: 0, mass: feeMass
                )
            }
            fee = requiredFee
        }
        throw KaspaError.malformed("fee estimation did not converge")
    }

    private func assemble(
        payments: [Payment],
        selected: [WalletUtxo],
        change: Sompi,
        changeAddress: Address
    ) throws -> (Transaction, [UtxoEntry]) {
        let inputs = selected.map { utxo in
            TransactionInput(
                previousOutpoint: utxo.outpoint,
                // Placeholder for mass estimation; replaced when signing.
                signatureScript: Data(repeating: 0, count: Self.standardSignatureScriptSize),
                sequence: 0,
                sigOpCount: 1
            )
        }
        var outputs = try payments.map { payment in
            TransactionOutput(
                value: payment.amount,
                scriptPublicKey: try StandardScripts.payToAddress(payment.address)
            )
        }
        if change > 0 {
            outputs.append(TransactionOutput(
                value: change,
                scriptPublicKey: try StandardScripts.payToAddress(changeAddress)
            ))
        }
        let tx = Transaction(inputs: inputs, outputs: outputs)
        return (tx, selected.map(\.entry))
    }
}
