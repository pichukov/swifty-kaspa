import Foundation
import KaspaAddress
import KaspaCore
import KaspaScript
import KaspaTransaction

/// Builds v1 (Toccata) transactions that create or continue covenants
/// (KIP-20).
///
/// **Genesis** creates a covenant group: the bound outputs' covenant id is
/// computed from the authorizing input's previous outpoint plus the outputs
/// themselves (``covenantId(genesisOutpoint:authOutputs:)``), so consensus
/// can verify the group without pre-existing state. **Continuation** spends
/// a UTXO that already carries a covenant id and rebinds outputs to the
/// same id — whether the spend is *allowed* is decided by the UTXO's own
/// script (typically introspection opcodes), which the node executes.
///
/// Transactions come out unsigned with conservative per-input compute
/// budgets; after signing, shrink them to the measured minimum with
/// `ScriptEngine.assignMinimalComputeBudgets` (KaspaScriptEngine) — budgets
/// are excluded from the sighash and id, and lowering them only reduces
/// the required fee.
public struct CovenantTransactionBuilder: Sendable {
    /// An output to be bound to the covenant.
    public struct CovenantOutput: Sendable {
        /// Output value in sompi.
        public let value: Sompi
        /// The output's locking script (typically a covenant P2SH SPK).
        public let scriptPublicKey: ScriptPublicKey

        /// Creates an output to be bound to the covenant.
        public init(value: Sompi, scriptPublicKey: ScriptPublicKey) {
            self.value = value
            self.scriptPublicKey = scriptPublicKey
        }
    }

    /// Covers a standard signed input: 1 sig op (100 000 script units)
    /// plus small computed pushes → 10 budget units = 1 000 grams, the same
    /// compute mass a v0 sig op costs.
    public static let defaultComputeBudgetPerInput: UInt16 = 10

    /// KIP-9 mass calculator used for compute and storage mass.
    public let massCalculator: MassCalculator
    /// Fee rate in sompi per gram (≥ 1).
    public let feeRate: Double

    /// Creates a covenant builder with a mass calculator and fee rate.
    ///
    /// - Parameters:
    ///   - massCalculator: KIP-9 mass calculator; defaults to mainnet parameters.
    ///   - feeRate: Sompi per gram; clamped to a minimum of 1.
    public init(massCalculator: MassCalculator = .mainnet, feeRate: Double = 1.0) {
        self.massCalculator = massCalculator
        self.feeRate = max(feeRate, 1.0)
    }

    // MARK: Genesis

    /// Creates a genesis covenant: `covenantOutputs` become outputs
    /// 0..<n bound to a freshly derived covenant id, authorized by input 0
    /// (the largest selected funding UTXO). Change, if any, is appended
    /// unbound.
    public func buildGenesis(
        covenantOutputs: [CovenantOutput],
        available: [WalletUtxo],
        changeAddress: Address,
        computeBudgetPerInput: UInt16 = CovenantTransactionBuilder.defaultComputeBudgetPerInput
    ) throws -> TransactionBuilder.BuiltTransaction {
        guard covenantOutputs.isEmpty == false else {
            throw KaspaError.malformed("a covenant needs at least one bound output")
        }
        guard covenantOutputs.allSatisfy({ $0.value > 0 }) else {
            throw KaspaError.malformed("covenant output values must be positive")
        }
        let target = covenantOutputs.reduce(Sompi(0)) { $0 + $1.value }

        return try iterateFee { fee in
            guard let selected = CoinSelection.largestFirst(from: available, target: target + fee) else {
                throw KaspaError.malformed("insufficient funds: need \(target + fee) sompi")
            }
            let inputTotal = selected.reduce(Sompi(0)) { $0 + $1.amount }
            let change = foldedChange(inputTotal - target - fee)

            var outputs = covenantOutputs.map {
                TransactionOutput(value: $0.value, scriptPublicKey: $0.scriptPublicKey)
            }
            // The id covers index/value/spk of the bound outputs — computed
            // before the bindings are attached (they are excluded anyway).
            let id = covenantId(
                genesisOutpoint: selected[0].outpoint,
                authOutputs: outputs.enumerated().map { (UInt32($0.offset), $0.element) }
            )
            for index in outputs.indices {
                outputs[index].covenant = CovenantBinding(authorizingInput: 0, covenantId: id)
            }
            if change.value > 0 {
                outputs.append(TransactionOutput(
                    value: change.value,
                    scriptPublicKey: try StandardScripts.payToAddress(changeAddress)
                ))
            }

            let tx = assembleV1(
                inputs: selected.map { ($0.outpoint, 66) },
                outputs: outputs,
                computeBudgetPerInput: computeBudgetPerInput
            )
            return (tx, selected.map(\.entry), change)
        }
    }

    // MARK: Continuation

    /// Continues a covenant: spends `covenantUtxo` (whose entry must carry
    /// a covenant id) as input 0 and binds `covenantOutputs` to the same
    /// id. Funding UTXOs cover the fee (and any value increase); change
    /// goes to `changeAddress` unbound.
    ///
    /// - Parameter covenantSignatureScriptSize: size estimate of input 0's
    ///   signature script for mass purposes (covenant scripts are custom).
    public func buildContinuation(
        covenantUtxo: WalletUtxo,
        covenantOutputs: [CovenantOutput],
        funding: [WalletUtxo] = [],
        changeAddress: Address,
        computeBudgetPerInput: UInt16 = CovenantTransactionBuilder.defaultComputeBudgetPerInput,
        covenantSignatureScriptSize: Int = 66
    ) throws -> TransactionBuilder.BuiltTransaction {
        guard let id = covenantUtxo.entry.covenantId else {
            throw KaspaError.malformed("continuation input does not carry a covenant id")
        }
        guard covenantOutputs.isEmpty == false else {
            throw KaspaError.malformed("a covenant continuation needs at least one bound output")
        }
        let target = covenantOutputs.reduce(Sompi(0)) { $0 + $1.value }

        return try iterateFee { fee in
            var selected: [WalletUtxo] = []
            if covenantUtxo.amount < target + fee {
                guard let extra = CoinSelection.largestFirst(from: funding, target: target + fee - covenantUtxo.amount) else {
                    throw KaspaError.malformed("insufficient funds for covenant continuation")
                }
                selected = extra
            }
            let inputTotal = covenantUtxo.amount + selected.reduce(Sompi(0)) { $0 + $1.amount }
            let change = foldedChange(inputTotal - target - fee)

            var outputs = covenantOutputs.map {
                TransactionOutput(
                    value: $0.value,
                    scriptPublicKey: $0.scriptPublicKey,
                    covenant: CovenantBinding(authorizingInput: 0, covenantId: id)
                )
            }
            if change.value > 0 {
                outputs.append(TransactionOutput(
                    value: change.value,
                    scriptPublicKey: try StandardScripts.payToAddress(changeAddress)
                ))
            }

            let inputs = [(covenantUtxo.outpoint, covenantSignatureScriptSize)]
                + selected.map { ($0.outpoint, 66) }
            let tx = assembleV1(
                inputs: inputs,
                outputs: outputs,
                computeBudgetPerInput: computeBudgetPerInput
            )
            return (tx, [covenantUtxo.entry] + selected.map(\.entry), change)
        }
    }

    // MARK: Internals

    private struct FoldedChange {
        let value: Sompi
        let foldedFee: Sompi
    }

    /// Change below the dust threshold is folded into the fee (KIP-9).
    private func foldedChange(_ change: Sompi) -> FoldedChange {
        let foldThreshold: Sompi = 100_000
        if change > 0, change < foldThreshold {
            return FoldedChange(value: 0, foldedFee: change)
        }
        return FoldedChange(value: change, foldedFee: 0)
    }

    private func assembleV1(
        inputs: [(outpoint: TransactionOutpoint, signatureScriptSize: Int)],
        outputs: [TransactionOutput],
        computeBudgetPerInput: UInt16
    ) -> Transaction {
        Transaction(
            version: TxConstants.versionToccata,
            inputs: inputs.map {
                TransactionInput(
                    previousOutpoint: $0.outpoint,
                    signatureScript: Data(repeating: 0, count: $0.signatureScriptSize),
                    sequence: 0,
                    sigOpCount: 0, // v1 inputs must not carry sig-op counts
                    computeBudget: computeBudgetPerInput
                )
            },
            outputs: outputs
        )
    }

    /// Selection → mass → fee loop (fee depends on selection and budgets;
    /// selection depends on fee).
    private func iterateFee(
        _ assemble: (Sompi) throws -> (tx: Transaction, utxos: [UtxoEntry], change: FoldedChange)
    ) throws -> TransactionBuilder.BuiltTransaction {
        var fee: Sompi = 0
        for _ in 0..<25 {
            var (tx, utxos, change) = try assemble(fee)
            guard let storageMass = massCalculator.storageMass(tx, utxos: utxos) else {
                throw KaspaError.malformed("transaction mass overflow")
            }
            let computeMass = massCalculator.computeMass(tx)
            let feeMass = max(computeMass, storageMass)
            guard feeMass <= MassCalculator.maxStandardMass else {
                throw KaspaError.malformed(
                    "transaction mass \(feeMass) exceeds standard limit \(MassCalculator.maxStandardMass)"
                )
            }
            let requiredFee = MassCalculator.requiredFee(
                computeMass: computeMass, transactionMass: feeMass, feeRate: feeRate
            )
            if fee >= requiredFee {
                tx.mass = storageMass
                return TransactionBuilder.BuiltTransaction(
                    transaction: tx,
                    utxos: utxos,
                    fee: fee + change.foldedFee,
                    changeAmount: change.value,
                    mass: feeMass
                )
            }
            fee = requiredFee
        }
        throw KaspaError.malformed("fee estimation did not converge")
    }
}
