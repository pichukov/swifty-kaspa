import Foundation
import KaspaCore
import KaspaScript

/// Transaction mass calculation (KIP-9)
/// (rusty-kaspa `consensus/core/src/mass/mod.rs` + `mass/units.rs`).
///
/// Fee policy: `fee ≥ mass × fee_rate`, minimum fee rate 1 sompi/gram.
/// A standard transaction must not exceed `maxStandardMass`.
public struct MassCalculator: Sendable {
    // Units (rusty-kaspa `mass/units.rs`).
    /// v0: grams per committed signature operation.
    public static let gramsPerSigOpCountUnit: UInt64 = 1000
    /// v1: grams per committed compute-budget unit.
    public static let gramsPerComputeBudgetUnit: UInt64 = 100
    /// Multiplier from serialized bytes to transient mass.
    public static let transientByteToMassFactor: UInt64 = 4
    /// Max standard transaction mass.
    public static let maxStandardMass: UInt64 = 100_000

    /// Mass charged per serialized transaction byte.
    public let massPerTxByte: UInt64
    /// Additional mass charged per script-public-key byte.
    public let massPerScriptPubKeyByte: UInt64
    /// KIP-9 `C` parameter: `SOMPI_PER_KASPA × 10_000 = 10¹²`.
    public let storageMassParameter: UInt64

    /// Creates a mass calculator with the given per-byte weights.
    public init(
        massPerTxByte: UInt64 = 1,
        massPerScriptPubKeyByte: UInt64 = 10,
        storageMassParameter: UInt64 = KaspaUnit.sompiPerKaspa * 10_000
    ) {
        self.massPerTxByte = massPerTxByte
        self.massPerScriptPubKeyByte = massPerScriptPubKeyByte
        self.storageMassParameter = storageMassParameter
    }

    /// Mainnet parameters.
    public static let mainnet = MassCalculator()

    // MARK: Serialized size estimate

    /// Deterministic size estimate used for mass
    /// (rusty-kaspa `transaction_estimated_serialized_size`).
    public func estimatedSerializedSize(_ tx: Transaction) -> UInt64 {
        var size: UInt64 = 0
        size += 2 // version
        size += 8 // input count
        for input in tx.inputs {
            size += 32 + 4 // outpoint
            size += 8 + UInt64(input.signatureScript.count) // sig script
            size += 8 // sequence
            if tx.version >= 1 {
                size += 2 // compute budget
            }
        }
        size += 8 // output count
        for output in tx.outputs {
            size += 8 + 2 + 8 + UInt64(output.scriptPublicKey.script.count)
            if output.covenant != nil {
                size += 2 + 32 // authorizing input + covenant id
            }
        }
        size += 8 // lock time
        size += UInt64(SubnetworkId.byteCount)
        size += 8 // gas
        size += 32 // payload hash
        size += 8 + UInt64(tx.payload.count)
        return size
    }

    // MARK: Compute & transient mass

    /// `size·massPerTxByte + Σ(2+spk_len)·massPerSpkByte + script_mass`
    /// where script mass is `Σsigops·1000` for v0 and
    /// `Σcompute_budgets·100` for v1
    /// (rusty-kaspa `calc_non_contextual_masses`). Zero for coinbase.
    public func computeMass(_ tx: Transaction) -> UInt64 {
        if tx.isCoinbase { return 0 }
        let size = estimatedSerializedSize(tx)
        let spkSize = tx.outputs.reduce(UInt64(0)) { $0 + 2 + UInt64($1.scriptPublicKey.script.count) }
        let scriptMass: UInt64
        if tx.version >= 1 {
            let budgets = tx.inputs.reduce(UInt64(0)) { $0 + UInt64($1.computeBudget) }
            scriptMass = budgets * Self.gramsPerComputeBudgetUnit
        } else {
            let sigOps = tx.inputs.reduce(UInt64(0)) { $0 + UInt64($1.sigOpCount) }
            scriptMass = sigOps * Self.gramsPerSigOpCountUnit
        }
        return size * massPerTxByte
            + spkSize * massPerScriptPubKeyByte
            + scriptMass
    }

    /// Transient (bandwidth) mass: serialized size × `transientByteToMassFactor`.
    public func transientMass(_ tx: Transaction) -> UInt64 {
        if tx.isCoinbase { return 0 }
        return estimatedSerializedSize(tx) * Self.transientByteToMassFactor
    }

    // MARK: Storage mass (KIP-9)

    /// UTXO plurality: how many 100-byte storage units the entry occupies
    /// (all standard SPKs → 1).
    public static func utxoPlurality(scriptLength: Int, hasCovenant: Bool = false) -> UInt64 {
        let constStorage = 63 // fixed UTXO bytes
        let total = constStorage + scriptLength + (hasCovenant ? 32 : 0)
        return UInt64((total + 99) / 100)
    }

    /// `max(0, C·(|O|/H(O) − |I|/A(I)))` with per-UTXO plurality
    /// generalization and the KIP-9 relaxed (harmonic-input) path for
    /// `|O| = 1`, `|I| = 1` or `|O| = |I| = 2`
    /// (rusty-kaspa `calc_storage_mass`). Returns nil on overflow
    /// (mass effectively too high).
    public func storageMass(
        isCoinbase: Bool = false,
        inputs: [(amount: Sompi, plurality: UInt64)],
        outputs: [(amount: Sompi, plurality: UInt64)]
    ) -> UInt64? {
        if isCoinbase { return 0 }

        var outsPlurality: UInt64 = 0
        var harmonicOuts: UInt64 = 0
        for (amount, plurality) in outputs {
            guard amount > 0 else { return nil }
            outsPlurality += plurality
            let squared = storageMassParameter.multipliedReportingOverflow(by: plurality)
            guard squared.overflow == false else { return nil }
            let full = squared.partialValue.multipliedReportingOverflow(by: plurality)
            guard full.overflow == false else { return nil }
            let sum = harmonicOuts.addingReportingOverflow(full.partialValue / amount)
            guard sum.overflow == false else { return nil }
            harmonicOuts = sum.partialValue
        }

        let insPlurality = inputs.reduce(UInt64(0)) { $0 + $1.plurality }
        guard insPlurality > 0 else { return nil }

        let relaxedPath = outsPlurality == 1 || insPlurality == 1 || (outsPlurality == 2 && insPlurality == 2)

        if relaxedPath {
            var harmonicIns: UInt64 = 0
            for (amount, plurality) in inputs {
                guard amount > 0 else { return nil }
                let contribution = storageMassParameter * plurality * plurality / amount
                harmonicIns = harmonicIns.addingReportingOverflow(contribution).partialValue
            }
            return harmonicOuts >= harmonicIns ? harmonicOuts - harmonicIns : 0
        }

        let sumIns = inputs.reduce(UInt64(0)) { $0 + $1.amount }
        let meanIns = max(sumIns / insPlurality, 1)
        let arithmeticIns = insPlurality.multipliedReportingOverflow(by: storageMassParameter / meanIns)
        let subtrahend = arithmeticIns.overflow ? UInt64.max : arithmeticIns.partialValue
        return harmonicOuts >= subtrahend ? harmonicOuts - subtrahend : 0
    }

    /// Storage mass from populated transaction data.
    public func storageMass(_ tx: Transaction, utxos: [UtxoEntry]) -> UInt64? {
        storageMass(
            isCoinbase: tx.isCoinbase,
            inputs: utxos.map {
                ($0.amount, Self.utxoPlurality(scriptLength: $0.scriptPublicKey.script.count, hasCovenant: $0.covenantId != nil))
            },
            outputs: tx.outputs.map {
                ($0.value, Self.utxoPlurality(scriptLength: $0.scriptPublicKey.script.count, hasCovenant: $0.covenant != nil))
            }
        )
    }

    // MARK: Combined

    /// Final v0 transaction mass: `max(compute_mass, storage_mass)`.
    public func transactionMass(_ tx: Transaction, utxos: [UtxoEntry]) -> UInt64? {
        guard let storage = storageMass(tx, utxos: utxos) else { return nil }
        return max(computeMass(tx), storage)
    }

    /// Minimum fee for the given mass at a fee rate (sompi per gram).
    public static func minimumFee(mass: UInt64, feeRate: Double = 1.0) -> Sompi {
        Sompi((Double(mass) * feeRate).rounded(.up))
    }

    /// Wallet fee policy (matches ecosystem wallets built on the
    /// rusty-kaspa generator): the network fee **rate** prices the
    /// *compute* mass — the inclusion-priority dimension — while the full
    /// transaction mass (which includes the KIP-9 storage component that
    /// dominates small-value outputs) is floored at the 1 sompi/gram relay
    /// minimum. Pricing storage mass at the estimator rate would overpay
    /// by an order of magnitude on small sends relative to other wallets,
    /// with no confirmation benefit on an uncongested network.
    public static func requiredFee(
        computeMass: UInt64,
        transactionMass: UInt64,
        feeRate: Double
    ) -> Sompi {
        max(minimumFee(mass: computeMass, feeRate: feeRate), transactionMass)
    }
}
