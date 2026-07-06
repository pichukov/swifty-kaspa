import Foundation
import KaspaTransaction

/// Compute-budget ↔ script-unit conversions (rusty-kaspa
/// `consensus/core/src/mass/units.rs`, `ComputeCommit::allowed_script_units`).
public enum ComputeBudgetUnits {
    /// One committed budget unit buys this many script units (and costs
    /// 100 grams of compute mass).
    public static let scriptUnitsPerBudgetUnit: UInt64 = 10_000
    /// Free per-input allowance — one unit short of a full budget unit.
    public static let freeScriptUnitsPerInput: UInt64 = 9_999

    /// The script-unit limit consensus grants an input committing `budget`.
    public static func allowedScriptUnits(budget: UInt16) -> UInt64 {
        UInt64(budget) * scriptUnitsPerBudgetUnit + freeScriptUnitsPerInput
    }

    /// The smallest budget whose allowance covers `scriptUnits`
    /// (rusty `checked_covering_script_units`); nil when even `u16::MAX`
    /// cannot cover it.
    public static func coveringBudget(scriptUnits: UInt64) -> UInt16? {
        let charged = scriptUnits > freeScriptUnitsPerInput ? scriptUnits - freeScriptUnitsPerInput : 0
        let units = (charged + scriptUnitsPerBudgetUnit - 1) / scriptUnitsPerBudgetUnit
        return UInt16(exactly: units)
    }
}

extension ScriptEngine {
    /// Script units consumed by this engine's execution (0 pre-Toccata).
    public var usedScriptUnits: UInt64 { meter.usedScriptUnits }

    /// Executes one **fully signed** input and returns the smallest compute
    /// budget that covers it. Execution runs unlimited, so this also
    /// verifies the input's scripts as a side effect.
    public static func measureComputeBudget(
        tx: Transaction,
        inputIndex: Int,
        utxos: [UtxoEntry],
        covenantsContext: CovenantsContext? = nil,
        seqCommitAccessor: (any SeqCommitAccessor)? = nil,
        flags: EngineFlags = EngineFlags(covenantsEnabled: true)
    ) throws -> UInt16 {
        let engine = try ScriptEngine(
            tx: tx,
            inputIndex: inputIndex,
            utxos: utxos,
            flags: flags,
            covenantsContext: covenantsContext,
            seqCommitAccessor: seqCommitAccessor
        )
        try engine.execute()
        guard let budget = ComputeBudgetUnits.coveringBudget(scriptUnits: engine.usedScriptUnits) else {
            throw ScriptError.exceededScriptUnits(
                used: engine.usedScriptUnits,
                limit: ComputeBudgetUnits.allowedScriptUnits(budget: .max)
            )
        }
        return budget
    }

    /// Measures every input of a fully signed v1 transaction and writes the
    /// minimal compute budgets in place.
    ///
    /// Safe after signing: budgets are excluded from the sighash and the
    /// transaction id. Because compute mass grows with the committed
    /// budgets, build/fee transactions with a conservative estimate first
    /// and shrink here — never grow past what the paid fee assumed.
    public static func assignMinimalComputeBudgets(
        _ tx: inout Transaction,
        utxos: [UtxoEntry],
        seqCommitAccessor: (any SeqCommitAccessor)? = nil,
        flags: EngineFlags = EngineFlags(covenantsEnabled: true)
    ) throws {
        let context = try CovenantsContext(tx: tx, utxos: utxos)
        for index in tx.inputs.indices {
            tx.inputs[index].computeBudget = try measureComputeBudget(
                tx: tx,
                inputIndex: index,
                utxos: utxos,
                covenantsContext: context,
                seqCommitAccessor: seqCommitAccessor,
                flags: flags
            )
        }
    }
}
