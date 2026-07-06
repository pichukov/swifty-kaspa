import Foundation
import KaspaCore
import KaspaScript
import Testing
@testable import KaspaTransaction

/// KIP-9 storage-mass golden asserts from rusty-kaspa v2.0.1
/// `consensus/core/src/mass/mod.rs` `test_storage_mass`.
struct StorageMassGoldenTests {
    /// C = 10¹² (both the test parameter and mainnet's STORAGE_MASS_PARAMETER).
    let calculator = MassCalculator(massPerTxByte: 0, massPerScriptPubKeyByte: 0)
    let c: UInt64 = 1_000_000_000_000

    private func storageMass(ins: [Sompi], outs: [Sompi]) -> UInt64? {
        calculator.storageMass(
            inputs: ins.map { ($0, 1) },
            outputs: outs.map { ($0, 1) }
        )
    }

    @Test func symmetricCompoundingIsFree() {
        // 3→2 compounding, symmetric outputs, no fee → 0.
        #expect(storageMass(ins: [100, 200, 300], outs: [300, 300]) == 0)
    }

    @Test func asymmetricOutputsCharged() {
        // C/50 + C/550 − 3·(C/200)
        let expected = c / 50 + c / 550 - 3 * (c / 200)
        #expect(storageMass(ins: [100, 200, 300], outs: [50, 550]) == expected)
    }

    @Test func outputsAtParameterBoundary() {
        // ins [C, C, 2C], outs [C, C, C, C] → 4.
        let base = 10_000 * KaspaUnit.sompiPerKaspa // == C
        #expect(storageMass(ins: [base, base, base * 2], outs: [base, base, base, base]) == 4)
    }

    @Test func smallOutputDominates() {
        let base = 10_000 * KaspaUnit.sompiPerKaspa
        #expect(storageMass(ins: [base, base, base * 2], outs: [10 * KaspaUnit.sompiPerKaspa, base, base, base]) == 1003)
    }

    @Test func valuesAboveParameterAreFree() {
        let base = 10_000 * KaspaUnit.sompiPerKaspa
        #expect(storageMass(ins: [base + 4, base, base * 2], outs: [base + 1, base + 1, base + 1, base + 1]) == 0)
    }

    @Test func twoToTwoUsesRelaxedFormula() {
        // ins [100, 200], outs [50, 250]:
        // C/50 + C/250 − (C/100 + C/200) = 9_000_000_000.
        #expect(storageMass(ins: [100, 200], outs: [50, 250]) == 9_000_000_000)
    }

    @Test func equalTwoToTwoIsFree() {
        #expect(storageMass(ins: [100, 200], outs: [100, 200]) == 0)
    }

    @Test func singleSmallOutput() {
        // |O| = 1 relaxed path: C/50 − (C/100 + C/200) = 5_000_000_000.
        #expect(storageMass(ins: [100, 200], outs: [50]) == 5_000_000_000)
    }

    @Test func coinbaseIsFree() {
        #expect(calculator.storageMass(isCoinbase: true, inputs: [], outputs: [(1, 1)]) == 0)
    }
}

struct ComputeMassTests {
    @Test func estimatedSizeMatchesFormula() {
        // 1 input (empty sig script), 1 output (34-byte SPK):
        // 2 + 8 + (36 + 8 + 0 + 8) + 8 + (8+2+8+34) + 8 + 20 + 8 + 32 + 8 + 0
        let spk = ScriptPublicKey(script: Data(repeating: 0, count: 34))
        let tx = Transaction(
            inputs: [TransactionInput(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0))],
            outputs: [TransactionOutput(value: 1, scriptPublicKey: spk)]
        )
        let expected: UInt64 = 2 + 8 + (36 + 8 + 8) + 8 + (8 + 2 + 8 + 34) + 8 + 20 + 8 + 32 + 8
        #expect(MassCalculator.mainnet.estimatedSerializedSize(tx) == expected)
    }

    @Test func computeMassComponents() {
        let spk = ScriptPublicKey(script: Data(repeating: 0, count: 34))
        var input = TransactionInput(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0))
        input.sigOpCount = 1
        let tx = Transaction(inputs: [input], outputs: [TransactionOutput(value: 1, scriptPublicKey: spk)])

        let calculator = MassCalculator.mainnet
        let size = calculator.estimatedSerializedSize(tx)
        let expected = size * 1 + (2 + 34) * 10 + 1 * 1000
        #expect(calculator.computeMass(tx) == expected)
        #expect(calculator.transientMass(tx) == size * 4)
    }

    @Test func coinbaseComputeMassIsZero() {
        let tx = Transaction(inputs: [], outputs: [], subnetworkId: .coinbase)
        #expect(MassCalculator.mainnet.computeMass(tx) == 0)
    }

    @Test func transactionMassIsMaxOfComponents() throws {
        let spk = ScriptPublicKey(script: Data(repeating: 0, count: 34))
        var input = TransactionInput(previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0))
        input.sigOpCount = 1
        // Tiny output value → storage mass dominates.
        let tx = Transaction(inputs: [input], outputs: [TransactionOutput(value: 100, scriptPublicKey: spk)])
        let utxos = [UtxoEntry(amount: 10_000, scriptPublicKey: spk)]

        let calculator = MassCalculator.mainnet
        let mass = calculator.transactionMass(tx, utxos: utxos)
        let storage = calculator.storageMass(tx, utxos: utxos)
        #expect(mass == max(calculator.computeMass(tx), storage!))
        #expect(mass! > MassCalculator.maxStandardMass) // dust-heavy tx exceeds standard mass
    }

    @Test func utxoPluralities() {
        // Standard SPKs (≤ 37 script bytes) → 1 unit.
        #expect(MassCalculator.utxoPlurality(scriptLength: 34) == 1)
        #expect(MassCalculator.utxoPlurality(scriptLength: 35) == 1)
        // 63 + 38 = 101 → 2 units.
        #expect(MassCalculator.utxoPlurality(scriptLength: 38) == 2)
        #expect(MassCalculator.utxoPlurality(scriptLength: 34, hasCovenant: true) == 2)
    }
}
