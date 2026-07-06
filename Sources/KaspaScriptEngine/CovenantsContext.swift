import Foundation
import KaspaCore
import KaspaTransaction

/// Pre-computed covenant relations for one transaction, giving the covenant
/// introspection opcodes O(1) access
/// (rusty-kaspa `crypto/txscript/src/covenants.rs`).
public struct CovenantsContext: Sendable {
    struct InputContext {
        /// Output indices that declare this input as their `authorizingInput`.
        var authOutputs: [Int] = []
    }

    struct SharedContext {
        /// All input indices whose UTXO carries this covenant id.
        var inputIndices: [Int] = []
        /// All output indices bound (as continuations) to this covenant id.
        var outputIndices: [Int] = []
    }

    var inputContexts: [Int: InputContext] = [:]
    var sharedContexts: [Hash32: SharedContext] = [:]

    /// Empty context (no covenants involved).
    public init() {}

    /// Builds the context from a populated transaction, validating covenant
    /// bindings: **continuation** outputs (authorizing input's UTXO carries
    /// the same covenant id) populate the introspection contexts; **genesis**
    /// groups are validated by recomputing ``covenantId(genesisOutpoint:authOutputs:)``
    /// but stay invisible to the opcodes.
    public init(tx: Transaction, utxos: [UtxoEntry]) throws {
        guard utxos.count == tx.inputs.count else {
            throw ScriptError.invalidState("utxo count does not match input count")
        }

        for (index, utxo) in utxos.enumerated() {
            if let id = utxo.covenantId {
                sharedContexts[id, default: SharedContext()].inputIndices.append(index)
            }
        }

        // (authorizing input, covenant id) → output indices, in output order.
        var genesisGroups: [Int: [Hash32: [Int]]] = [:]

        for (outputIndex, output) in tx.outputs.enumerated() {
            guard let binding = output.covenant else { continue }
            let authIndex = Int(binding.authorizingInput)
            guard authIndex < tx.inputs.count else {
                throw ScriptError.authInputOutOfBounds(
                    outputIndex: outputIndex, authorizingInput: binding.authorizingInput
                )
            }

            if utxos[authIndex].covenantId == binding.covenantId {
                inputContexts[authIndex, default: InputContext()].authOutputs.append(outputIndex)
                sharedContexts[binding.covenantId]?.outputIndices.append(outputIndex)
            } else {
                genesisGroups[authIndex, default: [:]][binding.covenantId, default: []].append(outputIndex)
            }
        }

        for (authIndex, groups) in genesisGroups {
            for (declaredId, outputIndices) in groups {
                let expected = covenantId(
                    genesisOutpoint: tx.inputs[authIndex].previousOutpoint,
                    authOutputs: outputIndices.map { (UInt32($0), tx.outputs[$0]) }
                )
                guard expected == declaredId else {
                    throw ScriptError.wrongGenesisCovenantId(authorizingInput: authIndex)
                }
            }
        }
    }

    // MARK: Opcode accessors

    func numAuthOutputs(inputIndex: Int) -> Int {
        inputContexts[inputIndex]?.authOutputs.count ?? 0
    }

    func authOutputIndex(inputIndex: Int, k: Int) throws -> Int {
        let authOutputs = inputContexts[inputIndex]?.authOutputs ?? []
        guard k < authOutputs.count else {
            throw ScriptError.invalidAuthCovOutIndex(k: k, inputIndex: inputIndex, count: authOutputs.count)
        }
        return authOutputs[k]
    }

    func numCovenantInputs(_ id: Hash32) -> Int {
        sharedContexts[id]?.inputIndices.count ?? 0
    }

    func covenantInputIndex(_ id: Hash32, k: Int) throws -> Int {
        let indices = sharedContexts[id]?.inputIndices ?? []
        guard k < indices.count else { throw ScriptError.invalidCovInputIndex(k: k) }
        return indices[k]
    }

    func numCovenantOutputs(_ id: Hash32) -> Int {
        sharedContexts[id]?.outputIndices.count ?? 0
    }

    func covenantOutputIndex(_ id: Hash32, k: Int) throws -> Int {
        let indices = sharedContexts[id]?.outputIndices ?? []
        guard k < indices.count else { throw ScriptError.invalidCovOutputIndex(k: k) }
        return indices[k]
    }
}
