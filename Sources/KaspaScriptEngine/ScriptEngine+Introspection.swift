import Foundation
import KaspaCore
import KaspaScript
import KaspaTransaction

// Transaction-introspection and covenant opcodes (0xb2–0xd6)
// (rusty-kaspa `crypto/txscript/src/opcodes/mod.rs`, KIP-10/17/20/21).
//
// Gating is per-opcode: the KIP-10 subset (input/output counts, amounts,
// SPKs, input index) predates Toccata and works without covenant mode; the
// rest fail with the exact pre-Toccata error kind (reserved vs invalid) the
// reference implementation produces.
extension ScriptEngine {
    /// SPK introspection byte form: version big-endian u16 ‖ script
    /// (rusty `SpkEncoding::to_bytes`).
    static func spkBytes(_ spk: ScriptPublicKey) -> [UInt8] {
        [UInt8(spk.version >> 8), UInt8(truncatingIfNeeded: spk.version)] + Array(spk.script)
    }

    private func requireCovenantsReserved(_ code: UInt8) throws {
        guard flags.covenantsEnabled else {
            throw ScriptError.opcodeReserved(Self.opcodeDescription(code))
        }
    }

    private func requireCovenantsInvalid(_ code: UInt8) throws {
        guard flags.covenantsEnabled else {
            throw ScriptError.invalidOpcode(Self.opcodeDescription(code))
        }
    }

    private func input(_ tx: Transaction, at index: Int) throws -> TransactionInput {
        guard tx.inputs.indices.contains(index) else {
            throw ScriptError.invalidInputIndex(index: index, count: tx.inputs.count)
        }
        return tx.inputs[index]
    }

    private func utxo(_ utxos: [UtxoEntry], at index: Int, inputCount: Int) throws -> UtxoEntry {
        guard utxos.indices.contains(index) else {
            throw ScriptError.invalidInputIndex(index: index, count: inputCount)
        }
        return utxos[index]
    }

    private func output(_ tx: Transaction, at index: Int) throws -> TransactionOutput {
        guard tx.outputs.indices.contains(index) else {
            throw ScriptError.invalidOutputIndex(index: index, count: tx.outputs.count)
        }
        return tx.outputs[index]
    }

    private func popIndex() throws -> Int {
        try indexes([dstack.popInt32()])[0]
    }

    // swiftlint:disable:next cyclomatic_complexity function_body_length
    func dispatchIntrospection(_ code: UInt8) throws {
        // OpChainblockSeqCommit is gated on accessor presence, not source.
        if code == Op.chainblockSeqCommit {
            guard let accessor = seqCommitAccessor else {
                throw ScriptError.invalidOpcode(Self.opcodeDescription(code))
            }
            let block = try dstack.popHash()
            switch accessor.isChainAncestorFromPov(block) {
            case nil: throw ScriptError.blockAlreadyPruned(block.hexString)
            case false: throw ScriptError.blockNotSelected(block.hexString)
            case true: break
            }
            guard let commitment = accessor.seqCommitmentWithinDepth(block) else {
                throw ScriptError.blockIsTooDeep(block.hexString)
            }
            try dstack.push(Array(commitment.bytes))
            return
        }

        // Gate before popping operands, matching rusty's evaluation order.
        switch code {
        case Op.txVersion, Op.txLockTime, Op.txSubnetId, Op.txGas, Op.txPayloadSubstr,
             Op.outpointTxId, Op.outpointIndex, Op.txInputScriptSigSubstr, Op.txInputSeq,
             Op.txInputIsCoinbase:
            try requireCovenantsReserved(code)
        case Op.txInputCount, Op.txOutputCount, Op.txInputIndex, Op.txInputAmount,
             Op.txInputSpk, Op.txOutputAmount, Op.txOutputSpk:
            break // KIP-10: available pre-Toccata
        default:
            try requireCovenantsInvalid(code)
        }

        let (tx, inputIndex, utxos) = try txContext()

        switch code {
        case Op.txVersion:
            try dstack.pushNumber(Int64(tx.version))
        case Op.txInputCount:
            try dstack.pushNumber(Int64(tx.inputs.count))
        case Op.txOutputCount:
            try dstack.pushNumber(Int64(tx.outputs.count))
        case Op.txLockTime:
            try dstack.pushNumber(try lossless(tx.lockTime))
        case Op.txSubnetId:
            try dstack.push(Array(tx.subnetworkId.bytes))
        case Op.txGas:
            try dstack.pushNumber(try lossless(tx.gas))
        case Op.txPayloadSubstr:
            let bounds = try dstack.popInt32s(2)
            try dstack.push(try substring(Array(tx.payload), start: bounds[0], end: bounds[1]))
        case Op.txInputIndex:
            try dstack.pushNumber(Int64(inputIndex))
        case Op.outpointTxId:
            let input = try input(tx, at: try popIndex())
            try dstack.push(Array(input.previousOutpoint.transactionId.bytes))
        case Op.outpointIndex:
            let input = try input(tx, at: try popIndex())
            try dstack.pushNumber(Int64(input.previousOutpoint.index))
        case Op.txInputScriptSigSubstr:
            let operands = try indexes(try dstack.popInt32s(3))
            let input = try input(tx, at: operands[0])
            try dstack.push(try substring(Array(input.signatureScript), start: operands[1], end: operands[2]))
        case Op.txInputSeq:
            // Sequence is a bitfield: pushed as raw 8-byte LE, not a number.
            let input = try input(tx, at: try popIndex())
            try dstack.push(withUnsafeBytes(of: input.sequence.littleEndian, Array.init))
        case Op.txInputAmount:
            let entry = try utxo(utxos, at: try popIndex(), inputCount: tx.inputs.count)
            try dstack.pushNumber(try lossless(entry.amount))
        case Op.txInputSpk:
            let entry = try utxo(utxos, at: try popIndex(), inputCount: tx.inputs.count)
            try dstack.push(Self.spkBytes(entry.scriptPublicKey))
        case Op.txInputDaaScore:
            let entry = try utxo(utxos, at: try popIndex(), inputCount: tx.inputs.count)
            try dstack.pushNumber(try lossless(entry.blockDaaScore))
        case Op.txInputIsCoinbase:
            let entry = try utxo(utxos, at: try popIndex(), inputCount: tx.inputs.count)
            try dstack.pushNumber(entry.isCoinbase ? 1 : 0)
        case Op.txOutputAmount:
            let output = try output(tx, at: try popIndex())
            try dstack.pushNumber(try lossless(output.value))
        case Op.txOutputSpk:
            let output = try output(tx, at: try popIndex())
            try dstack.push(Self.spkBytes(output.scriptPublicKey))
        case Op.txPayloadLen:
            try dstack.pushNumber(Int64(tx.payload.count))
        case Op.txInputSpkLen:
            let entry = try utxo(utxos, at: try popIndex(), inputCount: tx.inputs.count)
            try dstack.pushNumber(Int64(Self.spkBytes(entry.scriptPublicKey).count))
        case Op.txInputSpkSubstr:
            let operands = try indexes(try dstack.popInt32s(3))
            let entry = try utxo(utxos, at: operands[0], inputCount: tx.inputs.count)
            try dstack.push(try substring(Self.spkBytes(entry.scriptPublicKey), start: operands[1], end: operands[2]))
        case Op.txOutputSpkLen:
            let output = try output(tx, at: try popIndex())
            try dstack.pushNumber(Int64(Self.spkBytes(output.scriptPublicKey).count))
        case Op.txOutputSpkSubstr:
            let operands = try indexes(try dstack.popInt32s(3))
            let output = try output(tx, at: operands[0])
            try dstack.push(try substring(Self.spkBytes(output.scriptPublicKey), start: operands[1], end: operands[2]))
        case Op.txInputScriptSigLen:
            let input = try input(tx, at: try popIndex())
            try dstack.pushNumber(Int64(input.signatureScript.count))

        // MARK: Covenants (KIP-20)
        case Op.authOutputCount:
            let index = try popIndex()
            _ = try input(tx, at: index)
            try dstack.pushNumber(Int64(covenantsContext.numAuthOutputs(inputIndex: index)))
        case Op.authOutputIdx:
            let operands = try indexes(try dstack.popInt32s(2))
            _ = try input(tx, at: operands[0])
            try dstack.pushNumber(Int64(try covenantsContext.authOutputIndex(inputIndex: operands[0], k: operands[1])))
        case Op.num2Bin:
            let size = try popIndex()
            guard size <= 8 else {
                throw ScriptError.notMinimalData("NUM2BIN target size \(size) exceeds 8 bytes")
            }
            let value = try dstack.popNumber()
            try dstack.push(try ScriptNumber.serialize(value, fixedSize: size))
        case Op.bin2Num:
            try dstack.pushNumber(try dstack.popNumber())
        case Op.inputCovenantId:
            let entry = try utxo(utxos, at: try popIndex(), inputCount: tx.inputs.count)
            try dstack.push(Array((entry.covenantId ?? .zero).bytes))
        case Op.covInputCount:
            let id = try dstack.popHash()
            try dstack.pushNumber(Int64(covenantsContext.numCovenantInputs(id)))
        case Op.covInputIdx:
            let k = try popIndex()
            let id = try dstack.popHash()
            try dstack.pushNumber(Int64(try covenantsContext.covenantInputIndex(id, k: k)))
        case Op.covOutputCount:
            let id = try dstack.popHash()
            try dstack.pushNumber(Int64(covenantsContext.numCovenantOutputs(id)))
        case Op.covOutputIdx:
            let k = try popIndex()
            let id = try dstack.popHash()
            try dstack.pushNumber(Int64(try covenantsContext.covenantOutputIndex(id, k: k)))
        case Op.outputCovenantId:
            let output = try output(tx, at: try popIndex())
            try dstack.push(Array((output.covenant?.covenantId ?? .zero).bytes))
        case Op.outputAuthorizingInput:
            let output = try output(tx, at: try popIndex())
            try dstack.pushNumber(output.covenant.map { Int64($0.authorizingInput) } ?? -1)

        default:
            throw ScriptError.invalidOpcode(Self.opcodeDescription(code))
        }
    }

    private func lossless(_ value: UInt64) throws -> Int64 {
        guard let converted = Int64(exactly: value) else {
            throw ScriptError.numberTooBig("value \(value) does not fit in i64")
        }
        return converted
    }
}
