import CryptoKit
import Foundation
import KaspaCore
import KaspaCrypto
import KaspaHashing
import KaspaScript
import KaspaTransaction

// Opcode execution (rusty-kaspa `crypto/txscript/src/opcodes/mod.rs`).
// Multi-item pops mirror rusty `pop_items`/`pop_raw`: results are ordered
// bottom→top (the first array element is the deepest operand).
extension ScriptEngine {
    // swiftlint:disable:next cyclomatic_complexity function_body_length
    func dispatch(_ opcode: ParsedOpcode) throws {
        let code = opcode.code

        // Literal pushes are unmetered — their cost is paid in script size.
        switch code {
        case Op.false, 0x01...0x4b, Op.pushData1, Op.pushData2, Op.pushData4:
            try dstack.pushUnmetered(opcode.data)
            return
        case Op.oneNegate:
            try dstack.pushNumberUnmetered(-1)
            return
        case Op.true...Op.sixteen:
            try dstack.pushNumberUnmetered(Int64(code - Op.true + 1))
            return
        case Op.reserved, Op.ver, Op.reserved1, Op.reserved2:
            throw ScriptError.opcodeReserved(Self.opcodeDescription(code))
        default:
            break
        }

        switch code {
        // MARK: Flow control
        case Op.nop:
            return
        case Op.if:
            condStack.append(try popIfCondition(negated: false))
        case Op.notIf:
            condStack.append(try popIfCondition(negated: true))
        case Op.else:
            guard let last = condStack.last else {
                throw ScriptError.invalidState("condition stack empty")
            }
            condStack[condStack.count - 1] = last.negated
        case Op.endIf:
            guard condStack.popLast() != nil else {
                throw ScriptError.invalidState("condition stack empty")
            }
        case Op.verify:
            guard try dstack.popBool() else { throw ScriptError.verifyError }
        case Op.return:
            throw ScriptError.earlyReturn

        // MARK: Stack
        case Op.toAltStack:
            try astack.pushUnmetered(dstack.popRaw(1)[0])
        case Op.fromAltStack:
            try dstack.pushUnmetered(astack.popRaw(1)[0])
        case Op.drop2:
            try dstack.dropItems(2)
        case Op.dup2:
            try dstack.dupItems(2)
        case Op.dup3:
            try dstack.dupItems(3)
        case Op.over2:
            try dstack.overItems(2)
        case Op.rot2:
            try dstack.rotItems(2)
        case Op.swap2:
            try dstack.swapItems(2)
        case Op.ifDup:
            let top = try dstack.peek()
            if ScriptNumber.toBool(top) {
                try dstack.push(top)
            }
        case Op.depth:
            try dstack.pushNumber(Int64(dstack.count))
        case Op.drop:
            try dstack.dropItems(1)
        case Op.dup:
            try dstack.dupItems(1)
        case Op.nip:
            try dstack.removeSecondFromTop()
        case Op.over:
            try dstack.overItems(1)
        case Op.pick:
            let location = try dstack.popInt32()
            guard location >= 0, Int(location) < dstack.count else {
                throw ScriptError.invalidState("pick at an invalid location")
            }
            try dstack.pick(Int(location))
        case Op.roll:
            let location = try dstack.popInt32()
            guard location >= 0, Int(location) < dstack.count else {
                throw ScriptError.invalidState("roll at an invalid location")
            }
            try dstack.roll(Int(location))
        case Op.rot:
            try dstack.rotItems(1)
        case Op.swap:
            try dstack.swapItems(1)
        case Op.tuck:
            guard dstack.count >= 2 else {
                throw ScriptError.invalidStackOperation(needed: 2, available: dstack.count)
            }
            try dstack.insert(at: dstack.count - 2, dstack.peek())

        // MARK: Splice & bitwise (covenant mode; disabled pre-Toccata
        // upstream in `isDisabled`)
        case Op.cat:
            let second = try dstack.pop()
            let first = try dstack.pop()
            try dstack.push(first + second)
        case Op.substr:
            let bounds = try dstack.popInt32s(2)
            let data = try dstack.pop()
            try dstack.push(try substring(data, start: bounds[0], end: bounds[1]))
        case Op.size:
            try dstack.pushNumber(Int64(try dstack.peek().count))
        case Op.invert:
            try dstack.push(try dstack.pop().map { ~$0 })
        case Op.and, Op.or, Op.xor:
            let second = try dstack.pop()
            let first = try dstack.pop()
            guard first.count == second.count else {
                let name = code == Op.and ? "AND" : code == Op.or ? "OR" : "XOR"
                throw ScriptError.invalidState("\(name) operands must be of equal length")
            }
            let combined = zip(first, second).map { a, b in
                switch code {
                case Op.and: a & b
                case Op.or: a | b
                default: a ^ b
                }
            }
            try dstack.push(combined)
        case Op.equal:
            let pair = try dstack.popRaw(2)
            try dstack.push(pair[0] == pair[1] ? [1] : [])
        case Op.equalVerify:
            let pair = try dstack.popRaw(2)
            guard pair[0] == pair[1] else { throw ScriptError.verifyError }

        // MARK: Arithmetic (checked i64)
        case Op.add1:
            try unaryArithmetic { try checked($0.addingReportingOverflow(1)) }
        case Op.sub1:
            try unaryArithmetic { try checked($0.subtractingReportingOverflow(1)) }
        case Op.negate:
            try unaryArithmetic { value in
                guard value != .min else { throw ScriptError.numberTooBig("negation overflows i64") }
                return -value
            }
        case Op.abs:
            try unaryArithmetic { value in
                guard value != .min else { throw ScriptError.numberTooBig("abs overflows i64") }
                return abs(value)
            }
        case Op.not:
            try unaryArithmetic { $0 == 0 ? 1 : 0 }
        case Op.notEqual0:
            try unaryArithmetic { $0 != 0 ? 1 : 0 }
        case Op.add:
            try binaryArithmetic { try checked($0.addingReportingOverflow($1)) }
        case Op.sub:
            try binaryArithmetic { try checked($0.subtractingReportingOverflow($1)) }
        case Op.mul:
            try binaryArithmetic { try checked($0.multipliedReportingOverflow(by: $1)) }
        case Op.div:
            try binaryArithmetic { a, b in
                guard b != 0, !(a == .min && b == -1) else {
                    throw ScriptError.invalidState("division failed: \(a) / \(b)")
                }
                return a / b
            }
        case Op.mod:
            try binaryArithmetic { a, b in
                guard b != 0, !(a == .min && b == -1) else {
                    throw ScriptError.invalidState("modulo failed: \(a) % \(b)")
                }
                return a % b
            }
        case Op.boolAnd:
            try binaryArithmetic { ($0 != 0 && $1 != 0) ? 1 : 0 }
        case Op.boolOr:
            try binaryArithmetic { ($0 != 0 || $1 != 0) ? 1 : 0 }
        case Op.numEqual:
            try binaryArithmetic { $0 == $1 ? 1 : 0 }
        case Op.numEqualVerify:
            let operands = try dstack.popNumbers(2)
            guard operands[0] == operands[1] else { throw ScriptError.verifyError }
        case Op.numNotEqual:
            try binaryArithmetic { $0 != $1 ? 1 : 0 }
        case Op.lessThan:
            try binaryArithmetic { $0 < $1 ? 1 : 0 }
        case Op.greaterThan:
            try binaryArithmetic { $0 > $1 ? 1 : 0 }
        case Op.lessThanOrEqual:
            try binaryArithmetic { $0 <= $1 ? 1 : 0 }
        case Op.greaterThanOrEqual:
            try binaryArithmetic { $0 >= $1 ? 1 : 0 }
        case Op.min:
            try binaryArithmetic { Swift.min($0, $1) }
        case Op.max:
            try binaryArithmetic { Swift.max($0, $1) }
        case Op.within:
            let operands = try dstack.popNumbers(3)
            try dstack.pushBool(operands[1] <= operands[0] && operands[0] < operands[2])

        // MARK: Crypto
        case Op.zkPrecompile:
            guard flags.covenantsEnabled else {
                throw ScriptError.invalidOpcode(Self.opcodeDescription(code))
            }
            // Proof verification is delegated to the node by design
            // (SDK scope: build/recognize ZK scripts only).
            throw ScriptError.unsupported("OP_ZKPRECOMPILE verification is not performed locally")
        case Op.blake2bWithKey:
            try requireCovenants(code)
            let operands = try dstack.popRaw(2)
            let (data, key) = (operands[0], operands[1])
            guard key.count <= Blake2b.maxKeyLength else {
                throw ScriptError.elementTooBig(size: key.count, max: Blake2b.maxKeyLength)
            }
            try meter.consumeScriptUnits(HashOpcodePricing.blake2b.scriptUnits(forDataLength: data.count))
            try dstack.push(Array(Blake2b.hash(data, key: key, digestLength: 32)))
        case Op.sha256:
            let data = try dstack.popRaw(1)[0]
            try meter.consumeScriptUnits(HashOpcodePricing.sha256.scriptUnits(forDataLength: data.count))
            try dstack.push(Array(SHA256.hash(data: Data(data))))
        case Op.blake2b:
            let data = try dstack.popRaw(1)[0]
            try meter.consumeScriptUnits(HashOpcodePricing.blake2b.scriptUnits(forDataLength: data.count))
            try dstack.push(Array(Blake2b.hash256(data)))
        case Op.blake3:
            try requireCovenants(code)
            let data = try dstack.popRaw(1)[0]
            try meter.consumeScriptUnits(HashOpcodePricing.blake3.scriptUnits(forDataLength: data.count))
            try dstack.push(Array(Blake3.hash(data)))
        case Op.blake3WithKey:
            try requireCovenants(code)
            let operands = try dstack.popRaw(2)
            let (data, key) = (operands[0], operands[1])
            guard key.count == Blake3.keyLength else {
                throw ScriptError.malformedPush(expected: Blake3.keyLength, actual: key.count)
            }
            try meter.consumeScriptUnits(HashOpcodePricing.blake3.scriptUnits(forDataLength: data.count))
            try dstack.push(Array(Blake3.hash(data, key: key)))

        case Op.checkSig:
            try dstack.pushBool(try checkSigOperation(ecdsa: false))
        case Op.checkSigECDSA:
            try dstack.pushBool(try checkSigOperation(ecdsa: true))
        case Op.checkSigVerify:
            guard try checkSigOperation(ecdsa: false) else { throw ScriptError.verifyError }
        case Op.checkMultiSig:
            try dstack.pushBool(try checkMultisigOperation(ecdsa: false))
        case Op.checkMultiSigECDSA:
            try dstack.pushBool(try checkMultisigOperation(ecdsa: true))
        case Op.checkMultiSigVerify:
            guard try checkMultisigOperation(ecdsa: false) else { throw ScriptError.verifyError }
        case Op.checkSigFromStack:
            try requireCovenants(code)
            try dstack.pushBool(try checkSigFromStackOperation(ecdsa: false))
        case Op.checkSigFromStackECDSA:
            try requireCovenants(code)
            try dstack.pushBool(try checkSigFromStackOperation(ecdsa: true))

        // MARK: Lock times
        case Op.checkLockTimeVerify:
            try checkLockTimeVerify()
        case Op.checkSequenceVerify:
            try checkSequenceVerify()

        // MARK: Introspection & covenants
        case Op.txVersion...Op.outputAuthorizingInput:
            try dispatchIntrospection(code)

        default:
            throw ScriptError.invalidOpcode(Self.opcodeDescription(code))
        }
    }

    // MARK: - Helpers

    private func checked(_ result: (partialValue: Int64, overflow: Bool)) throws -> Int64 {
        guard result.overflow == false else {
            throw ScriptError.numberTooBig("arithmetic overflows i64")
        }
        return result.partialValue
    }

    private func unaryArithmetic(_ operation: (Int64) throws -> Int64) throws {
        let value = try dstack.popNumber()
        try dstack.pushNumber(try operation(value))
    }

    private func binaryArithmetic(_ operation: (Int64, Int64) throws -> Int64) throws {
        let operands = try dstack.popNumbers(2)
        try dstack.pushNumber(try operation(operands[0], operands[1]))
    }

    private func requireCovenants(_ code: UInt8) throws {
        guard flags.covenantsEnabled else {
            throw ScriptError.invalidOpcode(Self.opcodeDescription(code))
        }
    }

    private func popIfCondition(negated: Bool) throws -> OpCond {
        guard isExecuting else { return .skip }
        let condition: Bool
        if flags.covenantsEnabled {
            condition = try dstack.popBool()
        } else {
            // Pre-Toccata MINIMALIF: only [] (false) and [1] (true) allowed.
            let raw = try dstack.pop()
            switch (raw.count, raw.first) {
            case (0, _): condition = false
            case (1, 1): condition = true
            default: throw ScriptError.invalidState("expected boolean")
            }
        }
        return (condition != negated) ? .true : .false
    }

    func substring(_ data: [UInt8], start: Int32, end: Int32) throws -> [UInt8] {
        let bounds = try indexes([start, end])
        return try substring(data, start: bounds[0], end: bounds[1])
    }

    func substring(_ data: [UInt8], start: Int, end: Int) throws -> [UInt8] {
        guard end >= start else { throw ScriptError.invalidRange(start: start, end: end) }
        guard end - start <= Self.maxScriptElementSizePostToccata else {
            throw ScriptError.elementTooBig(size: end - start, max: Self.maxScriptElementSizePostToccata)
        }
        guard end <= data.count else {
            throw ScriptError.outOfBoundsSubstring(start: start, end: end, length: data.count)
        }
        return Array(data[start..<end])
    }

    /// `i32_to_usize`: negative indexes are invalid.
    func indexes(_ values: [Int32]) throws -> [Int] {
        try values.map {
            guard $0 >= 0 else { throw ScriptError.invalidIndex($0) }
            return Int($0)
        }
    }

    // MARK: - Signatures

    /// Pops `[signature ‖ hashType]` and the public key; empty signatures
    /// push false without erroring (standard multisig soft-fail probing).
    private func checkSigOperation(ecdsa: Bool) throws -> Bool {
        let operands = try dstack.popRaw(2)
        var signature = operands[0]
        let key = operands[1]

        guard let typeByte = signature.popLast() else { return false }
        let hashType = SigHashType(rawValue: typeByte)
        guard hashType.isStandard else { throw ScriptError.invalidSigHashType(typeByte) }

        if ecdsa {
            return try checkEcdsaSignature(hashType: hashType, key: key, signature: signature)
        }
        return try checkSchnorrSignature(hashType: hashType, key: key, signature: signature)
    }

    private func sighashDigest(hashType: SigHashType, ecdsa: Bool) throws -> Hash32 {
        guard case let .txInput(tx, inputIndex, utxos, _) = source else {
            throw ScriptError.notATransactionInput
        }
        do {
            return ecdsa
                ? try Sighash.ecdsaSignatureHash(
                    tx: tx, inputIndex: inputIndex, hashType: hashType, utxos: utxos, cache: &sighashCache
                )
                : try Sighash.schnorrSignatureHash(
                    tx: tx, inputIndex: inputIndex, hashType: hashType, utxos: utxos, cache: &sighashCache
                )
        } catch {
            throw ScriptError.invalidState("sighash computation failed: \(error)")
        }
    }

    func checkSchnorrSignature(hashType: SigHashType, key: [UInt8], signature: [UInt8]) throws -> Bool {
        let digest = try sighashDigest(hashType: hashType, ecdsa: false)
        return try verifySchnorr(key: key, signature: signature, digest: digest)
    }

    func checkEcdsaSignature(hashType: SigHashType, key: [UInt8], signature: [UInt8]) throws -> Bool {
        let digest = try sighashDigest(hashType: hashType, ecdsa: true)
        return try verifyEcdsa(key: key, signature: signature, digest: digest)
    }

    private func verifySchnorr(key: [UInt8], signature: [UInt8], digest: Hash32) throws -> Bool {
        try meter.consumeSigOpCost(1)
        // rusty `XOnlyPublicKey::from_slice`: the key must be 32 bytes AND a
        // valid x-coordinate (validated here via a compressed-point parse).
        guard key.count == 32, (try? Secp256k1PublicKey(compressed: Data([0x02]) + Data(key))) != nil else {
            throw ScriptError.invalidPubkey
        }
        guard signature.count == 64 else { throw ScriptError.invalidSignature }
        return Secp256k1PublicKey.schnorrVerify(
            signature: Data(signature), digest: digest, xOnlyKey: Data(key)
        )
    }

    private func verifyEcdsa(key: [UInt8], signature: [UInt8], digest: Hash32) throws -> Bool {
        try meter.consumeSigOpCost(1)
        guard key.count == 33 else { throw ScriptError.pubKeyFormat }
        guard let publicKey = try? Secp256k1PublicKey(compressed: Data(key)) else {
            throw ScriptError.invalidPubkey
        }
        guard signature.count == 64 else { throw ScriptError.invalidSignature }
        return publicKey.ecdsaVerify(signature: Data(signature), digest: digest)
    }

    /// `[signature, messageHash, publicKey]` from the stack; the caller
    /// supplies the 32-byte message hash directly (no tx sighash).
    private func checkSigFromStackOperation(ecdsa: Bool) throws -> Bool {
        let operands = try dstack.popRaw(3)
        let (signature, messageHash, key) = (operands[0], operands[1], operands[2])
        guard messageHash.count == Hash32.byteCount else {
            throw ScriptError.invalidState("message hash must be 32 bytes")
        }
        let digest = Hash32(unchecked: Data(messageHash))
        return ecdsa
            ? try verifyEcdsa(key: key, signature: signature, digest: digest)
            : try verifySchnorr(key: key, signature: signature, digest: digest)
    }

    /// `… sig₁…sigₘ m key₁…keyₙ n CHECKMULTISIG`
    /// (rusty `op_check_multisig_schnorr_or_ecdsa`).
    private func checkMultisigOperation(ecdsa: Bool) throws -> Bool {
        let numKeys = try dstack.popInt32()
        guard numKeys >= 0 else {
            throw ScriptError.invalidPubKeyCount("number of pubkeys \(numKeys) is negative")
        }
        guard numKeys <= Self.maxPubKeysPerMultisig else {
            throw ScriptError.invalidPubKeyCount("too many pubkeys \(numKeys) > \(Self.maxPubKeysPerMultisig)")
        }

        // Key checks count toward the per-script op limit.
        numOps += Int(numKeys)
        let maxOps = Self.maxOpsPerScript(covenantsEnabled: flags.covenantsEnabled)
        guard numOps <= maxOps else { throw ScriptError.tooManyOperations(max: maxOps) }

        let publicKeys = try dstack.popRaw(Int(numKeys))

        let numSigs = try dstack.popInt32()
        guard numSigs >= 0 else {
            throw ScriptError.invalidSignatureCount("number of signatures \(numSigs) is negative")
        }
        guard numSigs <= numKeys else {
            throw ScriptError.invalidSignatureCount("more signatures than pubkeys \(numSigs) > \(numKeys)")
        }
        let signatures = try dstack.popRaw(Int(numSigs))

        var failed = false
        var keyCursor = 0
        outer: for (sigIndex, rawSignature) in signatures.enumerated() {
            if rawSignature.isEmpty {
                failed = true
                break
            }
            var signature = rawSignature
            let typeByte = signature.removeLast()
            let hashType = SigHashType(rawValue: typeByte)
            guard hashType.isStandard else { throw ScriptError.invalidSigHashType(typeByte) }

            // Each check consumes a key; fail early once keys run short.
            while true {
                if publicKeys.count - keyCursor < signatures.count - sigIndex {
                    failed = true
                    break outer
                }
                let key = publicKeys[keyCursor]
                keyCursor += 1

                let valid = ecdsa
                    ? try checkEcdsaSignature(hashType: hashType, key: key, signature: signature)
                    : try checkSchnorrSignature(hashType: hashType, key: key, signature: signature)
                if valid { break }
            }
        }

        if failed && signatures.contains(where: { $0.isEmpty == false }) {
            throw ScriptError.nullFail
        }
        return !failed
    }

    // MARK: - Lock times

    /// Reads up to 8 stack bytes as a raw little-endian u64 (bitfield
    /// semantics — minimal-number rules deliberately do not apply).
    private func popLockTimeOperand() throws -> UInt64 {
        var bytes = try dstack.popRaw(1)[0]
        guard bytes.count <= 8 else {
            throw ScriptError.numberTooBig(
                "lockTime value represented as \(bytes.hexDescription) is longer than 8 bytes"
            )
        }
        bytes.append(contentsOf: repeatElement(0, count: 8 - bytes.count))
        return bytes.enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << (8 * $1.offset) }
    }

    private func checkLockTimeVerify() throws {
        guard case let .txInput(tx, inputIndex, _, _) = source else {
            throw ScriptError.invalidSource("LockTimeVerify only applies to transaction inputs")
        }
        let stackLockTime = try popLockTimeOperand()

        // Below the threshold lock times are DAA scores, above it UNIX
        // millisecond timestamps — the two domains must not be compared.
        let threshold = TxConstants.lockTimeThreshold
        let sameDomain = (tx.lockTime < threshold) == (stackLockTime < threshold)
        guard sameDomain else {
            throw ScriptError.unsatisfiedLockTime(
                "mismatched locktime types -- tx locktime \(tx.lockTime), stack locktime \(stackLockTime)"
            )
        }
        guard stackLockTime <= tx.lockTime else {
            throw ScriptError.unsatisfiedLockTime(
                "locktime requirement not satisfied -- locktime is greater than the transaction locktime: \(stackLockTime) > \(tx.lockTime)"
            )
        }
        // A finalized input (max sequence) would bypass lock-time semantics.
        guard tx.inputs[inputIndex].sequence != TxConstants.sequenceFinal else {
            throw ScriptError.unsatisfiedLockTime("transaction input is finalized")
        }
    }

    private func checkSequenceVerify() throws {
        guard case let .txInput(tx, inputIndex, _, _) = source else {
            throw ScriptError.invalidSource("LockTimeVerify only applies to transaction inputs")
        }
        let stackSequence = try popLockTimeOperand()

        // Disabled-flag on the operand → NOP (soft-fork extensibility).
        if stackSequence & Self.sequenceLockTimeDisabled != 0 {
            return
        }
        let inputSequence = tx.inputs[inputIndex].sequence
        guard inputSequence & Self.sequenceLockTimeDisabled == 0 else {
            throw ScriptError.unsatisfiedLockTime(
                "transaction sequence has sequence locktime disabled bit set: \(inputSequence)"
            )
        }
        let masked = stackSequence & Self.sequenceLockTimeMask
        let inputMasked = inputSequence & Self.sequenceLockTimeMask
        guard masked <= inputMasked else {
            throw ScriptError.unsatisfiedLockTime(
                "locktime requirement not satisfied -- locktime is greater than the transaction locktime: \(masked) > \(inputMasked)"
            )
        }
    }
}
