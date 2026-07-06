import Foundation

/// Script-execution errors, mirroring rusty-kaspa `TxScriptError`
/// (`crypto/txscript-errors/src/lib.rs`). Case parity matters because the
/// ported reference test corpus asserts on error kinds.
public enum ScriptError: Error, Equatable, Sendable {
    // Final-state errors
    case evalFalse
    case emptyStack
    case cleanStack(depth: Int)
    case verifyError
    case earlyReturn

    // Structural errors
    case noScripts
    case scriptSize(size: Int, max: Int)
    case signatureScriptNotPushOnly
    case malformedPush(expected: Int, actual: Int)
    case opcodeReserved(String)
    case opcodeDisabled(String)
    case invalidOpcode(String)
    case unbalancedConditional
    case invalidState(String)

    // Resource limits
    case stackSizeExceeded(size: Int, max: Int)
    case tooManyOperations(max: Int)
    case elementTooBig(size: Int, max: Int)
    case exceededSigOpLimit(limit: UInt8)
    case exceededScriptUnits(used: UInt64, limit: UInt64)

    // Stack / number errors
    case invalidStackOperation(needed: Int, available: Int)
    case notMinimalData(String)
    case numberTooBig(String)
    case serializationError(String)
    case invalidIndex(Int32)
    case invalidRange(start: Int, end: Int)
    case outOfBoundsSubstring(start: Int, end: Int, length: Int)
    case invalidLengthOfBlockHash(Int)

    // Signature errors
    case invalidSigHashType(UInt8)
    case pubKeyFormat
    case invalidPubkey
    case invalidSignature
    case nullFail
    case invalidPubKeyCount(String)
    case invalidSignatureCount(String)

    // Context errors
    case notATransactionInput
    case invalidSource(String)
    case invalidInputIndex(index: Int, count: Int)
    case invalidOutputIndex(index: Int, count: Int)
    case unsatisfiedLockTime(String)

    // Covenants
    case authInputOutOfBounds(outputIndex: Int, authorizingInput: UInt16)
    case wrongGenesisCovenantId(authorizingInput: Int)
    case invalidAuthCovOutIndex(k: Int, inputIndex: Int, count: Int)
    case invalidCovInputIndex(k: Int)
    case invalidCovOutputIndex(k: Int)

    // Sequencing commitments (0xd4)
    case blockAlreadyPruned(String)
    case blockNotSelected(String)
    case blockIsTooDeep(String)

    /// Features this SDK deliberately delegates to the node
    /// (`OP_ZKPRECOMPILE` proof verification).
    case unsupported(String)
}
