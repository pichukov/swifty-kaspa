import Foundation
import KaspaCore
import KaspaHashing
import KaspaScript
import KaspaTransaction

/// Composable emitters for covenant redeem scripts (KIP-20, covenant mode).
///
/// Each `emit…` appends a self-contained script section with a documented
/// stack contract. Conventions shared by all emitters:
///
/// - After ``emitParentParamsProof()``, the proven params blob sits on the
///   **alt stack**; field emitters peek it non-destructively. End the params
///   region with ``emitDropParams()``.
/// - Witness items (supplied via ``CovenantWitnessBuilder``) are consumed
///   top-of-stack-first, in emitter order.
/// - Every rule emitter is net-zero on the main stack (`…VERIFY` style);
///   ``emitOwnerSignature(_:)`` finishes the script, leaving the CHECKSIG
///   result as the final value.
///
/// This type is deliberately vault-agnostic: rule *semantics* (which rules,
/// what update policy, what "close" means) are the caller's composition,
/// typically in the application layer.
public struct CovenantScriptBuilder {

    /// The underlying script builder accumulating emitted opcodes.
    public private(set) var builder = ScriptBuilder()
    /// The params layout whose fields this script proves and reads.
    public let layout: CovenantParamsLayout

    /// Creates a builder that composes rules against the given params layout.
    ///
    /// - Parameter layout: The fixed-width params layout carried in payloads.
    public init(layout: CovenantParamsLayout) {
        self.layout = layout
    }

    /// Returns the composed redeem script bytes emitted so far.
    public func drain() -> Data { builder.script }

    // MARK: - Raw passthrough (control flow lives with the caller)

    /// Appends a raw opcode.
    @discardableResult
    public mutating func op(_ opcode: UInt8) -> Self { builder.addOp(opcode); return self }

    /// Appends a minimally-encoded signed integer push.
    @discardableResult
    public mutating func number(_ value: Int64) throws -> Self { try builder.addI64(value); return self }

    /// Appends a raw data push.
    @discardableResult
    public mutating func data(_ bytes: Data) throws -> Self { try builder.addData(bytes); return self }

    // MARK: - Parent params proof

    /// Proves that a witness-supplied blob was the payload of the parent
    /// transaction (the transaction that created the UTXO being spent), by
    /// reconstructing the parent's v1 id:
    /// `id = BLAKE3_TransactionV1Id( BLAKE3_PayloadDigest(payload) ‖ restDigest )`.
    ///
    /// Witness (top → bottom): `prevPayload`, `restDigest(32)`.
    /// Effect: main stack net −2; alt stack gains `prevPayload` (proven).
    ///
    /// The payload length is pinned to the layout's exact size and the
    /// header to `magic ‖ version`, so the claim is unambiguous and every
    /// field offset is static.
    public mutating func emitParentParamsProof() throws {
        // [.. restDigest prevPayload]
        builder.addOp(Op.size)
        try builder.addI64(Int64(layout.totalLength))
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.dup)
        builder.addOp(Op.toAltStack)
        // payloadDigest(prevPayload)
        try builder.addData(Data(Blake3Domain.payloadDigest.keyBytes))
        builder.addOp(Op.blake3WithKey)
        // [.. restDigest pdigest] → pdigest ‖ restDigest
        builder.addOp(Op.swap)
        builder.addOp(Op.cat)
        try builder.addData(Data(Blake3Domain.transactionV1Id.keyBytes))
        builder.addOp(Op.blake3WithKey)
        // must equal the id of the outpoint we are spending
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.outpointTxId)
        builder.addOp(Op.equalVerify)
        // pin the header so only this layout's blobs count as params
        try emitLoadRange(0..<CovenantParamsLayout.headerLength)
        try builder.addData(layout.headerBytes)
        builder.addOp(Op.equalVerify)
    }

    /// Pops the proven params off the alt stack. Emit exactly once, after
    /// the last field access.
    public mutating func emitDropParams() {
        builder.addOp(Op.fromAltStack)
        builder.addOp(Op.drop)
    }

    // MARK: - Field access

    /// Pushes the raw bytes of `field` from the proven params.
    /// Effect: main stack +1 (the field bytes).
    public mutating func emitLoadField(_ name: String) throws {
        try emitLoadRange(try layout.field(name).range)
    }

    private mutating func emitLoadRange(_ range: Range<Int>) throws {
        builder.addOp(Op.fromAltStack)
        builder.addOp(Op.dup)
        builder.addOp(Op.toAltStack)
        try builder.addI64(Int64(range.lowerBound))
        try builder.addI64(Int64(range.upperBound))
        builder.addOp(Op.substr)
    }

    // MARK: - Flag gates

    /// Opens a conditional section that executes only when `bit` is set in
    /// the 1-byte `flagsField`. Close with ``emitFlagGateEnd()``.
    public mutating func emitFlagGateBegin(flagsField: String, bit: Int) throws {
        let field = try layout.field(flagsField)
        guard case .byte = field.kind, (0..<8).contains(bit) else {
            throw KaspaError.malformed("flag gate needs a byte field and bit 0–7")
        }
        try emitLoadField(flagsField)
        try builder.addData(Data([UInt8(1 << bit)]))
        builder.addOp(Op.and)
        builder.addOp(Op.`if`)
    }

    /// Closes the conditional section opened by ``emitFlagGateBegin(flagsField:bit:)``.
    public mutating func emitFlagGateEnd() {
        builder.addOp(Op.endIf)
    }

    // MARK: - Rules

    /// Enforces `tx.lockTime ≥ field` (8-byte LE lock-time domain rules of
    /// `OP_CHECKLOCKTIMEVERIFY`; the network additionally refuses the
    /// transaction until that moment). Net-zero.
    public mutating func emitLockTimeAtLeastField(_ name: String) throws {
        guard case .uint64 = try layout.field(name).kind else {
            throw KaspaError.malformed("lock-time rule needs a uint64 field")
        }
        try emitLoadField(name)
        builder.addOp(Op.checkLockTimeVerify) // Kaspa CLTV pops its operand
    }

    /// Enforces `outputs[outputIndex].value ≤ field`. Net-zero.
    public mutating func emitOutputAmountCapField(_ name: String, outputIndex: Int) throws {
        guard case .uint64 = try layout.field(name).kind else {
            throw KaspaError.malformed("amount cap needs a uint64 field")
        }
        try builder.addI64(Int64(outputIndex))
        builder.addOp(Op.txOutputAmount)
        try emitLoadField(name)
        builder.addOp(Op.bin2Num)
        builder.addOp(Op.lessThanOrEqual)
        builder.addOp(Op.verify)
    }

    /// Enforces `BLAKE2b(outputs[outputIndex].spkBytes)` ∈ the hash slots of
    /// `field` (see ``CovenantParamsLayout/hashedSetEntry(_:)``). Empty
    /// (all-zero) slots never match. Net-zero.
    public mutating func emitOutputSpkInHashedSetField(_ name: String, outputIndex: Int) throws {
        guard case .hashSlots(let count) = try layout.field(name).kind, count >= 1 else {
            throw KaspaError.malformed("set membership needs a hashSlots field")
        }
        let field = try layout.field(name)
        try builder.addI64(Int64(outputIndex))
        builder.addOp(Op.txOutputSpk)
        builder.addOp(Op.blake2b)
        // unrolled membership: [h] → [b0 … b_{n-1}] → OR-fold → VERIFY
        for slot in 0..<count {
            let range = (field.offset + 32 * slot)..<(field.offset + 32 * slot + 32)
            if slot < count - 1 {
                builder.addOp(Op.dup)
                try emitLoadRange(range)
                builder.addOp(Op.equal)
                builder.addOp(Op.swap)
            } else {
                try emitLoadRange(range)
                builder.addOp(Op.equal)
            }
        }
        for _ in 0..<(count - 1) {
            builder.addOp(Op.boolOr)
        }
        builder.addOp(Op.verify)
    }

    // MARK: - Continuation

    /// Enforces that this input authorizes exactly one continuation output,
    /// that it sits at `expectedOutputIndex`, and that it re-locks to this
    /// input's own script (same address forward). Net-zero.
    public mutating func emitContinuationAssert(expectedOutputIndex: Int) throws {
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.authOutputCount)
        builder.addOp(Op.true)
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.false) // k = 0
        builder.addOp(Op.authOutputIdx)
        try builder.addI64(Int64(expectedOutputIndex))
        builder.addOp(Op.equalVerify)
        try builder.addI64(Int64(expectedOutputIndex))
        builder.addOp(Op.txOutputSpk)
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.txInputSpk)
        builder.addOp(Op.equalVerify)
    }

    /// Enforces that this input authorizes no continuation output (covenant
    /// dissolution). Net-zero.
    public mutating func emitNoContinuationAssert() {
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.authOutputCount)
        builder.addOp(Op.false)
        builder.addOp(Op.equalVerify)
    }

    // MARK: - Payload rules

    /// Enforces that the *current* transaction's payload equals the proven
    /// parent params — rules carry forward unchanged. Net-zero.
    public mutating func emitPayloadCarriesParamsForward() throws {
        builder.addOp(Op.txPayloadLen)
        try builder.addI64(Int64(layout.totalLength))
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.false)
        try builder.addI64(Int64(layout.totalLength))
        builder.addOp(Op.txPayloadSubstr)
        builder.addOp(Op.fromAltStack)
        builder.addOp(Op.dup)
        builder.addOp(Op.toAltStack)
        builder.addOp(Op.equalVerify)
    }

    /// Enforces that the current transaction's payload is a well-formed
    /// blob of this layout (exact length + header) — without requiring it
    /// to equal the parent params. The rule-update path. Net-zero.
    public mutating func emitPayloadWellFormed() throws {
        builder.addOp(Op.txPayloadLen)
        try builder.addI64(Int64(layout.totalLength))
        builder.addOp(Op.equalVerify)
        builder.addOp(Op.false)
        try builder.addI64(Int64(CovenantParamsLayout.headerLength))
        builder.addOp(Op.txPayloadSubstr)
        try builder.addData(layout.headerBytes)
        builder.addOp(Op.equalVerify)
    }

    // MARK: - Cross-input delegation

    /// For non-head inputs of a multi-UTXO spend: requires that input 0 is
    /// locked by this same script (so input 0's execution enforces the
    /// rules for the whole transaction) and that this is not input 0.
    /// Net-zero.
    public mutating func emitDeferToInputZero() {
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.notIf)
        builder.addOp(Op.`return`) // input 0 must take the full path instead
        builder.addOp(Op.endIf)
        builder.addOp(Op.false)
        builder.addOp(Op.txInputSpk)
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.txInputSpk)
        builder.addOp(Op.equalVerify)
    }

    /// Pushes 1 if this is input 0, else 0 — for callers branching between
    /// the full rule path and ``emitDeferToInputZero()``.
    public mutating func emitIsInputZero() {
        builder.addOp(Op.txInputIndex)
        builder.addOp(Op.false)
        builder.addOp(Op.equal)
    }

    // MARK: - Owner signature

    /// Terminal check: consumes the deepest witness item (the signature)
    /// against `xOnlyKey`. Emit last.
    public mutating func emitOwnerSignature(_ xOnlyKey: Data) throws {
        guard xOnlyKey.count == 32 else {
            throw KaspaError.malformed("owner key must be a 32-byte x-only public key")
        }
        try builder.addData(xOnlyKey)
        builder.addOp(Op.checkSig)
    }
}
