import Foundation
import KaspaCore

/// Canonical script builder
/// (rusty-kaspa `crypto/txscript/src/script_builder.rs`).
///
/// Data pushes use the smallest possible encoding: single-byte small
/// integers become `Op0`/`Op1`…`Op16`/`Op1Negate`; other data uses
/// `OpData1..75` or `OpPushData1/2/4` by length.
public struct ScriptBuilder: Sendable {
    /// The script bytes accumulated so far.
    public private(set) var script = Data()

    /// Max data push size (rusty-kaspa `MAX_SCRIPT_ELEMENT_SIZE`).
    public static let maxScriptElementSize = 520

    /// Creates an empty builder.
    public init() {}

    /// Appends a single raw opcode byte.
    @discardableResult
    public mutating func addOp(_ opcode: UInt8) -> ScriptBuilder {
        script.append(opcode)
        return self
    }

    /// Appends a sequence of raw opcode bytes.
    @discardableResult
    public mutating func addOps(_ opcodes: [UInt8]) -> ScriptBuilder {
        script.append(contentsOf: opcodes)
        return self
    }

    /// Canonical data push (rusty-kaspa `add_data` / `add_raw_data`).
    @discardableResult
    public mutating func addData(_ data: Data) throws -> ScriptBuilder {
        guard data.count <= Self.maxScriptElementSize else {
            throw KaspaError.malformed("script data push exceeds \(Self.maxScriptElementSize) bytes")
        }

        // Small-integer canonicalization.
        if data.isEmpty {
            script.append(Op.false)
            return self
        }
        if data.count == 1 {
            let byte = data[data.startIndex]
            if byte == 0x81 { // OP_1_NEGATE_VAL
                script.append(Op.oneNegate)
                return self
            }
            if (1...16).contains(byte) { // OP_SMALL_INT range
                script.append(Op.true + byte - 1)
                return self
            }
            if byte == 0 {
                script.append(Op.false)
                return self
            }
        }
        appendPush(data)
        return self
    }

    /// Length-prefixed push without small-integer canonicalization
    /// (rusty-kaspa `add_data_with_push_opcode`). Empty data → `Op0`.
    @discardableResult
    public mutating func addDataWithPushOpcode(_ data: Data) throws -> ScriptBuilder {
        guard data.count <= Self.maxScriptElementSize else {
            throw KaspaError.malformed("script data push exceeds \(Self.maxScriptElementSize) bytes")
        }
        if data.isEmpty {
            script.append(Op.false)
        } else {
            appendPush(data)
        }
        return self
    }

    /// Minimal ScriptNum push (rusty-kaspa `add_i64`):
    /// 0 → `Op0`, -1/1...16 → small-int opcodes, else minimal
    /// little-endian sign-magnitude number push.
    @discardableResult
    public mutating func addI64(_ value: Int64) throws -> ScriptBuilder {
        if value == 0 {
            script.append(Op.false)
            return self
        }
        if value == -1 || (1...16).contains(value) {
            script.append(UInt8(Int64(Op.true) - 1 + value))
            return self
        }
        return try addData(Self.scriptNumBytes(value))
    }

    /// 8-byte little-endian push for `OpCheckLockTimeVerify` operands
    /// (rusty-kaspa `add_lock_time`).
    @discardableResult
    public mutating func addLockTime(_ lockTime: UInt64) throws -> ScriptBuilder {
        try addFixedUInt64(lockTime)
    }

    /// 8-byte little-endian push for `OpCheckSequenceVerify` operands
    /// (rusty-kaspa `add_sequence`).
    @discardableResult
    public mutating func addSequence(_ sequence: UInt64) throws -> ScriptBuilder {
        try addFixedUInt64(sequence)
    }

    /// Returns the accumulated script bytes.
    public func drain() -> Data { script }

    // MARK: - Internals

    private mutating func addFixedUInt64(_ value: UInt64) throws -> ScriptBuilder {
        var bytes = Data()
        withUnsafeBytes(of: value.littleEndian) { bytes.append(contentsOf: $0) }
        return try addDataWithPushOpcode(bytes)
    }

    private mutating func appendPush(_ data: Data) {
        switch data.count {
        case 1...75:
            script.append(UInt8(data.count)) // OpData{n}
        case 76...Int(UInt8.max):
            script.append(Op.pushData1)
            script.append(UInt8(data.count))
        case (Int(UInt8.max) + 1)...Int(UInt16.max):
            script.append(Op.pushData2)
            withUnsafeBytes(of: UInt16(data.count).littleEndian) { script.append(contentsOf: $0) }
        default:
            script.append(Op.pushData4)
            withUnsafeBytes(of: UInt32(data.count).littleEndian) { script.append(contentsOf: $0) }
        }
        script.append(data)
    }

    /// Minimal ScriptNum encoding: little-endian magnitude with the sign in
    /// the top bit of the final byte (Bitcoin/Kaspa `serialize_i64`).
    static func scriptNumBytes(_ value: Int64) -> Data {
        if value == 0 { return Data() }
        let negative = value < 0
        var magnitude = value.magnitude
        var bytes = Data()
        while magnitude > 0 {
            bytes.append(UInt8(magnitude & 0xff))
            magnitude >>= 8
        }
        if bytes.last! & 0x80 != 0 {
            bytes.append(negative ? 0x80 : 0x00)
        } else if negative {
            bytes[bytes.index(before: bytes.endIndex)] |= 0x80
        }
        return bytes
    }
}
