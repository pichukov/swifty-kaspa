import Foundation

/// Script-number codec (rusty-kaspa `crypto/txscript/src/data_stack.rs`
/// `serialize_i64` / `deserialize_i64` / `SizedEncodeInt`).
///
/// Numbers are sign-magnitude little-endian: the magnitude, minimally
/// encoded, with the top bit of the final byte carrying the sign (an extra
/// sign byte is appended when the magnitude already uses that bit).
/// Kaspa's default number width is 8 bytes (i64) — unlike Bitcoin's 4.
enum ScriptNumber {
    /// Minimal encoding. Fails only for `Int64.min` (its magnitude does not
    /// fit sign-magnitude in 8 bytes).
    static func serialize(_ value: Int64) throws -> [UInt8] {
        try serialize(value, fixedSize: nil)
    }

    /// `Num2Bin`-style: pads with zeros to exactly `fixedSize` bytes
    /// (preserving the sign bit in the final byte); fails when the value
    /// needs more bytes than that.
    static func serialize(_ value: Int64, fixedSize: Int?) throws -> [UInt8] {
        if value == Int64.min {
            throw ScriptError.serializationError("i64::MIN is not serializable")
        }
        let negative = value < 0
        var magnitude = UInt64(value.magnitude)

        var bytes: [UInt8] = []
        while magnitude > 0 {
            bytes.append(UInt8(truncatingIfNeeded: magnitude))
            magnitude >>= 8
        }
        // An extra byte when the magnitude's top bit collides with the sign.
        if let last = bytes.last, last & 0x80 != 0 {
            bytes.append(0)
        }

        if let fixedSize {
            guard bytes.count <= fixedSize else {
                throw ScriptError.serializationError(
                    "number \(value) requires \(bytes.count) bytes but target size is \(fixedSize)"
                )
            }
            bytes.append(contentsOf: repeatElement(0, count: fixedSize - bytes.count))
        }

        if negative, bytes.isEmpty == false {
            bytes[bytes.count - 1] |= 0x80
        }
        return bytes
    }

    /// Decodes an i64, enforcing `maxSize` (per-opcode width limit) and
    /// optionally minimal encoding (pre-Toccata semantics).
    static func deserializeInt64(_ bytes: [UInt8], enforceMinimal: Bool, maxSize: Int = 8) throws -> Int64 {
        guard bytes.count <= maxSize else {
            throw ScriptError.numberTooBig(
                "numeric value encoded as \(bytes.hexDescription) is \(bytes.count) bytes which exceeds the max allowed of \(maxSize)"
            )
        }
        guard bytes.count <= 8 else {
            throw ScriptError.notMinimalData("numeric value is longer than 8 bytes")
        }
        if enforceMinimal {
            try checkMinimalEncoding(bytes)
        }
        guard bytes.isEmpty == false else { return 0 }

        var magnitude: UInt64 = 0
        for (index, byte) in bytes.enumerated() {
            let masked = index == bytes.count - 1 ? byte & 0x7f : byte
            magnitude |= UInt64(masked) << (8 * index)
        }
        let negative = bytes[bytes.count - 1] & 0x80 != 0
        return negative ? -Int64(bitPattern: magnitude) : Int64(bitPattern: magnitude)
    }

    /// Decodes an i32 (rusty `OpcodeData<i32>`): 4-byte minimal form
    /// pre-Toccata, 8-byte relaxed form + range check post-Toccata.
    static func deserializeInt32(_ bytes: [UInt8], enforceMinimal: Bool) throws -> Int32 {
        let value: Int64
        if enforceMinimal {
            value = try deserializeInt64(bytes, enforceMinimal: true, maxSize: 4)
        } else {
            value = try deserializeInt64(bytes, enforceMinimal: false, maxSize: 8)
        }
        guard let narrowed = Int32(exactly: value) else {
            throw ScriptError.numberTooBig("numeric value \(value) does not fit in i32")
        }
        return narrowed
    }

    /// Rejects encodings with redundant trailing zero bytes.
    static func checkMinimalEncoding(_ bytes: [UInt8]) throws {
        guard let last = bytes.last else { return }
        if last & 0x7f == 0 {
            if bytes.count == 1 || bytes[bytes.count - 2] & 0x80 == 0 {
                throw ScriptError.notMinimalData(
                    "numeric value encoded as \(bytes.hexDescription) is not minimally encoded"
                )
            }
        }
    }

    /// Script truthiness: false is empty or "negative zero" (all zero bytes
    /// except an optional 0x80 sign bit on the final byte).
    static func toBool(_ bytes: [UInt8]) -> Bool {
        for (index, byte) in bytes.enumerated() where byte != 0 {
            return !(index == bytes.count - 1 && byte == 0x80)
        }
        return false
    }
}

extension [UInt8] {
    var hexDescription: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
