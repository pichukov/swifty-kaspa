import Foundation
import KaspaCore
import KaspaHashing
import KaspaScript

/// A fixed-width layout for covenant state carried in a transaction payload.
///
/// Fixed widths are a security property, not a convenience: the parent-
/// payload proof (`CovenantScriptBuilder/emitParentParamsProof()`) pins the
/// exact payload length, which makes the (payloadDigest, restDigest) claim
/// unambiguous and keeps every field at a static offset — no in-script
/// parsing, no length-shifting attacks.
///
/// Layout: `magic (4) ‖ version (1) ‖ fields…`, all integers little-endian.
public struct CovenantParamsLayout: Sendable {

    /// The type and fixed byte-width of a single params field.
    public enum FieldKind: Sendable {
        /// Single byte (typically rule-enable flags).
        case byte
        /// 8-byte little-endian unsigned integer.
        case uint64
        /// `count` slots of 32 bytes each. Intended for BLAKE2b-256 hashes
        /// of allowed values (e.g. destination SPKs): hash outputs cannot
        /// be attacker-shaped, and all-zero means "empty slot".
        case hashSlots(count: Int)

        var width: Int {
            switch self {
            case .byte: 1
            case .uint64: 8
            case .hashSlots(let count): 32 * count
            }
        }
    }

    /// A named field placed at a fixed offset within the payload.
    public struct Field: Sendable {
        /// Unique field name used for encode/decode lookup.
        public let name: String
        /// The field's kind, which determines its width.
        public let kind: FieldKind
        /// Byte offset of the field within the payload (past the 5-byte header).
        public let offset: Int

        var range: Range<Int> { offset..<(offset + kind.width) }
    }

    /// The 4-byte magic prefix identifying this layout.
    public let magic: Data
    /// The 1-byte layout version.
    public let version: UInt8
    /// The laid-out fields, in declaration order, each with its computed offset.
    public let fields: [Field]
    /// Total payload length in bytes (header + all field widths).
    public let totalLength: Int

    /// Length of the fixed header (`magic (4) ‖ version (1)`).
    public static let headerLength = 5

    /// Lays out fields sequentially after the header, computing each offset.
    ///
    /// - Parameters:
    ///   - magic: The 4-byte magic prefix; must be exactly 4 bytes.
    ///   - version: The 1-byte layout version.
    ///   - fields: Field name/kind pairs in payload order; names must be unique.
    /// - Throws: ``KaspaError/malformed(_:)`` if `magic` is not 4 bytes or a
    ///   field name is duplicated.
    public init(magic: Data, version: UInt8, fields: [(name: String, kind: FieldKind)]) throws {
        guard magic.count == 4 else {
            throw KaspaError.malformed("params magic must be exactly 4 bytes")
        }
        self.magic = magic
        self.version = version
        var offset = Self.headerLength
        var laidOut: [Field] = []
        for (name, kind) in fields {
            guard laidOut.contains(where: { $0.name == name }) == false else {
                throw KaspaError.malformed("duplicate params field \(name)")
            }
            laidOut.append(Field(name: name, kind: kind, offset: offset))
            offset += kind.width
        }
        self.fields = laidOut
        self.totalLength = offset
    }

    /// Looks up a field by name.
    ///
    /// - Parameter name: The field name.
    /// - Returns: The matching ``Field``.
    /// - Throws: ``KaspaError/malformed(_:)`` if no field has that name.
    public func field(_ name: String) throws -> Field {
        guard let field = fields.first(where: { $0.name == name }) else {
            throw KaspaError.malformed("unknown params field \(name)")
        }
        return field
    }

    /// `magic ‖ version` — the 5-byte header the proof emitter pins.
    public var headerBytes: Data { magic + Data([version]) }

    // MARK: - Encoding

    /// A concrete value to encode into (or decoded from) a field.
    public enum FieldValue: Sendable {
        case byte(UInt8)
        case uint64(UInt64)
        /// Up to `count` 32-byte hashes; remaining slots are zero-filled.
        case hashSlots([Data])
    }

    /// Serializes field values into a fixed-width payload for this layout.
    ///
    /// - Parameter values: A value for every field, keyed by field name.
    /// - Returns: The `totalLength`-byte payload (`magic ‖ version ‖ fields`).
    /// - Throws: ``KaspaError/malformed(_:)`` if a field is missing, a value's
    ///   kind mismatches its field, or a hash-slots value overflows or contains
    ///   a non-32-byte hash.
    public func encode(_ values: [String: FieldValue]) throws -> Data {
        var payload = headerBytes + Data(repeating: 0, count: totalLength - Self.headerLength)
        for field in fields {
            guard let value = values[field.name] else {
                throw KaspaError.malformed("missing params field \(field.name)")
            }
            let bytes: Data
            switch (field.kind, value) {
            case (.byte, .byte(let v)):
                bytes = Data([v])
            case (.uint64, .uint64(let v)):
                bytes = withUnsafeBytes(of: v.littleEndian) { Data($0) }
            case (.hashSlots(let count), .hashSlots(let hashes)):
                guard hashes.count <= count, hashes.allSatisfy({ $0.count == 32 }) else {
                    throw KaspaError.malformed(
                        "field \(field.name) takes at most \(count) 32-byte hashes"
                    )
                }
                bytes = hashes.reduce(Data(), +)
                    + Data(repeating: 0, count: 32 * (count - hashes.count))
            default:
                throw KaspaError.malformed("value kind mismatch for field \(field.name)")
            }
            payload.replaceSubrange(field.range, with: bytes)
        }
        return payload
    }

    /// Parses a payload back into field values, validating its shape.
    ///
    /// Hash-slot fields drop all-zero (empty) slots.
    ///
    /// - Parameter payload: A payload matching this layout.
    /// - Returns: A value for each field, keyed by field name.
    /// - Throws: ``KaspaError/malformed(_:)`` if the payload length, magic, or
    ///   version does not match this layout.
    public func decode(_ payload: Data) throws -> [String: FieldValue] {
        guard payload.count == totalLength,
              payload.prefix(4) == magic,
              payload[payload.startIndex + 4] == version else {
            throw KaspaError.malformed("payload does not match params layout")
        }
        let bytes = Data(payload) // rebase indices
        var values: [String: FieldValue] = [:]
        for field in fields {
            let slice = bytes.subdata(in: field.range)
            switch field.kind {
            case .byte:
                values[field.name] = .byte(slice[slice.startIndex])
            case .uint64:
                values[field.name] = .uint64(
                    slice.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }.littleEndian
                )
            case .hashSlots(let count):
                var hashes: [Data] = []
                for k in 0..<count {
                    let slot = slice.subdata(in: (32 * k)..<(32 * k + 32))
                    if slot.contains(where: { $0 != 0 }) {
                        hashes.append(slot)
                    }
                }
                values[field.name] = .hashSlots(hashes)
            }
        }
        return values
    }

    /// The 32-byte set-membership key for a ScriptPublicKey: BLAKE2b-256
    /// over `version(2 BE) ‖ script` — the same byte form the introspection
    /// opcodes push, matching `emitOutputSpkInHashedSet`.
    public static func hashedSetEntry(_ spk: ScriptPublicKey) -> Data {
        let bytes = Data([UInt8(spk.version >> 8), UInt8(truncatingIfNeeded: spk.version)]) + spk.script
        return Blake2b.hash256(bytes)
    }
}
