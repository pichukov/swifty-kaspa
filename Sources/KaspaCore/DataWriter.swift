import Foundation

/// Byte-exact serializer replicating rusty-kaspa's `HasherExtensions` encoding
/// (`consensus/core/src/hashing/mod.rs`):
///
/// - All integers are **little-endian**.
/// - Length prefixes and array counts are written as `u64` little-endian
///   (8 bytes) — *not* Bitcoin CompactSize varints.
/// - `writeVarBytes` = u64-LE length followed by the raw bytes.
/// - Booleans are a single `0`/`1` byte.
public struct DataWriter: Sendable {
    /// The accumulated serialized bytes.
    public private(set) var data: Data

    /// Creates an empty writer, optionally reserving capacity for `capacity` bytes.
    public init(capacity: Int = 0) {
        data = Data(capacity: capacity)
    }

    /// Appends a single byte.
    public mutating func writeUInt8(_ value: UInt8) {
        data.append(value)
    }

    /// Appends a `UInt16` in little-endian byte order.
    public mutating func writeUInt16(_ value: UInt16) {
        withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
    }

    /// Appends a `UInt32` in little-endian byte order.
    public mutating func writeUInt32(_ value: UInt32) {
        withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
    }

    /// Appends a `UInt64` in little-endian byte order.
    public mutating func writeUInt64(_ value: UInt64) {
        withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
    }

    /// Appends a boolean as a single `0`/`1` byte.
    public mutating func writeBool(_ value: Bool) {
        data.append(value ? 1 : 0)
    }

    /// Raw bytes, no length prefix.
    public mutating func writeRawBytes(_ bytes: some Sequence<UInt8>) {
        data.append(contentsOf: bytes)
    }

    /// Length as `u64` little-endian (rusty-kaspa `write_len`).
    public mutating func writeLength(_ count: Int) {
        writeUInt64(UInt64(count))
    }

    /// u64-LE length prefix + raw bytes (rusty-kaspa `write_var_bytes`).
    public mutating func writeVarBytes(_ bytes: Data) {
        writeLength(bytes.count)
        data.append(bytes)
    }
}

/// Sequential reader mirroring ``DataWriter``'s encoding; used when parsing
/// serialized transactions and wire payloads.
public struct DataReader {
    private let data: Data
    private var offset: Int

    /// Creates a reader positioned at the start of `data`.
    public init(_ data: Data) {
        self.data = data
        // Data slices may have a non-zero startIndex; normalize.
        self.offset = data.startIndex
    }

    /// Whether all bytes have been consumed.
    public var isAtEnd: Bool { offset >= data.endIndex }
    /// Number of bytes remaining to be read.
    public var remainingCount: Int { data.endIndex - offset }

    /// Reads a single byte.
    /// - Throws: ``KaspaError/malformed(_:)`` if no bytes remain.
    public mutating func readUInt8() throws -> UInt8 {
        guard remainingCount >= 1 else { throw KaspaError.malformed("unexpected end of data") }
        defer { offset += 1 }
        return data[offset]
    }

    /// Reads a little-endian `UInt16`.
    /// - Throws: ``KaspaError/malformed(_:)`` if fewer than 2 bytes remain.
    public mutating func readUInt16() throws -> UInt16 {
        try UInt16(littleEndian: readFixedWidth())
    }

    /// Reads a little-endian `UInt32`.
    /// - Throws: ``KaspaError/malformed(_:)`` if fewer than 4 bytes remain.
    public mutating func readUInt32() throws -> UInt32 {
        try UInt32(littleEndian: readFixedWidth())
    }

    /// Reads a little-endian `UInt64`.
    /// - Throws: ``KaspaError/malformed(_:)`` if fewer than 8 bytes remain.
    public mutating func readUInt64() throws -> UInt64 {
        try UInt64(littleEndian: readFixedWidth())
    }

    /// Reads a single byte and interprets any non-zero value as `true`.
    public mutating func readBool() throws -> Bool {
        try readUInt8() != 0
    }

    /// Reads exactly `count` raw bytes.
    /// - Parameter count: number of bytes to read; must be non-negative.
    /// - Throws: ``KaspaError/malformed(_:)`` if fewer than `count` bytes remain.
    public mutating func readRawBytes(_ count: Int) throws -> Data {
        guard count >= 0, remainingCount >= count else {
            throw KaspaError.malformed("unexpected end of data")
        }
        defer { offset += count }
        return Data(data[offset ..< offset + count])
    }

    /// Reads a u64-LE length prefix followed by that many raw bytes.
    public mutating func readVarBytes(maxLength: Int = 1 << 20) throws -> Data {
        let length = try readUInt64()
        guard length <= UInt64(maxLength) else {
            throw KaspaError.malformed("var-bytes length \(length) exceeds limit \(maxLength)")
        }
        return try readRawBytes(Int(length))
    }

    private mutating func readFixedWidth<T: FixedWidthInteger>() throws -> T {
        let size = MemoryLayout<T>.size
        let bytes = try readRawBytes(size)
        return bytes.withUnsafeBytes { $0.loadUnaligned(as: T.self) }
    }
}
