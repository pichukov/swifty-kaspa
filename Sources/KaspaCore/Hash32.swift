import Foundation

/// A 32-byte hash (rusty-kaspa `kaspa_hashes::Hash`).
///
/// Displayed and JSON-encoded as lowercase hex of the raw bytes,
/// matching rusty-kaspa's serde representation.
public struct Hash32: Hashable, Sendable {
    /// The fixed length of a Kaspa hash, in bytes.
    public static let byteCount = 32

    /// All-zero hash (`ZERO_HASH`) — used as the sentinel in sighash
    /// subhashes and merkle padding.
    public static let zero = Hash32(unchecked: Data(repeating: 0, count: byteCount))

    /// The raw 32-byte hash value.
    public let bytes: Data

    /// Wraps exactly 32 bytes; throws otherwise.
    public init(_ bytes: Data) throws {
        guard bytes.count == Self.byteCount else {
            throw KaspaError.invalidLength(expected: Self.byteCount, actual: bytes.count)
        }
        self.bytes = bytes
    }

    /// Internal fast-path for callers that guarantee the length (e.g. hasher output).
    public init(unchecked bytes: Data) {
        precondition(bytes.count == Self.byteCount, "Hash32 requires exactly 32 bytes")
        self.bytes = bytes
    }

    /// Parses a 64-character hex string.
    public init(hexString: String) throws {
        try self.init(Hex.decode(hexString))
    }

    /// Lowercase hex representation of the raw bytes.
    public var hexString: String { bytes.hexString }
}

extension Hash32: CustomStringConvertible {
    public var description: String { hexString }
}

extension Hash32: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let hex = try container.decode(String.self)
        try self.init(hexString: hex)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(hexString)
    }
}
