import Foundation
import KaspaCore

/// A BIP-32 child index with hardened flag
/// (rusty-kaspa `wallet/bip32/src/child_number.rs`).
public struct ChildNumber: Hashable, Sendable, CustomStringConvertible {
    /// Bit 31, set when a child index is hardened (index ≥ 2³¹).
    public static let hardenedFlag: UInt32 = 1 << 31

    /// Raw value including the hardened bit.
    public let rawValue: UInt32

    /// Wraps a raw 32-bit child number (hardened bit included).
    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Creates a child number from an index and hardened flag.
    /// - Parameters:
    ///   - index: The unhardened index, must be < 2³¹.
    ///   - hardened: Whether to set the hardened bit.
    /// - Throws: `KaspaError.malformed` if `index` is out of range.
    public init(index: UInt32, hardened: Bool) throws {
        guard index < Self.hardenedFlag else {
            throw KaspaError.malformed("BIP-32 child index out of range: \(index)")
        }
        rawValue = hardened ? index | Self.hardenedFlag : index
    }

    /// The index with the hardened bit cleared.
    public var index: UInt32 { rawValue & ~Self.hardenedFlag }
    /// Whether the hardened bit is set.
    public var isHardened: Bool { rawValue & Self.hardenedFlag != 0 }

    /// 4 bytes big-endian (BIP-32 serialization of the child number).
    public var bigEndianBytes: Data {
        withUnsafeBytes(of: rawValue.bigEndian) { Data($0) }
    }

    /// Parses `"44'"` / `"0"` style components (trailing `'` = hardened).
    public init(string: String) throws {
        let hardened = string.hasSuffix("'") || string.hasSuffix("h")
        let digits = hardened ? String(string.dropLast()) : string
        guard let index = UInt32(digits), index < Self.hardenedFlag else {
            throw KaspaError.malformed("invalid derivation path component: \(string)")
        }
        rawValue = hardened ? index | Self.hardenedFlag : index
    }

    public var description: String {
        isHardened ? "\(index)'" : "\(index)"
    }
}

/// A BIP-32 derivation path, e.g. `m/44'/111111'/0'/0/5`
/// (rusty-kaspa `wallet/bip32/src/derivation_path.rs`).
public struct DerivationPath: Hashable, Sendable, CustomStringConvertible {
    /// The ordered child-number components after the `m` root.
    public var components: [ChildNumber]

    /// Creates a path from an ordered list of components (empty = the root `m`).
    public init(_ components: [ChildNumber] = []) {
        self.components = components
    }

    /// Parses a textual path such as `m/44'/111111'/0'/0/5`.
    /// - Throws: `KaspaError.malformed` if the path does not start with `m` or a
    ///   component is invalid.
    public init(string: String) throws {
        var parts = string.split(separator: "/").map(String.init)
        guard parts.isEmpty == false, parts[0] == "m" else {
            throw KaspaError.malformed("derivation path must start with 'm': \(string)")
        }
        parts.removeFirst()
        components = try parts.map { try ChildNumber(string: $0) }
    }

    public var description: String {
        (["m"] + components.map(\.description)).joined(separator: "/")
    }

    /// Appends a child component to this path in place.
    public mutating func append(_ child: ChildNumber) {
        components.append(child)
    }

    /// Returns a new path with `child` appended.
    public func appending(_ child: ChildNumber) -> DerivationPath {
        DerivationPath(components + [child])
    }

    /// Returns a new path with a child of the given index and hardened flag appended.
    /// - Throws: `KaspaError.malformed` if `index` is out of range.
    public func appending(index: UInt32, hardened: Bool) throws -> DerivationPath {
        try appending(ChildNumber(index: index, hardened: hardened))
    }
}
