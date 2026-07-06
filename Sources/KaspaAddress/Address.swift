import Foundation
import KaspaCore

/// Address version byte (rusty-kaspa `crypto/addresses/src/lib.rs` `Version`).
public enum AddressVersion: UInt8, Sendable, CaseIterable, Hashable {
    /// Schnorr x-only public key (32-byte payload). The standard type.
    case pubKey = 0
    /// Compressed ECDSA public key (33-byte payload).
    case pubKeyECDSA = 1
    /// P2SH — BLAKE2b-256 hash of the redeem script (32-byte payload).
    case scriptHash = 8

    /// Required payload length in bytes for this version.
    public var payloadLength: Int {
        switch self {
        case .pubKey: 32
        case .pubKeyECDSA: 33
        case .scriptHash: 32
        }
    }
}

/// Address network prefix.
public enum AddressPrefix: Hashable, Sendable, CustomStringConvertible {
    case mainnet
    case testnet
    case simnet
    case devnet
    /// Non-standard prefix (used by codec test vectors and future networks).
    case custom(String)

    /// The address prefix corresponding to a network type.
    public init(networkType: NetworkType) {
        switch networkType {
        case .mainnet: self = .mainnet
        case .testnet: self = .testnet
        case .simnet: self = .simnet
        case .devnet: self = .devnet
        }
    }

    /// Parses a prefix string (`kaspa`, `kaspatest`, `kaspasim`, `kaspadev`),
    /// or accepts a non-standard lowercase-ASCII prefix as `.custom`.
    /// - Throws: `KaspaError.invalidPrefix` if the string is empty or contains
    ///   characters other than lowercase ASCII letters.
    public init(string: String) throws {
        switch string {
        case "kaspa": self = .mainnet
        case "kaspatest": self = .testnet
        case "kaspasim": self = .simnet
        case "kaspadev": self = .devnet
        default:
            let isLowercaseAsciiLetter: (Character) -> Bool = {
                $0.isASCII && $0.isLetter && $0.isLowercase
            }
            guard string.isEmpty == false, string.allSatisfy(isLowercaseAsciiLetter) else {
                throw KaspaError.invalidPrefix(string)
            }
            self = .custom(string)
        }
    }

    /// The human-readable prefix string (e.g. `kaspa`) used before the `:`.
    public var string: String {
        switch self {
        case .mainnet: "kaspa"
        case .testnet: "kaspatest"
        case .simnet: "kaspasim"
        case .devnet: "kaspadev"
        case .custom(let value): value
        }
    }

    public var description: String { string }
}

/// A Kaspa address: `prefix:payload` where the payload encodes
/// `version_byte ‖ key_or_hash` in Kaspa's bech32 variant.
///
/// Example: `kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj`
public struct Address: Hashable, Sendable {
    /// The network prefix (e.g. `kaspa`).
    public let prefix: AddressPrefix
    /// The address version, determining how the payload is interpreted.
    public let version: AddressVersion
    /// The raw key or hash bytes (length depends on `version`).
    public let payload: Data

    /// Creates an address, enforcing the payload length for the version.
    public init(prefix: AddressPrefix, version: AddressVersion, payload: Data) throws {
        guard payload.count == version.payloadLength else {
            throw KaspaError.invalidLength(expected: version.payloadLength, actual: payload.count)
        }
        self.prefix = prefix
        self.version = version
        self.payload = payload
    }

    /// Parses a full `prefix:payload` address string.
    public init(string: String) throws {
        guard let colon = string.firstIndex(of: ":") else {
            throw KaspaError.malformed("address missing ':' separator: \(string)")
        }
        let prefixString = String(string[..<colon])
        let encoded = String(string[string.index(after: colon)...])

        let prefix = try AddressPrefix(string: prefixString)
        let (versionByte, payload) = try KaspaBech32.decodePayload(prefix: prefixString, encoded: encoded)
        guard let version = AddressVersion(rawValue: versionByte) else {
            throw KaspaError.invalidVersion(versionByte)
        }
        try self.init(prefix: prefix, version: version, payload: payload)
    }

    /// The full address string.
    public var address: String {
        "\(prefix.string):\(KaspaBech32.encodePayload(prefix: prefix.string, versionByte: version.rawValue, payload: payload))"
    }

    // MARK: Convenience constructors

    /// Schnorr pay-to-pubkey address from a 32-byte x-only public key.
    public static func pubKey(_ xOnlyKey: Data, prefix: AddressPrefix) throws -> Address {
        try Address(prefix: prefix, version: .pubKey, payload: xOnlyKey)
    }

    /// ECDSA pay-to-pubkey address from a 33-byte compressed public key.
    public static func pubKeyECDSA(_ compressedKey: Data, prefix: AddressPrefix) throws -> Address {
        try Address(prefix: prefix, version: .pubKeyECDSA, payload: compressedKey)
    }

    /// P2SH address from a 32-byte BLAKE2b-256 script hash.
    public static func scriptHash(_ hash: Data, prefix: AddressPrefix) throws -> Address {
        try Address(prefix: prefix, version: .scriptHash, payload: hash)
    }
}

extension Address: CustomStringConvertible {
    public var description: String { address }
}

extension Address: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        try self.init(string: container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(address)
    }
}
