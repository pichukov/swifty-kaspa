import Foundation

/// Kaspa network kind (rusty-kaspa `consensus/core/src/network.rs`).
public enum NetworkType: String, Sendable, Codable, CaseIterable, Hashable {
    /// The public production network.
    case mainnet
    /// A public test network with valueless coins.
    case testnet
    /// A simulation network for local, deterministic testing.
    case simnet
    /// A private development network.
    case devnet

    /// The address bech32 prefix (`kaspa-addresses` crate).
    public var addressPrefix: String {
        switch self {
        case .mainnet: "kaspa"
        case .testnet: "kaspatest"
        case .simnet: "kaspasim"
        case .devnet: "kaspadev"
        }
    }

    /// Default wRPC JSON-encoding WebSocket port.
    public var wrpcJsonPort: Int {
        switch self {
        case .mainnet: 18110
        case .testnet: 18210
        case .simnet: 18510
        case .devnet: 18610
        }
    }

    /// Default wRPC Borsh-encoding WebSocket port.
    public var wrpcBorshPort: Int {
        switch self {
        case .mainnet: 17110
        case .testnet: 17210
        case .simnet: 17510
        case .devnet: 17610
        }
    }

    /// Default gRPC port.
    public var grpcPort: Int {
        switch self {
        case .mainnet: 16110
        case .testnet: 16210
        case .simnet: 16510
        case .devnet: 16610
        }
    }
}

/// A network identifier: type plus optional numeric suffix,
/// e.g. `mainnet`, `testnet-10` (rusty-kaspa `NetworkId`).
public struct NetworkId: Hashable, Sendable, CustomStringConvertible {
    /// The underlying network kind.
    public let type: NetworkType
    /// The optional numeric suffix distinguishing network generations (e.g. `10` in `testnet-10`).
    public let suffix: UInt32?

    /// Creates a network identifier from a type and optional suffix.
    public init(_ type: NetworkType, suffix: UInt32? = nil) {
        self.type = type
        self.suffix = suffix
    }

    /// The mainnet identifier (no suffix).
    public static let mainnet = NetworkId(.mainnet)

    /// Current primary public testnet.
    public static let testnet10 = NetworkId(.testnet, suffix: 10)

    public var description: String {
        if let suffix { "\(type.rawValue)-\(suffix)" } else { type.rawValue }
    }

    /// Parses `"mainnet"`, `"testnet-10"`, etc.
    public init(string: String) throws {
        let parts = string.split(separator: "-", maxSplits: 1)
        guard let first = parts.first, let type = NetworkType(rawValue: String(first)) else {
            throw KaspaError.malformed("invalid network id: \(string)")
        }
        var suffix: UInt32?
        if parts.count == 2 {
            guard let value = UInt32(parts[1]) else {
                throw KaspaError.malformed("invalid network id suffix: \(string)")
            }
            suffix = value
        }
        self.init(type, suffix: suffix)
    }
}

extension NetworkId: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        try self.init(string: container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}
