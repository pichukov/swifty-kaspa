import Foundation
import KaspaCore

/// HTTP client for the Kasplex KRC-20 indexer.
///
/// KRC-20 balances and token state are **not** derivable from the UTXO set
/// — the indexer replays inscription operations and is the source of truth.
/// Responses arrive as `{"message": "successful", "result": …}` with
/// cursor-based paging (`next`/`prev`, 50 items per page).
public struct KasplexClient: Sendable {
    /// Base URL of the mainnet Kasplex indexer.
    public static let mainnetURL = URL(string: "https://api.kasplex.org/v1")!
    /// Base URL of the testnet-10 Kasplex indexer.
    public static let testnet10URL = URL(string: "https://tn10api.kasplex.org/v1")!

    /// Indexer base URL requests are made against.
    public let baseURL: URL
    private let session: URLSession

    /// Creates a client for the given indexer base URL.
    ///
    /// - Parameters:
    ///   - baseURL: Indexer base URL; defaults to ``mainnetURL``.
    ///   - session: URL session to use; defaults to `.shared`.
    public init(baseURL: URL = KasplexClient.mainnetURL, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.session = session
    }

    // MARK: Endpoints

    /// `GET /krc20/token/{tick}` — token metadata and mint state.
    public func tokenInfo(tick: String) async throws -> Krc20TokenInfo? {
        try await first(Krc20TokenInfo.self, path: "krc20/token/\(tick)")
    }

    /// `GET /krc20/address/{address}/token/{tick}` — one token balance.
    public func balance(address: String, tick: String) async throws -> Krc20Balance? {
        try await first(Krc20Balance.self, path: "krc20/address/\(address)/token/\(tick)")
    }

    /// `GET /krc20/address/{address}/tokenlist` — all balances (one page).
    public func balances(address: String, next: String? = nil) async throws -> Krc20Page<Krc20Balance> {
        try await page(Krc20Balance.self, path: "krc20/address/\(address)/tokenlist", next: next)
    }

    /// `GET /krc20/op/{id}` — operation status by opScore or reveal txid.
    /// Poll after submitting a reveal: `opAccept` "1" accepted, "0" pending,
    /// "-1" rejected (`opError` says why).
    public func operation(id: String) async throws -> Krc20OperationInfo? {
        try await first(Krc20OperationInfo.self, path: "krc20/op/\(id)")
    }

    /// `GET /krc20/oplist` — operations for an address and/or tick (one page).
    public func operations(
        address: String? = nil,
        tick: String? = nil,
        next: String? = nil
    ) async throws -> Krc20Page<Krc20OperationInfo> {
        var query: [URLQueryItem] = []
        if let address { query.append(URLQueryItem(name: "address", value: address)) }
        if let tick { query.append(URLQueryItem(name: "tick", value: tick)) }
        return try await page(Krc20OperationInfo.self, path: "krc20/oplist", query: query, next: next)
    }

    /// `GET /krc20/tokenlist` — the global token registry (one page).
    public func tokenList(next: String? = nil) async throws -> Krc20Page<Krc20TokenInfo> {
        try await page(Krc20TokenInfo.self, path: "krc20/tokenlist", next: next)
    }

    // MARK: Pagination helpers

    /// Follows `next` cursors until exhausted (or `maxPages`, guarding
    /// against unbounded walks of this rate-limited public service).
    public func allPages<T: Sendable>(
        maxPages: Int = 20,
        fetch: (_ next: String?) async throws -> Krc20Page<T>
    ) async throws -> [T] {
        var items: [T] = []
        var cursor: String?
        for _ in 0..<maxPages {
            let page = try await fetch(cursor)
            items.append(contentsOf: page.items)
            guard let next = page.next, next.isEmpty == false, page.items.isEmpty == false else {
                return items
            }
            cursor = next
        }
        return items
    }

    /// All of an address's token balances, following pagination.
    public func allBalances(address: String, maxPages: Int = 20) async throws -> [Krc20Balance] {
        try await allPages(maxPages: maxPages) { next in
            try await balances(address: address, next: next)
        }
    }

    // MARK: Transport

    private struct Envelope<T: Decodable>: Decodable {
        let message: String
        let result: ResultField<T>?
        let next: String?
        let prev: String?
    }

    /// `result` is an array for lists but a bare object on some endpoints.
    private enum ResultField<T: Decodable>: Decodable {
        case list([T])
        case single(T)

        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if let list = try? container.decode([T].self) {
                self = .list(list)
            } else {
                self = .single(try container.decode(T.self))
            }
        }

        var items: [T] {
            switch self {
            case let .list(items): items
            case let .single(item): [item]
            }
        }
    }

    private func first<T: Decodable & Sendable>(_ type: T.Type, path: String) async throws -> T? {
        try await page(type, path: path, next: nil).items.first
    }

    private func page<T: Decodable & Sendable>(
        _ type: T.Type,
        path: String,
        query: [URLQueryItem] = [],
        next: String?
    ) async throws -> Krc20Page<T> {
        var components = URLComponents(
            url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false
        )
        var items = query
        if let next { items.append(URLQueryItem(name: "next", value: next)) }
        if items.isEmpty == false { components?.queryItems = items }
        guard let url = components?.url else {
            throw KaspaError.malformed("invalid Kasplex URL for \(path)")
        }

        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let status = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw KaspaError.malformed("Kasplex indexer HTTP \(status) for \(path)")
        }
        let envelope = try JSONDecoder().decode(Envelope<T>.self, from: data)
        return Krc20Page(items: envelope.result?.items ?? [], next: envelope.next, prev: envelope.prev)
    }
}

/// One page of indexer results with paging cursors.
public struct Krc20Page<T: Sendable>: Sendable {
    /// The decoded items on this page.
    public let items: [T]
    /// Cursor for the next page, if any.
    public let next: String?
    /// Cursor for the previous page, if any.
    public let prev: String?
}

/// A JSON value that may arrive as string or number; exposed as `String`.
public struct KasplexText: Codable, Sendable, Hashable, CustomStringConvertible {
    /// The underlying value, always exposed as a string.
    public let value: String

    /// Wraps a string value.
    public init(_ value: String) { self.value = value }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let string = try? container.decode(String.self) {
            value = string
        } else if let integer = try? container.decode(Int64.self) {
            value = String(integer)
        } else if let double = try? container.decode(Double.self) {
            value = String(double)
        } else {
            throw DecodingError.typeMismatch(
                String.self,
                DecodingError.Context(codingPath: decoder.codingPath, debugDescription: "not text or number")
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }

    public var description: String { value }
    /// Numeric view for base-unit amounts.
    public var uint64: UInt64? { UInt64(value) }
}

/// Token metadata from `GET /krc20/token/{tick}`.
public struct Krc20TokenInfo: Decodable, Sendable {
    /// Token ticker.
    public let tick: KasplexText?
    /// Contract address for "issue mode" tokens.
    public let ca: KasplexText?
    /// Maximum supply, in base units.
    public let max: KasplexText?
    /// Per-mint limit, in base units.
    public let lim: KasplexText?
    /// Pre-minted amount, in base units.
    public let pre: KasplexText?
    /// Decimal places.
    public let dec: KasplexText?
    /// Amount minted so far, in base units.
    public let minted: KasplexText?
    /// Deploy recipient address.
    public let to: KasplexText?
    /// Deployment state (e.g. "deployed", "finished").
    public let state: KasplexText?
    /// Number of holders.
    public let holderTotal: KasplexText?
    /// Number of transfer operations.
    public let transferTotal: KasplexText?
    /// Number of mint operations.
    public let mintTotal: KasplexText?
    /// Reveal transaction id of the deploy.
    public let hashRev: KasplexText?
    /// Creation timestamp (epoch ms).
    public let mtsAdd: KasplexText?
    /// Last-modified timestamp (epoch ms).
    public let mtsMod: KasplexText?
}

/// Balance entry from the address endpoints (base units).
public struct Krc20Balance: Decodable, Sendable {
    /// Token ticker.
    public let tick: KasplexText?
    /// Contract address for "issue mode" tokens.
    public let ca: KasplexText?
    /// Available balance, in base units.
    public let balance: KasplexText?
    /// Locked balance, in base units.
    public let locked: KasplexText?
    /// Decimal places.
    public let dec: KasplexText?
    /// Op score of the last modification.
    public let opScoreMod: KasplexText?
}

/// Operation status from `GET /krc20/op/{id}`.
public struct Krc20OperationInfo: Decodable, Sendable {
    /// Protocol tag (`krc-20`).
    public let p: KasplexText?
    /// Operation type (`deploy`, `mint`, `transfer`).
    public let op: KasplexText?
    /// Token ticker.
    public let tick: KasplexText?
    /// Operation amount, in base units.
    public let amt: KasplexText?
    /// Sender address.
    public let from: KasplexText?
    /// Recipient address.
    public let to: KasplexText?
    /// Op score assigned by the indexer.
    public let opScore: KasplexText?
    /// The reveal transaction id.
    public let hashRev: KasplexText?
    /// Reveal transaction fee.
    public let feeRev: KasplexText?
    /// "1" when the reveal transaction is accepted on-chain.
    public let txAccept: KasplexText?
    /// "1" accepted, "0" pending, "-1" rejected (see `opError`).
    public let opAccept: KasplexText?
    /// Error reason when `opAccept` is "-1".
    public let opError: KasplexText?
    /// Creation timestamp (epoch ms).
    public let mtsAdd: KasplexText?
    /// Last-modified timestamp (epoch ms).
    public let mtsMod: KasplexText?
    /// Indexer checkpoint hash.
    public let checkpoint: KasplexText?
}
