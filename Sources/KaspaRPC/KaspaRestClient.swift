import Foundation
import KaspaCore

/// Stateless REST fallback (`https://api.kaspa.org`, kaspa-rest-server).
///
/// Request/response only — no subscriptions (poll, or use
/// ``KaspaRpcClient`` for live events). This is a hosted third-party
/// service: expect rate limits, and prefer wRPC against your own node for
/// production submission paths.
public struct KaspaRestClient: Sendable {
    /// Base URL of the REST service (defaults to `https://api.kaspa.org`).
    public let baseURL: URL
    private let session: URLSession

    /// Creates a client against `baseURL` using an ephemeral URLSession.
    public init(baseURL: URL = URL(string: "https://api.kaspa.org")!) {
        self.baseURL = baseURL
        self.session = URLSession(configuration: .ephemeral)
    }

    /// Returns the confirmed balance of `address` in sompi.
    public func balance(address: String) async throws -> Sompi {
        struct Response: Decodable { let balance: UInt64 }
        let response: Response = try await get("addresses/\(address)/balance")
        return response.balance
    }

    /// UTXO list; same entry shape as wRPC's `getUtxosByAddresses`.
    public func utxos(address: String) async throws -> [RpcUtxosByAddressesEntry] {
        try await get("addresses/\(address)/utxos")
    }

    /// Returns the current network fee estimate (same shape as wRPC).
    public func feeEstimate() async throws -> RpcFeeEstimate {
        try await get("info/fee-estimate")
    }

    /// Returns the blue score of the virtual chain's selected tip.
    public func virtualChainBlueScore() async throws -> UInt64 {
        struct Response: Decodable { let blueScore: UInt64 }
        let response: Response = try await get("info/virtual-chain-blue-score")
        return response.blueScore
    }

    // MARK: Transaction history

    /// One page of an address's transaction history, newest first
    /// (`GET /addresses/{address}/full-transactions-page`).
    ///
    /// Page with the returned cursors: pass `nextPageBefore` as `before`
    /// (older pages) or `nextPageAfter` as `after` (newer pages) until the
    /// cursor comes back nil. `limit` is 1–500; the server may return a
    /// different count per page.
    public func transactions(
        address: String,
        limit: Int = 50,
        before: UInt64? = nil,
        after: UInt64? = nil,
        resolvePreviousOutpoints: RestPreviousOutpointResolution = .light
    ) async throws -> RestTransactionPage {
        var query = [
            URLQueryItem(name: "limit", value: String(limit)),
            URLQueryItem(name: "resolve_previous_outpoints", value: resolvePreviousOutpoints.rawValue),
        ]
        if let before { query.append(URLQueryItem(name: "before", value: String(before))) }
        if let after { query.append(URLQueryItem(name: "after", value: String(after))) }

        let (data, http) = try await request("addresses/\(address)/full-transactions-page", query: query)
        return RestTransactionPage(
            transactions: try JSONDecoder().decode([RestTransaction].self, from: data),
            nextPageBefore: http.value(forHTTPHeaderField: "X-Next-Page-Before").flatMap(UInt64.init),
            nextPageAfter: http.value(forHTTPHeaderField: "X-Next-Page-After").flatMap(UInt64.init)
        )
    }

    /// A single transaction with inputs/outputs
    /// (`GET /transactions/{transaction_id}`).
    public func transaction(
        id: String,
        resolvePreviousOutpoints: RestPreviousOutpointResolution = .light
    ) async throws -> RestTransaction {
        let (data, _) = try await request(
            "transactions/\(id)",
            query: [URLQueryItem(name: "resolve_previous_outpoints", value: resolvePreviousOutpoints.rawValue)]
        )
        return try JSONDecoder().decode(RestTransaction.self, from: data)
    }

    /// Total historical transaction count for an address
    /// (`GET /addresses/{address}/transactions-count`).
    public func transactionCount(address: String) async throws -> UInt64 {
        struct Response: Decodable { let total: UInt64 }
        let response: Response = try await get("addresses/\(address)/transactions-count")
        return response.total
    }

    // MARK: Internals

    private func get<Response: Decodable>(_ path: String) async throws -> Response {
        let (data, _) = try await request(path, query: [])
        return try JSONDecoder().decode(Response.self, from: data)
    }

    private func request(_ path: String, query: [URLQueryItem]) async throws -> (Data, HTTPURLResponse) {
        guard var components = URLComponents(string: path) else {
            throw KaspaError.malformed("invalid REST path: \(path)")
        }
        if query.isEmpty == false {
            components.queryItems = query
        }
        guard let url = components.url(relativeTo: baseURL) else {
            throw KaspaError.malformed("invalid REST path: \(path)")
        }
        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let status = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw KaspaError.malformed("REST request failed with status \(status)")
        }
        return (data, http)
    }
}
