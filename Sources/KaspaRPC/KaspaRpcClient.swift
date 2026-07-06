import Foundation
import KaspaCore
import KaspaTransaction

/// wRPC-JSON client for a Kaspa node over WebSocket.
///
/// - One connection, request/response correlation by id.
/// - Chain events via ``notifications`` (`AsyncStream`); note the ~10 BPS
///   block rate — coalesce UI updates.
/// - Subscriptions are connection-scoped: this client records active scopes
///   and re-issues them automatically inside ``connect()`` after a reconnect.
public actor KaspaRpcClient {
    /// Connection lifecycle state of the client.
    public enum State: Sendable, Equatable {
        case disconnected
        case connecting
        case connected
    }

    private let url: URL
    private let session: URLSession

    private var webSocket: URLSessionWebSocketTask?
    private var receiveLoop: Task<Void, Never>?
    private var keepaliveLoop: Task<Void, Never>?
    private var nextId: UInt64 = 1
    private var pending: [UInt64: CheckedContinuation<Data, Error>] = [:]
    private var activeScopes: Set<SubscriptionScope> = []
    private var notificationContinuations: [UUID: AsyncStream<KaspaNotification>.Continuation] = [:]
    /// The current connection state.
    public private(set) var state: State = .disconnected

    /// - Parameter url: e.g. `wss://host/kaspa/mainnet/wrpc/json` or
    ///   `ws://localhost:18110`.
    public init(url: URL) {
        self.url = url
        self.session = URLSession(configuration: .default)
    }

    /// Default local-node URL for a network (JSON encoding port).
    public static func localhost(_ network: NetworkType) -> URL {
        URL(string: "ws://127.0.0.1:\(network.wrpcJsonPort)")!
    }

    deinit {
        webSocket?.cancel(with: .goingAway, reason: nil)
    }

    // MARK: Connection

    /// Opens the WebSocket, starts the receive and keepalive loops, and
    /// re-issues any previously active subscriptions. No-op if not
    /// disconnected.
    public func connect() async throws {
        guard state == .disconnected else { return }
        state = .connecting

        let task = session.webSocketTask(with: url)
        webSocket = task
        task.resume()

        receiveLoop = Task { [weak self] in
            await self?.runReceiveLoop(task)
        }
        keepaliveLoop = Task { [weak self] in
            await self?.runKeepaliveLoop(task)
        }

        state = .connected

        // Re-establish subscriptions from a previous connection.
        for scope in activeScopes {
            _ = try await callRaw(method: "subscribe", paramsJSON: scope.wireJSON)
        }
    }

    /// Closes the connection, failing all pending calls and ending open
    /// notification streams. Recorded subscription scopes are retained and
    /// re-issued on the next ``connect()``.
    public func disconnect() {
        webSocket?.cancel(with: .goingAway, reason: nil)
        handleDisconnect(error: CancellationError())
    }

    private func handleDisconnect(error: Error) {
        webSocket = nil
        receiveLoop?.cancel()
        receiveLoop = nil
        keepaliveLoop?.cancel()
        keepaliveLoop = nil
        state = .disconnected
        for (_, continuation) in pending {
            continuation.resume(throwing: error)
        }
        pending.removeAll()
        // End notification streams so consumers observe the drop and can
        // resubscribe after reconnecting — otherwise their `for await`
        // loops would hang on a dead socket forever.
        for (_, continuation) in notificationContinuations {
            continuation.finish()
        }
        notificationContinuations.removeAll()
    }

    /// Periodic WebSocket pings: keep NAT/proxy hops (e.g. Cloudflare's
    /// ~100 s idle cutoff) from silently killing the connection, and turn a
    /// dead socket into a prompt, observable disconnect.
    private func runKeepaliveLoop(_ task: URLSessionWebSocketTask) async {
        while Task.isCancelled == false {
            try? await Task.sleep(nanoseconds: 30_000_000_000)
            guard Task.isCancelled == false, state == .connected, webSocket === task else { return }
            let alive = await withCheckedContinuation { continuation in
                task.sendPing { error in
                    continuation.resume(returning: error == nil)
                }
            }
            if alive == false {
                if state != .disconnected {
                    handleDisconnect(error: KaspaError.malformed("websocket keepalive failed"))
                }
                return
            }
        }
    }

    private func runReceiveLoop(_ task: URLSessionWebSocketTask) async {
        while Task.isCancelled == false {
            do {
                let message = try await task.receive()
                let data: Data
                switch message {
                case .string(let text): data = Data(text.utf8)
                case .data(let raw): data = raw
                @unknown default: continue
                }
                route(data)
            } catch {
                if state != .disconnected {
                    handleDisconnect(error: error)
                }
                return
            }
        }
    }

    private func route(_ message: Data) {
        guard let incoming = try? WrpcEnvelope.classify(message) else { return }
        switch incoming {
        case .response(let id, let params):
            pending.removeValue(forKey: id)?.resume(returning: params)
        case .failure(let id, let error):
            pending.removeValue(forKey: id)?.resume(throwing: error)
        case .notification(let method, let params):
            let notification = KaspaNotification.parse(method: method, params: params)
            for continuation in notificationContinuations.values {
                continuation.yield(notification)
            }
        case .unknown:
            break
        }
    }

    // MARK: Core call

    private func callRaw(method: String, paramsJSON: Data) async throws -> Data {
        guard let webSocket, state == .connected else {
            throw KaspaError.malformed("rpc client is not connected")
        }
        let id = nextId
        nextId += 1
        let frame = WrpcEnvelope.encodeRequest(id: id, method: method, paramsJSON: paramsJSON)

        return try await withCheckedThrowingContinuation { continuation in
            pending[id] = continuation
            webSocket.send(.string(String(decoding: frame, as: UTF8.self))) { [weak self] error in
                guard let error else { return }
                Task { await self?.failPending(id: id, error: error) }
            }
        }
    }

    private func failPending(id: UInt64, error: Error) {
        pending.removeValue(forKey: id)?.resume(throwing: error)
    }

    /// Generic typed call.
    public func call<Request: Encodable, Response: Decodable>(
        _ method: String,
        _ request: Request,
        expecting: Response.Type = Response.self
    ) async throws -> Response {
        let params = try JSONEncoder().encode(request)
        let result = try await callRaw(method: method, paramsJSON: params)
        return try JSONDecoder().decode(Response.self, from: result)
    }

    private struct Empty: Codable {}

    // MARK: Notifications

    /// A stream of parsed chain notifications. Multiple streams may be open;
    /// each receives every notification.
    public func notifications() -> AsyncStream<KaspaNotification> {
        let id = UUID()
        return AsyncStream { continuation in
            notificationContinuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeNotificationContinuation(id) }
            }
        }
    }

    private func removeNotificationContinuation(_ id: UUID) {
        notificationContinuations.removeValue(forKey: id)
    }

    /// Starts a subscription; automatically re-issued after ``connect()``.
    public func subscribe(_ scope: SubscriptionScope) async throws {
        _ = try await callRaw(method: "subscribe", paramsJSON: scope.wireJSON)
        activeScopes.insert(scope)
    }

    /// Cancels a subscription and stops re-issuing it on reconnect.
    public func unsubscribe(_ scope: SubscriptionScope) async throws {
        _ = try await callRaw(method: "unsubscribe", paramsJSON: scope.wireJSON)
        activeScopes.remove(scope)
    }

    // MARK: Wallet API surface

    /// Round-trips a `ping` to verify the connection is live.
    public func ping() async throws {
        let _: Empty = try await call("ping", Empty())
    }

    /// Fetches node version, network id, sync state, and capabilities.
    public func serverInfo() async throws -> GetServerInfoResponse {
        try await call("getServerInfo", Empty())
    }

    /// Fetches current block DAG state (tips, sink, virtual DAA score,
    /// pruning point).
    public func blockDagInfo() async throws -> GetBlockDagInfoResponse {
        try await call("getBlockDagInfo", Empty())
    }

    /// Returns the confirmed balance of `address` in sompi.
    public func balance(address: String) async throws -> Sompi {
        struct Request: Encodable { let address: String }
        struct Response: Decodable { let balance: UInt64 }
        let response: Response = try await call("getBalanceByAddress", Request(address: address))
        return response.balance
    }

    /// Returns balances for multiple addresses in a single call.
    public func balances(addresses: [String]) async throws -> [RpcBalancesByAddressesEntry] {
        struct Request: Encodable { let addresses: [String] }
        struct Response: Decodable { let entries: [RpcBalancesByAddressesEntry] }
        let response: Response = try await call("getBalancesByAddresses", Request(addresses: addresses))
        return response.entries
    }

    /// Returns the spendable UTXO set for the given addresses.
    /// Requires the node to run with `--utxoindex`.
    public func utxos(addresses: [String]) async throws -> [RpcUtxosByAddressesEntry] {
        struct Request: Encodable { let addresses: [String] }
        struct Response: Decodable { let entries: [RpcUtxosByAddressesEntry] }
        let response: Response = try await call("getUtxosByAddresses", Request(addresses: addresses))
        return response.entries
    }

    /// Fetches the node's current feerate buckets (priority / normal / low).
    public func feeEstimate() async throws -> RpcFeeEstimate {
        struct Response: Decodable { let estimate: RpcFeeEstimate }
        let response: Response = try await call("getFeeEstimate", Empty())
        return response.estimate
    }

    /// Submits a signed transaction; returns its transaction id.
    public func submit(transaction: Transaction, allowOrphan: Bool = false) async throws -> String {
        struct Request: Encodable {
            let transaction: RpcTransaction
            let allowOrphan: Bool
        }
        struct Response: Decodable { let transactionId: String }
        let response: Response = try await call(
            "submitTransaction",
            Request(transaction: RpcTransaction(transaction), allowOrphan: allowOrphan)
        )
        return response.transactionId
    }

    /// Returns the virtual selected-parent chain changes since `startHash`
    /// (added/removed chain blocks, optionally with accepted transaction ids).
    public func virtualChain(
        fromBlock startHash: String,
        includeAcceptedTransactionIds: Bool = true
    ) async throws -> GetVirtualChainFromBlockResponse {
        struct Request: Encodable {
            let startHash: String
            let includeAcceptedTransactionIds: Bool
        }
        return try await call(
            "getVirtualChainFromBlock",
            Request(startHash: startHash, includeAcceptedTransactionIds: includeAcceptedTransactionIds)
        )
    }
}
