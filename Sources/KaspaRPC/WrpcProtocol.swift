import Foundation
import KaspaCore

/// The wRPC JSON wire protocol (workflow-rpc `SerdeJson` encoding),
/// verified live against a v2.0.1 mainnet node:
///
/// - Request:      `{"id":N,"method":"<camelCase>","params":<object>}`
/// - Success:      `{"id":N,"method":"<same>","params":<result>}`
/// - Error:        `{"id":N,"method":"<same>","error":{"code","message","data"}}`
/// - Notification: `{"method":"<event>Notification","params":{"<PascalCaseEvent>":{…}}}`
/// - Subscribe:    method `"subscribe"`, params = PascalCase-tagged scope,
///   e.g. `{"VirtualDaaScoreChanged":{}}` → result `{"id":<listenerId>}`.
enum WrpcEnvelope {
    struct IncomingHeader: Decodable {
        let id: UInt64?
        let method: String?
        let error: RpcError?
    }

    /// Classified incoming message.
    enum Incoming {
        case response(id: UInt64, params: Data)
        case failure(id: UInt64, error: RpcError)
        case notification(method: String, params: Data)
        case unknown
    }

    static func encodeRequest(id: UInt64, method: String, paramsJSON: Data) -> Data {
        var out = Data(#"{"id":"#.utf8)
        out.append(Data(String(id).utf8))
        out.append(Data(#","method":""#.utf8))
        out.append(Data(method.utf8))
        out.append(Data(#"","params":"#.utf8))
        out.append(paramsJSON)
        out.append(Data("}".utf8))
        return out
    }

    static func classify(_ message: Data) throws -> Incoming {
        let header = try JSONDecoder().decode(IncomingHeader.self, from: message)
        let params = try extractTopLevelField("params", from: message)

        if let id = header.id {
            if let error = header.error {
                return .failure(id: id, error: error)
            }
            return .response(id: id, params: params ?? Data("null".utf8))
        }
        if let method = header.method, let params {
            return .notification(method: method, params: params)
        }
        return .unknown
    }

    /// Extracts a top-level JSON field's raw bytes so payloads can be decoded
    /// lazily with their concrete `Decodable` types.
    static func extractTopLevelField(_ field: String, from message: Data) throws -> Data? {
        let object = try JSONSerialization.jsonObject(with: message)
        guard let dictionary = object as? [String: Any], let value = dictionary[field] else {
            return nil
        }
        if value is NSNull { return Data("null".utf8) }
        return try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed])
    }
}

/// Subscription scopes (rusty-kaspa `notify/src/scope.rs`; wire form is the
/// PascalCase externally-tagged serde enum).
public enum SubscriptionScope: Hashable, Sendable {
    /// Every block added to the DAG.
    case blockAdded
    /// Changes to the virtual selected-parent chain, optionally carrying the
    /// accepted transaction ids.
    case virtualChainChanged(includeAcceptedTransactionIds: Bool)
    /// UTXO additions/removals for the given addresses (needs `--utxoindex`).
    case utxosChanged(addresses: [String])
    /// The sink block's blue score changed.
    case sinkBlueScoreChanged
    /// The virtual DAA score changed (roughly once per second).
    case virtualDaaScoreChanged
    /// A new block template became available (for miners).
    case newBlockTemplate
    /// A finality conflict was detected.
    case finalityConflict
    /// A previously reported finality conflict was resolved.
    case finalityConflictResolved
    /// The UTXO set was replaced at a new pruning point.
    case pruningPointUtxoSetOverride

    /// The `params` object for `subscribe`/`unsubscribe`.
    var wireObject: [String: Any] {
        switch self {
        case .blockAdded:
            ["BlockAdded": [String: Any]()]
        case .virtualChainChanged(let includeAcceptedTransactionIds):
            ["VirtualChainChanged": ["includeAcceptedTransactionIds": includeAcceptedTransactionIds]]
        case .utxosChanged(let addresses):
            ["UtxosChanged": ["addresses": addresses]]
        case .sinkBlueScoreChanged:
            ["SinkBlueScoreChanged": [String: Any]()]
        case .virtualDaaScoreChanged:
            ["VirtualDaaScoreChanged": [String: Any]()]
        case .newBlockTemplate:
            ["NewBlockTemplate": [String: Any]()]
        case .finalityConflict:
            ["FinalityConflict": [String: Any]()]
        case .finalityConflictResolved:
            ["FinalityConflictResolved": [String: Any]()]
        case .pruningPointUtxoSetOverride:
            ["PruningPointUtxoSetOverride": [String: Any]()]
        }
    }

    var wireJSON: Data {
        try! JSONSerialization.data(withJSONObject: wireObject)
    }
}

/// Parsed chain notifications. Payloads arrive as
/// `{"<PascalCaseEvent>": {…}}` under a `"<event>Notification"` method.
public enum KaspaNotification: Sendable {
    /// The virtual DAA score reached the given value.
    case virtualDaaScoreChanged(UInt64)
    /// The sink block's blue score reached the given value.
    case sinkBlueScoreChanged(UInt64)
    /// UTXOs were added and/or removed for subscribed addresses.
    case utxosChanged(added: [RpcUtxosByAddressesEntry], removed: [RpcUtxosByAddressesEntry])
    /// The virtual selected-parent chain changed.
    case virtualChainChanged(GetVirtualChainFromBlockResponse)
    /// A block was added to the DAG.
    case blockAdded
    /// A new block template is available.
    case newBlockTemplate
    /// The UTXO set was replaced at a new pruning point.
    case pruningPointUtxoSetOverride
    /// A finality conflict was detected.
    case finalityConflict
    /// A finality conflict was resolved.
    case finalityConflictResolved
    /// A notification this SDK version doesn't parse.
    case raw(method: String, payload: Data)

    static func parse(method: String, params: Data) -> KaspaNotification {
        struct DaaPayload: Decodable { let virtualDaaScore: UInt64 }
        struct BlueScorePayload: Decodable { let sinkBlueScore: UInt64 }
        struct UtxosPayload: Decodable {
            let added: [RpcUtxosByAddressesEntry]
            let removed: [RpcUtxosByAddressesEntry]
        }

        func payload<T: Decodable>(_ key: String, as type: T.Type) -> T? {
            // `try?` flattens the optional-returning throwing call.
            guard let inner = try? WrpcEnvelope.extractTopLevelField(key, from: params) else {
                return nil
            }
            return try? JSONDecoder().decode(T.self, from: inner)
        }

        switch method {
        case "virtualDaaScoreChangedNotification":
            if let value = payload("VirtualDaaScoreChanged", as: DaaPayload.self) {
                return .virtualDaaScoreChanged(value.virtualDaaScore)
            }
        case "sinkBlueScoreChangedNotification":
            if let value = payload("SinkBlueScoreChanged", as: BlueScorePayload.self) {
                return .sinkBlueScoreChanged(value.sinkBlueScore)
            }
        case "utxosChangedNotification":
            if let value = payload("UtxosChanged", as: UtxosPayload.self) {
                return .utxosChanged(added: value.added, removed: value.removed)
            }
        case "virtualChainChangedNotification":
            if let value = payload("VirtualChainChanged", as: GetVirtualChainFromBlockResponse.self) {
                return .virtualChainChanged(value)
            }
        case "blockAddedNotification":
            return .blockAdded
        case "newBlockTemplateNotification":
            return .newBlockTemplate
        case "pruningPointUtxoSetOverrideNotification":
            return .pruningPointUtxoSetOverride
        case "finalityConflictNotification":
            return .finalityConflict
        case "finalityConflictResolvedNotification":
            return .finalityConflictResolved
        default:
            break
        }
        return .raw(method: method, payload: params)
    }
}
