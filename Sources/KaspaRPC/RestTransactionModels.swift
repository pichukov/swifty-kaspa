import Foundation

/// Explorer-API transaction models (`api.kaspa.org` kaspa-rest-server,
/// snake_case JSON; shapes verified against the live service and its
/// OpenAPI spec). Some numeric fields travel as strings — decoded through
/// ``RestUInt64``.

/// A `UInt64` that may arrive as JSON string or number (the REST server
/// serializes DB bigints as strings, e.g. `mass`, `sig_op_count`).
public struct RestUInt64: Codable, Sendable, Hashable {
    public let value: UInt64

    public init(_ value: UInt64) {
        self.value = value
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let number = try? container.decode(UInt64.self) {
            value = number
        } else if let string = try? container.decode(String.self), let parsed = UInt64(string) {
            value = parsed
        } else {
            throw DecodingError.typeMismatch(
                UInt64.self,
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "expected unsigned integer or numeric string"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }
}

/// `TxInput` — with `resolve_previous_outpoints=light` the spent output's
/// address and amount are populated.
public struct RestTransactionInput: Decodable, Sendable {
    public let transactionId: String?
    public let index: UInt32?
    public let previousOutpointHash: String?
    public let previousOutpointIndex: RestUInt64?
    public let previousOutpointAddress: String?
    public let previousOutpointAmount: UInt64?
    public let signatureScript: String?
    public let sigOpCount: RestUInt64?
    public let computeBudget: RestUInt64?
    public let covenantId: String?

    enum CodingKeys: String, CodingKey {
        case transactionId = "transaction_id"
        case index
        case previousOutpointHash = "previous_outpoint_hash"
        case previousOutpointIndex = "previous_outpoint_index"
        case previousOutpointAddress = "previous_outpoint_address"
        case previousOutpointAmount = "previous_outpoint_amount"
        case signatureScript = "signature_script"
        case sigOpCount = "sig_op_count"
        case computeBudget = "compute_budget"
        case covenantId = "covenant_id"
    }
}

/// `TxOutput`.
public struct RestTransactionOutput: Decodable, Sendable {
    public let transactionId: String?
    public let index: UInt32?
    public let amount: UInt64
    public let scriptPublicKey: String?
    public let scriptPublicKeyAddress: String?
    public let scriptPublicKeyType: String?
    public let covenantAuthorizingInput: RestUInt64?
    public let covenantId: String?

    enum CodingKeys: String, CodingKey {
        case transactionId = "transaction_id"
        case index
        case amount
        case scriptPublicKey = "script_public_key"
        case scriptPublicKeyAddress = "script_public_key_address"
        case scriptPublicKeyType = "script_public_key_type"
        case covenantAuthorizingInput = "covenant_authorizing_input"
        case covenantId = "covenant_id"
    }
}

/// `TxModel` — one historical transaction with acceptance data.
public struct RestTransaction: Decodable, Sendable {
    public let subnetworkId: String?
    public let transactionId: String
    public let hash: String?
    public let mass: RestUInt64?
    public let payload: String?
    public let blockHash: [String]?
    /// Epoch milliseconds.
    public let blockTime: UInt64?
    public let version: UInt16?
    public let isAccepted: Bool?
    public let acceptingBlockHash: String?
    public let acceptingBlockBlueScore: UInt64?
    /// Epoch milliseconds.
    public let acceptingBlockTime: UInt64?
    public let inputs: [RestTransactionInput]?
    public let outputs: [RestTransactionOutput]?

    enum CodingKeys: String, CodingKey {
        case subnetworkId = "subnetwork_id"
        case transactionId = "transaction_id"
        case hash
        case mass
        case payload
        case blockHash = "block_hash"
        case blockTime = "block_time"
        case version
        case isAccepted = "is_accepted"
        case acceptingBlockHash = "accepting_block_hash"
        case acceptingBlockBlueScore = "accepting_block_blue_score"
        case acceptingBlockTime = "accepting_block_time"
        case inputs
        case outputs
    }
}

/// One page of address history plus the paging cursors from the
/// `X-Next-Page-Before`/`X-Next-Page-After` response headers.
public struct RestTransactionPage: Sendable {
    public let transactions: [RestTransaction]
    /// Pass as `before` to fetch the next (older) page; nil when exhausted.
    public let nextPageBefore: UInt64?
    /// Pass as `after` to fetch the next (newer) page; nil when exhausted.
    public let nextPageAfter: UInt64?
}

/// How much of each input's spent output to resolve server-side.
public enum RestPreviousOutpointResolution: String, Sendable {
    case no
    /// Address + amount only — enough for history/fee computation.
    case light
    /// The full previous `TxOutput`.
    case full
}
