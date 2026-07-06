import Foundation
import KaspaCore
import KaspaScript
import KaspaTransaction

/// Wire models for Kaspa's wRPC JSON protocol (rusty-kaspa `rpc/core/src/model`,
/// serde camelCase). Shapes verified against a live v2.0.1 mainnet node.

/// A node-reported RPC error (the `error` object of a wRPC failure).
public struct RpcError: Error, Codable, Sendable {
    public let code: Int
    public let message: String
}

/// Reference to a specific output of a prior transaction.
public struct RpcOutpoint: Codable, Sendable, Hashable {
    public let transactionId: String
    public let index: UInt32

    public init(transactionId: String, index: UInt32) {
        self.transactionId = transactionId
        self.index = index
    }
}

/// UTXO entry payload. `scriptPublicKey` travels as the hex string
/// `<version u16 BE><script>` (e.g. `"0000" + "20…ac"`).
public struct RpcUtxoEntryData: Codable, Sendable, Hashable {
    public let amount: UInt64
    public let scriptPublicKey: String
    public let blockDaaScore: UInt64
    public let isCoinbase: Bool
    /// Toccata: the covenant the UTXO belongs to. Absent on pre-Toccata
    /// nodes and covenant-free entries (`#[serde(default)]` in Rust).
    public let covenantId: String?

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        amount = try container.decode(UInt64.self, forKey: .amount)
        scriptPublicKey = try container.decode(String.self, forKey: .scriptPublicKey)
        blockDaaScore = try container.decode(UInt64.self, forKey: .blockDaaScore)
        isCoinbase = try container.decode(Bool.self, forKey: .isCoinbase)
        covenantId = try container.decodeIfPresent(String.self, forKey: .covenantId)
    }

    /// Bridge to the consensus type.
    public func utxoEntry() throws -> UtxoEntry {
        try UtxoEntry(
            amount: amount,
            scriptPublicKey: ScriptPublicKey(hexString: scriptPublicKey),
            blockDaaScore: blockDaaScore,
            isCoinbase: isCoinbase,
            covenantId: covenantId.map(Hash32.init(hexString:))
        )
    }
}

/// One element of `getUtxosByAddresses` / `UtxosChanged` payloads.
public struct RpcUtxosByAddressesEntry: Codable, Sendable, Hashable {
    public let address: String?
    public let outpoint: RpcOutpoint
    public let utxoEntry: RpcUtxoEntryData
}

// MARK: - Transaction submission

/// Wire representation of a transaction input for submission.
public struct RpcTransactionInput: Codable, Sendable {
    public let previousOutpoint: RpcOutpoint
    public let signatureScript: String
    public let sequence: UInt64
    public let sigOpCount: UInt8
    public let computeBudget: UInt16

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        previousOutpoint = try container.decode(RpcOutpoint.self, forKey: .previousOutpoint)
        signatureScript = try container.decode(String.self, forKey: .signatureScript)
        sequence = try container.decode(UInt64.self, forKey: .sequence)
        sigOpCount = try container.decode(UInt8.self, forKey: .sigOpCount)
        // `#[serde(default)]` on pre-Toccata nodes.
        computeBudget = try container.decodeIfPresent(UInt16.self, forKey: .computeBudget) ?? 0
    }

    /// Converts a consensus ``TransactionInput`` to its wire form.
    public init(_ input: TransactionInput) {
        previousOutpoint = RpcOutpoint(
            transactionId: input.previousOutpoint.transactionId.hexString,
            index: input.previousOutpoint.index
        )
        signatureScript = input.signatureScript.hexString
        sequence = input.sequence
        sigOpCount = input.sigOpCount
        computeBudget = input.computeBudget
    }
}

/// Covenant binding on a wire output (Toccata; absent pre-Toccata).
public struct RpcCovenantBinding: Codable, Sendable, Hashable {
    public let authorizingInput: UInt16
    public let covenantId: String

    /// Converts a consensus ``CovenantBinding`` to its wire form.
    public init(_ covenant: CovenantBinding) {
        authorizingInput = covenant.authorizingInput
        covenantId = covenant.covenantId.hexString
    }
}

/// Wire representation of a transaction output for submission.
public struct RpcTransactionOutput: Codable, Sendable {
    public let value: UInt64
    public let scriptPublicKey: String
    public let covenant: RpcCovenantBinding?

    /// Converts a consensus ``TransactionOutput`` to its wire form.
    public init(_ output: TransactionOutput) {
        value = output.value
        scriptPublicKey = output.scriptPublicKey.hexString
        covenant = output.covenant.map(RpcCovenantBinding.init)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        value = try container.decode(UInt64.self, forKey: .value)
        scriptPublicKey = try container.decode(String.self, forKey: .scriptPublicKey)
        covenant = try container.decodeIfPresent(RpcCovenantBinding.self, forKey: .covenant)
    }
}

/// Wire transaction. Emits both `mass` and `storageMass` (the node's serde
/// accepts either; both are exposed on reads).
public struct RpcTransaction: Codable, Sendable {
    public let version: UInt16
    public let inputs: [RpcTransactionInput]
    public let outputs: [RpcTransactionOutput]
    public let lockTime: UInt64
    public let subnetworkId: String
    public let gas: UInt64
    public let payload: String
    public let mass: UInt64
    public let storageMass: UInt64?

    /// Converts a consensus ``Transaction`` to its wire form for submission.
    public init(_ tx: Transaction) {
        version = tx.version
        inputs = tx.inputs.map(RpcTransactionInput.init)
        outputs = tx.outputs.map(RpcTransactionOutput.init)
        lockTime = tx.lockTime
        subnetworkId = tx.subnetworkId.bytes.hexString
        gas = tx.gas
        payload = tx.payload.hexString
        mass = tx.mass
        storageMass = tx.mass
    }
}

// MARK: - Node / DAG info

/// Response of `getServerInfo`: node identity, sync state, and capabilities.
public struct GetServerInfoResponse: Codable, Sendable {
    public let serverVersion: String
    public let networkId: String
    public let hasUtxoIndex: Bool
    public let isSynced: Bool
    public let virtualDaaScore: UInt64
    public let rpcApiVersion: Int
    public let rpcApiRevision: Int
}

/// Response of `getBlockDagInfo`: DAG tips, sink, scores, and pruning point.
public struct GetBlockDagInfoResponse: Codable, Sendable {
    public let networkName: String?
    public let blockCount: UInt64?
    public let headerCount: UInt64?
    public let tipHashes: [String]
    public let virtualDaaScore: UInt64
    public let pruningPointHash: String?
    public let virtualParentHashes: [String]?
    public let sink: String?
    public let difficulty: Double?
}

/// One address's balance from `getBalancesByAddresses` (nil if unknown).
public struct RpcBalancesByAddressesEntry: Codable, Sendable {
    public let address: String
    public let balance: UInt64?
}

// MARK: - Fees

/// A feerate (sompi/gram) paired with its estimated confirmation time.
public struct RpcFeerateBucket: Codable, Sendable {
    public let feerate: Double
    public let estimatedSeconds: Double
}

/// Fee-estimate buckets returned by `getFeeEstimate`.
public struct RpcFeeEstimate: Codable, Sendable {
    public let priorityBucket: RpcFeerateBucket
    public let normalBuckets: [RpcFeerateBucket]
    public let lowBuckets: [RpcFeerateBucket]

    /// The lowest available feerate (sompi/gram).
    public var lowestFeerate: Double {
        lowBuckets.last?.feerate ?? normalBuckets.last?.feerate ?? priorityBucket.feerate
    }
}

// MARK: - Virtual chain / accepted transactions

/// Transaction ids accepted by a given chain block.
public struct RpcAcceptedTransactionIds: Codable, Sendable {
    public let acceptingBlockHash: String
    public let acceptedTransactionIds: [String]
}

/// Response of `getVirtualChainFromBlock`: the chain reorg (removed/added
/// chain block hashes) plus optional accepted-transaction data.
public struct GetVirtualChainFromBlockResponse: Codable, Sendable {
    public let removedChainBlockHashes: [String]
    public let addedChainBlockHashes: [String]
    public let acceptedTransactionIds: [RpcAcceptedTransactionIds]?
}
