import Foundation
import KaspaCore
import KaspaHashing
import KaspaScript

/// Consensus constants (rusty-kaspa `consensus/core/src/constants.rs`).
public enum TxConstants {
    /// Standard payment transaction version (BLAKE2b id, sig-op counts).
    public static let version: UInt16 = 0
    /// Toccata transaction version (BLAKE3 id, covenants, compute budgets).
    /// The highest version consensus accepts.
    public static let versionToccata: UInt16 = 1
    /// Maximum sequence value; marks an input as final and bypasses CLTV.
    public static let sequenceFinal = UInt64.max
    /// `lock_time` values below this threshold are DAA scores; above it,
    /// UNIX timestamps in milliseconds.
    public static let lockTimeThreshold: UInt64 = 500_000_000_000
    /// Bit in a sequence value that disables relative lock time (CSV).
    public static let sequenceLockTimeDisabled: UInt64 = 1 << 63
    /// Highest script public key version consensus accepts.
    public static let maxScriptPublicKeyVersion: UInt16 = 0
    /// Sentinel DAA score for a UTXO not yet accepted into the chain.
    public static let unacceptedDaaScore = UInt64.max
}

/// 20-byte subnetwork identifier (rusty-kaspa `consensus/core/src/subnets.rs`).
public struct SubnetworkId: Hashable, Sendable {
    /// Length of a subnetwork id in bytes.
    public static let byteCount = 20

    /// The raw 20-byte identifier.
    public let bytes: Data

    /// Creates a subnetwork id, validating the byte length.
    public init(_ bytes: Data) throws {
        guard bytes.count == Self.byteCount else {
            throw KaspaError.invalidLength(expected: Self.byteCount, actual: bytes.count)
        }
        self.bytes = bytes
    }

    private init(byte: UInt8) {
        var bytes = Data(repeating: 0, count: Self.byteCount)
        bytes[0] = byte
        self.bytes = bytes
    }

    /// `SUBNETWORK_ID_NATIVE` — ordinary transactions.
    public static let native = SubnetworkId(byte: 0)
    /// `SUBNETWORK_ID_COINBASE` — coinbase transactions.
    public static let coinbase = SubnetworkId(byte: 1)
    /// `SUBNETWORK_ID_REGISTRY`.
    public static let registry = SubnetworkId(byte: 2)

    /// Whether this is the native (ordinary-transaction) subnetwork.
    public var isNative: Bool { self == .native }
}

/// Reference to a UTXO being spent.
public struct TransactionOutpoint: Hashable, Sendable {
    /// Id of the transaction that created the spent output.
    public let transactionId: Hash32
    /// Index of the spent output within that transaction.
    public let index: UInt32

    /// Creates an outpoint referencing a specific UTXO.
    public init(transactionId: Hash32, index: UInt32) {
        self.transactionId = transactionId
        self.index = index
    }
}

/// A transaction input.
///
/// The compute commitment is version-dependent (rusty-kaspa
/// `ComputeCommit`): v0 inputs carry `sigOpCount` (and must have
/// `computeBudget == 0`); v1 inputs carry `computeBudget` (and
/// `sigOpCount` is ignored by consensus).
public struct TransactionInput: Sendable, Hashable {
    /// The UTXO this input spends.
    public let previousOutpoint: TransactionOutpoint
    /// The unlocking (signature) script.
    public var signatureScript: Data
    /// Sequence field carrying relative lock time and finality semantics.
    public var sequence: UInt64
    /// Number of signature operations in the unlocking path (v0 compute
    /// commitment). 1 for standard P2PK spends.
    public var sigOpCount: UInt8
    /// Committed script-execution budget in compute-budget units of
    /// 10 000 script units each (v1 compute commitment).
    public var computeBudget: UInt16

    /// Creates a transaction input.
    public init(
        previousOutpoint: TransactionOutpoint,
        signatureScript: Data = Data(),
        sequence: UInt64 = 0,
        sigOpCount: UInt8 = 1,
        computeBudget: UInt16 = 0
    ) {
        self.previousOutpoint = previousOutpoint
        self.signatureScript = signatureScript
        self.sequence = sequence
        self.sigOpCount = sigOpCount
        self.computeBudget = computeBudget
    }
}

/// A transaction output.
public struct TransactionOutput: Sendable, Hashable {
    /// Output amount in sompi.
    public var value: Sompi
    /// The locking script.
    public var scriptPublicKey: ScriptPublicKey
    /// Covenant binding (v1 only; consensus rejects v0 outputs carrying one).
    public var covenant: CovenantBinding?

    /// Creates a transaction output.
    public init(value: Sompi, scriptPublicKey: ScriptPublicKey, covenant: CovenantBinding? = nil) {
        self.value = value
        self.scriptPublicKey = scriptPublicKey
        self.covenant = covenant
    }
}

/// The UTXO entry backing an input — required for signing (BIP-143-style)
/// and for storage-mass calculation.
public struct UtxoEntry: Sendable, Hashable {
    /// The UTXO amount in sompi.
    public let amount: Sompi
    /// The UTXO's locking script.
    public let scriptPublicKey: ScriptPublicKey
    /// DAA score of the block that created the UTXO.
    public let blockDaaScore: UInt64
    /// Whether the UTXO originates from a coinbase transaction.
    public let isCoinbase: Bool
    /// The covenant this UTXO belongs to, if any (Toccata; absent on
    /// pre-Toccata nodes and ordinary outputs).
    public let covenantId: Hash32?

    /// Creates a UTXO entry backing a transaction input.
    public init(
        amount: Sompi,
        scriptPublicKey: ScriptPublicKey,
        blockDaaScore: UInt64 = 0,
        isCoinbase: Bool = false,
        covenantId: Hash32? = nil
    ) {
        self.amount = amount
        self.scriptPublicKey = scriptPublicKey
        self.blockDaaScore = blockDaaScore
        self.isCoinbase = isCoinbase
        self.covenantId = covenantId
    }
}

/// A Kaspa transaction (versions 0 and 1)
/// (rusty-kaspa `consensus/core/src/tx.rs`).
public struct Transaction: Sendable, Hashable {
    /// Transaction version (0, or 1 for Toccata).
    public var version: UInt16
    /// The inputs being spent.
    public var inputs: [TransactionInput]
    /// The outputs being created.
    public var outputs: [TransactionOutput]
    /// Absolute lock time (DAA score or UNIX-ms timestamp).
    public var lockTime: UInt64
    /// The subnetwork this transaction belongs to.
    public var subnetworkId: SubnetworkId
    /// Gas budget for subnetwork execution (0 for native transactions).
    public var gas: UInt64
    /// Arbitrary payload bytes.
    public var payload: Data
    /// KIP-9 storage-mass commitment. Committed by `hash()` (when > 0)
    /// but never part of the transaction ID.
    public var mass: UInt64

    /// Creates a transaction.
    public init(
        version: UInt16 = TxConstants.version,
        inputs: [TransactionInput],
        outputs: [TransactionOutput],
        lockTime: UInt64 = 0,
        subnetworkId: SubnetworkId = .native,
        gas: UInt64 = 0,
        payload: Data = Data(),
        mass: UInt64 = 0
    ) {
        self.version = version
        self.inputs = inputs
        self.outputs = outputs
        self.lockTime = lockTime
        self.subnetworkId = subnetworkId
        self.gas = gas
        self.payload = payload
        self.mass = mass
    }

    /// Whether this is a coinbase transaction.
    public var isCoinbase: Bool { subnetworkId == .coinbase }

    /// The transaction ID (signature-independent, stable).
    ///
    /// v0: keyed-BLAKE2b `TransactionID` over the serialization with
    /// signature scripts emptied and the mass commit excluded.
    /// v1 (Toccata): keyed-BLAKE3
    /// `TransactionV1Id( PayloadDigest(payload) ‖ TransactionRest(rest) )`
    /// where `rest` additionally excludes the payload — so the compute
    /// budget and mass never enter the id, but covenant bindings do.
    public func id() throws -> Hash32 {
        switch version {
        case 0:
            var hasher = KaspaHasher(.transactionID)
            TxHashing.writeTransaction(into: &hasher, tx: self, flags: [.excludeSignatureScript, .excludeMassCommit])
            return hasher.finalize()
        case TxConstants.versionToccata:
            var rest = KaspaBlake3Hasher(.transactionRest)
            TxHashing.writeTransaction(
                into: &rest, tx: self,
                flags: [.excludePayload, .excludeSignatureScript, .excludeMassCommit]
            )
            var hasher = KaspaBlake3Hasher(.transactionV1Id)
            hasher.writeHash(TxHashing.payloadDigest(payload))
            hasher.writeHash(rest.finalize())
            return hasher.finalize()
        default:
            throw KaspaError.invalidVersion(UInt8(truncatingIfNeeded: version))
        }
    }

    /// The BLAKE3 digest of the v1 serialization *without* payload — the
    /// second preimage half of the v1 transaction id
    /// (`id = BLAKE3_TransactionV1Id(payloadDigest ‖ restDigest)`).
    ///
    /// Covenant scripts that prove a parent transaction's payload on-stack
    /// (KaspaCovenantKit) need this digest as a witness item.
    public func v1RestDigest() throws -> Hash32 {
        guard version == TxConstants.versionToccata else {
            throw KaspaError.invalidVersion(UInt8(truncatingIfNeeded: version))
        }
        var rest = KaspaBlake3Hasher(.transactionRest)
        TxHashing.writeTransaction(
            into: &rest, tx: self,
            flags: [.excludePayload, .excludeSignatureScript, .excludeMassCommit]
        )
        return rest.finalize()
    }

    /// The transaction hash (commits to signatures, the mass field, and for
    /// v1 the per-input compute budgets).
    public func hash() -> Hash32 {
        var hasher = KaspaHasher(.transactionHash)
        TxHashing.writeTransaction(into: &hasher, tx: self, flags: [])
        return hasher.finalize()
    }
}
