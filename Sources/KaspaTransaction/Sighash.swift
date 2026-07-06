import Foundation
import KaspaCore
import KaspaHashing
import KaspaScript

/// Signature hash type — a clean bitfield, unlike Bitcoin
/// (rusty-kaspa `consensus/core/src/hashing/sighash_type.rs`).
public struct SigHashType: RawRepresentable, Hashable, Sendable {
    /// The raw sighash-type byte appended to a signature.
    public let rawValue: UInt8

    /// Wraps a raw sighash-type byte (validate with ``isStandard``).
    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    /// Signs all inputs and all outputs.
    public static let all = SigHashType(rawValue: 0b0000_0001)
    /// Signs all inputs and no outputs.
    public static let none = SigHashType(rawValue: 0b0000_0010)
    /// Signs all inputs and only the output at the input's index.
    public static let single = SigHashType(rawValue: 0b0000_0100)
    /// Flag bit combined with a base type to sign only this input.
    public static let anyoneCanPayFlag: UInt8 = 0b1000_0000
    /// ``all`` combined with ``anyoneCanPayFlag``.
    public static let allAnyoneCanPay = SigHashType(rawValue: 0b1000_0001)
    /// ``none`` combined with ``anyoneCanPayFlag``.
    public static let noneAnyoneCanPay = SigHashType(rawValue: 0b1000_0010)
    /// ``single`` combined with ``anyoneCanPayFlag``.
    public static let singleAnyoneCanPay = SigHashType(rawValue: 0b1000_0100)

    private static let mask: UInt8 = 0b0000_0111

    /// Whether only the signing input is committed (ANYONECANPAY set).
    public var isAnyoneCanPay: Bool { rawValue & Self.anyoneCanPayFlag != 0 }
    /// Whether the base type is ``all``.
    public var isAll: Bool { rawValue & Self.mask == Self.all.rawValue }
    /// Whether the base type is ``none``.
    public var isNone: Bool { rawValue & Self.mask == Self.none.rawValue }
    /// Whether the base type is ``single``.
    public var isSingle: Bool { rawValue & Self.mask == Self.single.rawValue }

    /// Only these six values are consensus-valid.
    public var isStandard: Bool {
        [1, 2, 4, 129, 130, 132].contains(rawValue)
    }
}

/// Memoized sighash sub-hashes, shared across inputs of one signing session
/// (rusty-kaspa `SigHashReusedValuesUnsync`). All inputs must be signed with
/// the same tx snapshot; the cache is hash-type-aware per rusty-kaspa
/// semantics (zero-hash short-circuits happen before cache access).
public struct SighashCache: Sendable {
    var previousOutputsHash: Hash32?
    var sequencesHash: Hash32?
    var sigOpCountsHash: Hash32?
    var outputsHash: Hash32?
    var payloadHash: Hash32?

    /// Creates an empty cache for one signing session.
    public init() {}
}

/// BIP-143-like signature hashing with keyed BLAKE2b
/// (rusty-kaspa `consensus/core/src/hashing/sighash.rs`).
public enum Sighash {
    /// The 32-byte Schnorr signing hash for one input. `utxos[i]` must be
    /// the entry spent by `tx.inputs[i]`.
    public static func schnorrSignatureHash(
        tx: Transaction,
        inputIndex: Int,
        hashType: SigHashType = .all,
        utxos: [UtxoEntry],
        cache: inout SighashCache
    ) throws -> Hash32 {
        guard tx.inputs.indices.contains(inputIndex), utxos.count == tx.inputs.count else {
            throw KaspaError.malformed("input index or utxo count mismatch")
        }
        let input = tx.inputs[inputIndex]
        let utxo = utxos[inputIndex]

        var hasher = KaspaHasher(.transactionSigningHash)
        hasher.writeUInt16(tx.version)
        hasher.writeHash(previousOutputsHash(tx: tx, hashType: hashType, cache: &cache))
        hasher.writeHash(sequencesHash(tx: tx, hashType: hashType, cache: &cache))
        if tx.version < 1 {
            hasher.writeHash(sigOpCountsHash(tx: tx, hashType: hashType, cache: &cache))
        }

        TxHashing.writeOutpoint(into: &hasher, outpoint: input.previousOutpoint)
        writeScriptPublicKey(into: &hasher, utxo.scriptPublicKey)
        hasher.writeUInt64(utxo.amount)
        hasher.writeUInt64(input.sequence)
        if tx.version < 1 {
            hasher.writeUInt8(input.sigOpCount)
        }

        hasher.writeHash(outputsHash(tx: tx, hashType: hashType, inputIndex: inputIndex, cache: &cache))
        hasher.writeUInt64(tx.lockTime)
        hasher.writeRawBytes(tx.subnetworkId.bytes)
        hasher.writeUInt64(tx.gas)
        hasher.writeHash(payloadHash(tx: tx, cache: &cache))
        hasher.writeUInt8(hashType.rawValue)
        return hasher.finalize()
    }

    /// The Schnorr signing hash for one input using a fresh, private cache.
    public static func schnorrSignatureHash(
        tx: Transaction,
        inputIndex: Int,
        hashType: SigHashType = .all,
        utxos: [UtxoEntry]
    ) throws -> Hash32 {
        var cache = SighashCache()
        return try schnorrSignatureHash(tx: tx, inputIndex: inputIndex, hashType: hashType, utxos: utxos, cache: &cache)
    }

    /// ECDSA signing hash: the Schnorr sighash wrapped in the
    /// `TransactionSigningHashECDSA` SHA-256 domain.
    public static func ecdsaSignatureHash(
        tx: Transaction,
        inputIndex: Int,
        hashType: SigHashType = .all,
        utxos: [UtxoEntry],
        cache: inout SighashCache
    ) throws -> Hash32 {
        let schnorrHash = try schnorrSignatureHash(
            tx: tx, inputIndex: inputIndex, hashType: hashType, utxos: utxos, cache: &cache
        )
        return EcdsaSigningHash.hash(schnorrHash.bytes)
    }

    // MARK: - Reused sub-hashes

    private static func previousOutputsHash(tx: Transaction, hashType: SigHashType, cache: inout SighashCache) -> Hash32 {
        if hashType.isAnyoneCanPay { return .zero }
        if let cached = cache.previousOutputsHash { return cached }
        var hasher = KaspaHasher(.transactionSigningHash)
        for input in tx.inputs {
            TxHashing.writeOutpoint(into: &hasher, outpoint: input.previousOutpoint)
        }
        let hash = hasher.finalize()
        cache.previousOutputsHash = hash
        return hash
    }

    private static func sequencesHash(tx: Transaction, hashType: SigHashType, cache: inout SighashCache) -> Hash32 {
        if hashType.isSingle || hashType.isAnyoneCanPay || hashType.isNone { return .zero }
        if let cached = cache.sequencesHash { return cached }
        var hasher = KaspaHasher(.transactionSigningHash)
        for input in tx.inputs {
            hasher.writeUInt64(input.sequence)
        }
        let hash = hasher.finalize()
        cache.sequencesHash = hash
        return hash
    }

    private static func sigOpCountsHash(tx: Transaction, hashType: SigHashType, cache: inout SighashCache) -> Hash32 {
        if hashType.isAnyoneCanPay { return .zero }
        if let cached = cache.sigOpCountsHash { return cached }
        var hasher = KaspaHasher(.transactionSigningHash)
        for input in tx.inputs {
            hasher.writeUInt8(input.sigOpCount)
        }
        let hash = hasher.finalize()
        cache.sigOpCountsHash = hash
        return hash
    }

    private static func outputsHash(tx: Transaction, hashType: SigHashType, inputIndex: Int, cache: inout SighashCache) -> Hash32 {
        if hashType.isNone { return .zero }

        if hashType.isSingle {
            // Only the output matching this input's index; zero if absent.
            guard tx.outputs.indices.contains(inputIndex) else { return .zero }
            var hasher = KaspaHasher(.transactionSigningHash)
            writeOutput(into: &hasher, tx.outputs[inputIndex], version: tx.version)
            return hasher.finalize() // not cached: depends on the input index
        }

        if let cached = cache.outputsHash { return cached }
        var hasher = KaspaHasher(.transactionSigningHash)
        for output in tx.outputs {
            writeOutput(into: &hasher, output, version: tx.version)
        }
        let hash = hasher.finalize()
        cache.outputsHash = hash
        return hash
    }

    private static func payloadHash(tx: Transaction, cache: inout SighashCache) -> Hash32 {
        if tx.subnetworkId.isNative && tx.payload.isEmpty { return .zero }
        if let cached = cache.payloadHash { return cached }
        var hasher = KaspaHasher(.transactionSigningHash)
        hasher.writeVarBytes(tx.payload)
        let hash = hasher.finalize()
        cache.payloadHash = hash
        return hash
    }

    private static func writeOutput(into hasher: inout KaspaHasher, _ output: TransactionOutput, version: UInt16) {
        hasher.writeUInt64(output.value)
        writeScriptPublicKey(into: &hasher, output.scriptPublicKey)
        // v1 commits each output's covenant binding into the sighash.
        if version >= 1 {
            hasher.writeBool(output.covenant != nil)
            if let covenant = output.covenant {
                hasher.writeUInt16(covenant.authorizingInput)
                hasher.writeHash(covenant.covenantId)
            }
        }
    }

    private static func writeScriptPublicKey(into hasher: inout KaspaHasher, _ scriptPublicKey: ScriptPublicKey) {
        hasher.writeUInt16(scriptPublicKey.version)
        hasher.writeVarBytes(scriptPublicKey.script)
    }
}
