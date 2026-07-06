import CryptoKit
import Foundation
import KaspaCore

/// Kaspa hash domains (rusty-kaspa `crypto/hashes/src/hashers.rs`).
///
/// Each domain is a keyed BLAKE2b-256 where the raw ASCII domain string is
/// the BLAKE2b key. (The ECDSA signing domain is SHA-256-based and lives in
/// ``EcdsaSigningHash``; PoW/MuHash/BLAKE3 domains are consensus- or
/// mining-only and intentionally omitted.)
public enum HashDomain: String, Sendable, CaseIterable {
    /// Domain for the full transaction hash (including witness data).
    case transactionHash = "TransactionHash"
    /// Domain for the transaction ID (excluding witness/signature data).
    case transactionID = "TransactionID"
    /// Domain for the Schnorr sighash signed over a transaction input.
    case transactionSigningHash = "TransactionSigningHash"
    /// Domain for the block header hash.
    case blockHash = "BlockHash"
    /// Domain for interior nodes of a merkle tree.
    case merkleBranchHash = "MerkleBranchHash"
    /// Domain for signing arbitrary personal messages.
    case personalMessageSigningHash = "PersonalMessageSigningHash"
    /// Domain for covenant identifiers.
    case covenantID = "CovenantID"

    /// The domain string as UTF-8 bytes, used as the BLAKE2b key.
    var keyBytes: [UInt8] { Array(rawValue.utf8) }
}

/// Kaspa BLAKE3 hash domains (rusty-kaspa `crypto/hashes/src/hashers.rs`
/// `blake3_hasher!`), introduced with Toccata for version-1 transactions.
///
/// Unlike the BLAKE2b domains, the ASCII domain string is right-zero-padded
/// to exactly 32 bytes and used as the BLAKE3 key
/// (`blake3::Hasher::new_keyed`). The `SeqCommit*` family is consensus-only
/// and intentionally omitted.
public enum Blake3Domain: String, Sendable, CaseIterable {
    /// Domain for the digest of a transaction payload.
    case payloadDigest = "PayloadDigest"
    /// Domain for the non-payload remainder of a version-1 transaction.
    case transactionRest = "TransactionRest"
    /// Domain for the version-1 transaction ID.
    case transactionV1Id = "TransactionV1Id"

    /// The domain string right-zero-padded to 32 bytes, used as the BLAKE3 key.
    public var keyBytes: [UInt8] {
        var key = [UInt8](repeating: 0, count: Blake3.keyLength)
        key.replaceSubrange(0..<rawValue.utf8.count, with: Array(rawValue.utf8))
        return key
    }
}

/// A streaming hasher producing 32-byte Kaspa hashes, with
/// `DataWriter`-shaped write methods (little-endian integers, u64-LE
/// length-prefixed var-bytes) so serialization code can hash structures
/// directly without building intermediate buffers — mirroring rusty-kaspa's
/// `HasherExtensions` (`consensus/core/src/hashing/mod.rs`).
public protocol KaspaHashWriter: Sendable {
    /// Absorbs more bytes into the hasher state.
    mutating func update(_ input: some Sequence<UInt8>)
    /// Completes the hash and returns the resulting 32-byte Kaspa hash.
    func finalize() -> Hash32
}

extension KaspaHashWriter {
    /// Writes a single byte.
    public mutating func writeUInt8(_ value: UInt8) {
        update(CollectionOfOne(value))
    }

    /// Writes a `UInt16` in little-endian byte order.
    public mutating func writeUInt16(_ value: UInt16) {
        withUnsafeBytes(of: value.littleEndian) { update($0) }
    }

    /// Writes a `UInt32` in little-endian byte order.
    public mutating func writeUInt32(_ value: UInt32) {
        withUnsafeBytes(of: value.littleEndian) { update($0) }
    }

    /// Writes a `UInt64` in little-endian byte order.
    public mutating func writeUInt64(_ value: UInt64) {
        withUnsafeBytes(of: value.littleEndian) { update($0) }
    }

    /// Writes a boolean as a single `0`/`1` byte.
    public mutating func writeBool(_ value: Bool) {
        writeUInt8(value ? 1 : 0)
    }

    /// `write_len`: count as u64 little-endian.
    public mutating func writeLength(_ count: Int) {
        writeUInt64(UInt64(count))
    }

    /// `write_var_bytes`: u64-LE length prefix + raw bytes.
    public mutating func writeVarBytes(_ bytes: Data) {
        writeLength(bytes.count)
        update(bytes)
    }

    /// Writes raw bytes with no length prefix.
    public mutating func writeRawBytes(_ bytes: Data) {
        update(bytes)
    }

    /// Writes the raw 32 bytes of a hash with no length prefix.
    public mutating func writeHash(_ hash: Hash32) {
        update(hash.bytes)
    }
}

/// Streaming keyed-BLAKE2b-256 domain hasher (the v0/legacy domains).
public struct KaspaHasher: KaspaHashWriter {
    private var blake2b: Blake2b

    /// Creates a hasher keyed with the given domain's ASCII string.
    public init(_ domain: HashDomain) {
        blake2b = Blake2b(digestLength: Hash32.byteCount, key: domain.keyBytes)
    }

    /// Absorbs more bytes into the hasher state.
    public mutating func update(_ input: some Sequence<UInt8>) {
        blake2b.update(input)
    }

    /// Completes the hash and returns the 32-byte Kaspa hash.
    public func finalize() -> Hash32 {
        Hash32(unchecked: blake2b.finalize())
    }

    /// One-shot domain hash.
    public static func hash(_ domain: HashDomain, _ input: some Sequence<UInt8>) -> Hash32 {
        var hasher = KaspaHasher(domain)
        hasher.update(input)
        return hasher.finalize()
    }
}

/// Streaming keyed-BLAKE3-256 domain hasher (the Toccata/v1 domains).
public struct KaspaBlake3Hasher: KaspaHashWriter {
    private var blake3: Blake3

    /// Creates a hasher keyed with the given domain's 32-byte padded key.
    public init(_ domain: Blake3Domain) {
        blake3 = Blake3(key: domain.keyBytes)
    }

    /// Absorbs more bytes into the hasher state.
    public mutating func update(_ input: some Sequence<UInt8>) {
        blake3.update(input)
    }

    /// Completes the hash and returns the 32-byte Kaspa hash.
    public func finalize() -> Hash32 {
        Hash32(unchecked: blake3.finalize())
    }

    /// One-shot domain hash.
    public static func hash(_ domain: Blake3Domain, _ input: some Sequence<UInt8>) -> Hash32 {
        var hasher = KaspaBlake3Hasher(domain)
        hasher.update(input)
        return hasher.finalize()
    }
}

/// The ECDSA transaction-signing hash domain
/// (`TransactionSigningHashECDSA`, rusty-kaspa `sha256_hasher!`).
///
/// Unlike the BLAKE2b domains this is **not keyed**: the running SHA-256
/// first absorbs `SHA256("TransactionSigningHashECDSA")`, then the data.
/// Equivalent to `SHA256( SHA256(domain) || data )`. In practice the data
/// is the 32-byte Schnorr sighash.
public enum EcdsaSigningHash {
    /// `SHA256("TransactionSigningHashECDSA")`, absorbed as a prefix.
    private static let domainPrefix = Data(SHA256.hash(data: Data("TransactionSigningHashECDSA".utf8)))

    /// Computes `SHA256( SHA256(domain) || input )`.
    /// - Parameter input: the data to hash, typically the 32-byte Schnorr sighash.
    /// - Returns: the 32-byte ECDSA signing hash.
    public static func hash(_ input: Data) -> Hash32 {
        var sha = SHA256()
        sha.update(data: domainPrefix)
        sha.update(data: input)
        return Hash32(unchecked: Data(sha.finalize()))
    }
}
