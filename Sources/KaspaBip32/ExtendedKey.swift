import CryptoKit
import Foundation
import KaspaCore
import KaspaCrypto

/// Extended-key version prefix (rusty-kaspa `wallet/bip32/src/prefix.rs`).
///
/// Kaspa uses custom version bytes producing `kprv`/`kpub` (mainnet) and
/// `ktrv`/`ktub` (testnet) Base58 prefixes. `xprv`/`xpub` are Bitcoin's,
/// kept for interop.
public struct ExtendedKeyPrefix: Hashable, Sendable, CustomStringConvertible {
    /// Human-readable Base58 prefix (e.g. `kprv`).
    public let name: String
    /// 4-byte version bytes prepended to the extended-key serialization.
    public let version: UInt32
    /// Whether this prefix denotes an extended private (vs public) key.
    public let isPrivate: Bool

    /// Kaspa mainnet extended private key prefix.
    public static let kprv = ExtendedKeyPrefix(name: "kprv", version: 0x038f_2ef4, isPrivate: true)
    /// Kaspa mainnet extended public key prefix.
    public static let kpub = ExtendedKeyPrefix(name: "kpub", version: 0x038f_332e, isPrivate: false)
    /// Kaspa testnet extended private key prefix.
    public static let ktrv = ExtendedKeyPrefix(name: "ktrv", version: 0x0390_9e07, isPrivate: true)
    /// Kaspa testnet extended public key prefix.
    public static let ktub = ExtendedKeyPrefix(name: "ktub", version: 0x0390_a241, isPrivate: false)
    /// Bitcoin extended private key prefix, kept for interoperability.
    public static let xprv = ExtendedKeyPrefix(name: "xprv", version: 0x0488_ade4, isPrivate: true)
    /// Bitcoin extended public key prefix, kept for interoperability.
    public static let xpub = ExtendedKeyPrefix(name: "xpub", version: 0x0488_b21e, isPrivate: false)

    /// All prefixes recognized when decoding an extended key.
    public static let known: [ExtendedKeyPrefix] = [.kprv, .kpub, .ktrv, .ktub, .xprv, .xpub]

    /// rusty-kaspa maps mainnet → kprv/kpub, all other networks → ktrv/ktub.
    public static func privateKeyPrefix(for network: NetworkType) -> ExtendedKeyPrefix {
        network == .mainnet ? .kprv : .ktrv
    }

    /// The extended public key prefix for a network (mainnet → kpub, else ktub).
    public static func publicKeyPrefix(for network: NetworkType) -> ExtendedKeyPrefix {
        network == .mainnet ? .kpub : .ktub
    }

    /// Creates a prefix descriptor from its name, version bytes and private flag.
    public init(name: String, version: UInt32, isPrivate: Bool) {
        self.name = name
        self.version = version
        self.isPrivate = isPrivate
    }

    /// Looks up a known prefix by its 4-byte version.
    /// - Throws: `KaspaError.malformed` if the version is unrecognized.
    public static func match(version: UInt32) throws -> ExtendedKeyPrefix {
        guard let prefix = known.first(where: { $0.version == version }) else {
            throw KaspaError.malformed(String(format: "unknown extended key version 0x%08x", version))
        }
        return prefix
    }

    public var description: String { name }
}

/// Non-key metadata of an extended key
/// (rusty-kaspa `wallet/bip32/src/attrs.rs`).
public struct ExtendedKeyAttributes: Hashable, Sendable {
    /// Number of derivations from the master key (0 for the master key).
    public let depth: UInt8
    /// First 4 bytes of the parent key's fingerprint (zero for the master key).
    public let parentFingerprint: Data // 4 bytes
    /// The child number this key was derived with.
    public let childNumber: ChildNumber
    /// The 32-byte chain code used to derive children.
    public let chainCode: Data // 32 bytes

    /// Creates extended-key attributes.
    /// - Precondition: `parentFingerprint` is 4 bytes and `chainCode` is 32 bytes.
    public init(depth: UInt8, parentFingerprint: Data, childNumber: ChildNumber, chainCode: Data) {
        precondition(parentFingerprint.count == 4 && chainCode.count == 32)
        self.depth = depth
        self.parentFingerprint = Data(parentFingerprint)
        self.childNumber = childNumber
        self.chainCode = Data(chainCode)
    }
}

/// BIP-32 fingerprint: `RIPEMD160(SHA256(compressed_pubkey))[0..<4]`.
func keyFingerprint(of publicKey: Secp256k1PublicKey) -> Data {
    let sha = Data(SHA256.hash(data: publicKey.compressedBytes))
    return Data(Ripemd160.hash(sha).prefix(4))
}

/// BIP-32 extended private key with Kaspa (`kprv`) serialization
/// (rusty-kaspa `wallet/bip32/src/xprivate_key.rs`).
public struct ExtendedPrivateKey: Sendable {
    /// The underlying secp256k1 private key.
    public let privateKey: Secp256k1PrivateKey
    /// The BIP-32 metadata (depth, parent fingerprint, child number, chain code).
    public let attributes: ExtendedKeyAttributes

    /// Creates an extended private key from a raw key and its attributes.
    public init(privateKey: Secp256k1PrivateKey, attributes: ExtendedKeyAttributes) {
        self.privateKey = privateKey
        self.attributes = attributes
    }

    /// Master key from a BIP-39 seed:
    /// `I = HMAC-SHA512(key: "Bitcoin seed", seed)`; left = key, right = chain code.
    public init(seed: Data) throws {
        guard [16, 32, 64].contains(seed.count) else {
            throw KaspaError.malformed("BIP-32 seed must be 16, 32 or 64 bytes, got \(seed.count)")
        }
        let key = SymmetricKey(data: Data("Bitcoin seed".utf8))
        let mac = Data(HMAC<SHA512>.authenticationCode(for: seed, using: key))
        privateKey = try Secp256k1PrivateKey(mac.prefix(32))
        attributes = ExtendedKeyAttributes(
            depth: 0,
            parentFingerprint: Data(repeating: 0, count: 4),
            childNumber: ChildNumber(rawValue: 0),
            chainCode: Data(mac.suffix(32))
        )
    }

    /// The secp256k1 public key corresponding to this private key.
    public var publicKey: Secp256k1PublicKey { privateKey.publicKey }

    /// BIP-32 private child key derivation (hardened and normal).
    public func deriveChild(_ child: ChildNumber) throws -> ExtendedPrivateKey {
        guard attributes.depth < UInt8.max else {
            throw KaspaError.malformed("BIP-32 depth limit reached")
        }

        var data = Data()
        if child.isHardened {
            data.append(0x00)
            data.append(privateKey.rawBytes)
        } else {
            data.append(publicKey.compressedBytes)
        }
        data.append(child.bigEndianBytes)

        let mac = Data(HMAC<SHA512>.authenticationCode(
            for: data,
            using: SymmetricKey(data: attributes.chainCode)
        ))

        let childKey = try privateKey.tweakAdding(mac.prefix(32))
        let childAttributes = ExtendedKeyAttributes(
            depth: attributes.depth + 1,
            parentFingerprint: keyFingerprint(of: publicKey),
            childNumber: child,
            chainCode: Data(mac.suffix(32))
        )
        return ExtendedPrivateKey(privateKey: childKey, attributes: childAttributes)
    }

    /// Derives the descendant key at the given path by applying each component in order.
    public func derivePath(_ path: DerivationPath) throws -> ExtendedPrivateKey {
        var key = self
        for component in path.components {
            key = try key.deriveChild(component)
        }
        return key
    }

    /// The extended public key (kpub) counterpart of this private key.
    public var extendedPublicKey: ExtendedPublicKey {
        ExtendedPublicKey(publicKey: publicKey, attributes: attributes)
    }

    // MARK: Serialization

    /// Base58Check string with the given prefix (e.g. `kprv…`).
    public func serialized(_ prefix: ExtendedKeyPrefix = .kprv) -> String {
        precondition(prefix.isPrivate, "private key requires a private prefix")
        return ExtendedKeySerialization.encode(
            version: prefix.version,
            attributes: attributes,
            keyBytes: Data([0x00]) + privateKey.rawBytes
        )
    }

    /// Parses any known private prefix (`kprv`, `ktrv`, `xprv`).
    public init(string: String) throws {
        let (prefix, attributes, keyBytes) = try ExtendedKeySerialization.decode(string)
        guard prefix.isPrivate else {
            throw KaspaError.malformed("expected an extended private key, got \(prefix.name)")
        }
        guard keyBytes.first == 0x00 else {
            throw KaspaError.malformed("invalid extended private key padding byte")
        }
        self.privateKey = try Secp256k1PrivateKey(keyBytes.dropFirst())
        self.attributes = attributes
    }
}

/// BIP-32 extended public key with Kaspa (`kpub`) serialization
/// (rusty-kaspa `wallet/bip32/src/xpublic_key.rs`).
public struct ExtendedPublicKey: Hashable, Sendable {
    /// The underlying secp256k1 public key.
    public let publicKey: Secp256k1PublicKey
    /// The BIP-32 metadata (depth, parent fingerprint, child number, chain code).
    public let attributes: ExtendedKeyAttributes

    /// Creates an extended public key from a raw key and its attributes.
    public init(publicKey: Secp256k1PublicKey, attributes: ExtendedKeyAttributes) {
        self.publicKey = publicKey
        self.attributes = attributes
    }

    /// BIP-32 public (non-hardened) child key derivation.
    public func deriveChild(_ child: ChildNumber) throws -> ExtendedPublicKey {
        guard child.isHardened == false else {
            throw KaspaError.malformed("cannot derive hardened child from an extended public key")
        }
        guard attributes.depth < UInt8.max else {
            throw KaspaError.malformed("BIP-32 depth limit reached")
        }

        var data = Data()
        data.append(publicKey.compressedBytes)
        data.append(child.bigEndianBytes)

        let mac = Data(HMAC<SHA512>.authenticationCode(
            for: data,
            using: SymmetricKey(data: attributes.chainCode)
        ))

        let childKey = try publicKey.tweakAdding(mac.prefix(32))
        let childAttributes = ExtendedKeyAttributes(
            depth: attributes.depth + 1,
            parentFingerprint: keyFingerprint(of: publicKey),
            childNumber: child,
            chainCode: Data(mac.suffix(32))
        )
        return ExtendedPublicKey(publicKey: childKey, attributes: childAttributes)
    }

    /// Derives the descendant key at the given path.
    /// - Throws: `KaspaError.malformed` if the path contains any hardened component.
    public func derivePath(_ path: DerivationPath) throws -> ExtendedPublicKey {
        var key = self
        for component in path.components {
            key = try key.deriveChild(component)
        }
        return key
    }

    /// This key's own BIP-32 fingerprint (`RIPEMD160(SHA256(compressed))[0..<4]`).
    public var fingerprint: Data { keyFingerprint(of: publicKey) }

    // MARK: Serialization

    /// Base58Check string with the given prefix (e.g. `kpub…`).
    public func serialized(_ prefix: ExtendedKeyPrefix = .kpub) -> String {
        precondition(prefix.isPrivate == false, "public key requires a public prefix")
        return ExtendedKeySerialization.encode(
            version: prefix.version,
            attributes: attributes,
            keyBytes: publicKey.compressedBytes
        )
    }

    /// Parses any known public prefix (`kpub`, `ktub`, `xpub`).
    public init(string: String) throws {
        let (prefix, attributes, keyBytes) = try ExtendedKeySerialization.decode(string)
        guard prefix.isPrivate == false else {
            throw KaspaError.malformed("expected an extended public key, got \(prefix.name)")
        }
        self.publicKey = try Secp256k1PublicKey(compressed: keyBytes)
        self.attributes = attributes
    }
}

/// The 78-byte BIP-32 extended-key wire format + Base58Check
/// (rusty-kaspa `wallet/bip32/src/xkey.rs`):
/// `version(4 BE) ‖ depth(1) ‖ parent_fingerprint(4) ‖ child_number(4 BE)
///  ‖ chain_code(32) ‖ key(33)`.
enum ExtendedKeySerialization {
    static let byteCount = 78

    static func encode(version: UInt32, attributes: ExtendedKeyAttributes, keyBytes: Data) -> String {
        precondition(keyBytes.count == 33)
        var data = Data(capacity: byteCount)
        withUnsafeBytes(of: version.bigEndian) { data.append(contentsOf: $0) }
        data.append(attributes.depth)
        data.append(attributes.parentFingerprint)
        data.append(attributes.childNumber.bigEndianBytes)
        data.append(attributes.chainCode)
        data.append(keyBytes)
        return Base58.encodeCheck(data)
    }

    static func decode(_ string: String) throws -> (ExtendedKeyPrefix, ExtendedKeyAttributes, Data) {
        let data = try Base58.decodeCheck(string)
        guard data.count == byteCount else {
            throw KaspaError.invalidLength(expected: byteCount, actual: data.count)
        }

        var reader = DataReader(data)
        let versionBytes = try reader.readRawBytes(4)
        let version = versionBytes.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let prefix = try ExtendedKeyPrefix.match(version: version)

        let depth = try reader.readUInt8()
        let parentFingerprint = try reader.readRawBytes(4)
        let childNumberBytes = try reader.readRawBytes(4)
        let childNumber = ChildNumber(rawValue: childNumberBytes.reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
        let chainCode = try reader.readRawBytes(32)
        let keyBytes = try reader.readRawBytes(33)

        let attributes = ExtendedKeyAttributes(
            depth: depth,
            parentFingerprint: parentFingerprint,
            childNumber: childNumber,
            chainCode: chainCode
        )
        return (prefix, attributes, keyBytes)
    }
}
