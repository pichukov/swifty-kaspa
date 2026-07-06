import Foundation
import KaspaCore
import P256K

/// secp256k1 private key with Kaspa signing operations.
///
/// Wraps `swift-secp256k1` (libsecp256k1). Kaspa signs the raw 32-byte
/// sighash directly:
/// - Schnorr (BIP-340): `secp256k1_schnorrsig_sign` with the digest as the
///   message — rusty-kaspa `consensus/core/src/sign.rs`.
/// - ECDSA: standard RFC-6979 deterministic signing over the (already
///   SHA-256-domain-wrapped) digest, compact 64-byte signatures.
public struct Secp256k1PrivateKey: Equatable, Sendable {
    /// The length of a secp256k1 secret scalar, in bytes (32).
    public static let byteCount = 32

    /// The secret scalar, held in a page-locked buffer that is zeroed when the
    /// last reference is released (see ``SecureBytes``).
    public let secret: SecureBytes

    /// Raw 32-byte secret scalar as `Data`, copied out of the secure buffer.
    ///
    /// Exposed for BIP-32 derivation and serialization. The returned `Data` is
    /// an ordinary, non-wiped copy — keep it short-lived, avoid persisting it
    /// unencrypted, and prefer ``withSecretBytes(_:)`` where possible.
    public var rawBytes: Data { secret.data() }

    /// Validates the scalar (non-zero, < curve order).
    public init(_ rawBytes: Data) throws {
        guard rawBytes.count == Self.byteCount else {
            throw KaspaError.invalidLength(expected: Self.byteCount, actual: rawBytes.count)
        }
        _ = try P256K.Signing.PrivateKey(dataRepresentation: rawBytes)
        self.secret = SecureBytes(rawBytes)
    }

    /// Wraps an already-validated secret held in a ``SecureBytes`` buffer.
    public init(secret: SecureBytes) throws {
        guard secret.count == Self.byteCount else {
            throw KaspaError.invalidLength(expected: Self.byteCount, actual: secret.count)
        }
        _ = try secret.withUnsafeBytes { try P256K.Signing.PrivateKey(dataRepresentation: Data($0)) }
        self.secret = secret
    }

    /// Grants temporary access to the raw secret bytes without copying them
    /// into a `Data`. Do not let the pointer escape the closure.
    public func withSecretBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try secret.withUnsafeBytes(body)
    }

    /// Constant-time comparison of the secret scalars.
    public static func == (lhs: Secp256k1PrivateKey, rhs: Secp256k1PrivateKey) -> Bool {
        lhs.secret == rhs.secret
    }

    /// Generates a fresh random key.
    public static func random() -> Secp256k1PrivateKey {
        // P256K sources randomness from the system CSPRNG.
        let key = try! P256K.Signing.PrivateKey()
        return try! Secp256k1PrivateKey(key.dataRepresentation)
    }

    /// The corresponding secp256k1 public key (33-byte SEC1 compressed form).
    public var publicKey: Secp256k1PublicKey {
        let key = try! P256K.Signing.PrivateKey(dataRepresentation: rawBytes)
        return try! Secp256k1PublicKey(compressed: key.publicKey.dataRepresentation)
    }

    /// `(self + tweak) mod n` — BIP-32 private child key derivation.
    public func tweakAdding(_ tweak: Data) throws -> Secp256k1PrivateKey {
        guard tweak.count == Self.byteCount else {
            throw KaspaError.invalidLength(expected: Self.byteCount, actual: tweak.count)
        }
        let key = try P256K.Signing.PrivateKey(dataRepresentation: rawBytes)
        let tweaked = try key.add(Array(tweak))
        return try Secp256k1PrivateKey(tweaked.dataRepresentation)
    }

    /// BIP-340 Schnorr signature (64 bytes) over a raw 32-byte digest.
    ///
    /// The digest is passed directly as the Schnorr message (no additional
    /// tagged hashing), matching rusty-kaspa's `sign_schnorr(sighash)`.
    /// Fresh auxiliary randomness is used for nonce derivation.
    public func schnorrSign(_ digest: Hash32) throws -> Data {
        let key = try P256K.Schnorr.PrivateKey(dataRepresentation: rawBytes)
        var message = Array(digest.bytes)
        var auxiliaryRand = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, auxiliaryRand.count, &auxiliaryRand)
        guard status == errSecSuccess else {
            throw KaspaError.malformed("system randomness unavailable")
        }
        let signature = try auxiliaryRand.withUnsafeMutableBytes { rand in
            try key.signature(message: &message, auxiliaryRand: rand.baseAddress, strict: true)
        }
        return signature.dataRepresentation
    }

    /// ECDSA compact signature (64 bytes, RFC-6979 deterministic) over a
    /// raw 32-byte digest.
    public func ecdsaSign(_ digest: Hash32) throws -> Data {
        let key = try P256K.Signing.PrivateKey(dataRepresentation: rawBytes)
        let signature = key.signature(for: HashDigest(Array(digest.bytes)))
        return signature.compactRepresentation
    }
}

/// secp256k1 public key (stored in 33-byte SEC1 compressed form).
public struct Secp256k1PublicKey: Equatable, Hashable, Sendable {
    /// The length of a SEC1 compressed public key, in bytes (33).
    public static let compressedByteCount = 33
    /// The length of an x-only (BIP-340) public key, in bytes (32).
    public static let xOnlyByteCount = 32

    /// 33-byte SEC1 compressed encoding (0x02/0x03 parity prefix + X).
    public let compressedBytes: Data

    /// Wraps a 33-byte SEC1 compressed key, validating it lies on the curve.
    /// - Parameter compressed: the 33-byte compressed encoding.
    /// - Throws: ``KaspaError/invalidLength(expected:actual:)`` for a wrong length, or an
    ///   underlying error if the point is not a valid curve point.
    public init(compressed: Data) throws {
        guard compressed.count == Self.compressedByteCount else {
            throw KaspaError.invalidLength(expected: Self.compressedByteCount, actual: compressed.count)
        }
        _ = try P256K.Signing.PublicKey(dataRepresentation: compressed, format: .compressed)
        self.compressedBytes = compressed
    }

    /// The 32-byte x-only (BIP-340) form: the X coordinate.
    ///
    /// For a compressed SEC1 key this is bytes 1..<33 — identical to
    /// rust-secp256k1's `x_only_public_key()` serialization.
    public var xOnlyBytes: Data {
        compressedBytes.dropFirst()
    }

    /// `self + tweak·G` — BIP-32 public (non-hardened) child key derivation.
    public func tweakAdding(_ tweak: Data) throws -> Secp256k1PublicKey {
        guard tweak.count == 32 else {
            throw KaspaError.invalidLength(expected: 32, actual: tweak.count)
        }
        let key = try P256K.Signing.PublicKey(dataRepresentation: compressedBytes, format: .compressed)
        let tweaked = try key.add(Array(tweak), format: .compressed)
        return try Secp256k1PublicKey(compressed: tweaked.dataRepresentation)
    }

    /// Verifies a 64-byte BIP-340 Schnorr signature over a raw 32-byte digest
    /// against this key's x-only form.
    public func schnorrVerify(signature: Data, digest: Hash32) -> Bool {
        Self.schnorrVerify(signature: signature, digest: digest, xOnlyKey: xOnlyBytes)
    }

    /// Verifies against a bare 32-byte x-only key (as found in Kaspa
    /// `PubKey`-version addresses and P2PK scripts).
    public static func schnorrVerify(signature: Data, digest: Hash32, xOnlyKey: Data) -> Bool {
        guard signature.count == 64, xOnlyKey.count == xOnlyByteCount else { return false }
        guard let schnorrSignature = try? P256K.Schnorr.SchnorrSignature(dataRepresentation: signature) else {
            return false
        }
        let key = P256K.Schnorr.XonlyKey(dataRepresentation: xOnlyKey)
        var message = Array(digest.bytes)
        return key.isValid(schnorrSignature, for: &message)
    }

    /// Verifies a 64-byte compact ECDSA signature over a raw 32-byte digest.
    public func ecdsaVerify(signature: Data, digest: Hash32) -> Bool {
        guard signature.count == 64 else { return false }
        guard
            let key = try? P256K.Signing.PublicKey(dataRepresentation: compressedBytes, format: .compressed),
            let ecdsaSignature = try? P256K.Signing.ECDSASignature(compactRepresentation: signature)
        else { return false }
        return key.isValidSignature(ecdsaSignature, for: HashDigest(Array(digest.bytes)))
    }
}
