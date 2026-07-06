import CryptoKit
import Foundation
import KaspaCore

/// ECIES-style envelope encryption over P-256 + HKDF + AES-GCM.
///
/// Why P-256: the Secure Enclave supports only that curve, so the secp256k1
/// seed/xprv cannot live in hardware. Instead a P-256 *wrapping* key —
/// ideally Secure-Enclave-resident and biometric-gated — encrypts the wallet
/// secret, and only the ciphertext touches the Keychain.
///
/// Envelope layout: `ephemeral_pubkey(33, compressed) ‖ AES.GCM.combined
/// (nonce 12 ‖ ciphertext ‖ tag 16)`.
public enum EnvelopeCrypto {
    static let info = Data("SwiftyKaspa.envelope.v1".utf8)

    /// Key-agreement capability shared by software and Secure Enclave keys.
    public protocol WrappingKey {
        /// Public key used as the recipient in ECDH key agreement.
        var agreementPublicKey: P256.KeyAgreement.PublicKey { get }
        /// Derives the ECDH shared secret with the given peer public key.
        func sharedSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret
    }

    /// Encrypts `plaintext` to `recipient`, returning the envelope
    /// (`ephemeral pubkey ‖ AES-GCM combined`).
    ///
    /// A fresh ephemeral P-256 key performs ECDH with the recipient; the
    /// shared secret is HKDF-expanded (bound to both public keys) into the
    /// AES-256-GCM key.
    ///
    /// - Parameters:
    ///   - plaintext: the wallet secret to protect.
    ///   - recipient: the wrapping key's public key.
    /// - Returns: the serialized envelope.
    /// - Throws: ``KaspaError/malformed(_:)`` if AES-GCM sealing fails.
    public static func seal(_ plaintext: Data, to recipient: P256.KeyAgreement.PublicKey) throws -> Data {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        let key = deriveKey(
            shared: shared,
            ephemeralPublicKey: ephemeral.publicKey,
            recipientPublicKey: recipient
        )
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else {
            throw KaspaError.malformed("AES-GCM sealing failed")
        }
        return ephemeral.publicKey.compressedRepresentation + combined
    }

    /// Decrypts an envelope produced by ``seal(_:to:)`` using `wrappingKey`.
    ///
    /// Re-derives the same AES-256-GCM key from the envelope's ephemeral
    /// public key and the wrapping key's ECDH shared secret. For a
    /// Secure-Enclave-backed key this performs the agreement in hardware,
    /// triggering biometric evaluation when the key is gated.
    ///
    /// - Parameters:
    ///   - envelope: bytes from ``seal(_:to:)``.
    ///   - wrappingKey: the private key matching the sealing recipient.
    /// - Returns: the recovered plaintext.
    /// - Throws: ``KaspaError/malformed(_:)`` if the envelope is too short,
    ///   or a CryptoKit error if authentication fails.
    public static func open(_ envelope: Data, with wrappingKey: some WrappingKey) throws -> Data {
        let envelope = Data(envelope) // normalize indices
        guard envelope.count > 33 + 12 + 16 else {
            throw KaspaError.malformed("envelope too short")
        }
        let ephemeralPublicKey = try P256.KeyAgreement.PublicKey(
            compressedRepresentation: envelope.prefix(33)
        )
        let shared = try wrappingKey.sharedSecret(with: ephemeralPublicKey)
        let key = deriveKey(
            shared: shared,
            ephemeralPublicKey: ephemeralPublicKey,
            recipientPublicKey: wrappingKey.agreementPublicKey
        )
        let sealed = try AES.GCM.SealedBox(combined: envelope.dropFirst(33))
        return try AES.GCM.open(sealed, using: key)
    }

    private static func deriveKey(
        shared: SharedSecret,
        ephemeralPublicKey: P256.KeyAgreement.PublicKey,
        recipientPublicKey: P256.KeyAgreement.PublicKey
    ) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: info,
            sharedInfo: ephemeralPublicKey.compressedRepresentation + recipientPublicKey.compressedRepresentation,
            outputByteCount: 32
        )
    }
}

extension P256.KeyAgreement.PrivateKey: EnvelopeCrypto.WrappingKey {
    public var agreementPublicKey: P256.KeyAgreement.PublicKey { publicKey }

    public func sharedSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try sharedSecretFromKeyAgreement(with: publicKey)
    }
}

extension SecureEnclave.P256.KeyAgreement.PrivateKey: EnvelopeCrypto.WrappingKey {
    public var agreementPublicKey: P256.KeyAgreement.PublicKey { publicKey }

    public func sharedSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try sharedSecretFromKeyAgreement(with: publicKey)
    }
}
