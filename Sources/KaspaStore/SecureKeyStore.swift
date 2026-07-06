import CryptoKit
import Foundation
import KaspaCore
import LocalAuthentication
import Security

/// Hardware-backed wallet-secret storage.
///
/// Architecture (the Secure Enclave cannot hold secp256k1 keys):
/// 1. A P-256 **wrapping key** lives in the Secure Enclave (non-exportable,
///    optionally biometric-gated). Where no enclave is available (simulator,
///    some CI hosts), a software P-256 key stored in the Keychain is used.
/// 2. The wallet secret (BIP-39 seed / xprv bytes) is envelope-encrypted to
///    the wrapping key (``EnvelopeCrypto``).
/// 3. Only the ciphertext is persisted, in the Keychain with
///    `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (device-bound, never
///    synced or backed up).
/// 4. Plaintext exists in memory only transiently during signing.
public struct SecureKeyStore: Sendable {
    /// Keychain service namespace that scopes all stored items.
    public let service: String
    private let useDataProtectionKeychain: Bool

    /// - Parameters:
    ///   - service: Keychain service namespace.
    ///   - useDataProtectionKeychain: pass false only in unentitled test
    ///     environments (uses the legacy login keychain on macOS).
    public init(service: String = "com.swiftykaspa.wallet", useDataProtectionKeychain: Bool = true) {
        self.service = service
        self.useDataProtectionKeychain = useDataProtectionKeychain
    }

    // MARK: Secrets

    /// Encrypts and stores a wallet secret under `label`.
    /// Creates the wrapping key on first use.
    ///
    /// - Parameter requireBiometrics: gates the Secure Enclave wrapping key
    ///   behind Face ID / Touch ID (`.biometryCurrentSet`). Ignored for the
    ///   software fallback key.
    public func storeSecret(_ secret: Data, label: String, requireBiometrics: Bool = false) throws {
        let wrappingPublicKey = try loadOrCreateWrappingKey(requireBiometrics: requireBiometrics).agreementPublicKey
        let envelope = try EnvelopeCrypto.seal(secret, to: wrappingPublicKey)
        try keychainWrite(account: secretAccount(label), data: envelope)
    }

    /// Decrypts a stored wallet secret. Triggers biometric evaluation when
    /// the wrapping key is biometric-gated.
    public func loadSecret(label: String, context: LAContext? = nil) throws -> Data {
        guard let envelope = try keychainRead(account: secretAccount(label)) else {
            throw KaspaError.malformed("no secret stored under '\(label)'")
        }
        let wrappingKey = try loadWrappingKey(context: context)
        return try EnvelopeCrypto.open(envelope, with: wrappingKey)
    }

    /// Deletes the encrypted secret stored under `label`. The wrapping key is
    /// left intact.
    public func deleteSecret(label: String) {
        keychainDelete(account: secretAccount(label))
    }

    /// Returns whether an encrypted secret is stored under `label` (does not
    /// decrypt, so no biometric prompt).
    public func hasSecret(label: String) -> Bool {
        (try? keychainRead(account: secretAccount(label))) != nil
    }

    /// Removes everything including the wrapping key. Irreversible; stored
    /// secrets become undecryptable.
    public func reset() {
        keychainDelete(account: wrappingKeyAccount)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: Wrapping key

    private var wrappingKeyAccount: String { "wrapping-key.p256" }
    private func secretAccount(_ label: String) -> String { "secret.\(label)" }

    /// Whether this device has a Secure Enclave. When false, a software P-256
    /// wrapping key stored in the Keychain is used instead.
    public static var isSecureEnclaveAvailable: Bool {
        SecureEnclave.isAvailable
    }

    private func loadOrCreateWrappingKey(requireBiometrics: Bool) throws -> any EnvelopeCrypto.WrappingKey {
        if let existing = try? loadWrappingKey(context: nil) {
            return existing
        }
        if Self.isSecureEnclaveAvailable {
            var accessError: Unmanaged<CFError>?
            var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
            if requireBiometrics { flags.insert(.biometryCurrentSet) }
            guard let accessControl = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &accessError
            ) else {
                throw KaspaError.malformed("failed to create access control: \(String(describing: accessError))")
            }
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl)
            // The dataRepresentation of an enclave key is an opaque,
            // enclave-bound handle — safe to persist.
            try keychainWrite(account: wrappingKeyAccount, data: Data("se:".utf8) + key.dataRepresentation)
            return key
        } else {
            let key = P256.KeyAgreement.PrivateKey()
            try keychainWrite(account: wrappingKeyAccount, data: Data("sw:".utf8) + key.rawRepresentation)
            return key
        }
    }

    private func loadWrappingKey(context: LAContext?) throws -> any EnvelopeCrypto.WrappingKey {
        guard let stored = try keychainRead(account: wrappingKeyAccount) else {
            throw KaspaError.malformed("no wrapping key present")
        }
        let stored2 = Data(stored)
        if stored2.starts(with: Data("se:".utf8)) {
            if let context {
                return try SecureEnclave.P256.KeyAgreement.PrivateKey(
                    dataRepresentation: stored2.dropFirst(3), authenticationContext: context
                )
            }
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: stored2.dropFirst(3))
        }
        if stored2.starts(with: Data("sw:".utf8)) {
            return try P256.KeyAgreement.PrivateKey(rawRepresentation: stored2.dropFirst(3))
        }
        throw KaspaError.malformed("unrecognized wrapping key format")
    }

    // MARK: Keychain primitives

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if useDataProtectionKeychain {
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }

    private func keychainWrite(account: String, data: Data) throws {
        var attributes = baseQuery(account: account)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        SecItemDelete(baseQuery(account: account) as CFDictionary)
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KaspaError.malformed("keychain write failed: \(status)")
        }
    }

    private func keychainRead(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            return result as? Data
        case errSecItemNotFound:
            return nil
        default:
            throw KaspaError.malformed("keychain read failed: \(status)")
        }
    }

    private func keychainDelete(account: String) {
        SecItemDelete(baseQuery(account: account) as CFDictionary)
    }
}
