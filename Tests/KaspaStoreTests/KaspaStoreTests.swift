import CryptoKit
import Foundation
import KaspaCore
import Testing
@testable import KaspaStore

struct EnvelopeCryptoTests {
    @Test func sealOpenRoundTrip() throws {
        let wrappingKey = P256.KeyAgreement.PrivateKey()
        let secret = Data("all your kaspa are belong to you".utf8)
        let envelope = try EnvelopeCrypto.seal(secret, to: wrappingKey.publicKey)
        #expect(envelope.count > secret.count + 33 + 12 + 16 - 1)
        #expect(try EnvelopeCrypto.open(envelope, with: wrappingKey) == secret)
    }

    @Test func rejectsTampering() throws {
        let wrappingKey = P256.KeyAgreement.PrivateKey()
        var envelope = try EnvelopeCrypto.seal(Data("seed".utf8), to: wrappingKey.publicKey)
        envelope[envelope.count - 1] ^= 0x01
        #expect(throws: (any Error).self) {
            try EnvelopeCrypto.open(envelope, with: wrappingKey)
        }
    }

    @Test func rejectsWrongKey() throws {
        let rightKey = P256.KeyAgreement.PrivateKey()
        let wrongKey = P256.KeyAgreement.PrivateKey()
        let envelope = try EnvelopeCrypto.seal(Data("seed".utf8), to: rightKey.publicKey)
        #expect(throws: (any Error).self) {
            try EnvelopeCrypto.open(envelope, with: wrongKey)
        }
    }

    @Test func uniqueEnvelopesPerSeal() throws {
        let wrappingKey = P256.KeyAgreement.PrivateKey()
        let secret = Data("seed".utf8)
        let first = try EnvelopeCrypto.seal(secret, to: wrappingKey.publicKey)
        let second = try EnvelopeCrypto.seal(secret, to: wrappingKey.publicKey)
        #expect(first != second) // fresh ephemeral key + nonce each time
    }
}

/// Keychain round trip — uses the login keychain in test environments
/// (no data-protection entitlement under `swift test`).
struct SecureKeyStoreTests {
    // Each test gets its own service namespace: the Keychain is shared
    // external state and tests run in parallel.
    let store = SecureKeyStore(
        service: "com.swiftykaspa.tests.\(UUID().uuidString)",
        useDataProtectionKeychain: false
    )

    @Test func storeLoadDeleteRoundTrip() throws {
        defer { store.reset() }
        let secret = Data((0..<64).map { UInt8($0) })
        try store.storeSecret(secret, label: "test-wallet")
        #expect(store.hasSecret(label: "test-wallet"))
        #expect(try store.loadSecret(label: "test-wallet") == secret)

        store.deleteSecret(label: "test-wallet")
        #expect(store.hasSecret(label: "test-wallet") == false)
    }

    @Test func multipleSecretsShareWrappingKey() throws {
        defer { store.reset() }
        try store.storeSecret(Data("one".utf8), label: "a")
        try store.storeSecret(Data("two".utf8), label: "b")
        #expect(try store.loadSecret(label: "a") == Data("one".utf8))
        #expect(try store.loadSecret(label: "b") == Data("two".utf8))
    }
}
