import Foundation
import KaspaCore
import Testing
@testable import KaspaCrypto

struct Ripemd160Tests {
    /// Published RIPEMD-160 test vectors (Dobbertin, Bosselaers, Preneel).
    static let vectors: [(input: String, digest: String)] = [
        ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        ("abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
        ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "b0e20b6e3116640286ed3a87a5713079b21f5189"),
    ]

    @Test(arguments: vectors)
    func referenceVectors(_ vector: (input: String, digest: String)) {
        let digest = Ripemd160.hash(Data(vector.input.utf8))
        #expect(digest.hexString == vector.digest)
    }

    @Test func millionAs() {
        let digest = Ripemd160.hash(Data(repeating: UInt8(ascii: "a"), count: 1_000_000))
        #expect(digest.hexString == "52783243c1697bdbe16d37f97f68f08325dc1528")
    }
}

struct Secp256k1KeyTests {
    /// BIP-340 test vector 0: secret key 3 → known x-only public key.
    @Test func bip340PublicKeyDerivation() throws {
        let secret = try Secp256k1PrivateKey(Data(hexString: "0000000000000000000000000000000000000000000000000000000000000003")!)
        #expect(secret.publicKey.xOnlyBytes.hexString ==
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
    }

    @Test func rejectsInvalidScalars() {
        // Zero and >= curve order are invalid.
        #expect(throws: (any Error).self) {
            try Secp256k1PrivateKey(Data(repeating: 0, count: 32))
        }
        #expect(throws: (any Error).self) {
            try Secp256k1PrivateKey(Data(hexString: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")!)
        }
        #expect(throws: KaspaError.self) {
            try Secp256k1PrivateKey(Data([1, 2, 3]))
        }
    }

    @Test func compressedKeyRoundTrip() throws {
        let key = Secp256k1PrivateKey.random()
        let compressed = key.publicKey.compressedBytes
        #expect(compressed.count == 33)
        #expect(compressed[compressed.startIndex] == 0x02 || compressed[compressed.startIndex] == 0x03)
        let restored = try Secp256k1PublicKey(compressed: compressed)
        #expect(restored == key.publicKey)
        #expect(restored.xOnlyBytes.count == 32)
    }

    /// The BIP-32 CKD homomorphism: (sk + t)·G == pk + t·G.
    @Test func tweakHomomorphism() throws {
        let key = Secp256k1PrivateKey.random()
        let tweak = Data((1...32).map { UInt8($0) })
        let tweakedPrivate = try key.tweakAdding(tweak)
        let tweakedPublic = try key.publicKey.tweakAdding(tweak)
        #expect(tweakedPrivate.publicKey == tweakedPublic)
    }
}

struct SchnorrSignatureTests {
    /// BIP-340 official test vector 0 (verification of a fixed signature).
    @Test func bip340Vector0Verifies() throws {
        let publicKey = Data(hexString: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")!
        let message = try Hash32(hexString: "0000000000000000000000000000000000000000000000000000000000000000")
        let signature = Data(hexString:
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0")!
        #expect(Secp256k1PublicKey.schnorrVerify(signature: signature, digest: message, xOnlyKey: publicKey))

        // Flipping one signature bit must fail.
        var tampered = signature
        tampered[0] ^= 0x01
        #expect(Secp256k1PublicKey.schnorrVerify(signature: tampered, digest: message, xOnlyKey: publicKey) == false)
    }

    @Test func signVerifyRoundTrip() throws {
        let key = Secp256k1PrivateKey.random()
        let digest = try Hash32(hexString: "34c75037ad62740d4b3228f88f844f7901c07bfacd55a045be518eabc15e52ce")
        let signature = try key.schnorrSign(digest)
        #expect(signature.count == 64)
        #expect(key.publicKey.schnorrVerify(signature: signature, digest: digest))

        let otherDigest = try Hash32(hexString: "50272a9e37c728026f93d0eda6ab4467f627338b879076483c88d291193cb3bf")
        #expect(key.publicKey.schnorrVerify(signature: signature, digest: otherDigest) == false)
    }
}

struct EcdsaSignatureTests {
    @Test func signVerifyRoundTrip() throws {
        let key = Secp256k1PrivateKey.random()
        let digest = try Hash32(hexString: "b31ad1fbbe41b0e2a90e07c84708b38ba581f0c0e9185416913a04fb6d342027")
        let signature = try key.ecdsaSign(digest)
        #expect(signature.count == 64)
        #expect(key.publicKey.ecdsaVerify(signature: signature, digest: digest))

        var tampered = signature
        tampered[10] ^= 0xff
        #expect(key.publicKey.ecdsaVerify(signature: tampered, digest: digest) == false)
    }

    @Test func deterministicSignatures() throws {
        // RFC 6979: same key + digest → same signature.
        let key = try Secp256k1PrivateKey(Data(hexString: "0000000000000000000000000000000000000000000000000000000000000003")!)
        let digest = try Hash32(hexString: "b31ad1fbbe41b0e2a90e07c84708b38ba581f0c0e9185416913a04fb6d342027")
        #expect(try key.ecdsaSign(digest) == key.ecdsaSign(digest))
    }
}
