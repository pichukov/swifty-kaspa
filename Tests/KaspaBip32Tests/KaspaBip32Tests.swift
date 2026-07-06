import Foundation
import KaspaCore
import Testing
@testable import KaspaBip32

struct Base58Tests {
    @Test func encodeDecodeRoundTrip() throws {
        let data = Data([0x00, 0x00, 0xff, 0x01, 0x02, 0x03, 0x42])
        let encoded = Base58.encode(data)
        #expect(encoded.hasPrefix("11")) // leading zeros → '1's
        #expect(try Base58.decode(encoded) == data)
    }

    @Test func checkRejectsCorruption() throws {
        let encoded = Base58.encodeCheck(Data([1, 2, 3, 4, 5]))
        var corrupted = encoded
        let last = corrupted.removeLast()
        corrupted.append(last == "1" ? "2" : "1")
        #expect(throws: KaspaError.self) { try Base58.decodeCheck(corrupted) }
        #expect(try Base58.decodeCheck(encoded) == Data([1, 2, 3, 4, 5]))
    }

    @Test func rejectsInvalidCharacters() {
        #expect(throws: KaspaError.self) { try Base58.decode("0OIl") }
    }
}

struct MnemonicTests {
    /// BIP-39 Trezor test vector 1 (12 words).
    @Test func trezorVector1() throws {
        let mnemonic = try Mnemonic(entropy: Data(repeating: 0, count: 16))
        #expect(mnemonic.phrase ==
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
        #expect(mnemonic.seed(passphrase: "TREZOR").hexString ==
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04")
    }

    /// BIP-39 Trezor test vector (24 words, all-zero entropy).
    @Test func trezorVector24Words() throws {
        let mnemonic = try Mnemonic(entropy: Data(repeating: 0, count: 32))
        #expect(mnemonic.words.count == 24)
        #expect(mnemonic.words.last == "art")
        #expect(mnemonic.seed(passphrase: "TREZOR").hexString ==
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8")
    }

    @Test func phraseRoundTrip() throws {
        let mnemonic = Mnemonic.random(.words24)
        let reparsed = try Mnemonic(phrase: mnemonic.phrase)
        #expect(reparsed == mnemonic)
        #expect(mnemonic.wordCount == .words24)
    }

    @Test func rejectsBadChecksum() {
        // Last word altered: "about" → "abandon" breaks the checksum.
        #expect(throws: KaspaError.invalidChecksum) {
            _ = try Mnemonic(phrase:
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon")
        }
    }

    @Test func rejectsUnknownWordsAndBadLengths() {
        #expect(throws: KaspaError.self) {
            _ = try Mnemonic(phrase: "notaword \(String(repeating: "abandon ", count: 10))about")
        }
        #expect(throws: KaspaError.self) {
            _ = try Mnemonic(phrase: "abandon abandon about")
        }
        #expect(throws: KaspaError.self) {
            _ = try Mnemonic(entropy: Data(repeating: 0, count: 24))
        }
    }
}

struct DerivationPathTests {
    @Test func parsingAndFormatting() throws {
        let path = try DerivationPath(string: "m/44'/111111'/0'/0/5")
        #expect(path.components.count == 5)
        #expect(path.components[0] == (try ChildNumber(index: 44, hardened: true)))
        #expect(path.components[1].index == 111_111)
        #expect(path.components[1].isHardened)
        #expect(path.components[3].isHardened == false)
        #expect(path.description == "m/44'/111111'/0'/0/5")
    }

    @Test func childNumberEncoding() throws {
        let hardened = try ChildNumber(index: 44, hardened: true)
        #expect(hardened.rawValue == 0x8000_002c)
        #expect(hardened.bigEndianBytes == Data([0x80, 0x00, 0x00, 0x2c]))
        #expect(throws: KaspaError.self) {
            try ChildNumber(index: 1 << 31, hardened: false)
        }
    }

    @Test func rejectsMalformedPaths() {
        #expect(throws: KaspaError.self) { try DerivationPath(string: "44'/0'") }
        #expect(throws: KaspaError.self) { try DerivationPath(string: "m/xyz") }
    }
}

/// BIP-32 standard test vector 1 (seed `000102030405060708090a0b0c0d0e0f`).
struct Bip32StandardVectorTests {
    let master: ExtendedPrivateKey

    init() throws {
        master = try ExtendedPrivateKey(seed: Data(hexString: "000102030405060708090a0b0c0d0e0f")!)
    }

    @Test func masterKeySerialization() {
        #expect(master.serialized(.xprv) ==
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
        #expect(master.extendedPublicKey.serialized(.xpub) ==
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8")
    }

    @Test func hardenedChild() throws {
        let child = try master.deriveChild(ChildNumber(index: 0, hardened: true))
        #expect(child.serialized(.xprv) ==
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7")
        #expect(child.extendedPublicKey.serialized(.xpub) ==
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw")
    }

    @Test func deepChain() throws {
        let path = try DerivationPath(string: "m/0'/1/2'/2/1000000000")
        let key = try master.derivePath(path)
        #expect(key.serialized(.xprv) ==
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76")
        #expect(key.extendedPublicKey.serialized(.xpub) ==
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy")
    }

    /// Public derivation from the xpub must match private derivation.
    @Test func publicDerivationMatchesPrivate() throws {
        let accountKey = try master.derivePath(DerivationPath(string: "m/0'/1"))
        let fromPrivate = try accountKey.deriveChild(ChildNumber(index: 7, hardened: false))
        let fromPublic = try accountKey.extendedPublicKey.deriveChild(ChildNumber(index: 7, hardened: false))
        #expect(fromPrivate.publicKey == fromPublic.publicKey)
        #expect(fromPrivate.attributes.chainCode == fromPublic.attributes.chainCode)
    }

    @Test func hardenedFromPublicFails() {
        #expect(throws: KaspaError.self) {
            try master.extendedPublicKey.deriveChild(ChildNumber(index: 0, hardened: true))
        }
    }

    @Test func parseRoundTrip() throws {
        let serialized = master.serialized(.xprv)
        let reparsed = try ExtendedPrivateKey(string: serialized)
        #expect(reparsed.privateKey == master.privateKey)
        #expect(reparsed.serialized(.xprv) == serialized)

        let xpub = master.extendedPublicKey.serialized(.xpub)
        let reparsedPub = try ExtendedPublicKey(string: xpub)
        #expect(reparsedPub.serialized(.xpub) == xpub)
    }
}

/// Kaspa golden vectors from rusty-kaspa v2.0.1
/// `wallet/keys/src/derivation/gen1/hd.rs` tests.
struct KaspaExtendedKeyVectorTests {
    @Test func mnemonicToKprv() throws {
        let mnemonic = try Mnemonic(phrase:
            "fringe ceiling crater inject pilot travel gas nurse bulb bullet horn segment snack harbor dice laugh vital cigar push couple plastic into slender worry")
        let master = try ExtendedPrivateKey(seed: mnemonic.seed())
        #expect(master.serialized(.kprv) ==
            "kprv5y2qurMHCsXYrpeDB395BY2DPKYHUGaCMpFAYRi1cmhwin1bWRyUXVbtTyy54FCGxPnnEvbK9WaiaQgkGS9ngGxmHy1bubZYY6MTokeYP2Q")
    }

    /// Account-level kpub at m/44'/111111'/0' — validates Kaspa's coin type
    /// and hardened account derivation.
    @Test func accountKpub() throws {
        let mnemonic = try Mnemonic(phrase:
            "fringe ceiling crater inject pilot travel gas nurse bulb bullet horn segment snack harbor dice laugh vital cigar push couple plastic into slender worry")
        let master = try ExtendedPrivateKey(seed: mnemonic.seed())
        let account = try master.derivePath(DerivationPath(string: "m/44'/111111'/0'"))
        #expect(account.extendedPublicKey.serialized(.kpub) ==
            "kpub2HtoTgsG6e1c7ixJ6JY49otNSzhEKkwnH6bsPHLAXUdYnfEuYw9LnhT7uRzaS4LSeit2rzutV6z8Fs9usdEGKnNe6p1JxfP71mK8rbUfYWo")
    }

    @Test func mnemonicToKtrvAndKtub() throws {
        let mnemonic = try Mnemonic(phrase:
            "hunt bitter praise lift buyer topic crane leopard uniform network inquiry over grain pass match crush marine strike doll relax fortune trumpet sunny silk")
        let master = try ExtendedPrivateKey(seed: mnemonic.seed())
        #expect(master.serialized(.ktrv) ==
            "ktrv5himbbCxArFU2CHiEQyVHP1ABS1tA1SY88CwePzGeM8gHfWmkNBXehhKsESH7UwcxpjpDdMNbwtBfyPoZ7W59kYfVnUXKRgv8UguDns2FQb")

        let account = try master.derivePath(DerivationPath(string: "m/44'/111111'/0'"))
        #expect(account.extendedPublicKey.serialized(.ktub) ==
            "ktub23beJLczbxoS4emYHxm5H2rPnXJPGTwjNLAc8JyjHnSFLPMJBj5h3U8oWbn1x1jayZRov6uhvGd4zUGrWH6PkYZMWsykUsQWYqjbLnHrzUE")
    }

    @Test func kprvParseRoundTrip() throws {
        let kprv =
            "kprv5y2qurMHCsXYrNfU3GCihuwG3vMqFji7PZXajMEqyBkNh9UZUJgoHYBLTKu1eM4MvUtomcXPQ3Sw9HZ5ebbM4byoUciHo1zrPJBQfqpLorQ"
        let parsed = try ExtendedPrivateKey(string: kprv)
        #expect(parsed.serialized(.kprv) == kprv)

        // A private string must not parse as a public key and vice versa.
        #expect(throws: KaspaError.self) { try ExtendedPublicKey(string: kprv) }
    }

    @Test func networkPrefixSelection() {
        #expect(ExtendedKeyPrefix.privateKeyPrefix(for: .mainnet) == .kprv)
        #expect(ExtendedKeyPrefix.publicKeyPrefix(for: .mainnet) == .kpub)
        #expect(ExtendedKeyPrefix.privateKeyPrefix(for: .testnet) == .ktrv)
        #expect(ExtendedKeyPrefix.publicKeyPrefix(for: .devnet) == .ktub)
    }
}
