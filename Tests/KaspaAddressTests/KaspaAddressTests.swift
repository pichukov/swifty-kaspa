import Foundation
import KaspaCore
import Testing
@testable import KaspaAddress

/// Golden vectors from rusty-kaspa v2.0.1 `crypto/addresses/src/lib.rs` `cases()`.
struct AddressGoldenVectorTests {
    /// Full, length-valid addresses (round-trip through the public `Address` type).
    static let addressCases: [(prefix: AddressPrefix, version: AddressVersion, payloadHex: String, expected: String)] = [
        (
            .testnet, .pubKey, String(repeating: "00", count: 32),
            "kaspatest:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhqrxplya"
        ),
        (
            .testnet, .pubKeyECDSA, String(repeating: "00", count: 33),
            "kaspatest:qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqhe837j2d"
        ),
        (
            .testnet, .pubKeyECDSA, "ba01fc5f4e9d9879599c69a3dafdb835a7255e5f2e934e9322ecd3af190ab0f60e",
            "kaspatest:qxaqrlzlf6wes72en3568khahq66wf27tuhfxn5nytkd8tcep2c0vrse6gdmpks"
        ),
        (
            .mainnet, .pubKey, String(repeating: "00", count: 32),
            "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"
        ),
        (
            .mainnet, .pubKey, "5fff3c4da18f45adcdd499e44611e9fff148ba69db3c4ea2ddd955fc46a59522",
            "kaspa:qp0l70zd5x85ttwd6jv7g3s3a8llzj96d8dncn4zmhv4tlzx5k2jyqh70xmfj"
        ),
    ]

    @Test(arguments: addressCases)
    func encodesAndDecodes(_ vector: (prefix: AddressPrefix, version: AddressVersion, payloadHex: String, expected: String)) throws {
        let address = try Address(
            prefix: vector.prefix,
            version: vector.version,
            payload: Data(hexString: vector.payloadHex)!
        )
        #expect(address.address == vector.expected)

        let decoded = try Address(string: vector.expected)
        #expect(decoded == address)
    }

    /// Codec-level vectors using the Rust test's short `a:`/`b:` prefixes and
    /// arbitrary payload lengths — exercise the bech32 variant directly.
    static let codecCases: [(prefix: String, versionByte: UInt8, payload: String, expected: String)] = [
        ("a", 0, "", "qqeq69uvrh"),
        ("a", 8, "", "pq99546ray"),
        ("b", 8, " ", "pqsqzsjd64fv"),
        ("b", 8, "-", "pqksmhczf8ud"),
        ("b", 8, "0", "pqcq53eqrk0e"),
        ("b", 8, "1", "pqcshg75y0vf"),
        ("b", 8, "-1", "pqknzl4e9y0zy"),
        ("b", 8, "11", "pqcnzt888ytdg"),
        ("b", 8, "abc", "ppskycc8txxxn2w"),
        ("b", 8, "1234598760", "pqcnyve5x5unsdekxqeusxeyu2"),
        ("b", 8, "abcdefghijklmnopqrstuvwxyz", "ppskycmyv4nxw6rfdf4kcmtwdac8zunnw36hvamc09aqtpppz8lk"),
        (
            "b", 8, "000000000000000000000000000000000000000000",
            "pqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrqvpsxqcrq7ag684l3"
        ),
    ]

    @Test(arguments: codecCases)
    func codecVectors(_ vector: (prefix: String, versionByte: UInt8, payload: String, expected: String)) throws {
        let payload = Data(vector.payload.utf8)
        let encoded = KaspaBech32.encodePayload(
            prefix: vector.prefix,
            versionByte: vector.versionByte,
            payload: payload
        )
        #expect(encoded == vector.expected)

        let decoded = try KaspaBech32.decodePayload(prefix: vector.prefix, encoded: vector.expected)
        #expect(decoded.versionByte == vector.versionByte)
        #expect(decoded.payload == payload)
    }
}

struct AddressValidationTests {
    static let zeroMainnet = "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"

    @Test func rejectsCorruptedChecksum() {
        // Last char changed e→l (from the Rust test).
        #expect(throws: KaspaError.invalidChecksum) {
            _ = try Address(string: "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4l")
        }
    }

    @Test func rejectsMissingCharacter() {
        #expect(throws: KaspaError.self) {
            _ = try Address(string: "kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e")
        }
    }

    @Test(arguments: ["1", "b", "B", "o", "O", "i", "I"])
    func rejectsInvalidCharacters(_ invalid: String) {
        let corrupted = "kaspa:qqqqqqqqqqqqq\(invalid)qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"
        #expect(throws: KaspaError.self) {
            _ = try Address(string: corrupted)
        }
    }

    @Test func rejectsWrongPrefix() {
        // Prefix participates in the checksum; a mainnet payload under a
        // testnet prefix must fail.
        let mainnetPayloadPart = Self.zeroMainnet.split(separator: ":")[1]
        #expect(throws: KaspaError.invalidChecksum) {
            _ = try Address(string: "kaspatest:\(mainnetPayloadPart)")
        }
    }

    @Test func rejectsWrongPayloadLength() {
        #expect(throws: KaspaError.self) {
            _ = try Address(prefix: .mainnet, version: .pubKey, payload: Data(repeating: 0, count: 31))
        }
        #expect(throws: KaspaError.self) {
            _ = try Address(prefix: .mainnet, version: .pubKeyECDSA, payload: Data(repeating: 0, count: 32))
        }
    }

    @Test func rejectsMissingSeparator() {
        #expect(throws: KaspaError.self) {
            _ = try Address(string: "kaspaqqqqqqqq")
        }
    }

    @Test func codableRoundTrip() throws {
        let address = try Address(string: Self.zeroMainnet)
        let encoded = try JSONEncoder().encode([address])
        let decoded = try JSONDecoder().decode([Address].self, from: encoded)
        #expect(decoded == [address])
        #expect(String(data: encoded, encoding: .utf8)!.contains(Self.zeroMainnet))
    }

    @Test func prefixMapping() throws {
        #expect(AddressPrefix(networkType: .mainnet).string == "kaspa")
        #expect(AddressPrefix(networkType: .testnet).string == "kaspatest")
        #expect(try AddressPrefix(string: "kaspa") == .mainnet)
        #expect(try AddressPrefix(string: "b") == .custom("b"))
        #expect(throws: KaspaError.self) { try AddressPrefix(string: "") }
        #expect(throws: KaspaError.self) { try AddressPrefix(string: "KASPA") }
    }
}
