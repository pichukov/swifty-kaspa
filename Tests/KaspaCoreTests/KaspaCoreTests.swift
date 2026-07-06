import Foundation
import Testing
@testable import KaspaCore

struct HexTests {
    @Test func roundTrip() throws {
        let bytes = Data((0...255).map { UInt8($0) })
        let encoded = bytes.hexString
        #expect(try Hex.decode(encoded) == bytes)
    }

    @Test func decodesUppercase() throws {
        #expect(try Hex.decode("DEADbeef") == Data([0xde, 0xad, 0xbe, 0xef]))
    }

    @Test(arguments: ["a", "zz", "0g"])
    func rejectsMalformed(_ input: String) {
        #expect(throws: KaspaError.self) { try Hex.decode(input) }
    }
}

struct DataWriterTests {
    @Test func littleEndianLayout() {
        var writer = DataWriter()
        writer.writeUInt16(0x0102)
        writer.writeUInt32(0x0304_0506)
        writer.writeUInt64(0x0708_090a_0b0c_0d0e)
        writer.writeBool(true)
        writer.writeLength(3)
        writer.writeVarBytes(Data([0xaa, 0xbb]))

        let expected: [UInt8] =
            [0x02, 0x01]
            + [0x06, 0x05, 0x04, 0x03]
            + [0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07]
            + [0x01]
            + [0x03, 0, 0, 0, 0, 0, 0, 0]
            + [0x02, 0, 0, 0, 0, 0, 0, 0] + [0xaa, 0xbb]
        #expect(writer.data == Data(expected))
    }

    @Test func readerRoundTrip() throws {
        var writer = DataWriter()
        writer.writeUInt16(41000)
        writer.writeUInt32(3_000_000_000)
        writer.writeUInt64(.max)
        writer.writeVarBytes(Data([1, 2, 3]))
        writer.writeBool(false)

        var reader = DataReader(writer.data)
        #expect(try reader.readUInt16() == 41000)
        #expect(try reader.readUInt32() == 3_000_000_000)
        #expect(try reader.readUInt64() == .max)
        #expect(try reader.readVarBytes() == Data([1, 2, 3]))
        #expect(try reader.readBool() == false)
        #expect(reader.isAtEnd)
    }

    @Test func readerHandlesDataSlices() throws {
        // Data slices retain their parent's indices; the reader must normalize.
        let full = Data([9, 9, 0x2a, 0, 0, 0])
        var reader = DataReader(full.dropFirst(2))
        #expect(try reader.readUInt32() == 42)
    }

    @Test func readerRejectsTruncation() {
        var reader = DataReader(Data([1, 2]))
        #expect(throws: KaspaError.self) { try reader.readUInt32() }
    }
}

struct Hash32Tests {
    @Test func hexRoundTrip() throws {
        let hex = "50272a9e37c728026f93d0eda6ab4467f627338b879076483c88d291193cb3bf"
        let hash = try Hash32(hexString: hex)
        #expect(hash.hexString == hex)
        #expect(hash.description == hex)
    }

    @Test func rejectsWrongLength() {
        #expect(throws: KaspaError.self) { try Hash32(Data([1, 2, 3])) }
    }

    @Test func codableAsHexString() throws {
        let hash = try Hash32(hexString: String(repeating: "ab", count: 32))
        let encoded = try JSONEncoder().encode([hash])
        let decoded = try JSONDecoder().decode([Hash32].self, from: encoded)
        #expect(decoded == [hash])
    }
}

struct NetworkTests {
    @Test func prefixes() {
        #expect(NetworkType.mainnet.addressPrefix == "kaspa")
        #expect(NetworkType.testnet.addressPrefix == "kaspatest")
        #expect(NetworkType.simnet.addressPrefix == "kaspasim")
        #expect(NetworkType.devnet.addressPrefix == "kaspadev")
    }

    @Test func ports() {
        #expect(NetworkType.mainnet.wrpcJsonPort == 18110)
        #expect(NetworkType.mainnet.wrpcBorshPort == 17110)
        #expect(NetworkType.mainnet.grpcPort == 16110)
        #expect(NetworkType.testnet.wrpcJsonPort == 18210)
    }

    @Test func networkIdParsing() throws {
        #expect(try NetworkId(string: "mainnet") == .mainnet)
        #expect(try NetworkId(string: "testnet-10") == .testnet10)
        #expect(NetworkId.testnet10.description == "testnet-10")
        #expect(throws: KaspaError.self) { try NetworkId(string: "moonnet") }
    }
}

struct SompiTests {
    @Test func conversions() throws {
        #expect(try KaspaUnit.sompi(fromKas: 1) == 100_000_000)
        #expect(try KaspaUnit.sompi(fromKas: Decimal(string: "1.5")!) == 150_000_000)
        #expect(try KaspaUnit.sompi(fromKas: Decimal(string: "0.00000001")!) == 1)
        #expect(KaspaUnit.kasString(fromSompi: 150_000_000) == "1.5")
        #expect(KaspaUnit.kasString(fromSompi: 1) == "0.00000001")
        #expect(KaspaUnit.kasString(fromSompi: 200_000_000) == "2")
    }

    @Test func rejectsExcessPrecision() {
        #expect(throws: KaspaError.self) {
            try KaspaUnit.sompi(fromKas: Decimal(string: "0.000000001")!)
        }
    }
}
