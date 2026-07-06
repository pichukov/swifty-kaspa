import CryptoKit
import Foundation
import KaspaCore

/// Base58 / Base58Check (Bitcoin alphabet) — used for extended-key
/// serialization (`kprv…`/`kpub…`).
enum Base58 {
    static let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

    private static let reverseAlphabet: [UInt8: UInt8] = {
        var map: [UInt8: UInt8] = [:]
        for (index, char) in alphabet.enumerated() {
            map[char.asciiValue!] = UInt8(index)
        }
        return map
    }()

    static func encode(_ data: Data) -> String {
        let leadingZeros = data.prefix { $0 == 0 }.count

        var digits: [UInt8] = []
        for byte in data {
            var carry = Int(byte)
            for index in digits.indices {
                carry += Int(digits[index]) << 8
                digits[index] = UInt8(carry % 58)
                carry /= 58
            }
            while carry > 0 {
                digits.append(UInt8(carry % 58))
                carry /= 58
            }
        }

        var result = String(repeating: "1", count: leadingZeros)
        result.append(contentsOf: digits.reversed().map { alphabet[Int($0)] })
        return result
    }

    static func decode(_ string: String) throws -> Data {
        let leadingOnes = string.prefix { $0 == "1" }.count

        var bytes: [UInt8] = []
        for char in string.utf8 {
            guard let digit = reverseAlphabet[char] else {
                throw KaspaError.invalidCharacter
            }
            var carry = Int(digit)
            for index in bytes.indices {
                carry += Int(bytes[index]) * 58
                bytes[index] = UInt8(carry & 0xff)
                carry >>= 8
            }
            while carry > 0 {
                bytes.append(UInt8(carry & 0xff))
                carry >>= 8
            }
        }

        return Data(repeating: 0, count: leadingOnes) + Data(bytes.reversed())
    }

    // MARK: Base58Check (4-byte double-SHA256 checksum)

    static func encodeCheck(_ data: Data) -> String {
        let checksum = Data(SHA256.hash(data: Data(SHA256.hash(data: data)))).prefix(4)
        return encode(data + checksum)
    }

    static func decodeCheck(_ string: String) throws -> Data {
        let decoded = try decode(string)
        guard decoded.count >= 4 else {
            throw KaspaError.malformed("base58check payload too short")
        }
        let payload = decoded.dropLast(4)
        let checksum = decoded.suffix(4)
        let expected = Data(SHA256.hash(data: Data(SHA256.hash(data: payload)))).prefix(4)
        guard checksum == expected else {
            throw KaspaError.invalidChecksum
        }
        return Data(payload)
    }
}
