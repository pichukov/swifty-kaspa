import Foundation

/// Hex encoding/decoding used throughout the SDK.
///
/// Kaspa's JSON-RPC and human-readable formats represent all byte blobs
/// (hashes, scripts, payloads) as lowercase hex strings.
public enum Hex {
    /// Lowercase hex string for the given bytes.
    public static func encode(_ bytes: some Sequence<UInt8>) -> String {
        var out = String()
        for byte in bytes {
            out.append(Self.digits[Int(byte >> 4)])
            out.append(Self.digits[Int(byte & 0x0f)])
        }
        return out
    }

    /// Decodes a hex string (case-insensitive, no `0x` prefix) into bytes.
    public static func decode(_ string: String) throws -> Data {
        let utf8 = Array(string.utf8)
        guard utf8.count.isMultiple(of: 2) else {
            throw KaspaError.invalidHex(string)
        }
        var data = Data(capacity: utf8.count / 2)
        var index = 0
        while index < utf8.count {
            guard let high = nibble(utf8[index]), let low = nibble(utf8[index + 1]) else {
                throw KaspaError.invalidHex(string)
            }
            data.append(high << 4 | low)
            index += 2
        }
        return data
    }

    private static let digits: [Character] = Array("0123456789abcdef")

    private static func nibble(_ char: UInt8) -> UInt8? {
        switch char {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): char - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): char - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): char - UInt8(ascii: "A") + 10
        default: nil
        }
    }
}

extension Data {
    /// Lowercase hex representation.
    public var hexString: String { Hex.encode(self) }

    /// Creates data from a hex string, or nil if malformed.
    public init?(hexString: String) {
        guard let data = try? Hex.decode(hexString) else { return nil }
        self = data
    }
}
