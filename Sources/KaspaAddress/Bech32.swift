import Foundation
import KaspaCore

/// Kaspa's CashAddr-style bech32 variant
/// (rusty-kaspa `crypto/addresses/src/bech32.rs`).
///
/// Differences from BIP-173 bech32:
/// - 64-bit polymod with five 40-bit generators (BCH code from the
///   Bitcoin Cash CashAddr spec), not bech32's 30-bit polymod.
/// - 8-symbol (40-bit) checksum instead of 6 symbols.
/// - Checksum input is `(prefix chars & 0x1f) ‖ 0 ‖ payload₅ ‖ 0⁸`.
///
/// The payload encoded here is `version_byte ‖ raw_payload` converted to
/// 5-bit groups. Case-sensitive lowercase charset.
enum KaspaBech32 {
    static let charset: [Character] = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l")

    /// charset character → 5-bit value.
    private static let reverseCharset: [UInt8: UInt8] = {
        var map: [UInt8: UInt8] = [:]
        for (index, char) in charset.enumerated() {
            map[char.asciiValue!] = UInt8(index)
        }
        return map
    }()

    // MARK: Polymod / checksum

    private static func polymod(_ values: some Sequence<UInt8>) -> UInt64 {
        var c: UInt64 = 1
        for d in values {
            let c0 = c >> 35
            c = ((c & 0x07_ffff_ffff) << 5) ^ UInt64(d)
            if c0 & 0x01 != 0 { c ^= 0x98_f2bc_8e61 }
            if c0 & 0x02 != 0 { c ^= 0x79_b76d_99e2 }
            if c0 & 0x04 != 0 { c ^= 0xf3_3e5f_b3c4 }
            if c0 & 0x08 != 0 { c ^= 0xae_2eab_e2a8 }
            if c0 & 0x10 != 0 { c ^= 0x1e_4f43_e470 }
        }
        return c ^ 1
    }

    private static func checksum(payload5: [UInt8], prefix: String) -> UInt64 {
        let prefix5 = prefix.utf8.map { $0 & 0x1f }
        return polymod(prefix5 + [0] + payload5 + [UInt8](repeating: 0, count: 8))
    }

    // MARK: Bit-group conversion

    /// 8-bit bytes → 5-bit groups, right-zero-padded.
    static func conv8to5(_ payload: [UInt8]) -> [UInt8] {
        var fiveBit: [UInt8] = []
        fiveBit.reserveCapacity((payload.count * 8 + 4) / 5)
        var buffer: UInt16 = 0
        var bits = 0
        for byte in payload {
            buffer = (buffer << 8) | UInt16(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                fiveBit.append(UInt8(buffer >> bits))
                buffer &= (1 << bits) - 1
            }
        }
        if bits > 0 {
            fiveBit.append(UInt8(buffer << (5 - bits)))
        }
        return fiveBit
    }

    /// 5-bit groups → 8-bit bytes, right padding ignored.
    static func conv5to8(_ payload: [UInt8]) -> [UInt8] {
        var eightBit: [UInt8] = []
        eightBit.reserveCapacity(payload.count * 5 / 8)
        var buffer: UInt16 = 0
        var bits = 0
        for group in payload {
            buffer = (buffer << 5) | UInt16(group)
            bits += 5
            while bits >= 8 {
                bits -= 8
                eightBit.append(UInt8(buffer >> bits))
                buffer &= (1 << bits) - 1
            }
        }
        return eightBit
    }

    // MARK: Encode / decode

    /// Encodes `versionByte ‖ payload` under the given prefix. Returns only
    /// the data part (without `prefix:`).
    static func encodePayload(prefix: String, versionByte: UInt8, payload: Data) -> String {
        let payload5 = conv8to5([versionByte] + payload)
        let check = checksum(payload5: payload5, prefix: prefix)
        // Low 5 bytes of the 40-bit checksum, big-endian, as 8 five-bit symbols.
        let checksumBytes = Array(withUnsafeBytes(of: check.bigEndian) { Data($0) }.dropFirst(3))
        let symbols = payload5 + conv8to5(checksumBytes)
        return String(symbols.map { charset[Int($0)] })
    }

    /// Decodes the data part (without `prefix:`); the prefix participates in
    /// checksum validation.
    static func decodePayload(prefix: String, encoded: String) throws -> (versionByte: UInt8, payload: Data) {
        var symbols: [UInt8] = []
        symbols.reserveCapacity(encoded.utf8.count)
        for char in encoded.utf8 {
            guard let value = reverseCharset[char] else {
                throw KaspaError.invalidCharacter
            }
            symbols.append(value)
        }
        guard symbols.count >= 8 else {
            throw KaspaError.malformed("address payload too short")
        }

        let payload5 = Array(symbols.dropLast(8))
        let checksum5 = Array(symbols.suffix(8))

        let checksumBytes = conv5to8(checksum5)
        guard checksumBytes.count == 5 else {
            throw KaspaError.invalidChecksum
        }
        var expected: UInt64 = 0
        for byte in checksumBytes {
            expected = expected << 8 | UInt64(byte)
        }
        guard checksum(payload5: payload5, prefix: prefix) == expected else {
            throw KaspaError.invalidChecksum
        }

        let payload8 = conv5to8(payload5)
        guard let versionByte = payload8.first else {
            throw KaspaError.malformed("address payload missing version")
        }
        return (versionByte, Data(payload8.dropFirst()))
    }
}
