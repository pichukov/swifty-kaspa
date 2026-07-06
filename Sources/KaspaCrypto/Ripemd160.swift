import Foundation

/// Pure-Swift RIPEMD-160.
///
/// Needed only for BIP-32 key fingerprints —
/// `RIPEMD160(SHA256(compressed_pubkey))[0..<4]` — since CryptoKit does not
/// provide it. Implemented from the reference specification and validated
/// against the published test vectors.
public enum Ripemd160 {
    /// The RIPEMD-160 digest length, in bytes (20).
    public static let digestLength = 20

    /// Computes the RIPEMD-160 digest of `input`.
    /// - Parameter input: the message bytes to hash.
    /// - Returns: the 20-byte digest.
    public static func hash(_ input: Data) -> Data {
        var h: (UInt32, UInt32, UInt32, UInt32, UInt32) =
            (0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0)

        // MD-style padding: 0x80, zeros, then bit length as 64-bit LE.
        var message = input
        let bitLength = UInt64(input.count) * 8
        message.append(0x80)
        while message.count % 64 != 56 { message.append(0) }
        withUnsafeBytes(of: bitLength.littleEndian) { message.append(contentsOf: $0) }

        message.withUnsafeBytes { raw in
            for blockStart in stride(from: 0, to: message.count, by: 64) {
                var x = [UInt32](repeating: 0, count: 16)
                for word in 0..<16 {
                    x[word] = raw.loadUnaligned(fromByteOffset: blockStart + word * 4, as: UInt32.self).littleEndian
                }
                compress(&h, x)
            }
        }

        var out = Data(capacity: digestLength)
        for word in [h.0, h.1, h.2, h.3, h.4] {
            withUnsafeBytes(of: word.littleEndian) { out.append(contentsOf: $0) }
        }
        return out
    }

    // MARK: - Compression

    private static let leftIndex: [Int] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ]

    private static let rightIndex: [Int] = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ]

    private static let leftRotation: [UInt32] = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    ]

    private static let rightRotation: [UInt32] = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    ]

    private static let leftConstant: [UInt32] = [
        0x0000_0000, 0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xa953_fd4e,
    ]

    private static let rightConstant: [UInt32] = [
        0x50a2_8be6, 0x5c4d_d124, 0x6d70_3ef3, 0x7a6d_76e9, 0x0000_0000,
    ]

    private static func round(_ index: Int, _ x: UInt32, _ y: UInt32, _ z: UInt32) -> UInt32 {
        switch index {
        case 0: x ^ y ^ z
        case 1: (x & y) | (~x & z)
        case 2: (x | ~y) ^ z
        case 3: (x & z) | (y & ~z)
        default: x ^ (y | ~z)
        }
    }

    private static func compress(_ h: inout (UInt32, UInt32, UInt32, UInt32, UInt32), _ x: [UInt32]) {
        var (al, bl, cl, dl, el) = h
        var (ar, br, cr, dr, er) = h

        for step in 0..<80 {
            let group = step / 16

            var t = al &+ round(group, bl, cl, dl) &+ x[leftIndex[step]] &+ leftConstant[group]
            t = rotateLeft(t, leftRotation[step]) &+ el
            (al, el, dl, cl, bl) = (el, dl, rotateLeft(cl, 10), bl, t)

            t = ar &+ round(4 - group, br, cr, dr) &+ x[rightIndex[step]] &+ rightConstant[group]
            t = rotateLeft(t, rightRotation[step]) &+ er
            (ar, er, dr, cr, br) = (er, dr, rotateLeft(cr, 10), br, t)
        }

        let t = h.1 &+ cl &+ dr
        h.1 = h.2 &+ dl &+ er
        h.2 = h.3 &+ el &+ ar
        h.3 = h.4 &+ al &+ br
        h.4 = h.0 &+ bl &+ cr
        h.0 = t
    }

    private static func rotateLeft(_ value: UInt32, _ amount: UInt32) -> UInt32 {
        (value << amount) | (value >> (32 - amount))
    }
}
