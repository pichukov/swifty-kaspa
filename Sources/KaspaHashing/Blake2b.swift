import Foundation

/// Pure-Swift BLAKE2b (RFC 7693) with keyed-mode support.
///
/// Kaspa's domain-separated hashing is keyed BLAKE2b-256 where the ASCII
/// domain string is passed as the BLAKE2b **key** and the digest length is
/// 32 bytes (rusty-kaspa `crypto/hashes/src/hashers.rs`, `blake2b_simd`
/// `Params::new().hash_length(32).key(domain)`).
///
/// Implemented in-package (rather than as an external dependency) so the
/// keyed initialization is byte-exact and validated against both the
/// RFC 7693 vectors and rusty-kaspa's frozen test vectors.
public struct Blake2b: Sendable {
    /// The BLAKE2b compression block size, in bytes (128).
    public static let blockSize = 128
    /// The maximum supported digest length, in bytes (64).
    public static let maxDigestLength = 64
    /// The maximum supported key length, in bytes (64).
    public static let maxKeyLength = 64

    private static let iv: [UInt64] = [
        0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
    ]

    /// Message-word schedule. Rounds 10 and 11 repeat rows 0 and 1.
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    /// The configured output length of this hasher, in bytes.
    public let digestLength: Int

    private var h: [UInt64]
    private var t0: UInt64 = 0
    private var t1: UInt64 = 0
    private var buffer = [UInt8](repeating: 0, count: Blake2b.blockSize)
    private var bufferCount = 0

    /// - Parameters:
    ///   - digestLength: output length in bytes (1...64).
    ///   - key: optional key (0...64 bytes). Kaspa passes the ASCII domain
    ///     string here; BLAKE2b zero-pads it to a full 128-byte block.
    public init(digestLength: Int = 64, key: [UInt8] = []) {
        precondition((1...Self.maxDigestLength).contains(digestLength), "invalid BLAKE2b digest length")
        precondition(key.count <= Self.maxKeyLength, "BLAKE2b key too long")
        self.digestLength = digestLength

        // Parameter block word 0: digest_length | key_length << 8 | fanout(1) << 16 | depth(1) << 24
        h = Self.iv
        h[0] ^= 0x0101_0000 ^ (UInt64(key.count) << 8) ^ UInt64(digestLength)

        if key.isEmpty == false {
            var keyBlock = [UInt8](repeating: 0, count: Self.blockSize)
            keyBlock.replaceSubrange(0..<key.count, with: key)
            update(keyBlock)
        }
    }

    /// Absorbs more message bytes into the hasher state.
    public mutating func update(_ input: some Sequence<UInt8>) {
        for byte in input {
            // Compress a buffered block only once further input arrives,
            // so the final (possibly full) block is flagged correctly.
            if bufferCount == Self.blockSize {
                incrementCounter(by: UInt64(Self.blockSize))
                compress(isFinal: false)
                bufferCount = 0
            }
            buffer[bufferCount] = byte
            bufferCount += 1
        }
    }

    /// Returns the digest. Operates on a copy of the internal state, so the
    /// hasher itself can keep absorbing input afterwards (CryptoKit-style).
    public func finalize() -> Data {
        var state = self
        state.incrementCounter(by: UInt64(state.bufferCount))
        for index in state.bufferCount..<Self.blockSize {
            state.buffer[index] = 0
        }
        state.compress(isFinal: true)

        var out = Data(capacity: Self.maxDigestLength)
        for word in state.h {
            withUnsafeBytes(of: word.littleEndian) { out.append(contentsOf: $0) }
        }
        return Data(out.prefix(digestLength))
    }

    /// One-shot hash.
    public static func hash(
        _ input: some Sequence<UInt8>,
        key: [UInt8] = [],
        digestLength: Int = 64
    ) -> Data {
        var hasher = Blake2b(digestLength: digestLength, key: key)
        hasher.update(input)
        return hasher.finalize()
    }

    /// One-shot un-keyed BLAKE2b-256 — used for Kaspa P2SH script hashes
    /// (rusty-kaspa `crypto/txscript/src/standard.rs`).
    public static func hash256(_ input: some Sequence<UInt8>) -> Data {
        hash(input, digestLength: 32)
    }

    // MARK: - Compression

    private mutating func incrementCounter(by amount: UInt64) {
        let (sum, overflow) = t0.addingReportingOverflow(amount)
        t0 = sum
        if overflow { t1 &+= 1 }
    }

    private mutating func compress(isFinal: Bool) {
        // Load the 128-byte block as 16 little-endian words.
        var m = [UInt64](repeating: 0, count: 16)
        buffer.withUnsafeBytes { raw in
            for index in 0..<16 {
                m[index] = raw.loadUnaligned(fromByteOffset: index * 8, as: UInt64.self).littleEndian
            }
        }

        var v = h + Self.iv
        v[12] ^= t0
        v[13] ^= t1
        if isFinal { v[14] = ~v[14] }

        for round in 0..<12 {
            let s = Self.sigma[round]
            mix(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            mix(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            mix(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            mix(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            mix(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            mix(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            mix(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            mix(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for index in 0..<8 {
            h[index] ^= v[index] ^ v[index + 8]
        }
    }

    private func mix(
        _ v: inout [UInt64],
        _ a: Int, _ b: Int, _ c: Int, _ d: Int,
        _ x: UInt64, _ y: UInt64
    ) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotateRight(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotateRight(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], 63)
    }

    private func rotateRight(_ value: UInt64, _ amount: UInt64) -> UInt64 {
        (value >> amount) | (value << (64 - amount))
    }
}
