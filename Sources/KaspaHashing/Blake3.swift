import Foundation

/// Pure-Swift BLAKE3 with keyed-mode support.
///
/// Kaspa's Toccata (v1-transaction) hash domains are keyed BLAKE3-256 where
/// the ASCII domain string, right-zero-padded to exactly 32 bytes, is the
/// BLAKE3 **key** (rusty-kaspa `crypto/hashes/src/hashers.rs`,
/// `blake3::Hasher::new_keyed(&KEY)`).
///
/// Implemented in-package (like ``Blake2b``) so keyed initialization is
/// byte-exact and validated against the official BLAKE3 test vectors plus
/// rusty-kaspa's frozen domain vectors. Ports the structure of the BLAKE3
/// reference implementation: chunk state + chaining-value stack, so inputs
/// of any length stream in O(1) memory.
public struct Blake3: Sendable {
    /// The required key length for keyed mode, in bytes (32).
    public static let keyLength = 32
    /// The default output length, in bytes (32).
    public static let outputLength = 32

    static let blockLength = 64
    static let chunkLength = 1024

    static let iv: [UInt32] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
        0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ]

    /// Message word permutation applied between the 7 rounds.
    private static let permutation: [Int] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

    struct Flags {
        static let chunkStart: UInt32 = 1 << 0
        static let chunkEnd: UInt32 = 1 << 1
        static let parent: UInt32 = 1 << 2
        static let root: UInt32 = 1 << 3
        static let keyedHash: UInt32 = 1 << 4
    }

    private let keyWords: [UInt32]
    private let flags: UInt32

    private var chunk: ChunkState
    /// Chaining values of completed subtrees, deepest last.
    private var cvStack: [[UInt32]] = []

    /// Unkeyed BLAKE3.
    public init() {
        self.init(keyWords: Self.iv, flags: 0)
    }

    /// Keyed BLAKE3. `key` must be exactly 32 bytes.
    public init(key: [UInt8]) {
        precondition(key.count == Self.keyLength, "BLAKE3 key must be 32 bytes")
        self.init(keyWords: Self.words(key), flags: Flags.keyedHash)
    }

    private init(keyWords: [UInt32], flags: UInt32) {
        self.keyWords = keyWords
        self.flags = flags
        chunk = ChunkState(keyWords: keyWords, chunkCounter: 0, flags: flags)
    }

    /// Absorbs more message bytes into the hasher state.
    public mutating func update(_ input: some Sequence<UInt8>) {
        for byte in input {
            // Roll a full chunk into the tree only once further input
            // arrives, so the final chunk keeps its CHUNK_END flagging.
            if chunk.length == Self.chunkLength {
                let cv = chunk.finalChainingValue()
                let counter = chunk.chunkCounter + 1
                pushChunkChainingValue(cv, totalChunks: counter)
                chunk = ChunkState(keyWords: keyWords, chunkCounter: counter, flags: flags)
            }
            chunk.update(byte)
        }
    }

    /// Returns the digest. Operates on a copy of the internal state, so the
    /// hasher itself can keep absorbing input afterwards (CryptoKit-style).
    public func finalize(outputLength: Int = Blake3.outputLength) -> Data {
        // Fold the stack right-to-left into a root output node.
        var output = chunk.output()
        for cv in cvStack.reversed() {
            output = Output.parent(left: cv, right: output.chainingValue(), keyWords: keyWords, flags: flags)
        }
        return output.rootBytes(count: outputLength)
    }

    /// One-shot hash.
    public static func hash(
        _ input: some Sequence<UInt8>,
        key: [UInt8]? = nil,
        outputLength: Int = Blake3.outputLength
    ) -> Data {
        var hasher = key.map(Blake3.init(key:)) ?? Blake3()
        hasher.update(input)
        return hasher.finalize(outputLength: outputLength)
    }

    // MARK: - Tree merging

    /// Adds a completed chunk's CV, merging completed subtrees. After chunk
    /// N (1-based count), the stack holds one CV per set bit of N.
    private mutating func pushChunkChainingValue(_ cv: [UInt32], totalChunks: UInt64) {
        var newCV = cv
        var count = totalChunks
        while count & 1 == 0 {
            let left = cvStack.removeLast()
            newCV = Self.parentChainingValue(left: left, right: newCV, keyWords: keyWords, flags: flags)
            count >>= 1
        }
        cvStack.append(newCV)
    }

    private static func parentChainingValue(
        left: [UInt32], right: [UInt32], keyWords: [UInt32], flags: UInt32
    ) -> [UInt32] {
        Output.parent(left: left, right: right, keyWords: keyWords, flags: flags).chainingValue()
    }

    // MARK: - Compression

    static func words(_ bytes: some Sequence<UInt8>) -> [UInt32] {
        let raw = Array(bytes)
        precondition(raw.count % 4 == 0)
        return raw.withUnsafeBytes { buffer in
            (0..<raw.count / 4).map { buffer.loadUnaligned(fromByteOffset: $0 * 4, as: UInt32.self).littleEndian }
        }
    }

    /// The BLAKE3 compression function. Returns the full 16-word state
    /// (callers take the first 8 for chaining values, all 16 for XOF).
    static func compress(
        chainingValue: [UInt32],
        blockWords: [UInt32],
        counter: UInt64,
        blockLength: UInt32,
        flags: UInt32
    ) -> [UInt32] {
        var state: [UInt32] = [
            chainingValue[0], chainingValue[1], chainingValue[2], chainingValue[3],
            chainingValue[4], chainingValue[5], chainingValue[6], chainingValue[7],
            iv[0], iv[1], iv[2], iv[3],
            UInt32(truncatingIfNeeded: counter), UInt32(truncatingIfNeeded: counter >> 32),
            blockLength, flags,
        ]
        var m = blockWords

        for round in 0..<7 {
            // Columns, then diagonals.
            g(&state, 0, 4, 8, 12, m[0], m[1])
            g(&state, 1, 5, 9, 13, m[2], m[3])
            g(&state, 2, 6, 10, 14, m[4], m[5])
            g(&state, 3, 7, 11, 15, m[6], m[7])
            g(&state, 0, 5, 10, 15, m[8], m[9])
            g(&state, 1, 6, 11, 12, m[10], m[11])
            g(&state, 2, 7, 8, 13, m[12], m[13])
            g(&state, 3, 4, 9, 14, m[14], m[15])
            if round < 6 {
                m = permutation.map { m[$0] }
            }
        }

        for index in 0..<8 {
            state[index] ^= state[index + 8]
            state[index + 8] ^= chainingValue[index]
        }
        return state
    }

    private static func g(
        _ state: inout [UInt32],
        _ a: Int, _ b: Int, _ c: Int, _ d: Int,
        _ mx: UInt32, _ my: UInt32
    ) {
        state[a] = state[a] &+ state[b] &+ mx
        state[d] = rotateRight(state[d] ^ state[a], 16)
        state[c] = state[c] &+ state[d]
        state[b] = rotateRight(state[b] ^ state[c], 12)
        state[a] = state[a] &+ state[b] &+ my
        state[d] = rotateRight(state[d] ^ state[a], 8)
        state[c] = state[c] &+ state[d]
        state[b] = rotateRight(state[b] ^ state[c], 7)
    }

    private static func rotateRight(_ value: UInt32, _ amount: UInt32) -> UInt32 {
        (value >> amount) | (value << (32 - amount))
    }

    // MARK: - Chunk state

    private struct ChunkState {
        var chainingValue: [UInt32]
        let chunkCounter: UInt64
        var block = [UInt8](repeating: 0, count: Blake3.blockLength)
        var blockCount = 0
        var blocksCompressed = 0
        let flags: UInt32

        var length: Int { blocksCompressed * Blake3.blockLength + blockCount }

        init(keyWords: [UInt32], chunkCounter: UInt64, flags: UInt32) {
            chainingValue = keyWords
            self.chunkCounter = chunkCounter
            self.flags = flags
        }

        private var startFlag: UInt32 { blocksCompressed == 0 ? Flags.chunkStart : 0 }

        mutating func update(_ byte: UInt8) {
            // Same deferral as the hasher: compress a buffered block only
            // when more input arrives, keeping CHUNK_END on the last one.
            if blockCount == Blake3.blockLength {
                let state = Blake3.compress(
                    chainingValue: chainingValue,
                    blockWords: Blake3.words(block),
                    counter: chunkCounter,
                    blockLength: UInt32(Blake3.blockLength),
                    flags: flags | startFlag
                )
                chainingValue = Array(state[0..<8])
                blocksCompressed += 1
                blockCount = 0
            }
            block[blockCount] = byte
            blockCount += 1
        }

        func output() -> Output {
            var finalBlock = block
            for index in blockCount..<Blake3.blockLength {
                finalBlock[index] = 0
            }
            return Output(
                inputChainingValue: chainingValue,
                blockWords: Blake3.words(finalBlock),
                counter: chunkCounter,
                blockLength: UInt32(blockCount),
                flags: flags | startFlag | Flags.chunkEnd
            )
        }

        func finalChainingValue() -> [UInt32] {
            output().chainingValue()
        }
    }

    /// A node whose compression is pending: finalized either as a chaining
    /// value (interior) or as root output (with the ROOT flag + XOF counter).
    private struct Output {
        let inputChainingValue: [UInt32]
        let blockWords: [UInt32]
        let counter: UInt64
        let blockLength: UInt32
        let flags: UInt32

        static func parent(left: [UInt32], right: [UInt32], keyWords: [UInt32], flags: UInt32) -> Output {
            Output(
                inputChainingValue: keyWords,
                blockWords: left + right,
                counter: 0,
                blockLength: UInt32(Blake3.blockLength),
                flags: flags | Flags.parent
            )
        }

        func chainingValue() -> [UInt32] {
            let state = Blake3.compress(
                chainingValue: inputChainingValue,
                blockWords: blockWords,
                counter: counter,
                blockLength: blockLength,
                flags: flags
            )
            return Array(state[0..<8])
        }

        func rootBytes(count: Int) -> Data {
            var out = Data(capacity: count)
            var outputBlockCounter: UInt64 = 0
            while out.count < count {
                let state = Blake3.compress(
                    chainingValue: inputChainingValue,
                    blockWords: blockWords,
                    counter: outputBlockCounter,
                    blockLength: blockLength,
                    flags: flags | Flags.root
                )
                for word in state {
                    withUnsafeBytes(of: word.littleEndian) { out.append(contentsOf: $0) }
                }
                outputBlockCounter += 1
            }
            return out.prefix(count)
        }
    }
}
