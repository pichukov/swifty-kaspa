import Foundation
import Testing
@testable import KaspaHashing

struct Blake2bTests {
    // MARK: RFC 7693 / official KAT vectors

    @Test func unkeyedEmptyInput512() {
        let digest = Blake2b.hash([], digestLength: 64)
        #expect(digest.hexString ==
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce")
    }

    @Test func unkeyedAbc512() {
        let digest = Blake2b.hash(Array("abc".utf8), digestLength: 64)
        #expect(digest.hexString ==
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
    }

    /// Official BLAKE2b KAT: key = 0x00...0x3f (64 bytes).
    private static let katKey = [UInt8](0...63)

    @Test func keyedEmptyInput512() {
        let digest = Blake2b.hash([], key: Self.katKey, digestLength: 64)
        #expect(digest.hexString ==
            "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568")
    }

    @Test func keyedSingleZeroByte512() {
        let digest = Blake2b.hash([0], key: Self.katKey, digestLength: 64)
        #expect(digest.hexString ==
            "961f6dd1e4dd30f63901690c512e78e4b45e4742ed197c3c5e45c549fd25f2e4187b0bc9fe30492b16b0d0bc4ef9b0f34c7003fac09a5ef1532e69430234cebd")
    }

    // MARK: Streaming semantics

    @Test func chunkedUpdateMatchesOneShot() {
        // Cross block boundaries: 300 bytes fed in irregular chunks.
        let input = (0..<300).map { UInt8(truncatingIfNeeded: $0 &* 7) }
        let oneShot = Blake2b.hash(input, key: Array("TransactionHash".utf8), digestLength: 32)

        var hasher = Blake2b(digestLength: 32, key: Array("TransactionHash".utf8))
        var remaining = input[...]
        for chunkSize in [1, 127, 128, 1, 43] where remaining.isEmpty == false {
            let chunk = remaining.prefix(chunkSize)
            hasher.update(chunk)
            remaining = remaining.dropFirst(chunk.count)
        }
        hasher.update(remaining)
        #expect(hasher.finalize() == oneShot)
    }

    @Test func finalizeDoesNotConsumeState() {
        var hasher = Blake2b(digestLength: 32)
        hasher.update(Array("hello".utf8))
        let first = hasher.finalize()
        let second = hasher.finalize()
        #expect(first == second)

        // State must remain usable for further absorption.
        hasher.update(Array(" world".utf8))
        let extended = hasher.finalize()
        #expect(extended == Blake2b.hash(Array("hello world".utf8), digestLength: 32))
    }

    @Test func exactBlockBoundaryInput() {
        // 128- and 256-byte inputs exercise the "final full block" path.
        for size in [128, 256] {
            let input = [UInt8](repeating: 0xab, count: size)
            var hasher = Blake2b(digestLength: 32)
            hasher.update(input)
            #expect(hasher.finalize() == Blake2b.hash(input, digestLength: 32))
        }
    }
}
