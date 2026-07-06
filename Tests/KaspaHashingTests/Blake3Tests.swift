import Foundation
import Testing
@testable import KaspaHashing

/// Official BLAKE3 test vectors (BLAKE3-team/BLAKE3 `test_vectors/test_vectors.json`).
///
/// Input is the repeating byte pattern 0,1,…,250,0,1,… truncated to
/// `input_len`; the keyed vectors use the 32-byte ASCII key below. Lengths
/// are chosen to cross every structural boundary: sub-block, exact block,
/// block+1, sub-chunk, exact chunk, chunk+1, and multi-level trees.
struct Blake3Tests {
    private static let officialKey = Array("whats the Elvish word for friend".utf8)

    private static func patternInput(_ count: Int) -> [UInt8] {
        (0..<count).map { UInt8($0 % 251) }
    }

    /// (inputLength, unkeyed hash, keyed hash) — 32-byte digests.
    private static let vectors: [(Int, String, String)] = [
        (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"),
        (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b"),
        (63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
             "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae"),
        (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
             "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6"),
        (65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
             "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72"),
        (127, "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d",
              "c64200ae7dfaf35577ac5a9521c47863fb71514a3bcad18819218b818de85818"),
        (128, "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef",
              "b04fe15577457267ff3b6f3c947d93be581e7e3a4b018679125eaf86f6a628ec"),
        (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
               "c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e"),
        (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
               "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4"),
        (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
               "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"),
        (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
               "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1"),
        (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
               "044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df191770"),
        (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
               "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0"),
        (31744, "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47",
                "efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a419"),
        (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
                 "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7"),
    ]

    @Test func officialUnkeyedVectors() {
        for (length, expected, _) in Self.vectors {
            let digest = Blake3.hash(Self.patternInput(length))
            #expect(digest.hexString == expected, "input_len \(length)")
        }
    }

    @Test func officialKeyedVectors() {
        for (length, _, expected) in Self.vectors {
            let digest = Blake3.hash(Self.patternInput(length), key: Self.officialKey)
            #expect(digest.hexString == expected, "input_len \(length)")
        }
    }

    // MARK: Extended (XOF) output — full 131-byte official vectors

    @Test func extendedOutputEmptyInput() {
        let digest = Blake3.hash([], outputLength: 131)
        #expect(digest.hexString ==
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d")
    }

    @Test func extendedKeyedOutputOneChunk() {
        let digest = Blake3.hash(Self.patternInput(1024), key: Self.officialKey, outputLength: 131)
        #expect(digest.hexString ==
            "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4a78bc838c72852d4f49c864acb7adafe2478e824afe51c8919d06168414c265f298a8094b1ad813a9b8614acabac321f24ce61c5a5346eb519520d38ecc43e89b5000236df0597243e4d2493fd626730e2ba17ac4d8824d09d1a4a8f57b8227778e2de")
    }

    // MARK: Streaming semantics

    @Test func chunkedUpdateMatchesOneShot() {
        // Cross block AND chunk boundaries: 3100 bytes in irregular pieces.
        let input = Self.patternInput(3100)
        let oneShot = Blake3.hash(input, key: Self.officialKey)

        var hasher = Blake3(key: Self.officialKey)
        var remaining = input[...]
        for pieceSize in [1, 63, 64, 1024, 1000, 5, 900] where remaining.isEmpty == false {
            let piece = remaining.prefix(pieceSize)
            hasher.update(piece)
            remaining = remaining.dropFirst(piece.count)
        }
        hasher.update(remaining)
        #expect(hasher.finalize() == oneShot)
    }

    @Test func finalizeDoesNotConsumeState() {
        var hasher = Blake3()
        hasher.update(Array("hello".utf8))
        let first = hasher.finalize()
        let second = hasher.finalize()
        #expect(first == second)

        hasher.update(Array(" world".utf8))
        #expect(hasher.finalize() == Blake3.hash(Array("hello world".utf8)))
    }
}
