import Foundation
import KaspaCore
import Testing
@testable import KaspaHashing

/// Golden vectors extracted verbatim from rusty-kaspa v2.0.1
/// `crypto/hashes/src/hashers.rs` `test_vectors()`.
struct DomainHasherTests {
    /// The five shared test inputs from the Rust test.
    static let inputs: [[UInt8]] = [
        [],
        [1],
        [
            5, 199, 126, 44, 71, 32, 82, 139, 122, 217, 43, 48, 52, 112, 40, 209,
            180, 83, 139, 231, 72, 48, 136, 48, 168, 226, 133, 7, 60, 4, 160, 205,
        ],
        [UInt8](repeating: 42, count: 64),
        [UInt8](repeating: 0, count: 8),
    ]

    static let expectations: [(domain: HashDomain, digests: [String])] = [
        (.transactionHash, [
            "50272a9e37c728026f93d0eda6ab4467f627338b879076483c88d291193cb3bf",
            "f9bf7e04c712621a0f4bb75d763f9ef5f73af6c438fd15b80744393bc96398ad",
            "8e791f3edcc92b71b8de2778efbc4666ee5bd146acbe8723a55bca26b022b0e0",
            "a6dab1a3088548c62d13a082fa28e870fdbbe51adcd8c364e2ea37e473c04d81",
            "3b79b78b967233843ad30f707b165eb3d6a91af8338076be8755c46a963c3d1d",
        ]),
        (.transactionID, [
            "e5f65efda0894d2b0590c2e9e46e9acc03032f505a1522f5e8c78c5ec70b1d9c",
            "aea52cf5e5a13da13a52dd69abd636eb1b0f86e58bc1dda6b17886b94593415a",
            "a50a2f87bdce075740189e9e23907ae22b5addbd875ccb70c116811b1fa5fb18",
            "0db7a485f7013a346a8f7f5caf73d52ca3c3b5ee101ad8753adedd4235b7236b",
            "2afc9c855854b0a6e94a722c3451d0cdfc8c11748b78ef65b9786f87b48d0d07",
        ]),
        (.transactionSigningHash, [
            "34c75037ad62740d4b3228f88f844f7901c07bfacd55a045be518eabc15e52ce",
            "8523b0471bcbea04575ccaa635eef9f9114f2890bda54367e5ff8caa3878bf82",
            "a51c49d9eb3d13f9de16e1aa8d1ff17668d55633ce00f36a643ac714b0fb137f",
            "487f199ef74c3e893e85bd37770e6334575a2d4d113b2e10474593c49807de93",
            "6392adc33a8e24e9a0a0c4c5f07f9c1cc958ad40c16d7a9a276e374cebb4e32b",
        ]),
        (.blockHash, [
            "a80b6aa20f20b15ebabe2b1949527f78a257594a732e774de637d85e6973a768",
            "5643023add641f9421187b8c9aa3c6c73227d5ec34131c61a08d35b43e7e4b65",
            "4dc3bf72045431e46f8839a7d390898f27c887fddd8637149bfb70f732f04334",
            "15d7648e69023dca65c949a61ea166192049f449c604523494813873b19918a7",
            "3ac41af8385ea5d902ce6d47f509b7accc9c631f1d57a719d777874467f6d877",
        ]),
        (.merkleBranchHash, [
            "4de3617db456d01248173f17ec58196e92fbd994b636476db4b875ed2ec84054",
            "5737cd8b6fca5a30c19a491323a14e6b7021641cb3f8875f10c7a2eafd3cf43f",
            "a49eeda61cc75e0a8e5915829752fe0ad97620d6d32de7c9883595b0810ca33e",
            "28f33681dcff1313674e07dacc2d74c3089f6d8cea7a4f8792a71fd870988ee5",
            "2d53a43a42020a5091c125230bcd8a4cf0eeb188333e68325d4bce58a1c75ca3",
        ]),
    ]

    /// Mirrors the Rust `run_test_vector`: the hasher is deliberately NOT
    /// reset between inputs — digest `i` covers the concatenation of
    /// inputs `0...i`, exercising incremental hashing against golden data.
    @Test(arguments: expectations)
    func blake2bDomainVectors(_ expectation: (domain: HashDomain, digests: [String])) {
        var hasher = KaspaHasher(expectation.domain)
        for (input, expected) in zip(Self.inputs, expectation.digests) {
            hasher.update(input)
            let digest = hasher.finalize()
            #expect(digest.hexString == expected, "domain \(expectation.domain.rawValue)")
        }
    }

    /// The BLAKE3 domains (Toccata/v1). Only `PayloadDigest` has published
    /// vectors among the wallet-relevant domains; the first digest (empty
    /// input) doubles as the `ZERO_PAYLOAD_DIGEST` consensus constant.
    @Test func blake3PayloadDigestVectors() {
        let expected = [
            "9c0ca2acb45e92ffe6ceb4ae29188b35c82d9676cdd3ce067fd6ccc30a9c4a38",
            "a69883bfb2bb000249639d8bbf5019fd08ceb7daa7a86f170530522dfedba124",
            "04d7abe0495ff2c520f93ed31bb37f58a9375abb48d50b163864335af8d834de",
            "5a4aa21c7235ec3edb7bd198b576f78cca6c5027dd7938ed41e74ae982858021",
            "d6e0e23e9130b0e44734f3639489e22e7f7d928f474386599db6fca3b02d6295",
        ]
        var hasher = KaspaBlake3Hasher(.payloadDigest)
        for (input, digest) in zip(Self.inputs, expected) {
            hasher.update(input)
            #expect(hasher.finalize().hexString == digest)
        }
    }

    @Test func blake3DomainKeyIsZeroPadded() {
        // The BLAKE3 key must be the domain string right-zero-padded to
        // exactly 32 bytes, not the bare string.
        for domain in Blake3Domain.allCases {
            #expect(domain.keyBytes.count == 32)
            #expect(Array(domain.keyBytes.prefix(domain.rawValue.utf8.count)) == Array(domain.rawValue.utf8))
            #expect(domain.keyBytes.dropFirst(domain.rawValue.utf8.count).allSatisfy { $0 == 0 })
        }
    }

    @Test func ecdsaSigningHashVectors() {
        let expected = [
            "b31ad1fbbe41b0e2a90e07c84708b38ba581f0c0e9185416913a04fb6d342027",
            "c43e1f75ea9df6379b56a95074c2b6289ed8c5a01fff2d49d9d44ad5575c164b",
            "49085f99fa0084b5436663f757a5916b1e4290c3321707fb76921ed4e47844ec",
            "3f887e866428de813c1d0463b14eef3ca1363c8187e917dda1eee0ec5996490b",
            "56de89a8c75f0fee2de61b11ab05d0d42e29ed50879467cf128dd80800a52ada",
        ]
        // Same cumulative semantics as the Rust test.
        var cumulative = Data()
        for (input, digest) in zip(Self.inputs, expected) {
            cumulative.append(contentsOf: input)
            #expect(EcdsaSigningHash.hash(cumulative).hexString == digest)
        }
    }

    // MARK: Writer-style API

    @Test func writerMethodsMatchRawBytes() {
        // The HasherExtensions-shaped writes must produce the same digest as
        // feeding the equivalent little-endian byte layout manually.
        var writer = KaspaHasher(.transactionSigningHash)
        writer.writeUInt16(0x0102)
        writer.writeUInt32(0x0304_0506)
        writer.writeUInt64(0x0708_090a_0b0c_0d0e)
        writer.writeBool(true)
        writer.writeVarBytes(Data([0xaa, 0xbb]))
        writer.writeHash(.zero)

        let manual: [UInt8] =
            [0x02, 0x01]
            + [0x06, 0x05, 0x04, 0x03]
            + [0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07]
            + [0x01]
            + [0x02, 0, 0, 0, 0, 0, 0, 0] + [0xaa, 0xbb]
            + [UInt8](repeating: 0, count: 32)

        #expect(writer.finalize() == KaspaHasher.hash(.transactionSigningHash, manual))
    }
}
