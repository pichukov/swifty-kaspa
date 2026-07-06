import CommonCrypto
import CryptoKit
import Foundation
import KaspaCore

/// BIP-39 mnemonic phrase (English wordlist), as used by Kaspa wallets
/// (rusty-kaspa `wallet/bip32/src/mnemonic/phrase.rs`).
///
/// Kaspa supports 12- or 24-word phrases; modern rusty-kaspa wallets create
/// 24-word ones. Seed derivation is standard BIP-39:
/// PBKDF2-HMAC-SHA512, 2048 rounds, salt `"mnemonic" + passphrase`, 64 bytes.
public struct Mnemonic: Equatable, Sendable {
    /// Supported BIP-39 phrase lengths.
    public enum WordCount: Int, Sendable, CaseIterable {
        case words12 = 12
        case words24 = 24

        /// Entropy size in bytes backing this word count (16 for 12 words, 32 for 24).
        public var entropyByteCount: Int {
            switch self {
            case .words12: 16
            case .words24: 32
            }
        }

        var checksumBitCount: Int { entropyByteCount / 4 }
    }

    /// The space-separated mnemonic phrase.
    ///
    /// This `String` is itself the full secret and, like all Swift strings,
    /// cannot be reliably zeroed from memory — treat the `Mnemonic` value as
    /// sensitive and keep it short-lived. The ``entropy`` and derived seed are
    /// held in wiped ``SecureBytes`` buffers; the phrase is the residual
    /// exposure.
    public let phrase: String
    /// The raw entropy the phrase encodes (16 or 32 bytes), held in a
    /// page-locked buffer that is zeroed on release.
    private let entropyStore: SecureBytes

    /// The raw entropy the phrase encodes (16 or 32 bytes), copied out of the
    /// secure buffer. The returned `Data` is not wiped on release.
    public var entropy: Data { entropyStore.data() }

    /// The phrase split into individual words.
    public var words: [String] { phrase.split(separator: " ").map(String.init) }
    /// The word count implied by the entropy length.
    public var wordCount: WordCount { entropyStore.count == 16 ? .words12 : .words24 }

    /// Builds the phrase from raw entropy (16 or 32 bytes).
    public init(entropy: Data) throws {
        guard entropy.count == 16 || entropy.count == 32 else {
            throw KaspaError.malformed("BIP-39 entropy must be 16 or 32 bytes, got \(entropy.count)")
        }
        self.entropyStore = SecureBytes(entropy)
        self.phrase = Self.buildPhrase(entropy: entropy)
    }

    /// Equality compares the encoded entropy in constant time (the phrase is a
    /// deterministic function of it).
    public static func == (lhs: Mnemonic, rhs: Mnemonic) -> Bool {
        lhs.entropyStore == rhs.entropyStore
    }

    /// Parses and checksum-validates an existing phrase.
    public init(phrase: String) throws {
        let words = phrase.lowercased().split(separator: " ").map(String.init)
        guard words.count == 12 || words.count == 24 else {
            throw KaspaError.malformed("BIP-39 phrase must have 12 or 24 words, got \(words.count)")
        }

        // Pack 11-bit word indices.
        var bits: [Bool] = []
        bits.reserveCapacity(words.count * 11)
        for word in words {
            guard let index = Self.wordIndex[word] else {
                throw KaspaError.malformed("unknown BIP-39 word: \(word)")
            }
            for bit in (0..<11).reversed() {
                bits.append((index >> bit) & 1 == 1)
            }
        }

        let checksumBitCount = words.count == 12 ? 4 : 8
        let entropyBitCount = bits.count - checksumBitCount
        var entropy = Data(capacity: entropyBitCount / 8)
        for byteStart in stride(from: 0, to: entropyBitCount, by: 8) {
            var byte: UInt8 = 0
            for offset in 0..<8 where bits[byteStart + offset] {
                byte |= 1 << (7 - offset)
            }
            entropy.append(byte)
        }

        let expectedChecksum = Self.checksumBits(entropy: entropy, count: checksumBitCount)
        let actualChecksum = Array(bits.suffix(checksumBitCount))
        guard expectedChecksum == actualChecksum else {
            throw KaspaError.invalidChecksum
        }

        self.entropyStore = SecureBytes(entropy)
        self.phrase = words.joined(separator: " ")
    }

    /// Generates a fresh random mnemonic (24 words by default, matching
    /// modern rusty-kaspa wallets).
    public static func random(_ wordCount: WordCount = .words24) -> Mnemonic {
        var entropy = Data(count: wordCount.entropyByteCount)
        let result = entropy.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, wordCount.entropyByteCount, $0.baseAddress!)
        }
        precondition(result == errSecSuccess, "system randomness unavailable")
        return try! Mnemonic(entropy: entropy)
    }

    /// BIP-39 seed: PBKDF2-HMAC-SHA512, 2048 rounds,
    /// salt `"mnemonic" + passphrase`, 64-byte output.
    ///
    /// The returned `Data` is a non-wiped copy. Prefer ``secureSeed(passphrase:)``
    /// when you can keep the seed in a zeroed buffer.
    public func seed(passphrase: String = "") -> Data {
        secureSeed(passphrase: passphrase).data()
    }

    /// BIP-39 seed derived directly into a zeroed, page-locked ``SecureBytes``
    /// buffer (PBKDF2-HMAC-SHA512, 2048 rounds, salt `"mnemonic" + passphrase`,
    /// 64 bytes). The output never passes through an unmanaged `Data`.
    public func secureSeed(passphrase: String = "") -> SecureBytes {
        // NFKD normalization per BIP-39 (identity for English words,
        // relevant for non-ASCII passphrases).
        let password = Array(phrase.decomposedStringWithCanonicalMapping.utf8)
        let salt = Array("mnemonic\(passphrase)".decomposedStringWithCanonicalMapping.utf8)

        return SecureBytes(count: 64) { buffer in
            let output = buffer.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let status = password.withUnsafeBufferPointer { passwordBuffer in
                passwordBuffer.baseAddress!.withMemoryRebound(to: CChar.self, capacity: password.count) { passwordChars in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordChars, password.count,
                        salt, salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
                        2048,
                        output, buffer.count
                    )
                }
            }
            precondition(status == kCCSuccess, "PBKDF2 failed")
        }
    }

    // MARK: - Internals

    private static let wordIndex: [String: Int] = {
        var map: [String: Int] = [:]
        map.reserveCapacity(2048)
        for (index, word) in Bip39Wordlist.english.enumerated() {
            map[word] = index
        }
        return map
    }()

    private static func checksumBits(entropy: Data, count: Int) -> [Bool] {
        let digest = SHA256.hash(data: entropy)
        let firstByte = digest.withUnsafeBytes { $0[0] }
        return (0..<count).map { (firstByte >> (7 - $0)) & 1 == 1 }
    }

    private static func buildPhrase(entropy: Data) -> String {
        let checksumCount = entropy.count / 4
        var bits: [Bool] = []
        bits.reserveCapacity(entropy.count * 8 + checksumCount)
        for byte in entropy {
            for bit in (0..<8).reversed() {
                bits.append((byte >> bit) & 1 == 1)
            }
        }
        bits.append(contentsOf: checksumBits(entropy: entropy, count: checksumCount))

        var words: [String] = []
        words.reserveCapacity(bits.count / 11)
        for wordStart in stride(from: 0, to: bits.count, by: 11) {
            var index = 0
            for offset in 0..<11 where bits[wordStart + offset] {
                index |= 1 << (10 - offset)
            }
            words.append(Bip39Wordlist.english[index])
        }
        return words.joined(separator: " ")
    }
}
