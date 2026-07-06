import Foundation

/// Errors shared across SwiftyKaspa modules.
public enum KaspaError: Error, Equatable, Sendable {
    /// A string was not valid hexadecimal. The associated value is the offending input.
    case invalidHex(String)
    /// A byte blob had the wrong length for its expected fixed-size type.
    case invalidLength(expected: Int, actual: Int)
    /// A checksum (e.g. bech32 address checksum) failed verification.
    case invalidChecksum
    /// An encoded value contained a character outside its permitted alphabet.
    case invalidCharacter
    /// An address or identifier carried an unexpected prefix. The associated value is the prefix found.
    case invalidPrefix(String)
    /// An encoded value declared an unsupported version byte.
    case invalidVersion(UInt8)
    /// Input could not be parsed. The associated value describes the failure.
    case malformed(String)
}
