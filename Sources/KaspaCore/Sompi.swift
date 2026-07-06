import Foundation

/// The base monetary unit. 1 KAS = 100,000,000 sompi.
public typealias Sompi = UInt64

/// Constants and conversions between KAS and its base unit, sompi.
public enum KaspaUnit {
    /// `SOMPI_PER_KASPA` (rusty-kaspa `consensus/core/src/constants.rs`).
    public static let sompiPerKaspa: Sompi = 100_000_000

    /// `MAX_SOMPI` = 29,000,000,000 KAS in sompi.
    public static let maxSompi: Sompi = 29_000_000_000 * sompiPerKaspa

    /// Converts a whole+fractional KAS amount to sompi, throwing on overflow
    /// or excess precision (more than 8 decimal places).
    public static func sompi(fromKas kas: Decimal) throws -> Sompi {
        let scaled = kas * Decimal(sompiPerKaspa)
        var rounded = Decimal()
        var mutable = scaled
        NSDecimalRound(&rounded, &mutable, 0, .plain)
        guard rounded == scaled else {
            throw KaspaError.malformed("KAS amount has more than 8 decimal places")
        }
        guard rounded >= 0, rounded <= Decimal(maxSompi) else {
            throw KaspaError.malformed("KAS amount out of range")
        }
        return NSDecimalNumber(decimal: rounded).uint64Value
    }

    /// Formats a sompi amount as a KAS decimal string (up to 8 fraction digits).
    public static func kasString(fromSompi sompi: Sompi) -> String {
        let whole = sompi / sompiPerKaspa
        let fraction = sompi % sompiPerKaspa
        if fraction == 0 { return "\(whole)" }
        var fractionString = String(format: "%08llu", fraction)
        while fractionString.hasSuffix("0") { fractionString.removeLast() }
        return "\(whole).\(fractionString)"
    }
}
