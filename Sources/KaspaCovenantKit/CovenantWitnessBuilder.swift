import Foundation
import KaspaCore
import KaspaHashing
import KaspaAddress
import KaspaScript
import KaspaTransaction

/// Assembles the unlocking (signature) script matching a
/// ``CovenantScriptBuilder`` composition.
///
/// Emitter order determines consumption order: the first emitter's witness
/// items are consumed first, so they are pushed *last* (top of stack).
/// Append groups in the same order the script's emitters run; the terminal
/// owner signature is appended like any other group (it runs last, so it
/// lands deepest — the standard P2SH `<sig> … <redeem>` shape).
public struct CovenantWitnessBuilder: Sendable {

    /// One emitter's witness items, listed top-of-stack first — i.e. in the
    /// order the emitter consumes them.
    private var groups: [[Data]] = []

    /// Creates an empty witness builder.
    public init() {}

    /// Witness for `emitOwnerSignature`: the 65-byte `sig ‖ hashtype`.
    public mutating func appendOwnerSignature(_ signature: Data) {
        groups.append([signature])
    }

    /// Witness for `emitParentParamsProof`: the parent transaction's payload
    /// (the params blob) and its v1 rest digest.
    public mutating func appendParentParamsProof(prevPayload: Data, restDigest: Hash32) {
        // Consumption order: prevPayload first (top), then restDigest.
        groups.append([prevPayload, Data(restDigest.bytes)])
    }

    /// Witness items for a custom emitter, top-of-stack first.
    public mutating func appendGroup(_ items: [Data]) {
        groups.append(items)
    }

    /// The P2SH signature script: all witness pushes (deepest first) then
    /// the redeem script push.
    public func signatureScript(redeemScript: Data) throws -> Data {
        var builder = ScriptBuilder()
        for group in groups.reversed() {
            for item in group.reversed() {
                try builder.addData(item)
            }
        }
        try builder.addData(redeemScript)
        return builder.script
    }

    /// Size of the assembled signature script — for mass estimation before
    /// the real signature exists.
    public static func estimatedSize(redeemScript: Data, witnessSizes: [Int]) -> Int {
        let pushOverhead: (Int) -> Int = { count in
            count <= 75 ? 1 : count <= 255 ? 2 : 3
        }
        return witnessSizes.reduce(0) { $0 + $1 + pushOverhead($1) }
            + redeemScript.count + pushOverhead(redeemScript.count)
    }
}

// MARK: - Address derivation

/// Derives the P2SH address and script-public-key for a composed covenant script.
public enum CovenantScriptAddress {
    /// The P2SH address of a composed covenant script.
    ///
    /// - Parameters:
    ///   - redeemScript: The composed covenant redeem script.
    ///   - prefix: The network address prefix (mainnet/testnet).
    /// - Returns: The pay-to-script-hash ``Address`` for the script.
    public static func address(redeemScript: Data, prefix: AddressPrefix) throws -> Address {
        try Address(prefix: prefix, version: .scriptHash, payload: Blake2b.hash256(redeemScript))
    }

    /// The pay-to-script-hash ``ScriptPublicKey`` locking to the given redeem script.
    public static func scriptPublicKey(redeemScript: Data) -> ScriptPublicKey {
        StandardScripts.payToScriptHash(redeemScript: redeemScript)
    }
}
