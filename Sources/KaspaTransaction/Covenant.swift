import Foundation
import KaspaCore
import KaspaHashing

/// A covenant binding on a transaction output (KIP-20, Toccata / tx v1)
/// (rusty-kaspa `consensus/core/src/tx.rs` `CovenantBinding`).
///
/// Marks the output as belonging to the covenant `covenantId`, authorized by
/// the input at `authorizingInput`. Consensus validates the binding two
/// ways: **continuation** (the authorizing input's UTXO already carries the
/// same covenant id) or **genesis** (the id must equal
/// ``covenantId(genesisOutpoint:authOutputs:)`` over the authorizing input's
/// previous outpoint and the bound outputs).
public struct CovenantBinding: Sendable, Hashable {
    /// Index of the input authorizing this output's covenant membership.
    public let authorizingInput: UInt16
    /// The covenant this output is bound to.
    public let covenantId: Hash32

    /// Creates a covenant binding for a transaction output.
    public init(authorizingInput: UInt16, covenantId: Hash32) {
        self.authorizingInput = authorizingInput
        self.covenantId = covenantId
    }
}

/// Computes the covenant identifier for a **genesis** covenant group
/// (rusty-kaspa `consensus/core/src/hashing/covenant_id.rs`).
///
/// The genesis outpoint (the authorizing input's `previousOutpoint`) is a
/// globally unique anchor; the authorized outputs define the covenant's
/// initial rules and state. The outputs' own covenant bindings are excluded
/// to avoid self-reference. Keyed BLAKE2b-256, domain `CovenantID`.
///
/// - Parameter authOutputs: `(absolute output index, output)` pairs, in
///   strictly increasing index order.
public func covenantId(
    genesisOutpoint: TransactionOutpoint,
    authOutputs: [(index: UInt32, output: TransactionOutput)]
) -> Hash32 {
    var hasher = KaspaHasher(.covenantID)
    hasher.writeHash(genesisOutpoint.transactionId)
    hasher.writeUInt32(genesisOutpoint.index)
    hasher.writeLength(authOutputs.count)
    for (index, output) in authOutputs {
        hasher.writeUInt32(index)
        hasher.writeUInt64(output.value)
        hasher.writeUInt16(output.scriptPublicKey.version)
        hasher.writeVarBytes(output.scriptPublicKey.script)
    }
    return hasher.finalize()
}
