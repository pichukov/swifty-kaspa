import Foundation
import KaspaCore
import KaspaHashing
import KaspaScript

/// Field-inclusion flags for transaction serialization
/// (rusty-kaspa `consensus/core/src/hashing/tx.rs` `TxEncodingFlags`).
struct TxEncodingFlags: OptionSet {
    let rawValue: UInt8
    static let excludeSignatureScript = TxEncodingFlags(rawValue: 1 << 0)
    static let excludeMassCommit = TxEncodingFlags(rawValue: 1 << 1)
    static let excludePayload = TxEncodingFlags(rawValue: 1 << 2)
}

/// Byte-exact transaction serialization for hashing
/// (rusty-kaspa `consensus/core/src/hashing/tx.rs` `write_transaction`).
///
/// All integers little-endian; all lengths and counts u64-LE. Generic over
/// the hasher so v0 domains (keyed BLAKE2b) and v1 domains (keyed BLAKE3)
/// share one serializer.
enum TxHashing {
    /// `PayloadDigest([])` — the digest committed for an empty v1 payload
    /// (rusty-kaspa `ZERO_PAYLOAD_DIGEST`).
    static let zeroPayloadDigest = Hash32(
        unchecked: Data([
            156, 12, 162, 172, 180, 94, 146, 255, 230, 206, 180, 174, 41, 24, 139, 53,
            200, 45, 150, 118, 205, 211, 206, 6, 127, 214, 204, 195, 10, 156, 74, 56,
        ])
    )

    static func payloadDigest(_ payload: Data) -> Hash32 {
        payload.isEmpty ? zeroPayloadDigest : KaspaBlake3Hasher.hash(.payloadDigest, payload)
    }

    static func writeTransaction(into hasher: inout some KaspaHashWriter, tx: Transaction, flags: TxEncodingFlags) {
        hasher.writeUInt16(tx.version)
        hasher.writeLength(tx.inputs.count)
        for input in tx.inputs {
            writeInput(into: &hasher, input: input, version: tx.version, flags: flags)
        }

        hasher.writeLength(tx.outputs.count)
        for output in tx.outputs {
            writeOutput(into: &hasher, output: output, version: tx.version)
        }

        hasher.writeUInt64(tx.lockTime)
        hasher.writeRawBytes(tx.subnetworkId.bytes)
        hasher.writeUInt64(tx.gas)
        hasher.writeVarBytes(flags.contains(.excludePayload) ? Data() : tx.payload)

        // Mass commit: hashed only for tx.hash(); for v0 only when > 0
        // (keeps coinbase hashes and all pre-mass hashes unchanged), for v1
        // always (even zero).
        if flags.contains(.excludeMassCommit) == false {
            if tx.version < 1 {
                if tx.mass > 0 {
                    hasher.writeUInt64(tx.mass)
                }
            } else {
                hasher.writeUInt64(tx.mass)
            }
        }
    }

    private static func writeInput(
        into hasher: inout some KaspaHashWriter,
        input: TransactionInput,
        version: UInt16,
        flags: TxEncodingFlags
    ) {
        writeOutpoint(into: &hasher, outpoint: input.previousOutpoint)
        if flags.contains(.excludeSignatureScript) == false {
            hasher.writeVarBytes(input.signatureScript)
            if version < 1 {
                // v0 commits the per-input sig-op count alongside the script.
                hasher.writeUInt8(input.sigOpCount)
            }
        } else {
            hasher.writeVarBytes(Data())
        }
        hasher.writeUInt64(input.sequence)

        // v1 commits the per-input compute budget together with the mass.
        if flags.contains(.excludeMassCommit) == false && version >= 1 {
            hasher.writeUInt16(input.computeBudget)
        }
    }

    static func writeOutpoint(into hasher: inout some KaspaHashWriter, outpoint: TransactionOutpoint) {
        hasher.writeHash(outpoint.transactionId)
        hasher.writeUInt32(outpoint.index)
    }

    static func writeOutput(into hasher: inout some KaspaHashWriter, output: TransactionOutput, version: UInt16) {
        hasher.writeUInt64(output.value)
        hasher.writeUInt16(output.scriptPublicKey.version)
        hasher.writeVarBytes(output.scriptPublicKey.script)
        if version >= 1 {
            hasher.writeBool(output.covenant != nil)
            if let covenant = output.covenant {
                hasher.writeUInt16(covenant.authorizingInput)
                hasher.writeHash(covenant.covenantId)
            }
        }
    }
}
