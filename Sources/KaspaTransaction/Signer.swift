import Foundation
import KaspaCore
import KaspaCrypto
import KaspaHashing
import KaspaScript

/// Transaction signing (rusty-kaspa `consensus/core/src/sign.rs`,
/// `consensus/client/src/sign.rs`).
///
/// The P2PK signature script is a single 65-byte push:
/// `OpData65 ‖ signature(64) ‖ sighash_type(1)`.
public enum TransactionSigner {
    /// Signs one input with Schnorr (the standard path) and installs its
    /// signature script. `utxos[i]` must correspond to `tx.inputs[i]`.
    public static func signInputSchnorr(
        _ tx: inout Transaction,
        inputIndex: Int,
        utxos: [UtxoEntry],
        privateKey: Secp256k1PrivateKey,
        hashType: SigHashType = .all,
        cache: inout SighashCache
    ) throws {
        let sighash = try Sighash.schnorrSignatureHash(
            tx: tx, inputIndex: inputIndex, hashType: hashType, utxos: utxos, cache: &cache
        )
        let signature = try privateKey.schnorrSign(sighash)
        tx.inputs[inputIndex].signatureScript = signatureScript(signature: signature, hashType: hashType)
        // v0 commits sig ops per input; v1 commits a compute budget instead
        // and consensus requires sigOpCount == 0 there.
        if tx.version == 0 {
            tx.inputs[inputIndex].sigOpCount = 1
        }
    }

    /// Signs one input with ECDSA (for `PubKeyECDSA` outputs).
    public static func signInputEcdsa(
        _ tx: inout Transaction,
        inputIndex: Int,
        utxos: [UtxoEntry],
        privateKey: Secp256k1PrivateKey,
        hashType: SigHashType = .all,
        cache: inout SighashCache
    ) throws {
        let sighash = try Sighash.ecdsaSignatureHash(
            tx: tx, inputIndex: inputIndex, hashType: hashType, utxos: utxos, cache: &cache
        )
        let signature = try privateKey.ecdsaSign(sighash)
        tx.inputs[inputIndex].signatureScript = signatureScript(signature: signature, hashType: hashType)
        if tx.version == 0 {
            tx.inputs[inputIndex].sigOpCount = 1
        }
    }

    /// Signs all inputs, matching each spent UTXO's script public key to
    /// the corresponding key (rusty-kaspa `sign_with_multiple`). Handles
    /// standard P2PK (Schnorr) and P2PK-ECDSA outputs.
    ///
    /// - Throws: if any input's UTXO has no matching key.
    public static func sign(
        _ tx: inout Transaction,
        utxos: [UtxoEntry],
        privateKeys: [Secp256k1PrivateKey],
        hashType: SigHashType = .all
    ) throws {
        guard utxos.count == tx.inputs.count else {
            throw KaspaError.malformed("utxo count (\(utxos.count)) != input count (\(tx.inputs.count))")
        }

        // Map SPK script bytes → key for both standard output kinds.
        var keyByScript: [Data: (key: Secp256k1PrivateKey, ecdsa: Bool)] = [:]
        for key in privateKeys {
            let publicKey = key.publicKey
            let schnorrScript = try StandardScripts.payToPubKey(xOnlyKey: Data(publicKey.xOnlyBytes)).script
            keyByScript[schnorrScript] = (key, false)
            let ecdsaScript = try StandardScripts.payToPubKeyECDSA(compressedKey: publicKey.compressedBytes).script
            keyByScript[ecdsaScript] = (key, true)
        }

        var cache = SighashCache()
        for index in tx.inputs.indices {
            guard let match = keyByScript[utxos[index].scriptPublicKey.script] else {
                throw KaspaError.malformed("no signing key for input \(index)")
            }
            if match.ecdsa {
                try signInputEcdsa(
                    &tx, inputIndex: index, utxos: utxos, privateKey: match.key, hashType: hashType, cache: &cache
                )
            } else {
                try signInputSchnorr(
                    &tx, inputIndex: index, utxos: utxos, privateKey: match.key, hashType: hashType, cache: &cache
                )
            }
        }
    }

    /// `OpData65 ‖ sig(64) ‖ hash_type(1)`
    static func signatureScript(signature: Data, hashType: SigHashType) -> Data {
        precondition(signature.count == 64)
        return Data([Op.data65]) + signature + Data([hashType.rawValue])
    }
}

/// Personal message signing (rusty-kaspa `wallet/core/src/message.rs`):
/// Schnorr over `PersonalMessageSigningHash(message)`.
public enum MessageSigner {
    /// The keyed-BLAKE2b `PersonalMessageSigningHash` digest of a message.
    public static func signingHash(for message: Data) -> Hash32 {
        KaspaHasher.hash(.personalMessageSigningHash, message)
    }

    /// Schnorr-signs a personal message and returns the 64-byte signature.
    public static func sign(message: Data, privateKey: Secp256k1PrivateKey) throws -> Data {
        try privateKey.schnorrSign(signingHash(for: message))
    }

    /// Verifies a personal-message Schnorr signature against an x-only key.
    public static func verify(message: Data, signature: Data, xOnlyPublicKey: Data) -> Bool {
        Secp256k1PublicKey.schnorrVerify(
            signature: signature,
            digest: signingHash(for: message),
            xOnlyKey: xOnlyPublicKey
        )
    }
}
