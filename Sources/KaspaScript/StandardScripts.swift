import Foundation
import KaspaAddress
import KaspaCore
import KaspaHashing

/// A transaction output's locking script
/// (rusty-kaspa `consensus/core/src/tx/script_public_key.rs`).
///
/// All standard scripts use version 0 (`MAX_SCRIPT_PUBLIC_KEY_VERSION`).
public struct ScriptPublicKey: Hashable, Sendable {
    /// Script version; standard scripts use 0.
    public let version: UInt16
    /// The locking script bytes.
    public let script: Data

    /// Creates a script public key from a version and raw script bytes.
    public init(version: UInt16 = 0, script: Data) {
        self.version = version
        self.script = script
    }

    /// The human-readable hex form used in JSON-RPC: 2 bytes of version
    /// **big-endian** followed by the script bytes (note: the version is
    /// big-endian here, unlike everywhere else in the protocol).
    public var hexString: String {
        let versionBytes = withUnsafeBytes(of: version.bigEndian) { Data($0) }
        return (versionBytes + script).hexString
    }

    /// Parses the JSON-RPC hex form (2-byte big-endian version ‖ script).
    public init(hexString: String) throws {
        let data = try Hex.decode(hexString)
        guard data.count >= 2 else {
            throw KaspaError.malformed("script public key hex too short")
        }
        version = UInt16(data[data.startIndex]) << 8 | UInt16(data[data.startIndex + 1])
        script = Data(data.dropFirst(2))
    }
}

/// Standard Kaspa script templates
/// (rusty-kaspa `crypto/txscript/src/standard.rs` + `standard/multisig.rs`).
public enum StandardScripts {
    // MARK: Locking scripts

    /// P2PK (Schnorr): `OpData32 <32-byte x-only key> OpCheckSig`
    public static func payToPubKey(xOnlyKey: Data) throws -> ScriptPublicKey {
        guard xOnlyKey.count == 32 else {
            throw KaspaError.invalidLength(expected: 32, actual: xOnlyKey.count)
        }
        return ScriptPublicKey(script: Data([Op.data32]) + xOnlyKey + Data([Op.checkSig]))
    }

    /// P2PK-ECDSA: `OpData33 <33-byte compressed key> OpCheckSigECDSA`
    public static func payToPubKeyECDSA(compressedKey: Data) throws -> ScriptPublicKey {
        guard compressedKey.count == 33 else {
            throw KaspaError.invalidLength(expected: 33, actual: compressedKey.count)
        }
        return ScriptPublicKey(script: Data([Op.data33]) + compressedKey + Data([Op.checkSigECDSA]))
    }

    /// P2SH: `OpBlake2b OpData32 <BLAKE2b-256(redeem)> OpEqual`
    /// The script hash is **un-keyed** BLAKE2b-256.
    public static func payToScriptHash(redeemScript: Data) -> ScriptPublicKey {
        let hash = Blake2b.hash256(redeemScript)
        return payToScriptHash(scriptHash: hash)
    }

    /// P2SH from a precomputed 32-byte BLAKE2b-256 script hash.
    public static func payToScriptHash(scriptHash: Data) -> ScriptPublicKey {
        precondition(scriptHash.count == 32)
        return ScriptPublicKey(script: Data([Op.blake2b, Op.data32]) + scriptHash + Data([Op.equal]))
    }

    /// SPK for an address (rusty-kaspa `pay_to_address_script`).
    public static func payToAddress(_ address: Address) throws -> ScriptPublicKey {
        switch address.version {
        case .pubKey: try payToPubKey(xOnlyKey: address.payload)
        case .pubKeyECDSA: try payToPubKeyECDSA(compressedKey: address.payload)
        case .scriptHash: payToScriptHash(scriptHash: address.payload)
        }
    }

    // MARK: Unlocking scripts

    /// P2SH spend: `<push(item)…> push(redeem_script)`
    /// (rusty-kaspa `pay_to_script_hash_signature_script`).
    public static func payToScriptHashSignatureScript(
        redeemScript: Data,
        signatureItems: [Data]
    ) throws -> Data {
        var builder = ScriptBuilder()
        for item in signatureItems {
            try builder.addData(item)
        }
        try builder.addData(redeemScript)
        return builder.drain()
    }

    // MARK: Multisig

    /// Schnorr multisig redeem script:
    /// `<m> <key₁>…<keyₙ> <n> OpCheckMultiSig` with 32-byte x-only keys
    /// (rusty-kaspa `multisig_redeem_script`). Keys are used in the given
    /// order — sort beforehand if a canonical ordering is required.
    public static func multisigRedeemScript(xOnlyKeys: [Data], required: Int) throws -> Data {
        try multisigScript(
            keys: xOnlyKeys,
            keyLength: 32,
            required: required,
            checkOp: Op.checkMultiSig
        )
    }

    /// ECDSA multisig redeem script with 33-byte compressed keys and
    /// `OpCheckMultiSigECDSA` (rusty-kaspa `multisig_redeem_script_ecdsa`).
    public static func multisigRedeemScriptECDSA(compressedKeys: [Data], required: Int) throws -> Data {
        try multisigScript(
            keys: compressedKeys,
            keyLength: 33,
            required: required,
            checkOp: Op.checkMultiSigECDSA
        )
    }

    /// P2SH address for a multisig redeem script.
    public static func multisigAddress(
        xOnlyKeys: [Data],
        required: Int,
        prefix: AddressPrefix
    ) throws -> Address {
        let redeem = try multisigRedeemScript(xOnlyKeys: xOnlyKeys, required: required)
        return try Address(prefix: prefix, version: .scriptHash, payload: Blake2b.hash256(redeem))
    }

    private static func multisigScript(
        keys: [Data],
        keyLength: Int,
        required: Int,
        checkOp: UInt8
    ) throws -> Data {
        guard keys.isEmpty == false else {
            throw KaspaError.malformed("multisig requires at least one public key")
        }
        guard required >= 1, required <= keys.count else {
            throw KaspaError.malformed("multisig required (\(required)) exceeds key count (\(keys.count))")
        }
        var builder = ScriptBuilder()
        try builder.addI64(Int64(required))
        for key in keys {
            guard key.count == keyLength else {
                throw KaspaError.invalidLength(expected: keyLength, actual: key.count)
            }
            try builder.addData(key)
        }
        try builder.addI64(Int64(keys.count))
        builder.addOp(checkOp)
        return builder.drain()
    }
}

/// Recognition of standard script templates — SPK → address
/// (rusty-kaspa `extract_script_pub_key_address`).
public enum ScriptClass: Sendable, Equatable {
    /// P2PK template with a 32-byte Schnorr x-only key.
    case payToPubKey(xOnlyKey: Data)
    /// P2PK-ECDSA template with a 33-byte compressed key.
    case payToPubKeyECDSA(compressedKey: Data)
    /// P2SH template with a 32-byte BLAKE2b-256 script hash.
    case payToScriptHash(scriptHash: Data)
    /// Any script not matching a standard template.
    case nonStandard

    /// Classifies a version-0 SPK by its byte template.
    public static func classify(_ scriptPublicKey: ScriptPublicKey) -> ScriptClass {
        guard scriptPublicKey.version == 0 else { return .nonStandard }
        let script = Data(scriptPublicKey.script) // normalize indices

        switch (script.count, script.first, script.last) {
        case (34, Op.data32, Op.checkSig):
            return .payToPubKey(xOnlyKey: script.dropFirst().dropLast())
        case (35, Op.data33, Op.checkSigECDSA):
            return .payToPubKeyECDSA(compressedKey: script.dropFirst().dropLast())
        case (35, Op.blake2b, Op.equal) where script[1] == Op.data32:
            return .payToScriptHash(scriptHash: script.dropFirst(2).dropLast())
        default:
            return .nonStandard
        }
    }

    /// The address this SPK pays to, if standard.
    public static func extractAddress(
        from scriptPublicKey: ScriptPublicKey,
        prefix: AddressPrefix
    ) throws -> Address {
        switch classify(scriptPublicKey) {
        case .payToPubKey(let key):
            return try Address(prefix: prefix, version: .pubKey, payload: Data(key))
        case .payToPubKeyECDSA(let key):
            return try Address(prefix: prefix, version: .pubKeyECDSA, payload: Data(key))
        case .payToScriptHash(let hash):
            return try Address(prefix: prefix, version: .scriptHash, payload: Data(hash))
        case .nonStandard:
            throw KaspaError.malformed("non-standard script public key")
        }
    }
}
