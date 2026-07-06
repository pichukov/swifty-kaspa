import Foundation
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaTransaction

/// Partially Signed Kaspa Transaction (rusty-kaspa `wallet/pskt`).
///
/// Kaspa's PSKT is a JSON-based analog of BIP-174/370: camelCase JSON,
/// hex-wrapped with an ASCII tag — `"PSKT" + hex(json)` for a single
/// transaction, `"PSKB" + hex(json array)` for a bundle. A phantom-typed
/// role state machine mirrors BIP-370:
/// `Creator → Constructor → Updater → Signer → (Combiner) → Finalizer → Extractor`.
public enum PsktRole {
    /// Initializes global parameters (version, lock time).
    public enum Creator {}
    /// Adds inputs and outputs.
    public enum Constructor {}
    /// Adjusts non-sighash fields (sequence, compute budget) after construction.
    public enum Updater {}
    /// Produces partial signatures.
    public enum Signer {}
    /// Merges partial signatures from co-signers.
    public enum Combiner {}
    /// Assembles final signature scripts and freezes the transaction id.
    public enum Finalizer {}
    /// Emits the fully signed consensus transaction.
    public enum Extractor {}
}

/// BIP-32 key provenance for a signature.
public struct PsktKeySource: Codable, Sendable, Hashable {
    public let keyFingerprint: String // 4 bytes hex
    public let derivationPath: String

    public init(keyFingerprint: String, derivationPath: String) {
        self.keyFingerprint = keyFingerprint
        self.derivationPath = derivationPath
    }
}

/// Hex-encoded reference to the output being spent by a PSKT input.
public struct PsktOutpoint: Codable, Sendable, Hashable {
    public let transactionId: String
    public let index: UInt32

    /// Wraps a consensus ``TransactionOutpoint`` as hex-encoded JSON.
    public init(_ outpoint: TransactionOutpoint) {
        transactionId = outpoint.transactionId.hexString
        index = outpoint.index
    }

    /// Decodes back to the consensus ``TransactionOutpoint``.
    /// - Throws: ``KaspaError`` if `transactionId` is not valid hex.
    public func outpoint() throws -> TransactionOutpoint {
        TransactionOutpoint(transactionId: try Hash32(hexString: transactionId), index: index)
    }
}

/// The spent output backing a PSKT input, needed to compute sighashes.
public struct PsktUtxoEntry: Codable, Sendable, Hashable {
    public let amount: UInt64
    public let scriptPublicKey: String
    public let blockDaaScore: UInt64
    public let isCoinbase: Bool
    /// Covenant the UTXO belongs to (Toccata; absent pre-covenant).
    public var covenantId: String?

    /// Wraps a consensus ``UtxoEntry`` as hex-encoded JSON.
    public init(_ entry: UtxoEntry) {
        amount = entry.amount
        scriptPublicKey = entry.scriptPublicKey.hexString
        blockDaaScore = entry.blockDaaScore
        isCoinbase = entry.isCoinbase
        covenantId = entry.covenantId?.hexString
    }

    /// Decodes back to the consensus ``UtxoEntry``.
    public func utxoEntry() throws -> UtxoEntry {
        try UtxoEntry(
            amount: amount,
            scriptPublicKey: ScriptPublicKey(hexString: scriptPublicKey),
            blockDaaScore: blockDaaScore,
            isCoinbase: isCoinbase,
            covenantId: covenantId.map(Hash32.init(hexString:))
        )
    }
}

/// Covenant binding on a PSKT output (v1 transactions).
public struct PsktCovenant: Codable, Sendable, Hashable {
    public let authorizingInput: UInt16
    public let covenantId: String

    /// Wraps a consensus ``CovenantBinding`` as hex-encoded JSON.
    public init(_ binding: CovenantBinding) {
        authorizingInput = binding.authorizingInput
        covenantId = binding.covenantId.hexString
    }

    /// Decodes back to the consensus ``CovenantBinding``.
    public func binding() throws -> CovenantBinding {
        CovenantBinding(authorizingInput: authorizingInput, covenantId: try Hash32(hexString: covenantId))
    }
}

/// Transaction-wide PSKT parameters shared across all roles (BIP-370 global map).
public struct PsktGlobal: Codable, Sendable {
    public var version: Int
    public var txVersion: UInt16
    public var fallbackLockTime: UInt64?
    public var inputsModifiable: Bool
    public var outputsModifiable: Bool
    public var inputCount: Int
    public var outputCount: Int
    public var id: String?

    /// Creates defaults: PSKT v1, the current consensus tx version, no
    /// modifiable flags, empty counts.
    public init() {
        version = 1
        txVersion = TxConstants.version
        fallbackLockTime = nil
        inputsModifiable = false
        outputsModifiable = false
        inputCount = 0
        outputCount = 0
        id = nil
    }
}

/// A PSKT input: the outpoint to spend plus the per-signer state
/// (partial signatures, derivations) accumulated across roles.
public struct PsktInput: Codable, Sendable {
    public var utxoEntry: PsktUtxoEntry?
    public var previousOutpoint: PsktOutpoint
    public var sequence: UInt64?
    public var minTime: UInt64?
    /// pubkey hex (33-byte compressed) → 64-byte signature hex.
    public var partialSigs: [String: String]
    public var sighashType: UInt8
    public var redeemScript: String?
    public var sigOpCount: UInt8?
    /// v1 compute commitment (not part of the sighash — adjustable after
    /// signing, unlike `sigOpCount`).
    public var computeBudget: UInt16?
    public var bip32Derivations: [String: PsktKeySource?]
    public var finalScriptSig: String?

    /// Creates an input spending `previousOutpoint`, defaulting to
    /// `SigHashType.all` and no partial signatures.
    public init(previousOutpoint: TransactionOutpoint, utxoEntry: UtxoEntry?, sequence: UInt64? = nil) {
        self.previousOutpoint = PsktOutpoint(previousOutpoint)
        self.utxoEntry = utxoEntry.map(PsktUtxoEntry.init)
        self.sequence = sequence
        minTime = nil
        partialSigs = [:]
        sighashType = SigHashType.all.rawValue
        redeemScript = nil
        sigOpCount = nil
        computeBudget = nil
        bip32Derivations = [:]
        finalScriptSig = nil
    }
}

/// A PSKT output: amount, destination script, and optional covenant.
public struct PsktOutput: Codable, Sendable {
    public var amount: UInt64
    public var scriptPublicKey: String
    public var redeemScript: String?
    /// Covenant binding (v1 only). **Committed in the sighash** — must be
    /// final before signing.
    public var covenant: PsktCovenant?

    /// Creates an output paying `amount` to `scriptPublicKey`, optionally
    /// bound by `covenant`.
    public init(amount: Sompi, scriptPublicKey: ScriptPublicKey, covenant: CovenantBinding? = nil) {
        self.amount = amount
        self.scriptPublicKey = scriptPublicKey.hexString
        redeemScript = nil
        self.covenant = covenant.map(PsktCovenant.init)
    }
}

/// The role-independent PSKT payload.
public struct PsktInner: Codable, Sendable {
    public var global: PsktGlobal
    public var inputs: [PsktInput]
    public var outputs: [PsktOutput]

    /// Creates an empty payload (default global, no inputs or outputs).
    public init() {
        global = PsktGlobal()
        inputs = []
        outputs = []
    }
}

/// Role-typed PSKT. Transitions consume the current role and return the next.
public struct Pskt<Role>: Sendable {
    /// The role-independent payload carried through every transition.
    public private(set) var inner: PsktInner

    fileprivate init(inner: PsktInner) {
        self.inner = inner
    }

    // MARK: Serialization ("PSKT" + hex(json))

    /// Serializes to the `"PSKT" + hex(json)` transport string.
    public func serialized() throws -> String {
        let json = try JSONEncoder().encode(inner)
        return "PSKT" + json.hexString
    }

    /// Parses a `"PSKT" + hex(json)` string into a PSKT of the requested role.
    /// - Throws: ``KaspaError/invalidPrefix(_:)`` if the `PSKT` tag is missing.
    public static func deserialize(_ string: String) throws -> Pskt<Role> {
        guard string.hasPrefix("PSKT") else {
            throw KaspaError.invalidPrefix(String(string.prefix(4)))
        }
        let json = try Hex.decode(String(string.dropFirst(4)))
        return Pskt(inner: try JSONDecoder().decode(PsktInner.self, from: json))
    }

    /// Rebuilds the unsigned consensus transaction from the PSKT state.
    public func unsignedTransaction() throws -> Transaction {
        let inputs = try inner.inputs.map { input in
            TransactionInput(
                previousOutpoint: try input.previousOutpoint.outpoint(),
                signatureScript: Data(),
                sequence: input.sequence ?? 0,
                sigOpCount: input.sigOpCount ?? 1,
                computeBudget: input.computeBudget ?? 0
            )
        }
        let outputs = try inner.outputs.map { output in
            TransactionOutput(
                value: output.amount,
                scriptPublicKey: try ScriptPublicKey(hexString: output.scriptPublicKey),
                covenant: try output.covenant?.binding()
            )
        }
        let lockTime = inner.inputs.compactMap(\.minTime).max()
            ?? inner.global.fallbackLockTime ?? 0
        return Transaction(
            version: inner.global.txVersion,
            inputs: inputs,
            outputs: outputs,
            lockTime: lockTime
        )
    }

    fileprivate func transitioned<NewRole>(to role: NewRole.Type) -> Pskt<NewRole> {
        Pskt<NewRole>(inner: inner)
    }
}

// MARK: - Creator

extension Pskt where Role == PsktRole.Creator {
    /// Starts a fresh PSKT in the Creator role.
    public init() {
        self.init(inner: PsktInner())
    }

    /// Sets the lock time used when no input specifies a `minTime`.
    public func fallbackLockTime(_ lockTime: UInt64) -> Self {
        var copy = self
        copy.inner.global.fallbackLockTime = lockTime
        return copy
    }

    /// Sets the transaction version (0 standard, 1 Toccata — required for
    /// covenant outputs and compute budgets).
    public func txVersion(_ version: UInt16) -> Self {
        var copy = self
        copy.inner.global.txVersion = version
        return copy
    }

    /// Advances to the Constructor role to add inputs and outputs.
    public func constructor() -> Pskt<PsktRole.Constructor> {
        transitioned(to: PsktRole.Constructor.self)
    }
}

// MARK: - Constructor

extension Pskt where Role == PsktRole.Constructor {
    /// - Parameters:
    ///   - sigOpCount: the v0 input's signature-operation count.
    ///     **Committed in the sighash** — must be final before signing
    ///     (1 for P2PK; the number of required signatures for multisig).
    ///     Ignored by v1 consensus.
    ///   - computeBudget: the v1 input's compute commitment (units of
    ///     10 000 script units). Not in the sighash, so it may also be set
    ///     later via the Updater. Must stay 0 for v0.
    public func input(
        previousOutpoint: TransactionOutpoint,
        utxoEntry: UtxoEntry,
        sequence: UInt64? = nil,
        redeemScript: Data? = nil,
        sigOpCount: UInt8 = 1,
        computeBudget: UInt16 = 0
    ) -> Self {
        var copy = self
        var input = PsktInput(previousOutpoint: previousOutpoint, utxoEntry: utxoEntry, sequence: sequence)
        input.redeemScript = redeemScript?.hexString
        input.sigOpCount = sigOpCount
        input.computeBudget = computeBudget
        copy.inner.inputs.append(input)
        copy.inner.global.inputCount += 1
        return copy
    }

    /// - Parameter covenant: v1 covenant binding — committed in the
    ///   sighash, so it must be final here.
    public func output(
        amount: Sompi,
        scriptPublicKey: ScriptPublicKey,
        covenant: CovenantBinding? = nil
    ) -> Self {
        var copy = self
        copy.inner.outputs.append(
            PsktOutput(amount: amount, scriptPublicKey: scriptPublicKey, covenant: covenant)
        )
        copy.inner.global.outputCount += 1
        return copy
    }

    /// Advances to the Updater role to adjust non-sighash fields.
    public func updater() -> Pskt<PsktRole.Updater> {
        transitioned(to: PsktRole.Updater.self)
    }

    /// Advances directly to the Signer role.
    public func signer() -> Pskt<PsktRole.Signer> {
        transitioned(to: PsktRole.Signer.self)
    }
}

// MARK: - Updater

extension Pskt where Role == PsktRole.Updater {
    /// Sets the sequence number of the input at `index`.
    /// - Throws: ``KaspaError/malformed(_:)`` if `index` is out of range.
    public func sequence(_ sequence: UInt64, atInput index: Int) throws -> Self {
        guard inner.inputs.indices.contains(index) else {
            throw KaspaError.malformed("input index out of range")
        }
        var copy = self
        copy.inner.inputs[index].sequence = sequence
        return copy
    }

    /// Sets a v1 input's compute budget. Safe after signing: the budget is
    /// excluded from both the sighash and the transaction id.
    public func computeBudget(_ budget: UInt16, atInput index: Int) throws -> Self {
        guard inner.inputs.indices.contains(index) else {
            throw KaspaError.malformed("input index out of range")
        }
        var copy = self
        copy.inner.inputs[index].computeBudget = budget
        return copy
    }

    /// Advances to the Signer role.
    public func signer() -> Pskt<PsktRole.Signer> {
        transitioned(to: PsktRole.Signer.self)
    }
}

// MARK: - Signer

extension Pskt where Role == PsktRole.Signer {
    /// Signs every input whose UTXO is a P2PK output of `privateKey` (or
    /// whose redeem script involves it for multisig), adding a partial sig.
    public func sign(with privateKey: Secp256k1PrivateKey, keySource: PsktKeySource? = nil) throws -> Self {
        var copy = self
        let tx = try unsignedTransaction()
        let utxos = try inner.inputs.map { input -> UtxoEntry in
            guard let entry = input.utxoEntry else {
                throw KaspaError.malformed("input missing utxo entry")
            }
            return try entry.utxoEntry()
        }

        let publicKeyHex = privateKey.publicKey.compressedBytes.hexString
        let xOnly = Data(privateKey.publicKey.xOnlyBytes)
        var cache = SighashCache()

        for index in copy.inner.inputs.indices {
            let spk = utxos[index].scriptPublicKey
            let isOurP2pk = ScriptClass.classify(spk) == .payToPubKey(xOnlyKey: xOnly)
            let involvesUs = isOurP2pk || redeemScriptContains(copy.inner.inputs[index].redeemScript, key: xOnly)
            guard involvesUs else { continue }

            let hashType = SigHashType(rawValue: copy.inner.inputs[index].sighashType)
            let sighash = try Sighash.schnorrSignatureHash(
                tx: tx, inputIndex: index, hashType: hashType, utxos: utxos, cache: &cache
            )
            let signature = try privateKey.schnorrSign(sighash)
            copy.inner.inputs[index].partialSigs[publicKeyHex] = signature.hexString
            copy.inner.inputs[index].bip32Derivations[publicKeyHex] = keySource
        }
        return copy
    }

    private func redeemScriptContains(_ redeemScriptHex: String?, key: Data) -> Bool {
        guard let redeemScriptHex, let script = Data(hexString: redeemScriptHex) else { return false }
        return script.range(of: key) != nil
    }

    /// Advances to the Combiner role to merge in other signers' partial
    /// signatures (multisig co-signing).
    public func combiner() -> Pskt<PsktRole.Combiner> {
        transitioned(to: PsktRole.Combiner.self)
    }

    /// Advances directly to the Finalizer role (single-signer flows).
    public func finalizer() -> Pskt<PsktRole.Finalizer> {
        transitioned(to: PsktRole.Finalizer.self)
    }
}

// MARK: - Combiner

extension Pskt where Role == PsktRole.Combiner {
    /// Merges partial signatures from another PSKT over the same transaction.
    public func combining(with other: Pskt<some Any>) throws -> Self {
        guard other.inner.inputs.count == inner.inputs.count,
              other.inner.outputs.count == inner.outputs.count else {
            throw KaspaError.malformed("cannot combine PSKTs with different structures")
        }
        var copy = self
        for index in copy.inner.inputs.indices {
            guard other.inner.inputs[index].previousOutpoint == copy.inner.inputs[index].previousOutpoint else {
                throw KaspaError.malformed("cannot combine PSKTs spending different outpoints")
            }
            copy.inner.inputs[index].partialSigs.merge(other.inner.inputs[index].partialSigs) { mine, _ in mine }
            copy.inner.inputs[index].bip32Derivations.merge(other.inner.inputs[index].bip32Derivations) { mine, _ in mine }
        }
        return copy
    }

    /// Advances to the Finalizer role once all signatures are combined.
    public func finalizer() -> Pskt<PsktRole.Finalizer> {
        transitioned(to: PsktRole.Finalizer.self)
    }
}

// MARK: - Finalizer

extension Pskt where Role == PsktRole.Finalizer {
    /// Builds each input's final signature script:
    /// - P2PK: `OpData65 ‖ sig ‖ sighash_type`
    /// - P2SH multisig: `<sig pushes…> push(redeem_script)` with signatures
    ///   ordered by key position in the redeem script.
    public func finalize() throws -> Self {
        var copy = self
        let tx = try unsignedTransaction()
        copy.inner.global.id = try tx.id().hexString

        for index in copy.inner.inputs.indices {
            let input = copy.inner.inputs[index]
            guard input.finalScriptSig == nil else { continue }

            if let redeemHex = input.redeemScript {
                guard let redeem = Data(hexString: redeemHex) else {
                    throw KaspaError.malformed("invalid redeem script hex")
                }
                let ordered = try orderedSignatures(input: input, redeemScript: redeem)
                let signatureItems = try ordered.map { hex -> Data in
                    guard let signature = Data(hexString: hex) else {
                        throw KaspaError.malformed("invalid partial signature hex")
                    }
                    return signature + Data([input.sighashType])
                }
                let scriptSig = try StandardScripts.payToScriptHashSignatureScript(
                    redeemScript: redeem,
                    signatureItems: signatureItems
                )
                copy.inner.inputs[index].finalScriptSig = scriptSig.hexString
                // sigOpCount is committed in the sighash — never changed here.
            } else {
                guard let signature = input.partialSigs.values.first,
                      let signatureData = Data(hexString: signature) else {
                    throw KaspaError.malformed("input \(index) has no signature to finalize")
                }
                let scriptSig = Data([0x41]) + signatureData + Data([input.sighashType])
                copy.inner.inputs[index].finalScriptSig = scriptSig.hexString
            }
        }
        return copy
    }

    /// Signatures sorted by their key's byte position in the redeem script
    /// (multisig requires script order).
    private func orderedSignatures(input: PsktInput, redeemScript: Data) throws -> [String] {
        var positioned: [(offset: Int, signature: String)] = []
        for (publicKeyHex, signature) in input.partialSigs {
            guard let compressed = Data(hexString: publicKeyHex) else { continue }
            let xOnly = compressed.dropFirst()
            if let range = redeemScript.range(of: xOnly) {
                positioned.append((range.lowerBound, signature))
            }
        }
        guard positioned.isEmpty == false else {
            throw KaspaError.malformed("no signatures matching redeem script keys")
        }
        return positioned.sorted { $0.offset < $1.offset }.map(\.signature)
    }

    /// Advances to the Extractor role.
    /// - Throws: ``KaspaError/malformed(_:)`` if ``finalize()`` has not run.
    public func extractor() throws -> Pskt<PsktRole.Extractor> {
        guard inner.global.id != nil else {
            throw KaspaError.malformed("PSKT is not finalized")
        }
        return transitioned(to: PsktRole.Extractor.self)
    }
}

// MARK: - Extractor

extension Pskt where Role == PsktRole.Extractor {
    /// Produces the fully signed consensus transaction with the KIP-9
    /// storage-mass commitment set.
    public func extractTransaction(massCalculator: MassCalculator = .mainnet) throws -> Transaction {
        var tx = try unsignedTransaction()
        var utxos: [UtxoEntry] = []
        for (index, input) in inner.inputs.enumerated() {
            guard let scriptHex = input.finalScriptSig, let script = Data(hexString: scriptHex) else {
                throw KaspaError.malformed("input \(index) missing final signature script")
            }
            tx.inputs[index].signatureScript = script
            if let sigOpCount = input.sigOpCount {
                tx.inputs[index].sigOpCount = sigOpCount
            }
            guard let entry = input.utxoEntry else {
                throw KaspaError.malformed("input \(index) missing utxo entry")
            }
            utxos.append(try entry.utxoEntry())
        }
        guard let storageMass = massCalculator.storageMass(tx, utxos: utxos) else {
            throw KaspaError.malformed("transaction mass overflow")
        }
        tx.mass = storageMass
        return tx
    }
}

// MARK: - Bundle ("PSKB")

/// A multi-transaction PSKT container.
public struct PsktBundle: Sendable {
    /// The PSKT payloads carried by the bundle.
    public var transactions: [PsktInner]

    /// Creates a bundle wrapping the given PSKT payloads.
    public init(_ transactions: [PsktInner] = []) {
        self.transactions = transactions
    }

    /// Serializes to the `"PSKB" + hex(json array)` transport string.
    public func serialized() throws -> String {
        "PSKB" + (try JSONEncoder().encode(transactions)).hexString
    }

    /// Parses a `"PSKB" + hex(json array)` bundle string.
    /// - Throws: ``KaspaError/invalidPrefix(_:)`` if the `PSKB` tag is missing.
    public static func deserialize(_ string: String) throws -> PsktBundle {
        guard string.hasPrefix("PSKB") else {
            throw KaspaError.invalidPrefix(String(string.prefix(4)))
        }
        let json = try Hex.decode(String(string.dropFirst(4)))
        return PsktBundle(try JSONDecoder().decode([PsktInner].self, from: json))
    }
}
