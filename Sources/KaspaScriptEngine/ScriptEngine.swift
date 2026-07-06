import Foundation
import KaspaCore
import KaspaScript
import KaspaTransaction

/// Engine configuration (rusty-kaspa `EngineFlags`).
public struct EngineFlags: Sendable {
    /// Toccata covenant mode: enables the extended opcode set, script-unit
    /// metering, 1 MB scripts/elements, and relaxes minimal-encoding rules.
    public var covenantsEnabled: Bool
    /// Script units charged per signature operation
    /// (default `Gram(1000) × 100 = 100 000`).
    public var sigOpScriptUnits: UInt64

    /// Creates engine flags; covenant mode is off by default.
    public init(covenantsEnabled: Bool = false, sigOpScriptUnits: UInt64 = 100_000) {
        self.covenantsEnabled = covenantsEnabled
        self.sigOpScriptUnits = sigOpScriptUnits
    }
}

/// Chain access for `OpChainblockSeqCommit` (KIP-21). Wallets normally leave
/// this nil — the opcode then fails as unsupported, matching a node with the
/// accessor absent.
public protocol SeqCommitAccessor: Sendable {
    /// nil: block already pruned; false: not a selected-chain ancestor.
    func isChainAncestorFromPov(_ blockHash: Hash32) -> Bool?
    /// nil: block too deep for a commitment within the allowed depth.
    func seqCommitmentWithinDepth(_ blockHash: Hash32) -> Hash32?
}

/// The Kaspa script interpreter — a Swift port of rusty-kaspa
/// `crypto/txscript` (`TxScriptEngine`), post-Toccata.
///
/// Executes an input's signature script followed by the spent output's
/// script public key (plus the redeem script for P2SH), enforcing the same
/// limits, metering, and error taxonomy as consensus. Intended for local
/// pre-validation; the node remains the authority.
///
/// Deliberate scope limits: `OP_ZKPRECOMPILE` proof verification is
/// delegated to the node (throws ``ScriptError/unsupported(_:)``), and sig
/// verification results are not cached.
public final class ScriptEngine {
    // Limits (rusty `lib.rs`).
    static let maxStackSize = 244
    static let maxScriptElementSizePostToccata = 1_000_000
    static let maxPubKeysPerMultisig: Int32 = 20
    static let standardScriptPublicKeyMaxSize = 35
    static let sequenceLockTimeDisabled: UInt64 = 1 << 63
    static let sequenceLockTimeMask: UInt64 = 0x0000_0000_ffff_ffff

    static func maxScriptsSize(covenantsEnabled: Bool) -> Int {
        covenantsEnabled ? 1_000_000 : 10_000
    }

    static func maxScriptElementSize(covenantsEnabled: Bool) -> Int {
        covenantsEnabled ? maxScriptElementSizePostToccata : 520
    }

    static func maxOpsPerScript(covenantsEnabled: Bool) -> Int {
        covenantsEnabled ? 1_000_000 : 201
    }

    enum Source {
        case txInput(tx: Transaction, inputIndex: Int, utxos: [UtxoEntry], isP2SH: Bool)
        case standalone(scripts: [[UInt8]])
    }

    enum OpCond {
        case `false`, `true`, skip

        var negated: OpCond {
            switch self {
            case .false: .true
            case .true: .false
            case .skip: .skip
            }
        }
    }

    let flags: EngineFlags
    let source: Source
    let covenantsContext: CovenantsContext
    let seqCommitAccessor: (any SeqCommitAccessor)?

    var dstack: ScriptStack
    var astack: ScriptStack
    var condStack: [OpCond] = []
    var numOps = 0
    var meter: RuntimeResourceMeter
    var sighashCache = SighashCache()

    /// Signature operations actually performed during execution.
    public var usedSigOps: UInt64 { meter.usedSigOps }

    /// Engine for one transaction input. `utxos[i]` must be the entry spent
    /// by `tx.inputs[i]`. The covenants context is derived from the
    /// transaction unless supplied (reuse one instance across inputs).
    public init(
        tx: Transaction,
        inputIndex: Int,
        utxos: [UtxoEntry],
        flags: EngineFlags = EngineFlags(),
        covenantsContext: CovenantsContext? = nil,
        seqCommitAccessor: (any SeqCommitAccessor)? = nil,
        scriptUnitsLimit: UInt64 = .max
    ) throws {
        guard tx.inputs.indices.contains(inputIndex), utxos.count == tx.inputs.count else {
            throw ScriptError.invalidState("input index or utxo count mismatch")
        }
        self.flags = flags
        let spk = utxos[inputIndex].scriptPublicKey
        source = .txInput(
            tx: tx,
            inputIndex: inputIndex,
            utxos: utxos,
            isP2SH: Self.isPayToScriptHash(spk.script)
        )
        if flags.covenantsEnabled {
            self.covenantsContext = try covenantsContext ?? CovenantsContext(tx: tx, utxos: utxos)
            meter = .scriptUnits(limit: scriptUnitsLimit, sigOpUnits: flags.sigOpScriptUnits)
        } else {
            self.covenantsContext = covenantsContext ?? CovenantsContext()
            meter = .sigOps(limit: tx.inputs[inputIndex].sigOpCount)
        }
        self.seqCommitAccessor = seqCommitAccessor
        dstack = ScriptStack(covenantsEnabled: flags.covenantsEnabled)
        astack = ScriptStack(covenantsEnabled: flags.covenantsEnabled)
    }

    /// Engine for a standalone script (no transaction context; introspection
    /// and CHECKSIG opcodes fail with source errors).
    public init(
        script: Data,
        flags: EngineFlags = EngineFlags(),
        scriptUnitsLimit: UInt64 = .max
    ) {
        self.flags = flags
        source = .standalone(scripts: [Array(script)])
        covenantsContext = CovenantsContext()
        seqCommitAccessor = nil
        meter = flags.covenantsEnabled
            ? .scriptUnits(limit: scriptUnitsLimit, sigOpUnits: flags.sigOpScriptUnits)
            : .sigOps(limit: .max)
        dstack = ScriptStack(covenantsEnabled: flags.covenantsEnabled)
        astack = ScriptStack(covenantsEnabled: flags.covenantsEnabled)
    }

    /// Kaspa P2SH pattern: `OP_BLAKE2B OP_DATA_32 <20…> OP_EQUAL`
    /// (rusty `ScriptClass::is_pay_to_script_hash`).
    static func isPayToScriptHash(_ script: Data) -> Bool {
        script.count == 35
            && script[script.startIndex] == Op.blake2b
            && script[script.startIndex + 1] == Op.data(32)
            && script[script.startIndex + 34] == Op.equal
    }

    // MARK: - Execution

    private enum ExecutionOutput {
        case executed
        case acceptedUnknownVersion
    }

    /// Runs the configured scripts, throwing a ``ScriptError`` on failure.
    ///
    /// On success the top of stack was true and all limits held; unknown
    /// SPK versions are accepted without execution.
    public func execute() throws {
        switch try executeInner() {
        case .executed:
            try checkErrorCondition(finalScript: true)
        case .acceptedUnknownVersion:
            // Unknown SPK versions are accepted without execution.
            return
        }
    }

    private func executeInner() throws -> ExecutionOutput {
        let scripts: [[UInt8]]
        let isP2SH: Bool

        switch source {
        case let .txInput(tx, inputIndex, utxos, p2sh):
            let utxo = utxos[inputIndex]
            guard utxo.scriptPublicKey.version <= TxConstants.maxScriptPublicKeyVersion else {
                return .acceptedUnknownVersion
            }
            // Charge only the non-standard excess of the SPK, to preserve
            // old pricing for standard scripts (grams → ×100 script units).
            let excess = max(0, utxo.scriptPublicKey.script.count - Self.standardScriptPublicKeyMaxSize)
            try meter.consumeScriptUnits(UInt64(excess) * 100)
            scripts = [Array(tx.inputs[inputIndex].signatureScript), Array(utxo.scriptPublicKey.script)]
            isP2SH = p2sh
        case let .standalone(list):
            scripts = list
            isP2SH = false
        }

        guard scripts.isEmpty == false else { throw ScriptError.noScripts }
        guard scripts.contains(where: { $0.isEmpty == false }) else { throw ScriptError.evalFalse }
        let maxSize = Self.maxScriptsSize(covenantsEnabled: flags.covenantsEnabled)
        if let oversized = scripts.first(where: { $0.count > maxSize }) {
            throw ScriptError.scriptSize(size: oversized.count, max: maxSize)
        }

        var savedStack: [[UInt8]]?
        for (index, script) in scripts.enumerated() where script.isEmpty == false {
            let verifyOnlyPush: Bool
            if case .txInput = source, index == 0 {
                verifyOnlyPush = true
            } else {
                verifyOnlyPush = false
            }
            if isP2SH && index == 1 {
                savedStack = dstack.items
            }
            try executeScript(script, verifyOnlyPush: verifyOnlyPush)
        }

        if isP2SH {
            try checkErrorCondition(finalScript: false)
            guard let saved = savedStack else { throw ScriptError.emptyStack }
            dstack.replaceItems(saved)
            let redeemScript = try dstack.pop()
            try executeScript(redeemScript, verifyOnlyPush: false)
        }
        return .executed
    }

    func executeScript(_ script: [UInt8], verifyOnlyPush: Bool) throws {
        defer {
            // Alt stack and the op counter never persist across scripts.
            astack.clear()
            numOps = 0
        }

        var cursor = 0
        while cursor < script.count {
            let opcode = try Self.parseOpcode(script, at: &cursor)

            if isDisabled(opcode.code) {
                throw ScriptError.opcodeDisabled(Self.opcodeDescription(opcode.code))
            }
            if opcode.code == Op.verIf || opcode.code == Op.verNotIf {
                throw ScriptError.opcodeReserved(Self.opcodeDescription(opcode.code))
            }
            if verifyOnlyPush && opcode.code > Op.sixteen {
                throw ScriptError.signatureScriptNotPushOnly
            }

            try executeOpcode(opcode)

            let combined = astack.count + dstack.count
            if combined > Self.maxStackSize {
                throw ScriptError.stackSizeExceeded(size: combined, max: Self.maxStackSize)
            }
        }

        guard condStack.isEmpty else { throw ScriptError.unbalancedConditional }
    }

    struct ParsedOpcode {
        let code: UInt8
        let data: [UInt8]
    }

    /// Parses the opcode at `cursor`, consuming its inline data
    /// (rusty `opcodes/macros.rs` deserialization).
    static func parseOpcode(_ script: [UInt8], at cursor: inout Int) throws -> ParsedOpcode {
        let code = script[cursor]
        cursor += 1

        func take(_ count: Int) throws -> [UInt8] {
            guard script.count - cursor >= count else {
                throw ScriptError.malformedPush(expected: count, actual: script.count - cursor)
            }
            defer { cursor += count }
            return Array(script[cursor..<cursor + count])
        }

        switch code {
        case 0x01...0x4b:
            return ParsedOpcode(code: code, data: try take(Int(code)))
        case Op.pushData1:
            let lengthBytes = try take(1)
            return ParsedOpcode(code: code, data: try take(Int(lengthBytes[0])))
        case Op.pushData2:
            let lengthBytes = try take(2)
            let length = Int(lengthBytes[0]) | Int(lengthBytes[1]) << 8
            return ParsedOpcode(code: code, data: try take(length))
        case Op.pushData4:
            let lengthBytes = try take(4)
            let length = lengthBytes.enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) }
            return ParsedOpcode(code: code, data: try take(length))
        default:
            return ParsedOpcode(code: code, data: [])
        }
    }

    /// True when the script cannot ever succeed (parse error anywhere or a
    /// leading OP_RETURN) — allows instant UTXO pruning
    /// (rusty `is_unspendable`).
    public static func isUnspendable(_ script: Data) -> Bool {
        let bytes = Array(script)
        var cursor = 0
        var first = true
        while cursor < bytes.count {
            guard let opcode = try? parseOpcode(bytes, at: &cursor) else { return true }
            if first && opcode.code == Op.return { return true }
            first = false
        }
        return false
    }

    var isExecuting: Bool {
        condStack.last.map { $0 == .true } ?? true
    }

    private func executeOpcode(_ opcode: ParsedOpcode) throws {
        let isPush = opcode.code <= Op.sixteen // 0x60: last opcode free of the op limit
        if isPush == false {
            numOps += 1
            let maxOps = Self.maxOpsPerScript(covenantsEnabled: flags.covenantsEnabled)
            if numOps > maxOps {
                throw ScriptError.tooManyOperations(max: maxOps)
            }
        } else {
            let maxElement = Self.maxScriptElementSize(covenantsEnabled: flags.covenantsEnabled)
            if opcode.data.count > maxElement {
                throw ScriptError.elementTooBig(size: opcode.data.count, max: maxElement)
            }
        }

        let isConditional = (Op.if...Op.endIf).contains(opcode.code)
        guard isExecuting || isConditional else { return }

        if flags.covenantsEnabled == false, opcode.code > 0, opcode.code <= Op.pushData4 {
            try checkMinimalDataPush(opcode)
        }

        try dispatch(opcode)

        let pushed = dstack.takePushedBytes() + astack.takePushedBytes()
        try meter.chargeNewlyPushedBytes(pushed)
    }

    /// Pre-Toccata canonical-push rule (rusty `check_minimal_data_push`).
    private func checkMinimalDataPush(_ opcode: ParsedOpcode) throws {
        let data = opcode.data
        let code = opcode.code

        func fail() throws -> Never {
            throw ScriptError.notMinimalData(
                "push of \(data.count) bytes used non-canonical opcode \(Self.opcodeDescription(code))"
            )
        }

        switch data.count {
        case 0:
            if code != Op.false { try fail() }
        case 1 where data[0] >= 1 && data[0] <= 16:
            if code != Op.true + data[0] - 1 { try fail() }
        case 1 where data[0] == 0x81:
            if code != Op.oneNegate { try fail() }
        case ...75:
            if Int(code) != data.count { try fail() }
        case ...255:
            if code != Op.pushData1 { try fail() }
        case ...65534:
            if code != Op.pushData2 { try fail() }
        default:
            break
        }
    }

    /// Disabled opcodes fail the script even inside non-executed branches
    /// (checked before the conditional-execution gate).
    private func isDisabled(_ code: UInt8) -> Bool {
        switch code {
        case Op.left, Op.right, Op.mul2, Op.div2, Op.lShift, Op.rShift:
            true
        case Op.cat, Op.substr, Op.invert, Op.and, Op.or, Op.xor, Op.mul, Op.div, Op.mod:
            // Re-enabled by Toccata's covenant mode.
            flags.covenantsEnabled == false
        default:
            false
        }
    }

    func checkErrorCondition(finalScript: Bool) throws {
        if finalScript {
            if dstack.count > 1 {
                throw ScriptError.cleanStack(depth: dstack.count - 1)
            }
            if dstack.isEmpty {
                throw ScriptError.emptyStack
            }
        }
        guard try dstack.popBool() else { throw ScriptError.evalFalse }
    }

    // MARK: - Context helpers

    func txContext() throws -> (tx: Transaction, inputIndex: Int, utxos: [UtxoEntry]) {
        guard case let .txInput(tx, inputIndex, utxos, _) = source else {
            throw ScriptError.invalidSource("opcode only applies to transaction inputs")
        }
        return (tx, inputIndex, utxos)
    }

    static func opcodeDescription(_ code: UInt8) -> String {
        String(format: "opcode 0x%02x", code)
    }
}
