import Foundation

/// Per-execution resource accounting
/// (rusty-kaspa `crypto/txscript/src/runtime_resource_meter.rs`).
///
/// Pre-Toccata (covenants disabled): a plain sig-op countdown seeded from
/// the input's committed `sigOpCount`. Post-Toccata: a script-unit meter —
/// sig ops cost `sigOpScriptUnits` each, computed stack pushes cost
/// 1 unit/byte, hash opcodes cost per input byte, and the limit derives
/// from the input's committed compute budget (10 000 units each).
struct RuntimeResourceMeter {
    enum Mode {
        case sigOps(remaining: UInt8, limit: UInt8)
        case scriptUnits(remaining: UInt64, limit: UInt64, sigOpUnits: UInt64)
    }

    private var mode: Mode
    private(set) var usedSigOps: UInt64 = 0
    /// Script units consumed so far (script-units mode only).
    private(set) var usedScriptUnits: UInt64 = 0

    static func sigOps(limit: UInt8) -> RuntimeResourceMeter {
        RuntimeResourceMeter(mode: .sigOps(remaining: limit, limit: limit))
    }

    static func scriptUnits(limit: UInt64, sigOpUnits: UInt64) -> RuntimeResourceMeter {
        RuntimeResourceMeter(mode: .scriptUnits(remaining: limit, limit: limit, sigOpUnits: sigOpUnits))
    }

    private init(mode: Mode) {
        self.mode = mode
    }

    mutating func consumeSigOpCost(_ count: UInt64) throws {
        usedSigOps += count
        switch mode {
        case let .sigOps(remaining, limit):
            guard remaining >= count else {
                throw ScriptError.exceededSigOpLimit(limit: limit)
            }
            mode = .sigOps(remaining: remaining - UInt8(count), limit: limit)
        case let .scriptUnits(_, _, sigOpUnits):
            try consumeScriptUnits(count * sigOpUnits)
        }
    }

    mutating func consumeScriptUnits(_ units: UInt64) throws {
        switch mode {
        case .sigOps:
            return // script units are free pre-Toccata
        case let .scriptUnits(remaining, limit, sigOpUnits):
            usedScriptUnits = usedScriptUnits.addingReportingOverflow(units).partialValue
            guard remaining >= units else {
                let used = limit.addingReportingOverflow(units - remaining)
                throw ScriptError.exceededScriptUnits(
                    used: used.overflow ? .max : used.partialValue, limit: limit
                )
            }
            mode = .scriptUnits(remaining: remaining - units, limit: limit, sigOpUnits: sigOpUnits)
        }
    }

    mutating func chargeNewlyPushedBytes(_ bytes: UInt64) throws {
        try consumeScriptUnits(bytes)
    }
}

/// Hash-opcode pricing in script units per input byte
/// (rusty `HashOpcodePricing`).
enum HashOpcodePricing {
    case blake2b
    case blake3
    case sha256

    var unitsPerByte: UInt64 {
        switch self {
        case .blake2b: 2
        case .blake3, .sha256: 1
        }
    }

    func scriptUnits(forDataLength length: Int) -> UInt64 {
        unitsPerByte * UInt64(length)
    }
}
