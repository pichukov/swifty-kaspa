import Foundation
import KaspaCore

/// Engine data stack (rusty-kaspa `crypto/txscript/src/data_stack.rs`).
///
/// Tracks bytes pushed since the last drain so the engine can charge
/// script units for computed data (literal pushes and stack-to-stack moves
/// are unmetered — their cost is already paid in script size).
struct ScriptStack {
    private(set) var items: [[UInt8]] = []
    let covenantsEnabled: Bool
    private(set) var pushedBytes: UInt64 = 0

    init(covenantsEnabled: Bool) {
        self.covenantsEnabled = covenantsEnabled
    }

    var count: Int { items.count }
    var isEmpty: Bool { items.isEmpty }

    /// Post-Toccata elements are capped at 1 MB; pre-Toccata the cap lived
    /// solely in push-opcode decoding (520B) since OpCat was disabled.
    private var maxElementSize: Int {
        covenantsEnabled ? ScriptEngine.maxScriptElementSizePostToccata : Int.max
    }

    /// Bytes pushed since the previous call; resets the counter.
    mutating func takePushedBytes() -> UInt64 {
        defer { pushedBytes = 0 }
        return pushedBytes
    }

    private mutating func addPushedBytes(_ count: Int) {
        pushedBytes += UInt64(count)
    }

    // MARK: Pushes

    mutating func push(_ item: [UInt8]) throws {
        guard item.count <= maxElementSize else {
            throw ScriptError.elementTooBig(size: item.count, max: maxElementSize)
        }
        addPushedBytes(item.count)
        items.append(item)
    }

    mutating func pushUnmetered(_ item: [UInt8]) throws {
        guard item.count <= maxElementSize else {
            throw ScriptError.elementTooBig(size: item.count, max: maxElementSize)
        }
        items.append(item)
    }

    mutating func pushBool(_ value: Bool) throws {
        try push(value ? [1] : [])
    }

    mutating func pushNumber(_ value: Int64) throws {
        try push(ScriptNumber.serialize(value))
    }

    mutating func pushNumberUnmetered(_ value: Int64) throws {
        try pushUnmetered(ScriptNumber.serialize(value))
    }

    // MARK: Pops

    /// Raw pop of a single item; empty stack is a distinct error
    /// (rusty `Stack::pop` → `EmptyStack`).
    mutating func pop() throws -> [UInt8] {
        guard let top = items.popLast() else { throw ScriptError.emptyStack }
        return top
    }

    /// Pops `n` raw items, returned bottom→top (rusty `pop_raw`).
    mutating func popRaw(_ n: Int) throws -> [[UInt8]] {
        guard items.count >= n else {
            throw ScriptError.invalidStackOperation(needed: n, available: items.count)
        }
        let tail = Array(items.suffix(n))
        items.removeLast(n)
        return tail
    }

    mutating func popBool() throws -> Bool {
        try ScriptNumber.toBool(popRaw(1)[0])
    }

    mutating func popNumber() throws -> Int64 {
        try ScriptNumber.deserializeInt64(popRaw(1)[0], enforceMinimal: !covenantsEnabled)
    }

    mutating func popNumbers(_ n: Int) throws -> [Int64] {
        try popRaw(n).map { try ScriptNumber.deserializeInt64($0, enforceMinimal: !covenantsEnabled) }
    }

    mutating func popInt32() throws -> Int32 {
        try ScriptNumber.deserializeInt32(popRaw(1)[0], enforceMinimal: !covenantsEnabled)
    }

    mutating func popInt32s(_ n: Int) throws -> [Int32] {
        try popRaw(n).map { try ScriptNumber.deserializeInt32($0, enforceMinimal: !covenantsEnabled) }
    }

    /// Pops a 32-byte hash (rusty `OpcodeData<Hash>`).
    mutating func popHash() throws -> Hash32 {
        let raw = try popRaw(1)[0]
        guard raw.count == Hash32.byteCount else {
            throw ScriptError.invalidLengthOfBlockHash(raw.count)
        }
        return Hash32(unchecked: Data(raw))
    }

    // MARK: Stack shuffling (rusty Stack helpers; moves are unmetered,
    // copies are metered)

    func peek() throws -> [UInt8] {
        guard let top = items.last else {
            throw ScriptError.invalidStackOperation(needed: 1, available: 0)
        }
        return top
    }

    mutating func dropItems(_ n: Int) throws {
        guard items.count >= n else {
            throw ScriptError.invalidStackOperation(needed: n, available: items.count)
        }
        items.removeLast(n)
    }

    mutating func dupItems(_ n: Int) throws {
        guard items.count >= n else {
            throw ScriptError.invalidStackOperation(needed: n, available: items.count)
        }
        let tail = items.suffix(n)
        addPushedBytes(tail.reduce(0) { $0 + $1.count })
        items.append(contentsOf: tail)
    }

    mutating func overItems(_ n: Int) throws {
        guard items.count >= 2 * n else {
            throw ScriptError.invalidStackOperation(needed: 2 * n, available: items.count)
        }
        let slice = items[(items.count - 2 * n)..<(items.count - n)]
        addPushedBytes(slice.reduce(0) { $0 + $1.count })
        items.append(contentsOf: slice)
    }

    /// Rotates the trailing `3n` frame left by `n` (move, unmetered).
    mutating func rotItems(_ n: Int) throws {
        guard items.count >= 3 * n else {
            throw ScriptError.invalidStackOperation(needed: 3 * n, available: items.count)
        }
        rotateTailLeft(frame: 3 * n, by: n)
    }

    /// Rotates the trailing `2n` frame left by `n` (move, unmetered).
    mutating func swapItems(_ n: Int) throws {
        guard items.count >= 2 * n else {
            throw ScriptError.invalidStackOperation(needed: 2 * n, available: items.count)
        }
        rotateTailLeft(frame: 2 * n, by: n)
    }

    /// Moves the element `depth` positions below the top to the top.
    mutating func roll(_ depth: Int) throws {
        guard depth < items.count else {
            throw ScriptError.invalidStackOperation(needed: depth, available: items.count)
        }
        guard depth > 0 else { return }
        rotateTailLeft(frame: depth + 1, by: 1)
    }

    /// Copies the element `depth` positions below the top to the top (metered).
    mutating func pick(_ depth: Int) throws {
        let item = items[items.count - depth - 1]
        try push(item)
    }

    /// Removes the element below the top (OpNip).
    mutating func removeSecondFromTop() throws {
        guard items.count >= 2 else {
            throw ScriptError.invalidStackOperation(needed: 2, available: items.count)
        }
        items.remove(at: items.count - 2)
    }

    /// Inserts a copy of the top below the second-from-top (OpTuck; metered).
    mutating func insert(at index: Int, _ item: [UInt8]) throws {
        guard item.count <= maxElementSize else {
            throw ScriptError.elementTooBig(size: item.count, max: maxElementSize)
        }
        addPushedBytes(item.count)
        items.insert(item, at: index)
    }

    mutating func clear() {
        items.removeAll()
    }

    /// Wholesale replacement (P2SH saved-stack restore).
    mutating func replaceItems(_ newItems: [[UInt8]]) {
        items = newItems
    }

    private mutating func rotateTailLeft(frame: Int, by amount: Int) {
        let start = items.count - frame
        let tail = items[start...]
        items.replaceSubrange(start..., with: tail.dropFirst(amount) + tail.prefix(amount))
    }
}
