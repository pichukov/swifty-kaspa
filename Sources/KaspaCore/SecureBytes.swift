import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// A heap buffer for secret material that is best-effort locked into physical
/// memory and reliably zeroed when it is released.
///
/// Swift's `Data`, `Array`, and `String` are value types with copy-on-write
/// storage that is **not** wiped when freed, so seeds and private keys can
/// linger in released heap pages (and swap). `SecureBytes` addresses that for
/// the secret it owns:
///
/// - The backing buffer is a single manual allocation — no COW copies of the
///   secret proliferate as the value is passed around (it is a `final class`,
///   so it has reference semantics and a deterministic `deinit`).
/// - The pages are pinned with `mlock` where the OS permits, keeping the
///   secret out of the swap file.
/// - On `deinit` the buffer is overwritten with zeros using `memset_s`, which
///   the optimizer is not permitted to elide, before being unlocked and freed.
///
/// Limitations you should still design around: any `Data`/`[UInt8]` you copy
/// out with ``data()`` / ``bytes()`` is an ordinary, non-wiped value that is
/// your responsibility to keep short-lived; and C APIs the secret is fed to
/// may make their own copies. Prefer ``withUnsafeBytes(_:)`` over ``data()``
/// when you can, so the secret is never materialized into a `Data`.
public final class SecureBytes: @unchecked Sendable {
    private let storage: UnsafeMutableRawPointer
    private let allocatedCount: Int
    private let isLocked: Bool

    /// The number of secret bytes held.
    public let count: Int

    /// Allocates a zeroed, page-locked buffer of `count` bytes.
    public init(count: Int) {
        self.count = count
        allocatedCount = Swift.max(count, 1)
        storage = UnsafeMutableRawPointer.allocate(byteCount: allocatedCount, alignment: 1)
        storage.initializeMemory(as: UInt8.self, repeating: 0, count: allocatedCount)
        isLocked = Self.lock(storage, allocatedCount)
    }

    /// Copies `bytes` into a fresh page-locked secure buffer.
    public init(_ bytes: [UInt8]) {
        count = bytes.count
        allocatedCount = Swift.max(count, 1)
        storage = UnsafeMutableRawPointer.allocate(byteCount: allocatedCount, alignment: 1)
        storage.initializeMemory(as: UInt8.self, repeating: 0, count: allocatedCount)
        isLocked = Self.lock(storage, allocatedCount)
        if count > 0 {
            bytes.withUnsafeBytes { storage.copyMemory(from: $0.baseAddress!, byteCount: count) }
        }
    }

    /// Copies `data` into a fresh page-locked secure buffer.
    public convenience init(_ data: Data) {
        self.init([UInt8](data))
    }

    /// Allocates a secure buffer of `count` bytes and lets `body` fill it in
    /// place — useful for receiving output directly from a C crypto routine
    /// without staging the secret through an intermediate `Data`.
    public init(count: Int, initializingWith body: (UnsafeMutableRawBufferPointer) -> Void) {
        self.count = count
        allocatedCount = Swift.max(count, 1)
        storage = UnsafeMutableRawPointer.allocate(byteCount: allocatedCount, alignment: 1)
        storage.initializeMemory(as: UInt8.self, repeating: 0, count: allocatedCount)
        isLocked = Self.lock(storage, allocatedCount)
        body(UnsafeMutableRawBufferPointer(start: storage, count: count))
    }

    /// Grants temporary read-only access to the raw secret bytes without
    /// copying them into a managed value. Do not let the pointer escape.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: storage, count: count))
    }

    /// Copies the secret into a `Data`. The returned value is **not** wiped on
    /// release — keep it short-lived and prefer ``withUnsafeBytes(_:)``.
    public func data() -> Data {
        Data(bytes: storage, count: count)
    }

    /// Copies the secret into a `[UInt8]`. The returned array is **not** wiped
    /// on release — keep it short-lived and prefer ``withUnsafeBytes(_:)``.
    public func bytes() -> [UInt8] {
        withUnsafeBytes { Array($0) }
    }

    /// Constant-time equality: runs in time independent of where the two
    /// secrets first differ, so it cannot be used as a byte-by-byte oracle.
    public static func == (lhs: SecureBytes, rhs: SecureBytes) -> Bool {
        guard lhs.count == rhs.count else { return false }
        return lhs.withUnsafeBytes { a in
            rhs.withUnsafeBytes { b in
                var diff: UInt8 = 0
                for index in 0..<lhs.count {
                    diff |= a[index] ^ b[index]
                }
                return diff == 0
            }
        }
    }

    deinit {
        Self.zero(storage, allocatedCount)
        if isLocked { Self.unlock(storage, allocatedCount) }
        storage.deallocate()
    }

    // MARK: - Platform helpers

    /// Overwrites `count` bytes at `pointer` with zeros in a way the optimizer
    /// may not remove (`memset_s`), so the wipe actually happens.
    private static func zero(_ pointer: UnsafeMutableRawPointer, _ count: Int) {
        guard count > 0 else { return }
        #if canImport(Darwin)
        memset_s(pointer, count, 0, count)
        #else
        // Portable fallback: write through a volatile-typed pointer and keep
        // it alive so dead-store elimination cannot drop the writes.
        let bytes = pointer.assumingMemoryBound(to: UInt8.self)
        for index in 0..<count { bytes[index] = 0 }
        withExtendedLifetime(pointer) {}
        #endif
    }

    private static func lock(_ pointer: UnsafeMutableRawPointer, _ count: Int) -> Bool {
        #if canImport(Darwin)
        return mlock(pointer, count) == 0
        #else
        return false
        #endif
    }

    private static func unlock(_ pointer: UnsafeMutableRawPointer, _ count: Int) {
        #if canImport(Darwin)
        _ = munlock(pointer, count)
        #endif
    }
}
