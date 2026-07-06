import Foundation
import KaspaAddress
import KaspaCore
import KaspaKeys

/// How far a scan runs past what it has seen
/// (rusty-kaspa `wallet/core/src/utxo/scan.rs` `ScanExtent`).
public enum ScanExtent: Sendable {
    /// Stop after a full window of unused addresses past the last used one.
    case emptyWindow
    /// Scan up to a fixed derivation depth.
    case depth(UInt32)
}

/// Discovers used HD addresses by windowed scanning
/// (rusty-kaspa `wallet/core/src/utxo/scan.rs`).
///
/// "Used" means the address **currently holds at least one UTXO** — the same
/// oracle rusty-kaspa uses (`get_utxos_by_addresses`); historically-used but
/// now-empty addresses read as unused. The default window matches rusty's
/// connect-time scan (8); use a much larger window (64–128) when importing
/// old wallets, mirroring rusty's import paths (window 100, depth 5000).
public enum AddressScanner {
    /// Default lookahead window (unused-address run length), matching rusty-kaspa's connect-time scan.
    public static let defaultWindowSize: UInt32 = 8

    /// Scans one derivation chain (receive or change).
    ///
    /// The first batch spans `0..<max(lastKnownIndex+1, windowSize)` so
    /// previously known addresses are always rescanned; subsequent batches
    /// advance one window at a time until the extent is exhausted.
    ///
    /// - Parameters:
    ///   - deriveAddresses: derives the chain's addresses for an index range.
    ///   - fetchUsedAddresses: returns the subset of the given address
    ///     strings that currently hold UTXOs.
    /// - Returns: the highest used index, or nil if the chain is untouched.
    public static func scanChain(
        windowSize: UInt32 = defaultWindowSize,
        lastKnownIndex: UInt32? = nil,
        extent: ScanExtent = .emptyWindow,
        deriveAddresses: @Sendable (Range<UInt32>) throws -> [Address],
        fetchUsedAddresses: @Sendable ([String]) async throws -> Set<String>
    ) async throws -> UInt32? {
        precondition(windowSize > 0, "scan window must be positive")

        var lastUsedIndex: UInt32?
        var cursor: UInt32 = 0
        var batchEnd = max((lastKnownIndex.map { $0 + 1 }) ?? 0, windowSize)

        while true {
            let range = cursor..<batchEnd
            let addresses = try deriveAddresses(range)
            let used = try await fetchUsedAddresses(addresses.map(\.address))

            if used.isEmpty == false {
                for (offset, address) in addresses.enumerated() where used.contains(address.address) {
                    let index = range.lowerBound + UInt32(offset)
                    lastUsedIndex = max(lastUsedIndex ?? 0, index)
                }
            }

            cursor = batchEnd
            switch extent {
            case .emptyWindow:
                if cursor > (lastUsedIndex ?? 0) + windowSize {
                    return lastUsedIndex
                }
            case let .depth(depth):
                if cursor > depth {
                    return lastUsedIndex
                }
            }
            batchEnd = cursor + windowSize
        }
    }

    /// Result of scanning both chains of an account.
    public struct AccountScan: Sendable {
        /// Highest receive index found holding funds, or nil if none.
        public let lastUsedReceiveIndex: UInt32?
        /// Highest change index found holding funds, or nil if none.
        public let lastUsedChangeIndex: UInt32?

        /// Tracked-address counts: everything up to the last used index
        /// plus a full lookahead window (so future incoming payments to the
        /// next addresses are observed).
        public func trackedCounts(windowSize: UInt32 = AddressScanner.defaultWindowSize)
            -> (receive: UInt32, change: UInt32) {
            (
                (lastUsedReceiveIndex.map { $0 + 1 } ?? 0) + windowSize,
                (lastUsedChangeIndex.map { $0 + 1 } ?? 0) + windowSize
            )
        }
    }

    /// Scans an account's receive and change chains.
    public static func scanAccount(
        _ account: WalletAccount,
        windowSize: UInt32 = defaultWindowSize,
        lastKnownReceiveIndex: UInt32? = nil,
        lastKnownChangeIndex: UInt32? = nil,
        extent: ScanExtent = .emptyWindow,
        fetchUsedAddresses: @Sendable ([String]) async throws -> Set<String>
    ) async throws -> AccountScan {
        let receive = try await scanChain(
            windowSize: windowSize,
            lastKnownIndex: lastKnownReceiveIndex,
            extent: extent,
            deriveAddresses: { try account.addresses(.receive, range: $0) },
            fetchUsedAddresses: fetchUsedAddresses
        )
        let change = try await scanChain(
            windowSize: windowSize,
            lastKnownIndex: lastKnownChangeIndex,
            extent: extent,
            deriveAddresses: { try account.addresses(.change, range: $0) },
            fetchUsedAddresses: fetchUsedAddresses
        )
        return AccountScan(lastUsedReceiveIndex: receive, lastUsedChangeIndex: change)
    }
}

extension KaspaWallet {
    /// Discovers used addresses on the node and retunes the tracked ranges:
    /// `receiveCount`/`changeCount` become last-used + 1 plus a lookahead
    /// window; the result is persisted when a ``AccountMetadataStore`` is
    /// configured. Call after connecting (small window) or when importing a
    /// wallet (`windowSize` 64–128, or `.depth` for a fixed sweep), then
    /// `refreshUtxos()` to load the balances.
    @discardableResult
    public func scanAddresses(
        windowSize: UInt32 = AddressScanner.defaultWindowSize,
        extent: ScanExtent = .emptyWindow
    ) async throws -> AddressScanner.AccountScan {
        let rpc = self.rpc
        let scan = try await AddressScanner.scanAccount(
            account,
            windowSize: windowSize,
            lastKnownReceiveIndex: (receiveCount > 0 ? receiveCount - 1 : nil),
            lastKnownChangeIndex: (changeCount > 0 ? changeCount - 1 : nil),
            extent: extent,
            fetchUsedAddresses: { addresses in
                let entries = try await rpc.utxos(addresses: addresses)
                return Set(entries.compactMap(\.address))
            }
        )
        try applyScanResult(scan, windowSize: windowSize)
        return scan
    }
}
