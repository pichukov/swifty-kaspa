import Foundation
import KaspaAddress
import KaspaBip32
import KaspaCore
import Testing
@testable import KaspaWallet

struct AddressScannerTests {
    /// Deterministic account from a fixed seed.
    static func account() throws -> WalletAccount {
        let master = try ExtendedPrivateKey(seed: Data(repeating: 0x42, count: 64))
        return try WalletAccount(masterKey: master, network: .mainnet, accountIndex: 0)
    }

    /// Lookup treating exactly `usedIndexes` of the receive chain as funded.
    static func lookup(
        account: WalletAccount,
        usedIndexes: Set<UInt32>
    ) throws -> (@Sendable ([String]) async throws -> Set<String>) {
        let used = Set(try usedIndexes.map { try account.address(.receive, index: $0).address })
        return { addresses in used.intersection(addresses) }
    }

    @Test func freshChainFindsNothing() async throws {
        let account = try Self.account()
        let last = try await AddressScanner.scanChain(
            deriveAddresses: { try account.addresses(.receive, range: $0) },
            fetchUsedAddresses: try Self.lookup(account: account, usedIndexes: [])
        )
        #expect(last == nil)
    }

    @Test func findsUsageBeyondTheFirstWindow() async throws {
        // Index 13 is past the first 8-address window; a gap of ≤ window
        // between 2 and 13 must not stop the scan.
        let account = try Self.account()
        let last = try await AddressScanner.scanChain(
            windowSize: 8,
            deriveAddresses: { try account.addresses(.receive, range: $0) },
            fetchUsedAddresses: try Self.lookup(account: account, usedIndexes: [0, 2, 13])
        )
        #expect(last == 13)
    }

    @Test func stopsAfterFullEmptyWindow() async throws {
        // Index 40 sits far beyond a full unused window past index 5,
        // so an .emptyWindow scan must NOT discover it…
        let account = try Self.account()
        let last = try await AddressScanner.scanChain(
            windowSize: 8,
            deriveAddresses: { try account.addresses(.receive, range: $0) },
            fetchUsedAddresses: try Self.lookup(account: account, usedIndexes: [5, 40])
        )
        #expect(last == 5)
    }

    @Test func depthExtentSweepsPastGaps() async throws {
        // …but a fixed-depth sweep does (rusty wallet-import behavior).
        let account = try Self.account()
        let last = try await AddressScanner.scanChain(
            windowSize: 8,
            extent: .depth(100),
            deriveAddresses: { try account.addresses(.receive, range: $0) },
            fetchUsedAddresses: try Self.lookup(account: account, usedIndexes: [5, 40])
        )
        #expect(last == 40)
    }

    @Test func lastKnownIndexWidensTheFirstBatch() async throws {
        // Known index 30 → the first batch rescans 0..<31, so usage at 25
        // is found even though it is beyond window-many addresses.
        let account = try Self.account()
        let last = try await AddressScanner.scanChain(
            windowSize: 8,
            lastKnownIndex: 30,
            deriveAddresses: { try account.addresses(.receive, range: $0) },
            fetchUsedAddresses: try Self.lookup(account: account, usedIndexes: [25])
        )
        #expect(last == 25)
    }

    @Test func accountScanCoversBothChains() async throws {
        let account = try Self.account()
        let usedReceive = try account.address(.receive, index: 3).address
        let usedChange = try account.address(.change, index: 9).address
        let used: Set<String> = [usedReceive, usedChange]

        let scan = try await AddressScanner.scanAccount(account) { addresses in
            used.intersection(addresses)
        }
        #expect(scan.lastUsedReceiveIndex == 3)
        #expect(scan.lastUsedChangeIndex == 9)

        let counts = scan.trackedCounts(windowSize: 8)
        #expect(counts.receive == 4 + 8)
        #expect(counts.change == 10 + 8)
    }
}
