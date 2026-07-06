import Foundation
import KaspaBip32
import KaspaCore
import KaspaRPC
import Testing
@testable import KaspaWallet

struct AccountMetadataTests {
    static func account(network: NetworkType = .mainnet) throws -> WalletAccount {
        let master = try ExtendedPrivateKey(seed: Data(repeating: 0x42, count: 64))
        return try WalletAccount(masterKey: master, network: network, accountIndex: 0)
    }

    static func temporaryStore() throws -> FileAccountMetadataStore {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("swifty-kaspa-tests-\(UUID().uuidString)", isDirectory: true)
        return try FileAccountMetadataStore(directory: directory)
    }

    @Test func accountIdIsStableAndNetworkScoped() throws {
        let first = try Self.account()
        let second = try Self.account()
        #expect(first.accountId == second.accountId)
        #expect(first.accountId.count == 32) // BLAKE2b-128 hex

        // Same seed on another network must not collide.
        let testnet = try Self.account(network: .testnet)
        #expect(testnet.accountId != first.accountId)

        // Watch-only account from the same kpub shares the id.
        let kpub = first.derivation.accountPublicKey.serialized(.kpub)
        let watchOnly = try WalletAccount(accountPublicKey: kpub, network: .mainnet)
        #expect(watchOnly.accountId == first.accountId)
    }

    @Test func fileStoreRoundTrip() throws {
        let store = try Self.temporaryStore()
        let accountId = try Self.account().accountId
        #expect(try store.loadMetadata(accountId: accountId) == nil)

        let metadata = AccountMetadata(
            accountId: accountId,
            receiveCount: 14,
            changeCount: 11,
            lastUsedReceiveIndex: 5,
            lastUsedChangeIndex: 2
        )
        try store.saveMetadata(metadata)
        #expect(try store.loadMetadata(accountId: accountId) == metadata)

        // Overwrites are last-write-wins.
        var updated = metadata
        updated.receiveCount = 30
        updated.lastUsedReceiveIndex = 21
        try store.saveMetadata(updated)
        #expect(try store.loadMetadata(accountId: accountId) == updated)

        // Other accounts are unaffected.
        #expect(try store.loadMetadata(accountId: "other") == nil)
    }

    @Test func walletRestoresAndPersistsCounts() async throws {
        let store = try Self.temporaryStore()
        let account = try Self.account()
        let rpc = KaspaRpcClient(url: URL(string: "wss://unused.invalid")!)

        // No stored metadata → restore is a no-op.
        let fresh = KaspaWallet(account: account, rpc: rpc, metadataStore: store)
        #expect(try await fresh.restoreTrackedCounts() == false)
        #expect(await fresh.receiveCount == WalletAccount.defaultGapLimit)

        // A scan result is applied and persisted…
        let scan = AddressScanner.AccountScan(lastUsedReceiveIndex: 12, lastUsedChangeIndex: nil)
        try await fresh.applyScanResult(scan, windowSize: 8)
        #expect(await fresh.receiveCount == 13 + 8)
        #expect(await fresh.changeCount == 8)
        #expect(await fresh.lastUsedReceiveIndex == 12)

        // …and a new wallet instance restores it.
        let reopened = KaspaWallet(account: account, rpc: rpc, metadataStore: store)
        #expect(try await reopened.restoreTrackedCounts() == true)
        #expect(await reopened.receiveCount == 13 + 8)
        #expect(await reopened.changeCount == 8)
        #expect(await reopened.lastUsedReceiveIndex == 12)
        #expect(await reopened.lastUsedChangeIndex == nil)
    }
}
