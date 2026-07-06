import Foundation
import KaspaAddress
import KaspaBip32
import KaspaCore
import KaspaCrypto
import KaspaKeys
import KaspaRPC
import KaspaScript
import KaspaTransaction

/// Pure UTXO-set state for a set of tracked addresses. Applied deltas come
/// from `getUtxosByAddresses` snapshots and `UtxosChanged` notifications.
public struct UtxoSet: Sendable {
    private(set) var entries: [TransactionOutpoint: WalletUtxo] = [:]

    /// Creates an empty UTXO set.
    public init() {}

    /// Total spendable amount across all tracked UTXOs, in sompi.
    public var balance: Sompi {
        entries.values.reduce(0) { $0 + $1.amount }
    }

    /// All tracked UTXOs, in no particular order.
    public var utxos: [WalletUtxo] { Array(entries.values) }

    /// Replaces the whole set from a snapshot.
    public mutating func replace(with utxos: [WalletUtxo]) {
        entries = Dictionary(uniqueKeysWithValues: utxos.map { ($0.outpoint, $0) })
    }

    /// Applies a `UtxosChanged` delta.
    public mutating func apply(added: [WalletUtxo], removed: [TransactionOutpoint]) {
        for outpoint in removed {
            entries.removeValue(forKey: outpoint)
        }
        for utxo in added {
            entries[utxo.outpoint] = utxo
        }
    }
}

extension WalletUtxo {
    /// Bridges an RPC entry into a wallet UTXO.
    public init(rpc: RpcUtxosByAddressesEntry) throws {
        let outpoint = TransactionOutpoint(
            transactionId: try Hash32(hexString: rpc.outpoint.transactionId),
            index: rpc.outpoint.index
        )
        let address = try rpc.address.map { try Address(string: $0) }
        self.init(outpoint: outpoint, entry: try rpc.utxoEntry.utxoEntry(), address: address)
    }
}

/// An HD account: derivation + key material access + address tracking.
public struct WalletAccount: Sendable {
    /// Network this account derives addresses for.
    public let network: NetworkType
    /// Public-key derivation used to derive receive/change addresses.
    public let derivation: WalletDerivation
    private let privateDerivation: PrivateKeyDerivation?

    /// Number of consecutive unused addresses before scanning stops.
    public static let defaultGapLimit: UInt32 = 20

    /// Full account (can sign).
    public init(
        masterKey: ExtendedPrivateKey,
        network: NetworkType,
        accountIndex: UInt32 = 0
    ) throws {
        self.network = network
        derivation = try WalletDerivation(masterKey: masterKey, accountIndex: accountIndex)
        privateDerivation = try PrivateKeyDerivation(masterKey: masterKey, accountIndex: accountIndex)
    }

    /// Watch-only account from an account-level `kpub`.
    public init(accountPublicKey: String, network: NetworkType) throws {
        self.network = network
        derivation = try WalletDerivation(accountPublicKeyString: accountPublicKey)
        privateDerivation = nil
    }

    /// True when the account has no private key material and cannot sign.
    public var isWatchOnly: Bool { privateDerivation == nil }

    /// Derives a single address on the given chain.
    ///
    /// - Parameters:
    ///   - type: The derivation chain (`.receive` or `.change`).
    ///   - index: The address index within the chain.
    /// - Returns: The derived ``Address`` for this account's network.
    public func address(_ type: AddressType, index: UInt32) throws -> Address {
        try derivation.address(type, index: index, prefix: AddressPrefix(networkType: network))
    }

    /// Derives a contiguous range of addresses on the given chain.
    ///
    /// - Parameters:
    ///   - type: The derivation chain (`.receive` or `.change`).
    ///   - range: The half-open range of address indices to derive.
    /// - Returns: The derived addresses, in index order.
    public func addresses(_ type: AddressType, range: Range<UInt32>) throws -> [Address] {
        try derivation.addresses(type, range: range, prefix: AddressPrefix(networkType: network))
    }

    /// Private keys for the given derivation slots (throws for watch-only).
    public func privateKeys(
        receiveIndices: Range<UInt32>,
        changeIndices: Range<UInt32>
    ) throws -> [Secp256k1PrivateKey] {
        guard let privateDerivation else {
            throw KaspaError.malformed("watch-only account cannot provide private keys")
        }
        var keys: [Secp256k1PrivateKey] = []
        for index in receiveIndices {
            keys.append(try privateDerivation.receiveKey(index: index))
        }
        for index in changeIndices {
            keys.append(try privateDerivation.changeKey(index: index))
        }
        return keys
    }
}

/// High-level wallet: account + node connection + UTXO tracking + sending.
public actor KaspaWallet {
    /// The HD account this wallet manages.
    public let account: WalletAccount
    /// The node RPC client used for UTXO sync, fee estimation, and submission.
    public let rpc: KaspaRpcClient
    /// Persists discovered address indexes across launches (optional).
    public let metadataStore: (any AccountMetadataStore)?

    /// Highest derived receive/change indices currently tracked.
    public private(set) var receiveCount: UInt32
    public private(set) var changeCount: UInt32
    /// Highest indexes observed holding funds (from address discovery).
    public private(set) var lastUsedReceiveIndex: UInt32?
    public private(set) var lastUsedChangeIndex: UInt32?
    private var utxoSet = UtxoSet()

    /// Creates a wallet over an existing account and RPC client.
    ///
    /// - Parameters:
    ///   - account: The HD account to manage.
    ///   - rpc: The node RPC client.
    ///   - receiveCount: Initial number of receive addresses to track.
    ///   - changeCount: Initial number of change addresses to track.
    ///   - metadataStore: Optional store for persisting discovered address indexes.
    public init(
        account: WalletAccount,
        rpc: KaspaRpcClient,
        receiveCount: UInt32 = WalletAccount.defaultGapLimit,
        changeCount: UInt32 = WalletAccount.defaultGapLimit,
        metadataStore: (any AccountMetadataStore)? = nil
    ) {
        self.account = account
        self.rpc = rpc
        self.receiveCount = receiveCount
        self.changeCount = changeCount
        self.metadataStore = metadataStore
    }

    /// Creates a wallet from a mnemonic phrase.
    public static func from(
        mnemonic: Mnemonic,
        passphrase: String = "",
        network: NetworkType,
        rpc: KaspaRpcClient,
        accountIndex: UInt32 = 0,
        metadataStore: (any AccountMetadataStore)? = nil
    ) throws -> KaspaWallet {
        let master = try ExtendedPrivateKey(seed: mnemonic.seed(passphrase: passphrase))
        let account = try WalletAccount(masterKey: master, network: network, accountIndex: accountIndex)
        return KaspaWallet(account: account, rpc: rpc, metadataStore: metadataStore)
    }

    // MARK: Metadata persistence

    /// Applies persisted address indexes, if present. Call before the first
    /// `refreshUtxos()`; without stored metadata (or a store) the counts
    /// keep their initial values and a `scanAddresses()` is advisable.
    /// - Returns: true when stored metadata was found and applied.
    @discardableResult
    public func restoreTrackedCounts() throws -> Bool {
        guard let metadata = try metadataStore?.loadMetadata(accountId: account.accountId) else {
            return false
        }
        setTrackedCounts(receive: metadata.receiveCount, change: metadata.changeCount)
        lastUsedReceiveIndex = metadata.lastUsedReceiveIndex
        lastUsedChangeIndex = metadata.lastUsedChangeIndex
        return true
    }

    /// Records a scan result and persists it when a store is configured.
    func applyScanResult(_ scan: AddressScanner.AccountScan, windowSize: UInt32) throws {
        let counts = scan.trackedCounts(windowSize: windowSize)
        setTrackedCounts(receive: counts.receive, change: counts.change)
        lastUsedReceiveIndex = scan.lastUsedReceiveIndex
        lastUsedChangeIndex = scan.lastUsedChangeIndex
        try metadataStore?.saveMetadata(
            AccountMetadata(
                accountId: account.accountId,
                receiveCount: receiveCount,
                changeCount: changeCount,
                lastUsedReceiveIndex: scan.lastUsedReceiveIndex,
                lastUsedChangeIndex: scan.lastUsedChangeIndex
            )
        )
    }

    // MARK: Addresses

    /// All currently tracked addresses (receive chain then change chain).
    public func trackedAddresses() throws -> [Address] {
        try account.addresses(.receive, range: 0..<receiveCount)
            + account.addresses(.change, range: 0..<changeCount)
    }

    /// A receive address for handing out to a payer.
    ///
    /// - Parameter index: The receive index; defaults to 0.
    /// - Returns: The derived receive ``Address``.
    public func receiveAddress(index: UInt32? = nil) throws -> Address {
        try account.address(.receive, index: index ?? 0)
    }

    /// Applied by address discovery (``scanAddresses(windowSize:extent:)``).
    func setTrackedCounts(receive: UInt32, change: UInt32) {
        receiveCount = max(receive, 1)
        changeCount = max(change, 1)
    }

    // MARK: UTXO sync

    /// Total spendable balance, in sompi, from the last-synced UTXO set.
    public var balance: Sompi { utxoSet.balance }
    /// The current tracked UTXO set.
    public var utxos: [WalletUtxo] { utxoSet.utxos }

    /// Fetches the current UTXO snapshot for all tracked addresses.
    public func refreshUtxos() async throws {
        let addresses = try trackedAddresses().map(\.address)
        let entries = try await rpc.utxos(addresses: addresses)
        utxoSet.replace(with: try entries.map(WalletUtxo.init(rpc:)))
    }

    /// Subscribes to `UtxosChanged` for tracked addresses and applies deltas
    /// as they stream in. Returns when the notification stream ends.
    public func streamUtxoChanges() async throws {
        let addresses = try trackedAddresses().map(\.address)
        let stream = await rpc.notifications()
        try await rpc.subscribe(.utxosChanged(addresses: addresses))
        for await notification in stream {
            guard case .utxosChanged(let added, let removed) = notification else { continue }
            let addedUtxos = added.compactMap { try? WalletUtxo(rpc: $0) }
            let removedOutpoints = removed.compactMap { entry -> TransactionOutpoint? in
                guard let id = try? Hash32(hexString: entry.outpoint.transactionId) else { return nil }
                return TransactionOutpoint(transactionId: id, index: entry.outpoint.index)
            }
            utxoSet.apply(added: addedUtxos, removed: removedOutpoints)
        }
    }

    // MARK: Sending

    /// Builds, signs and submits a payment. Returns the transaction id.
    public func send(to address: Address, amount: Sompi) async throws -> String {
        let estimate = try await rpc.feeEstimate()
        let changeAddress = try account.address(.change, index: 0)

        let builder = TransactionBuilder(feeRate: estimate.lowestFeerate)
        var built = try builder.build(
            payments: [.init(address: address, amount: amount)],
            available: utxoSet.utxos,
            changeAddress: changeAddress
        )

        let keys = try account.privateKeys(
            receiveIndices: 0..<receiveCount,
            changeIndices: 0..<changeCount
        )
        try TransactionSigner.sign(&built.transaction, utxos: built.utxos, privateKeys: keys)
        return try await rpc.submit(transaction: built.transaction)
    }
}
