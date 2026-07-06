import Foundation
import KaspaBip32
import KaspaCore
import KaspaHashing

/// Non-secret per-account wallet state that cannot be rederived from the
/// seed — the discovered address indexes (rusty-kaspa `AccountMetadata` /
/// `AddressDerivationMeta`). Persisting it means a wallet reopens with its
/// known address ranges instead of rescanning the chain from zero.
public struct AccountMetadata: Codable, Sendable, Equatable {
    /// Stable identifier — see ``WalletAccount/accountId``.
    public let accountId: String
    /// Tracked-address counts (last used + lookahead window).
    public var receiveCount: UInt32
    public var changeCount: UInt32
    /// Highest indexes observed holding funds, if any.
    public var lastUsedReceiveIndex: UInt32?
    public var lastUsedChangeIndex: UInt32?

    /// Creates account metadata from discovered address indexes.
    public init(
        accountId: String,
        receiveCount: UInt32,
        changeCount: UInt32,
        lastUsedReceiveIndex: UInt32? = nil,
        lastUsedChangeIndex: UInt32? = nil
    ) {
        self.accountId = accountId
        self.receiveCount = receiveCount
        self.changeCount = changeCount
        self.lastUsedReceiveIndex = lastUsedReceiveIndex
        self.lastUsedChangeIndex = lastUsedChangeIndex
    }
}

/// Storage backend for ``AccountMetadata``. The data is not secret (it is
/// derivable by rescanning the public chain), so plain files suffice —
/// supply a custom implementation to use app-specific storage instead.
public protocol AccountMetadataStore: Sendable {
    /// Loads persisted metadata for an account, or nil if none is stored.
    func loadMetadata(accountId: String) throws -> AccountMetadata?
    /// Persists metadata for an account, overwriting any prior value.
    func saveMetadata(_ metadata: AccountMetadata) throws
}

/// JSON-file-backed store, one file per account.
public struct FileAccountMetadataStore: AccountMetadataStore {
    /// Directory holding one JSON file per account.
    public let directory: URL

    /// Defaults to `Application Support/SwiftyKaspa`.
    public init(directory: URL? = nil) throws {
        if let directory {
            self.directory = directory
        } else {
            let support = try FileManager.default.url(
                for: .applicationSupportDirectory, in: .userDomainMask,
                appropriateFor: nil, create: true
            )
            self.directory = support.appendingPathComponent("SwiftyKaspa", isDirectory: true)
        }
    }

    private func fileURL(accountId: String) -> URL {
        directory.appendingPathComponent("account-\(accountId).json")
    }

    public func loadMetadata(accountId: String) throws -> AccountMetadata? {
        let url = fileURL(accountId: accountId)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try JSONDecoder().decode(AccountMetadata.self, from: Data(contentsOf: url))
    }

    public func saveMetadata(_ metadata: AccountMetadata) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try encoder.encode(metadata).write(to: fileURL(accountId: metadata.accountId), options: .atomic)
    }
}

extension WalletAccount {
    /// Stable, non-reversible account identifier: BLAKE2b-128 of the
    /// account `kpub` and network. Same mnemonic/account/network → same id;
    /// safe to use as a filename.
    public var accountId: String {
        let kpub = derivation.accountPublicKey.serialized(.kpub)
        return Blake2b.hash(Array("\(kpub)/\(network.rawValue)".utf8), digestLength: 16).hexString
    }
}
