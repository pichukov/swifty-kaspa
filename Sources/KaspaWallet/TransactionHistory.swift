import Foundation
import KaspaCore
import KaspaRPC

/// A historical transaction interpreted from the wallet's point of view.
public struct WalletTransactionSummary: Sendable, Identifiable {
    /// The wallet-relative flow of funds for a transaction.
    public enum Direction: String, Sendable {
        /// Funds arrived; the wallet spent nothing.
        case incoming
        /// The wallet spent funds to an external destination.
        case outgoing
        /// Every input and output belongs to the wallet (consolidation,
        /// KRC-20 reveals, self-transfers) — only the fee left.
        case internalTransfer
    }

    /// The transaction id (hex).
    public let transactionId: String
    /// Epoch milliseconds of the containing block, if known.
    public let blockTime: UInt64?
    /// Accepted into the virtual selected chain (final for UI purposes).
    public let isAccepted: Bool
    /// Wallet-relative direction of the transaction.
    public let direction: Direction
    /// Wallet balance delta in sompi (positive = received).
    public let netAmount: Int64
    /// Sompi received by wallet addresses.
    public let received: Sompi
    /// Sompi spent from wallet addresses.
    public let spent: Sompi
    /// Total transaction fee (all inputs − all outputs); nil when the
    /// server did not resolve every input's amount.
    public let fee: Sompi?
    /// External addresses involved: destinations for outgoing, sources for
    /// incoming; empty for internal transfers.
    public let counterpartyAddresses: [String]

    public var id: String { transactionId }
}

/// Maps explorer-API transactions to wallet-relative summaries.
public enum TransactionHistoryMapper {
    /// Interprets one explorer transaction from the wallet's point of view.
    ///
    /// - Parameters:
    ///   - tx: The explorer REST transaction to interpret.
    ///   - walletAddresses: full address strings owned by the
    ///     wallet. Inputs need `resolve_previous_outpoints=light` (or better)
    ///     for spent amounts and fees to resolve.
    /// - Returns: A wallet-relative ``WalletTransactionSummary``.
    public static func summary(
        of tx: RestTransaction,
        walletAddresses: Set<String>
    ) -> WalletTransactionSummary {
        let inputs = tx.inputs ?? []
        let outputs = tx.outputs ?? []

        let received = outputs
            .filter { $0.scriptPublicKeyAddress.map(walletAddresses.contains) ?? false }
            .reduce(Sompi(0)) { $0 + $1.amount }
        let spent = inputs
            .filter { $0.previousOutpointAddress.map(walletAddresses.contains) ?? false }
            .reduce(Sompi(0)) { $0 + ($1.previousOutpointAmount ?? 0) }

        let inputTotal = inputs.reduce(Sompi(0)) { total, input in
            total + (input.previousOutpointAmount ?? 0)
        }
        let outputTotal = outputs.reduce(Sompi(0)) { $0 + $1.amount }
        let allInputsResolved = inputs.isEmpty == false
            && inputs.allSatisfy { $0.previousOutpointAmount != nil }
        let fee = allInputsResolved && inputTotal >= outputTotal ? inputTotal - outputTotal : nil

        let direction: WalletTransactionSummary.Direction
        let counterparties: [String]
        if spent == 0 {
            direction = .incoming
            counterparties = inputs
                .compactMap(\.previousOutpointAddress)
                .filter { walletAddresses.contains($0) == false }
        } else if received == outputTotal && spent == inputTotal {
            direction = .internalTransfer
            counterparties = []
        } else {
            direction = .outgoing
            counterparties = outputs
                .compactMap(\.scriptPublicKeyAddress)
                .filter { walletAddresses.contains($0) == false }
        }

        return WalletTransactionSummary(
            transactionId: tx.transactionId,
            blockTime: tx.blockTime,
            isAccepted: tx.isAccepted ?? false,
            direction: direction,
            netAmount: Int64(bitPattern: received &- spent),
            received: received,
            spent: spent,
            fee: fee,
            counterpartyAddresses: Array(Set(counterparties)).sorted()
        )
    }

    /// Merges per-address history pages: dedupes by transaction id and
    /// sorts newest first.
    public static func merge(
        _ pages: [[RestTransaction]],
        walletAddresses: Set<String>
    ) -> [WalletTransactionSummary] {
        var seen: Set<String> = []
        var summaries: [WalletTransactionSummary] = []
        for tx in pages.joined() where seen.insert(tx.transactionId).inserted {
            summaries.append(summary(of: tx, walletAddresses: walletAddresses))
        }
        return summaries.sorted { ($0.blockTime ?? 0) > ($1.blockTime ?? 0) }
    }
}

extension KaspaWallet {
    /// Recent transaction history across all tracked addresses, newest
    /// first, via the explorer REST API (the node itself keeps no
    /// per-address history).
    ///
    /// Fetches one page per tracked address (`limitPerAddress` each, so the
    /// result is complete only up to the per-address page size — use
    /// ``KaspaRestClient/transactions(address:limit:before:after:resolvePreviousOutpoints:)``
    /// directly with its cursors for deep paging). This issues one request
    /// per tracked address against a rate-limited public service; call
    /// ``scanAddresses(windowSize:extent:)`` first so the tracked range is
    /// tight.
    public func transactionHistory(
        using rest: KaspaRestClient = KaspaRestClient(),
        limitPerAddress: Int = 50,
        before: UInt64? = nil
    ) async throws -> [WalletTransactionSummary] {
        let addresses = try trackedAddresses().map(\.address)
        var pages: [[RestTransaction]] = []
        for address in addresses {
            let page = try await rest.transactions(
                address: address, limit: limitPerAddress, before: before
            )
            pages.append(page.transactions)
        }
        return TransactionHistoryMapper.merge(pages, walletAddresses: Set(addresses))
    }
}
