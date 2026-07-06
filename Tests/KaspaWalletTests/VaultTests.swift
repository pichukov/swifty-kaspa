import Foundation
import KaspaCore
import KaspaCrypto
import KaspaAddress
import KaspaScript
import KaspaScriptEngine
import KaspaTransaction
import Testing
@testable import KaspaWallet

struct VaultTests {

    static func vaultUtxos(rule: VaultRule, ownerKey: Data, amounts: [Sompi]) throws -> [WalletUtxo] {
        let spk = try VaultScripts.scriptPublicKey(rule: rule, ownerKey: ownerKey)
        return amounts.enumerated().map { index, amount in
            WalletUtxo(
                outpoint: TransactionOutpoint(transactionId: .zero, index: UInt32(index)),
                entry: UtxoEntry(amount: amount, scriptPublicKey: spk)
            )
        }
    }

    static func p2pkAddress(_ key: Secp256k1PrivateKey) throws -> Address {
        try Address(
            prefix: .mainnet, version: .pubKey, payload: Data(key.publicKey.xOnlyBytes)
        )
    }

    static func verify(_ withdrawal: VaultTransactionBuilder.Withdrawal) throws {
        for index in withdrawal.transaction.inputs.indices {
            let engine = try ScriptEngine(
                tx: withdrawal.transaction, inputIndex: index, utxos: withdrawal.utxos
            )
            try engine.execute()
        }
    }

    // MARK: - Address derivation

    @Test func vaultAddressIsP2shAndDeterministic() throws {
        let key = Secp256k1PrivateKey.random()
        let rule = VaultRule.timeLock(unlockAt: 1_800_000_000_000)
        let a = try VaultScripts.address(rule: rule, ownerKey: Data(key.publicKey.xOnlyBytes), prefix: .mainnet)
        let b = try VaultScripts.address(rule: rule, ownerKey: Data(key.publicKey.xOnlyBytes), prefix: .mainnet)
        #expect(a == b)
        #expect(a.version == .scriptHash)
        // Different parameters → different address.
        let c = try VaultScripts.address(
            rule: .timeLock(unlockAt: 1_800_000_000_001),
            ownerKey: Data(key.publicKey.xOnlyBytes),
            prefix: .mainnet
        )
        #expect(a != c)
    }

    // MARK: - Time lock

    @Test func timeLockWithdrawalCarriesUnlockTimeAndVerifies() throws {
        let key = Secp256k1PrivateKey.random()
        let unlock: UInt64 = 1_800_000_000_000 // unix ms, above the DAA threshold
        let rule = VaultRule.timeLock(unlockAt: unlock)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [50_000_000, 80_000_000])

        var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: try Self.p2pkAddress(key), amount: nil
        )
        #expect(withdrawal.transaction.lockTime == unlock)
        try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
        try Self.verify(withdrawal)
    }

    @Test func timeLockRejectsSpendBeforeUnlockOnChainRules() throws {
        let key = Secp256k1PrivateKey.random()
        let unlock: UInt64 = 1_800_000_000_000
        let rule = VaultRule.timeLock(unlockAt: unlock)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [50_000_000])

        var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: try Self.p2pkAddress(key), amount: nil
        )
        // Simulate a hostile wallet dropping the lock time to spend early.
        withdrawal.transaction.lockTime = unlock - 1
        try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
        #expect(throws: (any Error).self) { try Self.verify(withdrawal) }
    }

    // MARK: - Whitelist

    @Test func whitelistWithdrawalWithChangeVerifies() throws {
        let key = Secp256k1PrivateKey.random()
        let allowed = try Self.p2pkAddress(Secp256k1PrivateKey.random())
        let other = try Self.p2pkAddress(Secp256k1PrivateKey.random())
        let rule = VaultRule.whitelist(destinations: [allowed, other])
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000, 40_000_000])

        var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: allowed, amount: 30_000_000
        )
        #expect(withdrawal.transaction.outputs.count == 2)
        // Change returns to the vault itself.
        let vaultSpk = try VaultScripts.scriptPublicKey(rule: rule, ownerKey: ownerKey)
        #expect(withdrawal.transaction.outputs[1].scriptPublicKey == vaultSpk)
        try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
        try Self.verify(withdrawal)
    }

    @Test func whitelistBuilderRejectsUnknownDestination() throws {
        let key = Secp256k1PrivateKey.random()
        let allowed = try Self.p2pkAddress(Secp256k1PrivateKey.random())
        let stranger = try Self.p2pkAddress(Secp256k1PrivateKey.random())
        let rule = VaultRule.whitelist(destinations: [allowed])
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000])

        #expect(throws: (any Error).self) {
            _ = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
                rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
                destination: stranger, amount: 30_000_000
            )
        }
    }

    @Test func whitelistOnChainRulesRejectCraftedEscape() throws {
        let key = Secp256k1PrivateKey.random()
        let allowed = try Self.p2pkAddress(Secp256k1PrivateKey.random())
        let stranger = try Self.p2pkAddress(Secp256k1PrivateKey.random())
        let rule = VaultRule.whitelist(destinations: [allowed])
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000])

        // Build a valid withdrawal, then divert output 0 — even correctly
        // signed, the script itself must reject it.
        var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: allowed, amount: 30_000_000
        )
        withdrawal.transaction.outputs[0] = TransactionOutput(
            value: withdrawal.transaction.outputs[0].value,
            scriptPublicKey: try StandardScripts.payToAddress(stranger)
        )
        try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
        #expect(throws: (any Error).self) { try Self.verify(withdrawal) }

        // Diverting the change output must fail too.
        var diverted = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: allowed, amount: 30_000_000
        )
        diverted.transaction.outputs[1] = TransactionOutput(
            value: diverted.transaction.outputs[1].value,
            scriptPublicKey: try StandardScripts.payToAddress(stranger)
        )
        try VaultTransactionBuilder.sign(&diverted, rule: rule, ownerKey: key)
        #expect(throws: (any Error).self) { try Self.verify(diverted) }
    }

    @Test func whitelistSupportsUpToElevenEntries() throws {
        let key = Secp256k1PrivateKey.random()
        let destinations = try (0..<11).map { _ in try Self.p2pkAddress(Secp256k1PrivateKey.random()) }
        let rule = VaultRule.whitelist(destinations: destinations)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let redeem = try VaultScripts.redeemScript(rule: rule, ownerKey: ownerKey)
        #expect(redeem.count <= 520)

        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000])
        for destination in [destinations[0], destinations[5], destinations[10]] {
            var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
                rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
                destination: destination, amount: 30_000_000
            )
            try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
            try Self.verify(withdrawal)
        }
        #expect(throws: (any Error).self) {
            _ = try VaultScripts.redeemScript(
                rule: .whitelist(destinations: destinations + [destinations[0]] + [try Self.p2pkAddress(Secp256k1PrivateKey.random())]),
                ownerKey: ownerKey
            )
        }
    }

    // MARK: - Withdraw limit

    @Test func withdrawLimitAllowsSpendWithinCap() throws {
        let key = Secp256k1PrivateKey.random()
        let cap: Sompi = 25_000_000
        let rule = VaultRule.withdrawLimit(maxPerWithdrawal: cap)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000])

        var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: try Self.p2pkAddress(key), amount: cap
        )
        try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
        try Self.verify(withdrawal)
    }

    @Test func withdrawLimitBuilderRejectsOverCap() throws {
        let key = Secp256k1PrivateKey.random()
        let rule = VaultRule.withdrawLimit(maxPerWithdrawal: 25_000_000)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000])

        #expect(throws: (any Error).self) {
            _ = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
                rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
                destination: try Self.p2pkAddress(key), amount: 25_000_001
            )
        }
    }

    @Test func withdrawLimitOnChainRulesRejectCraftedOverCap() throws {
        let key = Secp256k1PrivateKey.random()
        let cap: Sompi = 25_000_000
        let rule = VaultRule.withdrawLimit(maxPerWithdrawal: cap)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let utxos = try Self.vaultUtxos(rule: rule, ownerKey: ownerKey, amounts: [100_000_000])

        var withdrawal = try VaultTransactionBuilder(feeRate: 1).buildWithdrawal(
            rule: rule, ownerKey: ownerKey, vaultUtxos: utxos,
            destination: try Self.p2pkAddress(key), amount: cap
        )
        // Crafted bypass: inflate output 0 beyond the cap (funded by change).
        let stolen = withdrawal.transaction.outputs[1].value - 1_000_000
        withdrawal.transaction.outputs[0] = TransactionOutput(
            value: withdrawal.transaction.outputs[0].value + stolen,
            scriptPublicKey: withdrawal.transaction.outputs[0].scriptPublicKey
        )
        withdrawal.transaction.outputs[1] = TransactionOutput(
            value: 1_000_000,
            scriptPublicKey: withdrawal.transaction.outputs[1].scriptPublicKey
        )
        try VaultTransactionBuilder.sign(&withdrawal, rule: rule, ownerKey: key)
        #expect(throws: (any Error).self) { try Self.verify(withdrawal) }
    }
}
