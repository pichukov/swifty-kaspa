import Foundation
import KaspaAddress
import KaspaBip32
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaWallet

private func makeUtxo(_ amount: Sompi, index: UInt32, key: Secp256k1PrivateKey) throws -> WalletUtxo {
    let spk = try StandardScripts.payToPubKey(xOnlyKey: Data(key.publicKey.xOnlyBytes))
    return WalletUtxo(
        outpoint: TransactionOutpoint(transactionId: .zero, index: index),
        entry: UtxoEntry(amount: amount, scriptPublicKey: spk)
    )
}

struct CoinSelectionTests {
    @Test func selectsLargestFirst() throws {
        let key = Secp256k1PrivateKey.random()
        let utxos = try [
            makeUtxo(100, index: 0, key: key),
            makeUtxo(500, index: 1, key: key),
            makeUtxo(300, index: 2, key: key),
        ]
        let selected = CoinSelection.largestFirst(from: utxos, target: 600)
        #expect(selected?.map(\.amount) == [500, 300])
    }

    @Test func failsOnInsufficientFunds() throws {
        let key = Secp256k1PrivateKey.random()
        let utxos = try [makeUtxo(100, index: 0, key: key)]
        #expect(CoinSelection.largestFirst(from: utxos, target: 101) == nil)
    }
}

struct UtxoSetTests {
    @Test func balanceAndDeltas() throws {
        let key = Secp256k1PrivateKey.random()
        var set = UtxoSet()
        let first = try makeUtxo(100, index: 0, key: key)
        let second = try makeUtxo(200, index: 1, key: key)
        set.replace(with: [first, second])
        #expect(set.balance == 300)

        let third = try makeUtxo(50, index: 2, key: key)
        set.apply(added: [third], removed: [first.outpoint])
        #expect(set.balance == 250)
        #expect(set.utxos.count == 2)
    }
}

struct TransactionBuilderTests {
    let key = Secp256k1PrivateKey.random()
    let destination = try! Address(string: "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf")
    let change = try! Address(string: "kaspa:qrqrnyzdwh9ec2q05guzy3vv33f86nvdyw52qwlmk0mewzx3dgdss3pmcd692")

    @Test func buildsBalancedTransaction() throws {
        // 1 KAS in a UTXO, send 0.5 KAS.
        let utxos = try [makeUtxo(100_000_000, index: 0, key: key)]
        let builder = TransactionBuilder(feeRate: 1.0)
        let built = try builder.build(
            payments: [.init(address: destination, amount: 50_000_000)],
            available: utxos,
            changeAddress: change
        )

        // Inputs == outputs + fee.
        let outputTotal = built.transaction.outputs.reduce(Sompi(0)) { $0 + $1.value }
        #expect(outputTotal + built.fee == 100_000_000)
        #expect(built.transaction.outputs.count == 2) // payment + change
        #expect(built.changeAmount > 0)

        // Fee covers the max(compute, storage) mass at rate 1.
        let calculator = MassCalculator.mainnet
        let feeMass = max(
            calculator.computeMass(built.transaction),
            calculator.storageMass(built.transaction, utxos: built.utxos)!
        )
        #expect(built.fee >= feeMass)
        #expect(built.mass == feeMass)

        // The committed mass field must be the storage mass exactly
        // (consensus check_mass_commitment).
        #expect(built.transaction.mass == calculator.storageMass(built.transaction, utxos: built.utxos)!)
    }

    /// Real-world regression: sending 0.3 KAS from a 2 KAS UTXO at the
    /// network's feerate of 100 sompi/gram. The fee rate prices *compute*
    /// mass (~2k grams), not the KIP-9 storage mass (~34k grams) — matching
    /// the fee reference wallets (rusty generator / Kastle) quote for the
    /// identical transaction (~0.002 KAS, verified on-chain), not ~0.034.
    @Test func feeRatePricesComputeMassNotStorageMass() throws {
        let utxos = try [makeUtxo(200_000_000, index: 0, key: key)]
        let built = try TransactionBuilder(feeRate: 100.0).build(
            payments: [.init(address: destination, amount: 30_000_000)],
            available: utxos,
            changeAddress: change
        )

        let calculator = MassCalculator.mainnet
        let computeMass = calculator.computeMass(built.transaction)
        let storageMass = calculator.storageMass(built.transaction, utxos: built.utxos)!

        // Storage-dominated transaction…
        #expect(storageMass > 30_000)
        #expect(computeMass < 3_000)
        // …whose fee is compute mass × rate (≈0.002 KAS), floored at the
        // full mass × 1 sompi/gram relay minimum — an order of magnitude
        // below pricing storage mass at the estimator rate.
        #expect(built.fee == max(computeMass * 100, storageMass))
        #expect(built.fee < 300_000)

        // The consensus commitments are untouched by the fee policy.
        #expect(built.mass == max(computeMass, storageMass))
        #expect(built.transaction.mass == storageMass)
    }

    @Test func lowFeeRateStillCoversFullMassMinimum() throws {
        // At feerate 1, the fee must still cover max(compute, storage) × 1 —
        // the relay floor for storage-heavy transactions.
        let utxos = try [makeUtxo(200_000_000, index: 0, key: key)]
        let built = try TransactionBuilder(feeRate: 1.0).build(
            payments: [.init(address: destination, amount: 30_000_000)],
            available: utxos,
            changeAddress: change
        )
        let calculator = MassCalculator.mainnet
        let feeMass = max(
            calculator.computeMass(built.transaction),
            calculator.storageMass(built.transaction, utxos: built.utxos)!
        )
        #expect(built.fee >= feeMass)
    }

    /// Sending 0.19 from a 0.2 KAS UTXO leaves ~0.008 change, whose KIP-9
    /// harmonic (~1.25M grams) alone exceeds the standard mass limit. The
    /// builder must sacrifice the small change to the fee instead of
    /// failing (rusty generator's absorb-change disposition).
    @Test func smallChangeIsAbsorbedInsteadOfFailing() throws {
        let utxos = try [makeUtxo(20_000_000, index: 0, key: key)]
        let built = try TransactionBuilder(feeRate: 100.0).build(
            payments: [.init(address: destination, amount: 19_000_000)],
            available: utxos,
            changeAddress: change
        )
        #expect(built.transaction.outputs.count == 1) // change absorbed
        #expect(built.changeAmount == 0)
        #expect(built.fee <= 2_000_000, "absorbed change is capped at 0.02 KAS")
        #expect(built.mass <= MassCalculator.maxStandardMass)
        let outputTotal = built.transaction.outputs.reduce(Sompi(0)) { $0 + $1.value }
        #expect(outputTotal + built.fee == 20_000_000)
    }

    /// Sending 0.15 from a 0.2 KAS UTXO leaves ~0.048 change — too large to
    /// absorb, too small to be a valid output. This is genuinely infeasible
    /// as a standard transaction (why ecosystem wallets impose a minimum
    /// send amount) and must fail with a clear KIP-9 message.
    @Test func infeasibleDustChangeFailsWithClearError() throws {
        let utxos = try [makeUtxo(20_000_000, index: 0, key: key)]
        #expect {
            _ = try TransactionBuilder(feeRate: 100.0).build(
                payments: [.init(address: destination, amount: 15_000_000)],
                available: utxos,
                changeAddress: change
            )
        } throws: { error in
            guard case KaspaError.malformed(let message) = error else { return false }
            return message.contains("KIP-9")
        }
    }

    @Test func sendAllSpendsEverythingWithNoChange() throws {
        // Mixed UTXO set including small ones — all consumed.
        let utxos = try [
            makeUtxo(136_362_800, index: 0, key: key),
            makeUtxo(30_000_000, index: 1, key: key),
            makeUtxo(25_000_000, index: 2, key: key),
            makeUtxo(20_000_000, index: 3, key: key),
        ]
        let total: Sompi = 211_362_800
        let built = try TransactionBuilder(feeRate: 100.0).buildSendAll(to: destination, available: utxos)

        #expect(built.transaction.inputs.count == 4)
        #expect(built.transaction.outputs.count == 1)
        #expect(built.changeAmount == 0)
        #expect(built.transaction.outputs[0].value + built.fee == total)
        #expect(built.mass <= MassCalculator.maxStandardMass)

        // Consuming all inputs offsets the output's KIP-9 harmonic, so the
        // fee is compute-driven (4 inputs ≈ 5.5k grams × rate).
        #expect(built.fee < 1_000_000)
    }

    /// Send-all works even below the usual anti-dust minimum: with every
    /// input consumed, the storage-mass delta is tiny.
    @Test func sendAllWorksForSmallBalances() throws {
        let utxos = try [makeUtxo(15_000_000, index: 0, key: key)] // 0.15 KAS
        let built = try TransactionBuilder(feeRate: 100.0).buildSendAll(to: destination, available: utxos)
        #expect(built.transaction.outputs[0].value + built.fee == 15_000_000)
        #expect(built.mass <= MassCalculator.maxStandardMass)
    }

    @Test func buildSignSubmitShape() throws {
        let utxos = try [makeUtxo(100_000_000, index: 0, key: key)]
        let built = try TransactionBuilder(feeRate: 1.0).build(
            payments: [.init(address: destination, amount: 25_000_000)],
            available: utxos,
            changeAddress: change
        )

        var tx = built.transaction
        try TransactionSigner.sign(&tx, utxos: built.utxos, privateKeys: [key])

        // Signature validity against the recomputed sighash.
        let sighash = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, hashType: .all, utxos: built.utxos)
        let signature = Data(tx.inputs[0].signatureScript.dropFirst().dropLast())
        #expect(key.publicKey.schnorrVerify(signature: signature, digest: sighash))

        // Signing must not change the size assumptions (placeholder == real size).
        #expect(tx.inputs[0].signatureScript.count == 66)
        #expect(try tx.id().bytes.count == 32)
    }

    @Test func multipleInputsSelected() throws {
        // 3 KAS UTXOs; send 5.5 KAS → two inputs, 0.5 KAS change.
        let utxos = try [
            makeUtxo(300_000_000, index: 0, key: key),
            makeUtxo(300_000_000, index: 1, key: key),
            makeUtxo(300_000_000, index: 2, key: key),
        ]
        let built = try TransactionBuilder(feeRate: 1.0).build(
            payments: [.init(address: destination, amount: 550_000_000)],
            available: utxos,
            changeAddress: change
        )
        #expect(built.transaction.inputs.count == 2)
        #expect(built.changeAmount > 0)
    }

    @Test func kip9RejectsDustOutputs() throws {
        // A 0.005 KAS payment output alone exceeds the standard mass limit
        // (C/v = 10^12 / 500_000 = 2_000_000 grams) — must throw, matching
        // real network behavior for sub-~0.01-KAS outputs.
        let utxos = try [makeUtxo(100_000_000, index: 0, key: key)]
        #expect(throws: KaspaError.self) {
            try TransactionBuilder(feeRate: 1.0).build(
                payments: [.init(address: destination, amount: 500_000)],
                available: utxos,
                changeAddress: change
            )
        }
    }

    @Test func insufficientFundsThrows() throws {
        let utxos = try [makeUtxo(1_000, index: 0, key: key)]
        #expect(throws: KaspaError.self) {
            try TransactionBuilder(feeRate: 1.0).build(
                payments: [.init(address: destination, amount: 999)],
                available: utxos,
                changeAddress: change
            )
        }
    }

    @Test func dustChangeFoldedIntoFee() throws {
        // Change lands a few thousand sompi above the fee — below the fold
        // threshold, so it's absorbed into the fee instead of creating a
        // storage-mass-prohibitive dust output.
        let utxos = try [makeUtxo(100_000_000, index: 0, key: key)]
        let builder = TransactionBuilder(feeRate: 1.0)
        let payment = Sompi(100_000_000 - 20_000) // leaves fee + tiny change
        let built = try builder.build(
            payments: [.init(address: destination, amount: payment)],
            available: utxos,
            changeAddress: change
        )
        #expect(built.changeAmount == 0)
        #expect(built.transaction.outputs.count == 1)
        let outputTotal = built.transaction.outputs.reduce(Sompi(0)) { $0 + $1.value }
        #expect(outputTotal + built.fee == 100_000_000)
    }

    @Test func rejectsEmptyAndZeroPayments() throws {
        let utxos = try [makeUtxo(1_000_000, index: 0, key: key)]
        #expect(throws: KaspaError.self) {
            try TransactionBuilder().build(payments: [], available: utxos, changeAddress: change)
        }
        #expect(throws: KaspaError.self) {
            try TransactionBuilder().build(
                payments: [.init(address: destination, amount: 0)],
                available: utxos, changeAddress: change
            )
        }
    }
}

struct WalletAccountTests {
    static let masterKprv =
        "kprv5y2qurMHCsXYrNfU3GCihuwG3vMqFji7PZXajMEqyBkNh9UZUJgoHYBLTKu1eM4MvUtomcXPQ3Sw9HZ5ebbM4byoUciHo1zrPJBQfqpLorQ"

    @Test func derivesKnownAddresses() throws {
        let master = try ExtendedPrivateKey(string: Self.masterKprv)
        let account = try WalletAccount(masterKey: master, network: .mainnet)
        let address = try account.address(.receive, index: 0)
        #expect(address.address == "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf")
        #expect(account.isWatchOnly == false)

        let keys = try account.privateKeys(receiveIndices: 0..<2, changeIndices: 0..<1)
        #expect(keys.count == 3)
        #expect(Data(keys[0].publicKey.xOnlyBytes) == address.payload)
    }

    @Test func watchOnlyCannotSign() throws {
        let master = try ExtendedPrivateKey(string: Self.masterKprv)
        let full = try WalletAccount(masterKey: master, network: .mainnet)
        let kpub = full.derivation.accountPublicKey.serialized(.kpub)

        let watchOnly = try WalletAccount(accountPublicKey: kpub, network: .mainnet)
        #expect(watchOnly.isWatchOnly)
        #expect(try watchOnly.address(.receive, index: 0).address ==
            "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf")
        #expect(throws: KaspaError.self) {
            try watchOnly.privateKeys(receiveIndices: 0..<1, changeIndices: 0..<0)
        }
    }
}
