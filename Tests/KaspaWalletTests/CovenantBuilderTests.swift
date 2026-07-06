import Foundation
import KaspaAddress
import KaspaCore
import KaspaCrypto
import KaspaScript
import KaspaScriptEngine
import KaspaTransaction
import Testing
@testable import KaspaWallet

struct CovenantBuilderTests {
    static func wallet() throws -> (key: Secp256k1PrivateKey, address: Address, spk: ScriptPublicKey) {
        let key = Secp256k1PrivateKey.random()
        let spk = try StandardScripts.payToPubKey(xOnlyKey: key.publicKey.xOnlyBytes)
        let address = try Address(
            prefix: AddressPrefix(networkType: .mainnet),
            version: .pubKey,
            payload: key.publicKey.xOnlyBytes
        )
        return (key, address, spk)
    }

    static func fundingUtxo(amount: Sompi, index: UInt32, spk: ScriptPublicKey) -> WalletUtxo {
        WalletUtxo(
            outpoint: TransactionOutpoint(transactionId: .zero, index: index),
            entry: UtxoEntry(amount: amount, scriptPublicKey: spk)
        )
    }

    @Test func genesisCovenantEndToEnd() throws {
        let (key, address, spk) = try Self.wallet()
        let funding = Self.fundingUtxo(amount: 2_000_000_000, index: 0, spk: spk)
        let covenantSpk = ScriptPublicKey(version: 0, script: Data([Op.true]))

        var built = try CovenantTransactionBuilder().buildGenesis(
            covenantOutputs: [
                .init(value: 1_000_000_000, scriptPublicKey: covenantSpk),
                .init(value: 500_000_000, scriptPublicKey: covenantSpk),
            ],
            available: [funding],
            changeAddress: address
        )

        let tx = built.transaction
        #expect(tx.version == 1)
        #expect(tx.inputs.allSatisfy { $0.sigOpCount == 0 })
        #expect(tx.inputs.allSatisfy { $0.computeBudget == 10 })

        // Both bound outputs share the derived genesis id; change is unbound.
        let expectedId = covenantId(
            genesisOutpoint: funding.outpoint,
            authOutputs: [(0, tx.outputs[0]), (1, tx.outputs[1])]
        )
        #expect(tx.outputs[0].covenant == CovenantBinding(authorizingInput: 0, covenantId: expectedId))
        #expect(tx.outputs[1].covenant?.covenantId == expectedId)
        #expect(tx.outputs.count == 3)
        #expect(tx.outputs[2].covenant == nil)

        // Consensus-side genesis validation accepts the group.
        _ = try CovenantsContext(tx: tx, utxos: built.utxos)

        // Sign, validate through the engine, then shrink budgets.
        try TransactionSigner.sign(&built.transaction, utxos: built.utxos, privateKeys: [key])
        built.transaction.inputs[0].sigOpCount = 0 // signer resets it; v1 must not carry one
        try ScriptEngine.assignMinimalComputeBudgets(&built.transaction, utxos: built.utxos)
        #expect(built.transaction.inputs[0].computeBudget == 10) // 1 sig op ≈ 100 001 units

        let engine = try ScriptEngine(
            tx: built.transaction, inputIndex: 0, utxos: built.utxos,
            flags: EngineFlags(covenantsEnabled: true),
            scriptUnitsLimit: ComputeBudgetUnits.allowedScriptUnits(
                budget: built.transaction.inputs[0].computeBudget
            )
        )
        try engine.execute()
    }

    @Test func continuationBindsToTheInputsCovenant() throws {
        let (_, address, _) = try Self.wallet()
        let id = Hash32(unchecked: Data(repeating: 0xcc, count: 32))

        // The covenant script itself enforces the continuation shape:
        // input 0 must authorize exactly one output, at index 0.
        var script = ScriptBuilder()
        try script.addI64(0)
        script.addOp(Op.authOutputCount)
        try script.addI64(1)
        script.addOp(Op.numEqualVerify)
        try script.addI64(0)
        try script.addI64(0)
        script.addOp(Op.authOutputIdx)
        try script.addI64(0)
        script.addOp(Op.numEqual)
        let covenantSpk = ScriptPublicKey(version: 0, script: script.drain())

        let covenantUtxo = WalletUtxo(
            outpoint: TransactionOutpoint(transactionId: .zero, index: 7),
            entry: UtxoEntry(amount: 2_000_000_000, scriptPublicKey: covenantSpk, covenantId: id)
        )

        let built = try CovenantTransactionBuilder().buildContinuation(
            covenantUtxo: covenantUtxo,
            covenantOutputs: [.init(value: 1_500_000_000, scriptPublicKey: covenantSpk)],
            changeAddress: address,
            covenantSignatureScriptSize: 0
        )

        let tx = built.transaction
        #expect(tx.outputs[0].covenant == CovenantBinding(authorizingInput: 0, covenantId: id))
        #expect(tx.outputs.count == 2) // bound + change

        // The engine must accept the anyone-can-continue script given the
        // covenant context built from the transaction.
        var signedTx = tx
        signedTx.inputs[0].signatureScript = Data()
        let engine = try ScriptEngine(
            tx: signedTx, inputIndex: 0, utxos: built.utxos,
            flags: EngineFlags(covenantsEnabled: true)
        )
        try engine.execute()

        // A second bound output violates the script.
        let overbound = try CovenantTransactionBuilder().buildContinuation(
            covenantUtxo: covenantUtxo,
            covenantOutputs: [
                .init(value: 1_000_000_000, scriptPublicKey: covenantSpk),
                .init(value: 500_000_000, scriptPublicKey: covenantSpk),
            ],
            changeAddress: address,
            covenantSignatureScriptSize: 0
        )
        var violating = overbound.transaction
        violating.inputs[0].signatureScript = Data()
        let failing = try ScriptEngine(
            tx: violating, inputIndex: 0, utxos: overbound.utxos,
            flags: EngineFlags(covenantsEnabled: true)
        )
        #expect(throws: ScriptError.verifyError) { try failing.execute() }
    }

    @Test func continuationRequiresACovenantId() throws {
        let (_, address, spk) = try Self.wallet()
        let plain = Self.fundingUtxo(amount: 100_000_000, index: 0, spk: spk)
        #expect(throws: KaspaError.self) {
            _ = try CovenantTransactionBuilder().buildContinuation(
                covenantUtxo: plain,
                covenantOutputs: [.init(value: 50_000_000, scriptPublicKey: spk)],
                changeAddress: address
            )
        }
    }

    @Test func v1ComputeMassUsesBudgets() throws {
        let (_, address, spk) = try Self.wallet()
        let funding = Self.fundingUtxo(amount: 500_000_000, index: 0, spk: spk)
        let built = try CovenantTransactionBuilder().buildGenesis(
            covenantOutputs: [.init(value: 100_000_000, scriptPublicKey: spk)],
            available: [funding],
            changeAddress: address
        )
        // budget 10 → 1000 grams of script mass, same as a v0 sig op; the
        // fee must have accounted for it.
        let calculator = MassCalculator.mainnet
        #expect(calculator.computeMass(built.transaction) >= 1000)
        #expect(built.fee >= MassCalculator.minimumFee(mass: built.mass))
        #expect(built.transaction.mass == calculator.storageMass(built.transaction, utxos: built.utxos))
    }
}
