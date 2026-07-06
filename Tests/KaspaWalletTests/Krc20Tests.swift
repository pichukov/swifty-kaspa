import Foundation
import KaspaAddress
import KaspaCore
import KaspaCrypto
import KaspaHashing
import KaspaScript
import KaspaScriptEngine
import KaspaTransaction
import Testing
@testable import KaspaWallet

struct Krc20Tests {
    static let xOnlyKey = Data(repeating: 0x11, count: 32)

    // MARK: Inscription JSON

    @Test func inscriptionJSONFieldOrder() {
        let mint = Krc20.Operation.mint(tick: "nacho", to: nil)
        #expect(String(decoding: mint.inscriptionJSON, as: UTF8.self)
            == #"{"p":"krc-20","op":"mint","tick":"nacho"}"#)

        let transfer = Krc20.Operation.transfer(tick: "kasp", amount: 100_000_000, to: "kaspa:qqq")
        #expect(String(decoding: transfer.inscriptionJSON, as: UTF8.self)
            == #"{"p":"krc-20","op":"transfer","tick":"kasp","amt":"100000000","to":"kaspa:qqq"}"#)

        let deploy = Krc20.Operation.deploy(
            tick: "test", maxSupply: 2_100_000_000_000_000, mintLimit: 100_000_000_000, decimals: 8
        )
        #expect(String(decoding: deploy.inscriptionJSON, as: UTF8.self)
            == #"{"p":"krc-20","op":"deploy","tick":"test","max":"2100000000000000","lim":"100000000000","dec":"8"}"#)
    }

    @Test func protocolFees() {
        #expect(Krc20.Operation.deploy(tick: "test", maxSupply: 1, mintLimit: 1).protocolFee == 100_000_000_000)
        #expect(Krc20.Operation.deployIssue(name: "test", maxSupply: 0).protocolFee == 100_000_000_000)
        #expect(Krc20.Operation.mint(tick: "test").protocolFee == 100_000_000)
        #expect(Krc20.Operation.transfer(tick: "test", amount: 1, to: "x").protocolFee == 0)
        #expect(Krc20.Operation.issue(contract: "ca", amount: 1).protocolFee == 0)
        #expect(Krc20.Operation.burn(token: .tick("test"), amount: 1).protocolFee == 0)
        #expect(Krc20.Operation.chown(token: .contract("ca"), to: "x").protocolFee == 0)
        #expect(Krc20.Operation.blacklist(contract: "ca", add: true, to: "x").protocolFee == 100_000_000)
        #expect(Krc20.Operation.blacklist(contract: "ca", add: false, to: "x").protocolFee == 0)
        #expect(Krc20.Operation.list(token: .tick("test"), amount: 1).protocolFee == 100_000_000)
        #expect(Krc20.Operation.send(token: .tick("test")).protocolFee == 0)
    }

    /// Issue-mode (contract-address) operation JSON, per the Kasplex docs
    /// examples (fixed field order, compact).
    @Test func issueModeInscriptionJSON() {
        func json(_ operation: Krc20.Operation) -> String {
            String(decoding: operation.inscriptionJSON, as: UTF8.self)
        }

        #expect(json(.deployIssue(name: "TEST", maxSupply: 0, decimals: 8))
            == #"{"p":"krc-20","op":"deploy","mod":"issue","name":"TEST","max":"0","dec":"8"}"#)
        #expect(json(.issue(contract: "a0183c1f", amount: 100_000_000_000, to: "kaspa:qqq"))
            == #"{"p":"krc-20","op":"issue","ca":"a0183c1f","amt":"100000000000","to":"kaspa:qqq"}"#)
        #expect(json(.transferContract(contract: "a0183c1f", amount: 42, to: "kaspa:qqq"))
            == #"{"p":"krc-20","op":"transfer","ca":"a0183c1f","amt":"42","to":"kaspa:qqq"}"#)
        #expect(json(.burn(token: .tick("kasp"), amount: 6_600_000_000))
            == #"{"p":"krc-20","op":"burn","tick":"kasp","amt":"6600000000"}"#)
        #expect(json(.burn(token: .contract("a0183c1f"), amount: 5))
            == #"{"p":"krc-20","op":"burn","ca":"a0183c1f","amt":"5"}"#)
        #expect(json(.chown(token: .contract("a0183c1f"), to: "kaspa:qqq"))
            == #"{"p":"krc-20","op":"chown","ca":"a0183c1f","to":"kaspa:qqq"}"#)
        #expect(json(.blacklist(contract: "a0183c1f", add: true, to: "kaspa:qqq"))
            == #"{"p":"krc-20","op":"blacklist","ca":"a0183c1f","mod":"add","to":"kaspa:qqq"}"#)
        #expect(json(.list(token: .tick("kasp"), amount: 22_100_000_000))
            == #"{"p":"krc-20","op":"list","tick":"kasp","amt":"22100000000"}"#)
        #expect(json(.send(token: .contract("a0183c1f")))
            == #"{"p":"krc-20","op":"send","ca":"a0183c1f"}"#)
    }

    @Test func issueModeEnvelopeRoundTrips() throws {
        // The envelope/recognizer path works identically for new op kinds.
        let operation = Krc20.Operation.issue(contract: "a0183c1f", amount: 7)
        let redeem = try Krc20.redeemScript(xOnlyKey: Self.xOnlyKey, operation: operation)
        #expect(Krc20.inscription(inRedeemScript: redeem) == operation.inscriptionJSON)
        #expect(operation.tick == "a0183c1f")
    }

    // MARK: Envelope script

    @Test func redeemScriptExactBytes() throws {
        let operation = Krc20.Operation.mint(tick: "nacho", to: nil)
        let redeem = try Krc20.redeemScript(xOnlyKey: Self.xOnlyKey, operation: operation)

        var expected = Data()
        expected.append(0x20) // OP_DATA_32
        expected.append(Self.xOnlyKey)
        expected.append(Op.checkSig) // 0xac
        expected.append(0x00) // OP_FALSE
        expected.append(0x63) // OP_IF
        expected.append(0x07) // OP_DATA_7
        expected.append(Data("kasplex".utf8))
        expected.append(0x00) // addI64(0) → OP_0
        let json = operation.inscriptionJSON
        expected.append(UInt8(json.count)) // 42 bytes → direct push
        expected.append(json)
        expected.append(0x68) // OP_ENDIF

        #expect(redeem == expected)
    }

    @Test func commitAddressIsP2shOfRedeemScript() throws {
        let redeem = try Krc20.redeemScript(
            xOnlyKey: Self.xOnlyKey, operation: .mint(tick: "nacho")
        )
        let address = try Krc20.commitAddress(redeemScript: redeem, prefix: AddressPrefix(networkType: .mainnet))
        #expect(address.version == .scriptHash)
        #expect(address.payload == Blake2b.hash256(redeem))

        let spk = Krc20.commitScriptPublicKey(redeemScript: redeem)
        #expect(spk.script.count == 35)
        #expect(spk.script[spk.script.startIndex] == Op.blake2b)
    }

    @Test func inscriptionRecognizer() throws {
        let operation = Krc20.Operation.transfer(tick: "kasp", amount: 42, to: "kaspa:qqq")
        let redeem = try Krc20.redeemScript(xOnlyKey: Self.xOnlyKey, operation: operation)
        #expect(Krc20.inscription(inRedeemScript: redeem) == operation.inscriptionJSON)

        // Wrapped into a reveal signature script (sig + redeem push).
        let sigScript = try StandardScripts.payToScriptHashSignatureScript(
            redeemScript: redeem, signatureItems: [Data(repeating: 1, count: 65)]
        )
        #expect(Krc20.inscription(inSignatureScript: sigScript) == operation.inscriptionJSON)

        // Non-envelope scripts are not recognized.
        #expect(Krc20.inscription(inRedeemScript: Data([Op.true])) == nil)
    }

    // MARK: Commit / reveal flow

    static func p2pkUtxo(amount: Sompi, index: UInt32, key: Secp256k1PrivateKey) throws -> WalletUtxo {
        WalletUtxo(
            outpoint: TransactionOutpoint(transactionId: .zero, index: index),
            entry: UtxoEntry(
                amount: amount,
                scriptPublicKey: try StandardScripts.payToPubKey(xOnlyKey: key.publicKey.xOnlyBytes)
            )
        )
    }

    @Test func mintCommitRevealEndToEnd() throws {
        let walletKey = Secp256k1PrivateKey.random()
        let walletAddress = try Address(
            prefix: AddressPrefix(networkType: .mainnet),
            version: .pubKey,
            payload: walletKey.publicKey.xOnlyBytes
        )
        let operation = Krc20.Operation.mint(tick: "nacho")
        let redeem = try Krc20.redeemScript(xOnlyKey: walletKey.publicKey.xOnlyBytes, operation: operation)
        let builder = Krc20TransactionBuilder()

        // Commit: fund from a wallet UTXO.
        let walletFunds = try Self.p2pkUtxo(amount: 500_000_000, index: 0, key: walletKey)
        var commitBuild = try builder.buildCommit(
            redeemScript: redeem, available: [walletFunds], changeAddress: walletAddress
        )
        try TransactionSigner.sign(&commitBuild.transaction, utxos: commitBuild.utxos, privateKeys: [walletKey])
        let commitTxId = try commitBuild.transaction.id()
        let commitSpk = Krc20.commitScriptPublicKey(redeemScript: redeem)
        #expect(commitBuild.transaction.outputs[0].scriptPublicKey == commitSpk)
        #expect(commitBuild.transaction.outputs[0].value == Krc20.defaultCommitAmount)

        // The commit itself must execute (standard P2PK spend).
        let commitEngine = try ScriptEngine(
            tx: commitBuild.transaction, inputIndex: 0, utxos: commitBuild.utxos
        )
        try commitEngine.execute()

        // Reveal: spend the P2SH output plus funding for the 1 KAS fee.
        let commitUtxo = WalletUtxo(
            outpoint: TransactionOutpoint(transactionId: commitTxId, index: 0),
            entry: UtxoEntry(amount: Krc20.defaultCommitAmount, scriptPublicKey: commitSpk)
        )
        let funding = try Self.p2pkUtxo(amount: 300_000_000, index: 1, key: walletKey)
        var revealBuild = try builder.buildReveal(
            commit: commitUtxo,
            redeemScript: redeem,
            operation: operation,
            funding: [funding],
            destination: walletAddress
        )
        // The 1 KAS protocol fee is burned as excess fee.
        #expect(revealBuild.fee >= operation.protocolFee)
        let inputTotal = Krc20.defaultCommitAmount + funding.amount
        #expect(revealBuild.transaction.outputs[0].value == inputTotal - revealBuild.fee)

        try Krc20Signer.signReveal(
            &revealBuild.transaction,
            utxos: revealBuild.utxos,
            redeemScript: redeem,
            inscriptionKey: walletKey,
            fundingKeys: [walletKey]
        )

        // Both reveal inputs must pass full script validation.
        for index in revealBuild.transaction.inputs.indices {
            let engine = try ScriptEngine(
                tx: revealBuild.transaction, inputIndex: index, utxos: revealBuild.utxos
            )
            try engine.execute()
        }

        // The reveal is recognizable as a KRC-20 operation.
        #expect(
            Krc20.inscription(inSignatureScript: revealBuild.transaction.inputs[0].signatureScript)
                == operation.inscriptionJSON
        )
    }

    @Test func transferRevealNeedsNoFundingBeyondCommit() throws {
        let key = Secp256k1PrivateKey.random()
        let address = try Address(
            prefix: AddressPrefix(networkType: .mainnet),
            version: .pubKey,
            payload: key.publicKey.xOnlyBytes
        )
        let operation = Krc20.Operation.transfer(tick: "kasp", amount: 5, to: address.address)
        let redeem = try Krc20.redeemScript(xOnlyKey: key.publicKey.xOnlyBytes, operation: operation)
        let commitUtxo = WalletUtxo(
            outpoint: TransactionOutpoint(transactionId: .zero, index: 0),
            entry: UtxoEntry(
                amount: Krc20.defaultCommitAmount,
                scriptPublicKey: Krc20.commitScriptPublicKey(redeemScript: redeem)
            )
        )
        var build = try Krc20TransactionBuilder().buildReveal(
            commit: commitUtxo, redeemScript: redeem, operation: operation, destination: address
        )
        #expect(build.transaction.inputs.count == 1)

        try Krc20Signer.signReveal(
            &build.transaction, utxos: build.utxos, redeemScript: redeem, inscriptionKey: key
        )
        let engine = try ScriptEngine(tx: build.transaction, inputIndex: 0, utxos: build.utxos)
        try engine.execute()
    }

    @Test func mintRevealWithoutFundingFails() throws {
        let key = Secp256k1PrivateKey.random()
        let address = try Address(
            prefix: AddressPrefix(networkType: .mainnet),
            version: .pubKey,
            payload: key.publicKey.xOnlyBytes
        )
        let operation = Krc20.Operation.mint(tick: "nacho")
        let redeem = try Krc20.redeemScript(xOnlyKey: key.publicKey.xOnlyBytes, operation: operation)
        let commitUtxo = WalletUtxo(
            outpoint: TransactionOutpoint(transactionId: .zero, index: 0),
            entry: UtxoEntry(
                amount: Krc20.defaultCommitAmount,
                scriptPublicKey: Krc20.commitScriptPublicKey(redeemScript: redeem)
            )
        )
        // 0.3 KAS cannot cover the 1 KAS mint fee.
        #expect(throws: KaspaError.self) {
            _ = try Krc20TransactionBuilder().buildReveal(
                commit: commitUtxo, redeemScript: redeem, operation: operation, destination: address
            )
        }
    }
}
