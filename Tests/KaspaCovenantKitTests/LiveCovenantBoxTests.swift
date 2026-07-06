import Foundation
import KaspaCore
import KaspaCrypto
import KaspaAddress
import KaspaHashing
import KaspaScript
import KaspaRPC
import KaspaScriptEngine
import KaspaTransaction
import KaspaWallet
import Testing
@testable import KaspaCovenantKit

/// Live end-to-end covenant lifecycle against mainnet (covenants active
/// since DAA 474,165,565). Uses a throwaway key supplied via
/// `KASPA_LIVE_VAULT_KEY` (64-char hex); all funds return to that key's
/// P2PK address at the end, minus network fees.
///
/// State-driven and resumable: if the box already holds a covenant head
/// (from an earlier partial run), the parent transaction is reconstructed
/// from the explorer and cryptographically self-verified (its recomputed
/// id must equal the outpoint's txid) before the lifecycle continues.
///
///   KASPA_LIVE_TESTS=1 swift test --filter LiveCovenantBoxTests   (prints funding address)
///   KASPA_LIVE_TESTS=1 KASPA_LIVE_VAULT_KEY=<hex> swift test --filter LiveCovenantBoxTests
struct LiveCovenantBoxTests {
    static let liveEnabled = ProcessInfo.processInfo.environment["KASPA_LIVE_TESTS"] == "1"
    static let keyHex = ProcessInfo.processInfo.environment["KASPA_LIVE_VAULT_KEY"]
    static let publicNode = URL(string: "wss://kate.kaspa.red/kaspa/mainnet/wrpc/json")!

    static let minimumFunding: Sompi = 90_000_000  // 0.9 KAS
    static let spendAmount: Sompi = 25_000_000     // 0.25 KAS
    static let initialCap: Sompi = 30_000_000      // 0.3 KAS
    static let raisedCap: Sompi = 80_000_000       // 0.8 KAS
    static let violationFee: Sompi = 500_000       // generous, tx is rejected anyway

    @Test(.enabled(if: liveEnabled && keyHex == nil))
    func printFundingInstructions() throws {
        let key = Secp256k1PrivateKey.random()
        let address = try Address(
            prefix: .mainnet, version: .pubKey, payload: Data(key.publicKey.xOnlyBytes)
        )
        print("""

        ── Covenant live test setup ─────────────────────────────────────
        1. Send 1 KAS to:            \(address.address)
        2. Re-run with:              KASPA_LIVE_VAULT_KEY=\(key.rawBytes.hexString)
        Funds (minus ~0.01 KAS fees) return to that address at the end;
        keep the key until then.
        ─────────────────────────────────────────────────────────────────

        """)
        Issue.record("Fund the address above, then re-run with KASPA_LIVE_VAULT_KEY set.")
    }

    @Test(.enabled(if: liveEnabled && keyHex != nil), .timeLimit(.minutes(10)))
    func fullCovenantBoxLifecycleOnMainnet() async throws {
        let key = try Secp256k1PrivateKey(Data(hexString: Self.keyHex!)!)
        let ownerKey = Data(key.publicKey.xOnlyBytes)
        let fundingAddress = try Address(prefix: .mainnet, version: .pubKey, payload: ownerKey)
        let fundingSpk = try StandardScripts.payToPubKey(xOnlyKey: ownerKey)

        let layout = try CovenantKitTests.layout()
        let redeem = try CovenantKitTests.boxScript(layout: layout, ownerKey: ownerKey)
        let boxSpk = CovenantScriptAddress.scriptPublicKey(redeemScript: redeem)
        let boxAddress = try CovenantScriptAddress.address(redeemScript: redeem, prefix: .mainnet)
        print("box address: \(boxAddress.address)")

        let client = KaspaRpcClient(url: Self.publicNode)
        try await client.connect()
        defer { Task { await client.disconnect() } }
        let info = try await client.serverInfo()
        print("node \(info.serverVersion), synced: \(info.isSynced)")

        // ── Stage A: obtain the head (fresh genesis, or resume) ──
        var head: HeadUtxo
        var parent: Transaction
        if let existing = try await Self.findHead(client: client, address: boxAddress.address) {
            parent = try await Self.recoverParent(outpoint: existing.outpoint, layout: layout)
            head = existing
            print("resumed: head \(head.amount) sompi, parent \(existing.outpoint.transactionId.hexString.prefix(10))… recovered & verified")
        } else {
            (head, parent) = try await Self.genesis(
                client: client, key: key, fundingAddress: fundingAddress,
                boxAddress: boxAddress, layout: layout, boxSpk: boxSpk, fundingSpk: fundingSpk
            )
        }
        let startAmount = head.amount
        let oldParams = try layout.decode(parent.payload)
        guard case let .uint64(oldUnlock) = oldParams["unlockAt"],
              case let .uint64(oldCap) = oldParams["cap"] else {
            Issue.record("could not decode recovered params"); return
        }
        print("current rules: unlockAt \(oldUnlock), cap \(oldCap) sompi")

        // ── Stage B: the NODE must reject rule violations ──
        if head.amount > oldCap + Self.violationFee {
            let overCap = try Self.makeClose(
                head: head, parent: parent, redeem: redeem, key: key,
                amount: head.amount - Self.violationFee, destination: fundingSpk,
                lockTime: oldUnlock, deliberateViolation: true
            )
            await #expect(throws: (any Error).self, "node accepted an over-cap spend") {
                _ = try await Self.submitWhenFinal(client: client, transaction: overCap, deadline: 360)
            }
            print("over-cap drain rejected by node ✓")
        }

        let strangerSpk = try StandardScripts.payToPubKey(
            xOnlyKey: Data(Secp256k1PrivateKey.random().publicKey.xOnlyBytes)
        )
        let toStranger = try Self.makeSpend(
            head: head, parent: parent, redeem: redeem, key: key, boxSpk: boxSpk,
            amount: Self.spendAmount, destination: strangerSpk,
            lockTime: oldUnlock, payload: parent.payload, deliberateViolation: true
        )
        await #expect(throws: (any Error).self, "node accepted a non-whitelisted destination") {
            _ = try await Self.submitWhenFinal(client: client, transaction: toStranger, deadline: 360)
        }
        print("non-whitelisted destination rejected by node ✓")

        // ── Stage C: update the rules in place (same address) ──
        let unlock2 = UInt64(Date().timeIntervalSince1970 * 1000) + 60_000
        let params2 = try layout.encode([
            "flags": .byte(0),
            "unlockAt": .uint64(unlock2),
            "cap": .uint64(Self.raisedCap),
            "allowed": .hashSlots([CovenantParamsLayout.hashedSetEntry(fundingSpk)]),
        ])
        let update = try Self.makeUpdate(
            head: head, parent: parent, redeem: redeem, key: key, boxSpk: boxSpk,
            lockTime: oldUnlock, newPayload: params2
        )
        let updateTxId = try await Self.submitWhenFinal(client: client, transaction: update, deadline: 360)
        print("rules update accepted (same address, new time lock + cap \(Self.raisedCap)): \(updateTxId)")
        head = try await Self.awaitHead(
            client: client, address: boxAddress.address, outpointTx: try update.id()
        )
        parent = update

        // ── Stage D: time lock — rejected while locked, accepted after ──
        let spend = try Self.makeSpend(
            head: head, parent: parent, redeem: redeem, key: key, boxSpk: boxSpk,
            amount: Self.spendAmount, destination: fundingSpk,
            lockTime: unlock2, payload: params2
        )
        await #expect(throws: (any Error).self, "node accepted a not-yet-final time-locked spend") {
            _ = try await client.submit(transaction: spend)
        }
        print("early spend rejected by node (time lock) ✓ — waiting for unlock…")
        // Finality is judged against the chain's past MEDIAN time, which
        // lags wall-clock by a minute or more — retry until it catches up.
        let spendTxId = try await Self.submitWhenFinal(client: client, transaction: spend, deadline: 360)
        print("compliant spend accepted after unlock: \(spendTxId)")
        head = try await Self.awaitHead(
            client: client, address: boxAddress.address, outpointTx: try spend.id()
        )
        parent = spend

        // ── Stage E: close under the RAISED cap (old cap would forbid it) ──
        let close = try Self.makeClose(
            head: head, parent: parent, redeem: redeem, key: key,
            amount: head.amount, destination: fundingSpk, lockTime: unlock2
        )
        let closeTxId = try await Self.submitWhenFinal(client: client, transaction: close, deadline: 360)
        print("close accepted under raised cap: \(closeTxId)")

        try await Task.sleep(nanoseconds: 3_000_000_000)
        let finalBalance = try await client.balance(address: fundingAddress.address)
        print("final funding balance: \(finalBalance) sompi (head started at \(startAmount))")
        #expect(finalBalance >= startAmount - 1_500_000, "unexpected fee burn")
    }

    /// Submits a lock-timed transaction, retrying "not finalized"
    /// rejections until past median time passes the lock time.
    static func submitWhenFinal(
        client: KaspaRpcClient, transaction: Transaction, deadline: TimeInterval
    ) async throws -> String {
        let start = Date()
        while true {
            do {
                return try await client.submit(transaction: transaction)
            } catch let error as RpcError where error.message.contains("not finalized") {
                guard Date().timeIntervalSince(start) < deadline else { throw error }
                try await Task.sleep(nanoseconds: 10_000_000_000)
            }
        }
    }

    // MARK: - Head discovery / recovery

    struct HeadUtxo {
        let outpoint: TransactionOutpoint
        let amount: Sompi
        let entry: UtxoEntry
    }

    static func findHead(client: KaspaRpcClient, address: String) async throws -> HeadUtxo? {
        let utxos = try await client.utxos(addresses: [address]).map(WalletUtxo.init(rpc:))
        return utxos.first(where: { $0.entry.covenantId != nil }).map {
            HeadUtxo(outpoint: $0.outpoint, amount: $0.amount, entry: $0.entry)
        }
    }

    static func awaitHead(
        client: KaspaRpcClient, address: String, outpointTx: Hash32
    ) async throws -> HeadUtxo {
        for _ in 0..<30 {
            if let head = try await findHead(client: client, address: address),
               head.outpoint.transactionId == outpointTx {
                return head
            }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        throw KaspaError.malformed("head UTXO did not appear at \(address)")
    }

    /// Rebuilds the parent transaction from the explorer and proves the
    /// reconstruction by recomputing its id. Sequence/lockTime/gas are not
    /// exposed over REST; our lifecycle only ever uses sequence 0 and a
    /// lock time of 0 or the params' unlock value, so those few candidates
    /// are tried until the id matches.
    static func recoverParent(
        outpoint: TransactionOutpoint,
        layout: CovenantParamsLayout
    ) async throws -> Transaction {
        let rest = KaspaRestClient()
        let restTx = try await rest.transaction(id: outpoint.transactionId.hexString)
        guard let payloadHex = restTx.payload, let payload = Data(hexString: payloadHex),
              let inputs = restTx.inputs, let outputs = restTx.outputs else {
            throw KaspaError.malformed("explorer response lacks payload/inputs/outputs")
        }
        var lockTimeCandidates: [UInt64] = [0]
        if let params = try? layout.decode(payload),
           case let .uint64(unlock)? = params["unlockAt"] {
            lockTimeCandidates.append(unlock)
        }
        // An update's lock time satisfies the PARENT's rules — pull the
        // grandparent payload's unlock value as a candidate too.
        if let grandparentId = inputs.first?.previousOutpointHash,
           let grandparent = try? await rest.transaction(id: grandparentId),
           let gpPayloadHex = grandparent.payload,
           let gpPayload = Data(hexString: gpPayloadHex),
           let gpParams = try? layout.decode(gpPayload),
           case let .uint64(gpUnlock)? = gpParams["unlockAt"] {
            lockTimeCandidates.append(gpUnlock)
        }

        let txInputs = try inputs.map { input -> TransactionInput in
            guard let hash = input.previousOutpointHash,
                  let index = input.previousOutpointIndex else {
                throw KaspaError.malformed("explorer input lacks outpoint")
            }
            return TransactionInput(
                previousOutpoint: TransactionOutpoint(
                    transactionId: try Hash32(hexString: hash), index: UInt32(index.value)
                ),
                signatureScript: Data(hexString: input.signatureScript ?? "") ?? Data(),
                sequence: 0,
                sigOpCount: 0,
                computeBudget: UInt16(input.computeBudget?.value ?? 0)
            )
        }
        let txOutputs = try outputs
            .sorted { ($0.index ?? 0) < ($1.index ?? 0) }
            .map { output -> TransactionOutput in
                guard let scriptHex = output.scriptPublicKey,
                      let script = Data(hexString: scriptHex) else {
                    throw KaspaError.malformed("explorer output lacks script")
                }
                var out = TransactionOutput(
                    value: output.amount, scriptPublicKey: ScriptPublicKey(script: script)
                )
                if let idHex = output.covenantId, let auth = output.covenantAuthorizingInput {
                    out.covenant = CovenantBinding(
                        authorizingInput: UInt16(auth.value),
                        covenantId: try Hash32(hexString: idHex)
                    )
                }
                return out
            }

        for lockTime in lockTimeCandidates {
            let candidate = Transaction(
                version: 1, inputs: txInputs, outputs: txOutputs,
                lockTime: lockTime, payload: payload
            )
            if (try? candidate.id()) == outpoint.transactionId {
                return candidate
            }
        }
        throw KaspaError.malformed("could not reconstruct parent \(outpoint.transactionId.hexString)")
    }

    // MARK: - Genesis

    static func genesis(
        client: KaspaRpcClient,
        key: Secp256k1PrivateKey,
        fundingAddress: Address,
        boxAddress: Address,
        layout: CovenantParamsLayout,
        boxSpk: ScriptPublicKey,
        fundingSpk: ScriptPublicKey
    ) async throws -> (HeadUtxo, Transaction) {
        let funding = try await client.utxos(addresses: [fundingAddress.address])
            .map(WalletUtxo.init(rpc:))
        let total = funding.reduce(Sompi(0)) { $0 + $1.amount }
        try #require(total >= minimumFunding, "fund \(fundingAddress.address) with 1 KAS first")

        // Initial rules: no time lock yet (0), whitelist = home, cap 0.3.
        let params = try layout.encode([
            "flags": .byte(0),
            "unlockAt": .uint64(0),
            "cap": .uint64(initialCap),
            "allowed": .hashSlots([CovenantParamsLayout.hashedSetEntry(fundingSpk)]),
        ])
        var genesis = Transaction(
            version: 1,
            inputs: funding.map {
                TransactionInput(
                    previousOutpoint: $0.outpoint,
                    signatureScript: Data(repeating: 0, count: 66),
                    sequence: 0, sigOpCount: 0, computeBudget: 20
                )
            },
            outputs: [TransactionOutput(value: total, scriptPublicKey: boxSpk)],
            payload: params
        )
        let utxos = funding.map(\.entry)
        let fee = try settleFee(&genesis, utxos: utxos) { tx, fee in
            tx.outputs[0] = tx.outputs[0].withValue(total - fee)
            // Re-derive the id each round: it commits to the output's value.
            tx.outputs[0].covenant = nil
            let id = covenantId(
                genesisOutpoint: funding[0].outpoint, authOutputs: [(0, tx.outputs[0])]
            )
            tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: id)
        }
        var cache = SighashCache()
        for index in genesis.inputs.indices {
            try TransactionSigner.signInputSchnorr(
                &genesis, inputIndex: index, utxos: utxos, privateKey: key, cache: &cache
            )
        }
        try ScriptEngine.assignMinimalComputeBudgets(&genesis, utxos: utxos)
        try verifyAllInputs(genesis, utxos: utxos)
        let txid = try await client.submit(transaction: genesis)
        print("genesis accepted: \(txid) (fee \(fee) sompi)")
        let head = try await awaitHead(
            client: client, address: boxAddress.address, outpointTx: try genesis.id()
        )
        return (head, genesis)
    }

    // MARK: - Spend construction

    static func settleFee(
        _ tx: inout Transaction,
        utxos: [UtxoEntry],
        apply: (inout Transaction, Sompi) throws -> Void
    ) throws -> Sompi {
        let calculator = MassCalculator()
        var fee: Sompi = 0
        for _ in 0..<10 {
            try apply(&tx, fee)
            guard let storage = calculator.storageMass(tx, utxos: utxos) else {
                throw KaspaError.malformed("mass overflow")
            }
            let compute = calculator.computeMass(tx)
            let transient = calculator.transientMass(tx)
            let txMass = max(storage, compute, transient)
            try #require(txMass <= MassCalculator.maxStandardMass, "tx mass \(txMass) over limit")
            let required = MassCalculator.requiredFee(
                computeMass: compute, transactionMass: txMass, feeRate: 100
            )
            if fee >= required { return fee }
            fee = required
        }
        throw KaspaError.malformed("fee did not converge")
    }

    static func signHeadInput(
        _ tx: inout Transaction, head: HeadUtxo, parent: Transaction,
        redeem: Data, key: Secp256k1PrivateKey
    ) throws {
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, utxos: [head.entry], cache: &cache)
        let signature = try key.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        var witness = CovenantWitnessBuilder()
        witness.appendParentParamsProof(prevPayload: parent.payload, restDigest: try parent.v1RestDigest())
        witness.appendOwnerSignature(signature)
        tx.inputs[0].signatureScript = try witness.signatureScript(redeemScript: redeem)
    }

    /// Sign → measure minimal budgets → re-settle fee → re-sign → verify.
    /// For deliberate violations the script cannot execute, so budgets stay
    /// conservative and local verification is skipped — the node judges.
    static func finalize(
        _ tx: inout Transaction, head: HeadUtxo, parent: Transaction,
        redeem: Data, key: Secp256k1PrivateKey,
        deliberateViolation: Bool,
        apply: (inout Transaction, Sompi) throws -> Void
    ) throws {
        if deliberateViolation {
            try apply(&tx, Self.violationFee)
            try signHeadInput(&tx, head: head, parent: parent, redeem: redeem, key: key)
            return
        }
        try signHeadInput(&tx, head: head, parent: parent, redeem: redeem, key: key)
        try ScriptEngine.assignMinimalComputeBudgets(&tx, utxos: [head.entry])
        _ = try settleFee(&tx, utxos: [head.entry], apply: apply)
        try signHeadInput(&tx, head: head, parent: parent, redeem: redeem, key: key)
        try verifyAllInputs(tx, utxos: [head.entry])
    }

    static func headInput(_ head: HeadUtxo, redeem: Data, payloadSize: Int) -> TransactionInput {
        TransactionInput(
            previousOutpoint: head.outpoint,
            signatureScript: Data(repeating: 0, count: CovenantWitnessBuilder.estimatedSize(
                redeemScript: redeem, witnessSizes: [payloadSize, 32, 65]
            )),
            sequence: 0, sigOpCount: 0, computeBudget: 300
        )
    }

    static func makeSpend(
        head: HeadUtxo, parent: Transaction, redeem: Data, key: Secp256k1PrivateKey,
        boxSpk: ScriptPublicKey, amount: Sompi, destination: ScriptPublicKey,
        lockTime: UInt64, payload: Data, deliberateViolation: Bool = false
    ) throws -> Transaction {
        guard let covenantId = head.entry.covenantId else {
            throw KaspaError.malformed("head lacks covenant id")
        }
        var continuation = TransactionOutput(value: head.amount - amount, scriptPublicKey: boxSpk)
        continuation.covenant = CovenantBinding(authorizingInput: 0, covenantId: covenantId)
        var tx = Transaction(
            version: 1,
            inputs: [headInput(head, redeem: redeem, payloadSize: parent.payload.count)],
            outputs: [TransactionOutput(value: amount, scriptPublicKey: destination), continuation],
            lockTime: lockTime,
            payload: payload
        )
        try finalize(
            &tx, head: head, parent: parent, redeem: redeem, key: key,
            deliberateViolation: deliberateViolation
        ) { tx, fee in
            tx.outputs[1] = tx.outputs[1].withValue(head.amount - amount - fee)
            tx.outputs[1].covenant = CovenantBinding(authorizingInput: 0, covenantId: covenantId)
        }
        return tx
    }

    static func makeUpdate(
        head: HeadUtxo, parent: Transaction, redeem: Data, key: Secp256k1PrivateKey,
        boxSpk: ScriptPublicKey, lockTime: UInt64, newPayload: Data
    ) throws -> Transaction {
        guard let covenantId = head.entry.covenantId else {
            throw KaspaError.malformed("head lacks covenant id")
        }
        var continuation = TransactionOutput(value: head.amount, scriptPublicKey: boxSpk)
        continuation.covenant = CovenantBinding(authorizingInput: 0, covenantId: covenantId)
        var tx = Transaction(
            version: 1,
            inputs: [headInput(head, redeem: redeem, payloadSize: parent.payload.count)],
            outputs: [continuation],
            lockTime: lockTime,
            payload: newPayload
        )
        try finalize(
            &tx, head: head, parent: parent, redeem: redeem, key: key, deliberateViolation: false
        ) { tx, fee in
            tx.outputs[0] = tx.outputs[0].withValue(head.amount - fee)
            tx.outputs[0].covenant = CovenantBinding(authorizingInput: 0, covenantId: covenantId)
        }
        return tx
    }

    static func makeClose(
        head: HeadUtxo, parent: Transaction, redeem: Data, key: Secp256k1PrivateKey,
        amount: Sompi, destination: ScriptPublicKey, lockTime: UInt64,
        deliberateViolation: Bool = false
    ) throws -> Transaction {
        var tx = Transaction(
            version: 1,
            inputs: [headInput(head, redeem: redeem, payloadSize: parent.payload.count)],
            outputs: [TransactionOutput(value: amount, scriptPublicKey: destination)],
            lockTime: lockTime,
            payload: Data()
        )
        try finalize(
            &tx, head: head, parent: parent, redeem: redeem, key: key,
            deliberateViolation: deliberateViolation
        ) { tx, fee in
            tx.outputs[0] = tx.outputs[0].withValue(min(amount, head.amount - fee))
        }
        return tx
    }

    static func verifyAllInputs(_ tx: Transaction, utxos: [UtxoEntry]) throws {
        for index in tx.inputs.indices {
            let engine = try ScriptEngine(
                tx: tx, inputIndex: index, utxos: utxos,
                flags: EngineFlags(covenantsEnabled: true)
            )
            try engine.execute()
        }
    }
}

private extension TransactionOutput {
    func withValue(_ value: Sompi) -> TransactionOutput {
        TransactionOutput(value: value, scriptPublicKey: scriptPublicKey, covenant: covenant)
    }
}
