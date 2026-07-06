import Foundation
import KaspaAddress
import KaspaCore
import KaspaCrypto
import KaspaHashing
import KaspaScript
import KaspaTransaction

/// KRC-20 fungible-token support (Kasplex inscription meta-protocol).
///
/// KRC-20 is **not** a consensus feature: operations are JSON inscriptions
/// embedded in a P2SH commit/reveal pair and interpreted off-chain by the
/// Kasplex indexer (balances live there — see ``KasplexClient``, not in the
/// UTXO set). The envelope rides in a never-executed `OP_FALSE OP_IF … OP_ENDIF`
/// branch of the redeem script:
///
/// ```text
/// <x-only pubkey> OP_CHECKSIG
/// OP_FALSE OP_IF "kasplex" 0 <operation JSON> OP_ENDIF
/// ```
///
/// Flow: (1) **commit** — pay ``defaultCommitAmount`` to the P2SH address of
/// the redeem script; (2) **reveal** — spend that UTXO with
/// `<signature> <redeem script>`, paying the operation's protocol fee as
/// excess transaction fee.
public enum Krc20 {
    /// How a token is addressed: mint-mode tokens by their unique 4–6
    /// letter ticker, issue-mode tokens (DaaScore ≥ 110 165 000) by their
    /// contract address — the deploy transaction id.
    public enum TokenReference: Sendable, Equatable {
        /// A mint-mode token addressed by its 4–6 letter ticker.
        case tick(String)
        /// An issue-mode token addressed by its contract address (deploy txid).
        case contract(String)

        var fieldName: String {
            switch self {
            case .tick: "tick"
            case .contract: "ca"
            }
        }

        /// The underlying ticker or contract-address string.
        public var identifier: String {
            switch self {
            case let .tick(tick), let .contract(tick):
                tick
            }
        }
    }

    /// A KRC-20 operation. All token amounts are integer strings in the
    /// token's base units (`dec` decimals, default 8 — sompi-like).
    public enum Operation: Sendable, Equatable {
        /// Deploys a mint-mode token: `max` total supply, `lim` per mint.
        case deploy(
            tick: String,
            maxSupply: UInt64,
            mintLimit: UInt64,
            decimals: UInt8? = nil,
            preAllocation: UInt64? = nil,
            to: String? = nil
        )
        /// Deploys an **issue-mode** token: the owner issues supply on
        /// demand. `name` is 4–6 letters and — unlike ticks — may
        /// duplicate; the deploy transaction id becomes the contract
        /// address. `maxSupply` 0 means unlimited.
        case deployIssue(
            name: String,
            maxSupply: UInt64,
            decimals: UInt8? = nil,
            preAllocation: UInt64? = nil,
            to: String? = nil
        )
        /// Mints the deploy's `lim` to `to` (defaults to the sender).
        case mint(tick: String, to: String? = nil)
        /// Issue-mode: the owner issues `amount` (capped at `max`).
        case issue(contract: String, amount: UInt64, to: String? = nil)
        /// Transfers `amount` base units to `to`.
        case transfer(tick: String, amount: UInt64, to: String, memo: String? = nil)
        /// Transfers an issue-mode token by contract address.
        case transferContract(contract: String, amount: UInt64, to: String, memo: String? = nil)
        /// Burns `amount` from the sender's balance.
        case burn(token: TokenReference, amount: UInt64)
        /// Transfers token ownership (owner only). Sending to the
        /// black-hole address surrenders ownership permanently.
        case chown(token: TokenReference, to: String)
        /// Issue-mode owner blacklists (`add: true`) or un-blacklists an
        /// address.
        case blacklist(contract: String, add: Bool, to: String)
        /// Marketplace: locks `amount` for sale (the reveal's first output
        /// must be a matching `send` envelope with the same pubkey).
        case list(token: TokenReference, amount: UInt64)
        /// Marketplace: completes (two outputs — KAS receiver, token
        /// receiver) or cancels (single output) a listed order.
        case send(token: TokenReference)

        /// The token identifier — ticker or contract address.
        public var tick: String {
            switch self {
            case let .deploy(tick, _, _, _, _, _), let .mint(tick, _), let .transfer(tick, _, _, _):
                tick
            case let .deployIssue(name, _, _, _, _):
                name
            case let .issue(contract, _, _), let .transferContract(contract, _, _, _),
                 let .blacklist(contract, _, _):
                contract
            case let .burn(token, _), let .chown(token, _), let .list(token, _), let .send(token):
                token.identifier
            }
        }

        /// Minimum protocol fee, paid as excess fee of the reveal
        /// transaction (burned to miners): deploys 1000 KAS; mint,
        /// blacklist-add and list 1 KAS; everything else none. Transfers
        /// and issues to a never-used address additionally need 1 KAS
        /// (situational — add it to the reveal fee yourself).
        public var protocolFee: Sompi {
            switch self {
            case .deploy, .deployIssue: 1000 * KaspaUnit.sompiPerKaspa
            case .mint, .list: 1 * KaspaUnit.sompiPerKaspa
            case let .blacklist(_, add, _): add ? 1 * KaspaUnit.sompiPerKaspa : 0
            case .issue, .transfer, .transferContract, .burn, .chown, .send: 0
            }
        }

        /// The inscription JSON (compact, fixed field order, per the
        /// Kasplex byte-level consistency rules).
        public var inscriptionJSON: Data {
            var fields: [(String, String)] = [("p", "krc-20")]
            switch self {
            case let .deploy(tick, maxSupply, mintLimit, decimals, preAllocation, to):
                fields.append(("op", "deploy"))
                fields.append(("tick", tick))
                fields.append(("max", String(maxSupply)))
                fields.append(("lim", String(mintLimit)))
                if let preAllocation { fields.append(("pre", String(preAllocation))) }
                if let decimals { fields.append(("dec", String(decimals))) }
                if let to { fields.append(("to", to)) }
            case let .deployIssue(name, maxSupply, decimals, preAllocation, to):
                fields.append(("op", "deploy"))
                fields.append(("mod", "issue"))
                fields.append(("name", name))
                fields.append(("max", String(maxSupply)))
                if let preAllocation { fields.append(("pre", String(preAllocation))) }
                if let decimals { fields.append(("dec", String(decimals))) }
                if let to { fields.append(("to", to)) }
            case let .mint(tick, to):
                fields.append(("op", "mint"))
                fields.append(("tick", tick))
                if let to { fields.append(("to", to)) }
            case let .issue(contract, amount, to):
                fields.append(("op", "issue"))
                fields.append(("ca", contract))
                fields.append(("amt", String(amount)))
                if let to { fields.append(("to", to)) }
            case let .transfer(tick, amount, to, memo):
                fields.append(("op", "transfer"))
                fields.append(("tick", tick))
                fields.append(("amt", String(amount)))
                fields.append(("to", to))
                if let memo { fields.append(("memo", memo)) }
            case let .transferContract(contract, amount, to, memo):
                fields.append(("op", "transfer"))
                fields.append(("ca", contract))
                fields.append(("amt", String(amount)))
                fields.append(("to", to))
                if let memo { fields.append(("memo", memo)) }
            case let .burn(token, amount):
                fields.append(("op", "burn"))
                fields.append((token.fieldName, token.identifier))
                fields.append(("amt", String(amount)))
            case let .chown(token, to):
                fields.append(("op", "chown"))
                fields.append((token.fieldName, token.identifier))
                fields.append(("to", to))
            case let .blacklist(contract, add, to):
                fields.append(("op", "blacklist"))
                fields.append(("ca", contract))
                fields.append(("mod", add ? "add" : "remove"))
                fields.append(("to", to))
            case let .list(token, amount):
                fields.append(("op", "list"))
                fields.append((token.fieldName, token.identifier))
                fields.append(("amt", String(amount)))
            case let .send(token):
                fields.append(("op", "send"))
                fields.append((token.fieldName, token.identifier))
            }
            let body = fields
                .map { "\"\($0)\":\"\(Self.escape($1))\"" }
                .joined(separator: ",")
            return Data("{\(body)}".utf8)
        }

        private static func escape(_ value: String) -> String {
            value
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
        }
    }

    /// Commit output value covering the reveal transaction's mass + dust
    /// (0.3 KAS — the value the reference apps use; not a protocol fee).
    public static let defaultCommitAmount: Sompi = 30_000_000

    /// The Kasplex protocol namespace pushed inside the envelope.
    public static let protocolNamespace = Data("kasplex".utf8)

    // MARK: Envelope

    /// The redeem script committing to `operation`, spendable by `xOnlyKey`.
    public static func redeemScript(xOnlyKey: Data, operation: Operation) throws -> Data {
        var builder = ScriptBuilder()
        try builder.addData(xOnlyKey)
        builder.addOp(Op.checkSig)
        builder.addOp(Op.false)
        builder.addOp(Op.if)
        try builder.addData(protocolNamespace)
        try builder.addI64(0)
        try builder.addData(operation.inscriptionJSON)
        builder.addOp(Op.endIf)
        return builder.drain()
    }

    /// P2SH script public key of the commit output.
    public static func commitScriptPublicKey(redeemScript: Data) -> ScriptPublicKey {
        StandardScripts.payToScriptHash(redeemScript: redeemScript)
    }

    /// The commit address (P2SH of the redeem script).
    public static func commitAddress(redeemScript: Data, prefix: AddressPrefix) throws -> Address {
        try Address(
            prefix: prefix,
            version: .scriptHash,
            payload: Blake2b.hash256(redeemScript)
        )
    }

    /// Recognizes a KRC-20 reveal input by its signature script and returns
    /// the embedded operation JSON, if any.
    public static func inscription(inSignatureScript signatureScript: Data) -> Data? {
        // The redeem script is the final push; scan pushes for the envelope.
        var cursor = 0
        let bytes = Array(signatureScript)
        var lastPush: [UInt8]?
        while cursor < bytes.count {
            guard let (code, data, next) = parsePush(bytes, at: cursor) else { return nil }
            if code >= 0x01 && code <= 0x4e { lastPush = data }
            cursor = next
        }
        guard let redeem = lastPush else { return nil }
        return inscription(inRedeemScript: Data(redeem))
    }

    /// Extracts the operation JSON from a redeem script if it matches the
    /// Kasplex envelope shape.
    public static func inscription(inRedeemScript redeemScript: Data) -> Data? {
        let bytes = Array(redeemScript)
        var cursor = 0
        var pushes: [[UInt8]] = []
        var opcodes: [UInt8] = []
        while cursor < bytes.count {
            guard let (code, data, next) = parsePush(bytes, at: cursor) else { return nil }
            opcodes.append(code)
            if code >= 0x01 && code <= 0x4e { pushes.append(data) }
            cursor = next
        }
        // Expected: <key> CHECKSIG FALSE IF <"kasplex"> 0 <json> ENDIF
        guard pushes.count == 3,
              pushes[1] == Array(protocolNamespace),
              opcodes.contains(Op.checkSig),
              opcodes.contains(Op.if),
              opcodes.contains(Op.endIf)
        else { return nil }
        return Data(pushes[2])
    }

    private static func parsePush(_ bytes: [UInt8], at cursor: Int) -> (code: UInt8, data: [UInt8], next: Int)? {
        let code = bytes[cursor]
        var index = cursor + 1

        func take(_ count: Int) -> [UInt8]? {
            guard bytes.count - index >= count else { return nil }
            defer { index += count }
            return Array(bytes[index..<index + count])
        }

        switch code {
        case 0x01...0x4b:
            guard let data = take(Int(code)) else { return nil }
            return (code, data, index)
        case Op.pushData1:
            guard let length = take(1), let data = take(Int(length[0])) else { return nil }
            return (code, data, index)
        case Op.pushData2:
            guard let length = take(2) else { return nil }
            guard let data = take(Int(length[0]) | Int(length[1]) << 8) else { return nil }
            return (code, data, index)
        case Op.pushData4:
            guard let length = take(4) else { return nil }
            let count = length.enumerated().reduce(0) { $0 | Int($1.element) << (8 * $1.offset) }
            guard let data = take(count) else { return nil }
            return (code, data, index)
        default:
            return (code, [], index)
        }
    }
}

/// Builds the two KRC-20 transactions. The commit is an ordinary payment to
/// the envelope's P2SH address; the reveal spends it (plus funding UTXOs for
/// the protocol fee) back to the destination address.
public struct Krc20TransactionBuilder: Sendable {
    /// KIP-9 mass calculator used for compute and storage mass.
    public let massCalculator: MassCalculator
    /// Fee rate in sompi per gram (≥ 1).
    public let feeRate: Double

    /// Creates a KRC-20 builder with a mass calculator and fee rate.
    ///
    /// - Parameters:
    ///   - massCalculator: KIP-9 mass calculator; defaults to mainnet parameters.
    ///   - feeRate: Sompi per gram; clamped to a minimum of 1.
    public init(massCalculator: MassCalculator = .mainnet, feeRate: Double = 1.0) {
        self.massCalculator = massCalculator
        self.feeRate = max(feeRate, 1.0)
    }

    /// The commit: pays `amount` to the envelope's P2SH address.
    public func buildCommit(
        redeemScript: Data,
        amount: Sompi = Krc20.defaultCommitAmount,
        available: [WalletUtxo],
        changeAddress: Address
    ) throws -> TransactionBuilder.BuiltTransaction {
        let commitAddress = try Krc20.commitAddress(
            redeemScript: redeemScript,
            prefix: changeAddress.prefix
        )
        return try TransactionBuilder(massCalculator: massCalculator, feeRate: feeRate).build(
            payments: [.init(address: commitAddress, amount: amount)],
            available: available,
            changeAddress: changeAddress
        )
    }

    /// The reveal: spends the commit UTXO (input 0) plus any funding UTXOs
    /// needed for the protocol fee, sending the remainder to `destination`.
    /// Sign with ``Krc20Signer/signReveal(_:utxos:redeemScript:inscriptionKey:fundingKeys:)``.
    public func buildReveal(
        commit: WalletUtxo,
        redeemScript: Data,
        operation: Krc20.Operation,
        funding: [WalletUtxo] = [],
        destination: Address
    ) throws -> TransactionBuilder.BuiltTransaction {
        let protocolFee = operation.protocolFee
        // Smallest output worth creating (mirror TransactionBuilder's
        // dust-folding threshold).
        let minimumOutput: Sompi = 100_000

        // sig(65-byte push) + canonical push of the redeem script.
        let revealSigScriptSize = 66 + pushSize(redeemScript.count)

        var fee: Sompi = 0
        for _ in 0..<25 {
            let required = protocolFee + fee + minimumOutput
            var selected: [WalletUtxo] = []
            if commit.amount < required {
                guard let extra = CoinSelection.largestFirst(from: funding, target: required - commit.amount) else {
                    throw KaspaError.malformed(
                        "insufficient funds for KRC-20 \(operation.tick) reveal: need \(required) sompi"
                    )
                }
                selected = extra
            }

            let inputTotal = commit.amount + selected.reduce(Sompi(0)) { $0 + $1.amount }
            let outputValue = inputTotal - protocolFee - fee
            guard outputValue >= minimumOutput else {
                fee += minimumOutput
                continue
            }

            var inputs = [
                TransactionInput(
                    previousOutpoint: commit.outpoint,
                    signatureScript: Data(repeating: 0, count: revealSigScriptSize),
                    sequence: 0,
                    sigOpCount: 1
                )
            ]
            inputs.append(contentsOf: selected.map {
                TransactionInput(
                    previousOutpoint: $0.outpoint,
                    signatureScript: Data(repeating: 0, count: 66),
                    sequence: 0,
                    sigOpCount: 1
                )
            })
            var tx = Transaction(
                inputs: inputs,
                outputs: [
                    TransactionOutput(
                        value: outputValue,
                        scriptPublicKey: try StandardScripts.payToAddress(destination)
                    )
                ]
            )
            let utxos = [commit.entry] + selected.map(\.entry)

            guard let storageMass = massCalculator.storageMass(tx, utxos: utxos) else {
                throw KaspaError.malformed("transaction mass overflow")
            }
            let computeMass = massCalculator.computeMass(tx)
            let feeMass = max(computeMass, storageMass)
            guard feeMass <= MassCalculator.maxStandardMass else {
                throw KaspaError.malformed("reveal transaction mass \(feeMass) exceeds standard limit")
            }

            let massFee = MassCalculator.requiredFee(
                computeMass: computeMass, transactionMass: feeMass, feeRate: feeRate
            )
            if fee >= massFee {
                tx.mass = storageMass
                return TransactionBuilder.BuiltTransaction(
                    transaction: tx,
                    utxos: utxos,
                    fee: protocolFee + fee,
                    changeAmount: outputValue,
                    mass: feeMass
                )
            }
            fee = massFee
        }
        throw KaspaError.malformed("KRC-20 reveal fee estimation did not converge")
    }

    private func pushSize(_ dataLength: Int) -> Int {
        switch dataLength {
        case ...75: 1 + dataLength
        case ...255: 2 + dataLength
        default: 3 + dataLength
        }
    }
}

/// Signs KRC-20 reveal transactions: input 0 is the P2SH envelope spend
/// (`<sig> <redeem script>`), remaining inputs are standard P2PK spends.
public enum Krc20Signer {
    /// Signs a reveal transaction in place.
    ///
    /// Input 0 is signed as the P2SH envelope spend using `inscriptionKey` and
    /// `redeemScript`; each remaining input is matched to a funding key by its
    /// locking script (Schnorr P2PK or ECDSA) and signed accordingly.
    ///
    /// - Parameters:
    ///   - tx: The reveal transaction to sign, mutated in place.
    ///   - utxos: UTXO entries parallel to `tx.inputs`.
    ///   - redeemScript: The KRC-20 envelope redeem script committed at input 0.
    ///   - inscriptionKey: Private key controlling the commit output.
    ///   - fundingKeys: Private keys for any additional funding inputs.
    /// - Throws: ``KaspaError/malformed(_:)`` if a funding input has no matching key.
    public static func signReveal(
        _ tx: inout Transaction,
        utxos: [UtxoEntry],
        redeemScript: Data,
        inscriptionKey: Secp256k1PrivateKey,
        fundingKeys: [Secp256k1PrivateKey] = []
    ) throws {
        var cache = SighashCache()
        let digest = try Sighash.schnorrSignatureHash(tx: tx, inputIndex: 0, utxos: utxos, cache: &cache)
        let signature = try inscriptionKey.schnorrSign(digest) + Data([SigHashType.all.rawValue])
        tx.inputs[0].signatureScript = try StandardScripts.payToScriptHashSignatureScript(
            redeemScript: redeemScript,
            signatureItems: [signature]
        )

        guard fundingKeys.isEmpty == false else { return }
        var keyByScript: [Data: (key: Secp256k1PrivateKey, ecdsa: Bool)] = [:]
        for key in fundingKeys {
            let publicKey = key.publicKey
            keyByScript[try StandardScripts.payToPubKey(xOnlyKey: Data(publicKey.xOnlyBytes)).script] = (key, false)
            keyByScript[try StandardScripts.payToPubKeyECDSA(compressedKey: publicKey.compressedBytes).script] = (key, true)
        }
        for index in tx.inputs.indices.dropFirst() {
            guard let match = keyByScript[utxos[index].scriptPublicKey.script] else {
                throw KaspaError.malformed("no signing key for KRC-20 funding input \(index)")
            }
            if match.ecdsa {
                try TransactionSigner.signInputEcdsa(
                    &tx, inputIndex: index, utxos: utxos, privateKey: match.key, cache: &cache
                )
            } else {
                try TransactionSigner.signInputSchnorr(
                    &tx, inputIndex: index, utxos: utxos, privateKey: match.key, cache: &cache
                )
            }
        }
    }
}
