import Foundation
import KaspaCore
import KaspaScript
import KaspaTransaction
import Testing
@testable import KaspaScriptEngine

/// Runs the rusty-kaspa reference script corpus
/// (`crypto/txscript/test-data/script_tests*.json`, ~1800 rows) against the
/// Swift engine — row format `[sigScript, scriptPubKey, flags,
/// expectedError, comment?]` in short-form notation, executed through the
/// same v1 spending-transaction harness as the Rust tests.
struct ScriptCorpusTests {
    // MARK: Harness (rusty `create_spending_transaction` / `run_test`)

    static func spendingContext(scriptPublicKey: ScriptPublicKey) throws -> (tx: Transaction, utxos: [UtxoEntry]) {
        let coinbase = Transaction(
            version: 1,
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: .zero, index: 0xffff_ffff),
                    signatureScript: Data([0, 0]),
                    sequence: .max,
                    sigOpCount: 20
                )
            ],
            outputs: [TransactionOutput(value: 0, scriptPublicKey: scriptPublicKey)]
        )
        let tx = Transaction(
            version: 1,
            inputs: [
                TransactionInput(
                    previousOutpoint: TransactionOutpoint(transactionId: try coinbase.id(), index: 0),
                    signatureScript: Data(), // patched per row
                    sequence: .max,
                    sigOpCount: 20
                )
            ],
            outputs: [TransactionOutput(value: 0, scriptPublicKey: ScriptPublicKey(version: 0, script: Data()))]
        )
        let utxos = [UtxoEntry(amount: 0, scriptPublicKey: scriptPublicKey, blockDaaScore: 0, isCoinbase: true)]
        return (tx, utxos)
    }

    /// Mock accessor matching the Rust corpus harness constants.
    struct MockSeqCommitAccessor: SeqCommitAccessor {
        static let inputBlock: Hash32 = {
            var bytes = [UInt8](repeating: UInt8(ascii: "f"), count: 32)
            bytes.replaceSubrange(0..<11, with: Array("input_block".utf8))
            return Hash32(unchecked: Data(bytes))
        }()

        static let outputRoot: Hash32 = {
            var bytes = [UInt8](repeating: UInt8(ascii: "f"), count: 32)
            bytes.replaceSubrange(0..<16, with: Array("output_root_hash".utf8))
            return Hash32(unchecked: Data(bytes))
        }()

        func isChainAncestorFromPov(_ blockHash: Hash32) -> Bool? {
            blockHash == Self.inputBlock ? true : nil
        }

        func seqCommitmentWithinDepth(_ blockHash: Hash32) -> Hash32? {
            blockHash == Self.inputBlock ? Self.outputRoot : nil
        }
    }

    static func run(sigScript: String, scriptPubKey: String, covenantsEnabled: Bool) -> [String] {
        let flags = EngineFlags(covenantsEnabled: covenantsEnabled)
        do {
            let signature = try ShortFormAssembler.assemble(sigScript, covenantsEnabled: covenantsEnabled)
            let spk = ScriptPublicKey(
                version: 0,
                script: try ShortFormAssembler.assemble(scriptPubKey, covenantsEnabled: covenantsEnabled)
            )
            var (tx, utxos) = try Self.spendingContext(scriptPublicKey: spk)
            tx.inputs[0].signatureScript = signature
            let engine = try ScriptEngine(
                tx: tx,
                inputIndex: 0,
                utxos: utxos,
                flags: flags,
                seqCommitAccessor: covenantsEnabled ? MockSeqCommitAccessor() : nil
            )
            try engine.execute()
            return ["OK"]
        } catch let error as ScriptError {
            return corpusNames(for: error)
        } catch is ShortFormAssembler.AssemblerError {
            return ["PUSH_SIZE"] // rusty maps builder ElementExceedsMaxSize
        } catch {
            return []
        }
    }

    /// Expected-error names per Swift error, mirroring the Rust harness
    /// `result_name` mapping exactly.
    static func corpusNames(for error: ScriptError) -> [String] {
        switch error {
        case .numberTooBig, .serializationError:
            ["UNKNOWN_ERROR"]
        case .pubKeyFormat, .invalidPubkey:
            ["PUBKEYFORMAT"]
        case .evalFalse:
            ["EVAL_FALSE"]
        case .emptyStack:
            ["EMPTY_STACK", "EVAL_FALSE", "UNBALANCED_CONDITIONAL", "INVALID_ALTSTACK_OPERATION"]
        case .nullFail:
            ["NULLFAIL"]
        case .invalidSigHashType:
            ["SIG_HASHTYPE"]
        case .signatureScriptNotPushOnly:
            ["SIG_PUSHONLY"]
        case .cleanStack:
            ["CLEANSTACK"]
        case .opcodeReserved, .malformedPush, .invalidOpcode:
            ["BAD_OPCODE"]
        case .unbalancedConditional, .invalidState("condition stack empty"):
            ["UNBALANCED_CONDITIONAL"]
        case .earlyReturn:
            ["OP_RETURN"]
        case .verifyError:
            ["VERIFY", "EQUALVERIFY"]
        case .invalidStackOperation:
            ["INVALID_STACK_OPERATION", "INVALID_ALTSTACK_OPERATION"]
        case .invalidState("pick at an invalid location"),
             .invalidState("roll at an invalid location"):
            ["INVALID_STACK_OPERATION"]
        case .outOfBoundsSubstring, .invalidIndex, .invalidRange:
            ["UNKNOWN_ERROR"]
        case .opcodeDisabled:
            ["DISABLED_OPCODE"]
        case .elementTooBig:
            ["PUSH_SIZE"]
        case .tooManyOperations:
            ["OP_COUNT"]
        case .stackSizeExceeded:
            ["STACK_SIZE"]
        case .invalidPubKeyCount:
            ["PUBKEY_COUNT"]
        case .invalidSignatureCount:
            ["SIG_COUNT"]
        case .notMinimalData:
            ["MINIMALDATA", "UNKNOWN_ERROR"]
        case .unsatisfiedLockTime:
            ["UNSATISFIED_LOCKTIME"]
        case .invalidState("expected boolean"):
            ["MINIMALIF"]
        case .invalidState:
            ["UNKNOWN_ERROR"]
        case .scriptSize:
            ["SCRIPT_SIZE"]
        case .authInputOutOfBounds, .wrongGenesisCovenantId, .invalidAuthCovOutIndex,
             .invalidCovInputIndex, .invalidCovOutputIndex:
            ["UNKNOWN_ERROR"]
        case .invalidSignature:
            ["INVALID_SIG"]
        default:
            []
        }
    }

    // MARK: Corpus loading

    struct CorpusRow {
        let sigScript: String
        let scriptPubKey: String
        let expected: String
        let comment: String
    }

    static func loadCorpus(_ name: String) throws -> [CorpusRow] {
        let url = try #require(Bundle.module.url(forResource: "Corpus/\(name)", withExtension: "json"))
        let rows = try JSONDecoder().decode([[String]].self, from: Data(contentsOf: url))
        return rows.compactMap { row in
            guard row.count >= 4 else { return nil } // single-element comment rows
            return CorpusRow(
                sigScript: row[0],
                scriptPubKey: row[1],
                expected: row[3],
                comment: row.count > 4 ? row[4] : ""
            )
        }
    }

    private func runCorpus(_ name: String, covenantsEnabled: Bool) throws {
        var failures: [String] = []
        var executed = 0
        for row in try Self.loadCorpus(name) {
            executed += 1
            let results = Self.run(
                sigScript: row.sigScript, scriptPubKey: row.scriptPubKey, covenantsEnabled: covenantsEnabled
            )
            if results.contains(row.expected) == false {
                failures.append(
                    "[\(row.sigScript)] [\(row.scriptPubKey)] expected \(row.expected), got \(results) \(row.comment)"
                )
            }
        }
        #expect(executed > 800, "corpus \(name) should contain hundreds of rows")
        let report = "\(failures.count) corpus mismatches:\n" + failures.prefix(25).joined(separator: "\n")
        #expect(failures.isEmpty, Comment(rawValue: report))
    }

    @Test func preCovenantsCorpus() throws {
        try runCorpus("script_tests", covenantsEnabled: false)
    }

    @Test func covenantsCorpus() throws {
        try runCorpus("script_tests_covenants", covenantsEnabled: true)
    }
}
