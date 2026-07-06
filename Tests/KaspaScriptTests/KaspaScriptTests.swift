import Foundation
import KaspaAddress
import KaspaCore
import Testing
@testable import KaspaScript

struct ScriptBuilderTests {
    @Test func smallIntCanonicalization() throws {
        var builder = ScriptBuilder()
        try builder.addData(Data()) // → Op0
        try builder.addData(Data([1])) // → Op1
        try builder.addData(Data([16])) // → Op16
        try builder.addData(Data([0x81])) // → Op1Negate
        try builder.addData(Data([17])) // → OpData1 0x11
        #expect(builder.script == Data([0x00, 0x51, 0x60, 0x4f, 0x01, 0x11]))
    }

    @Test func pushOpcodeSelection() throws {
        var builder = ScriptBuilder()
        try builder.addData(Data(repeating: 0xaa, count: 75))
        #expect(builder.script.first == 75) // OpData75

        var builder2 = ScriptBuilder()
        try builder2.addData(Data(repeating: 0xaa, count: 76))
        #expect(Array(builder2.script.prefix(2)) == [Op.pushData1, 76])

        var builder3 = ScriptBuilder()
        try builder3.addData(Data(repeating: 0xaa, count: 300))
        #expect(Array(builder3.script.prefix(3)) == [Op.pushData2, 0x2c, 0x01]) // 300 LE

        var builder4 = ScriptBuilder()
        #expect(throws: KaspaError.self) {
            try builder4.addData(Data(repeating: 0, count: 521))
        }
    }

    @Test func i64Encoding() throws {
        var builder = ScriptBuilder()
        try builder.addI64(0)
        try builder.addI64(1)
        try builder.addI64(16)
        try builder.addI64(-1)
        #expect(builder.script == Data([0x00, 0x51, 0x60, 0x4f]))

        // 17 → minimal number push [0x11]; 255 → [0xff, 0x00] (sign byte);
        // -255 → [0xff, 0x80]; 256 → [0x00, 0x01]
        #expect(ScriptBuilder.scriptNumBytes(17) == Data([0x11]))
        #expect(ScriptBuilder.scriptNumBytes(255) == Data([0xff, 0x00]))
        #expect(ScriptBuilder.scriptNumBytes(-255) == Data([0xff, 0x80]))
        #expect(ScriptBuilder.scriptNumBytes(256) == Data([0x00, 0x01]))
        #expect(ScriptBuilder.scriptNumBytes(-129) == Data([0x81, 0x80]))
    }

    @Test func lockTimePushIsFixedEightBytes() throws {
        var builder = ScriptBuilder()
        try builder.addLockTime(0x0102_0304)
        #expect(builder.script == Data([0x08, 0x04, 0x03, 0x02, 0x01, 0, 0, 0, 0]))
    }
}

struct StandardScriptTests {
    /// Golden pair from the KaspaKeys vectors: address ↔ its SPK.
    static let addressString = "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf"

    @Test func payToPubKeyTemplate() throws {
        let address = try Address(string: Self.addressString)
        let spk = try StandardScripts.payToAddress(address)
        #expect(spk.version == 0)
        #expect(spk.script.count == 34)
        #expect(spk.script.first == Op.data32)
        #expect(spk.script.last == Op.checkSig)
        #expect(spk.script.dropFirst().dropLast() == address.payload)

        // Round-trip back to the address.
        let extracted = try ScriptClass.extractAddress(from: spk, prefix: .mainnet)
        #expect(extracted == address)
    }

    @Test func payToPubKeyECDSATemplate() throws {
        let key = Data(repeating: 0x02, count: 33)
        let spk = try StandardScripts.payToPubKeyECDSA(compressedKey: key)
        #expect(spk.script.count == 35)
        #expect(spk.script.first == Op.data33)
        #expect(spk.script.last == Op.checkSigECDSA)
        #expect(ScriptClass.classify(spk) == .payToPubKeyECDSA(compressedKey: key))
    }

    @Test func payToScriptHashTemplate() throws {
        let redeem = Data([Op.true]) // trivial redeem script
        let spk = StandardScripts.payToScriptHash(redeemScript: redeem)
        #expect(spk.script.count == 35)
        #expect(spk.script.first == Op.blake2b)
        #expect(spk.script.last == Op.equal)

        guard case .payToScriptHash(let hash) = ScriptClass.classify(spk) else {
            Issue.record("expected P2SH classification")
            return
        }
        #expect(hash.count == 32)

        let address = try ScriptClass.extractAddress(from: spk, prefix: .mainnet)
        #expect(address.version == .scriptHash)
    }

    @Test func spkHexUsesBigEndianVersion() throws {
        let spk = ScriptPublicKey(version: 0, script: Data([0xaa, 0xbb]))
        #expect(spk.hexString == "0000aabb")
        let parsed = try ScriptPublicKey(hexString: "0000aabb")
        #expect(parsed == spk)
    }

    @Test func nonStandardClassification() {
        #expect(ScriptClass.classify(ScriptPublicKey(script: Data([Op.true]))) == .nonStandard)
        #expect(ScriptClass.classify(ScriptPublicKey(version: 1, script: Data([Op.data32]) + Data(repeating: 0, count: 32) + Data([Op.checkSig]))) == .nonStandard)
        #expect(throws: KaspaError.self) {
            try ScriptClass.extractAddress(from: ScriptPublicKey(script: Data()), prefix: .mainnet)
        }
    }
}

struct MultisigScriptTests {
    let keys = [
        Data(repeating: 0x11, count: 32),
        Data(repeating: 0x22, count: 32),
        Data(repeating: 0x33, count: 32),
    ]

    @Test func redeemScriptLayout() throws {
        let redeem = try StandardScripts.multisigRedeemScript(xOnlyKeys: keys, required: 2)
        // Op2, then 3 × (OpData32 + key), then Op3, OpCheckMultiSig.
        #expect(redeem.first == Op.smallInt(2))
        #expect(redeem.last == Op.checkMultiSig)
        #expect(redeem.count == 1 + 3 * 33 + 1 + 1)
        #expect(redeem[redeem.index(redeem.endIndex, offsetBy: -2)] == Op.smallInt(3))
    }

    @Test func ecdsaRedeemScript() throws {
        let ecdsaKeys = [Data(repeating: 0x02, count: 33), Data(repeating: 0x03, count: 33)]
        let redeem = try StandardScripts.multisigRedeemScriptECDSA(compressedKeys: ecdsaKeys, required: 1)
        #expect(redeem.last == Op.checkMultiSigECDSA)
    }

    @Test func multisigAddressIsP2SH() throws {
        let address = try StandardScripts.multisigAddress(xOnlyKeys: keys, required: 2, prefix: .mainnet)
        #expect(address.version == .scriptHash)

        // The address must commit to the redeem script hash.
        let redeem = try StandardScripts.multisigRedeemScript(xOnlyKeys: keys, required: 2)
        let spk = StandardScripts.payToScriptHash(redeemScript: redeem)
        #expect(try ScriptClass.extractAddress(from: spk, prefix: .mainnet) == address)
    }

    @Test func rejectsInvalidParameters() {
        #expect(throws: KaspaError.self) {
            try StandardScripts.multisigRedeemScript(xOnlyKeys: keys, required: 4)
        }
        #expect(throws: KaspaError.self) {
            try StandardScripts.multisigRedeemScript(xOnlyKeys: [], required: 1)
        }
        #expect(throws: KaspaError.self) {
            try StandardScripts.multisigRedeemScript(xOnlyKeys: [Data(repeating: 0, count: 33)], required: 1)
        }
    }

    @Test func p2shSignatureScript() throws {
        let redeem = try StandardScripts.multisigRedeemScript(xOnlyKeys: keys, required: 2)
        let fakeSig = Data(repeating: 0xcd, count: 65)
        let sigScript = try StandardScripts.payToScriptHashSignatureScript(
            redeemScript: redeem,
            signatureItems: [fakeSig, fakeSig]
        )
        // Two 65-byte pushes (OpData65 + sig), then the redeem push —
        // the 102-byte redeem script needs OpPushData1 + length (2 bytes).
        #expect(sigScript.first == Op.data65)
        #expect(sigScript.count == 2 * 66 + 2 + redeem.count)
        #expect(sigScript[sigScript.index(sigScript.startIndex, offsetBy: 132)] == Op.pushData1)
    }
}
