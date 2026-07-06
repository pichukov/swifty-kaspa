import Foundation
import KaspaCore
@testable import KaspaScriptEngine

/// Assembles rusty-kaspa's short-form script notation
/// (`crypto/txscript/src/opcodes/macros.rs` `parse_short_form`):
/// decimal integers → canonical number pushes, `0x…` → raw bytes appended
/// verbatim (enables non-minimal encodings), `'str'` → canonical data
/// pushes, everything else → opcode names (optionally `Op`-prefixed,
/// underscores ignored).
enum ShortFormAssembler {
    enum AssemblerError: Error {
        case elementExceedsMaxSize(Int)
        case unknownToken(String)
    }

    static func assemble(_ source: String, covenantsEnabled: Bool) throws -> Data {
        let maxElementSize = covenantsEnabled ? 1_000_000 : 520
        var script: [UInt8] = []

        for line in source.split(separator: "\n", omittingEmptySubsequences: false) {
            let uncommented = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
            for token in uncommented.split(whereSeparator: \.isWhitespace) {
                let token = String(token)
                if let value = Int64(token) {
                    try appendNumber(value, to: &script, maxElementSize: maxElementSize)
                } else if token.hasPrefix("0x"), let raw = Data(hexString: String(token.dropFirst(2))) {
                    script.append(contentsOf: raw)
                } else if token.count >= 2, token.hasPrefix("'"), token.hasSuffix("'") {
                    try appendData(Array(token.dropFirst().dropLast().utf8), to: &script, maxElementSize: maxElementSize)
                } else if let code = opcode(named: token) {
                    script.append(code)
                } else {
                    throw AssemblerError.unknownToken(token)
                }
            }
        }
        return Data(script)
    }

    private static func appendNumber(_ value: Int64, to script: inout [UInt8], maxElementSize: Int) throws {
        if value == Int64.min {
            // rusty `add_i64_min`: 9-byte sign-magnitude encoding.
            try appendData([0, 0, 0, 0, 0, 0, 0, 0x80, 0x80], to: &script, maxElementSize: maxElementSize)
        } else if value == 0 {
            script.append(0x00)
        } else if value == -1 {
            script.append(0x4f)
        } else if (1...16).contains(value) {
            script.append(0x51 + UInt8(value - 1))
        } else {
            try appendData(try ScriptNumber.serialize(value), to: &script, maxElementSize: maxElementSize)
        }
    }

    private static func appendData(_ data: [UInt8], to script: inout [UInt8], maxElementSize: Int) throws {
        guard data.count <= maxElementSize else {
            throw AssemblerError.elementExceedsMaxSize(data.count)
        }
        switch data.count {
        case 0:
            script.append(0x00)
        case 1 where (1...16).contains(data[0]):
            script.append(0x51 + data[0] - 1)
        case 1 where data[0] == 0x81:
            script.append(0x4f)
        case ...75:
            script.append(UInt8(data.count))
            script.append(contentsOf: data)
        case ...255:
            script.append(0x4c)
            script.append(UInt8(data.count))
            script.append(contentsOf: data)
        case ...65535:
            script.append(0x4d)
            script.append(UInt8(truncatingIfNeeded: data.count))
            script.append(UInt8(truncatingIfNeeded: data.count >> 8))
            script.append(contentsOf: data)
        default:
            script.append(0x4e)
            for shift in stride(from: 0, to: 32, by: 8) {
                script.append(UInt8(truncatingIfNeeded: data.count >> shift))
            }
            script.append(contentsOf: data)
        }
    }

    private static func opcode(named token: String) -> UInt8? {
        let normalized = token.uppercased().replacingOccurrences(of: "_", with: "")
        let stripped = normalized.hasPrefix("OP") ? String(normalized.dropFirst(2)) : normalized
        return names[stripped] ?? names[normalized]
    }

    /// Primary rusty opcode names, `Op` prefix stripped, uppercased.
    private static let names: [String: UInt8] = {
        var table: [String: UInt8] = [
            "FALSE": 0x00, "0": 0x00,
            "PUSHDATA1": 0x4c, "PUSHDATA2": 0x4d, "PUSHDATA4": 0x4e,
            "1NEGATE": 0x4f, "RESERVED": 0x50, "TRUE": 0x51,
            "NOP": 0x61, "VER": 0x62, "IF": 0x63, "NOTIF": 0x64,
            "VERIF": 0x65, "VERNOTIF": 0x66, "ELSE": 0x67, "ENDIF": 0x68,
            "VERIFY": 0x69, "RETURN": 0x6a,
            "TOALTSTACK": 0x6b, "FROMALTSTACK": 0x6c,
            "2DROP": 0x6d, "2DUP": 0x6e, "3DUP": 0x6f, "2OVER": 0x70,
            "2ROT": 0x71, "2SWAP": 0x72, "IFDUP": 0x73, "DEPTH": 0x74,
            "DROP": 0x75, "DUP": 0x76, "NIP": 0x77, "OVER": 0x78,
            "PICK": 0x79, "ROLL": 0x7a, "ROT": 0x7b, "SWAP": 0x7c, "TUCK": 0x7d,
            "CAT": 0x7e, "SUBSTR": 0x7f, "LEFT": 0x80, "RIGHT": 0x81, "SIZE": 0x82,
            "INVERT": 0x83, "AND": 0x84, "OR": 0x85, "XOR": 0x86,
            "EQUAL": 0x87, "EQUALVERIFY": 0x88, "RESERVED1": 0x89, "RESERVED2": 0x8a,
            "1ADD": 0x8b, "1SUB": 0x8c, "2MUL": 0x8d, "2DIV": 0x8e,
            "NEGATE": 0x8f, "ABS": 0x90, "NOT": 0x91, "0NOTEQUAL": 0x92,
            "ADD": 0x93, "SUB": 0x94, "MUL": 0x95, "DIV": 0x96, "MOD": 0x97,
            "LSHIFT": 0x98, "RSHIFT": 0x99,
            "BOOLAND": 0x9a, "BOOLOR": 0x9b, "NUMEQUAL": 0x9c, "NUMEQUALVERIFY": 0x9d,
            "NUMNOTEQUAL": 0x9e, "LESSTHAN": 0x9f, "GREATERTHAN": 0xa0,
            "LESSTHANOREQUAL": 0xa1, "GREATERTHANOREQUAL": 0xa2,
            "MIN": 0xa3, "MAX": 0xa4, "WITHIN": 0xa5,
            "ZKPRECOMPILE": 0xa6, "BLAKE2BWITHKEY": 0xa7, "SHA256": 0xa8,
            "CHECKMULTISIGECDSA": 0xa9, "BLAKE2B": 0xaa, "CHECKSIGECDSA": 0xab,
            "CHECKSIG": 0xac, "CHECKSIGVERIFY": 0xad,
            "CHECKMULTISIG": 0xae, "CHECKMULTISIGVERIFY": 0xaf,
            "CHECKLOCKTIMEVERIFY": 0xb0, "CHECKSEQUENCEVERIFY": 0xb1,
            "TXVERSION": 0xb2, "TXINPUTCOUNT": 0xb3, "TXOUTPUTCOUNT": 0xb4,
            "TXLOCKTIME": 0xb5, "TXSUBNETID": 0xb6, "TXGAS": 0xb7,
            "TXPAYLOADSUBSTR": 0xb8, "TXINPUTINDEX": 0xb9,
            "OUTPOINTTXID": 0xba, "OUTPOINTINDEX": 0xbb,
            "TXINPUTSCRIPTSIGSUBSTR": 0xbc, "TXINPUTSEQ": 0xbd,
            "TXINPUTAMOUNT": 0xbe, "TXINPUTSPK": 0xbf,
            "TXINPUTDAASCORE": 0xc0, "TXINPUTISCOINBASE": 0xc1,
            "TXOUTPUTAMOUNT": 0xc2, "TXOUTPUTSPK": 0xc3,
            "TXPAYLOADLEN": 0xc4, "TXINPUTSPKLEN": 0xc5, "TXINPUTSPKSUBSTR": 0xc6,
            "TXOUTPUTSPKLEN": 0xc7, "TXOUTPUTSPKSUBSTR": 0xc8,
            "TXINPUTSCRIPTSIGLEN": 0xc9, "UNKNOWN202": 0xca,
            "AUTHOUTPUTCOUNT": 0xcb, "AUTHOUTPUTIDX": 0xcc,
            "NUM2BIN": 0xcd, "BIN2NUM": 0xce,
            "INPUTCOVENANTID": 0xcf, "COVINPUTCOUNT": 0xd0, "COVINPUTIDX": 0xd1,
            "COVOUTPUTCOUNT": 0xd2, "COVOUTPUTIDX": 0xd3,
            "CHAINBLOCKSEQCOMMIT": 0xd4, "OUTPUTCOVENANTID": 0xd5,
            "OUTPUTAUTHORIZINGINPUT": 0xd6,
            "CHECKSIGFROMSTACK": 0xd7, "CHECKSIGFROMSTACKECDSA": 0xd8,
            "BLAKE3": 0xd9, "BLAKE3WITHKEY": 0xda,
        ]
        for n in 1...75 {
            table["DATA\(n)"] = UInt8(n)
        }
        for n in 2...16 {
            table["\(n)"] = 0x51 + UInt8(n - 1)
        }
        return table
    }()
}
