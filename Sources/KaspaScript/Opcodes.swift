import Foundation

/// Kaspa txscript opcodes (rusty-kaspa v2.0.1
/// `crypto/txscript/src/opcodes/mod.rs`).
///
/// Byte values match the Rust `codes` module exactly, including the
/// Toccata/Covenants++ introspection, covenant and ZK opcodes (0xa6,
/// 0xb2–0xda). Covenant-gated opcodes are only valid in covenant-enabled
/// script contexts; they are listed here so scripts using them can be
/// built and recognized.
public enum Op {
    // MARK: Push values
    public static let `false`: UInt8 = 0x00 // Op0
    public static let data1: UInt8 = 0x01 // OpData1 … OpData75 = 0x4b
    public static let data32: UInt8 = 0x20
    public static let data33: UInt8 = 0x21
    public static let data65: UInt8 = 0x41
    public static let data75: UInt8 = 0x4b
    public static let pushData1: UInt8 = 0x4c
    public static let pushData2: UInt8 = 0x4d
    public static let pushData4: UInt8 = 0x4e
    public static let oneNegate: UInt8 = 0x4f
    public static let reserved: UInt8 = 0x50
    public static let `true`: UInt8 = 0x51 // Op1
    public static let two: UInt8 = 0x52 // Op2 … Op16 = 0x60
    public static let sixteen: UInt8 = 0x60

    /// `OpData{n}` push opcode for 1...75 bytes of data.
    public static func data(_ count: Int) -> UInt8 {
        precondition((1...75).contains(count))
        return UInt8(count)
    }

    /// `Op{n}` small-integer opcode for 1...16.
    public static func smallInt(_ value: Int) -> UInt8 {
        precondition((1...16).contains(value))
        return `true` + UInt8(value - 1)
    }

    // MARK: Control
    public static let nop: UInt8 = 0x61
    public static let ver: UInt8 = 0x62 // reserved
    public static let `if`: UInt8 = 0x63
    public static let notIf: UInt8 = 0x64
    public static let verIf: UInt8 = 0x65 // reserved
    public static let verNotIf: UInt8 = 0x66 // reserved
    public static let `else`: UInt8 = 0x67
    public static let endIf: UInt8 = 0x68
    public static let verify: UInt8 = 0x69
    public static let `return`: UInt8 = 0x6a

    // MARK: Stack
    public static let toAltStack: UInt8 = 0x6b
    public static let fromAltStack: UInt8 = 0x6c
    public static let drop2: UInt8 = 0x6d
    public static let dup2: UInt8 = 0x6e
    public static let dup3: UInt8 = 0x6f
    public static let over2: UInt8 = 0x70
    public static let rot2: UInt8 = 0x71
    public static let swap2: UInt8 = 0x72
    public static let ifDup: UInt8 = 0x73
    public static let depth: UInt8 = 0x74
    public static let drop: UInt8 = 0x75
    public static let dup: UInt8 = 0x76
    public static let nip: UInt8 = 0x77
    public static let over: UInt8 = 0x78
    public static let pick: UInt8 = 0x79
    public static let roll: UInt8 = 0x7a
    public static let rot: UInt8 = 0x7b
    public static let swap: UInt8 = 0x7c
    public static let tuck: UInt8 = 0x7d

    // MARK: Splice (covenant-gated: cat/substr; left/right always disabled)
    public static let cat: UInt8 = 0x7e
    public static let substr: UInt8 = 0x7f
    public static let left: UInt8 = 0x80 // disabled
    public static let right: UInt8 = 0x81 // disabled
    public static let size: UInt8 = 0x82

    // MARK: Bitwise logic (covenant-gated: invert/and/or/xor)
    public static let invert: UInt8 = 0x83
    public static let and: UInt8 = 0x84
    public static let or: UInt8 = 0x85
    public static let xor: UInt8 = 0x86
    public static let equal: UInt8 = 0x87
    public static let equalVerify: UInt8 = 0x88
    public static let reserved1: UInt8 = 0x89
    public static let reserved2: UInt8 = 0x8a

    // MARK: Arithmetic
    public static let add1: UInt8 = 0x8b
    public static let sub1: UInt8 = 0x8c
    public static let mul2: UInt8 = 0x8d // disabled
    public static let div2: UInt8 = 0x8e // disabled
    public static let negate: UInt8 = 0x8f
    public static let abs: UInt8 = 0x90
    public static let not: UInt8 = 0x91
    public static let notEqual0: UInt8 = 0x92
    public static let add: UInt8 = 0x93
    public static let sub: UInt8 = 0x94
    public static let mul: UInt8 = 0x95 // covenant-gated
    public static let div: UInt8 = 0x96 // covenant-gated
    public static let mod: UInt8 = 0x97 // covenant-gated
    public static let lShift: UInt8 = 0x98 // disabled
    public static let rShift: UInt8 = 0x99 // disabled
    public static let boolAnd: UInt8 = 0x9a
    public static let boolOr: UInt8 = 0x9b
    public static let numEqual: UInt8 = 0x9c
    public static let numEqualVerify: UInt8 = 0x9d
    public static let numNotEqual: UInt8 = 0x9e
    public static let lessThan: UInt8 = 0x9f
    public static let greaterThan: UInt8 = 0xa0
    public static let lessThanOrEqual: UInt8 = 0xa1
    public static let greaterThanOrEqual: UInt8 = 0xa2
    public static let min: UInt8 = 0xa3
    public static let max: UInt8 = 0xa4
    public static let within: UInt8 = 0xa5

    // MARK: Crypto
    /// KIP-16 ZK proof verification precompile (covenant-gated).
    /// Tags: Groth16 = 0x20, RISC Zero succinct = 0x21.
    public static let zkPrecompile: UInt8 = 0xa6
    /// Keyed BLAKE2b-256 of the data item using the second item as key
    /// (covenant-gated).
    public static let blake2bWithKey: UInt8 = 0xa7
    /// SHA-256 of the top stack item.
    public static let sha256: UInt8 = 0xa8
    /// m-of-n ECDSA multisig check (33-byte compressed keys).
    public static let checkMultiSigECDSA: UInt8 = 0xa9
    /// Un-keyed BLAKE2b-256 of the top stack item (the P2SH script hash).
    public static let blake2b: UInt8 = 0xaa
    /// ECDSA signature check against the transaction sighash.
    public static let checkSigECDSA: UInt8 = 0xab
    /// Schnorr signature check against the transaction sighash.
    public static let checkSig: UInt8 = 0xac
    /// ``checkSig`` that fails the script instead of pushing false.
    public static let checkSigVerify: UInt8 = 0xad
    /// m-of-n Schnorr multisig check (32-byte x-only keys).
    public static let checkMultiSig: UInt8 = 0xae
    /// ``checkMultiSig`` that fails the script instead of pushing false.
    public static let checkMultiSigVerify: UInt8 = 0xaf

    // MARK: Lock time
    /// CLTV: enforces an absolute lock time (DAA score below
    /// `lockTimeThreshold`, otherwise UNIX-ms timestamp) on the input.
    public static let checkLockTimeVerify: UInt8 = 0xb0
    /// CSV: enforces a relative lock time via the input's sequence field.
    public static let checkSequenceVerify: UInt8 = 0xb1

    // MARK: Transaction introspection (KIP-10 / KIP-17, covenant-gated)
    /// Pushes the transaction version.
    public static let txVersion: UInt8 = 0xb2
    /// Pushes the number of inputs.
    public static let txInputCount: UInt8 = 0xb3
    /// Pushes the number of outputs.
    public static let txOutputCount: UInt8 = 0xb4
    /// Pushes the transaction lock time.
    public static let txLockTime: UInt8 = 0xb5
    /// Pushes the 20-byte subnetwork id.
    public static let txSubnetId: UInt8 = 0xb6
    /// Pushes the transaction gas.
    public static let txGas: UInt8 = 0xb7
    /// Pushes a `[start, end)` substring of the payload.
    public static let txPayloadSubstr: UInt8 = 0xb8
    /// Pushes the index of the input being spent.
    public static let txInputIndex: UInt8 = 0xb9
    /// Pushes the previous-outpoint transaction id of input `i`.
    public static let outpointTxId: UInt8 = 0xba
    /// Pushes the previous-outpoint index of input `i`.
    public static let outpointIndex: UInt8 = 0xbb
    /// Pushes a `[start, end)` substring of input `i`'s signature script.
    public static let txInputScriptSigSubstr: UInt8 = 0xbc
    /// Pushes input `i`'s sequence as raw 8-byte little-endian (a bitfield).
    public static let txInputSeq: UInt8 = 0xbd
    /// Pushes the amount of input `i`'s spent UTXO.
    public static let txInputAmount: UInt8 = 0xbe
    /// Pushes the script public key of input `i`'s spent UTXO.
    public static let txInputSpk: UInt8 = 0xbf
    /// Pushes the block DAA score of input `i`'s spent UTXO.
    public static let txInputDaaScore: UInt8 = 0xc0
    /// Pushes whether input `i`'s spent UTXO is coinbase.
    public static let txInputIsCoinbase: UInt8 = 0xc1
    /// Pushes the amount of output `i`.
    public static let txOutputAmount: UInt8 = 0xc2
    /// Pushes the script public key of output `i`.
    public static let txOutputSpk: UInt8 = 0xc3
    /// Pushes the payload length.
    public static let txPayloadLen: UInt8 = 0xc4
    /// Pushes the SPK length of input `i`'s spent UTXO.
    public static let txInputSpkLen: UInt8 = 0xc5
    /// Pushes a `[start, end)` substring of input `i`'s SPK.
    public static let txInputSpkSubstr: UInt8 = 0xc6
    /// Pushes the SPK length of output `i`.
    public static let txOutputSpkLen: UInt8 = 0xc7
    /// Pushes a `[start, end)` substring of output `i`'s SPK.
    public static let txOutputSpkSubstr: UInt8 = 0xc8
    /// Pushes the signature-script length of input `i`.
    public static let txInputScriptSigLen: UInt8 = 0xc9

    // MARK: Covenants (KIP-20, covenant-gated)
    /// Pushes how many outputs name input `i` as their authorizing input.
    public static let authOutputCount: UInt8 = 0xcb
    /// Pushes the `k`-th output index authorized by input `i`.
    public static let authOutputIdx: UInt8 = 0xcc
    /// Serializes a number to a fixed byte width.
    public static let num2Bin: UInt8 = 0xcd
    /// Re-canonicalizes bytes to a minimally-encoded number.
    public static let bin2Num: UInt8 = 0xce
    /// Pushes the covenant id of input `i`'s spent UTXO (zero if none).
    public static let inputCovenantId: UInt8 = 0xcf
    /// Pushes the number of inputs bound to a covenant id.
    public static let covInputCount: UInt8 = 0xd0
    /// Pushes the `k`-th input index bound to a covenant id.
    public static let covInputIdx: UInt8 = 0xd1
    /// Pushes the number of continuation outputs bound to a covenant id.
    public static let covOutputCount: UInt8 = 0xd2
    /// Pushes the `k`-th output index bound to a covenant id.
    public static let covOutputIdx: UInt8 = 0xd3
    /// Chain sequencing commitment for a block hash (KIP-21).
    public static let chainblockSeqCommit: UInt8 = 0xd4
    /// Pushes the covenant id bound to output `i` (zero if none).
    public static let outputCovenantId: UInt8 = 0xd5
    /// Pushes output `i`'s authorizing-input index (-1 if unbound).
    public static let outputAuthorizingInput: UInt8 = 0xd6

    // MARK: Signature-from-stack & BLAKE3 (Toccata, covenant-gated)
    /// Schnorr check over a message hash taken from the stack (no tx sighash).
    public static let checkSigFromStack: UInt8 = 0xd7
    /// ECDSA check over a message hash taken from the stack (no tx sighash).
    public static let checkSigFromStackECDSA: UInt8 = 0xd8
    /// Un-keyed BLAKE3 of the top stack item.
    public static let blake3: UInt8 = 0xd9
    /// Keyed BLAKE3 of the data item using the second item as key.
    public static let blake3WithKey: UInt8 = 0xda

    // MARK: Special
    /// Template-matching pseudo-opcode for a small integer (not executable).
    public static let smallInteger: UInt8 = 0xfa
    /// Template-matching pseudo-opcode for a set of public keys.
    public static let pubKeys: UInt8 = 0xfb
    /// Template-matching pseudo-opcode for a public-key hash.
    public static let pubKeyHash: UInt8 = 0xfd
    /// Template-matching pseudo-opcode for a public key.
    public static let pubKey: UInt8 = 0xfe
    /// Sentinel for an invalid/unknown opcode.
    public static let invalidOpCode: UInt8 = 0xff
}
