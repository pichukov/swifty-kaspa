import Foundation
import KaspaAddress
import KaspaBip32
import KaspaCore
import KaspaCrypto

/// Receive vs change branch (rusty-kaspa `wallet/bip32/src/address_type.rs`).
public enum AddressType: UInt32, Sendable, CaseIterable {
    /// External chain — addresses shared to receive funds.
    case receive = 0
    /// Internal chain — addresses used for change outputs.
    case change = 1
}

/// Kaspa standard (gen1) HD derivation
/// (rusty-kaspa `wallet/keys/src/derivation/gen1/hd.rs`).
///
/// Paths:
/// - account:  `m/{purpose}'/111111'/{account}'` with purpose 44 (BIP-44)
///   or 45 (multisig / BIP-45)
/// - address:  `…[/{cosigner}]/{type}/{index}` — cosigner, type and index
///   are all NON-hardened, so addresses derive from the account xpub alone.
public enum KaspaDerivationPaths {
    /// Kaspa's registered SLIP-44 coin type (`111111`).
    public static let coinType: UInt32 = 111_111

    /// `m/{44|45}'/111111'/{account}'`
    public static func account(accountIndex: UInt32, isMultisig: Bool = false) throws -> DerivationPath {
        var path = DerivationPath()
        path.append(try ChildNumber(index: isMultisig ? 45 : 44, hardened: true))
        path.append(try ChildNumber(index: coinType, hardened: true))
        path.append(try ChildNumber(index: accountIndex, hardened: true))
        return path
    }

    /// The non-hardened tail: `[/{cosigner}]/{type}`
    public static func branch(addressType: AddressType, cosignerIndex: UInt32? = nil) throws -> DerivationPath {
        var path = DerivationPath()
        if let cosignerIndex {
            path.append(try ChildNumber(index: cosignerIndex, hardened: false))
        }
        path.append(try ChildNumber(index: addressType.rawValue, hardened: false))
        return path
    }
}

/// Derives receive/change public keys and addresses from an account-level
/// extended public key. Watch-only capable (no private material needed).
public struct WalletDerivation: Sendable {
    /// Account-level xpub at `m/{purpose}'/111111'/{account}'`.
    public let accountPublicKey: ExtendedPublicKey
    /// Optional cosigner index for multisig branches; `nil` for single-sig.
    public let cosignerIndex: UInt32?

    private let receiveBranch: ExtendedPublicKey
    private let changeBranch: ExtendedPublicKey

    /// From an account xpub (e.g. an imported `kpub`).
    public init(accountPublicKey: ExtendedPublicKey, cosignerIndex: UInt32? = nil) throws {
        self.accountPublicKey = accountPublicKey
        self.cosignerIndex = cosignerIndex
        receiveBranch = try accountPublicKey.derivePath(
            KaspaDerivationPaths.branch(addressType: .receive, cosignerIndex: cosignerIndex)
        )
        changeBranch = try accountPublicKey.derivePath(
            KaspaDerivationPaths.branch(addressType: .change, cosignerIndex: cosignerIndex)
        )
    }

    /// From a master xprv (`kprv`), deriving the hardened account level.
    public init(
        masterKey: ExtendedPrivateKey,
        isMultisig: Bool = false,
        accountIndex: UInt32 = 0,
        cosignerIndex: UInt32? = nil
    ) throws {
        let accountKey = try masterKey.derivePath(
            KaspaDerivationPaths.account(accountIndex: accountIndex, isMultisig: isMultisig)
        )
        try self.init(accountPublicKey: accountKey.extendedPublicKey, cosignerIndex: cosignerIndex)
    }

    /// Parses a serialized account xpub string (`kpub…`/`ktub…`).
    public init(accountPublicKeyString: String, cosignerIndex: UInt32? = nil) throws {
        try self.init(
            accountPublicKey: ExtendedPublicKey(string: accountPublicKeyString),
            cosignerIndex: cosignerIndex
        )
    }

    // MARK: Public keys

    /// The public key on the given chain at the given non-hardened index.
    public func publicKey(_ type: AddressType, index: UInt32) throws -> Secp256k1PublicKey {
        let branch = type == .receive ? receiveBranch : changeBranch
        return try branch.deriveChild(ChildNumber(index: index, hardened: false)).publicKey
    }

    /// The receive-chain public key at the given index.
    public func receivePublicKey(index: UInt32) throws -> Secp256k1PublicKey {
        try publicKey(.receive, index: index)
    }

    /// The change-chain public key at the given index.
    public func changePublicKey(index: UInt32) throws -> Secp256k1PublicKey {
        try publicKey(.change, index: index)
    }

    /// The public keys on the given chain across a range of indices.
    public func publicKeys(_ type: AddressType, range: Range<UInt32>) throws -> [Secp256k1PublicKey] {
        try range.map { try publicKey(type, index: $0) }
    }

    // MARK: Addresses

    /// Address for a derived public key
    /// (rusty-kaspa `PubkeyDerivationManager::create_address`):
    /// Schnorr → x-only payload, version `PubKey`;
    /// ECDSA → compressed payload, version `PubKeyECDSA`.
    public static func address(
        for publicKey: Secp256k1PublicKey,
        prefix: AddressPrefix,
        ecdsa: Bool = false
    ) throws -> Address {
        if ecdsa {
            try Address(prefix: prefix, version: .pubKeyECDSA, payload: publicKey.compressedBytes)
        } else {
            try Address(prefix: prefix, version: .pubKey, payload: Data(publicKey.xOnlyBytes))
        }
    }

    /// The address on the given chain at the given index for `prefix`.
    /// - Parameter ecdsa: Use ECDSA (`PubKeyECDSA`) instead of the default Schnorr (`PubKey`) type.
    public func address(
        _ type: AddressType,
        index: UInt32,
        prefix: AddressPrefix,
        ecdsa: Bool = false
    ) throws -> Address {
        try Self.address(for: publicKey(type, index: index), prefix: prefix, ecdsa: ecdsa)
    }

    /// The addresses on the given chain across a range of indices for `prefix`.
    public func addresses(
        _ type: AddressType,
        range: Range<UInt32>,
        prefix: AddressPrefix,
        ecdsa: Bool = false
    ) throws -> [Address] {
        try range.map { try address(type, index: $0, prefix: prefix, ecdsa: ecdsa) }
    }
}

/// Private-key side of the standard derivation — yields leaf signing keys
/// (rusty-kaspa `wallet/keys/src/privkeygen.rs` `PrivateKeyGenerator`).
public struct PrivateKeyDerivation: Sendable {
    private let receiveBranch: ExtendedPrivateKey
    private let changeBranch: ExtendedPrivateKey

    /// Builds receive/change signing branches from a master xprv, deriving the
    /// hardened account level `m/{44|45}'/111111'/{account}'`.
    public init(
        masterKey: ExtendedPrivateKey,
        isMultisig: Bool = false,
        accountIndex: UInt32 = 0,
        cosignerIndex: UInt32? = nil
    ) throws {
        let accountKey = try masterKey.derivePath(
            KaspaDerivationPaths.account(accountIndex: accountIndex, isMultisig: isMultisig)
        )
        receiveBranch = try accountKey.derivePath(
            KaspaDerivationPaths.branch(addressType: .receive, cosignerIndex: cosignerIndex)
        )
        changeBranch = try accountKey.derivePath(
            KaspaDerivationPaths.branch(addressType: .change, cosignerIndex: cosignerIndex)
        )
    }

    /// The signing key on the given chain at the given non-hardened index.
    public func privateKey(_ type: AddressType, index: UInt32) throws -> Secp256k1PrivateKey {
        let branch = type == .receive ? receiveBranch : changeBranch
        return try branch.deriveChild(ChildNumber(index: index, hardened: false)).privateKey
    }

    /// The receive-chain signing key at the given index.
    public func receiveKey(index: UInt32) throws -> Secp256k1PrivateKey {
        try privateKey(.receive, index: index)
    }

    /// The change-chain signing key at the given index.
    public func changeKey(index: UInt32) throws -> Secp256k1PrivateKey {
        try privateKey(.change, index: index)
    }
}
