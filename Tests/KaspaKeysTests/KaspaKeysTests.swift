import Foundation
import KaspaAddress
import KaspaBip32
import KaspaCore
import Testing
@testable import KaspaKeys

/// Golden vectors from rusty-kaspa v2.0.1
/// `wallet/keys/src/derivation/gen1/hd.rs` tests (`hd_wallet_gen1`,
/// `generate_kaspatest_addresses`, `address_test_by_ktrv`).
enum Gen1Vectors {
    static let masterKprv =
        "kprv5y2qurMHCsXYrNfU3GCihuwG3vMqFji7PZXajMEqyBkNh9UZUJgoHYBLTKu1eM4MvUtomcXPQ3Sw9HZ5ebbM4byoUciHo1zrPJBQfqpLorQ"

    static let receiveAddresses = [
        "kaspa:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjellj43pf",
        "kaspa:qzn3qjzf2nzyd3zj303nk4sgv0aae42v3ufutk5xsxckfels57dxjjed4qvlx",
        "kaspa:qpakxqlesqywgkq7rg4wyhjd93kmw7trkl3gpa3vd5flyt59a43yyjp28qsku",
        "kaspa:qz0skffpert8cav6h2c9nfndmhzzfhvkrjexclmwgjjwt0sutysnw6lp55ak0",
        "kaspa:qrmzemw6sm67svltul0qsk3974ema4auhrja3k68f4sfhxe4mxjwx0cj353df",
        "kaspa:qpe4apax5dquy600py9rprmukhq8fqyqv9qu072twkvgse0glhqa74ynxmvfr",
        "kaspa:qrptdge6ykdq672xqjd4rv2cedwdcz030jngsr2xhaxrn5l8pfhc294x9c7x6",
        "kaspa:qqnys5nyennjkvyl77vwneq5j2vmjss57zerd88ptzaeqhm998smxw28uth8l",
        "kaspa:qztckuvk02885rdazvj9w079qujg5qpxcdnmsvxqx0q8z7l483prkszjqwwff",
        "kaspa:qrp53krck4m0x6n0dxs7vzf5mg0x6we8e06xjpmu8xr8p4du6f89khqdzw6uw",
        "kaspa:qr4l3mahqe0jeeu6c474q5tywz08mudhddgtdneeq46unv0qx0j77kdtr52uu",
        "kaspa:qzatdsueklx7pkfzanh9u0pwr47sd3a25gfm8wypsevdejhhpj8ck3v74v54j",
        "kaspa:qqk3g5l6ymdkjfmzezx4zrv9fhr5rh0d8tm07udkqxq79n6t60tzu3fa7lnqg",
        "kaspa:qqasa6d590u6875hsese68fa9f8mnedzesn2udehp0s73ggt5cklw2ge393eq",
        "kaspa:qpuzq5jc757uxue9fradme33jd6egxr9fdznd8qysqcc5xy8k7alqpjgpdgrn",
        "kaspa:qqygznwmkl56vprrnvyvnta9qql43yv52m3qz2462vxskn32axl0xccnpsqx9",
        "kaspa:qqk974yml6uuustenwu57hn8n7d202luvn4dum0txvzjgg60g2jzsknngheak",
        "kaspa:qpxqat995cxnjla8nm0dwnneesqnk5enc6hqrua7jztels0eqjg8vsm032lww",
        "kaspa:qpyzkjs2a6k8ljx2qt4pwscj6jccr6k7pmru9k7r2t25teajjuzaz7zkesu0e",
        "kaspa:qzf5mxtvk8wgp8gr3dcj3dkzdu6w4dgpvp2f0gm9pepv9vazxrhy577fy87rt",
    ]

    static let changeAddresses = [
        "kaspa:qrqrnyzdwh9ec2q05guzy3vv33f86nvdyw52qwlmk0mewzx3dgdss3pmcd692",
        "kaspa:qqx8jlz0hh0wun5ru4glt9za3v8wj3jn7v3w55a0lyud74ppetqfqny4yhw87",
        "kaspa:qzpa69mrh2nj6xk6gq38vcnzu64necp0jwaxxyusr9xcy5udhu2m7uvql8rnd",
        "kaspa:qqxddf76hr39dc7k7lpdzg065ajtvrhlm5p3edm4gyen0waneryss2c0la85t",
        "kaspa:qps4qh9dtskwvf923yl9utl74r8sdm9h2wv3mftuxcfc2cshwswc6txj0k2kl",
        "kaspa:qrds58d6nw9uz7z93ds4l6x9cgw3rquqzr69dtch6n4d8fxum8c65f7nqmhzx",
        "kaspa:qrajjrpj0krqkww7rymwuwzcd36grjr6688ynvna649q26zukhcq6eqf4jmnx",
        "kaspa:qrumkgz7hlsa748tnzvpztmf6wu9zsgqh6rppw4gzw2mvyq4ccj0y3ms9ju5l",
        "kaspa:qz2g3cj3jcklk4w95djwnm9dffcwg75aqct2pefsxujrldgs08wac99rz70rc",
        "kaspa:qznmzsvk0srfkur8l9pf55st0hnh3x8tmdyskjl9570w99lxsgs7cwrhxap2r",
        "kaspa:qptamza95k7tchmukulldps4kl6wk853dnwa52t4azzm76h588qjufmnu3rn7",
        "kaspa:qqt9h5cjqu9an68cn9k9jc2ywqmqu6kswjzeu09tqulswxkuccaxg6wz45f5r",
        "kaspa:qphr6uy46ad3ca7rerzkx7kkzfzsvfe0xanh4u5mrh538cexs4yjkww0pa4dh",
        "kaspa:qzv3qlh5q4fpy6eu5s4wj080l64del4lvg986z5uh0c3g7wf6n8pvsgm3c9e0",
        "kaspa:qp2dd6y4szgyhcendh7ncxws0qvx8k3s92tg7lvy8eel5npg4pd2ks0ctx4hl",
        "kaspa:qpkqvnkler4rwlpt720unepf3q8cayv0shx0vzydrae7a6u7ryy8zdvnmncyc",
        "kaspa:qr4v33jupxv9h6juqads0znrnw6g7an2ajuzusthnjqujquz66rewtjekhz4l",
        "kaspa:qz5pq2yzpz8ce5avrsa4uzzwrlr5a86rvs74afd6qdm3h649v08nk0qxhrl9n",
        "kaspa:qrajmn035raezl6rcvd0wvnfmdnc0qzwr686ccsrn3z5x8aqnpt8qa0e954jk",
        "kaspa:qrqg7r05nk7syxjh8rdz8wanzmyh8sdts9uexxnnwkq8fplrjammvcnrdggw0",
    ]

    static let kaspatestReceiveAddresses = [
        "kaspatest:qz7ulu4c25dh7fzec9zjyrmlhnkzrg4wmf89q7gzr3gfrsj3uz6xjceef60sd",
        "kaspatest:qzn3qjzf2nzyd3zj303nk4sgv0aae42v3ufutk5xsxckfels57dxjnltw0jwz",
        "kaspatest:qpakxqlesqywgkq7rg4wyhjd93kmw7trkl3gpa3vd5flyt59a43yyn8vu0w8c",
        "kaspatest:qz0skffpert8cav6h2c9nfndmhzzfhvkrjexclmwgjjwt0sutysnwme80mr8t",
        "kaspatest:qrmzemw6sm67svltul0qsk3974ema4auhrja3k68f4sfhxe4mxjwxw752m0ud",
        "kaspatest:qpe4apax5dquy600py9rprmukhq8fqyqv9qu072twkvgse0glhqa75z4a5jc8",
        "kaspatest:qrptdge6ykdq672xqjd4rv2cedwdcz030jngsr2xhaxrn5l8pfhc2ynq7hqh7",
        "kaspatest:qqnys5nyennjkvyl77vwneq5j2vmjss57zerd88ptzaeqhm998smx0vp8yfkm",
        "kaspatest:qztckuvk02885rdazvj9w079qujg5qpxcdnmsvxqx0q8z7l483prk3y5mpscd",
        "kaspatest:qrp53krck4m0x6n0dxs7vzf5mg0x6we8e06xjpmu8xr8p4du6f89kkxtepyd2",
        "kaspatest:qr4l3mahqe0jeeu6c474q5tywz08mudhddgtdneeq46unv0qx0j77htdcm5dc",
        "kaspatest:qzatdsueklx7pkfzanh9u0pwr47sd3a25gfm8wypsevdejhhpj8cks2cwr2yk",
        "kaspatest:qqk3g5l6ymdkjfmzezx4zrv9fhr5rh0d8tm07udkqxq79n6t60tzus0m9sd3v",
        "kaspatest:qqasa6d590u6875hsese68fa9f8mnedzesn2udehp0s73ggt5cklwtwl220gy",
        "kaspatest:qpuzq5jc757uxue9fradme33jd6egxr9fdznd8qysqcc5xy8k7alqq5w6zkjh",
        "kaspatest:qqygznwmkl56vprrnvyvnta9qql43yv52m3qz2462vxskn32axl0xe746l7hp",
        "kaspatest:qqk974yml6uuustenwu57hn8n7d202luvn4dum0txvzjgg60g2jzsh44nc8vj",
        "kaspatest:qpxqat995cxnjla8nm0dwnneesqnk5enc6hqrua7jztels0eqjg8v3af29pl2",
        "kaspatest:qpyzkjs2a6k8ljx2qt4pwscj6jccr6k7pmru9k7r2t25teajjuzazlyszlz7a",
        "kaspatest:qzf5mxtvk8wgp8gr3dcj3dkzdu6w4dgpvp2f0gm9pepv9vazxrhy5lc0lgqj0",
    ]
}

struct WalletDerivationTests {
    let derivation: WalletDerivation

    init() throws {
        let master = try ExtendedPrivateKey(string: Gen1Vectors.masterKprv)
        derivation = try WalletDerivation(masterKey: master, isMultisig: false, accountIndex: 0)
    }

    @Test func receiveAddressesMatchGolden() throws {
        for (index, expected) in Gen1Vectors.receiveAddresses.enumerated() {
            let address = try derivation.address(.receive, index: UInt32(index), prefix: .mainnet)
            #expect(address.address == expected, "receive address at \(index)")
        }
    }

    @Test func changeAddressesMatchGolden() throws {
        for (index, expected) in Gen1Vectors.changeAddresses.enumerated() {
            let address = try derivation.address(.change, index: UInt32(index), prefix: .mainnet)
            #expect(address.address == expected, "change address at \(index)")
        }
    }

    @Test func kaspatestAddressesMatchGolden() throws {
        for (index, expected) in Gen1Vectors.kaspatestReceiveAddresses.enumerated() {
            let address = try derivation.address(.receive, index: UInt32(index), prefix: .testnet)
            #expect(address.address == expected, "kaspatest receive address at \(index)")
        }
    }

    @Test func rangeDerivationMatchesIndividual() throws {
        let addresses = try derivation.addresses(.receive, range: 0..<5, prefix: .mainnet)
        #expect(addresses.map(\.address) == Array(Gen1Vectors.receiveAddresses.prefix(5)))
    }

    /// Watch-only derivation from the account kpub must yield the same
    /// addresses (all address-level children are non-hardened).
    @Test func watchOnlyFromKpubMatches() throws {
        let kpub = derivation.accountPublicKey.serialized(.kpub)
        let watchOnly = try WalletDerivation(accountPublicKeyString: kpub)
        let address = try watchOnly.address(.receive, index: 0, prefix: .mainnet)
        #expect(address.address == Gen1Vectors.receiveAddresses[0])
    }
}

struct KtrvDerivationTests {
    /// `address_test_by_ktrv`: mnemonic → ktrv master → receive index 1
    /// on testnet.
    @Test func ktrvReceiveAddress() throws {
        let mnemonic = try Mnemonic(phrase:
            "hunt bitter praise lift buyer topic crane leopard uniform network inquiry over grain pass match crush marine strike doll relax fortune trumpet sunny silk")
        let master = try ExtendedPrivateKey(seed: mnemonic.seed())
        let derivation = try WalletDerivation(masterKey: master)
        let address = try derivation.address(.receive, index: 1, prefix: .testnet)
        #expect(address.address == "kaspatest:qrc2959g0pqda53glnfd238cdnmk24zxzkj8n5x83rkktx4h73dkc4ave6wyg")
    }
}

struct PrivateKeyDerivationTests {
    /// Private leaf keys must correspond to the public derivation.
    @Test func privateKeysMatchPublicDerivation() throws {
        let master = try ExtendedPrivateKey(string: Gen1Vectors.masterKprv)
        let publicSide = try WalletDerivation(masterKey: master)
        let privateSide = try PrivateKeyDerivation(masterKey: master)

        for index in UInt32(0)..<3 {
            let receivePrivate = try privateSide.receiveKey(index: index)
            #expect(receivePrivate.publicKey == (try publicSide.receivePublicKey(index: index)))

            let changePrivate = try privateSide.changeKey(index: index)
            #expect(changePrivate.publicKey == (try publicSide.changePublicKey(index: index)))
        }
    }

    /// The address commits to the x-only key, so the private key must sign
    /// for exactly that key.
    @Test func leafKeySignsForAddressKey() throws {
        let master = try ExtendedPrivateKey(string: Gen1Vectors.masterKprv)
        let privateSide = try PrivateKeyDerivation(masterKey: master)
        let key = try privateSide.receiveKey(index: 0)

        let address = try Address(string: Gen1Vectors.receiveAddresses[0])
        #expect(Data(key.publicKey.xOnlyBytes) == address.payload)

        let digest = try Hash32(hexString: "34c75037ad62740d4b3228f88f844f7901c07bfacd55a045be518eabc15e52ce")
        let signature = try key.schnorrSign(digest)
        #expect(key.publicKey.schnorrVerify(signature: signature, digest: digest))
    }
}

struct EcdsaAddressTests {
    @Test func ecdsaAddressUsesCompressedKey() throws {
        let master = try ExtendedPrivateKey(string: Gen1Vectors.masterKprv)
        let derivation = try WalletDerivation(masterKey: master)
        let publicKey = try derivation.receivePublicKey(index: 0)

        let address = try WalletDerivation.address(for: publicKey, prefix: .mainnet, ecdsa: true)
        #expect(address.version == .pubKeyECDSA)
        #expect(address.payload == publicKey.compressedBytes)
    }
}

struct MultisigPathTests {
    @Test func multisigUsesPurpose45() throws {
        let path = try KaspaDerivationPaths.account(accountIndex: 2, isMultisig: true)
        #expect(path.description == "m/45'/111111'/2'")

        let standard = try KaspaDerivationPaths.account(accountIndex: 0, isMultisig: false)
        #expect(standard.description == "m/44'/111111'/0'")
    }

    @Test func cosignerBranchIsNonHardened() throws {
        let branch = try KaspaDerivationPaths.branch(addressType: .receive, cosignerIndex: 3)
        #expect(branch.description == "m/3/0")
        #expect(branch.components.allSatisfy { $0.isHardened == false })
    }
}
