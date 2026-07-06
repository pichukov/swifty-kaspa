// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "SwiftyKaspa",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(name: "SwiftyKaspa", targets: ["SwiftyKaspa"]),
        .library(name: "KaspaCore", targets: ["KaspaCore"]),
        .library(name: "KaspaHashing", targets: ["KaspaHashing"]),
        .library(name: "KaspaCrypto", targets: ["KaspaCrypto"]),
        .library(name: "KaspaAddress", targets: ["KaspaAddress"]),
        .library(name: "KaspaBip32", targets: ["KaspaBip32"]),
        .library(name: "KaspaKeys", targets: ["KaspaKeys"]),
        .library(name: "KaspaScript", targets: ["KaspaScript"]),
        .library(name: "KaspaTransaction", targets: ["KaspaTransaction"]),
        .library(name: "KaspaScriptEngine", targets: ["KaspaScriptEngine"]),
        .library(name: "KaspaPSKT", targets: ["KaspaPSKT"]),
        .library(name: "KaspaRPC", targets: ["KaspaRPC"]),
        .library(name: "KaspaWallet", targets: ["KaspaWallet"]),
        .library(name: "KaspaCovenantKit", targets: ["KaspaCovenantKit"]),
        .library(name: "KaspaStore", targets: ["KaspaStore"]),
    ],
    dependencies: [
        .package(url: "https://github.com/21-DOT-DEV/swift-secp256k1.git", .upToNextMinor(from: "0.23.2")),
    ],
    targets: [
        // MARK: Layer 0 — primitives
        .target(name: "KaspaCore"),
        .target(name: "KaspaHashing", dependencies: ["KaspaCore"]),
        .target(
            name: "KaspaCrypto",
            dependencies: [
                "KaspaCore",
                .product(name: "P256K", package: "swift-secp256k1"),
            ]
        ),

        // MARK: Layer 1 — identity
        .target(name: "KaspaAddress", dependencies: ["KaspaCore", "KaspaHashing"]),
        .target(name: "KaspaBip32", dependencies: ["KaspaCore", "KaspaCrypto"]),
        .target(name: "KaspaKeys", dependencies: ["KaspaBip32", "KaspaAddress"]),

        // MARK: Layer 2 — transactions & node
        .target(name: "KaspaScript", dependencies: ["KaspaCore", "KaspaHashing", "KaspaAddress"]),
        .target(name: "KaspaTransaction", dependencies: ["KaspaCrypto", "KaspaScript", "KaspaHashing"]),
        .target(name: "KaspaScriptEngine", dependencies: ["KaspaTransaction", "KaspaCrypto"]),
        .target(name: "KaspaPSKT", dependencies: ["KaspaTransaction", "KaspaBip32"]),
        .target(name: "KaspaRPC", dependencies: ["KaspaTransaction", "KaspaAddress"]),

        // MARK: Layer 3 — wallet
        .target(name: "KaspaWallet", dependencies: ["KaspaKeys", "KaspaTransaction", "KaspaRPC"]),
        .target(name: "KaspaStore", dependencies: ["KaspaCore"]),
        .target(
            name: "KaspaCovenantKit",
            dependencies: ["KaspaCore", "KaspaHashing", "KaspaScript", "KaspaTransaction", "KaspaAddress"]
        ),

        // MARK: Umbrella
        .target(
            name: "SwiftyKaspa",
            dependencies: [
                "KaspaCore", "KaspaHashing", "KaspaCrypto",
                "KaspaAddress", "KaspaBip32", "KaspaKeys", "KaspaCovenantKit",
                "KaspaScript", "KaspaTransaction", "KaspaScriptEngine", "KaspaPSKT",
                "KaspaRPC", "KaspaWallet", "KaspaStore",
            ]
        ),

        // MARK: Tests
        .testTarget(name: "KaspaCoreTests", dependencies: ["KaspaCore"]),
        .testTarget(name: "KaspaHashingTests", dependencies: ["KaspaHashing"]),
        .testTarget(name: "KaspaCryptoTests", dependencies: ["KaspaCrypto"]),
        .testTarget(name: "KaspaAddressTests", dependencies: ["KaspaAddress"]),
        .testTarget(name: "KaspaBip32Tests", dependencies: ["KaspaBip32"]),
        .testTarget(name: "KaspaKeysTests", dependencies: ["KaspaKeys"]),
        .testTarget(name: "KaspaScriptTests", dependencies: ["KaspaScript"]),
        .testTarget(name: "KaspaTransactionTests", dependencies: ["KaspaTransaction"]),
        .testTarget(
            name: "KaspaScriptEngineTests",
            dependencies: ["KaspaScriptEngine"],
            resources: [.copy("Corpus")]
        ),
        .testTarget(name: "KaspaPSKTTests", dependencies: ["KaspaPSKT"]),
        .testTarget(name: "KaspaRPCTests", dependencies: ["KaspaRPC"]),
        .testTarget(name: "KaspaWalletTests", dependencies: ["KaspaWallet", "KaspaScriptEngine"]),
        .testTarget(
            name: "KaspaCovenantKitTests",
            dependencies: ["KaspaCovenantKit", "KaspaScriptEngine", "KaspaCrypto", "KaspaWallet", "KaspaRPC"]
        ),
        .testTarget(name: "KaspaStoreTests", dependencies: ["KaspaStore"]),
    ],
    swiftLanguageModes: [.v6]
)
