// swift-tools-version: 6.1
import PackageDescription

// Standalone package of runnable SwiftyKaspa examples. It depends on the
// SDK in the parent directory by path, so it always builds against your
// local checkout.
//
//   cd examples
//   swift run CreateWallet          # offline
//   swift run OfflineTransaction    # offline, self-verifying
//   swift run SpendingLimitVault    # offline, self-verifying
//   KASPA_NODE_URL=wss://… swift run CheckBalance <kaspa-address>
//
let package = Package(
    name: "SwiftyKaspaExamples",
    platforms: [
        .macOS(.v13),
    ],
    dependencies: [
        .package(path: ".."),
    ],
    targets: [
        .executableTarget(
            name: "CreateWallet",
            dependencies: [.product(name: "SwiftyKaspa", package: "swifty-kaspa")]
        ),
        .executableTarget(
            name: "OfflineTransaction",
            dependencies: [.product(name: "SwiftyKaspa", package: "swifty-kaspa")]
        ),
        .executableTarget(
            name: "SpendingLimitVault",
            dependencies: [.product(name: "SwiftyKaspa", package: "swifty-kaspa")]
        ),
        .executableTarget(
            name: "CheckBalance",
            dependencies: [.product(name: "SwiftyKaspa", package: "swifty-kaspa")]
        ),
        .executableTarget(
            name: "SendTransaction",
            dependencies: [.product(name: "SwiftyKaspa", package: "swifty-kaspa")]
        ),
    ]
)
