// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "BGOpenWalletIOS",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "IOSWalletCore", targets: ["IOSWalletCore"]),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "IOSWalletCore",
            linkerSettings: [.unsafeFlags(["-Xlinker", "-l:libcrypto.so.3"], .when(platforms: [.linux]))]
        ),
        .testTarget(
            name: "IOSWalletCoreTests",
            dependencies: ["IOSWalletCore"]
        ),
    ],
    swiftLanguageModes: [.v6]
)
