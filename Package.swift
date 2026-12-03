// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KeePassTouch",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        // An xtool project contains exactly one library product: the app.
        .library(name: "KeePassTouch", targets: ["KeePassTouch"]),
        // AutoFill Credential Provider extension (xtool.yml `extensions:`).
        .library(name: "KeePassTouchAutoFill", targets: ["KeePassTouchAutoFill"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        // Argon2 reference implementation (portable, non-SSE), P-H-C/phc-winner-argon2 release 20161029,
        // CC0 1.0 / Apache 2.0.
        .target(
            name: "CArgon2",
            cSettings: [
                .define("ARGON2_NO_THREADS"),
                // Always optimise: at -O0 (debug builds) unlocking takes several times longer, which
                // AutoFill and Face ID unlock feel directly.
                .unsafeFlags(["-O3"]),
            ]
        ),
        // System zlib (gzip for KDBX payloads). Present on Linux (zlib-devel) and in the iOS SDK.
        .systemLibrary(name: "CZlib", path: "Sources/CZlib"),
        // Platform-independent KDBX engine. Builds and tests on Linux with `swift test`.
        .target(
            name: "KeePassCore",
            dependencies: [
                "CArgon2",
                "CZlib",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
            ]
        ),
        // Nextcloud/WebDAV sync: Foundation-only (FoundationNetworking on Linux), testable on Linux.
        .target(name: "KeePassSync", dependencies: []),
        // SwiftUI iOS app.
        .target(
            name: "KeePassTouch",
            dependencies: ["KeePassCore", "KeePassSync"],
            linkerSettings: [
                // SwiftPM stamps LC_BUILD_VERSION with sdk = deployment target (17.0), which makes
                // iOS run the app in compatibility mode. Record the SDK we actually build against.
                .unsafeFlags(["-Xlinker", "-platform_version", "-Xlinker", "ios", "-Xlinker", "17.0", "-Xlinker", "27.2"]),
            ]
        ),
        // AutoFill Credential Provider app extension. Self-contained; read-only use of KeePassCore.
        .target(
            name: "KeePassTouchAutoFill",
            dependencies: ["KeePassCore", "KeePassSync"],
            linkerSettings: [
                .unsafeFlags(["-Xlinker", "-platform_version", "-Xlinker", "ios", "-Xlinker", "17.0", "-Xlinker", "27.2"]),
                // The appex entry point is Foundation's _NSExtensionMain, so nothing references our code and
                // -dead_strip would drop it all. Root the principal class (NSExtensionPrincipalClass).
                .unsafeFlags(["-Xlinker", "-u", "-Xlinker", "_OBJC_CLASS_$_CredentialProviderViewController"]),
            ]
        ),
        .testTarget(name: "KeePassSyncTests", dependencies: ["KeePassSync"]),
        .testTarget(
            name: "KeePassCoreTests",
            dependencies: ["KeePassCore"],
            resources: [.copy("Fixtures")]
        ),
    ]
)
