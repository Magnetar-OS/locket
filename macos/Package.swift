// swift-tools-version: 6.0
import PackageDescription

// `build-app.sh` builds the Rust half first and says where it is.
let rust = Context.environment["LOCKET_RUST_LIB"] ?? "../target/release"

let package = Package(
    name: "Locket",
    platforms: [.macOS(.v14)],
    targets: [
        .systemLibrary(name: "CLocket"),
        .executableTarget(
            name: "Locket",
            dependencies: ["CLocket"],
            // By path: `-llocket_mac` would take a dylib over the archive.
            linkerSettings: [
                .unsafeFlags(["\(rust)/liblocket_mac.a"]),
                // For checking the sync server's certificate the system's way.
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .testTarget(name: "LocketTests", dependencies: ["Locket"]),
    ]
)
