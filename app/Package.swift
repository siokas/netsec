// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "NetsecApp",
    platforms: [.macOS(.v26)],
    targets: [
        .target(
            name: "NetsecKit",
            path: "Sources/NetsecKit"
        ),
        .executableTarget(
            name: "NetsecApp",
            dependencies: ["NetsecKit"],
            path: "Sources/NetsecApp"
        ),
        .testTarget(
            name: "NetsecAppTests",
            dependencies: ["NetsecKit"],
            path: "Tests/NetsecAppTests",
            resources: [.copy("Fixtures")]
        ),
    ],
    swiftLanguageModes: [.v6]
)
