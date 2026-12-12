// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BraidApple",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "BraidKit", targets: ["BraidKit"]),
        .library(name: "BraidCompanionUI", targets: ["BraidCompanionUI"]),
    ],
    targets: [
        .target(
            name: "BraidKit",
            path: "Sources/BraidKit"
        ),
        .target(
            name: "BraidCompanionUI",
            dependencies: ["BraidKit"],
            path: "Sources/BraidCompanionUI"
        ),
        .testTarget(
            name: "BraidKitTests",
            dependencies: ["BraidKit"],
            path: "Tests/BraidKitTests"
        ),
    ]
)
