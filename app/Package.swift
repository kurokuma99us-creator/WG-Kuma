// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "WGKuma",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "WGKumaCore", targets: ["WGKumaCore"]),
        .library(name: "WGKumaEngineCore", targets: ["WGKumaEngineCore"]),
        .library(name: "WGKumaAppCore", targets: ["WGKumaAppCore"]),
        .executable(name: "WG-Kuma", targets: ["WGKumaApp"]),
        .executable(name: "wgkuma-engine", targets: ["WGKumaEngineCLI"])
    ],
    targets: [
        .target(
            name: "WGKumaCore",
            path: "Sources/WGKumaCore"
        ),
        .target(
            name: "WGKumaEngineCore",
            dependencies: ["WGKumaCore"],
            path: "Sources/WGKumaEngineCore"
        ),
        .executableTarget(
            name: "WGKumaEngineCLI",
            dependencies: ["WGKumaEngineCore", "WGKumaCore"],
            path: "Sources/WGKumaEngineCLI"
        ),
        .target(
            name: "WGKumaAppCore",
            dependencies: ["WGKumaCore"],
            path: "Sources/WGKumaAppCore",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("CoreWLAN"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("Network"),
                .linkedFramework("IOKit"),
                .linkedFramework("ServiceManagement")
            ]
        ),
        .executableTarget(
            name: "WGKumaApp",
            dependencies: ["WGKumaAppCore", "WGKumaCore"],
            path: "Sources/WGKumaApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI")
            ]
        ),
        .testTarget(
            name: "WGKumaCoreTests",
            dependencies: ["WGKumaCore"],
            path: "Tests/WGKumaCoreTests"
        ),
        .testTarget(
            name: "WGKumaEngineTests",
            dependencies: ["WGKumaEngineCore", "WGKumaCore"],
            path: "Tests/WGKumaEngineTests"
        ),
        .testTarget(
            name: "WGKumaAppTests",
            dependencies: ["WGKumaAppCore", "WGKumaCore"],
            path: "Tests/WGKumaAppTests"
        )
    ]
)
