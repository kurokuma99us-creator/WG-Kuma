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
        .executableTarget(
            name: "WGKumaApp",
            dependencies: ["WGKumaCore"],
            path: "Sources/WGKumaApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("CoreWLAN"),
                .linkedFramework("CoreLocation"),
                .linkedFramework("Network"),
                .linkedFramework("IOKit"),
                .linkedFramework("ServiceManagement")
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
        )
    ]
)
