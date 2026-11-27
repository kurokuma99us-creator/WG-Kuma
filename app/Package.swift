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
        .executable(name: "WG-Kuma", targets: ["WGKumaApp"])
    ],
    targets: [
        .target(
            name: "WGKumaCore",
            path: "Sources/WGKumaCore"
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
        )
    ]
)
