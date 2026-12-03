// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "RouteGuard",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "RouteGuardCore",
            targets: ["RouteGuardCore"]
        ),
        .executable(
            name: "EgressProbe",
            targets: ["EgressProbe"]
        ),
        .executable(
            name: "RouteGuardDaemon",
            targets: ["RouteGuardDaemon"]
        ),
        .executable(
            name: "RouteGuard",
            targets: ["RouteGuard"]
        )
    ],
    targets: [
        .target(
            name: "RouteGuardCore",
            dependencies: [],
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .executableTarget(
            name: "EgressProbe",
            dependencies: []
        ),
        .executableTarget(
            name: "RouteGuardDaemon",
            dependencies: ["RouteGuardCore"]
        ),
        .executableTarget(
            name: "RouteGuard",
            dependencies: ["RouteGuardCore"]
        ),
        .testTarget(
            name: "RouteGuardTests",
            dependencies: ["RouteGuardCore"]
        )
    ]
)
