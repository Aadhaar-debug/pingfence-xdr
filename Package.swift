// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PingfenceXDR",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "PingfenceXDR",
            path: "Sources/PingfenceXDR",
            swiftSettings: [.unsafeFlags(["-swift-version", "5"])]
        ),
        .executableTarget(name: "pingfence-sensor", path: "Sources/PingfenceSensor", swiftSettings: [.unsafeFlags(["-swift-version", "5"])])
    ]
)
