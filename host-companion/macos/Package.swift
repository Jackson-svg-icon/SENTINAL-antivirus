// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SentinelHost",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "SentinelHost",
            path: "Sources/SentinelHost"
        )
    ]
)
