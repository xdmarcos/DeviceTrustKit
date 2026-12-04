// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DeviceTrustKit",
    platforms: [.iOS(.v16)],
    products: [
        .library(name: "DeviceTrustKit", type: .dynamic, targets: ["DeviceTrustKit"]),
    ],
    targets: [
        .target(name: "DeviceTrustKit"),
        .testTarget(name: "DeviceTrustKitTests", dependencies: ["DeviceTrustKit"]),
    ]
)
