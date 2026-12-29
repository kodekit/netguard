// swift-tools-version:6.0
// The engine and the DNS service build on macOS and Linux. The app is macOS only.
// The Safari extension needs its own entry point, so scripts/build-app.sh compiles it directly.
import PackageDescription

var targets: [Target] = [
    .target(name: "CLaunch"),
    .target(name: "NetGuardCore"),
    .executableTarget(name: "netguardd", dependencies: ["NetGuardCore", "CLaunch"]),
    .testTarget(name: "NetGuardCoreTests", dependencies: ["NetGuardCore"]),
]

#if os(macOS)
targets.append(.executableTarget(name: "NetGuard", dependencies: ["NetGuardCore"]))
#endif

let package = Package(
    name: "NetGuard",
    platforms: [.macOS("26.0")],
    targets: targets,
    swiftLanguageModes: [.v5]
)
