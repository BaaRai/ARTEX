// swift-tools-version: 6.2
import Foundation
import PackageDescription

// Exercise the app models and demo fixtures without UIKit or device services.
let storeFiles = [
    "AppStore.swift", "Persistence.swift", "ListModels.swift", "SessionModels.swift",
    "SessionDiagnostics.swift", "DemoServer.swift", "DemoInterceptions.swift",
]
let app = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("App")
let excludedAppFiles = try FileManager.default.contentsOfDirectory(atPath: app.path)
    .filter { !storeFiles.contains($0) }.map { "App/" + $0 }
let package = Package(
    name: "ARTEXCore", platforms: [.macOS(.v14), .iOS(.v26)],
    products: [.library(name: "ARTEXCore", targets: ["ARTEXCore"])],
    targets: [
        .target(name: "ARTEXCore"),
        .testTarget(name: "ARTEXCoreTests", dependencies: ["ARTEXCore"], path: ".",
                    exclude: excludedAppFiles + ["Sources", "UITests", "scripts", "ARTEX.xcodeproj", "README.md", "README.zh-CN.md"],
                    sources: ["Tests/ARTEXCoreTests"] + storeFiles.map { "App/" + $0 })
    ],
    swiftLanguageModes: [.v5]
)
