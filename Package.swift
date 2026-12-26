// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "touchy",
    defaultLocalization: "en",
    platforms: [.macOS(.v14)],
    products: [
        .executable(
            name: "touchy",
            targets: ["touchy"]
        ),
        .executable(
            name: "touchy-askpass",
            targets: ["touchy-askpass"]
        ),
        .executable(
            name: "touchy-pinentry",
            targets: ["touchy-pinentry"]
        ),
    ],
    targets: [
        .target(
            name: "TouchyCore",
            resources: [
                .process("Resources")
            ]
        ),
        .target(
            name: "TouchyFIDOCTAP",
            dependencies: ["TouchyCore"]
        ),
        .target(
            name: "TouchyPINVault",
            dependencies: ["TouchyCore"]
        ),
        .target(
            name: "TouchyAskPassIPC",
            dependencies: ["TouchyCore"]
        ),
        .executableTarget(
            name: "touchy",
            dependencies: [
                "TouchyCore",
                "TouchyFIDOCTAP",
                "TouchyPINVault",
                "TouchyAskPassIPC",
            ],
            resources: [
                .copy("Resources/TwinFrames.png"),
                .copy("Resources/Prompt.png"),
            ]
        ),
        .executableTarget(
            name: "touchy-askpass",
            dependencies: [
                "TouchyCore",
                "TouchyAskPassIPC",
            ]
        ),
        .executableTarget(
            name: "touchy-pinentry",
            dependencies: [
                "TouchyCore",
                "TouchyAskPassIPC",
            ]
        ),
        .testTarget(
            name: "TouchyPromptTests",
            dependencies: ["touchy", "TouchyAskPassIPC", "TouchyCore", "TouchyFIDOCTAP"]
        ),
        .testTarget(
            name: "TouchyCoreTests",
            dependencies: ["TouchyCore"]
        ),
        .testTarget(
            name: "TouchyFIDOCTAPTests",
            dependencies: ["TouchyFIDOCTAP", "TouchyCore"]
        ),
        .testTarget(
            name: "TouchyPINVaultTests",
            dependencies: ["TouchyPINVault", "TouchyCore"]
        ),
        .testTarget(
            name: "TouchyAskPassIPCTests",
            dependencies: ["TouchyAskPassIPC", "TouchyCore"]
        ),
        .testTarget(
            name: "TouchyPinentryTests",
            dependencies: ["touchy-pinentry", "touchy", "TouchyAskPassIPC", "TouchyCore"]
        ),
    ]
)
