// swift-tools-version: 6.2
import PackageDescription

let package = Package(
  name: "Martlet",
  platforms: [.macOS(.v13)],
  products: [
    .executable(name: "martlet", targets: ["MartletExecutable"])
  ],
  dependencies: [
    .package(url: "https://github.com/apple/swift-argument-parser", from: "1.5.0"),
    .package(url: "https://github.com/apple/swift-crypto", from: "3.0.0"),
    // Default traits off: SubprocessFoundation uses Data.bytes, which the macOS 15 SDK on CI lacks, and
    // Martlet passes no Foundation types to Subprocess.
    .package(url: "https://github.com/swiftlang/swift-subprocess", from: "1.0.2", traits: []),
    .package(url: "https://github.com/apple/swift-system", from: "1.5.0"),
    .package(url: "https://github.com/swiftlang/swift-syntax", from: "604.0.0"),
    .package(url: "https://github.com/apple/swift-certificates", from: "1.21.0"),
    .package(url: "https://github.com/apple/swift-asn1", from: "1.7.0"),
  ],
  targets: [
    .target(name: "MartletModel"),
    .target(name: "MartletLicenses"),
    .target(name: "MartletCatalogers", dependencies: ["MartletModel"]),
    .target(
      name: "MartletSwiftPM",
      dependencies: [
        "MartletModel", "MartletCatalogers",
        .product(name: "Crypto", package: "swift-crypto"),
        .product(name: "Subprocess", package: "swift-subprocess"),
        // Apple platforms use the SDK's System module instead, as Subprocess does.
        .product(
          name: "SystemPackage", package: "swift-system",
          condition: .when(platforms: [.linux, .windows])),
      ]),
    .target(
      name: "MartletEncoders",
      dependencies: [
        "MartletModel", "MartletLicenses", "MartletCrypto",
        .product(name: "Crypto", package: "swift-crypto"),
      ]),
    .target(
      name: "MartletCrypto",
      dependencies: [
        "MartletModel", "MartletCatalogers",
        .product(name: "Crypto", package: "swift-crypto"),
        .product(name: "SwiftParser", package: "swift-syntax"),
        .product(name: "SwiftSyntax", package: "swift-syntax"),
        .product(name: "X509", package: "swift-certificates"),
        .product(name: "SwiftASN1", package: "swift-asn1"),
      ]),
    .target(
      name: "Martlet",
      dependencies: [
        "MartletModel", "MartletLicenses", "MartletCatalogers", "MartletSwiftPM", "MartletEncoders", "MartletCrypto",
      ]),
    .target(
      name: "MartletCLI",
      dependencies: [
        "Martlet", "MartletCrypto",
        .product(name: "ArgumentParser", package: "swift-argument-parser"),
      ]),
    // Target is not named "martlet": that collides with the "Martlet" library directory on case-insensitive filesystems.
    .executableTarget(name: "MartletExecutable", dependencies: ["MartletCLI"]),
    .testTarget(name: "MartletModelTests", dependencies: ["MartletModel"]),
    .testTarget(name: "MartletLicensesTests", dependencies: ["MartletLicenses"]),
    .testTarget(
      name: "MartletCatalogersTests", dependencies: ["MartletCatalogers", "MartletModel"]),
    .testTarget(
      name: "MartletCryptoTests", dependencies: ["MartletCrypto", "MartletCatalogers", "MartletModel"]),
    .testTarget(
      name: "MartletEncodersTests", dependencies: ["MartletEncoders", "MartletCrypto", "MartletModel"]),
    .testTarget(
      name: "MartletSwiftPMTests", dependencies: ["MartletSwiftPM", "MartletCatalogers", "MartletModel"]),
    .testTarget(
      name: "MartletTests",
      dependencies: [
        "Martlet", "MartletSwiftPM", "MartletCatalogers", "MartletEncoders", "MartletModel", "MartletCLI",
        // Built alongside the tests so CLITests can run the real binary.
        "MartletExecutable",
      ]),
  ],
  swiftLanguageModes: [.v6]
)
