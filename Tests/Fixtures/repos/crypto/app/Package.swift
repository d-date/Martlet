// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "App",
  dependencies: [
    .package(url: "https://github.com/apple/swift-crypto", from: "3.0.0"),
    .package(url: "https://github.com/apple/swift-certificates", from: "1.0.0"),
  ],
  targets: [
    .target(name: "App", dependencies: [
      .product(name: "Crypto", package: "swift-crypto"),
      .product(name: "X509", package: "swift-certificates"),
    ])
  ]
)
