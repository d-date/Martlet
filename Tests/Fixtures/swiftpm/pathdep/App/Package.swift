// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "App", products: [.executable(name: "app", targets: ["App"])],
  dependencies: [.package(path: "../Lib")],
  targets: [.executableTarget(name: "App", dependencies: [.product(name: "Lib", package: "Lib")])])
