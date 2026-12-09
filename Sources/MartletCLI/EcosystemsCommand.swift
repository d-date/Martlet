import ArgumentParser
import MartletCrypto

public struct EcosystemsCommand: ParsableCommand {
  public static let configuration = CommandConfiguration(
    commandName: "ecosystems", abstract: "List supported inputs and how completely they are read.")

  public init() {}

  struct Row {
    let ecosystem: String
    let inputs: String
    let completeness: String
  }

  static let rows = [
    Row(
      ecosystem: "swiftpm", inputs: "Package.swift, Package.resolved",
      completeness: "complete with Swift 6.4+; otherwise incomplete (Package.resolved only)"),
    Row(
      ecosystem: "xcode", inputs: "*.xcodeproj / *.xcworkspace Package.resolved",
      completeness: "incomplete (pinned packages only, no dependency graph)"),
    Row(
      ecosystem: "npm", inputs: "package-lock.json, npm-shrinkwrap.json",
      completeness: "complete (lockfileVersion 1-3; v1 only with package.json)"),
    Row(
      ecosystem: "gradle", inputs: "gradle.lockfile",
      completeness: "incomplete (locked versions only, no dependency graph)"),
    Row(
      ecosystem: "nuget", inputs: "packages.lock.json",
      completeness: "complete"),
    Row(
      ecosystem: "go", inputs: "go.mod",
      completeness: "incomplete (required modules only, no dependency graph)"),
  ]

  /// Fixed-width table; column widths come from the rows, so the output is deterministic.
  static func table() -> String {
    let header = Row(ecosystem: "ECOSYSTEM", inputs: "INPUT FILES", completeness: "COMPLETENESS")
    let all = [header] + rows
    let w1 = all.map(\.ecosystem.count).max()!
    let w2 = all.map(\.inputs.count).max()!
    func pad(_ s: String, _ n: Int) -> String { s + String(repeating: " ", count: n - s.count) }
    return all.map { "\(pad($0.ecosystem, w1))  \(pad($0.inputs, w2))  \($0.completeness)" }
      .joined(separator: "\n")
  }

  public func run() {
    print(Self.table())
    let detectors = CryptoDetectorRegistry.all.map(\.name)
    if !detectors.isEmpty {
      print("\nCRYPTO DETECTORS\n" + detectors.joined(separator: "\n"))
    }
  }
}
