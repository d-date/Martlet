import Foundation
import MartletCatalogers
import MartletModel
import Testing

@testable import MartletSwiftPM

private let parserRevision = "6a52f3251125d74daf04fcbd5e6f08a75d074382"
private let logRevision = "c7413d967b97aae67c46452bf7645bdb7b200e8e"

/// Writes `<root>/<package>/.build/workspace-state.json` (version 7) with one source-control checkout per
/// `(identity, revision, subpath)`.
private func writeWorkspaceState(_ root: URL, package: String, _ checkouts: [(String, String, String)]) throws {
  let dependencies: [[String: Any]] = checkouts.map { identity, revision, subpath in
    [
      "basedOn": NSNull(),
      "packageRef": ["identity": identity, "kind": "remoteSourceControl", "location": "", "name": identity],
      "state": ["name": "sourceControlCheckout", "checkoutState": ["revision": revision, "version": "1.0.0"]],
      "subpath": subpath,
    ]
  }
  let state: [String: Any] = [
    "object": ["artifacts": [Any](), "dependencies": dependencies, "prebuilts": [Any]()] as [String: Any],
    "version": 7,
  ]
  let build = root.appendingPathComponent("\(package)/.build", isDirectory: true)
  try FileManager.default.createDirectory(at: build, withIntermediateDirectories: true)
  try JSONSerialization.data(withJSONObject: state).write(to: build.appendingPathComponent("workspace-state.json"))
}

/// `resolved-v3.json` as `pkg/Package.resolved` under a fresh root, read with `SwiftPMResolvedCataloger`.
private func resolvedPackage() throws -> (root: URL, fs: LocalFileSystem, result: CatalogResult) {
  let root = try makeTemporaryDirectory()
  let data = try fixture("swiftpm/resolved-v3.json")
  try FileManager.default.createDirectory(at: root.appendingPathComponent("pkg"), withIntermediateDirectories: true)
  try data.write(to: root.appendingPathComponent("pkg/Package.resolved"))
  let fs = LocalFileSystem(root: root)
  let result = try SwiftPMResolvedCataloger().catalog(
    InputFile(path: RelativePath("pkg/Package.resolved"), data: data), in: fs)
  return (root, fs, result)
}

/// The directory recorded for the component whose VCS URL ends with `/<name>`.
private func directory(_ r: CatalogResult, _ name: String) -> RelativePath? {
  guard let c = r.components.first(where: { $0.vcs?.url.hasSuffix("/\(name)") == true }) else { return nil }
  return r.packageDirectories[c.id]
}

@Test func locatesCheckoutsFromWorkspaceState() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeWorkspaceState(
    root, package: "pkg",
    [("swift-argument-parser", parserRevision, "swift-argument-parser"), ("swift-log", logRevision, "swift-log")])
  let located = SwiftCheckouts.locate(r, in: fs)
  #expect(directory(located, "swift-argument-parser") == RelativePath("pkg/.build/checkouts/swift-argument-parser"))
  #expect(directory(located, "swift-log") == RelativePath("pkg/.build/checkouts/swift-log"))
  #expect(located.components == r.components)
}

@Test func staleCheckoutIsNotUsed() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeWorkspaceState(
    root, package: "pkg",
    [
      ("swift-argument-parser", parserRevision, "swift-argument-parser"),
      ("swift-log", String(repeating: "0", count: 40), "swift-log"),
    ])
  let located = SwiftCheckouts.locate(r, in: fs)
  #expect(directory(located, "swift-argument-parser") != nil)
  #expect(directory(located, "swift-log") == nil)
}

@Test func noWorkspaceStateLeavesResultUnchanged() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  let located = SwiftCheckouts.locate(r, in: fs)
  #expect(located.packageDirectories.isEmpty)
  #expect(located.components == r.components)
  #expect(located.diagnostics.isEmpty)
}

@Test(arguments: ["../evil", "a/b", "a\\b", "C:", ".", "..", ""])
func rejectsUnsafeSubpath(subpath: String) throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeWorkspaceState(root, package: "pkg", [("swift-argument-parser", parserRevision, subpath)])
  #expect(SwiftCheckouts.locate(r, in: fs).packageDirectories.isEmpty)
}

@Test func ignoresOtherEcosystems() throws {
  let (root, fs, _) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeWorkspaceState(root, package: "pkg", [("swift-argument-parser", parserRevision, "swift-argument-parser")])
  let id = ComponentID.purl(PackageURL.npm(name: "a", version: "1.0.0"))
  let npm = CatalogResult(
    ecosystem: .npm, source: RelativePath("pkg/package-lock.json"), roots: [id],
    components: [
      Component(
        id: id, name: "a", version: "1.0.0",
        vcs: VCSReference(url: "https://github.com/apple/swift-argument-parser", revision: parserRevision))
    ], edges: [:], completeness: .complete, packageDirectories: [id: RelativePath("pkg/node_modules/a")])
  #expect(SwiftCheckouts.locate(npm, in: fs).packageDirectories == npm.packageDirectories)
}
