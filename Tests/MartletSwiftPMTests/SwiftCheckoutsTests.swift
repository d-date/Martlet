import Foundation
import MartletCatalogers
import MartletModel
import Testing

@testable import MartletSwiftPM

private let parserRevision = "6a52f3251125d74daf04fcbd5e6f08a75d074382"
private let logRevision = "c7413d967b97aae67c46452bf7645bdb7b200e8e"
private let xcodeResolved = "ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"

/// Writes `<directory>/workspace-state.json` (version 7) with one source-control checkout per
/// `(identity, revision, subpath)`.
private func writeWorkspaceState(_ directory: URL, _ checkouts: [(String, String, String)]) throws {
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
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
  try JSONSerialization.data(withJSONObject: state).write(to: directory.appendingPathComponent("workspace-state.json"))
}

/// Writes `<checkout>/.git/HEAD` with `content`, as git does for a detached checkout.
private func writeHead(_ checkout: URL, _ content: String) throws {
  let git = checkout.appendingPathComponent(".git", isDirectory: true)
  try FileManager.default.createDirectory(at: git, withIntermediateDirectories: true)
  try Data(content.utf8).write(to: git.appendingPathComponent("HEAD"))
}

/// `pkg/.build` with both pins checked out at their pinned revisions.
private func writeBuild(_ root: URL, logStateRevision: String = logRevision, logHead: String = logRevision + "\n")
  throws
{
  let build = root.appendingPathComponent("pkg/.build", isDirectory: true)
  try writeWorkspaceState(
    build,
    [("swift-argument-parser", parserRevision, "swift-argument-parser"), ("swift-log", logStateRevision, "swift-log")])
  try writeHead(build.appendingPathComponent("checkouts/swift-argument-parser"), parserRevision + "\n")
  try writeHead(build.appendingPathComponent("checkouts/swift-log"), logHead)
}

/// `resolved-v3.json` at `path` under a fresh root, read with `SwiftPMResolvedCataloger`.
private func resolvedPackage(at path: String = "pkg/Package.resolved") throws -> (
  root: URL, fs: LocalFileSystem, result: CatalogResult
) {
  let root = try makeTemporaryDirectory()
  let data = try fixture("swiftpm/resolved-v3.json")
  let url = root.appendingPathComponent(path)
  try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
  try data.write(to: url)
  let fs = LocalFileSystem(root: root)
  let result = try SwiftPMResolvedCataloger().catalog(InputFile(path: RelativePath(path), data: data), in: fs)
  return (root, fs, result)
}

/// The location recorded for the component whose VCS URL ends with `/<name>`.
private func location(_ r: CatalogResult, _ name: String) -> [PackageLocation]? {
  guard let c = r.components.first(where: { $0.vcs?.url.hasSuffix("/\(name)") == true }) else { return nil }
  return r.packageDirectories[c.id]
}

@Test func locatesCheckoutsFromWorkspaceState() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeBuild(root)
  let located = SwiftCheckouts.locate(r, in: fs, sourcePackages: nil)
  #expect(location(located, "swift-argument-parser") == [.scan(RelativePath("pkg/.build/checkouts/swift-argument-parser"))])
  #expect(location(located, "swift-log") == [.scan(RelativePath("pkg/.build/checkouts/swift-log"))])
  #expect(located.components == r.components)
}

@Test func staleCheckoutIsNotUsed() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  let stale = String(repeating: "0", count: 40)
  try writeBuild(root, logStateRevision: stale, logHead: stale)
  let located = SwiftCheckouts.locate(r, in: fs, sourcePackages: nil)
  #expect(location(located, "swift-argument-parser") != nil)
  #expect(location(located, "swift-log") == nil)
}

@Test func headMismatchIsNotUsed() throws {
  // The state says the pinned revision, but the work tree has moved on since.
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeBuild(root, logHead: String(repeating: "1", count: 40) + "\n")
  let located = SwiftCheckouts.locate(r, in: fs, sourcePackages: nil)
  #expect(location(located, "swift-argument-parser") != nil)
  #expect(location(located, "swift-log") == nil)
}

@Test(arguments: ["ref: refs/heads/main\n", logRevision.uppercased(), logRevision + "0", ""])
func symbolicOrMalformedHeadIsNotUsed(head: String) throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeBuild(root, logHead: head)
  #expect(location(SwiftCheckouts.locate(r, in: fs, sourcePackages: nil), "swift-log") == nil)
}

@Test func buildCheckoutsAlsoRequireMatchingHead() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeBuild(root)
  let log = root.appendingPathComponent("pkg/.build/checkouts/swift-log/.git")
  // No HEAD at all, then a `.git` file as in a linked worktree: neither proves the revision.
  try FileManager.default.removeItem(at: log.appendingPathComponent("HEAD"))
  #expect(location(SwiftCheckouts.locate(r, in: fs, sourcePackages: nil), "swift-log") == nil)
  try FileManager.default.removeItem(at: log)
  try Data("gitdir: /elsewhere\n".utf8).write(to: log)
  #expect(location(SwiftCheckouts.locate(r, in: fs, sourcePackages: nil), "swift-log") == nil)
  #expect(location(SwiftCheckouts.locate(r, in: fs, sourcePackages: nil), "swift-argument-parser") != nil)
}

@Test func noWorkspaceStateLeavesResultUnchanged() throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  let located = SwiftCheckouts.locate(r, in: fs, sourcePackages: nil)
  #expect(located.packageDirectories.isEmpty)
  #expect(located.components == r.components)
  #expect(located.diagnostics.isEmpty)
}

@Test(arguments: ["../evil", "a/b", "a\\b", "C:", ".", "..", ""])
func rejectsUnsafeSubpath(subpath: String) throws {
  let (root, fs, r) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeWorkspaceState(
    root.appendingPathComponent("pkg/.build"), [("swift-argument-parser", parserRevision, subpath)])
  #expect(SwiftCheckouts.locate(r, in: fs, sourcePackages: nil).packageDirectories.isEmpty)
}

@Test func ignoresOtherEcosystems() throws {
  let (root, fs, _) = try resolvedPackage()
  defer { try? FileManager.default.removeItem(at: root) }
  try writeBuild(root)
  let id = ComponentID.purl(PackageURL.npm(name: "a", version: "1.0.0"))
  let npm = CatalogResult(
    ecosystem: .npm, source: RelativePath("pkg/package-lock.json"), roots: [id],
    components: [
      Component(
        id: id, name: "a", version: "1.0.0",
        vcs: VCSReference(url: "https://github.com/apple/swift-argument-parser", revision: parserRevision))
    ], edges: [:], completeness: .complete, packageDirectories: [id: [.scan(RelativePath("pkg/node_modules/a"))]])
  #expect(SwiftCheckouts.locate(npm, in: fs, sourcePackages: fs).packageDirectories == npm.packageDirectories)
}

/// A SourcePackages directory (as `xcodebuild -clonedSourcePackagesDirPath` fills it) with both pins
/// checked out at their pinned revisions.
private func makeSourcePackages() throws -> URL {
  let sourcePackages = try makeTemporaryDirectory()
  try writeWorkspaceState(
    sourcePackages,
    [("swift-argument-parser", parserRevision, "swift-argument-parser"), ("swift-log", logRevision, "swift-log")])
  try writeHead(sourcePackages.appendingPathComponent("checkouts/swift-argument-parser"), parserRevision + "\n")
  try writeHead(sourcePackages.appendingPathComponent("checkouts/swift-log"), String(repeating: "2", count: 40))
  return sourcePackages
}

@Test func xcodeResultUsesSourcePackagesWhenGiven() throws {
  let (root, fs, r) = try resolvedPackage(at: xcodeResolved)
  let sourcePackages = try makeSourcePackages()
  defer {
    try? FileManager.default.removeItem(at: root)
    try? FileManager.default.removeItem(at: sourcePackages)
  }
  #expect(r.ecosystem == .xcode)
  let located = SwiftCheckouts.locate(r, in: fs, sourcePackages: LocalFileSystem(root: sourcePackages))
  #expect(location(located, "swift-argument-parser") == [.sourcePackages(RelativePath("checkouts/swift-argument-parser"))])
  // Its HEAD is at another commit.
  #expect(location(located, "swift-log") == nil)
}

@Test func xcodeResultIgnoredWithoutSourcePackages() throws {
  let (root, fs, r) = try resolvedPackage(at: xcodeResolved)
  defer { try? FileManager.default.removeItem(at: root) }
  // Even with a `.build` beside the Xcode project, nothing is read without --source-packages.
  let build = root.appendingPathComponent("ios/.build", isDirectory: true)
  try writeWorkspaceState(build, [("swift-argument-parser", parserRevision, "swift-argument-parser")])
  try writeHead(build.appendingPathComponent("checkouts/swift-argument-parser"), parserRevision)
  #expect(SwiftCheckouts.locate(r, in: fs, sourcePackages: nil).packageDirectories.isEmpty)
}

@Test func swiftPMResultIgnoresSourcePackages() throws {
  let (root, fs, r) = try resolvedPackage()
  let sourcePackages = try makeSourcePackages()
  defer {
    try? FileManager.default.removeItem(at: root)
    try? FileManager.default.removeItem(at: sourcePackages)
  }
  // A package's own `.build` is the only place its checkouts are read from.
  #expect(SwiftCheckouts.locate(r, in: fs, sourcePackages: LocalFileSystem(root: sourcePackages)).packageDirectories.isEmpty)
}
