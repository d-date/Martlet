import Foundation
import MartletCatalogers
import MartletModel
import MartletSwiftPM
import Testing

private let log = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-log@1.17.2")
private let argumentParser = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-argument-parser@1.8.2")
private let root = ComponentID.local(RelativePath("."))

private func readSample() throws -> CatalogResult {
  try NativeSBOMReader.read(
    cyclonedx: fixture("swiftpm/native-sample.cdx.json"),
    showDependencies: fixture("swiftpm/show-deps-sample.json"),
    resolved: fixture("swiftpm/resolved-v3.json"), packageDump: nil, packageDirectory: RelativePath("."),
    scanRoot: "/FIXTURE")
}

@Test func readsNativeSample() throws {
  let r = try readSample()
  #expect(r.components.contains { $0.id == log && $0.vcs?.revision == "c7413d967b97aae67c46452bf7645bdb7b200e8e" })
  #expect(r.components.contains { $0.id == log.product("Logging") && $0.parent == log && $0.purl == nil })
  #expect(r.edges[root.product("App")] == [log.product("Logging"), argumentParser.product("ArgumentParser")])
  #expect(r.edges[log] == nil)  // package -> own product edges are dropped
  #expect(r.completeness == .complete)
}

@Test func nativeSampleShape() throws {
  let r = try readSample()
  #expect(r.ecosystem == .swiftpm)
  #expect(r.roots == [root])
  #expect(
    Set(r.components.map(\.id)) == [
      root, root.product("App"), log, log.product("Logging"), argumentParser,
      argumentParser.product("ArgumentParser"),
    ])
  let rootPackage = try #require(r.components.first { $0.id == root })
  #expect(rootPackage.purl == nil && rootPackage.version == nil && rootPackage.parent == nil)
  let logPackage = try #require(r.components.first { $0.id == log })
  #expect(logPackage.purl?.description == "pkg:swift/github.com/apple/swift-log@1.17.2")
  #expect(logPackage.version == "1.17.2" && logPackage.kind == .library)
  #expect(logPackage.vcs?.url == "https://github.com/apple/swift-log")
  let app = try #require(r.components.first { $0.id == root.product("App") })
  #expect(app.name == "App" && app.kind == .application && app.parent == root)
  // The root package's own product edge is dropped; its package-level edges stay.
  #expect(r.edges[root] == [log, argumentParser])
  #expect(r.edges.count == 2)
  #expect(r.diagnostics.contains { $0.severity == .note && $0.message.contains("build-time conditionals") })
}

@Test func revisionIsAbsentWithoutResolvedFile() throws {
  let r = try NativeSBOMReader.read(
    cyclonedx: fixture("swiftpm/native-sample.cdx.json"),
    showDependencies: fixture("swiftpm/show-deps-sample.json"), resolved: nil, packageDump: nil,
    packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  let logPackage = try #require(r.components.first { $0.id == log })
  #expect(logPackage.vcs == VCSReference(url: "https://github.com/apple/swift-log", revision: nil))
}

// Mirrors the native output of Tests/Fixtures/swiftpm/pathdep/App (identity `app`, directory `App`).
private let pathdepCycloneDX = """
  {"components": [
    {"bom-ref": "app", "name": "app", "type": "application", "version": "unknown",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "app:app", "name": "app", "type": "application", "version": "unknown",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "lib", "name": "lib", "type": "library", "version": "unknown",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "lib:Lib", "name": "Lib", "type": "library", "version": "unknown",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]}],
   "dependencies": [
    {"ref": "app", "dependsOn": ["app:app", "lib"]},
    {"ref": "app:app", "dependsOn": ["lib:Lib"]},
    {"ref": "lib", "dependsOn": ["lib:Lib"]}]}
  """

private func pathdepShowDependencies(root: String, separator: String) -> String {
  let app = (root + separator + "App").replacing("\\", with: "\\\\")
  let lib = (root + separator + "Lib").replacing("\\", with: "\\\\")
  return """
    {"identity": "app", "name": "App", "url": "\(app)", "version": "unspecified", "path": "\(app)",
     "dependencies": [{"identity": "lib", "name": "Lib", "url": "\(lib)", "version": "unspecified",
                       "path": "\(lib)", "dependencies": []}]}
    """
}

@Test(arguments: [("/ROOT", "/"), ("C:\\ROOT", "\\"), ("/ROOT/", "/")])
func pathDependenciesAreLocalToScanRoot(scanRoot: String, separator: String) throws {
  let base = scanRoot.hasSuffix("/") ? String(scanRoot.dropLast()) : scanRoot
  let r = try NativeSBOMReader.read(
    cyclonedx: Data(pathdepCycloneDX.utf8),
    showDependencies: Data(pathdepShowDependencies(root: base, separator: separator).utf8),
    resolved: nil, packageDump: nil, packageDirectory: RelativePath("App"), scanRoot: scanRoot)
  let app = ComponentID.local(RelativePath("App"))
  let lib = ComponentID.local(RelativePath("Lib"))
  #expect(r.roots == [app])
  #expect(Set(r.components.map(\.id)) == [app, app.product("app"), lib, lib.product("Lib")])
  #expect(r.components.allSatisfy { $0.purl == nil })
  #expect(r.edges == [app: [lib], app.product("app"): [lib.product("Lib")]])
}

@Test func pathDependencyOutsideScanRootIsSkipped() throws {
  let show = """
    {"identity": "app", "name": "App", "url": "/w/repo/App", "version": "unspecified", "path": "/w/repo/App",
     "dependencies": [{"identity": "lib", "name": "Lib", "url": "file:///w/shared/Lib", "version": "unspecified",
                       "path": "/w/shared/Lib", "dependencies": []}]}
    """
  let r = try NativeSBOMReader.read(
    cyclonedx: Data(pathdepCycloneDX.utf8), showDependencies: Data(show.utf8), resolved: nil, packageDump: nil,
    packageDirectory: RelativePath("App"), scanRoot: "/w/repo")
  // A `../` ID would depend on where the scan root is checked out, so the SBOM would not be reproducible.
  #expect(!r.components.contains { $0.id.rawValue.contains("..") })
  #expect(!r.components.contains { $0.name == "Lib" || $0.name == "lib" })
  #expect(r.completeness != .complete)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message.contains("Skipped package 'lib'") })
}

@Test func malformedNativeOutputThrows() {
  #expect(throws: (any Error).self) {
    try NativeSBOMReader.read(
      cyclonedx: Data("{".utf8), showDependencies: Data("{}".utf8), resolved: nil, packageDump: nil,
      packageDirectory: RelativePath("."), scanRoot: "/")
  }
}

@Test func branchPinUsesResolvedRevisionAsVersion() throws {
  // swift-log pinned to a branch: show-dependencies reports `unspecified`, Package.resolved has only a revision.
  let resolved = try fixture("swiftpm/branch-pin/Package.resolved")
  let r = try NativeSBOMReader.read(
    cyclonedx: fixture("swiftpm/native-sample.cdx.json"),
    showDependencies: fixture("swiftpm/branch-pin/show-deps.json"), resolved: resolved, packageDump: nil,
    packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  let revision = "c7413d967b97aae67c46452bf7645bdb7b200e8e"
  let expected = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-log@\(revision)")
  let logPackage = try #require(r.components.first { $0.id == expected })
  #expect(logPackage.vcs?.revision == revision)
  #expect(r.components.contains { $0.id == expected.product("Logging") })
  // Same ID as the Package.resolved cataloger, so the two results merge.
  let fromResolved = try SwiftPMResolvedCataloger().catalog(
    InputFile(path: RelativePath("Package.resolved"), data: resolved), in: InMemoryFileSystem([:]))
  #expect(fromResolved.components.contains { $0.id == expected })
}

@Test func packageKindsFollowRoleNotNativeType() throws {
  let r = try readSample()
  // Native marks swift-argument-parser as `application`; as a package it is a library.
  #expect(r.components.first { $0.id == argumentParser }?.kind == .library)
  #expect(r.components.first { $0.id == root }?.kind == .application)
  #expect(r.components.first { $0.id == argumentParser.product("ArgumentParser") }?.kind == .library)
}

@Test func unknownDependencyRefsMakeGraphIncomplete() throws {
  var bom = try JSONSerialization.jsonObject(with: fixture("swiftpm/native-sample.cdx.json")) as! [String: Any]
  var deps = bom["dependencies"] as! [[String: Any]]
  deps.append(["ref": "sample:App", "dependsOn": ["ghost:Thing"]])
  bom["dependencies"] = deps
  let r = try NativeSBOMReader.read(
    cyclonedx: JSONSerialization.data(withJSONObject: bom), showDependencies: fixture("swiftpm/show-deps-sample.json"),
    resolved: nil, packageDump: nil, packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(r.diagnostics.contains { $0.message.contains("ghost:Thing") })
  #expect(r.edges[root.product("App")]?.count == 2)
}

@Test func skippedPackageDiagnosticOmitsURLCredentials() throws {
  let showDeps = String(decoding: try fixture("swiftpm/show-deps-sample.json"), as: UTF8.self)
    .replacingOccurrences(of: "https://github.com/apple/swift-log", with: "https://user:secret@nowhere")
  let r = try NativeSBOMReader.read(
    cyclonedx: fixture("swiftpm/native-sample.cdx.json"), showDependencies: Data(showDeps.utf8),
    resolved: nil, packageDump: nil, packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  let message = try #require(r.diagnostics.first { $0.message.contains("cannot derive") }?.message)
  #expect(message.contains("'https://nowhere'"))
  #expect(!message.contains("secret"))
}

/// A branch or revision pin without its Package.resolved entry (the file missing, skipped or malformed)
/// has no version, so its ID is not the one `--no-swift` gives it.
@Test(arguments: [nil, "{ not json"])
func branchPinWithoutItsRevisionIsIncomplete(resolved: String?) throws {
  let r = try NativeSBOMReader.read(
    cyclonedx: fixture("swiftpm/native-sample.cdx.json"),
    showDependencies: fixture("swiftpm/branch-pin/show-deps.json"), resolved: resolved.map { Data($0.utf8) }, packageDump: nil,
    packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message.contains("'swift-log'") })
}
