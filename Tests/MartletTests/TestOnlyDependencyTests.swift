import Foundation
import Martlet
import MartletModel
import MartletSwiftPM
import Testing

// Shaped like `swift package generate-sbom` 6.4.2 output for a package whose test target depends on a
// package nothing else uses: the test product is `excluded`, while the package it pulls in is still
// `required` and listed among the root package's dependencies.
private let nativeSBOM = """
  {"components": [
    {"bom-ref": "app", "name": "app", "type": "application", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "app:App", "name": "App", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "app:AppTests", "name": "AppTests", "type": "application", "scope": "excluded",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-log", "name": "swift-log", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "swift-log:Logging", "name": "Logging", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-snapshot-testing", "name": "swift-snapshot-testing", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "swift-snapshot-testing:SnapshotTesting", "name": "SnapshotTesting", "type": "library",
     "scope": "required", "properties": [{"name": "swift-entity", "value": "swift-product"}]}],
   "dependencies": [
    {"ref": "app", "dependsOn": ["app:App", "app:AppTests", "swift-log", "swift-snapshot-testing"]},
    {"ref": "app:App", "dependsOn": ["swift-log:Logging"]},
    {"ref": "app:AppTests", "dependsOn": ["swift-log:Logging", "swift-snapshot-testing:SnapshotTesting"]},
    {"ref": "swift-log", "dependsOn": ["swift-log:Logging"]},
    {"ref": "swift-snapshot-testing", "dependsOn": ["swift-snapshot-testing:SnapshotTesting"]}]}
  """

private let showDependencies = """
  {"identity": "app", "name": "App", "url": "/FIXTURE/App", "version": "unspecified", "dependencies": [
    {"identity": "swift-log", "name": "swift-log", "url": "https://github.com/apple/swift-log",
     "version": "1.17.2", "dependencies": []},
    {"identity": "swift-snapshot-testing", "name": "swift-snapshot-testing",
     "url": "https://github.com/pointfreeco/swift-snapshot-testing", "version": "1.18.0", "dependencies": []}]}
  """

// `swift package dump-package` for the package above: the App product builds the App target, and the test
// target uses App and SnapshotTesting.
private let manifest = """
  {"name": "App", "products": [{"name": "App", "targets": ["App"], "type": {"library": ["automatic"]}}],
   "targets": [
    {"name": "App", "type": "regular", "dependencies": [{"product": ["Logging", "swift-log", null, null]}]},
    {"name": "AppTests", "type": "test", "dependencies": [{"byName": ["App", null]},
     {"product": ["SnapshotTesting", "swift-snapshot-testing", null, null]}]}]}
  """

private let app = ComponentID.local(RelativePath("App"))
private let log = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-log@1.17.2")
private let snapshot = ComponentID(rawValue: "pkg:swift/github.com/pointfreeco/swift-snapshot-testing@1.18.0")

/// Scans a repository holding one locally resolved package `App`, answering the toolchain with the
/// native fixture above.
private func scanTestOnlyFixture(includeDev: Bool) async throws -> SBOMDocument {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data("// swift-tools-version:6.0\n".utf8), to: "App/Package.swift", in: root)
  try markResolved(root.appendingPathComponent("App"))
  let runner = FakeRunner { _, args in
    if args == ["--version"] {
      return ToolOutput(status: 0, stdout: Data("Swift version 6.4.2 (swift-6.4.2-RELEASE)\n".utf8), stderr: Data())
    }
    if args.contains("generate-sbom"), let i = args.firstIndex(of: "--sbom-output-dir") {
      let file = URL(fileURLWithPath: args[i + 1], isDirectory: true).appendingPathComponent("cyclonedx1-app.json")
      try Data(nativeSBOM.utf8).write(to: file)
      return ToolOutput(status: 0, stdout: Data(), stderr: Data())
    }
    if args.contains("show-dependencies") {
      return ToolOutput(status: 0, stdout: Data(showDependencies.utf8), stderr: Data())
    }
    if args.contains("dump-package") {
      return ToolOutput(status: 0, stdout: Data(manifest.utf8), stderr: Data())
    }
    return ToolOutput(status: 1, stdout: Data(), stderr: Data("unexpected \(args)".utf8))
  }
  let options = ScanOptions(root: root, useSwift: true, includeDev: includeDev)
  return try await Scanner(options: options, runner: runner).scan()
}

@Test func testOnlySwiftDependenciesAreDevDependencies() async throws {
  let doc = try await scanTestOnlyFixture(includeDev: false)
  #expect(doc.inventory.sections.map(\.completeness) == [.complete])
  #expect(doc.inventory.components[app.product("AppTests")] == nil)
  #expect(doc.inventory.components[snapshot] == nil)
  #expect(doc.inventory.components[snapshot.product("SnapshotTesting")] == nil)
  #expect(doc.inventory.components[log]?.scope == .required)
  #expect(doc.inventory.edges[app] == [log])
  #expect(doc.inventory.edges[app.product("App")] == [log.product("Logging")])
}

@Test func includeDevKeepsTestOnlySwiftDependenciesAsOptional() async throws {
  let doc = try await scanTestOnlyFixture(includeDev: true)
  #expect(doc.inventory.components[app.product("AppTests")]?.scope == .optional)
  #expect(doc.inventory.components[snapshot]?.scope == .optional)
  #expect(doc.inventory.components[snapshot.product("SnapshotTesting")]?.scope == .optional)
  #expect(doc.inventory.components[log]?.scope == .required)
  #expect(doc.inventory.edges[app] == [log, snapshot])
}

// swift-snapshot-testing also ships InlineSnapshotTesting, which depends on swift-syntax. Only the test
// target uses the package, so its unused product and what only that product reaches are test-only too.
private let nativeSBOMWithSiblingProduct = """
  {"components": [
    {"bom-ref": "app", "name": "app", "type": "application", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "app:App", "name": "App", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "app:AppTests", "name": "AppTests", "type": "application", "scope": "excluded",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-snapshot-testing", "name": "swift-snapshot-testing", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "swift-snapshot-testing:SnapshotTesting", "name": "SnapshotTesting", "type": "library",
     "scope": "required", "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-snapshot-testing:InlineSnapshotTesting", "name": "InlineSnapshotTesting", "type": "library",
     "scope": "required", "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-syntax", "name": "swift-syntax", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "swift-syntax:SwiftSyntax", "name": "SwiftSyntax", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]}],
   "dependencies": [
    {"ref": "app", "dependsOn": ["app:App", "app:AppTests", "swift-snapshot-testing"]},
    {"ref": "app:AppTests", "dependsOn": ["swift-snapshot-testing:SnapshotTesting"]},
    {"ref": "swift-snapshot-testing", "dependsOn": ["swift-snapshot-testing:SnapshotTesting",
     "swift-snapshot-testing:InlineSnapshotTesting", "swift-syntax"]},
    {"ref": "swift-snapshot-testing:InlineSnapshotTesting", "dependsOn": ["swift-syntax:SwiftSyntax"]},
    {"ref": "swift-syntax", "dependsOn": ["swift-syntax:SwiftSyntax"]}]}
  """

private let showDependenciesWithSiblingProduct = """
  {"identity": "app", "name": "App", "url": "/FIXTURE/App", "version": "unspecified", "dependencies": [
    {"identity": "swift-snapshot-testing", "name": "swift-snapshot-testing",
     "url": "https://github.com/pointfreeco/swift-snapshot-testing", "version": "1.18.0", "dependencies": [
      {"identity": "swift-syntax", "name": "swift-syntax", "url": "https://github.com/swiftlang/swift-syntax",
       "version": "600.0.0", "dependencies": []}]}]}
  """

@Test func testOnlyPackageMakesAllItsProductsOptional() throws {
  let manifest = """
    {"name": "App", "products": [{"name": "App", "targets": ["App"], "type": {"library": ["automatic"]}}],
     "targets": [{"name": "App", "type": "regular", "dependencies": []},
      {"name": "AppTests", "type": "test", "dependencies": [{"target": ["App", null]},
       {"product": ["SnapshotTesting", "swift-snapshot-testing", null, null]}]}]}
    """
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(nativeSBOMWithSiblingProduct.utf8), showDependencies: Data(showDependenciesWithSiblingProduct.utf8),
    resolved: nil, packageDump: Data(manifest.utf8), packageDirectory: RelativePath("App"), scanRoot: "/FIXTURE")
  let scopes = Dictionary(uniqueKeysWithValues: result.components.map { ($0.id.rawValue, $0.scope) })
  let syntax = ComponentID(rawValue: "pkg:swift/github.com/swiftlang/swift-syntax@600.0.0")
  #expect(scopes[snapshot.product("InlineSnapshotTesting").rawValue] == .optional)
  #expect(scopes[syntax.rawValue] == .optional)
  #expect(scopes[syntax.product("SwiftSyntax").rawValue] == .optional)
  #expect(scopes[app.product("App").rawValue] == .required)
}

// A root package with plain targets and a test target but no `products:`: the native SBOM lists only
// the test product, so nothing shows what the package's own code uses.
private let nativeSBOMWithOnlyATestProduct = """
  {"components": [
    {"bom-ref": "app", "name": "app", "type": "application", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "app:AppTests", "name": "AppTests", "type": "application", "scope": "excluded",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-log", "name": "swift-log", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-package"}]},
    {"bom-ref": "swift-log:Logging", "name": "Logging", "type": "library", "scope": "required",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]},
    {"bom-ref": "swift-log:LoggingTests", "name": "LoggingTests", "type": "application", "scope": "excluded",
     "properties": [{"name": "swift-entity", "value": "swift-product"}]}],
   "dependencies": [
    {"ref": "app", "dependsOn": ["app:AppTests", "swift-log"]},
    {"ref": "app:AppTests", "dependsOn": ["swift-log:Logging"]},
    {"ref": "swift-log", "dependsOn": ["swift-log:Logging"]}]}
  """

@Test func rootWithoutNonTestProductsMarksNothingTestOnly() throws {
  let showDeps = """
    {"identity": "app", "name": "App", "url": "/FIXTURE/App", "version": "unspecified", "dependencies": [
      {"identity": "swift-log", "name": "swift-log", "url": "https://github.com/apple/swift-log",
       "version": "1.17.2", "dependencies": []}]}
    """
  let manifest = """
    {"name": "App", "products": [], "targets": [
      {"name": "App", "type": "regular", "dependencies": [{"product": ["Logging", "swift-log", null, null]}]},
      {"name": "AppTests", "type": "test", "dependencies": [{"byName": ["App", null]}]}]}
    """
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(nativeSBOMWithOnlyATestProduct.utf8), showDependencies: Data(showDeps.utf8),
    resolved: nil, packageDump: Data(manifest.utf8), packageDirectory: RelativePath("App"), scanRoot: "/FIXTURE")
  let scopes = Dictionary(uniqueKeysWithValues: result.components.map { ($0.id, $0.scope) })
  // Test products are dev-only wherever they are; what they reach may be used by the plain targets too.
  #expect(scopes[app.product("AppTests")] == .optional)
  #expect(scopes[log.product("LoggingTests")] == .optional)
  #expect(scopes[log] == .required)
  #expect(scopes[log.product("Logging")] == .required)
}

// The plain-target package above with an unrelated executable product Tool added. Tool is a non-test
// product, but it does not build App, so what App uses is still unknown.
private let nativeSBOMWithAnUnrelatedProduct = nativeSBOMWithOnlyATestProduct
  .replacingOccurrences(
    of: #"{"bom-ref": "swift-log", "name""#,
    with: #"{"bom-ref": "app:Tool", "name": "Tool", "type": "application", "scope": "required", "#
      + #""properties": [{"name": "swift-entity", "value": "swift-product"}]}, {"bom-ref": "swift-log", "name""#)
  .replacingOccurrences(of: #"["app:AppTests", "swift-log"]"#, with: #"["app:AppTests", "app:Tool", "swift-log"]"#)

private let showDependenciesWithSwiftLog = """
  {"identity": "app", "name": "App", "url": "/FIXTURE/App", "version": "unspecified", "dependencies": [
    {"identity": "swift-log", "name": "swift-log", "url": "https://github.com/apple/swift-log",
     "version": "1.17.2", "dependencies": []}]}
  """

private func scopes(native: String, manifest: String?) throws -> [ComponentID: Scope] {
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(native.utf8), showDependencies: Data(showDependenciesWithSwiftLog.utf8), resolved: nil,
    packageDump: manifest.map { Data($0.utf8) }, packageDirectory: RelativePath("App"), scanRoot: "/FIXTURE")
  return Dictionary(uniqueKeysWithValues: result.components.map { ($0.id, $0.scope) })
}

/// A non-test target that no non-test product builds may use what only test products reach, so nothing
/// beyond the test products is marked.
@Test func nonTestTargetOutsideEveryNonTestProductMarksNothingTestOnly() throws {
  let manifest = """
    {"name": "App", "products": [{"name": "Tool", "targets": ["Tool"], "type": {"executable": null}}],
     "targets": [
      {"name": "App", "type": "regular", "dependencies": [{"product": ["Logging", "swift-log", null, null]}]},
      {"name": "Tool", "type": "executable", "dependencies": []},
      {"name": "AppTests", "type": "test", "dependencies": [{"byName": ["App", null]}]}]}
    """
  let scopes = try scopes(native: nativeSBOMWithAnUnrelatedProduct, manifest: manifest)
  #expect(scopes[app.product("Tool")] == .required)
  #expect(scopes[app.product("AppTests")] == .optional)
  #expect(scopes[log] == .required)
  #expect(scopes[log.product("Logging")] == .required)
}

/// The App product builds every non-test target: directly, through `byName` and `target` dependencies, or
/// as the product SwiftPM synthesizes for an executable target no product names. What only the tests reach
/// is then test-only.
@Test(arguments: [
  #"""
  {"name": "App", "products": [], "targets": [{"name": "App", "type": "executable", "dependencies": []},
   {"name": "AppTests", "type": "test", "dependencies": [{"byName": ["App", null]}]}]}
  """#,
  #"""
  {"name": "App", "products": [{"name": "App", "targets": ["App"], "type": {"library": ["automatic"]}}],
   "targets": [{"name": "App", "type": "regular", "dependencies": [{"byName": ["Core", null]}]},
    {"name": "Core", "type": "regular", "dependencies": [{"target": ["Base", null]}]},
    {"name": "Base", "type": "regular", "dependencies": []},
    {"name": "AppTests", "type": "test", "dependencies": [{"byName": ["App", null]}]}]}
  """#,
])
func nonTestProductsCoveringEveryTargetKeepTheInference(manifest: String) throws {
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(nativeSBOMWithSiblingProduct.utf8), showDependencies: Data(showDependenciesWithSiblingProduct.utf8),
    resolved: nil, packageDump: Data(manifest.utf8), packageDirectory: RelativePath("App"), scanRoot: "/FIXTURE")
  let scopes = Dictionary(uniqueKeysWithValues: result.components.map { ($0.id, $0.scope) })
  #expect(scopes[snapshot] == .optional)
  #expect(scopes[app.product("App")] == .required)
}

/// Without the manifest, or with one Martlet cannot read, target coverage is unknown: only test products
/// are optional.
@Test(arguments: [nil, "{ not json", #"{"name": "App"}"#])
func unknownTargetCoverageMarksNothingTestOnly(manifest: String?) throws {
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(nativeSBOMWithSiblingProduct.utf8), showDependencies: Data(showDependenciesWithSiblingProduct.utf8),
    resolved: nil, packageDump: manifest.map { Data($0.utf8) }, packageDirectory: RelativePath("App"), scanRoot: "/FIXTURE")
  let scopes = Dictionary(uniqueKeysWithValues: result.components.map { ($0.id, $0.scope) })
  #expect(scopes[app.product("AppTests")] == .optional)
  #expect(scopes[snapshot] == .required)
  #expect(scopes[snapshot.product("SnapshotTesting")] == .required)
}
