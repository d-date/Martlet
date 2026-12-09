import Foundation
#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif
@testable import Martlet
import MartletCatalogers
import MartletEncoders
import MartletModel
import MartletSwiftPM
import Testing

private let mono = fixturesDirectory.appendingPathComponent("repos/mono", isDirectory: true)

private func swiftID(_ url: String, _ version: String) -> ComponentID {
  .purl(PackageURL.swift(gitURL: url, version: version)!)
}

private func npmID(_ name: String, _ version: String) -> ComponentID {
  .purl(PackageURL.npm(name: name, version: version))
}

private let argumentParser = swiftID("https://github.com/apple/swift-argument-parser", "1.8.2")
private let swiftLog = swiftID("https://github.com/apple/swift-log", "1.17.2")
private let cryptoSwift = swiftID("https://github.com/krzyzanowskim/CryptoSwift.git", "1.10.0")
private let lodash = npmID("lodash", "4.17.20")
private let isNumber = npmID("is-number", "7.0.0")

private func options(
  _ root: URL, ecosystems: Set<Ecosystem> = Set(Ecosystem.allCases), useSwift: Bool = false,
  includeDev: Bool = false, name: String? = nil
) -> ScanOptions {
  ScanOptions(
    root: root, excludes: .defaults, ecosystems: ecosystems, useSwift: useSwift, includeDev: includeDev,
    name: name)
}

private func scan(_ options: ScanOptions) async throws -> SBOMDocument {
  try await Scanner(options: options, runner: NoToolsRunner()).scan()
}

@Test func monorepoProducesOneDocument() async throws {
  let doc = try await scan(options(mono))
  let top = ComponentID.local(RelativePath("."))
  let server = ComponentID.local(RelativePath("server"))
  let ios = ComponentID.local(RelativePath("ios"))
  let web = ComponentID.local(RelativePath("web"))
  let android = ComponentID.local(RelativePath("android/app"))
  let desktop = ComponentID.local(RelativePath("desktop"))
  let tools = ComponentID.local(RelativePath("tools"))
  let sqliteCore = ComponentID.purl(PackageURL.nuget(id: "microsoft.data.sqlite.core", version: "10.0.12"))
  let sqlitePCL = ComponentID.purl(PackageURL.nuget(id: "sqlitepclraw.core", version: "2.1.12"))
  let okio = ComponentID.purl(PackageURL.maven(group: "com.squareup.okio", artifact: "okio", version: "3.9.1"))
  let xText = ComponentID.purl(try #require(PackageURL.golang(module: "golang.org/x/text", version: "v0.21.0")))

  #expect(doc.root.id == top)
  #expect(doc.root.name == "mono")
  #expect(doc.root.kind == .application)
  #expect(doc.inventory.components[top] == doc.root)
  #expect(doc.inventory.edges[top] == [server, ios, web, android, desktop, tools])
  #expect(doc.inventory.edges[server] == [argumentParser, swiftLog])
  #expect(doc.inventory.edges[ios] == [cryptoSwift])
  #expect(doc.inventory.edges[web] == [lodash])
  // junit and hamcrest are test-only, so they are pruned without --include-dev.
  #expect(doc.inventory.edges[android] == [okio])
  #expect(doc.inventory.edges[desktop] == [sqliteCore])
  #expect(doc.inventory.edges[sqliteCore] == [sqlitePCL])
  #expect(doc.inventory.edges[tools] == [xText])
  #expect(doc.inventory.components[web]?.name == "web")
  #expect(doc.inventory.components[web]?.kind == .application)
  #expect(doc.inventory.sections.map(\.ecosystem) == [.swiftpm, .xcode, .npm, .gradle, .nuget, .go])
  #expect(doc.inventory.sections.map(\.project.string) == ["server", "ios", "web", "android/app", "desktop", "tools"])
}

@Test func nameOptionNamesTheTopLevelComponent() async throws {
  let doc = try await scan(options(mono, name: "Acme"))
  #expect(doc.root.name == "Acme")
  #expect(doc.inventory.components[.local(RelativePath("."))]?.name == "Acme")
}

@Test func filesystemRootWithoutNameIsNamedSBOM() {
  // `martlet scan /` must not name the top-level component `/`; ScanCommand names the file `sbom` too.
  #expect(ScanOptions(root: URL(fileURLWithPath: "/")).rootName == "sbom")
  #expect(ScanOptions(root: mono).rootName == "mono")
  #expect(ScanOptions(root: URL(fileURLWithPath: "/"), name: "Acme").rootName == "Acme")
}

@Test func rootLevelProjectIsTopLevel() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data(contentsOf: mono.appendingPathComponent("web/package-lock.json")), to: "package-lock.json", in: root)

  let doc = try await scan(options(root, name: "Demo"))
  let top = ComponentID.local(RelativePath("."))
  #expect(doc.root.id == top)
  #expect(doc.root.name == "Demo")
  #expect(doc.inventory.edges[top] == [lodash])
  #expect(doc.inventory.components.keys.filter { $0.rawValue.hasPrefix("file:") } == [top])
  #expect(doc.inventory.sections.map(\.project.string) == ["."])
}

@Test func devDependenciesExcludedByDefault() async throws {
  let web = ComponentID.local(RelativePath("web"))

  let byDefault = try await scan(options(mono))
  #expect(byDefault.inventory.components[isNumber] == nil)
  #expect(!byDefault.inventory.edges.values.contains { $0.contains(isNumber) })
  #expect(byDefault.inventory.sections.first { $0.ecosystem == .npm }?.roots == [lodash])

  let withDev = try await scan(options(mono, includeDev: true))
  #expect(withDev.inventory.components[isNumber]?.scope == .optional)
  #expect(withDev.inventory.edges[web] == [lodash, isNumber])
}

@Test func malformedLockfileIsDiagnosedNotFatal() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data(contentsOf: mono.appendingPathComponent("web/package-lock.json")), to: "web/package-lock.json", in: root)
  try write(Data("{ not json".utf8), to: "broken/package-lock.json", in: root)

  let doc = try await scan(options(root))
  let errors = doc.diagnostics.filter { $0.severity == .error }
  #expect(errors.count == 1)
  #expect(errors.first?.source == RelativePath("broken/package-lock.json"))
  #expect(errors.first?.message == "Skipped: package-lock.json: not valid JSON")
  #expect(doc.inventory.components[lodash] != nil)
  // The broken file's project stays in the document, with nothing known about it.
  let broken = ComponentID.local(RelativePath("broken"))
  #expect(doc.inventory.edges[.local(RelativePath("."))] == [.local(RelativePath("web")), broken])
  #expect(doc.inventory.edges[broken] == nil)
  let section = doc.inventory.sections.first { $0.project == RelativePath("broken") }
  #expect(section?.ecosystem == .npm)
  #expect(section?.completeness == .unknown)
}

@Test func unsupportedLockfileVersionIsAnUnknownProject() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data(#"{"lockfileVersion": 4, "packages": {}}"#.utf8), to: "web/package-lock.json", in: root)

  let doc = try await scan(options(root))
  #expect(doc.inventory.edges[.local(RelativePath("."))] == [.local(RelativePath("web"))])
  #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
  #expect(doc.inventory.sections.map(\.project) == [RelativePath("web")])
  #expect(
    doc.diagnostics.map(\.message) == ["Skipped: package-lock.json lockfileVersion 4 is not supported"])
}

@Test func unreadableXcodeResolvedFileKeepsItsProject() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data("{ not json".utf8), to: "ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", in: root)

  let doc = try await scan(options(root))
  let section = try #require(doc.inventory.sections.first)
  #expect(doc.inventory.sections.count == 1)
  #expect(section.ecosystem == .xcode)
  #expect(section.project == RelativePath("ios"))
  #expect(section.completeness == .unknown)
}

#if !os(Windows)
  @Test func unreadableDirectoryIsAnUnknownProject() async throws {
    let root = try makeTemporaryDirectory()
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: root.appendingPathComponent("secret").path)
      try? FileManager.default.removeItem(at: root)
    }
    try write(Data(contentsOf: mono.appendingPathComponent("web/package-lock.json")), to: "secret/package-lock.json", in: root)
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: root.appendingPathComponent("secret").path)
    // Running as root ignores permissions; there is nothing to test then.
    guard (try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("secret").path)) == nil else { return }

    let doc = try await scan(options(root, ecosystems: [.npm]))
    let secret = ComponentID.local(RelativePath("secret"))
    #expect(doc.inventory.edges[.local(RelativePath("."))] == [secret])
    #expect(doc.inventory.sections.map(\.project) == [RelativePath("secret")])
    #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
    #expect(doc.diagnostics.map(\.severity) == [.warning])
    #expect(doc.diagnostics.first?.source == RelativePath("secret"))
  }
#endif

@Test func unreadableLockfileEntryIsAnUnknownSection() {
  // On Linux a directory with read but no execute permission lists its entries, but they cannot be
  // inspected, so the walk reports the lockfile itself as unreadable rather than its directory.
  let (results, diagnostics) = Scanner.catalogInputs(
    walked(unreadable: [RelativePath("web/package-lock.json"), RelativePath("web/README.md")]), ecosystems: [.npm], handled: [],
    isDirectory: { _ in false })
  #expect(results.map(\.source) == [RelativePath("web/package-lock.json")])
  #expect(results.map(\.completeness) == [.unknown])
  #expect(results.flatMap(\.diagnostics).map(\.source) == [RelativePath("web/package-lock.json")])
  #expect(diagnostics.map(\.source) == [RelativePath("web/README.md")])
}

/// A colliding path where one entry is a directory hides that directory's projects, so it is unknown for
/// every ecosystem even when the entry the file system resolves the path to is the file.
@Test func collisionWithADirectoryIsAnUnknownProject() {
  let path = RelativePath("web/app")
  let walk = WalkedFileSystem(
    base: LocalFileSystem(root: URL(fileURLWithPath: "/nonexistent", isDirectory: true)),
    walk: WalkResult(files: [], unreadable: [path: .collision(["app", "web\\app"], hasDirectory: true)]))
  let (results, diagnostics) = Scanner.catalogInputs(
    walk, ecosystems: [.npm, .swiftpm], handled: [], isDirectory: { _ in false })
  #expect(results.map(\.ecosystem) == [Ecosystem.swiftpm, .npm].sorted())
  #expect(results.allSatisfy { $0.completeness == .unknown && $0.project == path })
  #expect(diagnostics.map(\.severity) == [.warning])
}

@Test func unreadableResolvedFileOfASwiftPackageIsLeftToTheSwiftPath() {
  // Where a single entry's attributes cannot be read (for example a Windows ACL), Package.swift can be
  // walked while Package.resolved is not; SwiftPMIntegration already reports that file for the package.
  let (results, diagnostics) = Scanner.catalogInputs(
    walked(unreadable: [RelativePath("App/Package.resolved"), RelativePath("Other/Package.resolved")]),
    ecosystems: [.swiftpm],
    handled: [RelativePath("App/Package.resolved")], isDirectory: { _ in false })
  #expect(results.map(\.source) == [RelativePath("Other/Package.resolved")])
  #expect(diagnostics.isEmpty)
}

#if !os(Windows)
  @Test func unsearchableDirectoryKeepsItsLockfileProject() async throws {
    // Running as root ignores permissions; there is nothing to test then.
    guard geteuid() != 0 else { return }
    let root = try makeTemporaryDirectory()
    let web = root.appendingPathComponent("web")
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: web.path)
      try? FileManager.default.removeItem(at: root)
    }
    try write(Data(contentsOf: mono.appendingPathComponent("web/package-lock.json")), to: "web/package-lock.json", in: root)
    // Readable but not searchable. Darwin's Foundation fails the listing (the directory is unknown);
    // swift-corelibs-foundation lists it and fails on the lockfile entry.
    try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: web.path)

    let doc = try await scan(options(root, ecosystems: [.npm]))
    #expect(doc.inventory.sections.map(\.project) == [RelativePath("web")])
    #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
  }
#endif

#if !os(Windows)
  /// Directory names that RelativePath rewrites: a backslash, and an NFD name (macOS-style dakuten),
  /// which byte-exact filesystems such as ext4 do not match against its NFC form.
  private let rawNames = ["we\\ird", "\u{30CF}\u{309A}ckage"]

  @Test(arguments: rawNames)
  func swiftPackageInARawNamedDirectoryIsRead(name: String) async throws {
    let root = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    let directory = root.appendingPathComponent(name, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    for file in ["Package.swift", "Package.resolved"] {
      try Data(contentsOf: mono.appendingPathComponent("server/\(file)")).write(to: directory.appendingPathComponent(file))
    }
    let package = ComponentID.local(RelativePath(name))

    // Without .build the integration reads Package.resolved itself.
    let unresolved = try await scan(options(root, ecosystems: [.swiftpm], useSwift: true))
    #expect(unresolved.inventory.edges[package] == [argumentParser, swiftLog])

    // With .build it sees the workspace state and asks the toolchain.
    try markResolved(directory, pins: Data(contentsOf: directory.appendingPathComponent("Package.resolved")))
    let resolved = try await Scanner(
      options: options(root, ecosystems: [.swiftpm], useSwift: true),
      runner: FakeRunner { _, _ in ToolOutput(status: 0, stdout: Data("hello".utf8), stderr: Data()) }
    ).scan()
    #expect(resolved.inventory.edges[package] == [argumentParser, swiftLog])
    #expect(resolved.diagnostics.contains { $0.message.contains("Swift 6.4+ not found") })
  }

  @Test(arguments: rawNames)
  func unreadableRawNamedDirectoryIsAnUnknownProject(name: String) async throws {
    let root = try makeTemporaryDirectory()
    let directory = root.appendingPathComponent(name, isDirectory: true)
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: directory.path)
      try? FileManager.default.removeItem(at: root)
    }
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: directory.path)
    // Running as root ignores permissions; there is nothing to test then.
    guard (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) == nil else { return }

    let doc = try await scan(options(root, ecosystems: [.npm]))
    #expect(doc.inventory.sections.map(\.project) == [RelativePath(name)])
    #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
  }
#endif

@Test func ecosystemsFilterResultsNotCatalogers() async throws {
  // The resolved cataloger is registered as .swiftpm but reports Xcode projects as .xcode.
  let doc = try await scan(options(mono, ecosystems: [.xcode]))
  #expect(doc.inventory.sections.map(\.ecosystem) == [.xcode])
  #expect(doc.inventory.edges[.local(RelativePath("."))] == [.local(RelativePath("ios"))])
}

@Test func swiftPackagesAreCatalogedOnceWithSwift() async throws {
  // Unresolved package: the integration falls back to Package.resolved without running tools.
  let doc = try await scan(options(mono, useSwift: true))
  let server = ComponentID.local(RelativePath("server"))
  #expect(doc.inventory.sections.filter { $0.project.string == "server" }.count == 1)
  #expect(doc.inventory.edges[server] == [argumentParser, swiftLog])
  #expect(doc.diagnostics.contains { $0.severity == .warning && $0.source == RelativePath("server/Package.resolved") })
}

@Test func outputDoesNotDependOnResultOrder() async throws {
  let forward = DocumentAssembler.assemble(results: try catalogMono(), rootName: "mono", includeDev: false)
  let backward = DocumentAssembler.assemble(
    results: try catalogMono().reversed(), rootName: "mono", includeDev: false)
  #expect(forward.inventory == backward.inventory)
  #expect(forward.diagnostics == backward.diagnostics)
}

private func catalogMono() throws -> [CatalogResult] {
  let fs = LocalFileSystem(root: mono)
  return try fs.walk(excluding: .defaults).files.flatMap { path in
    try CatalogerRegistry.catalogers(for: path, enabled: Set(Ecosystem.allCases)).map {
      try $0.catalog(InputFile(path: path, data: fs.read(path)), in: fs)
    }
  }
}

@Test func devInOneLockRequiredInAnotherKeepsOnlyTheRequiredEdge() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data(contentsOf: mono.appendingPathComponent("web/package-lock.json")), to: "web/package-lock.json", in: root)
  let api = """
    {
      "name": "api", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
      "packages": {
        "": { "name": "api", "version": "1.0.0", "dependencies": { "is-number": "7.0.0" } },
        "node_modules/is-number": {
          "version": "7.0.0",
          "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
          "license": "MIT"
        }
      }
    }
    """
  try write(Data(api.utf8), to: "api/package-lock.json", in: root)

  let doc = try await scan(options(root))
  #expect(doc.inventory.components[isNumber]?.scope == .required)
  #expect(doc.inventory.edges[.local(RelativePath("api"))] == [isNumber])
  #expect(doc.inventory.edges[.local(RelativePath("web"))] == [lodash])
}

@Test func packageWithoutResolvedIsStillAProject() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data(contentsOf: mono.appendingPathComponent("server/Package.swift")), to: "lib/Package.swift", in: root)

  let doc = try await scan(options(root))
  let lib = ComponentID.local(RelativePath("lib"))
  #expect(doc.inventory.edges[.local(RelativePath("."))] == [lib])
  #expect(doc.inventory.components[lib]?.name == "lib")
  #expect(doc.inventory.components[lib]?.kind == .application)
  #expect(doc.inventory.sections.count == 1)
  #expect(doc.inventory.sections.first?.ecosystem == .swiftpm)
  #expect(doc.inventory.sections.first?.completeness != .complete)
  let warnings = doc.diagnostics.filter { $0.severity == .warning && $0.source == RelativePath("lib/Package.swift") }
  #expect(warnings.count == 1)
}

@Test func excludedEcosystemsAreNotParsed() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data("{ not json".utf8), to: "web/package-lock.json", in: root)
  try write(Data("{ not json".utf8), to: "ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", in: root)

  let npmOnly = try await scan(options(root, ecosystems: [.npm]))
  #expect(npmOnly.diagnostics.filter { $0.severity == .error }.map(\.source) == [RelativePath("web/package-lock.json")])

  // Xcode resolved files are read by the .swiftpm-registered cataloger, so it still runs for .xcode.
  let xcodeOnly = try await scan(options(root, ecosystems: [.xcode]))
  #expect(xcodeOnly.diagnostics.filter { $0.severity == .error }.count == 1)
}

@Test func existingComponentAtProjectKeepsItsKind() {
  let app = ComponentID.local(RelativePath("App"))
  let lib = ComponentID.local(RelativePath("Lib"))
  let pathDependency = CatalogResult(
    ecosystem: .swiftpm, source: RelativePath("App/Package.swift"), roots: [app],
    components: [Component(id: app, name: "App", kind: .application), Component(id: lib, name: "Lib", kind: .library)],
    edges: [app: [lib]], completeness: .complete)
  let libPins = CatalogResult(
    ecosystem: .swiftpm, source: RelativePath("Lib/Package.resolved"), roots: [swiftLog],
    components: [Component(id: swiftLog, name: "swift-log")], edges: [:], completeness: .unknown)

  let doc = DocumentAssembler.assemble(results: [pathDependency, libPins], rootName: "repo", includeDev: false)
  #expect(doc.inventory.components[lib]?.kind == .library)
  #expect(doc.inventory.edges[.local(RelativePath("."))] == [app, lib])
  #expect(doc.inventory.edges[lib] == [swiftLog])
}

#if !os(Windows)
  /// A Package.resolved the walk does not list (a symlink, or an excluded file) is missing in both modes,
  /// rather than read from disk by the Swift path alone.
  @Test(arguments: [true, false])
  func resolvedFileTheWalkSkipsIsMissing(useSwift: Bool) async throws {
    let root = try makeTemporaryDirectory()
    let outside = try makeTemporaryDirectory()
    defer {
      try? FileManager.default.removeItem(at: root)
      try? FileManager.default.removeItem(at: outside)
    }
    let manifest = try Data(contentsOf: mono.appendingPathComponent("server/Package.swift"))
    let resolved = try Data(contentsOf: mono.appendingPathComponent("server/Package.resolved"))
    try write(resolved, to: "Package.resolved", in: outside)
    try write(manifest, to: "Linked/Package.swift", in: root)
    try FileManager.default.createSymbolicLink(
      at: root.appendingPathComponent("Linked/Package.resolved"),
      withDestinationURL: outside.appendingPathComponent("Package.resolved"))
    try write(manifest, to: "Skipped/Package.swift", in: root)
    try write(resolved, to: "Skipped/Package.resolved", in: root)

    let excludes = ExcludeRules(
      directoryNames: ExcludeRules.defaults.directoryNames, globs: ["Skipped/Package.resolved"])
    let doc = try await scan(
      ScanOptions(root: root, excludes: excludes, ecosystems: [.swiftpm], useSwift: useSwift))
    for name in ["Linked", "Skipped"] {
      let project = ComponentID.local(RelativePath(name))
      #expect(doc.inventory.edges[project] == nil)
      let sections = doc.inventory.sections.filter { $0.project == RelativePath(name) }
      #expect(sections.map(\.source) == [RelativePath("\(name)/Package.swift")])
      #expect(sections.allSatisfy { if case .incomplete = $0.completeness { true } else { false } })
    }
    #expect(doc.inventory.components[argumentParser] == nil)
  }
#endif

@Test func unreadableResolvedFileIsNotAlsoAPackageWithoutOne() {
  // --no-swift: the unreadable file is reported as an unknown section by `catalogInputs`.
  let walk = walked(
    files: [RelativePath("App/Package.swift"), RelativePath("Lib/Package.swift")],
    unreadable: [RelativePath("App/Package.resolved")])
  #expect(Scanner.manifestsWithoutResolvedFile(walk) == [RelativePath("Lib")])
}

/// An unreadable Package.swift is still its package's project, unless a Package.resolved beside it,
/// readable or not, already reports that package. Both modes take the same path.
@Test func unreadableManifestIsAnUnknownSwiftPMProject() {
  let manifest = RelativePath("App/Package.swift")
  let (results, diagnostics) = Scanner.catalogInputs(
    walked(unreadable: [manifest]), ecosystems: [.swiftpm, .npm], handled: [], isDirectory: { _ in false })
  #expect(results.map(\.ecosystem) == [.swiftpm])
  #expect(results.map(\.source) == [manifest])
  #expect(results.map(\.completeness) == [.unknown])
  #expect(results.flatMap(\.diagnostics).map(\.severity) == [.error])
  #expect(diagnostics.isEmpty)

  let doc = DocumentAssembler.assemble(results: results, rootName: "repo", includeDev: false)
  #expect(doc.inventory.sections.map(\.project) == [RelativePath("App")])
  #expect(doc.inventory.edges[.local(RelativePath("."))] == [.local(RelativePath("App"))])
}

@Test func unreadableManifestBesideAResolvedFileIsOnlyAWarning() {
  let manifest = RelativePath("App/Package.swift")
  let resolved = RelativePath("App/Package.resolved")
  // Readable: the file loop catalogs it.
  let listed = Scanner.catalogInputs(
    walked(files: [resolved], unreadable: [manifest]), ecosystems: [.swiftpm], handled: [], isDirectory: { _ in false })
  #expect(listed.results.filter { $0.source == manifest }.isEmpty)
  #expect(listed.diagnostics.map(\.source) == [manifest])
  #expect(listed.diagnostics.map(\.severity) == [.warning])
  // Unreadable too: the Package.resolved section is the package's one unknown section.
  let both = Scanner.catalogInputs(
    walked(unreadable: [resolved, manifest]), ecosystems: [.swiftpm], handled: [], isDirectory: { _ in false })
  #expect(both.results.map(\.source) == [resolved])
  #expect(both.diagnostics.map(\.source) == [manifest])
}

@Test func unreadableManifestIsOnlyAWarningWithoutSwiftPM() {
  let (results, diagnostics) = Scanner.catalogInputs(
    walked(unreadable: [RelativePath("App/Package.swift")]), ecosystems: [.npm, .xcode], handled: [],
    isDirectory: { _ in false })
  #expect(results.isEmpty)
  #expect(diagnostics.map(\.severity) == [.warning])
}

#if !os(Windows)
  @Test(arguments: [true, false])
  func unsearchableDirectoryKeepsItsSwiftPackageProject(useSwift: Bool) async throws {
    // Running as root ignores permissions; there is nothing to test then.
    guard geteuid() != 0 else { return }
    let root = try makeTemporaryDirectory()
    let app = root.appendingPathComponent("App")
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: app.path)
      try? FileManager.default.removeItem(at: root)
    }
    try write(Data(contentsOf: mono.appendingPathComponent("server/Package.swift")), to: "App/Package.swift", in: root)
    // Darwin's Foundation fails the listing (the directory is unknown); swift-corelibs-foundation lists
    // it and fails on the Package.swift entry.
    try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: app.path)

    let doc = try await scan(options(root, ecosystems: [.swiftpm], useSwift: useSwift))
    #expect(doc.inventory.sections.map(\.project) == [RelativePath("App")])
    #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
  }
#endif

#if !os(Windows)
  @Test func unreadablePackageJSONBesideAV1LockIsNotCalledMissing() async throws {
    // Running as root ignores permissions; there is nothing to test then.
    guard geteuid() != 0 else { return }
    let root = try makeTemporaryDirectory()
    let manifest = root.appendingPathComponent("web/package.json")
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: manifest.path)
      try? FileManager.default.removeItem(at: root)
    }
    try write(Data(contentsOf: fixturesDirectory.appendingPathComponent("npm/lock-v1.json")), to: "web/package-lock.json", in: root)
    try write(Data(contentsOf: fixturesDirectory.appendingPathComponent("npm/lock-v1.package.json")), to: "web/package.json", in: root)
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: manifest.path)

    let doc = try await scan(options(root, ecosystems: [.npm]))
    let messages = doc.diagnostics.filter { $0.source == RelativePath("web/package-lock.json") }.map(\.message)
    #expect(messages == ["package.json beside the v1 lock file cannot be read: direct dependencies are guessed"])
  }
#endif

#if !os(Windows)
  /// A package.json the walk does not list (a symlink, or an excluded file) is missing to a v1 lock, as a
  /// skipped Package.resolved is to the Swift path.
  @Test func packageJSONTheWalkSkipsIsMissingBesideAV1Lock() async throws {
    let root = try makeTemporaryDirectory()
    let outside = try makeTemporaryDirectory()
    defer {
      try? FileManager.default.removeItem(at: root)
      try? FileManager.default.removeItem(at: outside)
    }
    let lock = try Data(contentsOf: fixturesDirectory.appendingPathComponent("npm/lock-v1.json"))
    let manifest = try Data(contentsOf: fixturesDirectory.appendingPathComponent("npm/lock-v1.package.json"))
    try write(manifest, to: "package.json", in: outside)
    try write(lock, to: "linked/package-lock.json", in: root)
    try FileManager.default.createSymbolicLink(
      at: root.appendingPathComponent("linked/package.json"),
      withDestinationURL: outside.appendingPathComponent("package.json"))
    try write(lock, to: "skipped/package-lock.json", in: root)
    try write(manifest, to: "skipped/package.json", in: root)
    try write(lock, to: "read/package-lock.json", in: root)
    try write(manifest, to: "read/package.json", in: root)

    let excludes = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["skipped/package.json"])
    let doc = try await scan(ScanOptions(root: root, excludes: excludes, ecosystems: [.npm], useSwift: false))
    for name in ["linked", "skipped"] {
      let messages = doc.diagnostics.filter { $0.source == RelativePath("\(name)/package-lock.json") }.map(\.message)
      #expect(messages == ["No package.json beside the v1 lock file: direct dependencies are guessed"])
    }
    #expect(doc.inventory.sections.first { $0.project == RelativePath("read") }?.completeness == .complete)
  }
#endif

private func npmLock(_ name: String) -> Data {
  Data(
    """
    {"lockfileVersion": 3, "packages": {
      "": {"dependencies": {"\(name)": "1.0.0"}},
      "node_modules/\(name)": {"version": "1.0.0"}
    }}
    """.utf8)
}

/// npm installs from npm-shrinkwrap.json and ignores a package-lock.json beside it.
@Test func shrinkwrapTakesPrecedenceOverPackageLock() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(npmLock("from-shrinkwrap"), to: "web/npm-shrinkwrap.json", in: root)
  try write(npmLock("from-lock"), to: "web/package-lock.json", in: root)
  // Only a shrinkwrap in the same directory counts.
  try write(npmLock("nested-lock"), to: "web/sub/package-lock.json", in: root)

  let doc = try await scan(options(root, ecosystems: [.npm]))
  #expect(doc.inventory.sections.map(\.source.string) == ["web/npm-shrinkwrap.json", "web/sub/package-lock.json"])
  #expect(doc.inventory.components[npmID("from-shrinkwrap", "1.0.0")] != nil)
  #expect(doc.inventory.components[npmID("from-lock", "1.0.0")] == nil)
  #expect(doc.inventory.components[npmID("nested-lock", "1.0.0")] != nil)
  #expect(
    doc.diagnostics == [
      Diagnostic(
        severity: .note, source: RelativePath("web/package-lock.json"),
        message: "Ignored: npm-shrinkwrap.json takes precedence")
    ])
}

/// A shrinkwrap the walk does not list (excluded, or a symlink) is not read, so the lock beside it is.
@Test func shrinkwrapTheWalkSkipsDoesNotHideThePackageLock() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(npmLock("excluded-shrinkwrap"), to: "excluded/npm-shrinkwrap.json", in: root)
  try write(npmLock("excluded-lock"), to: "excluded/package-lock.json", in: root)
  #if !os(Windows)
    try write(npmLock("linked-shrinkwrap"), to: "target/npm-shrinkwrap.json", in: root)
    try write(npmLock("linked-lock"), to: "linked/package-lock.json", in: root)
    try FileManager.default.createSymbolicLink(
      at: root.appendingPathComponent("linked/npm-shrinkwrap.json"),
      withDestinationURL: root.appendingPathComponent("target/npm-shrinkwrap.json"))
  #endif

  let excludes = ExcludeRules(
    directoryNames: ExcludeRules.defaults.directoryNames, globs: ["excluded/npm-shrinkwrap.json", "target/"])
  let doc = try await scan(ScanOptions(root: root, excludes: excludes, ecosystems: [.npm], useSwift: false))
  #expect(doc.inventory.components[npmID("excluded-lock", "1.0.0")] != nil)
  #expect(doc.inventory.components[npmID("excluded-shrinkwrap", "1.0.0")] == nil)
  #if !os(Windows)
    #expect(doc.inventory.components[npmID("linked-lock", "1.0.0")] != nil)
    #expect(doc.inventory.components[npmID("linked-shrinkwrap", "1.0.0")] == nil)
  #endif
  #expect(doc.diagnostics.isEmpty)
}

#if !os(Windows)
  /// npm would still install from a shrinkwrap Martlet cannot read, so the project is unknown rather than
  /// described by the package-lock.json npm ignores.
  @Test func unreadableShrinkwrapStillTakesPrecedence() async throws {
    // Running as root ignores permissions; there is nothing to test then.
    guard geteuid() != 0 else { return }
    let root = try makeTemporaryDirectory()
    let shrinkwrap = root.appendingPathComponent("web/npm-shrinkwrap.json")
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: shrinkwrap.path)
      try? FileManager.default.removeItem(at: root)
    }
    try write(npmLock("from-shrinkwrap"), to: "web/npm-shrinkwrap.json", in: root)
    try write(npmLock("from-lock"), to: "web/package-lock.json", in: root)
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: shrinkwrap.path)

    let doc = try await scan(options(root, ecosystems: [.npm]))
    #expect(doc.inventory.sections.map(\.source.string) == ["web/npm-shrinkwrap.json"])
    #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
    #expect(doc.inventory.components[npmID("from-lock", "1.0.0")] == nil)
    #expect(doc.diagnostics.contains { $0.severity == .note && $0.source == RelativePath("web/package-lock.json") })
  }
#endif

#if !os(Windows)
  /// Two entries that read as one path are reported as one that cannot be read, and the warning names both.
  @Test func entriesWithTheSameNormalizedPathAreAnUnknownSection() async throws {
    let root = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    try write(npmLock("from-nested"), to: "web/package-lock.json", in: root)
    try write(npmLock("from-backslash"), to: "web\\package-lock.json", in: root)

    let doc = try await scan(options(root, ecosystems: [.npm]))
    #expect(doc.inventory.sections.map(\.source.string) == ["web/package-lock.json"])
    #expect(doc.inventory.sections.map(\.completeness) == [.unknown])
    #expect(doc.inventory.components[npmID("from-nested", "1.0.0")] == nil)
    #expect(doc.inventory.components[npmID("from-backslash", "1.0.0")] == nil)
    let source = RelativePath("web/package-lock.json")
    #expect(
      doc.diagnostics.filter { $0.source == source } == [
        Diagnostic(
          severity: .warning, source: source,
          message: "Skipped: 'package-lock.json' and 'web\\package-lock.json' have the same path once `\\` is read as `/` and names are NFC-normalized"),
        Diagnostic(severity: .error, source: source, message: "Skipped: cannot be read"),
      ])
  }

  /// A package-lock.json the walk cannot read is ignored like a readable one when npm-shrinkwrap.json,
  /// readable or not, sits beside it: npm installs from the shrinkwrap either way.
  @Test(arguments: [false, true])
  func unreadablePackageLockBesideShrinkwrapIsIgnored(shrinkwrapCollides: Bool) async throws {
    let root = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    try write(npmLock("from-shrinkwrap"), to: "web/npm-shrinkwrap.json", in: root)
    try write(npmLock("from-lock"), to: "web/package-lock.json", in: root)
    // Collisions make both unreadable.
    try write(npmLock("from-backslash"), to: "web\\package-lock.json", in: root)
    if shrinkwrapCollides { try write(npmLock("other"), to: "web\\npm-shrinkwrap.json", in: root) }

    let doc = try await scan(options(root, ecosystems: [.npm]))
    #expect(doc.inventory.sections.map(\.source.string) == ["web/npm-shrinkwrap.json"])
    #expect(doc.inventory.sections.map(\.completeness) == [shrinkwrapCollides ? .unknown : .complete])
    let lock = RelativePath("web/package-lock.json")
    #expect(
      doc.diagnostics.filter { $0.source == lock && $0.severity != .warning } == [
        Diagnostic(severity: .note, source: lock, message: "Ignored: npm-shrinkwrap.json takes precedence")
      ])
  }

  /// `..\evil` would read as a path outside `web`, and `\` as `app` itself. Neither is read: the directory is
  /// an unknown project under its own name, and `app` keeps its lockfile.
  @Test func namesThatDoNotReadAsAPathBelowTheirDirectoryAreSkipped() async throws {
    let root = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    try write(npmLock("from-evil"), to: "web/..\\evil/package-lock.json", in: root)
    try write(npmLock("from-app"), to: "app/package-lock.json", in: root)
    try write(Data(), to: "app/\\", in: root)

    let doc = try await scan(options(root, ecosystems: [.npm]))
    #expect(doc.inventory.sections.map(\.project.string) == ["app", "web/..%5Cevil"])
    #expect(doc.inventory.sections.map(\.completeness) == [.complete, .unknown])
    #expect(doc.inventory.components[npmID("from-app", "1.0.0")] != nil)
    #expect(doc.inventory.components[npmID("from-evil", "1.0.0")] == nil)
    let file = RelativePath("app/%5C")
    #expect(
      doc.diagnostics.filter { $0.source == file } == [
        Diagnostic(
          severity: .warning, source: file,
          message: "Skipped: '\\' does not read as a path below its directory once `\\` is read as `/`"),
        Diagnostic(severity: .warning, source: file, message: "Skipped: cannot be read"),
      ])
  }
#endif

/// Without Package.resolved the dependencies are unknown, so the package stays incomplete; the warning
/// says so rather than only telling the user to resolve, since a package without dependencies has
/// nothing to resolve and never gets one.
@Test func packageWithoutResolvedFileWarnsThatDependenciesAreUnknown() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try write(Data("// swift-tools-version: 6.0\n".utf8), to: "App/Package.swift", in: root)
  let doc = try await scan(options(root))
  #expect(doc.inventory.sections.map(\.completeness) == [.incomplete(reason: Scanner.unresolvedReason)])
  let warning = try #require(doc.diagnostics.first { $0.source == RelativePath("App/Package.swift") })
  #expect(warning.severity == .warning)
  #expect(warning.message.contains("dependencies are unknown"))
  #expect(warning.message.contains("no dependencies"))
}

/// `vendor`, `target` and `bin` are skipped by default but can hold real projects, so each one skipped
/// gets a note. Names that are never project code (`node_modules`), and directories the user excluded
/// themselves, get none. Notes do not fail `--fail-on warning`.
@Test func ambiguousDefaultExcludesAreNoted() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let lock = Data(#"{"lockfileVersion": 3, "packages": {"": {}}}"#.utf8)
  for directory in ["vendor", "a/target", "bin", "node_modules", "mine/vendor"] {
    try write(lock, to: "\(directory)/package-lock.json", in: root)
  }
  let rules = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["mine"])
  let doc = try await scan(ScanOptions(root: root, excludes: rules, ecosystems: [.npm], useSwift: false))
  #expect(doc.inventory.sections.isEmpty)
  let notes = doc.diagnostics.filter { $0.severity == .note }
  #expect(notes.compactMap(\.source) == [RelativePath("a/target"), RelativePath("bin"), RelativePath("vendor")])
  #expect(notes.allSatisfy { $0.message.contains("default exclude") && $0.message.contains("--no-default-excludes") })
  #expect(doc.diagnostics.allSatisfy { $0.severity == .note })
}

/// Tests/Fixtures/swiftpm/pathdep copied under `root`, with the dependent package at `app`: it depends on
/// `../Lib` by path.
private func pathdepRoot(app: String) throws -> URL {
  let root = try makeTemporaryDirectory()
  for (from, to) in [("App", app), ("Lib", "Lib")] {
    try FileManager.default.copyItem(
      at: fixturesDirectory.appendingPathComponent("swiftpm/pathdep/\(from)", isDirectory: true),
      to: root.appendingPathComponent(to, isDirectory: true))
  }
  return root
}

/// A Swift 6.4 toolchain whose native SBOM for the pathdep package is complete and lists `Lib`.
private let pathdepToolchain = FakeRunner { _, args in
  func ok(_ stdout: String) -> ToolOutput { ToolOutput(status: 0, stdout: Data(stdout.utf8), stderr: Data()) }
  if args == ["--version"] { return ok("Swift version 6.4.2 (swift-6.4.2-RELEASE)\n") }
  let packagePath = try #require(args.firstIndex(of: "--package-path").map { args[$0 + 1] })
  if args.contains("dump-package") { return ok(#"{"name": "App", "targets": [{"name": "App", "type": "regular"}]}"#) }
  if args.contains("generate-sbom") {
    let directory = try #require(args.firstIndex(of: "--sbom-output-dir").map { args[$0 + 1] })
    try Data(
      """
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
      """.utf8
    ).write(to: URL(fileURLWithPath: directory).appendingPathComponent("cyclonedx1-1.7-app.json"))
    return ok("")
  }
  if args.contains("show-dependencies") {
    // `Lib` sits beside the package; paths are as SwiftPM prints them, with the platform's separator.
    let lib = String(packagePath.dropLast(URL(fileURLWithPath: packagePath).lastPathComponent.count)) + "Lib"
    func json(_ s: String) -> String { s.replacing("\\", with: "\\\\") }
    return ok(
      """
      {"identity": "app", "name": "App", "url": "\(json(packagePath))", "version": "unspecified",
       "path": "\(json(packagePath))", "dependencies": [{"identity": "lib", "name": "Lib", "url": "\(json(lib))",
       "version": "unspecified", "path": "\(json(lib))", "dependencies": []}]}
      """)
  }
  return ToolOutput(status: 1, stdout: Data(), stderr: Data("unexpected".utf8))
}

/// A local package that another package of the scan depends on by path, as an iOS app's `Packages/Feature`
/// is, needs no resolving of its own: the dependent's complete graph already covers it. So it gets a note
/// instead of an incomplete section, whichever package the walk lists first.
@Test(arguments: ["App", "Zed"])
func pathDependencyCoveredByAnotherPackagesGraphIsNotIncomplete(app: String) async throws {
  let root = try pathdepRoot(app: app)
  defer { try? FileManager.default.removeItem(at: root) }
  try markResolved(root.appendingPathComponent(app, isDirectory: true))
  let doc = try await Scanner(options: options(root, ecosystems: [.swiftpm], useSwift: true), runner: pathdepToolchain)
    .scan()
  let lib = ComponentID.local(RelativePath("Lib"))
  #expect(doc.inventory.sections.map(\.source) == [RelativePath("\(app)/Package.swift")])
  #expect(doc.inventory.sections.map(\.completeness) == [.complete])
  #expect(doc.inventory.edges[.local(RelativePath(app))]?.contains(lib) == true)
  #expect(doc.diagnostics.allSatisfy { $0.severity == .note })
  #expect(doc.diagnostics.filter { $0.source == RelativePath("Lib/Package.swift") } == [
    Diagnostic(
      severity: .note, source: RelativePath("Lib/Package.swift"),
      message: "Not resolved locally; covered by the dependency graph of \(app)/Package.swift"),
  ])
}

/// Only a complete graph covers a package: when the dependent is not resolved either, both stay incomplete.
@Test func pathDependencyOfAnUnresolvedPackageStaysIncomplete() async throws {
  let root = try pathdepRoot(app: "App")
  defer { try? FileManager.default.removeItem(at: root) }
  let doc = try await Scanner(options: options(root, ecosystems: [.swiftpm], useSwift: true), runner: pathdepToolchain)
    .scan()
  #expect(doc.inventory.sections.map(\.source) == [RelativePath("App/Package.swift"), RelativePath("Lib/Package.swift")])
  #expect(doc.inventory.sections.allSatisfy { $0.completeness != .complete })
  #expect(doc.diagnostics.filter { $0.severity == .warning }.compactMap(\.source)
    == [RelativePath("App/Package.swift"), RelativePath("Lib/Package.swift")])
}

@Test(.enabled {
  await SwiftToolchain.detect(runner: ProcessToolRunner()).map { $0 >= SwiftVersion(major: 6, minor: 4, patch: 0) }
    ?? false
})
func pathDependencyIsCoveredWithTheRealToolchain() async throws {
  let root = try pathdepRoot(app: "App")
  defer { try? FileManager.default.removeItem(at: root) }
  // Path dependencies only, so resolving needs no network.
  let resolve = try await ProcessToolRunner().run(
    "swift", ["package", "--package-path", root.appendingPathComponent("App").path, "resolve"], cwd: root)
  try #require(resolve.status == 0, "\(String(decoding: resolve.stderr, as: UTF8.self))")
  let doc = try await Scanner(
    options: options(root, ecosystems: [.swiftpm], useSwift: true), runner: ProcessToolRunner()
  ).scan()
  #expect(doc.inventory.sections.map(\.completeness) == [.complete], "\(doc.diagnostics)")
  #expect(doc.diagnostics.allSatisfy { $0.severity == .note }, "\(doc.diagnostics)")
}

/// A split scan still writes a document for a package another package's graph covers: its part of that
/// graph, complete, with its own files' crypto.
@Test func splitKeepsAProjectCoveredByAnotherPackagesGraph() async throws {
  let root = try pathdepRoot(app: "App")
  defer { try? FileManager.default.removeItem(at: root) }
  try markResolved(root.appendingPathComponent("App", isDirectory: true))
  try write(cryptoPython, to: "Lib/Sources/Lib/x.py", in: root)
  var opts = options(root, ecosystems: [.swiftpm], useSwift: true)
  opts.detectCrypto = true
  let split = try await Scanner(options: opts, runner: pathdepToolchain).scanSplit()
  #expect(split.documents.map(\.project.string) == ["App", "Lib"])
  let lib = try #require(split.documents.last?.document)
  #expect(lib.root.id == .local(RelativePath("Lib")))
  #expect(lib.inventory.sections.map(\.source) == [RelativePath("Lib/Package.swift")])
  #expect(lib.inventory.sections.map(\.completeness) == [.complete])
  #expect(lib.inventory.components[.local(RelativePath("App"))] == nil)
  #expect(cryptoPaths(lib) == ["Lib/Sources/Lib/x.py"])
  #expect(split.diagnostics.allSatisfy { $0.severity == .note }, "\(split.diagnostics)")
}

private func scanSplit(_ options: ScanOptions) async throws -> SplitScan {
  try await Scanner(options: options, runner: NoToolsRunner()).scanSplit()
}

@Test func splitWritesOneDocumentPerProject() async throws {
  let split = try await scanSplit(options(mono))
  #expect(split.documents.map(\.project.string) == ["android/app", "desktop", "ios", "server", "tools", "web"])
  for entry in split.documents {
    let doc = entry.document
    #expect(doc.root.id == .local(entry.project))
    #expect(doc.root.name == entry.project.lastComponent)
    #expect(doc.root.kind == .application)
    #expect(doc.inventory.sections.allSatisfy { $0.project == entry.project })
    #expect(doc.inventory.components.keys.filter { $0.rawValue.hasPrefix("file:") } == [doc.root.id])
  }
  let web = try #require(split.documents.first { $0.project == RelativePath("web") }?.document)
  #expect(web.inventory.components[lodash] != nil)
  #expect(web.inventory.components[swiftLog] == nil)
  #expect(web.inventory.edges[web.root.id] == [lodash])
  let server = try #require(split.documents.first { $0.project == RelativePath("server") }?.document)
  #expect(server.inventory.edges[server.root.id] == [argumentParser, swiftLog])
  // The whole scan's diagnostics, as scan() reports them.
  let whole = try await scan(options(mono))
  #expect(split.diagnostics.map(\.message).sorted() == whole.diagnostics.map(\.message).sorted())
}

@Test func splitDocumentDependsOnlyOnItsProject() async throws {
  let alone = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: alone) }
  for file in ["web/package.json", "web/package-lock.json"] {
    try write(Data(contentsOf: mono.appendingPathComponent(file)), to: file, in: alone)
  }
  let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")
  func web(_ root: URL) async throws -> Data {
    let split = try await scanSplit(options(root))
    let doc = try #require(split.documents.first { $0.project == RelativePath("web") }?.document)
    return try CycloneDXEncoder().encode(doc, meta)
  }
  #expect(try await web(mono) == web(alone))
}

@Test func splitRootDocumentExcludesNestedProjects() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let lock = try Data(contentsOf: mono.appendingPathComponent("web/package-lock.json"))
  try write(lock, to: "package-lock.json", in: root)
  try write(lock, to: "sub/package-lock.json", in: root)
  let split = try await scanSplit(options(root, name: "Demo"))
  #expect(split.documents.map(\.project.string) == [".", "sub"])
  let top = try #require(split.documents.first?.document)
  #expect(top.root.name == "Demo")
  #expect(top.inventory.sections.map(\.source.string) == ["package-lock.json"])
  #expect(top.inventory.components[.local(RelativePath("sub"))] == nil)
  #expect(top.inventory.edges[top.root.id] == [lodash])
  let sub = try #require(split.documents.last?.document)
  #expect(sub.root.name == "sub")
}

@Test func splitOfAnEmptyTreeHasNoDocuments() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let split = try await scanSplit(options(root))
  #expect(split.documents.isEmpty)
  #expect(split.diagnostics.map(\.severity) == [.warning])
}

// MARK: - split with crypto

private let cryptoPython = Data("import hashlib\ndigest = hashlib.md5(b\"x\").hexdigest()\n".utf8)

private func cryptoPaths(_ doc: SBOMDocument) -> [String] {
  Set(doc.crypto?.assets.values.flatMap { $0.occurrences.map(\.path.string) } ?? []).sorted()
}

@Test func splitAttachesCryptoToTheOwningProject() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let lock = try Data(contentsOf: mono.appendingPathComponent("web/package-lock.json"))
  for dir in ["a", "b", "a/inner"] {
    try write(lock, to: "\(dir)/package-lock.json", in: root)
    try write(cryptoPython, to: "\(dir)/x.py", in: root)
  }
  var opts = options(root)
  opts.detectCrypto = true
  let split = try await scanSplit(opts)
  let byProject = Dictionary(
    uniqueKeysWithValues: split.documents.map { ($0.project.string, $0.document) })
  #expect(Set(byProject.keys) == ["a", "a/inner", "b"])
  // A nested project's file is in the nested document only.
  #expect(cryptoPaths(byProject["a"]!) == ["a/x.py"])
  #expect(cryptoPaths(byProject["a/inner"]!) == ["a/inner/x.py"])
  #expect(cryptoPaths(byProject["b"]!) == ["b/x.py"])
  #expect(split.diagnostics.filter { $0.message.contains("CBOM") }.isEmpty)
}

@Test func splitWarnsForCryptoOutsideAnyProject() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let lock = try Data(contentsOf: mono.appendingPathComponent("web/package-lock.json"))
  try write(lock, to: "app/package-lock.json", in: root)
  try write(cryptoPython, to: "scripts/x.py", in: root)
  try write(Data("print(1)\n".utf8), to: "scripts/y.py", in: root)
  var opts = options(root)
  opts.detectCrypto = true
  let split = try await scanSplit(opts)
  #expect(split.documents.map(\.project.string) == ["app"])
  #expect(cryptoPaths(split.documents[0].document).isEmpty)
  let warnings = split.diagnostics.filter { $0.message.contains("CBOM") }
  // Only the file with detections is reported.
  #expect(warnings.map { $0.source?.string } == ["scripts/x.py"])
  #expect(warnings.allSatisfy { $0.severity == .warning })
}
