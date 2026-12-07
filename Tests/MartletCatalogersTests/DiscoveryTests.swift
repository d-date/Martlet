import Foundation
import Testing

@testable import MartletCatalogers
@testable import MartletModel

private let defaultFixture: [String: String] = [
  "Package.resolved": "{}", ".build/checkouts/x/Package.resolved": "{}",
  "web/node_modules/a/package-lock.json": "{}", "web/package-lock.json": "{}",
  "ios/Carthage/Checkouts/y/Cartfile.resolved": "", "ios/Pods/Manifest.lock": "",
]

@Test func walkSkipsDefaultExcludes() throws {
  let fs = InMemoryFileSystem(defaultFixture)
  #expect(
    try fs.walk(excluding: .defaults).files.map(\.string) == ["Package.resolved", "web/package-lock.json"])
}

@Test func walkSkipsSwiftPMToolState() throws {
  // Xcode writes a Package.resolved under .swiftpm when it opens a package; it is not a separate project.
  let fs = InMemoryFileSystem([
    "Kit/Package.resolved": "{}",
    "Kit/.swiftpm/xcode/package.xcworkspace/xcshareddata/swiftpm/Package.resolved": "{}",
  ])
  #expect(try fs.walk(excluding: .defaults).files.map(\.string) == ["Kit/Package.resolved"])
}

@Test func userGlobExcludes() throws {
  let fs = InMemoryFileSystem(["a/package-lock.json": "{}", "examples/b/package-lock.json": "{}"])
  let rules = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["examples/**"])
  #expect(try fs.walk(excluding: rules).files.map(\.string) == ["a/package-lock.json"])
}

@Test func globSemantics() throws {
  let fs = InMemoryFileSystem([
    "a/x.lock": "", "a/b/x.lock": "", "a/y.txt": "", "top.lock": "", "ab.txt": "", "a1.txt": "",
  ])
  func walked(_ g: String) throws -> [String] {
    try fs.walk(excluding: ExcludeRules(directoryNames: [], globs: [g])).files.map(\.string)
  }
  // `*` does not cross `/`.
  #expect(try walked("a/*.lock") == ["a/b/x.lock", "a/y.txt", "a1.txt", "ab.txt", "top.lock"])
  // `**` spans any depth, including zero segments.
  #expect(try walked("**/*.lock") == ["a/y.txt", "a1.txt", "ab.txt"])
  // `?` matches exactly one character.
  #expect(try walked("a?.txt") == ["a/b/x.lock", "a/x.lock", "a/y.txt", "top.lock"])
}

@Test func slashFreeGlobMatchesAtAnyDepth() throws {
  // Like .gitignore: a pattern without `/` matches a name anywhere; one with `/` is anchored at the root.
  let fs = InMemoryFileSystem([
    "examples/a.json": "", "web/examples/b.json": "", "web/x.lock": "", "x.lock": "", "keep.json": "",
  ])
  func walked(_ g: String) throws -> [String] {
    try fs.walk(excluding: ExcludeRules(directoryNames: [], globs: [g])).files.map(\.string)
  }
  #expect(try walked("examples") == ["keep.json", "web/x.lock", "x.lock"])
  #expect(try walked("*.lock") == ["examples/a.json", "keep.json", "web/examples/b.json"])
  #expect(try walked("web/*.lock") == ["examples/a.json", "keep.json", "web/examples/b.json", "x.lock"])
}

@Test func leadingSlashAnchorsGlobAtRoot() throws {
  // Like .gitignore: a leading `/` anchors the pattern at the root, so nested matches are kept.
  let fs = InMemoryFileSystem(["vendor/a.json": "", "web/vendor/b.json": "", "keep.json": ""])
  func walked(_ g: String) throws -> [String] {
    try fs.walk(excluding: ExcludeRules(directoryNames: [], globs: [g])).files.map(\.string)
  }
  #expect(try walked("/vendor") == ["keep.json", "web/vendor/b.json"])
  #expect(try walked("\\vendor") == ["keep.json", "web/vendor/b.json"])
  // `./` spells the root too, as when a path is completed in a shell.
  #expect(try walked("./vendor") == ["keep.json", "web/vendor/b.json"])
  #expect(try walked(".\\vendor") == ["keep.json", "web/vendor/b.json"])
}

@Test func trailingSlashMatchesDirectoriesAtAnyDepth() throws {
  // Like .gitignore: a trailing `/` alone does not anchor the pattern; it limits it to directories.
  let fs = InMemoryFileSystem([
    "examples/a.json": "", "web/examples/b.json": "", "web/lib/examples": "", "keep.json": "",
  ])
  func walked(_ g: String) throws -> [String] {
    try fs.walk(excluding: ExcludeRules(directoryNames: [], globs: [g])).files.map(\.string)
  }
  #expect(try walked("examples/") == ["keep.json", "web/lib/examples"])
  #expect(try walked("/examples/") == ["keep.json", "web/examples/b.json", "web/lib/examples"])
  #expect(try walked("web/examples/") == ["examples/a.json", "keep.json", "web/lib/examples"])
}

@Test func twoSegmentNameMatchesBySuffixOnly() throws {
  let fs = InMemoryFileSystem(["Checkouts/a": "", "Carthage/Other/b": "", "x/Carthage/Build/c": ""])
  #expect(try fs.walk(excluding: .defaults).files.map(\.string) == ["Carthage/Other/b", "Checkouts/a"])
}

@Test func excludeRulesTerminateOnPathsAboveTheRoot() {
  // The directory of ".." is "../..", so walking up must stop there as it stops at ".".
  let rules = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["*.tmp"])
  #expect(!rules.excludes(file: RelativePath("../a.json")))
  #expect(!rules.excludes(file: RelativePath("../../shared/a.json")))
  #expect(rules.excludes(file: RelativePath("../node_modules/a.json")))
  #expect(rules.excludes(file: RelativePath("../a.tmp")))
  #expect(!rules.excludes(file: RelativePath("..")))
}

@Test func inMemoryReadAndExists() throws {
  let fs = InMemoryFileSystem(["a/b.txt": "hi"])
  #expect(try fs.read(RelativePath("a/b.txt")) == Data("hi".utf8))
  #expect(fs.exists(RelativePath("a/b.txt")))
  #expect(!fs.exists(RelativePath("a/c.txt")))
  #expect(throws: (any Error).self) { try fs.read(RelativePath("a/c.txt")) }
}

private func makeTempTree(_ files: [String: String]) throws -> URL {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent("martlet-\(UUID().uuidString)")
  for (path, content) in files {
    let url = root.appendingPathComponent(path)
    try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try Data(content.utf8).write(to: url)
  }
  return root
}

private let cacheDirTag = "Signature: 8a477f597d28d172789f06886806bc55\n# created by a build tool\n"

private func walkOnDisk(_ files: [String: String], rules: ExcludeRules = .defaults) throws -> [String] {
  let root = try makeTempTree(files)
  defer { try? FileManager.default.removeItem(at: root) }
  return try LocalFileSystem(root: root).walk(excluding: rules).files.map(\.string)
}

@Test func walkSkipsDirectoryWithSwiftPMWorkspaceState() throws {
  let files = [
    "ok/a.json": "", ".build-linux/workspace-state.json": "{}", ".build-linux/checkouts/x/b.json": "",
  ]
  #expect(try walkOnDisk(files) == ["ok/a.json"])
}

@Test func walkSkipsDirectoryWithCacheDirTag() throws {
  let files = ["ok/a.json": "", "out/CACHEDIR.TAG": cacheDirTag, "out/deep/b.json": ""]
  #expect(try walkOnDisk(files) == ["ok/a.json"])
}

@Test func walkKeepsDirectoryWithInvalidCacheDirTag() throws {
  let files = ["out/CACHEDIR.TAG": "not a tag", "out/b.json": ""]
  #expect(try walkOnDisk(files) == ["out/CACHEDIR.TAG", "out/b.json"])
}

@Test func walkNeverSkipsRootForMarker() throws {
  let files = ["workspace-state.json": "{}", "CACHEDIR.TAG": cacheDirTag, "a.json": ""]
  #expect(try walkOnDisk(files) == ["CACHEDIR.TAG", "a.json", "workspace-state.json"])
}

@Test func walkWithoutDefaultsKeepsMarkedDirectory() throws {
  let files = [".build-linux/workspace-state.json": "{}", "out/CACHEDIR.TAG": cacheDirTag, "out/b.json": ""]
  let rules = ExcludeRules(directoryNames: [], globs: [])
  #expect(
    try walkOnDisk(files, rules: rules) == [".build-linux/workspace-state.json", "out/CACHEDIR.TAG", "out/b.json"])
}

@Test func walkIgnoresSymlinkedMarker() throws {
  let root = try makeTempTree(["real/CACHEDIR.TAG": cacheDirTag, "out/b.json": ""])
  defer { try? FileManager.default.removeItem(at: root) }
  try FileManager.default.createSymbolicLink(
    at: root.appendingPathComponent("out/CACHEDIR.TAG"),
    withDestinationURL: root.appendingPathComponent("real/CACHEDIR.TAG"))
  #expect(try LocalFileSystem(root: root).walk(excluding: .defaults).files.map(\.string).contains("out/b.json"))
}

@Test func walkSkipsDefaultExcludesOnDisk() throws {
  let root = try makeTempTree(defaultFixture)
  defer { try? FileManager.default.removeItem(at: root) }
  let fs = LocalFileSystem(root: root)
  #expect(
    try fs.walk(excluding: .defaults).files.map(\.string) == ["Package.resolved", "web/package-lock.json"])
  #expect(fs.exists(RelativePath("web/package-lock.json")))
  #expect(try fs.read(RelativePath("Package.resolved")) == Data("{}".utf8))
}

@Test func localWalkDoesNotFollowSymlinks() throws {
  let root = try makeTempTree(["real/a.lock": "", "b.lock": ""])
  defer { try? FileManager.default.removeItem(at: root) }
  try FileManager.default.createSymbolicLink(
    at: root.appendingPathComponent("link"), withDestinationURL: root.appendingPathComponent("real"))
  #expect(
    try LocalFileSystem(root: root).walk(excluding: .defaults).files.map(\.string) == ["b.lock", "real/a.lock"])
}

@Test func globNormalizationAndMiddleDoubleStar() throws {
  let fs = InMemoryFileSystem(["a/x.json": "", "a/b/c/x.json": "", "a/y.json": "", "examples/e.json": ""])
  func walked(_ g: String) throws -> [String] {
    try fs.walk(excluding: ExcludeRules(directoryNames: [], globs: [g])).files.map(\.string)
  }
  #expect(try walked("a/**/x.json") == ["a/y.json", "examples/e.json"])
  #expect(try walked("./examples/**") == ["a/b/c/x.json", "a/x.json", "a/y.json"])
  #expect(try walked(".\\examples\\**") == ["a/b/c/x.json", "a/x.json", "a/y.json"])
}

#if !os(Windows)
@Test(.enabled(if: getuid() != 0))
func unreadableSubdirectoryIsListedNotFatal() throws {
  let root = try makeTempTree(["ok/a.json": "", "locked/b.json": "", "z.json": ""])
  let locked = root.appendingPathComponent("locked").path
  try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: locked)
  defer {
    try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: locked)
    try? FileManager.default.removeItem(at: root)
  }
  let result = try LocalFileSystem(root: root).walk(excluding: .defaults)
  #expect(result.files.map(\.string) == ["ok/a.json", "z.json"])
  #expect(result.unreadable == [RelativePath("locked"): .unreadable])
}
#endif

@Test func entriesThatVanishBeforeInspectionAreUnreadableUnlessExcluded() throws {
  // An entry listed but gone (or not inspectable, as with some Windows ACLs) by the time its type is read.
  let root = try makeTempTree([:])
  defer { try? FileManager.default.removeItem(at: root) }
  let gone = ["package-lock.json", "node_modules", "notes.tmp", "Carthage"].map { root.appendingPathComponent($0) }
  let rules = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["*.tmp"])
  var state = LocalFileSystem.WalkState()
  LocalFileSystem(root: root).walkEntries(gone, in: RelativePath("web"), rules: rules, state: &state)
  #expect(state.skipped == [RelativePath("web/package-lock.json"): .unreadable, RelativePath("web/Carthage"): .unreadable])
  #expect(state.files.isEmpty)
}

@Test func decomposedNameIsListedNormalizedAndReadable() throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent("martlet-\(UUID().uuidString)")
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: root) }
  try Data("x".utf8).write(to: root.appendingPathComponent("e\u{0301}.json"))
  let fs = LocalFileSystem(root: root)
  let files = try fs.walk(excluding: .defaults).files
  #expect(files.map(\.string) == ["\u{00E9}.json"])
  #expect(fs.exists(files[0]))
  #expect(try fs.read(files[0]) == Data("x".utf8))
}

#if !os(Windows)
  /// `web\\package-lock.json` at the root and `package-lock.json` in `web` both read as
  /// `web/package-lock.json` (as NFD and NFC spellings of one name do on Linux). Which one a reader would
  /// get is arbitrary, so neither is listed: the path is unreadable and the collision is recorded.
  @Test func entriesWithTheSameNormalizedPathAreUnreadable() throws {
    let root = try makeTempTree([
      "web\\package-lock.json": "{}", "web/package-lock.json": "{}", "web/package.json": "{}",
      // A directory collision drops what either directory holds, whichever was listed first.
      "app\\ios/Package.resolved": "{}", "app/ios/Package.swift": "", "app/other.json": "",
      // Excluded either way, so not reported.
      "x\\node_modules/a.json": "", "x/node_modules/b.json": "",
    ])
    defer { try? FileManager.default.removeItem(at: root) }
    let result = try LocalFileSystem(root: root).walk(excluding: .defaults)
    #expect(result.files.map(\.string) == ["app/other.json", "web/package.json"])
    #expect(
      result.unreadable == [
        RelativePath("app/ios"): .collision(["app\\ios", "ios"], hasDirectory: true),
        RelativePath("web/package-lock.json"): .collision(["package-lock.json", "web\\package-lock.json"], hasDirectory: false),
      ])
  }

  /// A collision or rejected name found inside a directory that later collides is not reported: nothing
  /// below a colliding directory is. Both directories hold both, so the result does not depend on which
  /// one is listed first.
  @Test func directoryCollisionDropsWhatWasRecordedBelowIt() throws {
    var tree: [String: String] = [:]
    for dir in ["x\\a", "x/a"] {
      for name in ["b\\c", "b/c", "..\\d"] { tree["\(dir)/\(name)"] = "" }
    }
    let root = try makeTempTree(tree)
    defer { try? FileManager.default.removeItem(at: root) }
    let result = try LocalFileSystem(root: root).walk(excluding: .defaults)
    #expect(result.files.isEmpty)
    #expect(result.unreadable == [RelativePath("x/a"): .collision(["a", "x\\a"], hasDirectory: true)])
  }

  /// Nor is a default exclusion noted below a colliding directory, and no raw name below it is kept for
  /// reading, whichever directory is listed first.
  @Test func directoryCollisionDropsDefaultExclusionNotesAndRawNamesBelowIt() throws {
    let root = try makeTempTree(["x\\a/vendor/package-lock.json": "{}", "x/a/vendor/package-lock.json": "{}", "x/a/b.json": ""])
    defer { try? FileManager.default.removeItem(at: root) }
    let result = try LocalFileSystem(root: root).walk(excluding: .defaults)
    #expect(result.ambiguousDefaultExclusions.isEmpty)
    var state = LocalFileSystem.WalkState()
    let entries = try FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)
    LocalFileSystem(root: root).walkEntries(entries, in: RelativePath("."), rules: .defaults, state: &state)
    #expect(state.ambiguousDefaultExclusions.isEmpty)
    #expect(!state.raw.keys.contains { $0.string.hasPrefix("x/a/") })
    #expect(state.raw[RelativePath("x/a")] != nil)
  }

  /// The root-level file `x\a\package-lock.json` reads as a path below the colliding `x/a`, so it is not
  /// listed either, whether it is visited before or after the collision.
  @Test(arguments: [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]])
  func entryBelowACollisionIsNotListedInAnyOrder(order: [Int]) throws {
    let root = try makeTempTree(["x\\a/b.json": "", "x/a/c.json": "", "x\\a\\package-lock.json": "{}"])
    defer { try? FileManager.default.removeItem(at: root) }
    let listed = try FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)
      .sorted { $0.lastPathComponent < $1.lastPathComponent }
    #expect(listed.map(\.lastPathComponent) == ["x", "x\\a", "x\\a\\package-lock.json"])
    var state = LocalFileSystem.WalkState()
    LocalFileSystem(root: root).walkEntries(order.map { listed[$0] }, in: RelativePath("."), rules: .defaults, state: &state)
    #expect(state.files.isEmpty)
    #expect(state.skipped == [RelativePath("x/a"): .collision(["a", "x\\a"], hasDirectory: true)])
  }

  /// The file `web\app` and the directory `web/app` collide. The walk records that one of them is a
  /// directory whichever it lists first, since what that directory holds is then unknown.
  @Test(arguments: [false, true])
  func collisionRecordsADirectoryInEitherOrder(fileFirst: Bool) throws {
    let root = try makeTempTree(["web\\app": "", "web/app/package-lock.json": "{}"])
    defer { try? FileManager.default.removeItem(at: root) }
    let fs = LocalFileSystem(root: root)
    let listed = try FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)
    let web = listed.filter { $0.lastPathComponent == "web" }
    let others = listed.filter { $0.lastPathComponent != "web" }
    let entries = fileFirst ? others + web : web + others
    #expect(entries.first?.lastPathComponent == (fileFirst ? "web\\app" : "web"))
    var state = LocalFileSystem.WalkState()
    fs.walkEntries(entries, in: RelativePath("."), rules: .defaults, state: &state)
    #expect(state.files.isEmpty)
    #expect(state.skipped == [RelativePath("web/app"): .collision(["app", "web\\app"], hasDirectory: true)])
  }

  /// A name whose `\` would make it read as `..`, `.` or an empty segment would land outside its directory
  /// (`..\evil`), on the directory itself (`\`) or on a sibling (`.\x`). It is unreadable under its name with
  /// `\` spelled `%5C`, and nothing below it is listed.
  @Test func namesThatDoNotReadAsAPathBelowTheirDirectoryAreUnreadable() throws {
    let root = try makeTempTree([
      "web/..\\evil/package-lock.json": "{}", "app/\\": "", "app/package-lock.json": "{}",
      "lib/.\\x": "", "lib/x": "", "lib/a\\\\b": "", "lib/a\\..\\b": "",
      // Still a plain nested path, as before.
      "we\\ird/package-lock.json": "{}",
    ])
    defer { try? FileManager.default.removeItem(at: root) }
    let fs = LocalFileSystem(root: root)
    let result = try fs.walk(excluding: .defaults)
    #expect(
      result.files.map(\.string) == ["app/package-lock.json", "lib/x", "we/ird/package-lock.json"])
    #expect(
      result.unreadable == [
        RelativePath("app/%5C"): .rejectedName("\\"), RelativePath("lib/.%5Cx"): .rejectedName(".\\x"),
        RelativePath("lib/a%5C%5Cb"): .rejectedName("a\\\\b"), RelativePath("lib/a%5C..%5Cb"): .rejectedName("a\\..\\b"),
        RelativePath("web/..%5Cevil"): .rejectedName("..\\evil"),
      ])
    // The unreadable path leads back to the raw entry.
    #expect(try fs.url(RelativePath("web/..%5Cevil")).lastPathComponent == "..\\evil")
  }
#endif

private struct StubCataloger: Cataloger {
  let ecosystem: Ecosystem
  let suffix: String
  func accepts(_ path: RelativePath) -> Bool { path.string.hasSuffix(suffix) }
  func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    CatalogResult(
      ecosystem: ecosystem, source: file.path, roots: [], components: [], edges: [:], completeness: .complete)
  }
}

@Test func registryFiltersByAcceptsAndEnabled() {
  let all: [any Cataloger] = [
    StubCataloger(ecosystem: .npm, suffix: "package-lock.json"),
    StubCataloger(ecosystem: .swiftpm, suffix: "Package.resolved"),
  ]
  let p = RelativePath("web/package-lock.json")
  #expect(CatalogerRegistry.catalogers(for: p, enabled: [.npm, .swiftpm], from: all).map(\.ecosystem) == [.npm])
  #expect(CatalogerRegistry.catalogers(for: p, enabled: [.swiftpm], from: all).isEmpty)
}

// MARK: - Reading license files without following symlinks

@Test func refusesOversizedFile() throws {
  let root = try makeTempTree([:])
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: root) }
  try Data(count: 1_048_577).write(to: root.appendingPathComponent("big"))
  try Data(count: 1_048_576).write(to: root.appendingPathComponent("limit"))
  let fs = LocalFileSystem(root: root)
  #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("big"), maxBytes: 1_048_576) }
  #expect(try fs.readRegularFile(RelativePath("limit"), maxBytes: 1_048_576).count == 1_048_576)
}

@Test func readsBelowExcludedDirectory() throws {
  let root = try makeTempTree(["Package.resolved": "{}", ".build/checkouts/x/LICENSE": "MIT"])
  defer { try? FileManager.default.removeItem(at: root) }
  let fs = LocalFileSystem(root: root)
  #expect(try fs.walk(excluding: .defaults).files.map(\.string) == ["Package.resolved"])
  #expect(fs.entryNames(in: RelativePath(".build/checkouts/x")) == ["LICENSE"])
  #expect(try fs.readRegularFile(RelativePath(".build/checkouts/x/LICENSE"), maxBytes: 100) == Data("MIT".utf8))
}

@Test func missingOrNonDirectoryListsNothing() throws {
  let root = try makeTempTree(["d/LICENSE": "x"])
  defer { try? FileManager.default.removeItem(at: root) }
  let fs = LocalFileSystem(root: root)
  #expect(fs.entryNames(in: RelativePath("missing")).isEmpty)
  #expect(fs.entryNames(in: RelativePath("d/LICENSE")).isEmpty)
  #expect(fs.entryNames(in: RelativePath("../d")).isEmpty)
  #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("d"), maxBytes: 100) }
  #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("d/missing"), maxBytes: 100) }
}

#if !os(Windows)
  @Test func listsEntriesOfEveryType() throws {
    let root = try makeTempTree(["d/LICENSE": "x", "d/sub/inner": "y"])
    defer { try? FileManager.default.removeItem(at: root) }
    try FileManager.default.createSymbolicLink(
      at: root.appendingPathComponent("d/link"), withDestinationURL: root.appendingPathComponent("d/LICENSE"))
    let fs = LocalFileSystem(root: root)
    #expect(fs.entryNames(in: RelativePath("d")) == ["LICENSE", "link", "sub"])
    // Listing a symlink does not make it readable.
    #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("d/link"), maxBytes: 100) }
  }

  @Test func readsFileInBackslashNamedDirectory() throws {
    let root = try makeTempTree(["we\\ird/x.py": "import hashlib"])
    defer { try? FileManager.default.removeItem(at: root) }
    let fs = LocalFileSystem(root: root)
    #expect(try fs.walk(excluding: .defaults).files.map(\.string) == ["we/ird/x.py"])
    #expect(fs.entryNames(in: RelativePath("we/ird")) == ["x.py"])
    #expect(try fs.readRegularFile(RelativePath("we/ird/x.py"), maxBytes: 100) == Data("import hashlib".utf8))
  }

  @Test func refusesSymlinkedFile() throws {
    let root = try makeTempTree([:])
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    try FileManager.default.createSymbolicLink(
      at: root.appendingPathComponent("LICENSE"), withDestinationURL: URL(fileURLWithPath: "/etc/hosts"))
    let fs = LocalFileSystem(root: root)
    #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("LICENSE"), maxBytes: 1_048_576) }
  }

  @Test func refusesSymlinkedDirectory() throws {
    let root = try makeTempTree(["a/Package.resolved": "{}"])
    let elsewhere = try makeTempTree(["x/LICENSE": "secret"])
    defer {
      try? FileManager.default.removeItem(at: root)
      try? FileManager.default.removeItem(at: elsewhere)
    }
    try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("a/.build"), withDestinationURL: elsewhere)
    let fs = LocalFileSystem(root: root)
    _ = try fs.walk(excluding: .defaults)
    #expect(fs.entryNames(in: RelativePath("a/.build/x")).isEmpty)
    #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("a/.build/x/LICENSE"), maxBytes: 100) }
  }

  @Test func refusesFIFO() throws {
    let root = try makeTempTree([:])
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: root) }
    #expect(mkfifo(root.appendingPathComponent("LICENSE").path, 0o644) == 0)
    let fs = LocalFileSystem(root: root)
    #expect(fs.entryNames(in: RelativePath(".")) == ["LICENSE"])
    #expect(throws: FileSystemError.self) { try fs.readRegularFile(RelativePath("LICENSE"), maxBytes: 100) }
  }
#endif
