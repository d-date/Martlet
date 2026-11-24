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
    try fs.walk(excluding: .defaults).map(\.string) == ["Package.resolved", "web/package-lock.json"])
}

@Test func userGlobExcludes() throws {
  let fs = InMemoryFileSystem(["a/package-lock.json": "{}", "examples/b/package-lock.json": "{}"])
  let rules = ExcludeRules(directoryNames: ExcludeRules.defaults.directoryNames, globs: ["examples/**"])
  #expect(try fs.walk(excluding: rules).map(\.string) == ["a/package-lock.json"])
}

@Test func globSemantics() throws {
  let fs = InMemoryFileSystem([
    "a/x.lock": "", "a/b/x.lock": "", "a/y.txt": "", "top.lock": "", "ab.txt": "", "a1.txt": "",
  ])
  func walked(_ g: String) throws -> [String] {
    try fs.walk(excluding: ExcludeRules(directoryNames: [], globs: [g])).map(\.string)
  }
  // `*` does not cross `/`.
  #expect(try walked("a/*.lock") == ["a/b/x.lock", "a/y.txt", "a1.txt", "ab.txt", "top.lock"])
  // `**` spans any depth, including zero segments.
  #expect(try walked("**/*.lock") == ["a/y.txt", "a1.txt", "ab.txt"])
  // `?` matches exactly one character.
  #expect(try walked("a?.txt") == ["a/b/x.lock", "a/x.lock", "a/y.txt", "top.lock"])
}

@Test func twoSegmentNameMatchesBySuffixOnly() throws {
  let fs = InMemoryFileSystem(["Checkouts/a": "", "Carthage/Other/b": "", "x/Carthage/Build/c": ""])
  #expect(try fs.walk(excluding: .defaults).map(\.string) == ["Carthage/Other/b", "Checkouts/a"])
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

@Test func walkSkipsDefaultExcludesOnDisk() throws {
  let root = try makeTempTree(defaultFixture)
  defer { try? FileManager.default.removeItem(at: root) }
  let fs = LocalFileSystem(root: root)
  #expect(
    try fs.walk(excluding: .defaults).map(\.string) == ["Package.resolved", "web/package-lock.json"])
  #expect(fs.exists(RelativePath("web/package-lock.json")))
  #expect(try fs.read(RelativePath("Package.resolved")) == Data("{}".utf8))
}

@Test func localWalkDoesNotFollowSymlinks() throws {
  let root = try makeTempTree(["real/a.lock": "", "b.lock": ""])
  defer { try? FileManager.default.removeItem(at: root) }
  try FileManager.default.createSymbolicLink(
    at: root.appendingPathComponent("link"), withDestinationURL: root.appendingPathComponent("real"))
  #expect(
    try LocalFileSystem(root: root).walk(excluding: .defaults).map(\.string) == ["b.lock", "real/a.lock"])
}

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
  #expect(CatalogerRegistry.all.isEmpty)
}
