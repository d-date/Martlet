import Foundation
@testable import Martlet
import MartletCatalogers
import MartletModel
import Testing

private let gradlePOM = fixturesDirectory.appendingPathComponent("gradle-pom", isDirectory: true)
private let home = LocalFileSystem(root: gradlePOM.appendingPathComponent("home", isDirectory: true))

/// The fixture lockfile's result, enriched from the fixture Gradle home.
private func enriched() throws -> CatalogResult {
  let lockfile = try Data(contentsOf: gradlePOM.appendingPathComponent("project/gradle.lockfile"))
  let r = try GradleLockfileCataloger().catalog(
    InputFile(path: RelativePath("gradle.lockfile"), data: lockfile), in: InMemoryFileSystem([:]))
  return MavenPOMLicenses.enrich(r, gradleUserHome: home)
}

private func declared(_ r: CatalogResult, _ artifact: String) -> String? {
  r.components.first { $0.name == artifact }?.license?.declared
}

@Test func declaresLicensesFromCachedPOMs() throws {
  let r = try enriched()
  #expect(declared(r, "single") == "Apache-2.0")  // name free text, URL on the SPDX list
  #expect(declared(r, "spdx-name") == "MIT")  // `mit`, written in the ID's case
  #expect(declared(r, "url-only") == "BSD-3-Clause")
  #expect(declared(r, "same-twice") == "Apache-2.0")
  #expect(declared(r, "child") == "EPL-2.0")  // from its parent
  #expect(declared(r, "child-override") == "MIT")  // its own list replaces the parent's
  #expect(r.components.allSatisfy { $0.license?.concluded == nil && $0.license?.inconclusive != true })
}

@Test func declaresNothingWithoutOneNamedLicense() throws {
  let r = try enriched()
  for artifact in ["two-licenses", "unmapped", "orphan", "absent", "cycle-a", "copies", "broken"] {
    #expect(declared(r, artifact) == nil, "\(artifact)")
  }
}

@Test func notesOnlyUnreadableAndDisagreeingCopies() throws {
  let r = try enriched()
  let messages = r.diagnostics.map(\.message).sorted()
  #expect(
    messages == [
      "Cached POMs of com.example:copies:1.0 declare different licenses: Apache-2.0, MIT",
      "POM not read in the Gradle cache: caches/modules-2/files-2.1/com.example/broken/1.0/"
        + "7ec750404acc8a38bbe9817f41c107e8963c0c22/broken-1.0.pom: POM: not well-formed XML",
    ])
  #expect(r.diagnostics.allSatisfy { $0.severity == .note && $0.source == RelativePath("gradle.lockfile") })
}

@Test func coordinatesThatLeaveTheCacheAreNotRead() throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  // Where the `..` group below would lead: files-2.1/../x/1/<copy>/x-1.pom.
  try write(
    Data("<project><licenses><license><name>MIT</name></license></licenses></project>".utf8),
    to: "caches/modules-2/x/1/0/x-1.pom", in: root)
  let escape = ComponentID(rawValue: "pkg:maven/escape")
  let r = CatalogResult(
    ecosystem: .gradle, source: RelativePath("gradle.lockfile"), roots: [escape],
    components: [Component(id: escape, purl: .maven(group: "..", artifact: "x", version: "1"), name: "x", version: "1")],
    edges: [:], completeness: .incomplete(reason: "test"))
  let enriched = MavenPOMLicenses.enrich(r, gradleUserHome: LocalFileSystem(root: root))
  #expect(enriched.components[0].license == nil)
  #expect(enriched.diagnostics.isEmpty)
}

#if !os(Windows)
  /// `com.example:x:1.0` enriched from a Gradle home whose only copy of the POM, in `good`, declares MIT,
  /// after `prepare` runs on the home and the version directory.
  private func enrichX(_ prepare: (_ root: URL, _ version: URL) throws -> Void) throws -> CatalogResult {
    let root = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    let version = root.appendingPathComponent("caches/modules-2/files-2.1/com.example/x/1.0", isDirectory: true)
    try write(
      Data("<project><licenses><license><name>MIT</name></license></licenses></project>".utf8),
      to: "caches/modules-2/files-2.1/com.example/x/1.0/good/x-1.0.pom", in: root)
    try prepare(root, version)
    let id = ComponentID(rawValue: "pkg:maven/com.example/x@1.0")
    let r = CatalogResult(
      ecosystem: .gradle, source: RelativePath("gradle.lockfile"), roots: [id],
      components: [
        Component(id: id, purl: .maven(group: "com.example", artifact: "x", version: "1.0"), name: "x", version: "1.0")
      ],
      edges: [:], completeness: .incomplete(reason: "test"))
    return MavenPOMLicenses.enrich(r, gradleUserHome: LocalFileSystem(root: root))
  }

  private let apache = Data("<project><licenses><license><name>Apache-2.0</name></license></licenses></project>".utf8)

  @Test func copyNamedToLeaveTheCacheIsNotRead() throws {
    // RelativePath folds `\` and `..`, so this copy would read outside/x-1.0.pom at the home's top.
    let copy = #"..\..\..\..\..\..\outside"#
    let r = try enrichX { root, version in
      try write(apache, to: "outside/x-1.0.pom", in: root)
      try FileManager.default.createDirectory(
        at: version.appendingPathComponent(copy, isDirectory: true), withIntermediateDirectories: false)
    }
    #expect(r.components[0].license == nil)
    #expect(
      r.diagnostics.map(\.message) == [
        "POM not read in the Gradle cache: Unsafe path: caches/modules-2/files-2.1/com.example/x/1.0/\(copy)"
      ])
  }

  @Test func symlinkedCopyIsNotRead() throws {
    let r = try enrichX { root, version in
      try write(apache, to: "elsewhere/x-1.0.pom", in: root)
      try FileManager.default.createSymbolicLink(
        at: version.appendingPathComponent("link"), withDestinationURL: root.appendingPathComponent("elsewhere"))
    }
    #expect(r.components[0].license == nil)
    #expect(
      r.diagnostics.map(\.message) == [
        "POM not read in the Gradle cache: Not a directory: caches/modules-2/files-2.1/com.example/x/1.0/link"
      ])
  }

  @Test func fileInTheVersionDirectoryIsNotACopy() throws {
    let r = try enrichX { _, version in try Data().write(to: version.appendingPathComponent(".DS_Store")) }
    #expect(r.components[0].license == nil)
    #expect(
      r.diagnostics.map(\.message) == [
        "POM not read in the Gradle cache: Not a directory: caches/modules-2/files-2.1/com.example/x/1.0/.DS_Store"
      ])
  }

  @Test func nonASCIICopyIsNotRead() throws {
    // On Linux an NFD name is its own directory, but RelativePath would fold it into the NFC one.
    let r = try enrichX { root, version in
      try write(apache, to: "caches/modules-2/files-2.1/com.example/x/1.0/e\u{301}/x-1.0.pom", in: root)
    }
    #expect(r.components[0].license == nil)
    #expect(
      r.diagnostics.map(\.message) == [
        "POM not read in the Gradle cache: Unsafe path: caches/modules-2/files-2.1/com.example/x/1.0/e\u{301}"
      ])
  }

  @Test func oneReadableCopyDeclares() throws {
    #expect(try enrichX { _, _ in }.components[0].license?.declared == "MIT")
  }
#endif

@Test(arguments: [
  ("..", "x", "1"), ("x", "..", "1"), ("x", "y", ".."), (".", "x", "1"), ("a/b", "x", "1"), ("x", "a\\b", "1"),
  ("x", "y", "C:1"), ("x", "y", "1\0"), ("", "x", "1"),
  // Paths are read in NFC, so on Linux an NFD segment would reach another coordinate's directory.
  ("e\u{301}", "x", "1"), ("x", "\u{E9}", "1"), ("x", "y", "1\u{A0}"),
])
func coordinateIsOnePathSegmentEach(group: String, artifact: String, version: String) {
  #expect(Coordinate(group: group, artifact: artifact, version: version) == nil)
}

@Test func otherEcosystemsAndNoHomeAreLeftAlone() throws {
  let lockfile = try Data(contentsOf: gradlePOM.appendingPathComponent("project/gradle.lockfile"))
  let r = try GradleLockfileCataloger().catalog(
    InputFile(path: RelativePath("gradle.lockfile"), data: lockfile), in: InMemoryFileSystem([:]))
  #expect(MavenPOMLicenses.enrich(r, gradleUserHome: nil).components == r.components)
  let other = CatalogResult(
    ecosystem: .npm, source: r.source, roots: r.roots, components: r.components, edges: [:], completeness: .complete)
  #expect(MavenPOMLicenses.enrich(other, gradleUserHome: home).components == r.components)
  #expect(MavenPOMLicenses.enrich(r, gradleUserHome: home).components != r.components)
}

@Test func scannerReadsTheGradleUserHome() async throws {
  let doc = try await Scanner(
    options: ScanOptions(
      root: gradlePOM.appendingPathComponent("project", isDirectory: true), useSwift: false,
      gradleUserHome: gradlePOM.appendingPathComponent("home", isDirectory: true)),
    runner: NoToolsRunner()
  ).scan()
  #expect(doc.inventory.components[ComponentID(rawValue: "pkg:maven/com.example/single@1.0")]?.license?.declared == "Apache-2.0")
}
