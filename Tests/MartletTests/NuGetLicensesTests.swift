import Foundation
@testable import Martlet
import MartletCatalogers
import MartletModel
import Testing

private func nuget(_ id: String, _ version: String) -> ComponentID { .purl(PackageURL.nuget(id: id, version: version)) }

@Test func readsLicensesFromNuspecs() async throws {
  let doc = try await Scanner(
    options: ScanOptions(
      root: fixturesDirectory.appendingPathComponent("repos/licensed", isDirectory: true), useSwift: false,
      nugetPackages: nugetPackagesFixture),
    runner: NoToolsRunner()
  ).scan()
  func license(_ id: String, _ version: String) -> LicenseInfo? { doc.inventory.components[nuget(id, version)]?.license }
  #expect(license("fixture.expression", "1.0.0") == LicenseInfo(declared: "MIT OR Apache-2.0"))
  #expect(license("fixture.file", "2.1.0") == LicenseInfo(concluded: "BSD-2-Clause"))
  // Only the deprecated licenseUrl; the MIT LICENSE.txt beside it is not read.
  #expect(license("fixture.licenseurl", "3.0.0") == nil)
  #expect(license("fixture.missing", "4.0.0") == nil)
  #expect(!doc.diagnostics.contains { $0.source == RelativePath("desktop/packages.lock.json") })
}

@Test func withoutAPackagesFolderNothingIsRead() async throws {
  let doc = try await Scanner(
    options: ScanOptions(root: fixturesDirectory.appendingPathComponent("repos/licensed", isDirectory: true), useSwift: false),
    runner: NoToolsRunner()
  ).scan()
  #expect(doc.inventory.components[nuget("fixture.expression", "1.0.0")]?.license == nil)
}

private let pinned = "mIi8MPTal+vDqIp3y/d2uUV3Y22+SMBX6N0k96yc8eg3UVwRq188QBwqWgLRVFG/MQPKntzOdxEBquxG7vwJAg=="
private let another = "6nwu5C0nnFeKp95Lcd+gGM7oasvFgv+jK2PzB4LpwR+oEwx/H5OlpIF+uW04o+/0w7NwFYSEODHSoBkJJHsOAQ=="

private func metadata(_ contentHash: String = pinned) -> String {
  #"{"version": 2, "contentHash": "\#(contentHash)", "source": "https://api.nuget.org/v3/index.json"}"#
}

private func nuspec(_ license: String) -> String {
  #"<?xml version="1.0"?><package><metadata><id>Fixture.Temp</id><version>1.0.0</version>\#(license)</metadata></package>"#
}

/// Fixture.Temp `resolved`, pinned once per target framework at each of `pins`, enriched from a packages
/// folder whose `fixture.temp/1.0.0` holds `files`. `prepare` runs on that directory before the scan.
private func enrichTemp(
  _ files: [String: String], resolved: String = "1.0.0", pins: [String] = [pinned],
  prepare: (URL) throws -> Void = { _ in }
) throws -> CatalogResult {
  let packages = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: packages) }
  let dir = packages.appendingPathComponent("fixture.temp/1.0.0", isDirectory: true)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  for (name, text) in files { try write(Data(text.utf8), to: "fixture.temp/1.0.0/\(name)", in: packages) }
  try prepare(dir)
  let sections = pins.enumerated().map { i, hash in
    #""net\#(8 + i).0": {"Fixture.Temp": {"type": "Direct", "resolved": "\#(resolved)", "contentHash": "\#(hash)"}}"#
  }
  let lock = #"{"version": 1, "dependencies": {\#(sections.joined(separator: ", "))}}"#
  let r = try NuGetPackagesLockCataloger().catalog(
    InputFile(path: RelativePath("desktop/packages.lock.json"), data: Data(lock.utf8)), in: InMemoryFileSystem([:]))
  return NuGetLicenses.enrich(r, packages: LocalFileSystem(root: packages))
}

private func note(_ reason: String) -> Diagnostic {
  Diagnostic(
    severity: .note, source: RelativePath("desktop/packages.lock.json"),
    message: "License not read in the NuGet packages folder: \(reason)")
}

@Test(arguments: [
  nuspec("<license type=\"expression\">\n  MIT\n</license>"),
  nuspec("<license type=\"expression\"><![CDATA[MIT]]></license>"),
  // The first element counts, and `type` ignores case.
  nuspec(#"<license type="Expression">MIT</license><license type="expression">Apache-2.0</license>"#),
  #"<n:package xmlns:n="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><n:metadata><n:license type="expression">MIT</n:license></n:metadata></n:package>"#,
])
func expressionIsDeclared(_ document: String) throws {
  let r = try enrichTemp([".nupkg.metadata": metadata(), "fixture.temp.nuspec": document])
  #expect(r.components[0].license == LicenseInfo(declared: "MIT"))
  #expect(r.diagnostics.isEmpty)
}

/// A version that is not one path segment would reach another directory, here the pinned package's own.
@Test func versionThatIsNotOneSegmentIsNotRead() throws {
  let r = try enrichTemp(
    [".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="expression">MIT</license>"#)],
    resolved: "9.9.9/../1.0.0")
  #expect(r.components[0].license == nil)
  #expect(r.diagnostics.isEmpty)
}

/// Target frameworks that pin the version at two hashes lock two packages, and the folder holds only one.
@Test func versionPinnedAtTwoHashesIsNotRead() throws {
  let r = try enrichTemp(
    [".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="expression">MIT</license>"#)],
    pins: [pinned, another])
  #expect(r.components[0].license == nil)
  #expect(r.diagnostics == [note("fixture.temp/1.0.0/.nupkg.metadata does not record the contentHash the lock file pins")])
}

@Test func unmatchedLicenseFileConcludesNothing() throws {
  let r = try enrichTemp([
    ".nupkg.metadata": metadata(),
    "fixture.temp.nuspec": nuspec(#"<license type="file">EULA.txt</license>"#),
    "EULA.txt": "All rights reserved.",
  ])
  #expect(r.components[0].license == nil)
  #expect(r.diagnostics.isEmpty)
}

@Test(arguments: [
  (
    [".nupkg.metadata": metadata(another), "fixture.temp.nuspec": nuspec(#"<license type="expression">MIT</license>"#)],
    "fixture.temp/1.0.0/.nupkg.metadata does not record the contentHash the lock file pins"
  ),
  ([:], "Not a regular file: fixture.temp/1.0.0/.nupkg.metadata"),
  ([".nupkg.metadata": metadata()], "Not a regular file: fixture.temp/1.0.0/fixture.temp.nuspec"),
  ([".nupkg.metadata": metadata(), "fixture.temp.nuspec": "<package>"], "fixture.temp/1.0.0/fixture.temp.nuspec is not a nuspec"),
  ([".nupkg.metadata": metadata(), "fixture.temp.nuspec": "<package/>"], "fixture.temp/1.0.0/fixture.temp.nuspec is not a nuspec"),
  (
    [".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="file">../LICENSE</license>"#)],
    "fixture.temp/1.0.0/fixture.temp.nuspec names a license file outside the package: ../LICENSE"
  ),
  (
    [
      ".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="file">/LICENSE.txt</license>"#),
      "LICENSE.txt": "MIT License",
    ],
    "fixture.temp/1.0.0/fixture.temp.nuspec names a license file outside the package: /LICENSE.txt"
  ),
  (
    [".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="file">LICENSE.txt</license>"#)],
    "Not a regular file: fixture.temp/1.0.0/LICENSE.txt"
  ),
])
func packageThatCannotBeReadGetsANote(_ files: [String: String], reason: String) throws {
  let r = try enrichTemp(files)
  #expect(r.components[0].license == nil)
  #expect(r.diagnostics == [note(reason)])
}

#if !os(Windows)
  @Test func symlinkedLicenseFileIsNotRead() throws {
    let r = try enrichTemp(
      [".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="file">LICENSE.txt</license>"#)]
    ) { dir in
      try FileManager.default.createSymbolicLink(
        at: dir.appendingPathComponent("LICENSE.txt"), withDestinationURL: URL(fileURLWithPath: "/etc/hosts"))
    }
    #expect(r.components[0].license == nil)
    #expect(r.diagnostics == [note("Not a regular file: fixture.temp/1.0.0/LICENSE.txt")])
  }

  @Test func symlinkedPackageDirectoryIsNotRead() throws {
    let r = try enrichTemp(
      [".nupkg.metadata": metadata(), "fixture.temp.nuspec": nuspec(#"<license type="expression">MIT</license>"#)]
    ) { dir in
      let real = dir.deletingLastPathComponent().appendingPathComponent("real", isDirectory: true)
      try FileManager.default.moveItem(at: dir, to: real)
      try FileManager.default.createSymbolicLink(at: dir, withDestinationURL: real)
    }
    #expect(r.components[0].license == nil)
    #expect(r.diagnostics == [note("Not a directory: fixture.temp/1.0.0")])
  }
#endif
