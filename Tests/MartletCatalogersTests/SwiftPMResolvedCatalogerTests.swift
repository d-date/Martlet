import Foundation
import Testing

@testable import MartletCatalogers
@testable import MartletModel

private func run(_ path: String, _ data: Data) throws -> CatalogResult {
  try SwiftPMResolvedCataloger().catalog(
    InputFile(path: RelativePath(path), data: data), in: InMemoryFileSystem([:]))
}

private func run(_ path: String = "Package.resolved", json: String) throws -> CatalogResult {
  try run(path, Data(json.utf8))
}

private func purls(_ r: CatalogResult) -> [String] { r.components.compactMap { $0.purl?.description } }

private let incomplete = Completeness.incomplete(reason: "Package.resolved has no dependency graph")

@Test func readsV3() throws {
  let r = try run("Package.resolved", try fixture("swiftpm/resolved-v3.json"))
  #expect(
    purls(r) == [
      "pkg:swift/github.com/apple/swift-argument-parser@1.8.2",
      "pkg:swift/github.com/apple/swift-log@1.17.2",
    ])
  #expect(r.completeness == incomplete)
  #expect(r.ecosystem == .swiftpm)
  #expect(r.project == nil)
  #expect(r.roots == r.components.map(\.id))
  #expect(r.edges.isEmpty)
  let first = try #require(r.components.first)
  #expect(first.kind == .library && first.scope == .required && first.hashes.isEmpty)
  #expect(first.name == "swift-argument-parser" && first.version == "1.8.2")
  #expect(first.foundIn == [RelativePath("Package.resolved")])
  #expect(
    first.vcs
      == VCSReference(
        url: "https://github.com/apple/swift-argument-parser",
        revision: "6a52f3251125d74daf04fcbd5e6f08a75d074382"))
}

@Test func readsV2() throws {
  let r = try run("Package.resolved", try fixture("swiftpm/resolved-v2.json"))
  #expect(
    Set(purls(r)) == [
      "pkg:swift/github.com/JohnSundell/CollectionConcurrencyKit@0.2.0",
      "pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.10.0",
      "pkg:swift/github.com/jpsim/SourceKitten@0.39.0",
      "pkg:swift/github.com/apple/swift-argument-parser@1.8.2",
      "pkg:swift/github.com/ileitch/swift-filename-matcher@2.0.1",
      "pkg:swift/github.com/swiftlang/swift-syntax@605.0.0-prerelease-2026-09-15",
      "pkg:swift/github.com/scottrhoyt/SwiftyTextTable@0.9.0",
      "pkg:swift/github.com/drmohundro/SWXMLHash@7.0.2",
      "pkg:swift/github.com/jpsim/Yams@6.2.2",
    ])
  // Output order is deterministic: sorted by component ID.
  #expect(r.components.map(\.id) == r.components.map(\.id).sorted())
  #expect(r.completeness == incomplete)
}

@Test func readsV1() throws {
  let r = try run("Package.resolved", try fixture("swiftpm/resolved-v1.json"))
  #expect(r.components.count == 7)
  #expect(purls(r).contains("pkg:swift/github.com/jpsim/Yams@5.0.1"))
  // SwiftSyntax has `"version": null`, so the revision stands in.
  #expect(
    purls(r).contains(
      "pkg:swift/github.com/apple/swift-syntax@4f2e1537f39583f635d4a343128749d650157537"))
  #expect(r.completeness == incomplete)
}

@Test func branchPinUsesRevision() throws {
  let r = try run(
    json: """
      {"pins":[{"identity":"x","kind":"remoteSourceControl","location":"https://github.com/o/x.git",
      "state":{"branch":"main","revision":"abc123"}}],"version":2}
      """)
  #expect(purls(r) == ["pkg:swift/github.com/o/x@abc123"])
  #expect(r.components.first?.version == "abc123")
}

@Test func unknownVersionThrowsUnsupportedFormat() {
  #expect(throws: CatalogerError.unsupportedFormat("Package.resolved version 4")) {
    try run(json: #"{"pins":[],"version":4}"#)
  }
}

@Test func malformedJSONThrowsMalformed() {
  for json in ["{not json", #"{"version":3}"#] {
    do {
      _ = try run(json: json)
      Issue.record("expected malformed for \(json)")
    } catch let CatalogerError.malformed(message) {
      #expect(!message.isEmpty)
    } catch {
      Issue.record("wrong error \(error)")
    }
  }
}

@Test func projectDirectory() {
  let f = SwiftPMResolvedCataloger.projectDirectory(of:)
  let tail = "project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
  #expect(f(RelativePath("ios/App.xcodeproj/" + tail)) == RelativePath("ios"))
  #expect(f(RelativePath("App.xcodeproj/" + tail)) == RelativePath("."))
  #expect(f(RelativePath("a/App.xcworkspace/xcshareddata/swiftpm/Package.resolved")) == RelativePath("a"))
  #expect(f(RelativePath("pkg/Package.resolved")) == RelativePath("pkg"))
}

@Test func xcodeResolvedIsXcodeEcosystemWithProject() throws {
  let path = "ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"
  let r = try run(path, try fixture("swiftpm/resolved-v3.json"))
  #expect(r.ecosystem == .xcode)
  #expect(r.project == RelativePath("ios"))
  #expect(r.source == RelativePath(path))
  #expect(r.components.allSatisfy { $0.foundIn == [RelativePath(path)] })
}

@Test func acceptsOnlyPackageResolved() {
  let c = SwiftPMResolvedCataloger()
  #expect(c.accepts(RelativePath("Package.resolved")))
  #expect(c.accepts(RelativePath("a/b/Package.resolved")))
  #expect(!c.accepts(RelativePath("Package.swift")))
  #expect(!c.accepts(RelativePath("a/Package.resolved.bak")))
  #expect(c.ecosystem == .swiftpm)
}

@Test func registryPinUsesScopeAndName() throws {
  let r = try run(
    json: """
      {"pins":[{"identity":"mona.linkedlist","kind":"registry","location":"",
      "state":{"version":"1.1.1"}}],"version":3}
      """)
  #expect(purls(r) == ["pkg:swift/mona/linkedlist@1.1.1"])
  #expect(r.components.first?.vcs == nil)
}

@Test func localSourceControlPins() throws {
  let r = try run(
    "app/Package.resolved",
    json: """
      {"pins":[
      {"identity":"rel","kind":"localSourceControl","location":"../Libs/Rel","state":{"revision":"r1"}},
      {"identity":"abs","kind":"localSourceControl","location":"/Users/me/Abs","state":{"revision":"r2"}},
      {"identity":"win","kind":"localSourceControl","location":"C:\\\\dev\\\\Win","state":{"revision":"r3"}},
      {"identity":"uri","kind":"localSourceControl","location":"file:///tmp/Uri","state":{"revision":"r4"}}
      ],"version":2}
      """)
  #expect(r.components.map(\.id) == [ComponentID.local(RelativePath("Libs/Rel"))])
  #expect(r.components.first?.purl == nil)
  #expect(r.roots == r.components.map(\.id))
  #expect(r.diagnostics.count == 3)
  #expect(r.diagnostics.allSatisfy { $0.severity == .warning })
}

@Test func unparseableRemoteIsSkippedWithWarning() throws {
  let r = try run(
    json: """
      {"pins":[{"identity":"x","kind":"remoteSourceControl","location":"nonsense",
      "state":{"version":"1.0.0"}}],"version":2}
      """)
  #expect(r.components.isEmpty && r.roots.isEmpty)
  #expect(r.diagnostics.count == 1)
}

@Test func skippedPinDiagnosticsOmitURLCredentials() throws {
  let r = try run(
    json: """
      {"pins":[
      {"identity":"a","kind":"remoteSourceControl","location":"https://user:secret@nowhere","state":{"version":"1.0.0"}},
      {"identity":"b","kind":"localSourceControl","location":"file://user:secret@host/abs/b","state":{"version":"1.0.0"}}
      ],"version":2}
      """)
  #expect(r.diagnostics.count == 2)
  #expect(!r.diagnostics.contains { $0.message.contains("secret") })
  #expect(r.diagnostics.contains { $0.message.contains("'https://nowhere'") })
  #expect(r.diagnostics.contains { $0.message.contains("'file://host/abs/b'") })
}

@Test func registryIsEnrolled() {
  #expect(CatalogerRegistry.all.contains { $0 is SwiftPMResolvedCataloger })
}

@Test func unknownKindSkipsOnlyThatPin() throws {
  let r = try run(
    json: """
      {"pins":[
      {"identity":"a","kind":"remoteSourceControl","location":"https://github.com/o/a","state":{"version":"1.0.0"}},
      {"identity":"b","kind":"fileSystem","location":"https://github.com/o/b","state":{"version":"1.0.0"}}
      ],"version":3}
      """)
  #expect(purls(r) == ["pkg:swift/github.com/o/a@1.0.0"])
  #expect(r.diagnostics.map(\.message) == ["Skipped pin 'b': unknown kind 'fileSystem'"])
}

@Test func pinWithoutVersionOrRevisionIsSkipped() throws {
  let r = try run(
    json: """
      {"pins":[{"identity":"x","kind":"remoteSourceControl","location":"https://github.com/o/x","state":{}}],"version":3}
      """)
  #expect(r.components.isEmpty)
  #expect(r.diagnostics.count == 1 && r.diagnostics[0].severity == .warning)
}

@Test func relativeLocalPinResolvesAgainstPackageDirectory() throws {
  let r = try run(
    "apps/a/Package.resolved",
    json: """
      {"pins":[{"identity":"s","kind":"localSourceControl","location":"../Shared","state":{"revision":"r"}}],"version":3}
      """)
  #expect(r.components.map(\.id) == [ComponentID.local(RelativePath("apps/Shared"))])
}

/// A `../` ID would depend on where the scan root is checked out, as in NativeSBOMReader and npm.
@Test func relativeLocalPinOutsideTheScanRootIsSkipped() throws {
  let r = try run(
    "app/Package.resolved",
    json: """
      {"pins":[
      {"identity":"out","kind":"localSourceControl","location":"../../SharedKit","state":{"revision":"r1"}},
      {"identity":"up","kind":"localSourceControl","location":"../..","state":{"revision":"r2"}},
      {"identity":"in","kind":"localSourceControl","location":"../InRoot","state":{"revision":"r3"}}
      ],"version":3}
      """)
  #expect(r.components.map(\.id) == [ComponentID.local(RelativePath("InRoot"))])
  #expect(r.diagnostics.map(\.message) == [
    "Skipped pin 'out': local path '../../SharedKit' is outside the scan root",
    "Skipped pin 'up': local path '../..' is outside the scan root",
  ])
  #expect(r.completeness == incomplete)
}

@Test func v1LocalPathContainingSchemeSeparatorIsLocal() throws {
  // `://` only marks a URL right after a scheme; inside a path it is just characters.
  let r = try run(
    "app/Package.resolved",
    json: """
      {"version": 1, "object": {"pins": [
        {"package": "Odd", "repositoryURL": "vendor/a://b",
         "state": {"branch": null, "revision": "def", "version": "1.0.0"}}
      ]}}
      """)
  #expect(r.components.map(\.id).contains(.local(RelativePath("app/vendor/a://b"))))
  #expect(r.diagnostics.isEmpty)
}

@Test func v1ScpStyleLocationWithoutUserIsRemote() throws {
  // `host:path` is an scp-style remote, dotted host or not, as PackageURL.swift(gitURL:) reads it; a
  // single letter before the colon is a Windows drive.
  let r = try run(
    "app/Package.resolved",
    json: """
      {"version": 1, "object": {"pins": [
        {"package": "swift-log", "repositoryURL": "github.com:apple/swift-log.git",
         "state": {"branch": null, "revision": "abc", "version": "1.17.2"}},
        {"package": "lib", "repositoryURL": "gitserver:team/lib.git",
         "state": {"branch": null, "revision": "abc", "version": "2.0.0"}},
        {"package": "Local", "repositoryURL": "../Local",
         "state": {"branch": null, "revision": "def", "version": "1.0.0"}},
        {"package": "Drive", "repositoryURL": "C:/src/Drive",
         "state": {"branch": null, "revision": "def", "version": "1.0.0"}}
      ]}}
      """)
  #expect(purls(r) == ["pkg:swift/github.com/apple/swift-log@1.17.2", "pkg:swift/gitserver/team/lib@2.0.0"])
  #expect(r.components.map(\.id).contains(.local(RelativePath("Local"))))
  #expect(r.diagnostics.map(\.message) == ["Skipped pin 'Drive': local package at an absolute path 'C:/src/Drive'"])
}
