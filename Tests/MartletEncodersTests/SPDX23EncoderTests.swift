import Foundation
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")
private let top = ComponentID.local(RelativePath("."))
private let app = ComponentID.local(RelativePath("app"))
private let lib = ComponentID.purl(PackageURL.npm(name: "lib", version: "1.0.0"))

/// Top level -> app -> lib, with one npm section for `app`.
private func document(
  components extra: [Component] = [], edges extraEdges: [(ComponentID, ComponentID)] = [],
  completeness: Completeness = .complete, libLicense: LicenseInfo? = nil
) -> SBOMDocument {
  var inventory = Inventory()
  let root = Component(id: top, name: "my repo", kind: .application)
  inventory.insert(root)
  inventory.insert(Component(id: app, name: "app", kind: .application))
  inventory.insert(
    Component(
      id: lib, purl: PackageURL.npm(name: "lib", version: "1.0.0"), name: "lib", version: "1.0.0",
      hashes: [Hash(algorithm: .sha512, hex: "AB")], license: libLicense))
  for c in extra { inventory.insert(c) }
  inventory.addEdge(from: top, to: app)
  inventory.addEdge(from: app, to: lib)
  for (from, to) in extraEdges { inventory.addEdge(from: from, to: to) }
  inventory.merge(
    CatalogResult(
      ecosystem: .npm, source: RelativePath("app/package-lock.json"), roots: [lib], components: [],
      edges: [:], completeness: completeness))
  return SBOMDocument(root: root, inventory: inventory, diagnostics: [])
}

private func adding(_ section: CatalogResult, to doc: SBOMDocument) -> SBOMDocument {
  var inventory = doc.inventory
  inventory.merge(section)
  return SBOMDocument(root: doc.root, inventory: inventory, diagnostics: [])
}

private func encode(_ doc: SBOMDocument) throws -> [String: Any] {
  let data = try SPDX23Encoder().encode(doc, meta)
  return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func packages(_ json: [String: Any]) -> [[String: Any]] {
  json["packages"] as? [[String: Any]] ?? []
}

private func package(named name: String, in json: [String: Any]) -> [String: Any]? {
  packages(json).first { $0["name"] as? String == name }
}

private func relationships(_ json: [String: Any]) -> [[String]] {
  (json["relationships"] as? [[String: Any]] ?? []).map {
    [$0["spdxElementId"] as? String ?? "", $0["relationshipType"] as? String ?? "",
     $0["relatedSpdxElement"] as? String ?? ""]
  }
}

@Suite struct SPDX23EncoderTests {
  @Test func writesDocumentHeader() throws {
    let doc = document()
    let json = try encode(doc)
    #expect(json["spdxVersion"] as? String == "SPDX-2.3")
    #expect(json["dataLicense"] as? String == "CC0-1.0")
    #expect(json["SPDXID"] as? String == "SPDXRef-DOCUMENT")
    #expect(json["name"] as? String == "my repo")
    let uuid = uuidV5(namespace: .martlet, name: contentDigest(doc, format: "spdx-2.3", meta: meta)).uuidString.lowercased()
    #expect(json["documentNamespace"] as? String == "https://github.com/d-date/swift-sbom/spdxdocs/my-repo-\(uuid)")
    let info = try #require(json["creationInfo"] as? [String: Any])
    #expect(info["created"] as? String == "1970-01-01T00:00:00Z")
    #expect(info["creators"] as? [String] == ["Tool: martlet-0.1.0"])
  }

  @Test func mapsPackageFields() throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: "MIT")))
    let entry = try #require(package(named: "lib", in: json))
    #expect(entry["SPDXID"] as? String == "SPDXRef-pkg-npm-lib-1.0.0")
    #expect(entry["versionInfo"] as? String == "1.0.0")
    #expect(entry["downloadLocation"] as? String == "NOASSERTION")
    #expect(entry["filesAnalyzed"] as? Bool == false)
    #expect(entry["licenseDeclared"] as? String == "MIT")
    #expect(entry["licenseConcluded"] as? String == "NOASSERTION")
    #expect(entry["copyrightText"] as? String == "NOASSERTION")
    #expect(entry["supplier"] as? String == "NOASSERTION")
    #expect(entry["primaryPackagePurpose"] as? String == "LIBRARY")
    #expect(entry["checksums"] as? [[String: String]] == [["algorithm": "SHA512", "checksumValue": "ab"]])
    #expect(
      entry["externalRefs"] as? [[String: String]] == [
        ["referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lib@1.0.0"]
      ])

    // A local project has no version, purl or hashes; those keys are left out.
    let project = try #require(package(named: "app", in: json))
    #expect(project["SPDXID"] as? String == "SPDXRef-file-app")
    #expect(project["primaryPackagePurpose"] as? String == "APPLICATION")
    #expect(project["versionInfo"] == nil)
    #expect(project["externalRefs"] == nil)
    #expect(project["checksums"] == nil)
    #expect(project["licenseDeclared"] as? String == "NOASSERTION")
  }

  @Test func packagesAreSortedBySPDXID() throws {
    let ids = packages(try encode(document())).compactMap { $0["SPDXID"] as? String }
    #expect(ids == ["SPDXRef-file-.", "SPDXRef-file-app", "SPDXRef-pkg-npm-lib-1.0.0"])
  }

  @Test func sanitizesAndDisambiguatesIDs() throws {
    // The suffix is the first 8 hex digits of the SHA-256 of each original ID.
    let a = ComponentID(rawValue: "pkg:npm/a@1")
    let b = ComponentID(rawValue: "pkg:npm/a-1")
    let json = try encode(document(components: [Component(id: a, name: "a1"), Component(id: b, name: "a2")]))
    let first = try #require(package(named: "a1", in: json)?["SPDXID"] as? String)
    let second = try #require(package(named: "a2", in: json)?["SPDXID"] as? String)
    #expect(first == "SPDXRef-pkg-npm-a-1-e51b16ad")
    #expect(second == "SPDXRef-pkg-npm-a-1-77928935")
    #expect(first != second)
  }

  /// A raw ID that sanitizes to another ID's 8-digit suffixed form forces 16-digit suffixes.
  @Test func suffixGrowsWhenItCollidesAgain() throws {
    let json = try encode(
      document(components: [
        Component(id: ComponentID(rawValue: "pkg:npm/a@1"), name: "a1"),
        Component(id: ComponentID(rawValue: "pkg:npm/a-1"), name: "a2"),
        Component(id: ComponentID(rawValue: "pkg:npm/a-1-e51b16ad"), name: "a3"),
      ]))
    #expect(package(named: "a1", in: json)?["SPDXID"] as? String == "SPDXRef-pkg-npm-a-1-e51b16addd6430f1")
    #expect(package(named: "a2", in: json)?["SPDXID"] as? String == "SPDXRef-pkg-npm-a-1-7792893531e4a22f")
    #expect(package(named: "a3", in: json)?["SPDXID"] as? String == "SPDXRef-pkg-npm-a-1-e51b16ad")
  }

  /// Raw IDs that equal both the 8- and the 16-digit suffixed forms still get unique IDs instead of aborting.
  @Test func idsStayUniqueWhenBothSuffixLengthsCollide() throws {
    let raws = ["pkg:npm/a@1", "pkg:npm/a-1", "pkg:npm/a-1-e51b16ad", "pkg:npm/a-1-e51b16addd6430f1"]
    let doc = document(components: raws.enumerated().map { Component(id: ComponentID(rawValue: $1), name: "c\($0)") })
    let json = try encode(doc)
    let ids = try raws.indices.map { try #require(package(named: "c\($0)", in: json)?["SPDXID"] as? String) }
    #expect(Set(ids.map { $0.lowercased() }).count == raws.count)
    #expect(try SPDX23Encoder().encode(doc, meta) == SPDX23Encoder().encode(doc, meta))
  }

  @Test func idsDifferingOnlyInCaseAreDisambiguated() throws {
    let json = try encode(
      document(components: [
        Component(id: ComponentID(rawValue: "pkg:swift/github.com/Foo/x"), name: "upper"),
        Component(id: ComponentID(rawValue: "pkg:swift/github.com/foo/x"), name: "lower"),
      ]))
    let upper = try #require(package(named: "upper", in: json)?["SPDXID"] as? String)
    let lower = try #require(package(named: "lower", in: json)?["SPDXID"] as? String)
    #expect(upper.lowercased() != lower.lowercased())
  }

  @Test func relationshipsDescribeDependAndContain() throws {
    let product = lib.product("Core")
    let json = try encode(document(components: [Component(id: product, name: "Core", kind: .framework, parent: lib)]))
    #expect(
      relationships(json) == [
        ["SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-file-."],
        ["SPDXRef-file-.", "DEPENDS_ON", "SPDXRef-file-app"],
        ["SPDXRef-file-app", "DEPENDS_ON", "SPDXRef-pkg-npm-lib-1.0.0"],
        ["SPDXRef-pkg-npm-lib-1.0.0", "CONTAINS", "SPDXRef-pkg-npm-lib-1.0.0-product-Core"],
      ])
    #expect(package(named: "Core", in: json)?["primaryPackagePurpose"] as? String == "FRAMEWORK")
  }

  @Test(arguments: [
    (Completeness.incomplete(reason: "no graph"), "npm: incomplete: no graph"), (.unknown, "npm: unknown"),
  ])
  func incompleteProjectGetsNoAssertionEdge(completeness: Completeness, comment: String) throws {
    let json = try encode(document(completeness: completeness))
    let edges = (json["relationships"] as? [[String: Any]] ?? []).filter {
      $0["relatedSpdxElement"] as? String == "NOASSERTION"
    }
    #expect(edges.count == 1)
    #expect(edges.first?["spdxElementId"] as? String == "SPDXRef-file-app")
    #expect(edges.first?["relationshipType"] as? String == "DEPENDS_ON")
    #expect(edges.first?["comment"] as? String == comment)
  }

  @Test func completeProjectGetsNoNoAssertionEdge() throws {
    let json = try encode(document(completeness: .complete))
    #expect(!relationships(json).contains { $0[2] == "NOASSERTION" })
  }

  @Test func sectionsOfOneProjectFoldIntoOneNoAssertionEdge() throws {
    var doc = document(completeness: .complete)
    doc = adding(
      CatalogResult(
        ecosystem: .xcode, source: RelativePath("app/App.xcodeproj/x/Package.resolved"), roots: [],
        components: [], edges: [:], completeness: .unknown, project: RelativePath("app")), to: doc)
    doc = adding(
      CatalogResult(
        ecosystem: .swiftpm, source: RelativePath("app/Package.resolved"), roots: [], components: [],
        edges: [:], completeness: .incomplete(reason: "no graph")), to: doc)
    let edges = (try encode(doc)["relationships"] as? [[String: Any]] ?? []).filter {
      $0["relatedSpdxElement"] as? String == "NOASSERTION"
    }
    #expect(edges.count == 1)
    #expect(edges.first?["spdxElementId"] as? String == "SPDXRef-file-app")
    #expect(edges.first?["comment"] as? String == "swiftpm: incomplete: no graph; xcode: unknown")
  }

  @Test func vcsBecomesDownloadLocation() throws {
    let https = ComponentID(rawValue: "pkg:swift/github.com/a/b@1.0.0")
    let scp = ComponentID(rawValue: "pkg:swift/github.com/c/d@1.0.0")
    let local = ComponentID(rawValue: "pkg:swift/e@1.0.0")
    let token = ComponentID(rawValue: "pkg:swift/github.com/o/r@1.0.0")
    let deploy = ComponentID(rawValue: "pkg:swift/github.com/o/s@1.0.0")
    let dotless = ComponentID(rawValue: "pkg:swift/gitserver/repo@1.0.0")
    let scpSecret = ComponentID(rawValue: "pkg:swift/github.com/o/t@1.0.0")
    let json = try encode(
      document(components: [
        Component(id: https, name: "b", vcs: VCSReference(url: "https://github.com/a/b.git", revision: "abc123")),
        Component(id: scp, name: "d", vcs: VCSReference(url: "git@github.com:c/d.git")),
        Component(id: local, name: "e", vcs: VCSReference(url: "/Users/me/e", revision: "abc")),
        Component(id: token, name: "r", vcs: VCSReference(url: "https://user:token@github.com/o/r.git", revision: "abc")),
        Component(id: deploy, name: "s", vcs: VCSReference(url: "ssh://deploy@github.com/o/s")),
        Component(id: dotless, name: "repo", vcs: VCSReference(url: "ssh://git@gitserver/repo")),
        Component(id: scpSecret, name: "t", vcs: VCSReference(url: "deploy:secret@github.com:o/t.git")),
      ]))
    #expect(package(named: "b", in: json)?["downloadLocation"] as? String == "git+https://github.com/a/b.git@abc123")
    #expect(package(named: "d", in: json)?["downloadLocation"] as? String == "git+ssh://git@github.com/~/c/d.git")
    #expect(package(named: "e", in: json)?["downloadLocation"] as? String == "NOASSERTION")
    // Credentials never reach the output; only `git@` survives, and only on ssh remotes.
    #expect(package(named: "r", in: json)?["downloadLocation"] as? String == "git+https://github.com/o/r.git@abc")
    #expect(package(named: "s", in: json)?["downloadLocation"] as? String == "git+ssh://github.com/o/s")
    #expect(package(named: "t", in: json)?["downloadLocation"] as? String == "git+ssh://github.com/~/o/t.git")
    // spdx-tools only accepts hosts with a dotted TLD.
    #expect(package(named: "repo", in: json)?["downloadLocation"] as? String == "NOASSERTION")
  }

  @Test(arguments: [
    "MIT", "Apache-2.0 OR MIT", "GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0+",
    "Apache-2.0 WITH LLVM-exception", "mit",
  ])
  func validExpressionIsKept(text: String) throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: text, concluded: text)))
    let entry = try #require(package(named: "lib", in: json))
    #expect(entry["licenseDeclared"] as? String == text)
    #expect(entry["licenseConcluded"] as? String == text)
    #expect(json["hasExtractedLicensingInfos"] == nil)
  }

  /// Free text and LicenseRef ids without a text become LicenseRefs that carry the original text.
  @Test func otherLicenseTextBecomesExtractedLicenseRef() throws {
    let json = try encode(
      document(
        components: [
          Component(id: ComponentID(rawValue: "pkg:npm/x@1"), name: "x", license: LicenseInfo(declared: "UNLICENSED")),
          Component(id: ComponentID(rawValue: "pkg:npm/y@1"), name: "y", license: LicenseInfo(declared: "LicenseRef-foo")),
        ],
        libLicense: LicenseInfo(declared: "SEE LICENSE IN LICENSE", concluded: "UNLICENSED")))
    let entry = try #require(package(named: "lib", in: json))
    #expect(entry["licenseDeclared"] as? String == "LicenseRef-SEE-LICENSE-IN-LICENSE")
    #expect(entry["licenseConcluded"] as? String == "LicenseRef-UNLICENSED")
    #expect(package(named: "x", in: json)?["licenseDeclared"] as? String == "LicenseRef-UNLICENSED")
    #expect(package(named: "y", in: json)?["licenseDeclared"] as? String == "LicenseRef-LicenseRef-foo")
    let infos = try #require(json["hasExtractedLicensingInfos"] as? [[String: String]])
    #expect(
      infos == [
        ["licenseId": "LicenseRef-LicenseRef-foo", "extractedText": "LicenseRef-foo", "name": "LicenseRef-foo"],
        ["licenseId": "LicenseRef-SEE-LICENSE-IN-LICENSE", "extractedText": "SEE LICENSE IN LICENSE",
         "name": "SEE LICENSE IN LICENSE"],
        ["licenseId": "LicenseRef-UNLICENSED", "extractedText": "UNLICENSED", "name": "UNLICENSED"],
      ])
  }

  /// Well-formed ids that are not on the SPDX License List make the whole expression a LicenseRef.
  @Test(arguments: [
    ("Apache2", "LicenseRef-Apache2"), ("MIT OR Apache2", "LicenseRef-MIT-OR-Apache2"), ("MIT+", "LicenseRef-MIT-"),
    ("MIT WITH Apache-2.0", "LicenseRef-MIT-WITH-Apache-2.0"),
  ])
  func unlistedIDBecomesLicenseRef(text: String, licenseRef: String) throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: text)))
    #expect(package(named: "lib", in: json)?["licenseDeclared"] as? String == licenseRef)
    let infos = try #require(json["hasExtractedLicensingInfos"] as? [[String: String]])
    #expect(infos == [["licenseId": licenseRef, "extractedText": text, "name": text]])
  }

  @Test func licenseRefsThatSanitizeAlikeAreDisambiguated() throws {
    let json = try encode(
      document(
        components: [Component(id: ComponentID(rawValue: "pkg:npm/x@1"), name: "x", license: LicenseInfo(declared: "a/b"))],
        libLicense: LicenseInfo(declared: "a b")))
    let infos = try #require(json["hasExtractedLicensingInfos"] as? [[String: String]])
    #expect(infos.compactMap { $0["licenseId"] } == ["LicenseRef-a-b-c14cddc0", "LicenseRef-a-b-c8687a08"])
    #expect(package(named: "lib", in: json)?["licenseDeclared"] as? String == "LicenseRef-a-b-c8687a08")
  }

  @Test func sameInputSameBytes() throws {
    let doc = document(libLicense: LicenseInfo(declared: "SEE LICENSE IN LICENSE"))
    let first = try SPDX23Encoder().encode(doc, meta)
    let second = try SPDX23Encoder().encode(doc, meta)
    #expect(first == second)
  }
}
