import Foundation
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")
private let top = ComponentID.local(RelativePath("."))
private let app = ComponentID.local(RelativePath("app"))
private let lib = ComponentID.purl(PackageURL.npm(name: "lib", version: "1.0.0"))
private let other = ComponentID.purl(PackageURL.npm(name: "other", version: "2.0.0"))
private let noAssertion = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement"

/// Top level -> app -> lib, with one npm section for `app`.
private func document(
  components extra: [Component] = [], edges extraEdges: [(ComponentID, ComponentID)] = [],
  completeness: Completeness = .complete, libLicense: LicenseInfo? = nil, appEdges: Bool = true
) -> SBOMDocument {
  var inventory = Inventory()
  let root = Component(id: top, name: "my repo", kind: .application)
  inventory.insert(root)
  inventory.insert(Component(id: app, name: "app", kind: .application))
  inventory.insert(
    Component(
      id: lib, purl: PackageURL.npm(name: "lib", version: "1.0.0"), name: "lib", version: "1.0.0",
      hashes: [Hash(algorithm: .sha512, hex: "AB"), Hash(algorithm: .sha1, hex: "CD")], license: libLicense,
      vcs: VCSReference(url: "https://github.com/o/lib.git", revision: "abc")))
  for c in extra { inventory.insert(c) }
  inventory.addEdge(from: top, to: app)
  if appEdges { inventory.addEdge(from: app, to: lib) }
  for (from, to) in extraEdges { inventory.addEdge(from: from, to: to) }
  inventory.merge(
    CatalogResult(
      ecosystem: .npm, source: RelativePath("app/package-lock.json"), roots: appEdges ? [lib] : [], components: [],
      edges: [:], completeness: completeness))
  return SBOMDocument(root: root, inventory: inventory, diagnostics: [])
}

private func encode(_ doc: SBOMDocument) throws -> [String: Any] {
  let data = try SPDX3Encoder().encode(doc, meta)
  return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func graph(_ json: [String: Any]) -> [[String: Any]] { json["@graph"] as? [[String: Any]] ?? [] }

private func elements(ofType type: String, in json: [String: Any]) -> [[String: Any]] {
  graph(json).filter { $0["type"] as? String == type }
}

private func spdxID(_ element: [String: Any]?) -> String? { element?["spdxId"] as? String }

private func package(named name: String, in json: [String: Any]) -> [String: Any]? {
  elements(ofType: "software_Package", in: json).first { $0["name"] as? String == name }
}

/// Relationships of `type` from the element with ID `from`.
private func relationships(_ type: String, from: String?, in json: [String: Any]) -> [[String: Any]] {
  elements(ofType: "Relationship", in: json).filter {
    $0["relationshipType"] as? String == type && $0["from"] as? String == from
  }
}

/// The license expression element that `package` points to with `type`.
private func licenseTarget(_ type: String, of name: String, in json: [String: Any]) -> [String: Any]? {
  let rel = relationships(type, from: spdxID(package(named: name, in: json)), in: json)
  guard rel.count == 1, let to = rel[0]["to"] as? [String], to.count == 1 else { return nil }
  return graph(json).first { spdxID($0) == to[0] }
}

@Suite struct SPDX3EncoderTests {
  @Test func writesDocumentHeader() throws {
    let doc = document()
    let json = try encode(doc)
    #expect(json["@context"] as? String == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld")
    let creation = try #require(elements(ofType: "CreationInfo", in: json).first)
    #expect(creation["@id"] as? String == "_:creationinfo")
    #expect(creation["specVersion"] as? String == "3.0.1")
    #expect(creation["created"] as? String == "1970-01-01T00:00:00Z")
    let agent = try #require(elements(ofType: "SoftwareAgent", in: json).first)
    let tool = try #require(elements(ofType: "Tool", in: json).first)
    #expect(agent["name"] as? String == "martlet")
    #expect(tool["name"] as? String == "martlet-0.1.0")
    #expect(creation["createdBy"] as? [String] == [spdxID(agent)!])
    #expect(creation["createdUsing"] as? [String] == [spdxID(tool)!])

    let document = try #require(elements(ofType: "SpdxDocument", in: json).first)
    let uuid = uuidV5(namespace: .martlet, name: contentDigest(doc, format: "spdx-3.0.1", meta: meta))
      .uuidString.lowercased()
    let ns = "https://github.com/d-date/swift-sbom/spdxdocs/my-repo-\(uuid)"
    #expect(spdxID(document) == ns + "#SPDXRef-DOCUMENT")
    #expect(document["name"] as? String == "my repo")
    #expect(document["dataLicense"] as? String == "https://spdx.org/licenses/CC0-1.0")
    #expect(document["profileConformance"] as? [String] == ["core", "simpleLicensing", "software"])
    #expect(document["rootElement"] as? [String] == [spdxID(package(named: "my repo", in: json))!])
    let others = graph(json).compactMap(spdxID).filter { $0 != spdxID(document) }
    #expect(document["element"] as? [String] == others.sorted())
    // Every element shares the one CreationInfo and lives in the document's namespace.
    for element in graph(json) where element["type"] as? String != "CreationInfo" {
      #expect(element["creationInfo"] as? String == "_:creationinfo")
      #expect(spdxID(element)?.hasPrefix(ns + "#") == true)
    }
  }

  @Test func graphIsSortedByID() throws {
    let ids = graph(try encode(document())).map { ($0["spdxId"] ?? $0["@id"]) as? String ?? "" }
    #expect(ids == ids.sorted())
  }

  @Test func mapsPackageFields() throws {
    let json = try encode(document())
    let lib = try #require(package(named: "lib", in: json))
    #expect((spdxID(lib) ?? "").hasSuffix("#SPDXRef-pkg-npm-lib-1.0.0"))
    #expect(lib["software_packageVersion"] as? String == "1.0.0")
    #expect(lib["software_packageUrl"] as? String == "pkg:npm/lib@1.0.0")
    #expect(lib["software_primaryPurpose"] as? String == "library")
    #expect(lib["software_downloadLocation"] as? String == "git+https://github.com/o/lib.git@abc")
    let hashes = try #require(lib["verifiedUsing"] as? [[String: String]])
    #expect(hashes == [
      ["type": "Hash", "algorithm": "sha1", "hashValue": "cd"],
      ["type": "Hash", "algorithm": "sha512", "hashValue": "ab"],
    ])
    let app = try #require(package(named: "app", in: json))
    #expect(app["software_primaryPurpose"] as? String == "application")
    #expect(app["software_downloadLocation"] == nil)
    #expect(app["software_packageUrl"] == nil)
    #expect(app["verifiedUsing"] == nil)
  }

  @Test func everyReferenceResolves() throws {
    let doc = document(
      components: [Component(id: other, name: "other", license: LicenseInfo(declared: "SEE LICENSE IN LICENSE"))],
      edges: [(app, other)], libLicense: LicenseInfo(declared: "MIT", concluded: "Apache-2.0 WITH Swift-exception"))
    for json in [try encode(doc), try encode(document(completeness: .unknown, appEdges: false))] {
      let ids = Set(graph(json).compactMap { ($0["spdxId"] ?? $0["@id"]) as? String })
      var references: [String] = []
      for element in graph(json) {
        references += [element["from"] as? String, element["creationInfo"] as? String].compactMap { $0 }
        for key in ["to", "rootElement", "element", "createdBy", "createdUsing"] {
          references += element[key] as? [String] ?? []
        }
        for entry in element["simplelicensing_customIdToUri"] as? [[String: String]] ?? [] {
          references.append(entry["value"] ?? "")
        }
      }
      #expect(!references.isEmpty)
      for reference in references {
        #expect(ids.contains(reference) || reference == noAssertion, "\(reference)")
      }
    }
  }

  @Test func licensesBecomeRelationshipsToExpressions() throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: "MIT", concluded: "Apache-2.0 WITH Swift-exception")))
    let declared = try #require(licenseTarget("hasDeclaredLicense", of: "lib", in: json))
    #expect(declared["type"] as? String == "simplelicensing_LicenseExpression")
    #expect(declared["simplelicensing_licenseExpression"] as? String == "MIT")
    #expect(declared["simplelicensing_licenseListVersion"] as? String == "3.27.0")
    let concluded = try #require(licenseTarget("hasConcludedLicense", of: "lib", in: json))
    #expect(concluded["simplelicensing_licenseExpression"] as? String == "Apache-2.0 WITH Swift-exception")
    #expect((spdxID(concluded) ?? "").hasSuffix("#LicenseExpression-Apache-2.0-WITH-Swift-exception"))
  }

  @Test func unknownLicenseHasNoRelationship() throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: " ", concluded: nil)))
    let from = spdxID(package(named: "lib", in: json))
    #expect(relationships("hasDeclaredLicense", from: from, in: json).isEmpty)
    #expect(relationships("hasConcludedLicense", from: from, in: json).isEmpty)
    #expect(elements(ofType: "simplelicensing_LicenseExpression", in: json).isEmpty)
  }

  @Test func licenseExpressionsAreSharedElements() throws {
    let json = try encode(
      document(
        components: [Component(id: other, name: "other", license: LicenseInfo(declared: "MIT"))], edges: [(app, other)],
        libLicense: LicenseInfo(declared: "MIT", concluded: "MIT")))
    let mit = elements(ofType: "simplelicensing_LicenseExpression", in: json)
    #expect(mit.count == 1)
    #expect(spdxID(licenseTarget("hasDeclaredLicense", of: "lib", in: json)) == spdxID(mit.first))
    #expect(spdxID(licenseTarget("hasConcludedLicense", of: "lib", in: json)) == spdxID(mit.first))
    #expect(spdxID(licenseTarget("hasDeclaredLicense", of: "other", in: json)) == spdxID(mit.first))
  }

  @Test(arguments: ["SEE LICENSE IN LICENSE", "MIT AND LicenseRef-x"])
  func freeTextLicenseBecomesSimpleLicensingText(_ text: String) throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: text)))
    let texts = elements(ofType: "simplelicensing_SimpleLicensingText", in: json)
    #expect(texts.count == 1)
    let licenseText = try #require(texts.first)
    #expect(licenseText["simplelicensing_licenseText"] as? String == text)
    let ref = try #require(spdxID(licenseText)?.split(separator: "#").last.map(String.init))
    #expect(ref.hasPrefix("LicenseRef-"))
    let expression = try #require(licenseTarget("hasDeclaredLicense", of: "lib", in: json))
    #expect(expression["simplelicensing_licenseExpression"] as? String == ref)
    #expect(
      expression["simplelicensing_customIdToUri"] as? [[String: String]]
        == [["type": "DictionaryEntry", "key": ref, "value": spdxID(licenseText)!]])
  }

  @Test func dependenciesAreOneRelationshipPerElement() throws {
    let json = try encode(document(components: [Component(id: other, name: "other")], edges: [(app, other)]))
    let fromApp = relationships("dependsOn", from: spdxID(package(named: "app", in: json)), in: json)
    #expect(fromApp.count == 1)
    let to = fromApp.first?["to"] as? [String]
    #expect(to == [spdxID(package(named: "lib", in: json))!, spdxID(package(named: "other", in: json))!].sorted())
    #expect(fromApp.first?["completeness"] as? String == "complete")
    // The top level is not a project, so its edge says nothing about completeness.
    let fromTop = relationships("dependsOn", from: spdxID(package(named: "my repo", in: json)), in: json)
    #expect(fromTop.count == 1)
    #expect(fromTop.first?["completeness"] == nil)
  }

  @Test(arguments: [
    (Completeness.incomplete(reason: "pins only"), "incomplete", "npm: incomplete: pins only"),
    (.unknown, "noAssertion", "npm: unknown"),
  ])
  func incompleteProjectSaysWhy(_ completeness: Completeness, _ expected: String, _ comment: String) throws {
    let json = try encode(document(completeness: completeness))
    let fromApp = relationships("dependsOn", from: spdxID(package(named: "app", in: json)), in: json)
    #expect(fromApp.count == 1)
    #expect(fromApp.first?["completeness"] as? String == expected)
    #expect(fromApp.first?["comment"] as? String == comment)
  }

  @Test func incompleteProjectHasNoAssertionTarget() throws {
    let json = try encode(document(completeness: .unknown, appEdges: false))
    let fromApp = relationships("dependsOn", from: spdxID(package(named: "app", in: json)), in: json)
    #expect(fromApp.count == 1)
    #expect(fromApp.first?["to"] as? [String] == [noAssertion])
    #expect(fromApp.first?["completeness"] as? String == "noAssertion")
  }

  @Test func completeProjectWithoutDependenciesHasNoRelationship() throws {
    let json = try encode(document(appEdges: false))
    #expect(relationships("dependsOn", from: spdxID(package(named: "app", in: json)), in: json).isEmpty)
  }

  @Test func productsAreContained() throws {
    let pkg = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/o/kit", version: "1.0.0")!)
    let json = try encode(
      document(
        components: [
          Component(id: pkg, name: "kit"),
          Component(id: pkg.product("B"), name: "B", parent: pkg),
          Component(id: pkg.product("A"), name: "A", parent: pkg),
        ], edges: [(app, pkg.product("A"))]))
    let contains = relationships("contains", from: spdxID(package(named: "kit", in: json)), in: json)
    #expect(contains.count == 1)
    #expect(
      contains.first?["to"] as? [String]
        == [spdxID(package(named: "A", in: json))!, spdxID(package(named: "B", in: json))!].sorted())
  }

  @Test func relationshipIDsComeFromTheirContent() throws {
    let a = try encode(document())
    let b = try encode(document(components: [Component(id: other, name: "other")], edges: [(app, other)]))
    func localIDs(_ json: [String: Any]) -> Set<String> {
      Set(elements(ofType: "Relationship", in: json).compactMap { spdxID($0)?.split(separator: "#").last.map(String.init) })
    }
    // The namespace differs, but the top level's edge is the same relationship in both.
    #expect(!localIDs(a).intersection(localIDs(b)).isEmpty)
    #expect(localIDs(a).allSatisfy { $0.hasPrefix("Relationship-") && $0.count == "Relationship-".count + 16 })
  }

  @Test func sameInputSameBytes() throws {
    let doc = document(libLicense: LicenseInfo(declared: "SEE LICENSE IN LICENSE", concluded: "MIT"))
    #expect(try SPDX3Encoder().encode(doc, meta) == SPDX3Encoder().encode(doc, meta))
  }
}
