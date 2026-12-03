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
  components extra: [Component] = [], completeness: Completeness = .complete,
  libLicense: LicenseInfo? = nil
) -> SBOMDocument {
  var inventory = Inventory()
  let root = Component(id: top, name: "repo", kind: .application)
  inventory.insert(root)
  inventory.insert(Component(id: app, name: "app", kind: .application))
  inventory.insert(
    Component(
      id: lib, purl: PackageURL.npm(name: "lib", version: "1.0.0"), name: "lib", version: "1.0.0",
      hashes: [Hash(algorithm: .sha512, hex: "AB")], license: libLicense))
  for c in extra { inventory.insert(c) }
  inventory.addEdge(from: top, to: app)
  inventory.addEdge(from: app, to: lib)
  inventory.merge(
    CatalogResult(
      ecosystem: .npm, source: RelativePath("app/package-lock.json"), roots: [lib], components: [],
      edges: [:], completeness: completeness))
  return SBOMDocument(root: root, inventory: inventory, diagnostics: [])
}

private func encode(_ doc: SBOMDocument) throws -> [String: Any] {
  let data = try CycloneDXEncoder().encode(doc, meta)
  return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func components(_ json: [String: Any]) -> [[String: Any]] {
  json["components"] as? [[String: Any]] ?? []
}

private func component(_ id: ComponentID, in json: [String: Any]) -> [String: Any]? {
  components(json).first { $0["bom-ref"] as? String == id.rawValue }
}

@Suite struct CycloneDXEncoderTests {
  @Test func writesDocumentHeader() throws {
    let doc = document()
    let json = try encode(doc)
    #expect(json["$schema"] as? String == "http://cyclonedx.org/schema/bom-1.6.schema.json")
    #expect(json["bomFormat"] as? String == "CycloneDX")
    #expect(json["specVersion"] as? String == "1.6")
    #expect(json["version"] as? Int == 1)
    let expected = urnUUID(uuidV5(namespace: .martlet, name: contentDigest(doc, format: "cyclonedx-1.6", meta: meta)))
    #expect(json["serialNumber"] as? String == expected)

    let metadata = try #require(json["metadata"] as? [String: Any])
    #expect(metadata["timestamp"] as? String == "1970-01-01T00:00:00Z")
    let tools = try #require((metadata["tools"] as? [String: Any])?["components"] as? [[String: Any]])
    #expect(tools.count == 1)
    #expect(tools.first?["type"] as? String == "application")
    #expect(tools.first?["name"] as? String == "martlet")
    #expect(tools.first?["version"] as? String == "0.1.0")
    let root = try #require(metadata["component"] as? [String: Any])
    #expect(root["bom-ref"] as? String == top.rawValue)
    #expect(root["type"] as? String == "application")
    #expect(root["name"] as? String == "repo")
  }

  @Test func rootIsNotRepeatedInComponents() throws {
    let json = try encode(document())
    #expect(components(json).map { $0["bom-ref"] as? String } == [app.rawValue, lib.rawValue])
  }

  @Test func mapsComponentFields() throws {
    let json = try encode(document())
    let entry = try #require(component(lib, in: json))
    #expect(entry["type"] as? String == "library")
    #expect(entry["name"] as? String == "lib")
    #expect(entry["version"] as? String == "1.0.0")
    #expect(entry["purl"] as? String == "pkg:npm/lib@1.0.0")
    #expect(entry["scope"] as? String == "required")
    let hashes = try #require(entry["hashes"] as? [[String: String]])
    #expect(hashes == [["alg": "SHA-512", "content": "ab"]])

    // A local project has no purl or version; both keys are left out.
    let project = try #require(component(app, in: json))
    #expect(project["purl"] == nil)
    #expect(project["version"] == nil)
    // Scope is a runtime claim about dependencies; first-party projects and the root carry none.
    #expect(project["scope"] == nil)
    let root = try #require((json["metadata"] as? [String: Any])?["component"] as? [String: Any])
    #expect(root["scope"] == nil)
  }

  @Test func localProductsAndPathDependenciesKeepTheirScope() throws {
    // Only projects are first-party; their products and local path dependencies are dependencies,
    // and a missing scope would read as required.
    let tests = app.product("AppTests")
    let main = app.product("App")
    let pathDep = ComponentID.local(RelativePath("vendor/Lib"))
    let doc = document(components: [
      Component(id: tests, name: "AppTests", scope: .optional, parent: app),
      Component(id: main, name: "App", kind: .application, parent: app),
      Component(id: pathDep, name: "Lib", scope: .optional),
    ])
    let json = try encode(doc)
    let nested = try #require(component(app, in: json)?["components"] as? [[String: Any]])
    #expect(nested.first { $0["bom-ref"] as? String == tests.rawValue }?["scope"] as? String == "optional")
    #expect(nested.first { $0["bom-ref"] as? String == main.rawValue }?["scope"] as? String == "required")
    #expect(component(pathDep, in: json)?["scope"] as? String == "optional")
    #expect(component(app, in: json)?["scope"] == nil)
  }

  @Test func vcsBecomesExternalReferenceAndRevisionProperty() throws {
    let id = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/a/b.git", version: "1.0.0")!)
    let doc = document(components: [
      Component(id: id, name: "b", version: "1.0.0", vcs: VCSReference(url: "https://github.com/a/b.git", revision: "abc123"))
    ])
    let entry = try #require(component(id, in: try encode(doc)))
    let refs = try #require(entry["externalReferences"] as? [[String: String]])
    #expect(refs == [["type": "vcs", "url": "https://github.com/a/b.git"]])
    let properties = try #require(entry["properties"] as? [[String: String]])
    #expect(properties == [["name": "martlet:vcs-revision", "value": "abc123"]])
  }

  /// The schema requires an IRI reference; scp-style git locations are not one. They are written as the ssh
  /// URL git reads them as: a path not starting with `/` is in the user's home directory (`/~/`), and the
  /// path's characters are literal, so any a URI path cannot hold, `%` included, are percent-encoded.
  @Test(arguments: [
    ("git@github.com:a/b.git", "ssh://git@github.com/~/a/b.git"),
    ("github.com:/srv/a/b.git", "ssh://github.com/srv/a/b.git"),
    ("git@github.com:~deploy/a/b.git", "ssh://git@github.com/~deploy/a/b.git"),
    ("github.com:~/a/b.git", "ssh://github.com/~/a/b.git"),
    ("git@[::1]:a/b.git", "ssh://git@[::1]/~/a/b.git"),
    ("deploy@[::1]:/srv/b.git", "ssh://[::1]/srv/b.git"),
    ("git@github.com:team/my%20repo.git", "ssh://git@github.com/~/team/my%2520repo.git"),
    ("git@github.com:team/my repo.git", "ssh://git@github.com/~/team/my%20repo.git"),
    ("git@github.com:team/lib#tools?.git", "ssh://git@github.com/~/team/lib%23tools%3F.git"),
    ("git@github.com:team/caf\u{E9}.git", "ssh://git@github.com/~/team/caf%C3%A9.git"),
    ("git@github.com:team@work/a:b+c.git", "ssh://git@github.com/~/team@work/a:b+c.git"),
    // Not scp-style: URLs and local paths are written as they are.
    ("ssh://git@github.com/a/b.git", "ssh://git@github.com/a/b.git"),
    ("https://github.com/a/my%20b.git?x#y", "https://github.com/a/my%20b.git?x#y"),
    ("/srv/a:b/c", "/srv/a:b/c"),
  ])
  func scpStyleVCSLocationIsWrittenAsSSHURL(location: String, published: String) throws {
    let id = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/a/b.git", version: "1.0.0")!)
    let doc = document(components: [
      Component(id: id, name: "b", version: "1.0.0", vcs: VCSReference(url: location))
    ])
    let refs = try #require(component(id, in: try encode(doc))?["externalReferences"] as? [[String: String]])
    #expect(refs == [["type": "vcs", "url": published]])
  }

  @Test(arguments: [
    ("https://user:token@github.com/o/r.git", "https://github.com/o/r.git"),
    ("https://user:p:w@github.com/team@work/r.git", "https://github.com/team@work/r.git"),
    ("ssh://deploy:p@ss@github.com/team@work/r.git", "ssh://github.com/team@work/r.git"),
    ("deploy:secret@github.com:team@work/r.git", "ssh://github.com/~/team@work/r.git"),
    ("deploy:p@ss:word@github.com:o/r.git", "ssh://github.com/~/o/r.git"),
    ("deploy:secret@[::1]:/srv/r.git", "ssh://[::1]/srv/r.git"),
    ("deploy:secret@github.com:team/a://r.git", "ssh://github.com/~/team/a://r.git"),
  ])
  func vcsCredentialsAreDropped(url: String, published: String) throws {
    let id = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/o/r.git", version: "1.0.0")!)
    let doc = document(components: [Component(id: id, name: "r", version: "1.0.0", vcs: VCSReference(url: url))])
    let refs = try #require(component(id, in: try encode(doc))?["externalReferences"] as? [[String: String]])
    #expect(refs == [["type": "vcs", "url": published]])
  }

  @Test(arguments: [
    ("MIT", true), ("Apache-2.0 OR MIT", true), ("(MIT AND BSD-3-Clause) OR GPL-2.0-only WITH Classpath-exception-2.0", true),
    ("LicenseRef-Proprietary", true), ("SEE LICENSE IN LICENSE", false), ("MIT AND", false), ("(MIT", false),
    ("MIT and Apache-2.0", false), ("Public Domain", false), ("UNLICENSED", false), ("unknown", false),
    ("NONE", false), ("BSD", false), ("GPL", false), ("LGPL", false), ("AGPL", false), ("public-domain", false),
    ("MIT OR UNLICENSED", false), ("LicenseRef-foo", true), ("Apache2", false), ("MIT OR Apache2", false),
    ("GPL-2.0+", true), ("Apache-2.0 WITH LLVM-exception", true), ("MIT WITH Apache-2.0", false), ("MIT+", false),
  ])
  func declaredLicenseIsExpressionOnlyWhenValid(text: String, isExpression: Bool) throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: text)))
    let licenses = try #require(component(lib, in: json)?["licenses"] as? [[String: Any]])
    if isExpression {
      #expect(licenses.count == 1)
      #expect(licenses.first?["expression"] as? String == text)
      #expect(licenses.first?["acknowledgement"] == nil)
    } else {
      #expect(licenses.count == 1)
      #expect((licenses.first?["license"] as? [String: String]) == ["name": text])
    }
  }

  @Test func concludedLicenseIsAcknowledged() throws {
    let json = try encode(document(libLicense: LicenseInfo(concluded: "MIT")))
    let licenses = try #require(component(lib, in: json)?["licenses"] as? [[String: String]])
    #expect(licenses == [["expression": "MIT", "acknowledgement": "concluded"]])
  }

  /// The schema allows at most one expression, so two licenses are written as named licenses.
  @Test func declaredAndConcludedAreBothKept() throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: "MIT", concluded: "Apache-2.0")))
    let licenses = try #require(component(lib, in: json)?["licenses"] as? [[String: [String: String]]])
    #expect(licenses == [
      ["license": ["name": "MIT"]],
      ["license": ["name": "Apache-2.0", "acknowledgement": "concluded"]],
    ])
  }

  @Test func productsAreNested() throws {
    let product = lib.product("Core")
    let rootProduct = top.product("Tool")
    let doc = document(components: [
      Component(id: product, name: "Core", kind: .framework, parent: lib),
      Component(id: rootProduct, name: "Tool", kind: .application, parent: top),
    ])
    let json = try encode(doc)
    #expect(components(json).map { $0["bom-ref"] as? String } == [app.rawValue, lib.rawValue])
    let nested = try #require(component(lib, in: json)?["components"] as? [[String: Any]])
    #expect(nested.map { $0["bom-ref"] as? String } == [product.rawValue])
    #expect(nested.first?["type"] as? String == "framework")
    let root = try #require((json["metadata"] as? [String: Any])?["component"] as? [String: Any])
    let rootNested = try #require(root["components"] as? [[String: Any]])
    #expect(rootNested.map { $0["bom-ref"] as? String } == [rootProduct.rawValue])
  }

  @Test func dependenciesAreSorted() throws {
    let other = ComponentID.purl(PackageURL.npm(name: "aaa", version: "1.0.0"))
    var doc = document(components: [Component(id: other, name: "aaa")])
    var inventory = doc.inventory
    inventory.addEdge(from: app, to: other)
    doc = SBOMDocument(root: doc.root, inventory: inventory, diagnostics: [])
    let dependencies = try #require(try encode(doc)["dependencies"] as? [[String: Any]])
    #expect(dependencies.map { $0["ref"] as? String } == [top.rawValue, app.rawValue].sorted())
    let appDeps = dependencies.first { $0["ref"] as? String == app.rawValue }?["dependsOn"] as? [String]
    #expect(appDeps == [other.rawValue, lib.rawValue])
  }

  @Test(arguments: [
    (Completeness.complete, "complete"), (.incomplete(reason: "no graph"), "incomplete"), (.unknown, "unknown"),
  ])
  func incompleteSectionIsReported(completeness: Completeness, aggregate: String) throws {
    let json = try encode(document(completeness: completeness))
    let compositions = try #require(json["compositions"] as? [[String: Any]])
    #expect(compositions.count == 1)
    #expect(compositions.first?["aggregate"] as? String == aggregate)
    #expect(compositions.first?["assemblies"] as? [String] == [app.rawValue])
    #expect(compositions.first?["dependencies"] as? [String] == [app.rawValue])
  }

  @Test func equalDeclaredAndConcludedIsOneExpression() throws {
    let json = try encode(document(libLicense: LicenseInfo(declared: "MIT", concluded: "MIT")))
    let licenses = try #require(component(lib, in: json)?["licenses"] as? [[String: String]])
    #expect(licenses == [["expression": "MIT", "acknowledgement": "concluded"]])
  }

  @Test func sectionsOfOneProjectFoldToTheWeakestCompleteness() throws {
    var doc = document(completeness: .complete)
    var inventory = doc.inventory
    inventory.merge(
      CatalogResult(
        ecosystem: .swiftpm, source: RelativePath("app/Package.resolved"), roots: [], components: [],
        edges: [:], completeness: .incomplete(reason: "no graph")))
    doc = SBOMDocument(root: doc.root, inventory: inventory, diagnostics: [])
    let json = try encode(doc)
    let compositions = try #require(json["compositions"] as? [[String: Any]])
    #expect(compositions.count == 1)
    #expect(compositions.first?["aggregate"] as? String == "incomplete")
    #expect(compositions.first?["assemblies"] as? [String] == [app.rawValue])

    let properties = try #require(component(app, in: json)?["properties"] as? [[String: String]])
    #expect(properties == [
      ["name": "martlet:completeness:npm", "value": "complete"],
      ["name": "martlet:completeness:swiftpm", "value": "incomplete: no graph"],
    ])
  }

  @Test(arguments: [
    (Completeness.complete, Completeness.unknown, "unknown"), (.unknown, .incomplete(reason: "x"), "unknown"),
    (.complete, .complete, "complete"),
  ])
  func weakestCompletenessWins(first: Completeness, second: Completeness, aggregate: String) throws {
    var inventory = document(completeness: first).inventory
    inventory.merge(
      CatalogResult(
        ecosystem: .swiftpm, source: RelativePath("app/Package.resolved"), roots: [], components: [],
        edges: [:], completeness: second))
    let doc = SBOMDocument(root: document().root, inventory: inventory, diagnostics: [])
    let compositions = try #require(try encode(doc)["compositions"] as? [[String: Any]])
    #expect(compositions.map { $0["aggregate"] as? String } == [aggregate])
  }

  @Test func sameInputSameBytes() throws {
    let doc = document(libLicense: LicenseInfo(declared: "MIT"))
    let first = try CycloneDXEncoder().encode(doc, meta)
    let second = try CycloneDXEncoder().encode(doc, meta)
    #expect(first == second)
  }
  /// CycloneDX 1.6: a component known to have no dependencies is listed with an empty `dependsOn`;
  /// one whose dependencies are unknown is left out.
  @Test func leavesAreListedOnlyWhenTheirSectionsAreComplete() throws {
    let lockfile = RelativePath("web/package-lock.json")
    let resolved = RelativePath("ios/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved")
    let web = ComponentID.local(RelativePath("web"))
    let ios = ComponentID.local(RelativePath("ios"))
    let leaf = ComponentID.purl(PackageURL.npm(name: "leaf", version: "1.0.0"))
    let pin = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/apple/swift-log", version: "1.17.2")!)

    var inventory = Inventory()
    let root = Component(id: top, name: "repo", kind: .application)
    inventory.insert(root)
    inventory.merge(
      CatalogResult(
        ecosystem: .npm, source: lockfile, roots: [leaf],
        components: [Component(id: web, name: "web", kind: .application), Component(id: leaf, name: "leaf", foundIn: [lockfile])],
        edges: [web: [leaf]], completeness: .complete))
    inventory.merge(
      CatalogResult(
        ecosystem: .xcode, source: resolved, roots: [pin],
        components: [Component(id: ios, name: "ios", kind: .application), Component(id: pin, name: "swift-log", foundIn: [resolved])],
        edges: [ios: [pin]], completeness: .incomplete(reason: "no graph"), project: RelativePath("ios")))
    inventory.addEdge(from: top, to: web)
    inventory.addEdge(from: top, to: ios)

    let json = try encode(SBOMDocument(root: root, inventory: inventory, diagnostics: []))
    let dependencies = try #require(json["dependencies"] as? [[String: Any]])
    let byRef = Dictionary(uniqueKeysWithValues: dependencies.map { ($0["ref"] as! String, $0["dependsOn"] as! [String]) })
    #expect(byRef[leaf.rawValue] == [])
    #expect(byRef[pin.rawValue] == nil)
    #expect(byRef[web.rawValue] == [leaf.rawValue])
  }

  /// SwiftPM records a package's dependencies on its products, not on the package itself, so a
  /// package with nested products is not known to be a leaf.
  @Test func packagesWithNestedProductsAreNotKnownLeaves() throws {
    let manifest = RelativePath("Package.swift")
    let core = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/example/core", version: "1.0.0")!)
    let coreProduct = core.product("Core")
    let log = ComponentID.purl(PackageURL.swift(gitURL: "https://github.com/apple/swift-log", version: "1.17.2")!)

    var inventory = Inventory()
    let root = Component(id: top, name: "repo", kind: .application)
    inventory.insert(root)
    inventory.merge(
      CatalogResult(
        ecosystem: .swiftpm, source: manifest, roots: [coreProduct],
        components: [
          Component(id: core, name: "core", foundIn: [manifest]),
          Component(id: coreProduct, name: "Core", kind: .framework, parent: core, foundIn: [manifest]),
          Component(id: log, name: "swift-log", foundIn: [manifest]),
        ],
        edges: [top: [coreProduct], coreProduct: [log]], completeness: .complete))

    let json = try encode(SBOMDocument(root: root, inventory: inventory, diagnostics: []))
    let dependencies = try #require(json["dependencies"] as? [[String: Any]])
    let byRef = Dictionary(uniqueKeysWithValues: dependencies.map { ($0["ref"] as! String, $0["dependsOn"] as! [String]) })
    #expect(byRef[core.rawValue] == nil)
    #expect(byRef[coreProduct.rawValue] == [log.rawValue])
    #expect(byRef[log.rawValue] == [])
  }
  /// A project with no dependencies is a known leaf when its sections are complete, although the
  /// synthetic project component has no source of its own.
  @Test(arguments: [(Completeness.complete, true), (.incomplete(reason: "x"), false)])
  func projectsWithoutDependenciesAreLeavesWhenComplete(completeness: Completeness, listed: Bool) throws {
    let empty = ComponentID.local(RelativePath("empty"))
    var inventory = Inventory()
    let root = Component(id: top, name: "repo", kind: .application)
    inventory.insert(root)
    inventory.merge(
      CatalogResult(
        ecosystem: .npm, source: RelativePath("empty/package-lock.json"), roots: [],
        components: [Component(id: empty, name: "empty", kind: .application)], edges: [:],
        completeness: completeness))
    inventory.addEdge(from: top, to: empty)

    let json = try encode(SBOMDocument(root: root, inventory: inventory, diagnostics: []))
    let dependencies = try #require(json["dependencies"] as? [[String: Any]])
    let byRef = Dictionary(uniqueKeysWithValues: dependencies.map { ($0["ref"] as! String, $0["dependsOn"] as! [String]) })
    #expect((byRef[empty.rawValue] == []) == listed)
    #expect(byRef[empty.rawValue] == nil || byRef[empty.rawValue] == [])
  }
  /// A project that a complete source lists itself (as a SwiftPM root is) is not a known leaf while
  /// another section of the same directory is incomplete.
  @Test func projectWithProvenanceNeedsEveryProjectSectionComplete() throws {
    let manifest = RelativePath("app/Package.swift")
    var inventory = Inventory()
    let root = Component(id: top, name: "repo", kind: .application)
    inventory.insert(root)
    inventory.merge(
      CatalogResult(
        ecosystem: .swiftpm, source: manifest, roots: [],
        components: [Component(id: app, name: "app", kind: .application, foundIn: [manifest])], edges: [:],
        completeness: .complete, project: RelativePath("app")))
    inventory.merge(
      CatalogResult(
        ecosystem: .npm, source: RelativePath("app/package-lock.json"), roots: [], components: [], edges: [:],
        completeness: .unknown))
    inventory.addEdge(from: top, to: app)

    let json = try encode(SBOMDocument(root: root, inventory: inventory, diagnostics: []))
    let dependencies = try #require(json["dependencies"] as? [[String: Any]])
    #expect(!dependencies.contains { $0["ref"] as? String == app.rawValue })
  }

  @Test(arguments: CycloneDXVersion.allCases)
  func schemaFollowsVersion(_ version: CycloneDXVersion) throws {
    let doc = document()
    let data = try CycloneDXEncoder(version: version).encode(doc, meta)
    let json = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    #expect(json["$schema"] as? String == "http://cyclonedx.org/schema/bom-\(version.rawValue).schema.json")
    #expect(json["specVersion"] as? String == version.rawValue)
    let expected = urnUUID(
      uuidV5(namespace: .martlet, name: contentDigest(doc, format: "cyclonedx-\(version.rawValue)", meta: meta)))
    #expect(json["serialNumber"] as? String == expected)
  }

  /// `acknowledgement` is new in 1.6, so 1.5 loses the declared/concluded distinction.
  @Test func v15OmitsAcknowledgement() throws {
    for license in [LicenseInfo(declared: "MIT", concluded: "Apache-2.0"), LicenseInfo(concluded: "MIT")] {
      let data = try CycloneDXEncoder(version: .v1_5).encode(document(libLicense: license), meta)
      #expect(!String(decoding: data, as: UTF8.self).contains("acknowledgement"))
    }
    let data = try CycloneDXEncoder(version: .v1_5).encode(
      document(libLicense: LicenseInfo(declared: "MIT", concluded: "Apache-2.0")), meta)
    let json = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let licenses = try #require(component(lib, in: json)?["licenses"] as? [[String: [String: String]]])
    #expect(licenses == [["license": ["name": "MIT"]], ["license": ["name": "Apache-2.0"]]])
  }

  @Test func v17HasTheSameContentAs16() throws {
    let doc = document(libLicense: LicenseInfo(declared: "MIT", concluded: "MIT"))
    func body(_ version: CycloneDXVersion) throws -> NSDictionary {
      let data = try CycloneDXEncoder(version: version).encode(doc, meta)
      let json = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
      return json.filter { !["$schema", "specVersion", "serialNumber"].contains($0.key) } as NSDictionary
    }
    #expect(try body(.v1_7) == body(.v1_6))
  }

  @Test func serialNumberDiffersByVersion() throws {
    let serials = try CycloneDXVersion.allCases.map { version in
      let data = try CycloneDXEncoder(version: version).encode(document(), meta)
      return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])["serialNumber"] as? String
    }
    #expect(Set(serials).count == CycloneDXVersion.allCases.count)
  }
}
