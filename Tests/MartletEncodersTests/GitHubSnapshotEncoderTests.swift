import Foundation
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

// MARK: - Helpers

/// top -> app (local, no purl) -> lib (npm, direct) -> sub (npm, transitive)
private let top = ComponentID.local(RelativePath("."))
private let app = ComponentID.local(RelativePath("app"))
private let libPURL = PackageURL.npm(name: "lib", version: "1.0.0")
private let lib = ComponentID.purl(libPURL)
private let subPURL = PackageURL.npm(name: "sub", version: "2.0.0")
private let sub = ComponentID.purl(subPURL)
private let devPURL = PackageURL.npm(name: "dev-tool", version: "0.1.0")
private let devDep = ComponentID.purl(devPURL)

private func makeDocument(completeness: Completeness = .complete) -> SBOMDocument {
  var inventory = Inventory()
  inventory.insert(Component(id: top, name: "repo", kind: .application))
  inventory.insert(Component(id: app, name: "app", kind: .application))
  // npm section with lib and devDep as direct roots
  inventory.merge(
    CatalogResult(
      ecosystem: .npm,
      source: RelativePath("web/package-lock.json"),
      roots: [lib, devDep],
      components: [
        Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0"),
        Component(id: sub, purl: subPURL, name: "sub", version: "2.0.0"),
        Component(id: devDep, purl: devPURL, name: "dev-tool", version: "0.1.0", scope: .optional),
      ],
      edges: [lib: [sub]],
      completeness: completeness))
  return SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: inventory, diagnostics: [])
}

private func decoded(_ doc: SBOMDocument = makeDocument()) throws -> [String: Any] {
  let data = try GitHubSnapshotEncoder().encode(doc, meta)
  return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func manifest(_ json: [String: Any], key: String = "web/package-lock.json") -> [String: Any]? {
  (json["manifests"] as? [String: Any])?[key] as? [String: Any]
}

private func resolved(_ json: [String: Any], key: String = "web/package-lock.json") -> [String: Any] {
  manifest(json, key: key)?["resolved"] as? [String: Any] ?? [:]
}

// MARK: - Tests

@Suite struct GitHubSnapshotEncoderTests {
  @Test func dependenciesOfALocalRootAreDirect() throws {
    // A native SwiftPM graph is rooted at the package itself, which has no purl.
    var inventory = Inventory()
    inventory.merge(
      CatalogResult(
        ecosystem: .swiftpm, source: RelativePath("app/Package.swift"), roots: [app],
        components: [
          Component(id: app, name: "app", kind: .application),
          Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0"),
          Component(id: sub, purl: subPURL, name: "sub", version: "2.0.0"),
        ],
        edges: [app: [lib], lib: [sub]], completeness: .complete))
    let json = try decoded(SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: inventory, diagnostics: []))
    let r = resolved(json, key: "app/Package.swift")
    #expect((r[libPURL.description] as? [String: Any])?["relationship"] as? String == "direct")
    #expect((r[subPURL.description] as? [String: Any])?["relationship"] as? String == "indirect")
  }

  @Test func productEdgesCountAsTheirPackagesEdges() throws {
    // A native SwiftPM graph records edges between products, which have no purl.
    let appProduct = app.product("App")
    let libProduct = lib.product("Lib")
    let subProduct = sub.product("Sub")
    var inventory = Inventory()
    inventory.merge(
      CatalogResult(
        ecosystem: .swiftpm, source: RelativePath("app/Package.swift"), roots: [app],
        components: [
          Component(id: app, name: "app", kind: .application),
          Component(id: appProduct, name: "App", parent: app),
          Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0"),
          Component(id: libProduct, name: "Lib", parent: lib),
          Component(id: sub, purl: subPURL, name: "sub", version: "2.0.0"),
          Component(id: subProduct, name: "Sub", parent: sub),
        ],
        edges: [appProduct: [libProduct], libProduct: [subProduct]], completeness: .complete))
    let json = try decoded(SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: inventory, diagnostics: []))
    let r = resolved(json, key: "app/Package.swift")
    let libEntry = r[libPURL.description] as? [String: Any]
    #expect(libEntry?["dependencies"] as? [String] == [subPURL.description])
    #expect(libEntry?["relationship"] as? String == "direct")
    #expect((r[subPURL.description] as? [String: Any])?["relationship"] as? String == "indirect")
    #expect(r.count == 2)
  }

  @Test func dependenciesOfALocalDependencyRootStayIndirect() throws {
    // A local npm package is a root without a purl, but it is a dependency, not the project.
    let shared = ComponentID.local(RelativePath("web/shared"))
    var inventory = Inventory()
    inventory.merge(
      CatalogResult(
        ecosystem: .npm, source: RelativePath("web/package-lock.json"), roots: [shared],
        components: [
          Component(id: shared, name: "shared"),
          Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0"),
        ],
        edges: [shared: [lib]], completeness: .complete))
    let json = try decoded(SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: inventory, diagnostics: []))
    #expect((resolved(json)[libPURL.description] as? [String: Any])?["relationship"] as? String == "indirect")
  }

  @Test func manifestListsOnlyWhatItsOwnLockfileRecords() throws {
    // Both lock files pin lib@1.0.0; only the second has it depend on sub, and only the first calls it dev-only.
    var inventory = Inventory()
    let other = RelativePath("api/package-lock.json")
    inventory.merge(
      CatalogResult(
        ecosystem: .npm, source: RelativePath("web/package-lock.json"), roots: [lib],
        components: [Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0", scope: .optional)],
        edges: [:], completeness: .complete))
    inventory.merge(
      CatalogResult(
        ecosystem: .npm, source: other, roots: [lib],
        components: [
          Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0"),
          Component(id: sub, purl: subPURL, name: "sub", version: "2.0.0"),
        ],
        edges: [lib: [sub]], completeness: .complete))
    let json = try decoded(SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: inventory, diagnostics: []))
    let web = resolved(json)
    #expect(Set(web.keys) == [libPURL.description])
    let webLib = web[libPURL.description] as? [String: Any]
    #expect(webLib?["dependencies"] == nil)
    #expect(webLib?["scope"] as? String == "development")
    let apiLib = resolved(json, key: other.string)[libPURL.description] as? [String: Any]
    #expect(apiLib?["dependencies"] as? [String] == [subPURL.description])
    #expect(apiLib?["scope"] as? String == "runtime")
  }

  @Test func versionIsZero() throws {
    let json = try decoded()
    #expect(json["version"] as? Int == 0)
  }

  @Test func detectorFields() throws {
    let json = try decoded()
    let d = try #require(json["detector"] as? [String: Any])
    #expect(d["name"] as? String == "martlet")
    #expect(d["version"] as? String == "0.1.0")
    #expect(d["url"] as? String == "https://github.com/d-date/Martlet")
  }

  @Test func scannedIsEpoch() throws {
    let json = try decoded()
    #expect(json["scanned"] as? String == "1970-01-01T00:00:00Z")
  }

  @Test func manifestCreatedPerSection() throws {
    let json = try decoded()
    let manifests = try #require(json["manifests"] as? [String: Any])
    #expect(manifests["web/package-lock.json"] != nil)
    #expect(manifests.count == 1)
  }

  @Test func manifestNameAndFileLocation() throws {
    let json = try decoded()
    let m = try #require(manifest(json))
    #expect(m["name"] as? String == "web/package-lock.json")
    let file = try #require(m["file"] as? [String: Any])
    #expect(file["source_location"] as? String == "web/package-lock.json")
  }

  @Test func directRootsAreMarkedDirect() throws {
    let r = resolved(try decoded())
    let libEntry = try #require(r["pkg:npm/lib@1.0.0"] as? [String: Any])
    #expect(libEntry["relationship"] as? String == "direct")
    let devEntry = try #require(r["pkg:npm/dev-tool@0.1.0"] as? [String: Any])
    #expect(devEntry["relationship"] as? String == "direct")
  }

  @Test func transitiveIsMarkedIndirect() throws {
    let r = resolved(try decoded())
    let subEntry = try #require(r["pkg:npm/sub@2.0.0"] as? [String: Any])
    #expect(subEntry["relationship"] as? String == "indirect")
  }

  @Test func noRelationshipWhenIncomplete() throws {
    let r = resolved(try decoded(makeDocument(completeness: .incomplete(reason: "lock-only"))))
    let libEntry = try #require(r["pkg:npm/lib@1.0.0"] as? [String: Any])
    #expect(libEntry["relationship"] == nil)
    let subEntry = try #require(r["pkg:npm/sub@2.0.0"] as? [String: Any])
    #expect(subEntry["relationship"] == nil)
  }

  @Test func scopeRuntime() throws {
    let r = resolved(try decoded())
    let libEntry = try #require(r["pkg:npm/lib@1.0.0"] as? [String: Any])
    #expect(libEntry["scope"] as? String == "runtime")
  }

  @Test func scopeDevelopmentForOptional() throws {
    let r = resolved(try decoded())
    let devEntry = try #require(r["pkg:npm/dev-tool@0.1.0"] as? [String: Any])
    #expect(devEntry["scope"] as? String == "development")
  }

  @Test func dependenciesListedForLib() throws {
    let r = resolved(try decoded())
    let libEntry = try #require(r["pkg:npm/lib@1.0.0"] as? [String: Any])
    let deps = try #require(libEntry["dependencies"] as? [String])
    #expect(deps == ["pkg:npm/sub@2.0.0"])
  }

  @Test func noDependenciesKeyForLeaf() throws {
    let r = resolved(try decoded())
    let subEntry = try #require(r["pkg:npm/sub@2.0.0"] as? [String: Any])
    // sub has no outgoing edges, so the key must be absent
    #expect(subEntry["dependencies"] == nil)
  }

  @Test func noPurlComponentsOmitted() throws {
    // `app` (local, no purl) must not appear in resolved
    let r = resolved(try decoded())
    let keys = r.keys
    #expect(!keys.contains { $0.hasPrefix("file:") })
  }

  @Test func deterministic() throws {
    let doc = makeDocument()
    let d1 = try GitHubSnapshotEncoder().encode(doc, meta)
    let d2 = try GitHubSnapshotEncoder().encode(doc, meta)
    #expect(d1 == d2)
  }

  @Test func splitDocumentUsesItsOwnSections() throws {
    // A document produced from --split has only the sections for its project. The encoder
    // must not leak sections from other projects. Build two separate section documents and
    // verify each manifest appears in the right output.
    let swiftPURL = PackageURL(type: .swift, namespace: "github.com/apple", name: "swift-log", version: "1.0.0")
    let swiftComp = Component(id: .purl(swiftPURL), purl: swiftPURL, name: "swift-log", version: "1.0.0")
    var swiftInv = Inventory()
    swiftInv.insert(Component(id: top, name: "repo", kind: .application))
    swiftInv.insert(swiftComp)
    swiftInv.merge(
      CatalogResult(
        ecosystem: .swiftpm,
        source: RelativePath("server/Package.resolved"),
        roots: [.purl(swiftPURL)],
        components: [],
        edges: [:],
        completeness: .complete))
    let swiftDoc = SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: swiftInv, diagnostics: [])
    let json = try decoded(swiftDoc)
    let manifests = try #require(json["manifests"] as? [String: Any])
    #expect(manifests["server/Package.resolved"] != nil)
    #expect(manifests["web/package-lock.json"] == nil)
  }
}

@Test func packagesReachedOnlyThroughRootsEdgesOrProductsAreListed() throws {
  let pkgPURL = PackageURL.npm(name: "pkg", version: "1.0.0")
  let pkg = ComponentID.purl(pkgPURL)
  let product = ComponentID.local(RelativePath("pkg#Product"))
  var inventory = Inventory()
  inventory.insert(Component(id: pkg, purl: pkgPURL, name: "pkg", version: "1.0.0"))
  inventory.merge(
    CatalogResult(
      ecosystem: .npm,
      source: RelativePath("web/package-lock.json"),
      roots: [lib, product],
      components: [
        Component(id: lib, purl: libPURL, name: "lib", version: "1.0.0"),
        Component(id: product, name: "Product", kind: .library, parent: pkg),
      ],
      edges: [lib: [sub]],
      completeness: .complete))
  inventory.insert(Component(id: sub, purl: subPURL, name: "sub", version: "2.0.0"))
  let doc = SBOMDocument(root: Component(id: top, name: "repo", kind: .application), inventory: inventory, diagnostics: [])
  let r = resolved(try decoded(doc))
  #expect((r[pkgPURL.description] as? [String: Any])?["relationship"] as? String == "direct")
  #expect((r[subPURL.description] as? [String: Any])?["relationship"] as? String == "indirect")
  #expect((r[subPURL.description] as? [String: Any])?["scope"] as? String == "runtime")
}
