import Testing

@testable import MartletModel

private func component(
  id: String, scope: Scope, foundIn: String, hash: Hash?, version: String? = nil
) -> Component {
  Component(
    id: ComponentID(rawValue: id), name: "a", version: version, scope: scope,
    hashes: hash.map { [$0] } ?? [], foundIn: [RelativePath(foundIn)])
}

private func result(_ c: Component, source: String) -> CatalogResult {
  CatalogResult(
    ecosystem: .npm, source: RelativePath(source), roots: [c.id], components: [c], edges: [:],
    completeness: .complete)
}

@Suite struct InventoryTests {
  @Test func mergeUnionsEvidenceAndKeepsStrongestScope() {
    var inv = Inventory()
    let a = component(id: "pkg:npm/a@1", scope: .optional, foundIn: "web/package-lock.json", hash: nil)
    let b = component(
      id: "pkg:npm/a@1", scope: .required, foundIn: "api/package-lock.json",
      hash: Hash(algorithm: .sha512, hex: "ab"))
    inv.merge(result(a, source: "web/package-lock.json"))
    inv.merge(result(b, source: "api/package-lock.json"))
    let c = inv.components[ComponentID(rawValue: "pkg:npm/a@1")]!
    #expect(c.scope == .required)
    #expect(c.foundIn == [RelativePath("web/package-lock.json"), RelativePath("api/package-lock.json")])
    #expect(c.hashes.count == 1)
    #expect(inv.sections.count == 2)
    #expect(inv.sections.map(\.project) == [RelativePath("api"), RelativePath("web")])
  }

  @Test func mergeKeepsExistingVersionAndFillsNil() {
    var inv = Inventory()
    inv.merge(result(component(id: "x", scope: .required, foundIn: "a", hash: nil), source: "a"))
    inv.merge(result(component(id: "x", scope: .required, foundIn: "b", hash: nil, version: "2"), source: "b"))
    #expect(inv.components[ComponentID(rawValue: "x")]!.version == "2")
    inv.merge(result(component(id: "x", scope: .required, foundIn: "c", hash: nil, version: "3"), source: "c"))
    #expect(inv.components[ComponentID(rawValue: "x")]!.version == "2")  // smaller wins
  }

  @Test func mergeUnionsEdges() {
    var inv = Inventory()
    let x = ComponentID(rawValue: "x"), y = ComponentID(rawValue: "y"), z = ComponentID(rawValue: "z")
    for to in [y, z] {
      inv.merge(
        CatalogResult(
          ecosystem: .npm, source: RelativePath("p"), roots: [], components: [], edges: [x: [to]],
          completeness: .unknown))
    }
    #expect(inv.edges[x] == [y, z])
  }

  @Test func componentIDs() {
    let purl = PackageURL(type: .npm, namespace: nil, name: "a", version: "1")
    #expect(ComponentID.purl(purl).rawValue == purl.description)
    #expect(ComponentID.local(RelativePath("./Lib")).rawValue == "file:Lib")
    #expect(ComponentID(rawValue: "p").product("P").rawValue == "p#product:P")
  }

  @Test func mergeIsOrderIndependent() {
    var a = component(id: "x", scope: .optional, foundIn: "a/l", hash: nil, version: "2")
    a.license = LicenseInfo(declared: "MIT", concluded: nil)
    a.vcs = VCSReference(url: "u2", revision: nil)
    var b = component(id: "x", scope: .required, foundIn: "b/l", hash: nil, version: "1")
    b.name = "b"
    b.license = LicenseInfo(declared: "Apache-2.0", concluded: "ISC")
    b.vcs = VCSReference(url: "u1", revision: "r")
    var ab = Inventory(), ba = Inventory()
    ab.merge(result(a, source: "a/l")); ab.merge(result(b, source: "b/l"))
    ba.merge(result(b, source: "b/l")); ba.merge(result(a, source: "a/l"))
    #expect(ab == ba)
    let c = ab.components[ComponentID(rawValue: "x")]!
    #expect(c.version == "1" && c.name == "a" && c.vcs?.url == "u1")
    #expect(c.license == LicenseInfo(declared: "Apache-2.0", concluded: "ISC"))
    #expect(ab.sections.map(\.source.string) == ["a/l", "b/l"])
  }

  /// Copies with different SHA-512s are different packages, so neither lends the other its license,
  /// whichever order they and a third copy like the first are merged in.
  @Test func copiesWithDifferentHashesKeepNoLicense() {
    var licensed = component(id: "x", scope: .required, foundIn: "a/l", hash: Hash(algorithm: .sha512, hex: "aa"))
    licensed.license = LicenseInfo(declared: "MIT", concluded: "MIT")
    let other = component(id: "x", scope: .required, foundIn: "b/l", hash: Hash(algorithm: .sha512, hex: "bb"))
    var same = licensed
    same.foundIn = [RelativePath("c/l")]
    for order in [[licensed, other, same], [other, licensed, same], [licensed, same, other], [same, other, licensed]] {
      var inventory = Inventory()
      for c in order { inventory.insert(c) }
      #expect(inventory.components[ComponentID(rawValue: "x")]?.license == LicenseInfo(inconclusive: true))
    }
    var inventory = Inventory()
    for c in [licensed, same] { inventory.insert(c) }
    #expect(inventory.components[ComponentID(rawValue: "x")]?.license == LicenseInfo(declared: "MIT", concluded: "MIT"))
  }

  /// One lockfile can already hold both copies, as npm does for repeated installs.
  @Test func componentWithDifferentHashesKeepsNoLicenseOnFirstInsert() {
    var both = component(id: "x", scope: .required, foundIn: "a/l", hash: Hash(algorithm: .sha512, hex: "aa"))
    both.hashes.insert(Hash(algorithm: .sha512, hex: "bb"))
    both.license = LicenseInfo(declared: "MIT")
    var inventory = Inventory()
    inventory.insert(both)
    #expect(inventory.components[ComponentID(rawValue: "x")]?.license == LicenseInfo(inconclusive: true))
  }

  /// Two records of the same repository keep the one that knows its revision, in either order;
  /// between two known revisions the smaller wins.
  @Test(arguments: [("r", "r"), (nil, "r"), ("s", "r")] as [(String?, String?)])
  func sameVCSURLKeepsTheKnownRevision(other: String?, expected: String?) {
    var known = component(id: "x", scope: .required, foundIn: "a/l", hash: nil)
    known.vcs = VCSReference(url: "u", revision: "r")
    var unknown = component(id: "x", scope: .required, foundIn: "b/l", hash: nil)
    unknown.vcs = VCSReference(url: "u", revision: other)
    for order in [[known, unknown], [unknown, known]] {
      var inventory = Inventory()
      for c in order { inventory.insert(c) }
      #expect(inventory.components[ComponentID(rawValue: "x")]?.vcs == VCSReference(url: "u", revision: expected))
    }
  }

  /// URLs that differ only in credentials name one repository, so the known revision still wins.
  @Test func credentialedURLDoesNotHideTheKnownRevision() {
    var plain = component(id: "x", scope: .required, foundIn: "a/l", hash: nil)
    plain.vcs = VCSReference(url: "https://github.com/o/r.git", revision: nil)
    var credentialed = component(id: "x", scope: .required, foundIn: "b/l", hash: nil)
    credentialed.vcs = VCSReference(url: "https://user:token@github.com/o/r.git", revision: "abc123")
    for order in [[plain, credentialed], [credentialed, plain]] {
      var inventory = Inventory()
      for c in order { inventory.insert(c) }
      #expect(inventory.components[ComponentID(rawValue: "x")]?.vcs?.revision == "abc123")
    }
  }

  @Test func explicitProjectOverridesSourceDirectory() {
    var inv = Inventory()
    let c = component(id: "x", scope: .required, foundIn: "p", hash: nil)
    inv.merge(
      CatalogResult(
        ecosystem: .xcode,
        source: RelativePath("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        roots: [], components: [c], edges: [:], completeness: .complete, project: RelativePath("."))
    )
    #expect(inv.sections[0].project == RelativePath("."))
  }

  @Test func insertAndAddEdge() {
    var inv = Inventory()
    let x = ComponentID(rawValue: "x"), y = ComponentID(rawValue: "y")
    inv.insert(component(id: "x", scope: .optional, foundIn: "a", hash: nil))
    inv.insert(component(id: "x", scope: .required, foundIn: "b", hash: nil, version: "1"))
    inv.addEdge(from: x, to: y)
    inv.addEdge(from: x, to: y)
    #expect(inv.components[x]!.scope == .required)
    #expect(inv.components[x]!.foundIn.count == 2 && inv.components[x]!.version == "1")
    #expect(inv.edges[x] == [y])
    #expect(inv.sections.isEmpty)
  }
}

@Test func catalogResultKeepsPackageDirectoriesWithDiagnostics() {
  let id = ComponentID(rawValue: "pkg:npm/a@1")
  let directories: [ComponentID: [PackageLocation]] = [id: [.scan(RelativePath("web/node_modules/a"))]]
  let r = CatalogResult(
    ecosystem: .npm, source: RelativePath("web/package-lock.json"), roots: [id],
    components: [Component(id: id, name: "a")], edges: [:], completeness: .complete,
    packageDirectories: directories)
  let note = Diagnostic(severity: .note, source: RelativePath("web/package-lock.json"), message: "n")
  #expect(r.adding(diagnostics: [note]).packageDirectories == directories)
  #expect(r.prepending(diagnostics: [note]).packageDirectories == directories)
  #expect(r.replacing(components: []).packageDirectories == directories)
  #expect(r.replacing(components: []).components.isEmpty)
  #expect(r.replacing(packageDirectories: [:]).packageDirectories.isEmpty)
  #expect(r.replacing(packageDirectories: [:]).components.map(\.id) == [id])
}
