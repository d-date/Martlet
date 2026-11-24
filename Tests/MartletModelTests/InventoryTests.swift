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
    #expect(inv.sections[0].project == RelativePath("web"))
  }

  @Test func mergeKeepsExistingVersionAndFillsNil() {
    var inv = Inventory()
    inv.merge(result(component(id: "x", scope: .required, foundIn: "a", hash: nil), source: "a"))
    inv.merge(result(component(id: "x", scope: .required, foundIn: "b", hash: nil, version: "2"), source: "b"))
    #expect(inv.components[ComponentID(rawValue: "x")]!.version == "2")
    inv.merge(result(component(id: "x", scope: .required, foundIn: "c", hash: nil, version: "3"), source: "c"))
    #expect(inv.components[ComponentID(rawValue: "x")]!.version == "2")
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
}
