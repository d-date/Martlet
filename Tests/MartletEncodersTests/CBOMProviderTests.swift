import Foundation
import MartletCrypto
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

private let root = Component(
  id: .local(RelativePath(".")), name: "App", version: "1.0.0", kind: .application)

private func encoded(_ doc: SBOMDocument) throws -> [String: Any] {
  let data = try CBOMEncoder().encode(doc, meta)
  return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func makeDocWithVersions(_ versions: [String]) -> SBOMDocument {
  var inventory = Inventory()
  inventory.insert(root)
  for v in versions {
    let purl = PackageURL(type: .swift, namespace: "github.com/apple", name: "swift-crypto", version: v)
    inventory.insert(Component(id: .purl(purl), purl: purl, name: "swift-crypto", version: v))
  }
  let asset = Algorithms.aes(bits: 256, mode: .gcm).asset(
    [.encrypt], at: CryptoOccurrence(path: RelativePath("Sources/App/main.swift"), line: 1),
    provider: Providers.swiftCrypto)
  var crypto = CryptoInventory()
  crypto.insert(asset)
  return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: crypto)
}

// Finding 9: when two SBOM components pin the same unversioned purl (e.g., swift-crypto@3.0.0
// and swift-crypto@3.1.0), both must appear as library components — not just whichever one
// dictionary iteration happens to visit first.
@Suite struct CBOMProviderTests {
  @Test func bothVersionsPresentAsSeparateComponents() throws {
    let json = try encoded(makeDocWithVersions(["3.0.0", "3.1.0"]))
    let components = json["components"] as? [[String: Any]] ?? []
    let ref30 = "pkg:swift/github.com/apple/swift-crypto@3.0.0"
    let ref31 = "pkg:swift/github.com/apple/swift-crypto@3.1.0"
    #expect(components.contains { $0["bom-ref"] as? String == ref30 })
    #expect(components.contains { $0["bom-ref"] as? String == ref31 })
  }

  @Test func bothVersionsGetProvidesDependency() throws {
    let json = try encoded(makeDocWithVersions(["3.0.0", "3.1.0"]))
    let deps = json["dependencies"] as? [[String: Any]] ?? []
    let ref30 = "pkg:swift/github.com/apple/swift-crypto@3.0.0"
    let ref31 = "pkg:swift/github.com/apple/swift-crypto@3.1.0"
    let dep30 = try #require(deps.first { $0["ref"] as? String == ref30 })
    let dep31 = try #require(deps.first { $0["ref"] as? String == ref31 })
    let provides30 = try #require(dep30["provides"] as? [String])
    let provides31 = try #require(dep31["provides"] as? [String])
    #expect(provides30.contains("crypto:algorithm:AES-256-GCM"))
    #expect(provides31.contains("crypto:algorithm:AES-256-GCM"))
  }

  // Encode the same inventory with component insertion in opposite order: bytes must be identical.
  // This catches dictionary hash-seed nondeterminism across processes.
  @Test func twoVersionsDeterministicRegardlessOfInsertionOrder() throws {
    let d1 = try CBOMEncoder().encode(makeDocWithVersions(["3.0.0", "3.1.0"]), meta)
    let d2 = try CBOMEncoder().encode(makeDocWithVersions(["3.1.0", "3.0.0"]), meta)
    #expect(d1 == d2)
  }
}

// A purl carrying a qualifier or subpath still matches its provider; the emitted component keeps the original purl.
@Suite struct CBOMProviderPurlTests {
  @Test func qualifiersAndSubpathDoNotBreakMatching() throws {
    let purl = PackageURL(
      type: .swift, namespace: "github.com/apple", name: "swift-crypto", version: "3.0.0",
      qualifiers: ["arch": "arm64"], subpath: "Sources")
    var inventory = Inventory()
    inventory.insert(root)
    inventory.insert(Component(id: .purl(purl), purl: purl, name: "swift-crypto", version: "3.0.0"))
    let asset = Algorithms.aes(bits: 256, mode: .gcm).asset(
      [.encrypt], at: CryptoOccurrence(path: RelativePath("main.swift"), line: 1),
      provider: Providers.swiftCrypto)
    var crypto = CryptoInventory()
    crypto.insert(asset)
    let doc = SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: crypto)
    let json = try encoded(doc)
    let comps = try #require(json["components"] as? [[String: Any]])
    let lib = try #require(comps.first { ($0["type"] as? String) == "library" })
    #expect(lib["version"] as? String == "3.0.0")
    #expect(lib["purl"] as? String == purl.description)
    #expect(comps.filter { ($0["type"] as? String) == "library" }.count == 1)
  }
}
