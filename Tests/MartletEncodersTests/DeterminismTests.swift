import Foundation
import Testing

@testable import MartletEncoders
@testable import MartletModel

private func component(_ id: String, version: String? = nil, hashes: Set<Hash> = []) -> Component {
  Component(id: ComponentID(rawValue: id), name: id, version: version, hashes: hashes)
}

private func document(order: [String], edgeOrder: [(String, String)]) -> SBOMDocument {
  var inventory = Inventory()
  for id in order { inventory.insert(component(id, version: "1.0")) }
  for (from, to) in edgeOrder {
    inventory.addEdge(from: ComponentID(rawValue: from), to: ComponentID(rawValue: to))
  }
  return SBOMDocument(root: component("root"), inventory: inventory, diagnostics: [])
}

private let epoch = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

@Suite struct DeterminismTests {
  @Test func sourceDateEpochWins() async {
    let date = await resolveTimestamp(
      .auto, environment: ["SOURCE_DATE_EPOCH": "1700000000"],
      gitCommitTime: { Date(timeIntervalSince1970: 5) })
    #expect(date == Date(timeIntervalSince1970: 1_700_000_000))
  }

  @Test func usesGitCommitTimeWithoutEpoch() async {
    let date = await resolveTimestamp(
      .auto, environment: [:], gitCommitTime: { Date(timeIntervalSince1970: 42) })
    #expect(date == Date(timeIntervalSince1970: 42))
  }

  @Test func fallsBackToEpochZero() async {
    let date = await resolveTimestamp(.auto, environment: [:], gitCommitTime: { nil })
    #expect(date == Date(timeIntervalSince1970: 0))
  }

  @Test func invalidSourceDateEpochIsIgnored() async {
    let date = await resolveTimestamp(
      .auto, environment: ["SOURCE_DATE_EPOCH": "soon"], gitCommitTime: { nil })
    #expect(date == Date(timeIntervalSince1970: 0))
  }

  @Test func nowIgnoresEnvironment() async {
    let before = Date()
    let date = await resolveTimestamp(
      .now, environment: ["SOURCE_DATE_EPOCH": "1"], gitCommitTime: { nil })
    #expect(date >= before)
  }

  @Test func uuidV5KnownVector() {
    let dns = UUID(uuidString: "6ba7b810-9dad-11d1-80b4-00c04fd430c8")!
    #expect(
      uuidV5(namespace: dns, name: "www.example.com").uuidString.lowercased()
        == "2ed6657d-e927-568b-95e1-2665a8aea6a2")
  }

  @Test func digestIgnoresInputOrder() {
    let a = document(order: ["a", "b", "c"], edgeOrder: [("a", "b"), ("a", "c")])
    let b = document(order: ["c", "a", "b"], edgeOrder: [("a", "c"), ("a", "b")])
    #expect(contentDigest(a, format: "cyclonedx@1.6", meta: epoch) == contentDigest(b, format: "cyclonedx@1.6", meta: epoch))
  }

  @Test func digestChangesWithFormatAndContent() {
    let a = document(order: ["a", "b"], edgeOrder: [("a", "b")])
    let b = document(order: ["a", "b"], edgeOrder: [])
    #expect(contentDigest(a, format: "cyclonedx@1.6", meta: epoch) != contentDigest(a, format: "spdx@2.3", meta: epoch))
    #expect(contentDigest(a, format: "spdx@2.3", meta: epoch) != contentDigest(b, format: "spdx@2.3", meta: epoch))
  }

  @Test func encodeJSONIsSortedPrettyAndTerminated() throws {
    struct Sample: Encodable { let b: String; let a: Date }
    let data = try encodeJSON(Sample(b: "x/y", a: Date(timeIntervalSince1970: 1_700_000_000)))
    let text = String(decoding: data, as: UTF8.self)
    #expect(text == "{\n  \"a\" : \"2023-11-14T22:13:20Z\",\n  \"b\" : \"x/y\"\n}\n")
  }

  @Test func digestCoversEveryEncodedField() {
    func digest(_ edit: (inout Component) -> Void) -> String {
      var c = component("a", version: "1.0")
      edit(&c)
      var inv = Inventory()
      inv.insert(c)
      return contentDigest(
        SBOMDocument(root: component("root"), inventory: inv, diagnostics: []), format: "f", meta: epoch)
    }
    let base = digest { _ in }
    #expect(digest { $0.scope = .optional } != base)
    #expect(digest { $0.license = LicenseInfo(declared: "MIT") } != base)
    #expect(digest { $0.license = LicenseInfo(concluded: "MIT") } != digest { $0.license = LicenseInfo(declared: "MIT") })
    #expect(digest { $0.vcs = VCSReference(url: "u", revision: "r") } != base)
    #expect(digest { $0.parent = ComponentID(rawValue: "p") } != base)
    #expect(digest { $0.name = "other" } != base)
    #expect(digest { $0.kind = .application } != base)
    // CycloneDX decides known leaves from foundIn.
    #expect(digest { $0.foundIn = [RelativePath("a.lock")] } != base)
    #expect(digest { $0.foundIn = [RelativePath("a.lock")] } != digest { $0.foundIn = [RelativePath("b.lock")] })
  }

  /// The digest covers the VCS URL as the encoders publish it, so it never depends on credentials.
  @Test func digestCoversThePublishedVCSURL() {
    func digest(_ url: String) -> String {
      var inv = Inventory()
      var c = component("a", version: "1.0")
      c.vcs = VCSReference(url: url, revision: "r")
      inv.insert(c)
      return contentDigest(
        SBOMDocument(root: component("root"), inventory: inv, diagnostics: []), format: "f", meta: epoch)
    }
    let published = digest("https://example.com/a.git")
    #expect(digest("https://user:secret@example.com/a.git") == published)
    #expect(digest("https://token@example.com/a.git") == published)
    // An scp-style path is home-relative unless it starts with `/`, and its characters are literal.
    #expect(digest("git@example.com:a.git") == digest("ssh://git@example.com/~/a.git"))
    #expect(digest("git@example.com:a.git") != digest("git@example.com:/a.git"))
    #expect(digest("git@example.com:/a.git") == digest("ssh://git@example.com/a.git"))
    #expect(digest("git@example.com:my%20a.git") != digest("git@example.com:my a.git"))
    #expect(digest("git@example.com:a#b.git") != digest("git@example.com:a.git"))
    #expect(digest("https://example.com/b.git") != published)
  }

  @Test func digestCoversSections() {
    func digest(_ completeness: Completeness?) -> String {
      var inv = Inventory()
      if let completeness {
        inv.merge(
          CatalogResult(
            ecosystem: .npm, source: RelativePath("package-lock.json"), roots: [],
            components: [], edges: [:], completeness: completeness))
      }
      return contentDigest(
        SBOMDocument(root: component("root"), inventory: inv, diagnostics: []), format: "f", meta: epoch)
    }
    #expect(digest(nil) != digest(.complete))
    #expect(digest(.incomplete(reason: "a")) != digest(.incomplete(reason: "b")))
    #expect(digest(.complete) != digest(.unknown))
  }

  @Test func digestCoversEncodedMetadata() {
    let doc = document(order: ["a"], edgeOrder: [])
    func digest(_ seconds: TimeInterval, _ version: String = "0.1.0") -> String {
      contentDigest(doc, format: "f", meta: DocumentMetadata(timestamp: Date(timeIntervalSince1970: seconds), toolVersion: version))
    }
    #expect(digest(0) != digest(1))
    #expect(digest(0) != digest(0, "0.2.0"))
    // Timestamps are encoded to the second, so documents that encode the same share an identity.
    #expect(digest(1.2) == digest(1.7))
  }

  @Test func digestSeparatorsCannotCollide() {
    func digest(_ ids: [(String, String?)]) -> String {
      var inv = Inventory()
      for (id, v) in ids { inv.insert(component(id, version: v)) }
      return contentDigest(
        SBOMDocument(root: component("root"), inventory: inv, diagnostics: []), format: "f", meta: epoch)
    }
    #expect(digest([("a|1", "2")]) != digest([("a", "1|2")]))
    #expect(digest([("a", "1\ncomponent:b")]) != digest([("a", "1"), ("b", nil)]))
    #expect(digest([("a", nil)]) != digest([("a", "")]))
    var inv1 = Inventory(), inv2 = Inventory()
    inv1.addEdge(from: ComponentID(rawValue: "a->b"), to: ComponentID(rawValue: "c"))
    inv2.addEdge(from: ComponentID(rawValue: "a"), to: ComponentID(rawValue: "b->c"))
    let d1 = SBOMDocument(root: component("r"), inventory: inv1, diagnostics: [])
    let d2 = SBOMDocument(root: component("r"), inventory: inv2, diagnostics: [])
    #expect(contentDigest(d1, format: "f", meta: epoch) != contentDigest(d2, format: "f", meta: epoch))
  }

  @Test(arguments: ["inf", "1e3", "1.5", "-1", "0x10", " 1", "1 ", "", "99999999999999999999", "+5"])
  func malformedSourceDateEpochFallsThrough(raw: String) async {
    let date = await resolveTimestamp(
      .auto, environment: ["SOURCE_DATE_EPOCH": raw], gitCommitTime: { Date(timeIntervalSince1970: 7) })
    #expect(date == Date(timeIntervalSince1970: 7))
  }

  @Test func urnUUIDIsLowercase() {
    let u = UUID(uuidString: "6BA7B810-9DAD-11D1-80B4-00C04FD430C8")!
    #expect(urnUUID(u) == "urn:uuid:6ba7b810-9dad-11d1-80b4-00c04fd430c8")
  }
}
