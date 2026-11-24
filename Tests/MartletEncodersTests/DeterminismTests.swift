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
    #expect(contentDigest(a, format: "cyclonedx@1.6") == contentDigest(b, format: "cyclonedx@1.6"))
  }

  @Test func digestChangesWithFormatAndContent() {
    let a = document(order: ["a", "b"], edgeOrder: [("a", "b")])
    let b = document(order: ["a", "b"], edgeOrder: [])
    #expect(contentDigest(a, format: "cyclonedx@1.6") != contentDigest(a, format: "spdx@2.3"))
    #expect(contentDigest(a, format: "spdx@2.3") != contentDigest(b, format: "spdx@2.3"))
  }

  @Test func encodeJSONIsSortedPrettyAndTerminated() throws {
    struct Sample: Encodable { let b: String; let a: Date }
    let data = try encodeJSON(Sample(b: "x/y", a: Date(timeIntervalSince1970: 1_700_000_000)))
    let text = String(decoding: data, as: UTF8.self)
    #expect(text == "{\n  \"a\" : \"2023-11-14T22:13:20Z\",\n  \"b\" : \"x/y\"\n}\n")
  }
}
