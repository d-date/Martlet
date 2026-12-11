import Foundation
import Testing

private let schemas = fixturesDirectory.appendingPathComponent("schemas", isDirectory: true)

private func golden(_ name: String) throws -> JSON {
  try JSON.parse(Data(contentsOf: fixturesDirectory.appendingPathComponent("golden/\(name)")))
}

private func validator(_ directory: String) throws -> JSONSchemaValidator {
  try JSONSchemaValidator(directory: schemas.appendingPathComponent(directory, isDirectory: true))
}

@Test(arguments: [
  ("mono.cdx15.json", "cyclonedx-1.5", "bom-1.5.schema.json"),
  ("mono.cdx.json", "cyclonedx-1.6", "bom-1.6.schema.json"),
  ("licensed.cdx.json", "cyclonedx-1.6", "bom-1.6.schema.json"),
  ("crypto.cbom.json", "cyclonedx-1.6", "bom-1.6.schema.json"),
  ("mono.cdx17.json", "cyclonedx-1.7", "bom-1.7.schema.json"),
  ("mono.spdx.json", "spdx-2.3", "spdx-2.3.schema.json"),
  ("mono.spdx3.json", "spdx-3.0.1", "spdx-json-schema.json"),
  ("licensed.spdx3.json", "spdx-3.0.1", "spdx-json-schema.json"),
])
func goldenConformsToItsSchema(_ file: String, _ directory: String, _ schema: String) throws {
  let errors = try validator(directory).validate(golden(file), against: schema)
  #expect(errors.isEmpty, "\(errors.prefix(20).joined(separator: "\n"))")
}

@Test func githubSnapshotGoldenConformsOnceTheWorkflowFillsItIn() throws {
  // sha, ref and job are added by the submitting workflow.
  let snapshot = mutated(try golden("mono.github.json")) {
    $0["sha"] = .string(String(repeating: "0", count: 40))
    $0["ref"] = .string("refs/heads/main")
    $0["job"] = .object(["id": .string("0"), "correlator": .string("martlet")])
  }
  let errors = try JSONSchemaValidator(directory: schemas).validate(snapshot, against: "github-dependency-snapshot.schema.json")
  #expect(errors.isEmpty, "\(errors.prefix(20).joined(separator: "\n"))")
}

@Test func githubSnapshotViolationsAreReported() throws {
  let v = try JSONSchemaValidator(directory: schemas)
  let snapshot = mutated(try golden("mono.github.json")) {
    $0["sha"] = .string(String(repeating: "0", count: 40))
    $0["ref"] = .string("refs/heads/main")
    $0["job"] = .object(["id": .string("0"), "correlator": .string("martlet")])
  }
  #expect(v.validate(snapshot, against: "github-dependency-snapshot.schema.json").isEmpty)
  // metadata allows at most eight entries.
  let nine = JSON.object(Dictionary(uniqueKeysWithValues: (0..<9).map { ("k\($0)", JSON.string("v")) }))
  #expect(!v.validate(mutated(snapshot) { $0["metadata"] = nine }, against: "github-dependency-snapshot.schema.json").isEmpty)
  #expect(!v.validate(mutated(snapshot) { $0["sha"] = .string(String(repeating: "0", count: 65)) }, against: "github-dependency-snapshot.schema.json").isEmpty)
}

@Test(arguments: [
  (#"{"propertyNames": {"maxLength": 1}}"#, "s.json#/propertyNames"),
  (#"{"oneOf": [{"type": "object"}, {"propertyNames": {}}]}"#, "s.json#/oneOf/1/propertyNames"),
  (#"{"not": {"contains": {}}}"#, "s.json#/not/contains"),
  (#"{"if": {"dependentRequired": {}}, "then": true}"#, "s.json#/if/dependentRequired"),
  (#"{"definitions": {"unused": {"multipleOf": 2}}}"#, "s.json#/definitions/unused/multipleOf"),
  (#"{"items": {"properties": {"a": {"exclusiveMinimum": 0}}}}"#, "s.json#/items/properties/a/exclusiveMinimum"),
])
func unsupportedKeywordsAnywhereInASchemaAreReported(_ schema: String, _ location: String) throws {
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: dir) }
  try Data(schema.utf8).write(to: dir.appendingPathComponent("s.json"))
  #expect(throws: JSONSchemaValidator.UnsupportedKeywords(locations: [location])) {
    try JSONSchemaValidator(directory: dir)
  }
}

// The validator must reject what the schemas forbid, or the conformance tests above prove nothing.

private func mutated(_ json: JSON, _ change: (inout [String: JSON]) -> Void) -> JSON {
  guard case .object(var o) = json else { return json }
  change(&o)
  return .object(o)
}

@Test func cycloneDXViolationsAreReported() throws {
  let v = try validator("cyclonedx-1.6")
  let bom = try golden("mono.cdx.json")
  #expect(!v.validate(mutated(bom) { $0["bomFormat"] = .string("SPDX") }, against: "bom-1.6.schema.json").isEmpty)
  #expect(!v.validate(mutated(bom) { $0["unknownField"] = .bool(true) }, against: "bom-1.6.schema.json").isEmpty)
  #expect(!v.validate(mutated(bom) { $0["specVersion"] = nil }, against: "bom-1.6.schema.json").isEmpty)
  #expect(!v.validate(mutated(bom) { $0["serialNumber"] = .string("not-a-urn") }, against: "bom-1.6.schema.json").isEmpty)
  #expect(!v.validate(mutated(bom) { o in
    if case .array(var components) = o["components"], case .object(var first) = components[0] {
      first["type"] = .string("gadget")
      components[0] = .object(first)
      o["components"] = .array(components)
    }
  }, against: "bom-1.6.schema.json").isEmpty)
}

@Test func spdx23ViolationsAreReported() throws {
  let v = try validator("spdx-2.3")
  let doc = try golden("mono.spdx.json")
  #expect(!v.validate(mutated(doc) { $0["SPDXID"] = nil }, against: "spdx-2.3.schema.json").isEmpty)
  #expect(!v.validate(mutated(doc) { $0["dataLicense"] = .number(1) }, against: "spdx-2.3.schema.json").isEmpty)
}

@Test func spdx3ViolationsAreReported() throws {
  let v = try validator("spdx-3.0.1")
  let doc = try golden("mono.spdx3.json")
  func withFirstElement(_ change: @escaping (inout [String: JSON]) -> Void) -> JSON {
    mutated(doc) { o in
      if case .array(var graph) = o["@graph"], case .object(var first) = graph[0] {
        change(&first)
        graph[0] = .object(first)
        o["@graph"] = .array(graph)
      }
    }
  }
  // unevaluatedProperties: false on every element type.
  #expect(!v.validate(withFirstElement { $0["unknownField"] = .bool(true) }, against: "spdx-json-schema.json").isEmpty)
  #expect(!v.validate(withFirstElement { $0["type"] = .string("NoSuchType") }, against: "spdx-json-schema.json").isEmpty)
  #expect(!v.validate(withFirstElement { $0["created"] = .number(0) }, against: "spdx-json-schema.json").isEmpty)
}
