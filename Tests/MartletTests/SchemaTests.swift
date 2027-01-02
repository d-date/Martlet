import Foundation
import Martlet
import MartletEncoders
import MartletModel
import Testing

private let schemas = fixturesDirectory.appendingPathComponent("schemas", isDirectory: true)
private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

/// Each format Martlet writes, encoded from the fixture its golden test uses. The encoder output is
/// validated, not the golden file, so a golden being rewritten in parallel cannot affect the result.
enum Output: String, CaseIterable, Sendable {
  case cdx15, cdx16, cdx17, cbom, spdx23, spdx3, licensedCDX, licensedSPDX3, github

  var schema: (directory: String?, file: String) {
    switch self {
    case .cdx15: ("cyclonedx-1.5", "bom-1.5.schema.json")
    case .cdx16, .cbom, .licensedCDX: ("cyclonedx-1.6", "bom-1.6.schema.json")
    case .cdx17: ("cyclonedx-1.7", "bom-1.7.schema.json")
    case .spdx23: ("spdx-2.3", "spdx-2.3.schema.json")
    case .spdx3, .licensedSPDX3: ("spdx-3.0.1", "spdx-json-schema.json")
    case .github: (nil, "github-dependency-snapshot.schema.json")
    }
  }

  func json() async throws -> JSON {
    let licensed = [.licensedCDX, .licensedSPDX3].contains(self) ? try licensedFixture() : nil
    defer { licensed.map { try? FileManager.default.removeItem(at: $0.deletingLastPathComponent()) } }
    let options: ScanOptions = switch self {
    case .licensedCDX, .licensedSPDX3:
      ScanOptions(root: licensed!, useSwift: false, includeDev: true, nugetPackages: nugetPackagesFixture)
    case .cbom:
      ScanOptions(root: fixturesDirectory.appendingPathComponent("repos/crypto", isDirectory: true), useSwift: false, detectCrypto: true)
    default: ScanOptions(root: fixturesDirectory.appendingPathComponent("repos/mono", isDirectory: true), useSwift: false)
    }
    let doc = try await Scanner(options: options, runner: NoToolsRunner()).scan()
    let data = switch self {
    case .cdx15: try CycloneDXEncoder(version: .v1_5).encode(doc, meta)
    case .cdx16, .licensedCDX: try CycloneDXEncoder().encode(doc, meta)
    case .cdx17: try CycloneDXEncoder(version: .v1_7).encode(doc, meta)
    case .cbom: try CBOMEncoder().encode(doc, meta)
    case .spdx23: try SPDX23Encoder().encode(doc, meta)
    case .spdx3, .licensedSPDX3: try SPDX3Encoder().encode(doc, meta)
    case .github: try GitHubSnapshotEncoder().encode(doc, meta)
    }
    let json = try JSON.parse(data)
    // sha, ref and job are added by the submitting workflow.
    return self == .github ? mutated(json) {
      $0["sha"] = .string(String(repeating: "0", count: 40))
      $0["ref"] = .string("refs/heads/main")
      $0["job"] = .object(["id": .string("0"), "correlator": .string("martlet")])
    } : json
  }

  func validate(_ instance: JSON) throws -> [String] {
    let (directory, file) = schema
    let dir = directory.map { schemas.appendingPathComponent($0, isDirectory: true) } ?? schemas
    return try JSONSchemaValidator(directory: dir).validate(instance, against: file)
  }
}

@Test(arguments: Output.allCases)
func outputConformsToItsSchema(_ output: Output) async throws {
  let errors = try output.validate(await output.json())
  #expect(errors.isEmpty, "\(errors.prefix(20).joined(separator: "\n"))")
}

// The validator must reject what the schemas forbid, or the conformance tests above prove nothing.

func mutated(_ json: JSON, _ change: (inout [String: JSON]) -> Void) -> JSON {
  guard case .object(var o) = json else { return json }
  change(&o)
  return .object(o)
}

@Test func cycloneDXViolationsAreReported() async throws {
  let bom = try await Output.cdx16.json()
  func rejects(_ change: (inout [String: JSON]) -> Void) throws -> Bool { try !Output.cdx16.validate(mutated(bom, change)).isEmpty }
  #expect(try rejects { $0["bomFormat"] = .string("SPDX") })
  #expect(try rejects { $0["unknownField"] = .bool(true) })
  #expect(try rejects { $0["specVersion"] = nil })
  #expect(try rejects { $0["serialNumber"] = .string("not-a-urn") })
  #expect(try rejects { o in
    if case .array(var components) = o["components"], case .object(var first) = components[0] {
      first["type"] = .string("gadget")
      components[0] = .object(first)
      o["components"] = .array(components)
    }
  })
}

@Test func spdx23ViolationsAreReported() async throws {
  let doc = try await Output.spdx23.json()
  #expect(try !Output.spdx23.validate(mutated(doc) { $0["SPDXID"] = nil }).isEmpty)
  #expect(try !Output.spdx23.validate(mutated(doc) { $0["dataLicense"] = .number(1) }).isEmpty)
}

@Test func spdx3ViolationsAreReported() async throws {
  let doc = try await Output.spdx3.json()
  func rejectsFirstElement(_ change: @escaping (inout [String: JSON]) -> Void) throws -> Bool {
    try !Output.spdx3.validate(mutated(doc) { o in
      if case .array(var graph) = o["@graph"], case .object(var first) = graph[0] {
        change(&first)
        graph[0] = .object(first)
        o["@graph"] = .array(graph)
      }
    }).isEmpty
  }
  // unevaluatedProperties: false on every element type.
  #expect(try rejectsFirstElement { $0["unknownField"] = .bool(true) })
  #expect(try rejectsFirstElement { $0["type"] = .string("NoSuchType") })
  #expect(try rejectsFirstElement { $0["created"] = .number(0) })
}

@Test func githubSnapshotViolationsAreReported() async throws {
  let snapshot = try await Output.github.json()
  // metadata allows at most eight entries.
  let nine = JSON.object(Dictionary(uniqueKeysWithValues: (0..<9).map { ("k\($0)", JSON.string("v")) }))
  #expect(try !Output.github.validate(mutated(snapshot) { $0["metadata"] = nine }).isEmpty)
  #expect(try !Output.github.validate(mutated(snapshot) { $0["sha"] = .string(String(repeating: "0", count: 65)) }).isEmpty)
}

// MARK: - Validator semantics

/// Validates `instance` against `schema`, both JSON text, in a scratch directory.
private func errors(_ schema: String, _ instance: String) throws -> [String] {
  let dir = try scratchSchema(schema)
  defer { try? FileManager.default.removeItem(at: dir) }
  return try JSONSchemaValidator(directory: dir).validate(JSON.parse(Data(instance.utf8)), against: "s.json")
}

private func scratchSchema(_ schema: String) throws -> URL {
  let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  try Data(schema.utf8).write(to: dir.appendingPathComponent("s.json"))
  return dir
}

@Test(arguments: [
  (#"{"propertyNames": {"maxLength": 1}}"#, "s.json#/propertyNames"),
  (#"{"oneOf": [{"type": "object"}, {"propertyNames": {}}]}"#, "s.json#/oneOf/1/propertyNames"),
  (#"{"not": {"contains": {}}}"#, "s.json#/not/contains"),
  (#"{"if": {"dependentRequired": {}}, "then": true}"#, "s.json#/if/dependentRequired"),
  (#"{"definitions": {"unused": {"multipleOf": 2}}}"#, "s.json#/definitions/unused/multipleOf"),
  (#"{"items": {"properties": {"a": {"exclusiveMinimum": 0}}}}"#, "s.json#/items/properties/a/exclusiveMinimum"),
  (#"{"properties": {"a": {"pattern": "^\\w+$"}}}"#, "s.json#/properties/a/pattern"),
  (#"{"pattern": "(?<=a)b"}"#, "s.json#/pattern"),
  (#"{"properties": {"default": {"pattern": "\\w"}}}"#, "s.json#/properties/default/pattern"),
  (#"{"definitions": {"examples": {"pattern": "\\w"}}}"#, "s.json#/definitions/examples/pattern"),
  (#"{"pattern": "a++"}"#, "s.json#/pattern"),
  (#"{"pattern": "a*+"}"#, "s.json#/pattern"),
  (#"{"pattern": "a{2}+"}"#, "s.json#/pattern"),
  (#"{"pattern": "a\\\\*+"}"#, "s.json#/pattern"),
  (#"{"pattern": "\\u+041"}"#, "s.json#/pattern"),
  (#"{"not": {"$ref": "missing.json"}}"#, "s.json#/not/$ref"),
  (##"{"definitions": {"a": true}, "not": {"$ref": "#/definitions//a"}}"##, "s.json#/not/$ref"),
  (##"{"definitions": {"a": true}, "not": {"$ref": "#definitions/a"}}"##, "s.json#/not/$ref"),
  (##"{"allOf": [true], "not": {"$ref": "#/allOf/+0"}}"##, "s.json#/not/$ref"),
  (##"{"allOf": [true], "not": {"$ref": "#/allOf/00"}}"##, "s.json#/not/$ref"),
  (##"{"definitions": {"a": true}, "not": {"$ref": "#/definitions/%zz"}}"##, "s.json#/not/$ref"),
  (##"{"if": {"$ref": "#/definitions/missing"}, "then": true}"##, "s.json#/if/$ref"),
  (#"{"oneOf": [true, {"$ref": "s.json#/nowhere"}]}"#, "s.json#/oneOf/1/$ref"),
])
func unsupportedSchemaSyntaxAnywhereIsReported(_ schema: String, _ location: String) throws {
  let dir = try scratchSchema(schema)
  defer { try? FileManager.default.removeItem(at: dir) }
  #expect(throws: JSONSchemaValidator.UnsupportedKeywords(locations: [location])) {
    try JSONSchemaValidator(directory: dir)
  }
}

/// ECMA-262 pattern semantics, where ICU differs.
@Test(arguments: [
  (#"^abc$"#, #""abc\n""#, false),
  (#"^\\d$"#, #""٣""#, false),
  (#"^\\d$"#, #""7""#, true),
  (#"^.$"#, #""\u0085""#, true),
  (#"^.$"#, #""\u2028""#, false),
  (#"^\\s$"#, #""\ufeff""#, true),
  (#"^[a[]$"#, #""[""#, true),
  (#"^[a&&b]$"#, #""&""#, true),
  (#"^.\u0301$"#, #""\u0085\u0301""#, true),
])
func patternsFollowECMA262(_ pattern: String, _ instance: String, _ matches: Bool) throws {
  let found = try errors(#"{"pattern": "\#(pattern)"}"#, instance)
  #expect(found.isEmpty == matches, "\(found)")
}

/// Keys and strings are compared by code point: "é" (U+00E9) and "e" + U+0301 differ.
@Test func canonicallyEquivalentKeysAndStringsAreDistinct() throws {
  let composed = #""\u00e9""#, decomposed = #""e\u0301""#
  let declaresComposed = #"{"properties": {\#(composed): true}, "additionalProperties": false}"#
  #expect(try errors(declaresComposed, #"{\#(composed): 1}"#).isEmpty)
  #expect(try !errors(declaresComposed, #"{\#(decomposed): 1}"#).isEmpty)
  #expect(try !errors(#"{"maxProperties": 1}"#, #"{\#(composed): 1, \#(decomposed): 2}"#).isEmpty)
  #expect(try !errors(#"{"enum": [\#(composed)]}"#, decomposed).isEmpty)
  #expect(try !errors(#"{"required": [\#(composed)]}"#, #"{\#(decomposed): 1}"#).isEmpty)
  // One validator, two patterns that differ only in normalization: each keeps its own regex.
  let twoPatterns = #"{"properties": {"a": {"pattern": "^\#(composed.dropFirst().dropLast())$"}, "b": {"pattern": "^\#(decomposed.dropFirst().dropLast())$"}}}"#
  #expect(try errors(twoPatterns, #"{"a": \#(composed), "b": \#(decomposed)}"#).isEmpty)
  #expect(try errors(twoPatterns, #"{"a": \#(decomposed), "b": \#(composed)}"#).count == 2)
}

@Test(arguments: ["+1", "01", "1.", ".5", "1e", "1e+", "-", "--1", "0x10", "1.5e3.2", "1e400", "9007199254740993", "-9007199254740992", "1.00000000000000001", "1e-400",
  #""\u+041""#, #""\u-000""#, #""\u00e""#,
])
func malformedJSONIsRejected(_ text: String) {
  #expect(throws: JSONParser.Failure.self) { try JSON.parse(Data(text.utf8)) }
}

@Test(arguments: [("0", 0.0), ("-0", 0.0), ("0.000e5", 0), ("10", 10), ("1.25", 1.25), ("-1E+2", -100), ("2e-1", 0.2), ("100000000000000000000", 1e20)])
func numbersAreRead(_ text: String, _ value: Double) throws {
  #expect(try JSON.parse(Data(text.utf8)) == .number(value))
}

@Test func escapedQuantifierCharactersAreLiterals() throws {
  #expect(try errors(#"{"pattern": "^a\\*+$"}"#, #""a**""#).isEmpty)
}

@Test func emptyPointerTokensAreTheEmptyKey() throws {
  #expect(try errors(##"{"definitions": {"": false}, "not": {"$ref": "#/definitions/"}}"##, "1").isEmpty)
}

@Test func percentEncodedSlashesSeparatePointerTokens() throws {
  let schema = ##"{"definitions": {"a": {"not": false}, "a/not": true}, "not": {"$ref": "#/definitions/a%2Fnot"}}"##
  #expect(try errors(schema, "1").isEmpty)
  #expect(try !errors(##"{"definitions": {"a/not": false}, "allOf": [{"$ref": "#/definitions/a~1not"}]}"##, "1").isEmpty)
}
