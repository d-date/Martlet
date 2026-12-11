import Foundation

/// A JSON value. Decoded with JSONDecoder so booleans and numbers stay distinct on every platform.
enum JSON: Decodable, Equatable {
  case null, bool(Bool), number(Double), string(String), array([JSON]), object([String: JSON])

  init(from decoder: Decoder) throws {
    let c = try decoder.singleValueContainer()
    if c.decodeNil() { self = .null }
    else if let b = try? c.decode(Bool.self) { self = .bool(b) }
    else if let n = try? c.decode(Double.self) { self = .number(n) }
    else if let s = try? c.decode(String.self) { self = .string(s) }
    else if let a = try? c.decode([JSON].self) { self = .array(a) }
    else { self = .object(try c.decode([String: JSON].self)) }
  }

  static func parse(_ data: Data) throws -> JSON { try JSONDecoder().decode(JSON.self, from: data) }

  subscript(key: String) -> JSON? { if case .object(let o) = self { o[key] } else { nil } }
}

/// Validates instances against the schemas in one directory, resolving `$ref`s between its files.
///
/// Covers the keywords the CycloneDX 1.5–1.7, SPDX 2.3 and SPDX 3.0.1 schemas use, in draft-07 or
/// 2020-12 semantics according to each file's `$schema`. `format` is an annotation in both drafts and is
/// not checked; CI runs cyclonedx-cli for that.
final class JSONSchemaValidator {
  /// Keywords this validator checks, and annotations it may ignore. Loading a schema that uses any other
  /// keyword anywhere throws, so a schema update that starts using one fails the tests instead of passing
  /// unchecked.
  private static let keywords: Set<String> = [
    "$ref", "type", "enum", "const", "minLength", "maxLength", "pattern", "minimum", "maximum",
    "minItems", "maxItems", "uniqueItems", "items", "additionalItems", "required", "properties",
    "additionalProperties", "unevaluatedProperties", "minProperties", "maxProperties",
    "allOf", "anyOf", "oneOf", "not", "if", "then", "else",
    "$schema", "$id", "$comment", "$defs", "definitions", "title", "description", "default", "examples",
    "format", "deprecated", "meta:enum",
  ]

  private var files: [String: JSON] = [:]
  private var regexes: [String: NSRegularExpression] = [:]

  struct UnsupportedKeywords: Error, Equatable { let locations: [String] }

  init(directory: URL) throws {
    for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) where name.hasSuffix(".json") {
      files[name] = try JSON.parse(Data(contentsOf: directory.appendingPathComponent(name)))
    }
    let locations = files.keys.sorted().flatMap { Self.unsupported(in: files[$0]!, at: $0 + "#") }
    if !locations.isEmpty { throw UnsupportedKeywords(locations: locations) }
  }

  /// JSON pointers of the keywords outside `keywords`, in `schema` and every subschema it contains.
  private static func unsupported(in schema: JSON, at pointer: String) -> [String] {
    guard case .object(let s) = schema else { return [] }
    var found = s.keys.filter { !keywords.contains($0) }.sorted().map { "\(pointer)/\($0)" }
    for (key, value) in s {
      switch (key, value) {
      case ("properties", .object(let o)), ("definitions", .object(let o)), ("$defs", .object(let o)):
        for (name, sub) in o { found += unsupported(in: sub, at: "\(pointer)/\(key)/\(name)") }
      case ("allOf", .array(let a)), ("anyOf", .array(let a)), ("oneOf", .array(let a)), ("items", .array(let a)):
        for (i, sub) in a.enumerated() { found += unsupported(in: sub, at: "\(pointer)/\(key)/\(i)") }
      case ("items", _), ("additionalItems", _), ("additionalProperties", _), ("unevaluatedProperties", _),
        ("not", _), ("if", _), ("then", _), ("else", _):
        found += unsupported(in: value, at: "\(pointer)/\(key)")
      default: break
      }
    }
    return found
  }

  /// Returns one message per violation, each prefixed with the instance's JSON pointer.
  func validate(_ instance: JSON, against file: String) -> [String] {
    guard let root = files[file] else { return ["no schema \(file)"] }
    var errors: [String] = []
    _ = evaluate(instance, root, file: file, path: "", errors: &errors)
    return errors
  }

  private func isDraft07(_ file: String) -> Bool {
    if case .string(let s) = files[file]?["$schema"] { return s.contains("draft-07") }
    return false
  }

  /// Validates `instance` and returns the object property names this schema evaluated, for
  /// `unevaluatedProperties`. Errors are appended to `errors`.
  private func evaluate(_ instance: JSON, _ schema: JSON, file: String, path: String, errors: inout [String]) -> Set<String> {
    if case .bool(let ok) = schema {
      if !ok { errors.append("\(path): not allowed") }
      return []
    }
    guard case .object(let s) = schema else { return [] }
    var evaluated: Set<String> = []
    func fail(_ message: String) { errors.append("\(path): \(message)") }

    if case .string(let ref) = s["$ref"] {
      let (target, targetFile) = resolve(ref, from: file)
      if let target {
        evaluated.formUnion(evaluate(instance, target, file: targetFile, path: path, errors: &errors))
      } else {
        fail("unresolved $ref \(ref)")
      }
      // In draft-07 a $ref replaces its siblings.
      if isDraft07(file) { return evaluated }
    }

    if let type = s["type"] {
      let types: [String] = switch type {
      case .string(let t): [t]
      case .array(let a): a.compactMap { if case .string(let t) = $0 { t } else { nil } }
      default: []
      }
      if !types.contains(where: { Self.hasType(instance, $0) }) { fail("expected type \(types.joined(separator: "|"))") }
    }
    if case .array(let values) = s["enum"], !values.contains(where: { $0 == instance }) { fail("not in enum") }
    if let value = s["const"], value != instance { fail("not the const value") }

    if case .string(let str) = instance {
      let length = str.unicodeScalars.count
      if case .number(let n) = s["minLength"], Double(length) < n { fail("shorter than \(Int(n))") }
      if case .number(let n) = s["maxLength"], Double(length) > n { fail("longer than \(Int(n))") }
      if case .string(let p) = s["pattern"], !matches(p, str) { fail("does not match \(p)") }
    }
    if case .number(let x) = instance {
      if case .number(let n) = s["minimum"], x < n { fail("less than \(n)") }
      if case .number(let n) = s["maximum"], x > n { fail("greater than \(n)") }
    }

    if case .array(let items) = instance {
      if case .number(let n) = s["minItems"], Double(items.count) < n { fail("fewer than \(Int(n)) items") }
      if case .number(let n) = s["maxItems"], Double(items.count) > n { fail("more than \(Int(n)) items") }
      if case .bool(true) = s["uniqueItems"] {
        for i in items.indices where items[..<i].contains(where: { $0 == items[i] }) { fail("item \(i) is not unique") }
      }
      switch s["items"] {
      case .array(let tuple)?:
        for (i, item) in items.enumerated() {
          let sub = i < tuple.count ? tuple[i] : s["additionalItems"]
          if let sub { _ = evaluate(item, sub, file: file, path: "\(path)/\(i)", errors: &errors) }
        }
      case let sub?:
        for (i, item) in items.enumerated() { _ = evaluate(item, sub, file: file, path: "\(path)/\(i)", errors: &errors) }
      case nil: break
      }
    }

    if case .object(let object) = instance {
      if case .number(let n) = s["minProperties"], Double(object.count) < n { fail("fewer than \(Int(n)) properties") }
      if case .number(let n) = s["maxProperties"], Double(object.count) > n { fail("more than \(Int(n)) properties") }
      if case .array(let required) = s["required"] {
        for case .string(let key) in required where object[key] == nil { fail("missing \(key)") }
      }
      var declared: Set<String> = []
      if case .object(let properties) = s["properties"] {
        for (key, sub) in properties {
          declared.insert(key)
          if let value = object[key] { _ = evaluate(value, sub, file: file, path: "\(path)/\(key)", errors: &errors) }
        }
      }
      evaluated.formUnion(declared.intersection(object.keys))
      if let extra = s["additionalProperties"] {
        for (key, value) in object where !declared.contains(key) {
          _ = evaluate(value, extra, file: file, path: "\(path)/\(key)", errors: &errors)
          evaluated.insert(key)
        }
      }
    }

    // Applicators. A passing subschema's evaluated properties count; a failing one's do not.
    func passes(_ sub: JSON) -> (Bool, Set<String>) {
      var subErrors: [String] = []
      let props = evaluate(instance, sub, file: file, path: path, errors: &subErrors)
      return (subErrors.isEmpty, props)
    }
    if case .array(let subs) = s["allOf"] {
      for sub in subs { evaluated.formUnion(evaluate(instance, sub, file: file, path: path, errors: &errors)) }
    }
    if case .array(let subs) = s["anyOf"] {
      let results = subs.map(passes)
      if !results.contains(where: \.0) { fail("matches none of anyOf") }
      for (ok, props) in results where ok { evaluated.formUnion(props) }
    }
    if case .array(let subs) = s["oneOf"] {
      let results = subs.map(passes)
      let count = results.filter(\.0).count
      if count != 1 { fail("matches \(count) of oneOf") }
      for (ok, props) in results where ok { evaluated.formUnion(props) }
    }
    if let sub = s["not"], passes(sub).0 { fail("matches not") }
    if let condition = s["if"] {
      let (ok, props) = passes(condition)
      if ok { evaluated.formUnion(props) }
      if let branch = ok ? s["then"] : s["else"] {
        evaluated.formUnion(evaluate(instance, branch, file: file, path: path, errors: &errors))
      }
    }

    if let rest = s["unevaluatedProperties"], case .object(let object) = instance {
      for (key, value) in object where !evaluated.contains(key) {
        _ = evaluate(value, rest, file: file, path: "\(path)/\(key)", errors: &errors)
        evaluated.insert(key)
      }
    }
    return evaluated
  }

  /// Resolves `other.json#/a/b` or `#/a/b` against `file`.
  private func resolve(_ ref: String, from file: String) -> (JSON?, String) {
    let parts = ref.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
    let targetFile = parts[0].isEmpty ? file : String(parts[0])
    guard var node = files[targetFile] else { return (nil, targetFile) }
    let pointer = parts.count > 1 ? String(parts[1]) : ""
    for token in pointer.split(separator: "/") {
      let key = (token.removingPercentEncoding ?? String(token))
        .replacingOccurrences(of: "~1", with: "/").replacingOccurrences(of: "~0", with: "~")
      switch node {
      case .object(let o): guard let next = o[key] else { return (nil, targetFile) }; node = next
      case .array(let a): guard let i = Int(key), a.indices.contains(i) else { return (nil, targetFile) }; node = a[i]
      default: return (nil, targetFile)
      }
    }
    return (node, targetFile)
  }

  private func matches(_ pattern: String, _ string: String) -> Bool {
    let regex: NSRegularExpression
    if let cached = regexes[pattern] { regex = cached }
    else {
      guard let compiled = try? NSRegularExpression(pattern: pattern) else { return false }
      regexes[pattern] = compiled
      regex = compiled
    }
    return regex.firstMatch(in: string, range: NSRange(string.startIndex..., in: string)) != nil
  }

  private static func hasType(_ v: JSON, _ type: String) -> Bool {
    switch (type, v) {
    case ("null", .null), ("boolean", .bool), ("number", .number), ("string", .string), ("array", .array), ("object", .object): true
    case ("integer", .number(let n)): n.rounded() == n
    default: false
    }
  }
}
