import Foundation

/// A JSON value, read by its own parser so it keeps what JSON distinguishes: booleans apart from numbers,
/// and strings compared code point by code point. Swift's String equality treats canonically equivalent
/// strings ("é" and "e\u{301}") as equal, which JSON and JSON Schema do not.
enum JSON: Equatable {
  /// Object keys are stored by `exactKey`, so two keys are equal only when their code points are.
  case null, bool(Bool), number(Double), string(String), array([JSON]), object([String: JSON])

  static func parse(_ data: Data) throws -> JSON {
    var parser = JSONParser(bytes: Array(data))
    let value = try parser.value()
    parser.skipWhitespace()
    guard parser.atEnd else { throw JSONParser.Failure(offset: parser.offset) }
    return value
  }

  /// `key` with every non-ASCII scalar and backslash escaped, so equal keys are equal strings.
  static func exactKey(_ key: String) -> String {
    var out = ""
    for scalar in key.unicodeScalars {
      if scalar == "\\" { out += "\\\\" }
      else if scalar.isASCII { out.unicodeScalars.append(scalar) }
      else { out += "\\u{\(String(scalar.value, radix: 16))}" }
    }
    return out
  }

  subscript(key: String) -> JSON? { if case .object(let o) = self { o[key] } else { nil } }

  static func == (a: JSON, b: JSON) -> Bool {
    switch (a, b) {
    case (.null, .null): true
    case (.bool(let x), .bool(let y)): x == y
    case (.number(let x), .number(let y)): x == y
    case (.string(let x), .string(let y)): x.unicodeScalars.elementsEqual(y.unicodeScalars)
    case (.array(let x), .array(let y)): x.count == y.count && zip(x, y).allSatisfy { $0 == $1 }
    case (.object(let x), .object(let y)): x.count == y.count && x.allSatisfy { k, v in y[k].map { $0 == v } ?? false }
    default: false
    }
  }
}

struct JSONParser {
  struct Failure: Error { let offset: Int }
  let bytes: [UInt8]
  private(set) var offset = 0
  var atEnd: Bool { offset == bytes.count }

  init(bytes: [UInt8]) { self.bytes = bytes }

  mutating func skipWhitespace() {
    while offset < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[offset]) { offset += 1 }
  }

  private mutating func expect(_ literal: String) throws {
    for byte in literal.utf8 {
      guard offset < bytes.count, bytes[offset] == byte else { throw Failure(offset: offset) }
      offset += 1
    }
  }

  mutating func value() throws -> JSON {
    skipWhitespace()
    guard offset < bytes.count else { throw Failure(offset: offset) }
    switch bytes[offset] {
    case UInt8(ascii: "{"):
      offset += 1
      var object: [String: JSON] = [:]
      skipWhitespace()
      if offset < bytes.count, bytes[offset] == UInt8(ascii: "}") { offset += 1; return .object(object) }
      while true {
        skipWhitespace()
        let key = try string()
        skipWhitespace()
        try expect(":")
        object[JSON.exactKey(key)] = try value()
        skipWhitespace()
        if offset < bytes.count, bytes[offset] == UInt8(ascii: ",") { offset += 1; continue }
        try expect("}")
        return .object(object)
      }
    case UInt8(ascii: "["):
      offset += 1
      var array: [JSON] = []
      skipWhitespace()
      if offset < bytes.count, bytes[offset] == UInt8(ascii: "]") { offset += 1; return .array(array) }
      while true {
        array.append(try value())
        skipWhitespace()
        if offset < bytes.count, bytes[offset] == UInt8(ascii: ",") { offset += 1; continue }
        try expect("]")
        return .array(array)
      }
    case UInt8(ascii: "\""): return .string(try string())
    case UInt8(ascii: "t"): try expect("true"); return .bool(true)
    case UInt8(ascii: "f"): try expect("false"); return .bool(false)
    case UInt8(ascii: "n"): try expect("null"); return .null
    default:
      let start = offset
      try number()
      let text = String(decoding: bytes[start..<offset], as: UTF8.self)
      // Up to 15 significant digits (DBL_DIG) in the normal range, distinct decimals stay distinct and ordered as Doubles.
      let mantissa = text.prefix { $0 != "e" && $0 != "E" }.filter(\.isNumber).drop { $0 == "0" }
      let significant = mantissa.reversed().drop { $0 == "0" }.count
      guard let n = Double(text), significant <= 15, n.isFinite, n == 0 ? significant == 0 : n.isNormal else {
        throw Failure(offset: start)
      }
      return .number(n)
    }
  }

  /// Consumes a number in RFC 8259 grammar: `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`.
  private mutating func number() throws {
    func digits() -> Int {
      let start = offset
      while offset < bytes.count, (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(bytes[offset]) { offset += 1 }
      return offset - start
    }
    func next(_ c: Character) -> Bool {
      guard offset < bytes.count, bytes[offset] == c.asciiValue else { return false }
      offset += 1
      return true
    }
    _ = next("-")
    if next("0") {} else if digits() == 0 { throw Failure(offset: offset) }
    if next("."), digits() == 0 { throw Failure(offset: offset) }
    if next("e") || next("E") {
      _ = next("+") || next("-")
      if digits() == 0 { throw Failure(offset: offset) }
    }
  }

  private mutating func string() throws -> String {
    try expect("\"")
    var result = String.UnicodeScalarView()
    while true {
      let runStart = offset
      while offset < bytes.count, bytes[offset] != UInt8(ascii: "\""), bytes[offset] != UInt8(ascii: "\\") {
        guard bytes[offset] >= 0x20 else { throw Failure(offset: offset) }
        offset += 1
      }
      guard let run = String(bytes: bytes[runStart..<offset], encoding: .utf8) else { throw Failure(offset: runStart) }
      result.append(contentsOf: run.unicodeScalars)
      guard offset < bytes.count else { throw Failure(offset: offset) }
      if bytes[offset] == UInt8(ascii: "\"") { offset += 1; return String(result) }
      offset += 1
      guard offset < bytes.count else { throw Failure(offset: offset) }
      let escape = bytes[offset]
      offset += 1
      switch escape {
      case UInt8(ascii: "\""): result.append("\"")
      case UInt8(ascii: "\\"): result.append("\\")
      case UInt8(ascii: "/"): result.append("/")
      case UInt8(ascii: "b"): result.append("\u{8}")
      case UInt8(ascii: "f"): result.append("\u{C}")
      case UInt8(ascii: "n"): result.append("\n")
      case UInt8(ascii: "r"): result.append("\r")
      case UInt8(ascii: "t"): result.append("\t")
      case UInt8(ascii: "u"):
        var unit = try hex4()
        if (0xD800..<0xDC00).contains(unit) {
          try expect("\\u")
          let low = try hex4()
          guard (0xDC00..<0xE000).contains(low) else { throw Failure(offset: offset) }
          unit = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
        }
        guard let scalar = Unicode.Scalar(unit) else { throw Failure(offset: offset) }
        result.append(scalar)
      default: throw Failure(offset: offset - 1)
      }
    }
  }

  private mutating func hex4() throws -> UInt32 {
    let hex = String(decoding: bytes[offset..<min(offset + 4, bytes.count)], as: UTF8.self)
    guard hex.count == 4, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }), let v = UInt32(hex, radix: 16)
    else { throw Failure(offset: offset) }
    offset += 4
    return v
  }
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
    let locations = files.keys.sorted().flatMap { schemaErrors(in: files[$0]!, file: $0, at: $0 + "#") }
    if !locations.isEmpty { throw UnsupportedKeywords(locations: locations) }
  }

  /// JSON pointers, in `schema` and every subschema it contains, of keywords outside `keywords`,
  /// `pattern`s that `icuPattern` cannot translate, and `$ref`s that do not resolve. These are checked
  /// at load because inside `not`, `if` or a failing `oneOf` branch their errors would be discarded.
  private func schemaErrors(in schema: JSON, file: String, at pointer: String) -> [String] {
    guard case .object(let s) = schema else { return [] }
    var found = s.keys.filter { !Self.keywords.contains($0) }.sorted().map { "\(pointer)/\($0)" }
    if case .string(let p) = s["pattern"], Self.icuPattern(p).flatMap({ try? NSRegularExpression(pattern: $0) }) == nil {
      found.append("\(pointer)/pattern")
    }
    if let ref = s["$ref"] {
      guard case .string(let r) = ref, resolve(r, from: file).0 != nil else { return found + ["\(pointer)/$ref"] }
    }
    for (key, value) in s {
      switch (key, value) {
      case ("properties", .object(let o)), ("definitions", .object(let o)), ("$defs", .object(let o)):
        for (name, sub) in o { found += schemaErrors(in: sub, file: file, at: "\(pointer)/\(key)/\(name)") }
      case ("allOf", .array(let a)), ("anyOf", .array(let a)), ("oneOf", .array(let a)), ("items", .array(let a)):
        for (i, sub) in a.enumerated() { found += schemaErrors(in: sub, file: file, at: "\(pointer)/\(key)/\(i)") }
      case ("items", _), ("additionalItems", _), ("additionalProperties", _), ("unevaluatedProperties", _),
        ("not", _), ("if", _), ("then", _), ("else", _):
        found += schemaErrors(in: value, file: file, at: "\(pointer)/\(key)")
      default: break
      }
    }
    return found
  }

  /// ECMA-262 whitespace and line terminators, which `\s` matches in a JSON Schema pattern.
  private static let ecmaWhitespace = #"\t\n\x{0B}\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"#

  /// Translates an ECMA-262 pattern, as JSON Schema `pattern` uses, into an ICU pattern with the same
  /// meaning. ICU's `$` also matches before a final newline, its `\d` and `\s` take Unicode classes, its
  /// `.` excludes U+0085, and `[` and `&&` inside a class are set operators; ECMA-262 differs on each.
  /// Returns nil for syntax this translation does not cover, so loading the schema fails.
  /// Walks code points: a grapheme cluster would fuse an operator with a following combining mark.
  static func icuPattern(_ ecma: String) -> String? {
    var out = "", inClass = false, quantified = false
    var chars = Array(ecma.unicodeScalars)[...]
    while let c = chars.popFirst() {
      let afterQuantifier = quantified
      quantified = !inClass && "*+?}".unicodeScalars.contains(c)
      switch c {
      case "\\":
        guard let e = chars.popFirst() else { return nil }
        switch e {
        case "d": out += inClass ? "0-9" : "[0-9]"
        case "s": out += inClass ? ecmaWhitespace : "[\(ecmaWhitespace)]"
        case "v": out += #"\x{0B}"#
        case "t", "n", "r", "f": out += "\\\(e)"
        case "u":
          let hex = String(String.UnicodeScalarView(chars.prefix(4)))
          guard hex.count == 4, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
          chars = chars.dropFirst(4)
          out += "\\u\(hex)"
        case _ where #"\/.-^$*+?()[]{}|"#.unicodeScalars.contains(e): out += "\\\(e)"
        default: return nil
        }
      case "[" where inClass: out += #"\["#
      case "[":
        inClass = true
        out += "["
        if chars.first == "^" { out += "^"; chars = chars.dropFirst() }
      case "]" where inClass: inClass = false; out += "]"
      case "&" where inClass: out += #"\&"#
      case "." where !inClass: out += #"[^\n\r\u2028\u2029]"#
      case "$" where !inClass: out += #"\z"#
      case "(" where !inClass && chars.first == "?":
        guard let kind = chars.dropFirst().first, [":", "=", "!"].contains(kind) else { return nil }
        out += "(?\(kind)"
        chars = chars.dropFirst(2)
      // ECMA-262 has no possessive quantifiers; ICU reads *+ ++ ?+ }+ as possessive.
      case "+" where afterQuantifier: return nil
      default: out.unicodeScalars.append(c)
      }
    }
    return inClass ? nil : out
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
        for case .string(let key) in required where object[JSON.exactKey(key)] == nil { fail("missing \(key)") }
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
    // RFC 6901: the fragment is percent-decoded as a whole, so %2F separates tokens; the pointer is ""
    // or "/"-prefixed tokens, where an empty token is the key "".
    guard let pointer = parts.count > 1 ? String(parts[1]).removingPercentEncoding : "",
      pointer.isEmpty || pointer.hasPrefix("/")
    else { return (nil, targetFile) }
    for token in pointer.split(separator: "/", omittingEmptySubsequences: false).dropFirst() {
      let key = token.replacingOccurrences(of: "~1", with: "/").replacingOccurrences(of: "~0", with: "~")
      switch node {
      case .object(let o): guard let next = o[JSON.exactKey(key)] else { return (nil, targetFile) }; node = next
      case .array(let a):
        guard key == "0" || (key.first != "0" && key.allSatisfy { $0.isASCII && $0.isNumber }), let i = Int(key),
          a.indices.contains(i)
        else { return (nil, targetFile) }
        node = a[i]
      default: return (nil, targetFile)
      }
    }
    return (node, targetFile)
  }

  private func matches(_ pattern: String, _ string: String) -> Bool {
    // Keyed by code point: canonically equivalent patterns are different patterns.
    let key = JSON.exactKey(pattern)
    let regex: NSRegularExpression
    if let cached = regexes[key] { regex = cached }
    else {
      guard let icu = Self.icuPattern(pattern), let compiled = try? NSRegularExpression(pattern: icu) else { return false }
      regexes[key] = compiled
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
