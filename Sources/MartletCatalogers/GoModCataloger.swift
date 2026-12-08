import Foundation
import MartletModel

/// Reads `go.mod` and emits the module's dependencies as SBOM components.
///
/// Since Go 1.17, `go.mod` lists every transitive module the build needs; `go.sum` is not required.
///
/// For `replace` directives:
/// - Module-to-module replacement: the purl uses the replacement module path and version.
/// - Local-path replacement: the component is first-party code, identified by `.local(...)` — the same
///   treatment npm gives `file:` links — because there is no registry identity to assign a purl to.
public struct GoModCataloger: Cataloger {
  public init() {}

  public var ecosystem: Ecosystem { .go }

  public func accepts(_ path: RelativePath) -> Bool {
    path.lastComponent == "go.mod"
  }

  public func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    guard let text = String(data: file.data, encoding: .utf8) else {
      throw CatalogerError.malformed("go.mod: not valid UTF-8")
    }
    let goMod = try ParsedGoMod(text, source: file.path)

    var components: [ComponentID: Component] = [:]
    var roots: Set<ComponentID> = []
    var diagnostics: [Diagnostic] = []

    for req in goMod.requires {
      let (id, component): (ComponentID, Component)

      switch goMod.replacement(for: req.module, version: req.version) {
      case .none:
        guard ParsedGoMod.isValidModulePath(req.module), let purl = PackageURL.golang(module: req.module, version: req.version)
        else {
          diagnostics.append(Diagnostic(
            severity: .warning, source: file.path,
            message: "Skipped '\(req.module)': not a valid module path"))
          continue
        }
        id = .purl(purl)
        component = Component(id: id, purl: purl, name: req.module, version: req.version, foundIn: [file.path])

      case .module(let newModule, let newVersion):
        guard ParsedGoMod.isValidModulePath(newModule), let purl = PackageURL.golang(module: newModule, version: newVersion)
        else {
          diagnostics.append(Diagnostic(
            severity: .warning, source: file.path,
            message: "Skipped '\(req.module)': replacement '\(newModule)' is not a valid module path"))
          continue
        }
        id = .purl(purl)
        component = Component(id: id, purl: purl, name: newModule, version: newVersion, foundIn: [file.path])

      case .local(let localPath):
        guard !RelativePath.isAbsolute(localPath) else {
          diagnostics.append(Diagnostic(
            severity: .warning, source: file.path,
            message: "Skipped '\(req.module)': local replacement path is absolute"))
          continue
        }
        let resolved = file.path.directory.appending(localPath)
        guard !resolved.escapesRoot else {
          diagnostics.append(Diagnostic(
            severity: .warning, source: file.path,
            message: "Skipped '\(req.module)': local replacement path '\(localPath)' is outside the scan root"))
          continue
        }
        id = .local(resolved)
        component = Component(id: id, name: resolved.lastComponent, foundIn: [file.path])
      }

      if components[id] == nil { components[id] = component }
      if !req.isIndirect { roots.insert(id) }
    }

    return CatalogResult(
      ecosystem: .go, source: file.path,
      roots: roots.sorted(),
      components: components.values.sorted { $0.id < $1.id },
      edges: [:],
      completeness: .incomplete(reason: "go.mod has no dependency graph"),
      diagnostics: diagnostics)
  }
}

// MARK: - go.mod parser

private struct ParsedGoMod {
  struct Require {
    let module: String
    let version: String
    let isIndirect: Bool
  }

  private struct ReplaceKey: Hashable {
    let module: String
    let version: String? // nil matches all versions of the old module
  }

  enum Replacement {
    case module(String, String) // newModule, newVersion
    case local(String)          // local path (may be relative or absolute)
  }

  let requires: [Require]
  private let replaces: [ReplaceKey: Replacement]

  /// Returns the replacement for `module@version`, preferring an exact version match over a wildcard.
  func replacement(for module: String, version: String) -> Replacement? {
    replaces[ReplaceKey(module: module, version: version)]
      ?? replaces[ReplaceKey(module: module, version: nil)]
  }

  init(_ text: String, source: RelativePath) throws {
    var requires: [Require] = []
    var replaces: [ReplaceKey: Replacement] = [:]

    let lines = text.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")
    var i = 0

    while i < lines.count {
      let raw = lines[i]
      let line = Self.trimComment(raw).trimmingCharacters(in: .whitespaces)

      defer { i += 1 }
      guard !line.isEmpty else { continue }

      if let rest = Self.after(keyword: "require", in: line) {
        let trimmed = rest.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("(") {
          i += 1
          while i < lines.count {
            let inner = lines[i]
            let isIndirect = Self.isIndirectLine(inner)
            let spec = Self.trimComment(inner).trimmingCharacters(in: .whitespaces)
            if spec == ")" { break }
            if !spec.isEmpty {
              guard let req = Self.requireSpec(spec, isIndirect: isIndirect) else {
                throw CatalogerError.malformed("go.mod: malformed require: \(spec)")
              }
              requires.append(req)
            }
            i += 1
          }
          guard i < lines.count else { throw CatalogerError.malformed("go.mod: require block is not closed") }
        } else if !trimmed.isEmpty {
          let isIndirect = Self.isIndirectLine(raw)
          guard let req = Self.requireSpec(trimmed, isIndirect: isIndirect) else {
            throw CatalogerError.malformed("go.mod: malformed require: \(trimmed)")
          }
          requires.append(req)
        }
      } else if let rest = Self.after(keyword: "replace", in: line) {
        let trimmed = rest.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("(") {
          i += 1
          while i < lines.count {
            let spec = Self.trimComment(lines[i]).trimmingCharacters(in: .whitespaces)
            if spec == ")" { break }
            if !spec.isEmpty {
              guard let (key, value) = Self.replaceSpec(spec) else {
                throw CatalogerError.malformed("go.mod: malformed replace: \(spec)")
              }
              replaces[key] = value
            }
            i += 1
          }
          guard i < lines.count else { throw CatalogerError.malformed("go.mod: replace block is not closed") }
        } else if !trimmed.isEmpty {
          guard let (key, value) = Self.replaceSpec(trimmed) else {
            throw CatalogerError.malformed("go.mod: malformed replace: \(trimmed)")
          }
          replaces[key] = value
        }
      }
      // module, go, toolchain, godebug, exclude, retract, tool — not relevant to the dependency set
    }

    self.requires = requires
    self.replaces = replaces
  }

  /// Returns the index of the first `//` that is outside a quoted string, or `nil`.
  /// go.mod allows double-quoted interpreted strings and backtick raw strings.
  private static func commentStart(in line: String) -> String.Index? {
    var i = line.startIndex
    while i < line.endIndex {
      let c = line[i]
      if c == "\"" {
        i = line.index(after: i)
        while i < line.endIndex {
          let q = line[i]
          i = line.index(after: i)
          if q == "\\" { if i < line.endIndex { i = line.index(after: i) } }
          else if q == "\"" { break }
        }
      } else if c == "`" {
        i = line.index(after: i)
        while i < line.endIndex {
          let q = line[i]; i = line.index(after: i)
          if q == "`" { break }
        }
      } else if c == "/" {
        let j = line.index(after: i)
        if j < line.endIndex && line[j] == "/" { return i }
        i = j
      } else {
        i = line.index(after: i)
      }
    }
    return nil
  }

  /// Strips everything from the first `//` outside a quoted string onward.
  private static func trimComment(_ line: String) -> String {
    guard let idx = commentStart(in: line) else { return line }
    return String(line[..<idx])
  }

  /// Go's modfile.isIndirect: the comment's words are exactly `indirect`, or more than one word
  /// starting with `indirect;`.
  private static func isIndirectLine(_ line: String) -> Bool {
    guard let idx = commentStart(in: line) else { return false }
    let words = line[line.index(idx, offsetBy: 2)...].split(whereSeparator: \.isWhitespace)
    return words == ["indirect"] || (words.count > 1 && words[0] == "indirect;")
  }

  /// Go's module.CheckPath, without the Windows reserved-name and gopkg.in rules: `/`-separated
  /// elements of ASCII letters, digits, `-._~`, none empty or starting or ending with `.`; the first
  /// element is a lowercase domain that contains a dot and does not start with `-`.
  static func isValidModulePath(_ path: String) -> Bool {
    let elements = path.split(separator: "/", omittingEmptySubsequences: false)
    guard let first = elements.first, first.contains("."), first.first != "-",
      first.allSatisfy({ $0.isASCII && ($0.isLowercase || $0.isNumber || $0 == "-" || $0 == ".") })
    else { return false }
    return elements.allSatisfy { e in
      !e.isEmpty && e.first != "." && e.last != "."
        && e.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || "-._~".contains($0)) }
    }
  }

  /// Returns the substring after `keyword` when the line starts with that keyword followed by a space,
  /// tab, `(`, or end-of-line. Returns `nil` otherwise.
  private static func after(keyword: String, in line: String) -> String? {
    guard line.hasPrefix(keyword) else { return nil }
    let rest = line.dropFirst(keyword.count)
    guard rest.isEmpty || rest.first == " " || rest.first == "\t" || rest.first == "(" else { return nil }
    return String(rest)
  }

  /// Splits `line` on whitespace, treating double-quoted (interpreted) and backtick (raw) strings
  /// as single tokens. Decodes `\"` and `\\` inside double-quoted strings.
  private static func tokens(_ line: String) -> [String]? {
    var result: [String] = []
    var i = line.startIndex
    while i < line.endIndex {
      while i < line.endIndex && (line[i] == " " || line[i] == "\t") { i = line.index(after: i) }
      guard i < line.endIndex else { break }
      var token = ""
      if line[i] == "\"" {
        // Find the closing quote, then decode the body as Go's strconv.Unquote does.
        var raw = ""
        i = line.index(after: i)
        while i < line.endIndex && line[i] != "\"" {
          if line[i] == "\\" {
            raw.append(line[i])
            i = line.index(after: i)
            guard i < line.endIndex else { break }
          }
          raw.append(line[i])
          i = line.index(after: i)
        }
        guard i < line.endIndex, let decoded = goUnquote(raw) else { return nil }
        token = decoded
        i = line.index(after: i)
      } else if line[i] == "`" {
        i = line.index(after: i)
        while i < line.endIndex && line[i] != "`" { token.append(line[i]); i = line.index(after: i) }
        if i < line.endIndex { i = line.index(after: i) }
      } else {
        while i < line.endIndex && line[i] != " " && line[i] != "\t" { token.append(line[i]); i = line.index(after: i) }
      }
      if !token.isEmpty { result.append(token) }
    }
    return result
  }

  /// The body of a Go interpreted string literal with its escapes decoded, or nil when an escape is
  /// invalid or the bytes are not UTF-8.
  private static func goUnquote(_ raw: String) -> String? {
    var bytes: [UInt8] = []
    var scalars = raw.unicodeScalars.makeIterator()
    func hex(_ count: Int) -> UInt32? {
      var value: UInt32 = 0
      for _ in 0..<count {
        guard let c = scalars.next(), let d = Character(c).hexDigitValue else { return nil }
        value = value * 16 + UInt32(d)
      }
      return value
    }
    while let c = scalars.next() {
      guard c == "\\" else { bytes += Array(String(c).utf8); continue }
      guard let e = scalars.next() else { return nil }
      switch e {
      case "a": bytes.append(0x07)
      case "b": bytes.append(0x08)
      case "f": bytes.append(0x0C)
      case "n": bytes.append(0x0A)
      case "r": bytes.append(0x0D)
      case "t": bytes.append(0x09)
      case "v": bytes.append(0x0B)
      case "\\", "\"": bytes += Array(String(e).utf8)
      case "x":
        guard let v = hex(2) else { return nil }
        bytes.append(UInt8(v))
      case "u", "U":
        guard let v = hex(e == "u" ? 4 : 8), let scalar = Unicode.Scalar(v) else { return nil }
        bytes += Array(String(scalar).utf8)
      case "0"..."7":
        var v = UInt32(e.value - 48)
        for _ in 0..<2 {
          guard let d = scalars.next(), ("0"..."7").contains(d) else { return nil }
          v = v * 8 + (d.value - 48)
        }
        guard v <= 255 else { return nil }
        bytes.append(UInt8(v))
      default: return nil
      }
    }
    return String(bytes: bytes, encoding: .utf8)
  }

  /// Parses one require spec: `<module> <version>`.
  private static func requireSpec(_ line: String, isIndirect: Bool) -> Require? {
    guard let t = tokens(line) else { return nil }
    guard t.count >= 2, !t[0].isEmpty, !t[1].isEmpty else { return nil }
    return Require(module: t[0], version: t[1], isIndirect: isIndirect)
  }

  /// Parses one replace spec: `<old> [<oldVer>] => <new> [<newVer>]`.
  private static func replaceSpec(_ line: String) -> (ReplaceKey, Replacement)? {
    guard let t = tokens(line) else { return nil }
    guard let arrowIdx = t.firstIndex(of: "=>") else { return nil }
    let leftTokens = Array(t[..<arrowIdx])
    let rightTokens = Array(t[(arrowIdx + 1)...])
    guard !leftTokens.isEmpty, !rightTokens.isEmpty else { return nil }

    let key = ReplaceKey(
      module: leftTokens[0],
      version: leftTokens.count >= 2 ? leftTokens[1] : nil)

    let newPath = rightTokens[0]
    // Go's modfile.IsDirectoryPath: `.`, `..`, or a `./`, `../`, `.\`, `..\` prefix, or an absolute path.
    let isDirectory = newPath == "." || newPath == ".."
      || ["./", "../", ".\\", "..\\"].contains { newPath.hasPrefix($0) } || RelativePath.isAbsolute(newPath)
    if isDirectory {
      return (key, .local(newPath))
    }
    guard rightTokens.count >= 2 else { return nil }
    return (key, .module(newPath, rightTokens[1]))
  }
}
