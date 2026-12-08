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
        guard let purl = PackageURL.golang(module: req.module, version: req.version) else {
          diagnostics.append(Diagnostic(
            severity: .warning, source: file.path,
            message: "Skipped '\(req.module)': module path has no domain"))
          continue
        }
        id = .purl(purl)
        component = Component(id: id, purl: purl, name: req.module, version: req.version, foundIn: [file.path])

      case .module(let newModule, let newVersion):
        guard let purl = PackageURL.golang(module: newModule, version: newVersion) else {
          diagnostics.append(Diagnostic(
            severity: .warning, source: file.path,
            message: "Skipped '\(req.module)': replacement '\(newModule)' has no domain"))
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

  /// True when the trailing comment on `line` is exactly "indirect" or starts with "indirect;",
  /// matching Go's modfile.isIndirect rule (leading spaces after `//` are stripped).
  private static func isIndirectLine(_ line: String) -> Bool {
    guard let idx = commentStart(in: line) else { return false }
    let afterSlashes = line.index(idx, offsetBy: 2)
    let comment = line[afterSlashes...].drop(while: { $0 == " " || $0 == "\t" })
    return comment == "indirect" || comment.hasPrefix("indirect;")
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
  private static func tokens(_ line: String) -> [String] {
    var result: [String] = []
    var i = line.startIndex
    while i < line.endIndex {
      while i < line.endIndex && (line[i] == " " || line[i] == "\t") { i = line.index(after: i) }
      guard i < line.endIndex else { break }
      var token = ""
      if line[i] == "\"" {
        i = line.index(after: i)
        while i < line.endIndex && line[i] != "\"" {
          if line[i] == "\\" {
            i = line.index(after: i)
            if i < line.endIndex {
              switch line[i] {
              case "\"": token.append("\"")
              case "\\": token.append("\\")
              default: token.append("\\"); token.append(line[i])
              }
              i = line.index(after: i)
            }
          } else { token.append(line[i]); i = line.index(after: i) }
        }
        if i < line.endIndex { i = line.index(after: i) }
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

  /// Parses one require spec: `<module> <version>`.
  private static func requireSpec(_ line: String, isIndirect: Bool) -> Require? {
    let t = tokens(line)
    guard t.count >= 2, !t[0].isEmpty, !t[1].isEmpty else { return nil }
    return Require(module: t[0], version: t[1], isIndirect: isIndirect)
  }

  /// Parses one replace spec: `<old> [<oldVer>] => <new> [<newVer>]`.
  private static func replaceSpec(_ line: String) -> (ReplaceKey, Replacement)? {
    let t = tokens(line)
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
