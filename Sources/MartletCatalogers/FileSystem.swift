import Foundation
import MartletModel

public protocol ReadOnlyFileSystem: Sendable {
  func read(_ p: RelativePath) throws -> Data
  func exists(_ p: RelativePath) -> Bool
  /// Sorted list of files. Excluded directories are not descended into and symlinks are not followed.
  func walk(excluding: ExcludeRules) throws -> [RelativePath]
}

public struct FileSystemError: Error, Equatable {
  public let message: String
}

/// Directory-name and glob rules deciding which parts of a tree are skipped.
public struct ExcludeRules: Sendable {
  public let directoryNames: Set<String>
  public let globs: [String]

  public static let defaults = ExcludeRules(
    directoryNames: [
      ".git", ".build", "DerivedData", "node_modules", "Pods", "Carthage/Checkouts", "Carthage/Build",
      "vendor", "target", "bin", ".venv", ".dart_tool",
    ], globs: [])

  public init(directoryNames: Set<String>, globs: [String]) {
    self.directoryNames = directoryNames
    self.globs = globs
  }

  /// Whether the directory at `path` should be skipped (name rules and globs).
  func excludesDirectory(_ path: RelativePath) -> Bool {
    let segments = path.string.split(separator: "/").map(String.init)
    for name in directoryNames {
      let parts = name.split(separator: "/").map(String.init)
      if !parts.isEmpty, segments.count >= parts.count, Array(segments.suffix(parts.count)) == parts {
        return true
      }
    }
    return matchesGlob(segments)
  }

  /// Whether the file at `path` is excluded by a glob. Directory rules are applied by the walker.
  func excludesFile(_ path: RelativePath) -> Bool {
    matchesGlob(path.string.split(separator: "/").map(String.init))
  }

  /// A file is excluded when it matches a glob or any ancestor directory is excluded.
  func excludes(file path: RelativePath) -> Bool {
    var dir = path.directory
    while dir.string != "." {
      if excludesDirectory(dir) { return true }
      dir = dir.directory
    }
    return excludesFile(path)
  }

  private func matchesGlob(_ segments: [String]) -> Bool {
    globs.contains { glob in
      Glob.matches(
        pattern: glob.replacing("\\", with: "/").split(separator: "/").map(String.init), segments: segments)
    }
  }
}

/// Minimal glob matcher: `*` and `?` within a segment, `**` as a whole segment spanning zero or more segments.
enum Glob {
  static func matches(pattern: [String], segments: [String]) -> Bool {
    matches(pattern[...], segments[...])
  }

  private static func matches(_ pattern: ArraySlice<String>, _ segments: ArraySlice<String>) -> Bool {
    guard let head = pattern.first else { return segments.isEmpty }
    if head == "**" {
      let rest = pattern.dropFirst()
      var s = segments
      while true {
        if matches(rest, s) { return true }
        if s.isEmpty { return false }
        s = s.dropFirst()
      }
    }
    guard let seg = segments.first, matchSegment(Array(head), Array(seg)) else { return false }
    return matches(pattern.dropFirst(), segments.dropFirst())
  }

  private static func matchSegment(_ p: [Character], _ s: [Character]) -> Bool {
    var pi = 0
    var si = 0
    var starPi = -1
    var starSi = 0
    while si < s.count {
      if pi < p.count, p[pi] == "*" {
        starPi = pi
        starSi = si
        pi += 1
      } else if pi < p.count, p[pi] == "?" || p[pi] == s[si] {
        pi += 1
        si += 1
      } else if starPi >= 0 {
        starSi += 1
        si = starSi
        pi = starPi + 1
      } else {
        return false
      }
    }
    while pi < p.count, p[pi] == "*" { pi += 1 }
    return pi == p.count
  }
}

public struct InMemoryFileSystem: ReadOnlyFileSystem {
  private let files: [RelativePath: Data]

  public init(_ files: [String: String]) {
    self.files = Dictionary(
      files.map { (RelativePath($0.key), Data($0.value.utf8)) }, uniquingKeysWith: { _, last in last })
  }

  public func read(_ p: RelativePath) throws -> Data {
    guard let data = files[p] else { throw FileSystemError(message: "No such file: \(p.string)") }
    return data
  }

  public func exists(_ p: RelativePath) -> Bool { files[p] != nil }

  public func walk(excluding rules: ExcludeRules) throws -> [RelativePath] {
    files.keys.filter { !rules.excludes(file: $0) }.sorted()
  }
}

public struct LocalFileSystem: ReadOnlyFileSystem {
  private let root: URL

  public init(root: URL) { self.root = root }

  private func url(_ p: RelativePath) throws -> URL {
    if p.string == ".." || p.string.hasPrefix("../") {
      throw FileSystemError(message: "Path escapes the root: \(p.string)")
    }
    return p.string == "." ? root : root.appendingPathComponent(p.string)
  }

  public func read(_ p: RelativePath) throws -> Data { try Data(contentsOf: url(p)) }

  public func exists(_ p: RelativePath) -> Bool {
    guard let u = try? url(p) else { return false }
    return FileManager.default.fileExists(atPath: u.path)
  }

  public func walk(excluding rules: ExcludeRules) throws -> [RelativePath] {
    var result: [RelativePath] = []
    try walkDirectory(RelativePath("."), rules: rules, into: &result)
    return result.sorted()
  }

  private func walkDirectory(_ dir: RelativePath, rules: ExcludeRules, into result: inout [RelativePath]) throws {
    let fm = FileManager.default
    for name in try fm.contentsOfDirectory(atPath: try url(dir).path) {
      let path = dir.appending(RelativePath(name))
      // attributesOfItem uses lstat, so symlinks report `.typeSymbolicLink` and are skipped.
      let type = try fm.attributesOfItem(atPath: try url(path).path)[.type] as? FileAttributeType
      switch type {
      case .typeDirectory:
        if !rules.excludesDirectory(path) { try walkDirectory(path, rules: rules, into: &result) }
      case .typeRegular:
        if !rules.excludesFile(path) { result.append(path) }
      default:
        continue
      }
    }
  }
}
