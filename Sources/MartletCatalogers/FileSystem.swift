import Foundation
import MartletModel

public protocol ReadOnlyFileSystem: Sendable {
  func read(_ p: RelativePath) throws -> Data
  func exists(_ p: RelativePath) -> Bool
  /// Sorted list of files. Excluded directories are not descended into and symlinks are not followed.
  func walk(excluding: ExcludeRules) throws -> WalkResult
}

public struct WalkResult: Sendable, Equatable {
  public let files: [RelativePath]
  /// Sorted directories or entries that could not be read, or vanished during the walk, and were skipped.
  public let unreadable: [RelativePath]
  /// Paths that more than one entry reads as, with those entries' sorted raw names. Each is also in
  /// `unreadable`; neither entry, nor anything below one, is listed.
  public let collisions: [RelativePath: [String]]
  /// Entries whose raw name would not read as a path below their directory once `\` is read as `/`
  /// (`..\evil`, `\`, `.\x`), with that raw name. Each is listed under its name with `\` spelled `%5C`
  /// and is also in `unreadable`; nothing below one is listed.
  public let rejectedNames: [RelativePath: String]

  public init(
    files: [RelativePath], unreadable: [RelativePath], collisions: [RelativePath: [String]] = [:],
    rejectedNames: [RelativePath: String] = [:]
  ) {
    self.files = files
    self.unreadable = unreadable
    self.collisions = collisions
    self.rejectedNames = rejectedNames
  }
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
      ".git", ".build", ".swiftpm", "DerivedData", "node_modules", "Pods", "Carthage/Checkouts", "Carthage/Build",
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
    return matchesGlob(segments, isDirectory: true)
  }

  /// Whether the file at `path` is excluded by a glob. Directory rules are applied by the walker.
  func excludesFile(_ path: RelativePath) -> Bool {
    matchesGlob(path.string.split(separator: "/").map(String.init), isDirectory: false)
  }

  /// A file is excluded when it matches a glob or any ancestor directory is excluded. Ancestors stop at
  /// the root, or at a leading `..` for a path above it (the directory of `..` is `../..`).
  func excludes(file path: RelativePath) -> Bool {
    var dir = path.directory
    while dir.string != ".", dir.string.split(separator: "/").last != ".." {
      if excludesDirectory(dir) { return true }
      dir = dir.directory
    }
    return excludesFile(path)
  }

  /// Like .gitignore, a glob without `/` matches at any depth; one with `/` (leading or inner) is anchored at
  /// the root. A trailing `/` does not anchor; it limits the glob to directories.
  private func matchesGlob(_ segments: [String], isDirectory: Bool) -> Bool {
    globs.contains { glob in
      if !isDirectory, glob.hasSuffix("/") || glob.hasSuffix("\\") { return false }
      // Checked before normalization, which drops the leading separator.
      let anchored = glob.hasPrefix("/") || glob.hasPrefix("\\")
      var pattern = RelativePath(glob).string.split(separator: "/").map(String.init)
      if pattern.count == 1, !anchored { pattern.insert("**", at: 0) }
      return Glob.matches(pattern: pattern, segments: segments)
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

  public func walk(excluding rules: ExcludeRules) throws -> WalkResult {
    WalkResult(files: files.keys.filter { !rules.excludes(file: $0) }.sorted(), unreadable: [])
  }
}

public struct LocalFileSystem: ReadOnlyFileSystem {
  private let root: URL
  private let walked = WalkedPaths()

  public init(root: URL) { self.root = root }

  /// Maps normalized paths of the files and directories seen during `walk` to their raw on-disk URLs;
  /// names are never re-encoded for I/O.
  private final class WalkedPaths: @unchecked Sendable {
    private let lock = NSLock()
    private var urls: [RelativePath: URL] = [:]

    func set(_ new: [RelativePath: URL]) {
      lock.lock()
      defer { lock.unlock() }
      urls.merge(new) { _, last in last }
    }

    subscript(path: RelativePath) -> URL? {
      lock.lock()
      defer { lock.unlock() }
      return urls[path]
    }
  }

  /// The on-disk URL of `p`. A path the walk saw keeps its raw name (RelativePath folds `\` to `/` and
  /// NFD to NFC, which byte-exact filesystems do not match); a path below a walked directory, such as
  /// one inside an excluded `.build`, keeps that directory's raw name.
  public func url(_ p: RelativePath) throws -> URL {
    if p.string == "." { return root }
    if let raw = walked[p] { return raw }
    let segments = p.string.split(separator: "/")
    // `:` is rejected so a segment such as `C:` cannot escape the root on Windows.
    if p.escapesRoot || segments.contains(where: { $0.contains(":") }) {
      throw FileSystemError(message: "Unsafe path: \(p.string)")
    }
    var base = root
    var consumed = 0
    for count in stride(from: segments.count - 1, to: 0, by: -1) {
      if let raw = walked[RelativePath(segments.prefix(count).joined(separator: "/"))] {
        base = raw
        consumed = count
        break
      }
    }
    return segments.dropFirst(consumed).reduce(base) { $0.appendingPathComponent(String($1)) }
  }

  public func read(_ p: RelativePath) throws -> Data { try Data(contentsOf: url(p)) }

  public func exists(_ p: RelativePath) -> Bool {
    guard let u = try? url(p) else { return false }
    return (try? u.checkResourceIsReachable()) ?? false
  }

  public func walk(excluding rules: ExcludeRules) throws -> WalkResult {
    var files: [RelativePath: URL] = [:]
    var raw: [RelativePath: URL] = [:]
    var unreadable: [RelativePath] = []
    var collisions: [RelativePath: [String]] = [:]
    var rejected: [RelativePath: String] = [:]
    // Only an unreadable root is fatal.
    let rootEntries = try entries(of: root)
    walkEntries(
      rootEntries, in: RelativePath("."), rules: rules, files: &files, raw: &raw, unreadable: &unreadable,
      collisions: &collisions, rejected: &rejected)
    walked.set(raw)
    return WalkResult(
      files: files.keys.sorted(), unreadable: Set(unreadable).union(collisions.keys).union(rejected.keys).sorted(),
      collisions: collisions.mapValues { $0.sorted() }, rejectedNames: rejected)
  }

  private static let keys: [URLResourceKey] = [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey]

  private func entries(of dir: URL) throws -> [URL] {
    try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: Self.keys, options: [])
  }

  func walkEntries(
    _ entries: [URL], in dir: RelativePath, rules: ExcludeRules, files: inout [RelativePath: URL],
    raw: inout [RelativePath: URL], unreadable: inout [RelativePath], collisions: inout [RelativePath: [String]],
    rejected: inout [RelativePath: String]
  ) {
    for entry in entries {
      let name = entry.lastPathComponent
      // A `\` that makes a `..`, `.` or empty segment would put the entry outside `dir`, on `dir` itself or
      // on a sibling. Windows names never hold `\`, so this only applies where it is an ordinary character.
      let isRejected = name.split(separator: "\\", omittingEmptySubsequences: false)
        .contains { $0.isEmpty || $0 == "." || $0 == ".." }
      // Normalized only for output and rule matching; `entry` keeps the raw on-disk name.
      let path = dir.appending(RelativePath(isRejected ? name.replacing("\\", with: "%5C") : name))
      if let first = raw[path] {
        // Another entry already reads as `path` (`a\b` beside `a/b`, or NFD beside NFC on byte-exact file
        // systems). Which one a reader would get is arbitrary, so neither is listed, nor anything below one.
        // Whether it is a file or a directory is unknown; either rule excluding it would have skipped it.
        if !rules.excludesDirectory(path) && !rules.excludesFile(path) {
          collisions[path, default: [first.lastPathComponent]].append(entry.lastPathComponent)
        }
        let below = path.string + "/"
        files = files.filter { $0.key != path && !$0.key.string.hasPrefix(below) }
        unreadable.removeAll { $0.string.hasPrefix(below) }
        collisions = collisions.filter { !$0.key.string.hasPrefix(below) }
        rejected = rejected.filter { !$0.key.string.hasPrefix(below) }
        continue
      }
      raw[path] = entry
      if isRejected {
        if !rules.excludesDirectory(path) && !rules.excludesFile(path) { rejected[path] = name }
        continue
      }
      guard let values = try? entry.resourceValues(forKeys: Set(Self.keys)) else {
        // Whether it is a file or a directory is unknown; either rule excluding it would have skipped it.
        if !rules.excludesDirectory(path) && !rules.excludesFile(path) { unreadable.append(path) }
        continue
      }
      if values.isSymbolicLink == true { continue }
      if values.isDirectory == true {
        if rules.excludesDirectory(path) { continue }
        guard let children = try? self.entries(of: entry) else {
          unreadable.append(path)
          continue
        }
        walkEntries(
          children, in: path, rules: rules, files: &files, raw: &raw, unreadable: &unreadable,
          collisions: &collisions, rejected: &rejected)
      } else if values.isRegularFile == true, !rules.excludesFile(path) {
        files[path] = entry
      }
    }
  }
}
