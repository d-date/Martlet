import Foundation
import MartletModel

#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif

public protocol ReadOnlyFileSystem: Sendable {
  func read(_ p: RelativePath) throws -> Data
  /// The contents of `p`, throwing when it is longer than `maxBytes`. Implementations backed by a disk read
  /// at most `maxBytes + 1` bytes.
  func readRegularFile(_ p: RelativePath, maxBytes: Int) throws -> Data
  func exists(_ p: RelativePath) -> Bool
  /// Sorted list of files. Excluded directories are not descended into and symlinks are not followed.
  func walk(excluding: ExcludeRules) throws -> WalkResult
}

extension ReadOnlyFileSystem {
  public func readRegularFile(_ p: RelativePath, maxBytes: Int) throws -> Data {
    let data = try read(p)
    guard data.count <= maxBytes else { throw FileSystemError(message: "Larger than \(maxBytes) bytes: \(p.string)", isTooLarge: true) }
    return data
  }
}

public struct WalkResult: Sendable, Equatable {
  /// Why the walk skipped an entry it could not read.
  public enum SkipReason: Sendable, Equatable {
    /// It could not be read, or vanished during the walk.
    case unreadable
    /// More than one entry reads as this path; their sorted raw names, and whether any of them is a
    /// directory (not a symlink to one), whatever order they were listed in. Neither entry, nor anything
    /// below one, is listed.
    case collision([String], hasDirectory: Bool)
    /// The raw name would not read as a path below its directory once `\` is read as `/` (`..\evil`,
    /// `\`, `.\x`). It is skipped under its name with `\` spelled `%5C`; nothing below it is listed.
    case rejectedName(String)
  }

  public let files: [RelativePath]
  /// Directories or entries that could not be read, and why.
  public let unreadable: [RelativePath: SkipReason]
  /// Sorted directories skipped only by a default name that can also be a project directory; see
  /// `ExcludeRules.isAmbiguousDefaultExclusion`.
  public let ambiguousDefaultExclusions: [RelativePath]

  public init(
    files: [RelativePath], unreadable: [RelativePath: SkipReason] = [:], ambiguousDefaultExclusions: [RelativePath] = []
  ) {
    self.files = files
    self.unreadable = unreadable
    self.ambiguousDefaultExclusions = ambiguousDefaultExclusions
  }
}

public struct FileSystemError: Error, Equatable {
  public let message: String
  /// True when the read was refused only because the file is longer than the caller's limit.
  public let isTooLarge: Bool

  public init(message: String, isTooLarge: Bool = false) {
    self.message = message
    self.isTooLarge = isTooLarge
  }
}

/// Directory-name and glob rules deciding which parts of a tree are skipped.
public struct ExcludeRules: Sendable {
  public let directoryNames: Set<String>
  public let globs: [String]
  /// Skip a directory by its contents, whatever its name: one that directly holds SwiftPM's
  /// `workspace-state.json` or a valid `CACHEDIR.TAG` is build or cache output (`.build-linux`).
  public let skipsMarkedDirectories: Bool

  public static let defaults = ExcludeRules(
    directoryNames: [
      ".git", ".build", ".swiftpm", "DerivedData", "node_modules", "Pods", "Carthage/Checkouts", "Carthage/Build",
      "vendor", "target", "bin", ".venv", ".dart_tool", ".gradle", "build", "obj",
    ], globs: [], skipsMarkedDirectories: true)

  /// Default names that are also common names for real project directories.
  static let ambiguousDefaultNames: Set<String> = ["vendor", "target", "bin", "build", "obj"]

  /// `directoryNames` as path segments.
  private let directorySegments: [[String]]
  private let globPatterns: [GlobPattern]

  private struct GlobPattern: Sendable {
    let segments: [String]
    /// A trailing `/` does not anchor; it limits the glob to directories.
    let directoryOnly: Bool
  }

  public init(directoryNames: Set<String>, globs: [String], skipsMarkedDirectories: Bool = false) {
    self.directoryNames = directoryNames
    self.globs = globs
    self.skipsMarkedDirectories = skipsMarkedDirectories
    directorySegments = directoryNames.map { $0.split(separator: "/").map(String.init) }.filter { !$0.isEmpty }
    // Like .gitignore, a glob without `/` matches at any depth; one with `/` (leading or inner) is anchored
    // at the root.
    globPatterns = globs.map { glob in
      // Checked before normalization, which drops a leading separator or `./`.
      let anchored = ["/", "\\", "./", ".\\"].contains { glob.hasPrefix($0) }
      var segments = Self.segments(RelativePath(glob))
      if segments.count == 1, !anchored { segments.insert("**", at: 0) }
      return GlobPattern(segments: segments, directoryOnly: glob.hasSuffix("/") || glob.hasSuffix("\\"))
    }
  }

  private static func segments(_ path: RelativePath) -> [String] {
    path.string.split(separator: "/").map(String.init)
  }

  /// Whether the directory at `path` should be skipped (name rules and globs).
  func excludesDirectory(_ path: RelativePath) -> Bool { excludesDirectory(Self.segments(path)) }

  private func excludesDirectory(_ segments: [String]) -> Bool {
    directorySegments.contains { segments.count >= $0.count && segments.suffix($0.count).elementsEqual($0) }
      || matchesGlob(segments, isDirectory: true)
  }

  /// Whether the directory at `path` is skipped only because its name is one of `ambiguousDefaultNames`,
  /// so the user may not expect it to be: no glob of theirs matches it.
  func isAmbiguousDefaultExclusion(_ path: RelativePath) -> Bool {
    let segments = Self.segments(path)
    guard let name = segments.last, Self.ambiguousDefaultNames.contains(name), directoryNames.contains(name)
    else { return false }
    return !matchesGlob(segments, isDirectory: true)
  }

  /// Whether an entry of unknown kind at `path` is excluded: either rule would skip it.
  func excludes(_ path: RelativePath) -> Bool {
    let segments = Self.segments(path)
    return excludesDirectory(segments) || matchesGlob(segments, isDirectory: false)
  }

  /// Whether the file at `path` is excluded by a glob. Directory rules are applied by the walker.
  func excludesFile(_ path: RelativePath) -> Bool { matchesGlob(Self.segments(path), isDirectory: false) }

  /// A file is excluded when it matches a glob or any ancestor directory is excluded. Ancestors stop at
  /// the root, or at a leading `..` for a path above it (the directory of `..` is `../..`).
  func excludes(file path: RelativePath) -> Bool {
    let segments = Self.segments(path)
    var count = segments.count - 1
    while count > 0, segments[count - 1] != ".." {
      if excludesDirectory(Array(segments[..<count])) { return true }
      count -= 1
    }
    return matchesGlob(segments, isDirectory: false)
  }

  private func matchesGlob(_ segments: [String], isDirectory: Bool) -> Bool {
    globPatterns.contains { (isDirectory || !$0.directoryOnly) && Glob.matches(pattern: $0.segments, segments: segments) }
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
    WalkResult(files: files.keys.filter { !rules.excludes(file: $0) }.sorted())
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
    var state = WalkState()
    // Only an unreadable root is fatal.
    let rootEntries = try entries(of: root)
    walkEntries(rootEntries, in: RelativePath("."), rules: rules, state: &state)
    walked.set(state.raw)
    return WalkResult(
      files: state.files.keys.sorted(), unreadable: state.skipped,
      ambiguousDefaultExclusions: state.ambiguousDefaultExclusions.sorted())
  }

  /// Names of the entries directly in `dir`, of any type (symlinks, directories and FIFOs included, so a
  /// caller can report one it will not read), sorted. Empty when `dir` or any of its ancestors below the
  /// root is a symlink or not a directory, cannot be read, or is an unsafe path. Works below excluded
  /// directories such as `.build` and `node_modules`.
  public func entryNames(in dir: RelativePath) -> [String] { (try? directoryEntryNames(in: dir)) ?? [] }

  /// The names `entryNames(in:)` gives, throwing `FileSystemError` where it gives none because `dir`
  /// cannot be listed.
  public func directoryEntryNames(in dir: RelativePath) throws -> [String] {
    let dirURL = try realDirectory(dir)
    guard let entries = try? FileManager.default.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil)
    else { throw FileSystemError(message: "Cannot list directory: \(dir.string)") }
    return entries.map(\.lastPathComponent).sorted()
  }

  /// The contents of the regular file `p`, at most `maxBytes` long. Throws when `p` or an ancestor below
  /// the root is a symlink, `p` is not a regular file (a directory, FIFO or device), or it is longer.
  /// At most `maxBytes + 1` bytes are read, so a file that grows while read cannot make it unbounded.
  public func readRegularFile(_ p: RelativePath, maxBytes: Int) throws -> Data {
    let levels = try rawLevels(p)
    let notRegular = FileSystemError(message: "Not a regular file: \(p.string)")
    guard let name = levels.last else { throw notRegular }
    #if os(Windows)
      let file = try realDirectory(levels.dropLast()).appendingPathComponent(name)
      guard let values = try? Self.freshValues(file), values.isSymbolicLink != true, values.isRegularFile == true
      else { throw notRegular }
      let handle = try FileHandle(forReadingFrom: file)
    #else
      // Each level is opened relative to the descriptor of the one above, never following a symlink, and
      // the file is checked on its own descriptor, so swapping a path after a check cannot redirect the read.
      var dir = root.withUnsafeFileSystemRepresentation { open($0!, O_RDONLY | O_DIRECTORY | O_CLOEXEC) }
      guard dir >= 0 else { throw FileSystemError(message: "Not a directory: .") }
      defer { close(dir) }
      var checked: [String] = []
      for level in levels.dropLast() {
        checked.append(level)
        let next = openat(dir, level, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        guard next >= 0 else { throw FileSystemError(message: "Not a directory: \(checked.joined(separator: "/"))") }
        close(dir)
        dir = next
      }
      // O_NONBLOCK keeps a FIFO from blocking the open; fstat then refuses it.
      let fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else { throw notRegular }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
      var info = stat()
      guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw notRegular }
    #endif
    defer { try? handle.close() }
    let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
    guard data.count <= maxBytes else {
      throw FileSystemError(message: "Larger than \(maxBytes) bytes: \(p.string)", isTooLarge: true)
    }
    return data
  }

  /// The on-disk URL of the directory `dir`, checked one level at a time from the root: each level must
  /// be a directory and not a symlink.
  private func realDirectory(_ dir: RelativePath) throws -> URL { try realDirectory(rawLevels(dir)) }

  private func realDirectory(_ levels: some Collection<String>) throws -> URL {
    var current = root
    var checked: [String] = []
    for name in levels {
      checked.append(name)
      current.appendPathComponent(name, isDirectory: true)
      guard let values = try? Self.freshValues(current), values.isSymbolicLink != true, values.isDirectory == true
      else { throw FileSystemError(message: "Not a directory: \(checked.joined(separator: "/"))") }
    }
    return current
  }

  /// The raw on-disk names of `p`'s levels below the root, as `url(_:)` resolves them. A raw name such as
  /// `we\ird` is one level but two of `p`'s segments, so the levels are peeled off the end of the URL.
  private func rawLevels(_ p: RelativePath) throws -> [String] {
    var url = try url(p)
    var remaining = p.string == "." ? 0 : p.string.split(separator: "/").count
    var levels: [String] = []
    while remaining > 0 {
      let name = url.lastPathComponent
      guard name != ".", name != ".." else { break }
      levels.insert(name, at: 0)
      remaining -= RelativePath(name).string.split(separator: "/").count
      url.deleteLastPathComponent()
    }
    // A raw name that does not fold back into `p` could have peeled a level above the root.
    guard remaining == 0, RelativePath(levels.joined(separator: "/")) == p else {
      throw FileSystemError(message: "Unsafe path: \(p.string)")
    }
    return levels
  }

  /// Resource values read from disk now, not ones an earlier call cached in the URL.
  private static func freshValues(_ url: URL) throws -> URLResourceValues {
    var url = url
    url.removeAllCachedResourceValues()
    return try url.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey])
  }

  /// What a walk has found so far.
  struct WalkState {
    var files: [RelativePath: URL] = [:]
    /// Every entry seen, by the path it reads as.
    var raw: [RelativePath: URL] = [:]
    var skipped: [RelativePath: WalkResult.SkipReason] = [:]
    var ambiguousDefaultExclusions: [RelativePath] = []
    /// Paths two entries read as. Nothing below one is recorded, even an entry visited later, such as the
    /// root-level file `x\a\b` after `x/a` collided.
    var collisions: Set<RelativePath> = []

    /// Whether a proper ancestor of `path` is a collision.
    func isBelowCollision(_ path: RelativePath) -> Bool {
      var ancestor = ""
      for segment in path.string.split(separator: "/").dropLast() {
        ancestor += ancestor.isEmpty ? String(segment) : "/" + segment
        if collisions.contains(RelativePath(ancestor)) { return true }
      }
      return false
    }

    /// Forgets `path` as a file and everything recorded below it. `path` itself stays in `raw`, so a
    /// third entry that reads as it is still a collision.
    mutating func prune(below path: RelativePath) {
      let below = path.string + "/"
      files = files.filter { $0.key != path && !$0.key.string.hasPrefix(below) }
      raw = raw.filter { !$0.key.string.hasPrefix(below) }
      skipped = skipped.filter { !$0.key.string.hasPrefix(below) }
      ambiguousDefaultExclusions.removeAll { $0.string.hasPrefix(below) }
    }
  }

  private static let keys: [URLResourceKey] = [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey]

  /// Whether `entry` itself is a directory; a symlink is not, as the walk does not follow it.
  private static func isDirectory(_ entry: URL) -> Bool {
    (try? entry.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])).map {
      $0.isDirectory == true && $0.isSymbolicLink != true
    } ?? false
  }

  /// The signature a valid `CACHEDIR.TAG` starts with (https://bford.info/cachedir/).
  private static let cacheDirSignature = Data("Signature: 8a477f597d28d172789f06886806bc55".utf8)

  /// Whether `children` hold a regular (not symlinked) `workspace-state.json`, or a `CACHEDIR.TAG` that
  /// starts with the signature. Only the signature's length is read.
  private static func hasBuildOutputMarker(_ children: [URL]) -> Bool {
    children.contains { child in
      let name = child.lastPathComponent
      guard name == "workspace-state.json" || name == "CACHEDIR.TAG",
        let values = try? child.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
        values.isRegularFile == true, values.isSymbolicLink != true
      else { return false }
      if name == "workspace-state.json" { return true }
      guard let handle = try? FileHandle(forReadingFrom: child) else { return false }
      defer { try? handle.close() }
      return (try? handle.read(upToCount: cacheDirSignature.count)) == cacheDirSignature
    }
  }

  private func entries(of dir: URL) throws -> [URL] {
    try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: Self.keys, options: [])
  }

  func walkEntries(_ entries: [URL], in dir: RelativePath, rules: ExcludeRules, state: inout WalkState) {
    for entry in entries {
      let name = entry.lastPathComponent
      // A `\` that makes a `..`, `.` or empty segment would put the entry outside `dir`, on `dir` itself or
      // on a sibling. Windows names never hold `\`, so this only applies where it is an ordinary character.
      let isRejected = name.split(separator: "\\", omittingEmptySubsequences: false)
        .contains { $0.isEmpty || $0 == "." || $0 == ".." }
      // Normalized only for output and rule matching; `entry` keeps the raw on-disk name.
      let path = dir.appending(RelativePath(isRejected ? name.replacing("\\", with: "%5C") : name))
      if state.isBelowCollision(path) { continue }
      if let first = state.raw[path] {
        // Another entry already reads as `path` (`a\b` beside `a/b`, or NFD beside NFC on byte-exact file
        // systems). Which one a reader would get is arbitrary, so neither is listed, nor anything below one.
        // Which one the path is skipped as is unknown; either rule excluding it would have skipped it.
        state.prune(below: path)
        state.collisions.insert(path)
        if !rules.excludes(path) {
          var names = [first.lastPathComponent]
          var hasDirectory = Self.isDirectory(first)
          if case .collision(let seen, let seenDirectory) = state.skipped[path] {
            names = seen
            hasDirectory = seenDirectory
          }
          state.skipped[path] = .collision(
            (names + [entry.lastPathComponent]).sorted(), hasDirectory: hasDirectory || Self.isDirectory(entry))
        }
        continue
      }
      state.raw[path] = entry
      if isRejected {
        if !rules.excludes(path) { state.skipped[path] = .rejectedName(name) }
        continue
      }
      guard let values = try? entry.resourceValues(forKeys: Set(Self.keys)) else {
        // Whether it is a file or a directory is unknown; either rule excluding it would have skipped it.
        if !rules.excludes(path) { state.skipped[path] = .unreadable }
        continue
      }
      if values.isSymbolicLink == true { continue }
      if values.isDirectory == true {
        if rules.excludesDirectory(path) {
          if rules.isAmbiguousDefaultExclusion(path) { state.ambiguousDefaultExclusions.append(path) }
          continue
        }
        guard let children = try? self.entries(of: entry) else {
          state.skipped[path] = .unreadable
          continue
        }
        if rules.skipsMarkedDirectories, Self.hasBuildOutputMarker(children) { continue }
        walkEntries(children, in: path, rules: rules, state: &state)
      } else if values.isRegularFile == true, !rules.excludesFile(path) {
        state.files[path] = entry
      }
    }
  }
}
