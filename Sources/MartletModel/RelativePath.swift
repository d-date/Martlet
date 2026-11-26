import Foundation

/// A path relative to the scan root, always stored with `/` separators.
///
/// Normalization (lexical only, no filesystem access): `\` becomes `/`, empty and `.` segments
/// are dropped, `a/../b` folds to `b`, a `..` that escapes the root is kept as a leading `..`,
/// and the result is NFC-normalized. The empty path is spelled `.`.
public struct RelativePath: Hashable, Comparable, Sendable {
  public let string: String

  public init(_ raw: String) {
    // NFC via Foundation (`precomposedStringWithCanonicalMapping`), also available in swift-corelibs-foundation.
    let nfc = raw.precomposedStringWithCanonicalMapping
    var parts: [Substring] = []
    for segment in nfc.replacing("\\", with: "/").split(separator: "/", omittingEmptySubsequences: true) {
      if segment == "." { continue }
      if segment == "..", let last = parts.last, last != ".." {
        parts.removeLast()
      } else {
        parts.append(segment)
      }
    }
    self.string = parts.isEmpty ? "." : parts.joined(separator: "/")
  }

  public func appending(_ other: RelativePath) -> RelativePath {
    if string == "." { return other }
    if other.string == "." { return self }
    return RelativePath(string + "/" + other.string)
  }

  public func appending(_ other: String) -> RelativePath { appending(RelativePath(other)) }

  /// Whether the path lies above the root; after normalization `..` survives only as leading segments.
  public var escapesRoot: Bool { string == ".." || string.hasPrefix("../") }

  /// The last segment: the file or directory name, or `.` for the root.
  public var lastComponent: String {
    guard let slash = string.lastIndex(of: "/") else { return string }
    return String(string[string.index(after: slash)...])
  }

  /// Whether `location` is an absolute filesystem location: `/…`, `\…`, `file://…` or a drive letter
  /// (`C:\…`, `C:/…`). Such a location cannot be made relative to the scan root lexically.
  public static func isAbsolute(_ location: String) -> Bool {
    if location.hasPrefix("/") || location.hasPrefix("\\") || location.hasPrefix("file://") { return true }
    let c = Array(location.prefix(3))
    return c.count == 3 && c[0].isASCII && c[0].isLetter && c[1] == ":" && (c[2] == "/" || c[2] == "\\")
  }

  /// The containing directory; items directly under the root yield `.`.
  public var directory: RelativePath {
    let parts = string.split(separator: "/")
    guard let last = parts.last, last != ".", last != ".." else {
      return string == "." ? self : RelativePath(string + "/..")
    }
    return RelativePath(parts.dropLast().joined(separator: "/"))
  }

  public static func < (lhs: RelativePath, rhs: RelativePath) -> Bool { lhs.string < rhs.string }
}
