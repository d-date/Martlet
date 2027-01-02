import Foundation

/// Maps a license that is named or linked rather than given as text, such as a Maven POM's `<license>`, to
/// an SPDX license ID. Only the bundled SPDX License List is used: its IDs, names and see-also URLs.
public enum LicenseReference {
  /// The SPDX ID that `name` and `url` point at, or nil. A name points at a license when it is an SPDX ID
  /// (any case) or the full name of exactly one current license; a URL when, normalized, it is a see-also
  /// URL of exactly one current license that has no `-only` or `-or-later` sibling. When both point at a
  /// license they must agree. A name that points at none leaves the URL's license only when its `words`
  /// are those of that license's ID or name, so a name that qualifies the license (`CDDL+GPL`, `with
  /// Commons Clause`) names nothing.
  public static func spdxID(name: String?, url: String?) -> String? {
    let byName = name.flatMap { names[normalizedName($0)] }
    guard let byURL = url.flatMap({ urls[normalizedURL($0)] }) else { return byName }
    if let byName { return byName == byURL ? byName : nil }
    let said = words(name ?? "")
    return said.isEmpty || said == words(byURL) || said == words(fullNames[byURL] ?? "") ? byURL : nil
  }

  /// The words that tell license names apart: lowercased, split at anything but letters, digits, `.` and
  /// `+` (so `2.0+`, or later, is not `2.0`), without `the`, `software`, `license`, `licence`, `version`
  /// and `v`, a `v` before a number, or `.0` at the end of a number. `The Apache Software License, Version
  /// 2.0` and `Apache-2.0` are both `apache 2`.
  static func words(_ name: String) -> Set<String> {
    var result: Set<String> = []
    for raw in name.lowercased().split(whereSeparator: { !($0.isLetter || $0.isNumber || $0 == "." || $0 == "+") }) {
      var word = raw.trimmingCharacters(in: CharacterSet(charactersIn: "."))
      if word.hasPrefix("v"), word.dropFirst().first?.isNumber == true { word.removeFirst() }
      while word.hasSuffix(".0") { word.removeLast(2) }
      if !word.isEmpty, !ignoredWords.contains(word) { result.insert(word) }
    }
    return result
  }

  private static let ignoredWords: Set<String> = ["the", "software", "license", "licence", "version", "v"]

  private struct Entry {
    let id: String
    let isDeprecated: Bool
    let name: String
    let urls: [String]
  }

  private static let entries = spdxLicenseMetadataSource.split(separator: "\n").map { line in
    let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
    return Entry(id: fields[0], isDeprecated: fields[1] == "deprecated", name: fields[2], urls: Array(fields.dropFirst(3)))
  }

  /// Every ID, lowercased, and the normalized name of each current license whose name no other current
  /// license has. An ID wins over a name that spells it.
  private static let names = unique(entries.filter { !$0.isDeprecated }.map { (normalizedName($0.name), $0.id) })
    .merging(entries.map { ($0.id.lowercased(), $0.id) }) { _, id in id }

  private static let fullNames = Dictionary(entries.map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a })

  /// Each normalized see-also URL of current licenses that only one of them lists. An `-only` or
  /// `-or-later` license with the other form on the list is left out: both share the text a URL points at,
  /// and the choice is made in each source file's notice.
  private static let urls = unique(
    entries.filter { !$0.isDeprecated && !hasSibling($0.id) }.flatMap { entry in
      entry.urls.map { (normalizedURL($0), entry.id) }
    })

  private static func hasSibling(_ id: String) -> Bool {
    let sibling =
      id.hasSuffix("-only") ? id.dropLast("-only".count) + "-or-later"
      : id.hasSuffix("-or-later") ? id.dropLast("-or-later".count) + "-only" : nil
    return sibling.map { spdxLicenseIDs.contains($0.lowercased()) } ?? false
  }

  private static func unique(_ pairs: [(key: String, id: String)]) -> [String: String] {
    Dictionary(grouping: pairs, by: \.key).compactMapValues { group in
      let ids = Set(group.map(\.id))
      return ids.count == 1 ? ids.first : nil
    }
  }

  /// Lowercased, with runs of whitespace made one space and none at either end.
  static func normalizedName(_ name: String) -> String {
    name.split(whereSeparator: \.isWhitespace).joined(separator: " ").lowercased()
  }

  /// Lowercased, without surrounding whitespace, an `http://` or `https://` scheme, a leading `www.`, and,
  /// when there is no query or fragment, trailing slashes or one trailing `.txt`, `.html`, `.htm` or `.php`
  /// after the host. So the same document served over either scheme or in another format is one URL, but
  /// `a.org.txt` stays a host, and `?f=a.txt` stays that query value.
  static func normalizedURL(_ url: String) -> String {
    var u = url.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    for scheme in ["https://", "http://"] where u.hasPrefix(scheme) {
      u.removeFirst(scheme.count)
      break
    }
    if u.hasPrefix("www.") { u.removeFirst("www.".count) }
    guard !u.contains(where: { $0 == "?" || $0 == "#" }) else { return u }
    while u.hasSuffix("/") { u.removeLast() }
    for ext in [".txt", ".html", ".htm", ".php"] where u.contains("/") && u.hasSuffix(ext) {
      u.removeLast(ext.count)
      break
    }
    return u
  }
}
