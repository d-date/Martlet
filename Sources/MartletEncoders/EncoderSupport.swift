import Crypto
import Foundation
import MartletLicenses
import MartletModel

// Helpers shared by the encoders.

/// Groups sections by the project component they describe. One project can have several sections
/// (for example SwiftPM and npm in the same directory).
func sectionsByProject(_ inventory: Inventory) -> [ComponentID: [Inventory.Section]] {
  Dictionary(grouping: inventory.sections) { ComponentID.local($0.project) }
}

/// `complete`, `incomplete: <reason>` or `unknown`.
func describe(_ completeness: Completeness) -> String {
  switch completeness {
  case .complete: "complete"
  case .incomplete(let reason): "incomplete: \(reason)"
  case .unknown: "unknown"
  }
}

/// A VCS remote as it may be published. Userinfo is dropped as `removingUserinfo` drops it, and then
/// scp-style `[git@]host:path` becomes the ssh URL git reads it as: `ssh://[git@]host/~/path`, since a path
/// not starting with `/` is in the user's home directory, `ssh://host/~user/path` for `host:~user/path`,
/// and `ssh://host/path` for `host:/path`. The scp path is literal, so each character a URI path cannot
/// hold, `%` included, is percent-encoded. Dropping userinfo first keeps a `user:password@` prefix from
/// being read as the host `user`.
func publishableVCSURL(_ url: String) -> String {
  let url = removingUserinfo(url)
  guard let (authority, path) = scpParts(url) else { return url }
  let uriPath = path.hasPrefix("/") ? String(path) : path.hasPrefix("~") ? "/" + path : "/~/" + path
  return removingUserinfo("ssh://\(authority)\(percentEncodingURIPath(uriPath))")
}

/// `path` with every byte outside RFC 3986's path characters (unreserved, sub-delims, `:`, `@` and `/`)
/// percent-encoded.
private func percentEncodingURIPath(_ path: String) -> String {
  let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/".utf8)
  let hex = Array("0123456789ABCDEF".utf8)
  var out: [UInt8] = []
  for byte in path.utf8 {
    if allowed.contains(byte) {
      out.append(byte)
    } else {
      out += [UInt8(ascii: "%"), hex[Int(byte >> 4)], hex[Int(byte & 0xF)]]
    }
  }
  return String(decoding: out, as: UTF8.self)
}

// MARK: - SPDX identifiers

func isBlank(_ text: String) -> Bool { text.allSatisfy(\.isWhitespace) }

/// True for license text that cannot be written as is. An expression naming a LicenseRef or
/// DocumentRef needs that ref's text, which Martlet does not have, so it is extracted whole.
func needsLicenseRef(_ text: String) -> Bool {
  !isBlank(text) && !(isSPDXExpression(text) && !text.contains("LicenseRef-") && !text.contains("DocumentRef-"))
}

/// Keeps RFC 3986 unreserved characters; everything else becomes `-`.
func urlSafe(_ name: String) -> String {
  String(name.map { $0.isASCII && ($0.isLetter || $0.isNumber || "-._~".contains($0)) ? $0 : "-" })
}

/// Maps each raw value to `prefix` + the value with every character outside `[A-Za-z0-9.-]` replaced by
/// `-`, made unique by `disambiguated`.
func spdxIdentifiers(prefix: String, for raws: [String]) -> [String: String] {
  disambiguated(raws) { raw in
    prefix + String(raw.map { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") ? $0 : "-" })
  }
}

/// The output file name stem of each `--split` project: its path segments joined with `-`, every
/// character outside `[A-Za-z0-9._-]` replaced by `_`, and `root` for the scan root; made unique by
/// `disambiguated` over the path strings, so equal input gives equal names whatever the order.
/// Slugs that exceed `maxStemBytes` are truncated on a scalar boundary and suffixed with a path hash
/// so the filename stays within the 255-byte POSIX limit across all supported format suffixes.
public func outputSlugs(_ projects: [RelativePath]) -> [RelativePath: String] {
  let slugs = disambiguated(projects.map(\.string)) { path in
    guard path != "." else { return "root" }
    return path.split(separator: "/").map { segment in
      String(segment.map { $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) ? $0 : "_" })
    }.joined(separator: "-")
  }
  return Dictionary(uniqueKeysWithValues: Set(projects).map { ($0, boundedSlug(slugs[$0.string]!, forPath: $0.string)) })
}

// ponytail: 255-byte POSIX limit minus 1 (".") and 16-byte suffix reserve (longest current suffix
//           is "spdx3.json"=9; "github.json"=11 is planned, so reserving 16 gives headroom).
private let maxStemBytes = 238
private let truncHashBytes = 4  // 8 hex chars: short but collision-resistant enough for this use

/// Returns `slug` unchanged when it is within `maxStemBytes`. When it exceeds that, truncates to
/// `maxStemBytes - 9` bytes on a Unicode scalar boundary and appends `-` + 8 hex digits of the
/// SHA-256 of `path`, making the result deterministic and effectively unique across distinct paths.
private func boundedSlug(_ slug: String, forPath path: String) -> String {
  guard slug.utf8.count > maxStemBytes else { return slug }
  let prefixLimit = maxStemBytes - 1 - truncHashBytes * 2  // reserve "-" + 8 hex chars
  var prefix = Substring(slug)
  while prefix.utf8.count > prefixLimit {
    prefix = Substring(prefix.unicodeScalars.dropLast())
  }
  let hash = SHA256.hash(data: Data(path.utf8))
    .prefix(truncHashBytes)
    .map { String(format: "%02x", $0) }
    .joined()
  return "\(prefix)-\(hash)"
}

/// Maps each raw value to `sanitized(raw)`. When several values map to the same name (ignoring case),
/// each of them gets `-` + the first 8 hex digits of the SHA-256 of its raw value. If a suffixed name
/// still equals another name, every suffix grows to 16 digits. If even that collides, raw values are
/// taken in sorted order and each name already taken gets `-2`, `-3`, ... appended until it is free.
private func disambiguated(_ raws: [String], _ sanitized: (String) -> String) -> [String: String] {
  func digest(_ raw: String, hexDigits: Int) -> String {
    SHA256.hash(data: Data(raw.utf8)).prefix(hexDigits / 2).map { String(format: "%02x", $0) }.joined()
  }
  let groups = Dictionary(grouping: Set(raws)) { sanitized($0).lowercased() }
  var ids: [String: String] = [:]
  for hexDigits in [8, 16] {
    ids = [:]
    for members in groups.values {
      for raw in members {
        ids[raw] = members.count == 1 ? sanitized(raw) : sanitized(raw) + "-" + digest(raw, hexDigits: hexDigits)
      }
    }
    if Set(ids.values.map { $0.lowercased() }).count == ids.count { return ids }
  }
  var taken: Set<String> = []
  for raw in ids.keys.sorted() {
    var id = ids[raw]!
    var n = 2
    while taken.contains(id.lowercased()) {
      id = ids[raw]! + "-\(n)"
      n += 1
    }
    taken.insert(id.lowercased())
    ids[raw] = id
  }
  return ids
}

/// `git+<url>[@<revision>]` when spdx-tools accepts it as a download location (a dotted host with a
/// 2-5 letter TLD), otherwise nil.
func gitDownloadLocation(_ vcs: VCSReference?) -> String? {
  guard let vcs else { return nil }
  let location = "git+" + publishableVCSURL(vcs.url) + (vcs.revision.map { "@" + $0 } ?? "")
  let accepted = /git\+(https?|ssh|git):\/\/(git@)?[a-z0-9]+([\-.][a-z0-9]+)*\.[a-z]{2,5}(:[0-9]{1,5})?(\/.*)?/
    .ignoresCase()
  return location.wholeMatch(of: accepted) == nil ? nil : location
}

// MARK: - SPDX expression check

/// Grammar check for an SPDX license expression: `expr := term ((AND | OR) term)*`,
/// `term := "(" expr ")" | id (WITH exception)?`. Operators are case-sensitive, so free text such as
/// "SEE LICENSE IN LICENSE" is rejected. An id is a `LicenseRef-` reference or an ID on the bundled SPDX
/// License List (case-insensitive); an exception must be on the bundled exception list.
///
/// A trailing `+` is accepted only where the list has the `+` form itself (for example `GPL-2.0+`):
/// spdx-tools rejects `MIT+` and the like, so those are not treated as expressions.
func isSPDXExpression(_ text: String) -> Bool {
  var tokens: [Substring] = []
  for word in text.split(separator: " ") {
    var current = word[...]
    while let first = current.first, first == "(" {
      tokens.append("(")
      current = current.dropFirst()
    }
    var closing = 0
    while current.last == ")" {
      closing += 1
      current = current.dropLast()
    }
    if !current.isEmpty { tokens.append(current) }
    tokens += Array(repeating: ")", count: closing)
  }

  func isID(_ t: Substring) -> Bool {
    if t.hasPrefix("LicenseRef-") {
      let ref = t.dropFirst("LicenseRef-".count)
      return !ref.isEmpty && ref.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }
    }
    return spdxLicenseIDs.contains(t.lowercased())
  }

  var index = 0
  func next() -> Substring? { index < tokens.count ? tokens[index] : nil }
  func term() -> Bool {
    if next() == "(" {
      index += 1
      guard expression(), next() == ")" else { return false }
      index += 1
      return true
    }
    guard let id = next(), isID(id) else { return false }
    index += 1
    if next() == "WITH" {
      index += 1
      guard let exception = next(), spdxExceptionIDs.contains(exception.lowercased()) else { return false }
      index += 1
    }
    return true
  }
  func expression() -> Bool {
    guard term() else { return false }
    while next() == "AND" || next() == "OR" {
      index += 1
      guard term() else { return false }
    }
    return true
  }
  return expression() && index == tokens.count
}
