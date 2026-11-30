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
