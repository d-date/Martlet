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

/// A VCS remote as it may be published. scp-style `[user@]host:path` becomes `ssh://[user@]host/path`
/// (the same remote, as a URL). Userinfo can carry credentials (`https://user:token@host/...`), so it is
/// dropped, except `git@` on an ssh remote, which is the conventional account name and no secret.
func publishableVCSURL(_ url: String) -> String {
  var url = url
  if !url.contains("://"), let colon = url.firstIndex(of: ":"), !url[..<colon].contains("/"), !url[..<colon].isEmpty {
    let path = url[url.index(after: colon)...].drop { $0 == "/" }
    url = "ssh://\(url[..<colon])/\(path)"
  }
  guard let schemeEnd = url.range(of: "://") else { return url }
  let authorityEnd = url[schemeEnd.upperBound...].firstIndex(of: "/") ?? url.endIndex
  guard let at = url[schemeEnd.upperBound..<authorityEnd].lastIndex(of: "@") else { return url }
  let scheme = url[..<schemeEnd.lowerBound].lowercased()
  if scheme == "ssh", url[schemeEnd.upperBound..<at] == "git" { return url }
  return String(url[..<schemeEnd.upperBound] + url[url.index(after: at)...])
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
