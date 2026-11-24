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

/// `[user@]host:path` (scp-style git) is not a URL; `ssh://[user@]host/path` names the same remote.
func sshURLForSCPRemote(_ url: String) -> String {
  guard !url.contains("://"), let colon = url.firstIndex(of: ":"),
    !url[..<colon].contains("/"), !url[..<colon].isEmpty
  else { return url }
  let path = url[url.index(after: colon)...].drop { $0 == "/" }
  return "ssh://\(url[..<colon])/\(path)"
}

// MARK: - SPDX expression check

/// Grammar check for an SPDX license expression: `expr := term ((AND | OR) term)*`,
/// `term := "(" expr ")" | id (WITH id)?`. Ids are `[A-Za-z0-9.+-]+` and the operators are
/// case-sensitive, so free text such as "SEE LICENSE IN LICENSE" is rejected.
///
/// Without the SPDX license list, well-formed ids that are known not to be SPDX licenses are rejected
/// by name (case-insensitive).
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

  let operators: Set<Substring> = ["AND", "OR", "WITH"]
  func isID(_ t: Substring) -> Bool {
    !operators.contains(t) && !nonSPDXIdentifiers.contains(t.uppercased())
      && t.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "+" || $0 == "-") }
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
      guard let exception = next(), isID(exception) else { return false }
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

/// Common license strings that look like ids but are not on the SPDX License List.
private let nonSPDXIdentifiers: Set<String> = [
  "UNLICENSED", "UNKNOWN", "NONE", "NOASSERTION", "BSD", "GPL", "LGPL", "AGPL", "PUBLIC-DOMAIN", "PUBLICDOMAIN",
]
