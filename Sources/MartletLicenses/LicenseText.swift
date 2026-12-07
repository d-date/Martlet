import Foundation

/// Turns license text into the word sequence the matcher compares: lowercase runs of letters and digits,
/// with SPDX's equivalent words folded to one spelling. Punctuation, whitespace and markup are dropped.
enum LicenseText {
  /// `data` as text: invalid UTF-8 replaced, a leading byte order mark dropped, CRLF and CR made LF.
  static func string(_ data: Data) -> String { normalizingLineEnds(String(decoding: data, as: UTF8.self)) }

  static func normalizingLineEnds(_ text: String) -> String {
    var text = text
    if text.hasPrefix("\u{FEFF}") { text.removeFirst() }
    return text.replacing("\r\n", with: "\n").replacing("\r", with: "\n")
  }

  /// The words of `text`. With `stripLeadingCopyright`, lines before the license text that are blank or
  /// start with a copyright statement are dropped first; copyright lines further down are kept.
  static func words(_ text: String, stripLeadingCopyright: Bool) -> [String] {
    var text = normalizingLineEnds(text)[...]
    if stripLeadingCopyright {
      while !text.isEmpty {
        let line = text.prefix { $0 != "\n" }
        guard isBlankOrCopyright(line) else { break }
        text = text.dropFirst(line.count).drop { $0 == "\n" }
      }
    }
    return folding(rawWords(text))
  }

  private static func isBlankOrCopyright(_ line: Substring) -> Bool {
    let trimmed = line.trimmingCharacters(in: .whitespaces).lowercased()
    return trimmed.isEmpty || trimmed.hasPrefix("(c)") || trimmed.hasPrefix("©")
      || rawWords(line).first == "copyright"
  }

  /// Lowercase runs of letters and digits; `©` reads as `c` and `&` as `and`.
  static func rawWords(_ text: some StringProtocol) -> [String] {
    var words: [String] = []
    var current = ""
    func flush() {
      if !current.isEmpty { words.append(current) }
      current = ""
    }
    for c in text.lowercased() {
      if c == "©" {
        flush()
        words.append("c")
      } else if c == "&" {
        flush()
        words.append("and")
      } else if c.isLetter || c.isNumber {
        current.append(c)
      } else {
        flush()
      }
    }
    flush()
    return words
  }

  /// Each run of words that spells a member of an equivalent-words group, longest first, replaced with
  /// the group's representative.
  static func folding(_ words: [String]) -> [String] {
    var out: [String] = []
    out.reserveCapacity(words.count)
    var i = 0
    while i < words.count {
      if let (length, replacement) = equivalents[words[i]]?.first(where: { candidate in
        i + candidate.words.count <= words.count
          && words[i..<(i + candidate.words.count)].elementsEqual(candidate.words)
      }).map({ ($0.words.count, $0.representative) }) {
        out += replacement
        i += length
      } else {
        out.append(words[i])
        i += 1
      }
    }
    return out
  }

  private struct Equivalent {
    let words: [String]
    let representative: [String]
  }

  /// Equivalences the SPDX Matching Guidelines state outside equivalentwords.txt: `http://` and
  /// `https://` are the same. Without it, a template that spells a URL one way and a file that spells it
  /// the other fail to match, which can leave only the wrong one of a GPL-3.0-only / -or-later pair.
  private static let guidelineEquivalents = ["http,https"]

  /// Group members keyed by their first word, longest first. Groups are the lines of equivalentwords.txt
  /// joined wherever they share a member; the representative is the smallest one-word member, or the
  /// smallest member when there is none.
  private static let equivalents: [String: [Equivalent]] = {
    let lines = (equivalentWordsSource.split(separator: "\n") + guidelineEquivalents.map { $0[...] }).map { line in
      line.split(separator: ",").map { rawWords($0) }.filter { !$0.isEmpty }
    }
    // Union-find over members.
    var parent: [[String]: [String]] = [:]
    func find(_ x: [String]) -> [String] {
      var x = x
      while let p = parent[x], p != x { x = p }
      return x
    }
    for line in lines {
      for member in line where parent[member] == nil { parent[member] = member }
      for member in line.dropFirst() { parent[find(member)] = find(line[0]) }
    }
    let groups = Dictionary(grouping: parent.keys, by: find)
    var table: [String: [Equivalent]] = [:]
    for members in groups.values {
      let key: ([String]) -> String = { $0.joined(separator: " ") }
      let single = members.filter { $0.count == 1 }
      let representative = (single.isEmpty ? members : single).min { key($0) < key($1) }!
      for member in members {
        table[member[0], default: []].append(Equivalent(words: member, representative: representative))
      }
    }
    return table.mapValues { $0.sorted { $0.words.count > $1.words.count } }
  }()
}
