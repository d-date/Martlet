/// An SPDX license template compiled for whole-text matching against a word sequence.
///
/// The template's `<<beginOptional>>` / `<<endOptional>>` sections may be skipped, and each
/// `<<var;...;match="regex">>` consumes zero or more words whose space-joined text the regex matches.
/// Everything else must appear word for word, in order, with nothing before or after it.
struct LicenseTemplate: Sendable {
  // Regex<AnyRegexOutput> is not Sendable, but a compiled regex is never mutated after init.
  enum Pattern: @unchecked Sendable {
    /// `.+`, `.*` and `.{m,n}`: any words whose joined length is within the bounds.
    case wildcard(minChars: Int, maxChars: Int)
    case regex(Regex<AnyRegexOutput>)
    /// A pattern `Regex` cannot compile; it matches nothing.
    case never
  }

  enum Instruction: Sendable {
    case word(String)
    case variable(Pattern)
    /// The start of an optional section: either continue into it or jump to `skipTo`.
    case branch(skipTo: Int)
  }

  let id: String
  /// Words outside every optional section; a text lacking any of them cannot match.
  let requiredWords: Set<String>
  let instructions: [Instruction]
  /// Variables whose pattern did not compile.
  let uncompilableVariables: Int

  /// Longest joined text a regex variable is tried against.
  static let maxRegexInputChars = 1000

  init(id: String, source: String) {
    var parser = TemplateParser(source)
    self.id = id
    self.instructions = parser.compile()
    self.requiredWords = parser.requiredWords
    self.uncompilableVariables = parser.uncompilableVariables
  }

  private init(id: String, requiredWords: Set<String>, instructions: [Instruction], uncompilableVariables: Int) {
    self.id = id
    self.requiredWords = requiredWords
    self.instructions = instructions
    self.uncompilableVariables = uncompilableVariables
  }

  /// This template's text followed by `other`'s, as for `<license> WITH <exception>`.
  func followed(by other: LicenseTemplate) -> LicenseTemplate {
    let offset = instructions.count
    let shifted = other.instructions.map { instruction -> Instruction in
      if case .branch(let skipTo) = instruction { return .branch(skipTo: skipTo + offset) }
      return instruction
    }
    return LicenseTemplate(
      id: "\(id) WITH \(other.id)", requiredWords: requiredWords.union(other.requiredWords),
      instructions: instructions + shifted, uncompilableVariables: uncompilableVariables + other.uncompilableVariables)
  }

  /// Whether the whole of `words` is an instance of the template. Explores (instruction, word) states
  /// depth first and never revisits one, so the work is bounded by instructions × words (times the words
  /// a variable may span).
  func matches(_ words: [String]) -> Bool {
    let end = instructions.count
    let stride = words.count + 1
    var visited = Set<Int>()
    var stack = [(pc: 0, i: 0)]
    while let (pc, i) = stack.popLast() {
      if pc == end {
        if i == words.count { return true }
        continue
      }
      guard visited.insert(pc * stride + i).inserted else { continue }
      switch instructions[pc] {
      case .word(let word):
        if i < words.count && words[i] == word { stack.append((pc + 1, i + 1)) }
      case .branch(let skipTo):
        // Pushed last so entering the section is explored first.
        stack.append((skipTo, i))
        stack.append((pc + 1, i))
      case .variable(let pattern):
        // Pushed longest first so the shortest span is explored first.
        stack += Self.spans(of: pattern, in: words, from: i).reversed().map { (pc + 1, i + $0) }
      }
    }
    return false
  }

  /// The word counts, shortest first, that `pattern` can consume at `start`.
  private static func spans(of pattern: Pattern, in words: [String], from start: Int) -> [Int] {
    var spans: [Int] = []
    var joined = ""
    var length = 0  // joined.count, kept separately since String.count is linear
    var k = 0
    while true {
      switch pattern {
      case .never:
        return []
      case .wildcard(let minChars, let maxChars):
        if length > maxChars { return spans }
        if length >= minChars { spans.append(k) }
      case .regex(let regex):
        if length > maxRegexInputChars { return spans }
        if (try? regex.wholeMatch(in: joined)) != nil { spans.append(k) }
      }
      guard start + k < words.count else { return spans }
      let word = words[start + k]
      if k > 0 {
        joined += " "
        length += 1
      }
      // Wildcards only need the length.
      if case .regex = pattern { joined += word }
      length += word.count
      k += 1
    }
  }

  /// How many variables in the bundled license and exception templates did not compile.
  static var uncompilableVariableCount: Int {
    (templateRecords(licenseTemplateSource) + templateRecords(exceptionTemplateSource))
      .map { LicenseTemplate(id: $0.id, source: $0.text).uncompilableVariables }
      .reduce(0, +)
  }
}

/// Parses template markup into instructions.
private struct TemplateParser {
  private var rest: Substring
  private(set) var requiredWords: Set<String> = []
  private(set) var uncompilableVariables = 0

  init(_ source: String) { rest = source[...] }

  private enum Tag {
    case beginOptional
    case endOptional
    case variable(match: String?)
  }

  mutating func compile() -> [LicenseTemplate.Instruction] {
    var instructions: [LicenseTemplate.Instruction] = []
    // Indexes of the branches of the optional sections still open.
    var open: [Int] = []
    var text = ""
    func flushText() {
      for word in LicenseText.words(text, stripLeadingCopyright: false) {
        instructions.append(.word(word))
        if open.isEmpty { requiredWords.insert(word) }
      }
      text = ""
    }
    func close() {
      let branch = open.removeLast()
      instructions[branch] = .branch(skipTo: instructions.count)
    }
    while !rest.isEmpty {
      guard let tag = nextTag() else {
        text.append(rest.removeFirst())
        continue
      }
      flushText()
      switch tag {
      case .beginOptional:
        open.append(instructions.count)
        instructions.append(.branch(skipTo: -1))
      case .endOptional:
        // An unmatched end is ignored.
        if !open.isEmpty { close() }
      case .variable(let match):
        instructions.append(.variable(pattern(match)))
      }
    }
    flushText()
    // Sections left open end with the template.
    while !open.isEmpty { close() }
    return instructions
  }

  /// Consumes and returns the tag at the start of `rest`, if there is one. Tag names ignore case.
  private mutating func nextTag() -> Tag? {
    guard rest.hasPrefix("<<") else { return nil }
    func hasPrefix(_ prefix: String) -> Bool { rest.prefix(prefix.count).lowercased() == prefix.lowercased() }
    if hasPrefix("<<beginOptional>>") {
      rest = rest.dropFirst("<<beginOptional>>".count)
      return .beginOptional
    }
    if hasPrefix("<<endOptional>>") {
      rest = rest.dropFirst("<<endOptional>>".count)
      return .endOptional
    }
    // A variable runs to the first `">>`; its attributes may contain `>>`.
    guard hasPrefix("<<var;"), let close = rest.firstRange(of: "\">>") else { return nil }
    let body = rest[rest.index(rest.startIndex, offsetBy: "<<var;".count)..<close.lowerBound]
    rest = rest[close.upperBound...]
    // `match` is the last attribute: its value runs to the closing quote.
    guard let match = body.firstRange(of: "match=\"") else { return .variable(match: nil) }
    return .variable(match: String(body[match.upperBound...]))
  }

  private mutating func pattern(_ match: String?) -> LicenseTemplate.Pattern {
    guard let match else { return .wildcard(minChars: 0, maxChars: .max) }
    switch match {
    case ".+": return .wildcard(minChars: 1, maxChars: .max)
    case ".*": return .wildcard(minChars: 0, maxChars: .max)
    default: break
    }
    if let bounds = try? #/\.\{(\d+),(\d+)\}/#.wholeMatch(in: match), let min = Int(bounds.1), let max = Int(bounds.2) {
      return .wildcard(minChars: min, maxChars: max)
    }
    guard let regex = try? Regex(match).ignoresCase() else {
      uncompilableVariables += 1
      return .never
    }
    return .regex(regex)
  }
}
