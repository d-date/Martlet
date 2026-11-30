/// An SPDX license template compiled for whole-text matching against a word sequence.
///
/// The template's `<<beginOptional>>` / `<<endOptional>>` sections may be skipped, and each
/// `<<var;...;match="regex">>` consumes zero or more words whose space-joined text the regex matches.
/// Everything else must appear word for word, in order, with nothing before or after it.
///
/// A variable sees the same punctuation-free words as the rest of the template, so its pattern is read
/// that way too: punctuation and whitespace in it match a word break or nothing, its words are folded like
/// the text's, and no variable demands a minimum length (a blank such as `[___]` leaves no words).
struct LicenseTemplate: Sendable {
  // Regex<AnyRegexOutput> is not Sendable, but a compiled regex is never mutated after init.
  enum Pattern: @unchecked Sendable {
    /// `.+`, `.*` and `.{m,n}`: any words whose joined length is at most `maxChars`.
    case wildcard(maxChars: Int)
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
      case .wildcard(let maxChars):
        if length > maxChars { return spans }
        spans.append(k)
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
    guard let match, match != ".+", match != ".*" else { return .wildcard(maxChars: .max) }
    if let bounds = try? #/\.\{\d+,(\d+)\}/#.wholeMatch(in: match), let max = Int(bounds.1) {
      return .wildcard(maxChars: max)
    }
    guard let regex = try? Regex(WordPattern.rewrite(match)).ignoresCase() else {
      uncompilableVariables += 1
      return .never
    }
    return .regex(regex)
  }
}

/// Rewrites a variable's regex to run on the space-joined words `LicenseText.words` makes, the way that
/// function rewrites text: letters and digits are kept, folded like the text's words when they form a
/// whole word; whitespace, punctuation and escaped punctuation (`\s`, `\.`, `[ \t]`, `-`, `,`) become
/// an optional space, since the text keeps at most a word break for them; `&` reads as `and` and `©` as
/// `c`. Groups, alternation, quantifiers, `.` and classes holding letters or digits are kept as written.
enum WordPattern {
  private enum Token: Equatable {
    case letter(Character)
    case separator
    /// Kept as written: a group, `|`, `.`, an anchor, `\d`-style escape or a class with word characters.
    case structure(String)
    case quantifier(String)

    var isQuantifier: Bool {
      if case .quantifier = self { return true }
      return false
    }
  }

  static func rewrite(_ pattern: String) -> String {
    let tokens = tokenize(Array(pattern))
    var out = ""
    var i = 0
    while i < tokens.count {
      guard case .letter = tokens[i] else {
        switch tokens[i] {
        case .separator:
          // The text never has two spaces in a row, so a run of separators, however quantified, is one
          // optional space. Collapsing it also keeps `\s+.+\s+` from backtracking exponentially.
          while i + 1 < tokens.count, tokens[i + 1] == .separator || tokens[i + 1].isQuantifier { i += 1 }
          out += " ?"
        case .structure(let s), .quantifier(let s): out += s
        case .letter: break
        }
        i += 1
        continue
      }
      var end = i
      var run = ""
      while end < tokens.count, case .letter(let c) = tokens[end] {
        run.append(c)
        end += 1
      }
      // Fold only a whole word: one no quantifier, class or escape reaches into. A quantified separator
      // still opens a word; a quantified group does not.
      let before = tokens[..<i].last { !$0.isQuantifier }
      let opensWord =
        i == 0 || [.structure("("), .structure("(?:"), .structure("|")].contains(tokens[i - 1]) || before == .separator
      let closesWord = end == tokens.count || [.separator, .structure(")"), .structure("|")].contains(tokens[end])
      out += opensWord && closesWord ? LicenseText.folding([run]).joined(separator: " ") : run
      i = end
    }
    return out
  }

  private static func tokenize(_ p: [Character]) -> [Token] {
    var tokens: [Token] = []
    var i = 0
    while i < p.count {
      let c = p[i]
      switch c {
      case "\\":
        guard i + 1 < p.count else { return tokens + [.separator] }
        let e = p[i + 1]
        tokens.append(isSpaceEscape(e) || !(e.isLetter || e.isNumber) ? .separator : .structure("\\\(e)"))
        i += 2
      case "[":
        var j = i + 1
        if j < p.count, p[j] == "^" { j += 1 }
        if j < p.count, p[j] == "]" { j += 1 }
        while j < p.count, p[j] != "]" { j += p[j] == "\\" ? 2 : 1 }
        let body = Array(p[(i + 1)..<min(j, p.count)])
        let whole = String(p[i...min(j, p.count - 1)])
        tokens.append(body.first != "^" && !hasWordCharacter(body) ? .separator : .structure(whole))
        i = j + 1
      case "(":
        if p[i...].starts(with: "(?:") {
          tokens.append(.structure("(?:"))
          i += 3
        } else {
          tokens.append(.structure("("))
          i += 1
        }
      case ")", "|", ".", "^", "$":
        tokens.append(.structure(String(c)))
        i += 1
      case "?", "*", "+":
        var q = String(c)
        if i + 1 < p.count, p[i + 1] == "?" || p[i + 1] == "+" {
          q.append(p[i + 1])
          i += 1
        }
        tokens.append(.quantifier(q))
        i += 1
      case "{":
        let close = p[i...].firstIndex(of: "}")
        if let close, p[(i + 1)..<close].allSatisfy({ $0.isASCII && ($0.isNumber || $0 == ",") }), close > i + 1 {
          tokens.append(.quantifier(String(p[i...close])))
          i = close + 1
        } else {
          tokens.append(.separator)
          i += 1
        }
      case "&":
        tokens += [.separator, .letter("a"), .letter("n"), .letter("d"), .separator]
        i += 1
      case "©":
        tokens += [.separator, .letter("c"), .separator]
        i += 1
      default:
        tokens.append(c.isLetter || c.isNumber ? .letter(Character(c.lowercased())) : .separator)
        i += 1
      }
    }
    return tokens
  }

  /// `\s`, `\t`, `\n`, `\r` and `\f`: whitespace, which the text keeps only as a word break.
  private static func isSpaceEscape(_ e: Character) -> Bool { "stnrf".contains(e) }

  private static func hasWordCharacter(_ body: [Character]) -> Bool {
    var i = 0
    while i < body.count {
      if body[i] == "\\" {
        if i + 1 < body.count, body[i + 1].isLetter || body[i + 1].isNumber, !isSpaceEscape(body[i + 1]) { return true }
        i += 2
      } else {
        if body[i].isLetter || body[i].isNumber { return true }
        i += 1
      }
    }
    return false
  }
}
