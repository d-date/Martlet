// Two lexers for crypto-API token scanning.
// C-family covers Go, Java, Kotlin, C#, C, C++, Objective-C, JavaScript, TypeScript.
// Python has its own comment and string syntax.

// Options that vary across C-family languages.
struct CFamilyLexerOptions: Sendable {
  /// Go raw strings `...` and JS/TS template literals `...`.
  var hasBacktickStrings: Bool = false
  /// Java/Kotlin/C# triple-quoted strings """...""".
  var hasTripleDoubleQuotedStrings: Bool = false
  /// C# verbatim strings @"..." (doubles the quote to escape).
  var hasVerbatimStrings: Bool = false
  /// C/C++/Java/Kotlin/Go/C# single-quote character literals.
  var hasCharLiterals: Bool = false
  /// JS/TS allow $ in identifiers.
  var hasDollarIdentifiers: Bool = false
  /// JS/TS template literals: backslash escapes and `${...}` interpolation (Go raw strings have neither).
  var hasTemplateLiterals: Bool = false
  /// JS/TS regex literals /pattern/flags (lexed and skipped, not captured as strings).
  var hasRegexLiterals: Bool = false

  static let go = CFamilyLexerOptions(hasBacktickStrings: true, hasCharLiterals: true)
  static let java = CFamilyLexerOptions(hasTripleDoubleQuotedStrings: true, hasCharLiterals: true)
  static let kotlin = CFamilyLexerOptions(hasTripleDoubleQuotedStrings: true, hasCharLiterals: true)
  // C# does have char literals: 'x', '"', etc.
  static let csharp = CFamilyLexerOptions(
    hasTripleDoubleQuotedStrings: true, hasVerbatimStrings: true, hasCharLiterals: true)
  static let javascript = CFamilyLexerOptions(
    hasBacktickStrings: true, hasCharLiterals: true, hasDollarIdentifiers: true, hasTemplateLiterals: true,
    hasRegexLiterals: true)
  static let c = CFamilyLexerOptions(hasCharLiterals: true)
}

// MARK: - C-family lexer

// JS keywords after which a `/` starts a regex literal rather than a division operator.
private let jsRegexKeywords: Set<String> = [
  "return", "typeof", "instanceof", "new", "delete", "throw", "in", "of",
  "yield", "await", "void", "case", "else", "do",
]

func tokenizeCFamily(_ source: String, options: CFamilyLexerOptions) -> [Token] {
  var tokens: [Token] = []
  let chars = Array(source.unicodeScalars)
  var i = 0
  var line = 1

  func peek(_ offset: Int = 1) -> Unicode.Scalar? {
    let j = i + offset
    return j < chars.count ? chars[j] : nil
  }

  func advance() {
    if i < chars.count {
      if chars[i] == "\n" { line += 1 }
      i += 1
    }
  }

  func currentChar() -> Unicode.Scalar? { i < chars.count ? chars[i] : nil }

  func readStringContent(terminator: Unicode.Scalar, raw: Bool) -> String {
    var content = ""
    while let c = currentChar(), c != terminator {
      if c == "\n" { line += 1 }
      if !raw && c == "\\" {
        advance()
        if let esc = currentChar() {
          switch esc {
          case "n": content += "\n"
          case "t": content += "\t"
          case "r": content += "\r"
          case "\"": content += "\""
          case "'": content += "'"
          case "\\": content += "\\"
          case "0": content += "\0"
          default: content.unicodeScalars.append(esc)
          }
          advance()
        }
      } else {
        content.unicodeScalars.append(c)
        advance()
      }
    }
    if currentChar() == terminator { advance() } // consume closing terminator
    return content
  }

  while i < chars.count {
    let c = chars[i]
    let startLine = line

    // Whitespace
    if c == "\n" { line += 1; i += 1; continue }
    if c.properties.isWhitespace { i += 1; continue }

    // Line comment //
    if c == "/" && peek() == "/" {
      while i < chars.count && chars[i] != "\n" { i += 1 }
      continue
    }

    // Block comment /* */
    if c == "/" && peek() == "*" {
      i += 2
      while i + 1 < chars.count {
        if chars[i] == "\n" { line += 1 }
        if chars[i] == "*" && chars[i + 1] == "/" { i += 2; break }
        i += 1
      }
      continue
    }

    // JS/TS regex literals /pattern/flags.
    // Heuristic: `/` starts a regex when the previous significant token is NOT an
    // identifier (non-keyword), number, `)`, or `]`.  Keywords like return/typeof/new
    // may precede a regex.
    if options.hasRegexLiterals && c == "/" && peek() != "/" && peek() != "*" {
      let prev = tokens.last
      let prevIsValue: Bool
      switch prev?.kind {
      case .identifier:
        prevIsValue = !jsRegexKeywords.contains(prev?.text ?? "")
      case .number:
        prevIsValue = true
      case .punctuation:
        // `x++ /` and `x-- /` divide: a postfix increment ends a value.
        let postfix = tokens.count >= 2 && (prev?.text == "+" || prev?.text == "-")
          && tokens[tokens.count - 2].text == prev?.text
        prevIsValue = prev?.text == ")" || prev?.text == "]" || postfix
      case .string:
        prevIsValue = true
      case nil:
        prevIsValue = false
      }
      if !prevIsValue {
        // Lex and discard the regex literal; it has no crypto content.
        i += 1 // skip opening /
        var inCharClass = false
        while i < chars.count {
          let rc = chars[i]
          if rc == "\n" { break } // regex cannot span lines
          if rc == "\\" { i += 2; continue } // skip escaped character
          if rc == "[" { inCharClass = true; i += 1; continue }
          if rc == "]" { inCharClass = false; i += 1; continue }
          if rc == "/" && !inCharClass { i += 1; break }
          i += 1
        }
        // Skip optional flags: g, i, m, s, u, y, v, d
        while i < chars.count {
          let fc = chars[i]
          if (fc >= "a" && fc <= "z") || (fc >= "A" && fc <= "Z") { i += 1 } else { break }
        }
        continue
      }
    }

    // C# verbatim strings: @"...", @$"...", $@"..."
    // All three forms use the same doubled-quote escape rule; interpolation is ignored for crypto scanning.
    if options.hasVerbatimStrings {
      let skipLen: Int
      if c == "@" && peek() == "\"" { skipLen = 2 }
      else if c == "@" && peek() == "$" && peek(2) == "\"" { skipLen = 3 }
      else if c == "$" && peek() == "@" && peek(2) == "\"" { skipLen = 3 }
      else { skipLen = 0 }
      if skipLen > 0 {
        i += skipLen
        var content = ""
        while i < chars.count {
          let ch = chars[i]
          if ch == "\n" { line += 1 }
          if ch == "\"" {
            i += 1
            if i < chars.count && chars[i] == "\"" {
              // doubled quote is an escaped quote in verbatim strings
              content += "\""
              i += 1
            } else {
              break
            }
          } else {
            content.unicodeScalars.append(ch)
            i += 1
          }
        }
        tokens.append(Token(kind: .string(content), text: "\"\(content)\"", line: startLine))
        continue
      }
    }

    // Triple-quoted strings """..."""
    if options.hasTripleDoubleQuotedStrings && c == "\"" && peek() == "\"" && peek(2) == "\"" {
      i += 3
      var content = ""
      while i + 2 < chars.count {
        if chars[i] == "\"" && chars[i + 1] == "\"" && chars[i + 2] == "\"" {
          i += 3
          break
        }
        if chars[i] == "\n" { line += 1 }
        content.unicodeScalars.append(chars[i])
        i += 1
      }
      tokens.append(Token(kind: .string(content), text: "\"\"\"\(content)\"\"\"", line: startLine))
      continue
    }

    // Regular double-quoted string "..."
    if c == "\"" {
      i += 1
      let content = readStringContent(terminator: "\"", raw: false)
      tokens.append(Token(kind: .string(content), text: "\"\(content)\"", line: startLine))
      continue
    }

    // Backtick strings: Go raw strings or JS/TS template literals
    if options.hasBacktickStrings && c == "`" {
      i += 1
      var content = ""
      var depth = 0
      while i < chars.count {
        let ch = chars[i]
        if ch == "\n" { line += 1 }
        if options.hasTemplateLiterals && ch == "\\" && i + 1 < chars.count {
          if chars[i + 1] == "\n" { line += 1 }
          content.unicodeScalars.append(ch)
          content.unicodeScalars.append(chars[i + 1])
          i += 2
          continue
        }
        if ch == "`" && depth == 0 { i += 1; break }
        // Track ${...} for template literals.  `${` together opens one depth level;
        // consuming both chars here prevents the standalone `{` check below from
        // double-counting the brace and leaving depth > 0 at the closing backtick.
        if options.hasTemplateLiterals && ch == "$" && i + 1 < chars.count && chars[i + 1] == "{" {
          depth += 1
          content.unicodeScalars.append(ch)
          content.unicodeScalars.append(chars[i + 1])
          i += 2
          continue
        }
        // Inside `${...}`, braces within quoted strings must not change depth.
        // shortcut: a nested template's own `${}` is skipped as plain text, upgrade if that shows up.
        if options.hasTemplateLiterals && depth > 0 && (ch == "'" || ch == "\"" || ch == "`") {
          content.unicodeScalars.append(ch)
          i += 1
          while i < chars.count {
            let q = chars[i]
            if q == "\n" { line += 1 }
            content.unicodeScalars.append(q)
            i += 1
            if q == "\\" && i < chars.count {
              content.unicodeScalars.append(chars[i])
              i += 1
            } else if q == ch {
              break
            }
          }
          continue
        }
        if options.hasTemplateLiterals && ch == "{" && depth > 0 { depth += 1 }
        if options.hasTemplateLiterals && ch == "}" && depth > 0 { depth -= 1 }
        content.unicodeScalars.append(ch)
        i += 1
      }
      tokens.append(Token(kind: .string(content), text: "`\(content)`", line: startLine))
      continue
    }

    // Single-quoted char/string literal '...'
    if options.hasCharLiterals && c == "'" {
      i += 1
      let content = readStringContent(terminator: "'", raw: false)
      tokens.append(Token(kind: .string(content), text: "'\(content)'", line: startLine))
      continue
    }

    // Identifier: [a-zA-Z_$][a-zA-Z0-9_$]*
    let isIdStart = (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c == "_"
      || (options.hasDollarIdentifiers && c == "$")
    if isIdStart {
      var text = ""
      while let ch = currentChar() {
        let cont = (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch == "_"
          || (options.hasDollarIdentifiers && ch == "$")
        if !cont { break }
        text.unicodeScalars.append(ch)
        i += 1
      }
      tokens.append(Token(kind: .identifier, text: text, line: startLine))
      continue
    }

    // Number: [0-9][0-9_xXa-fA-F.]*  (simplified; covers int and hex literals)
    if c >= "0" && c <= "9" {
      var text = ""
      while let ch = currentChar() {
        let isDigitChar = (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f") || (ch >= "A" && ch <= "F")
          || ch == "x" || ch == "X" || ch == "." || ch == "_" || ch == "L" || ch == "l"
        if !isDigitChar { break }
        text.unicodeScalars.append(ch)
        i += 1
      }
      tokens.append(Token(kind: .number, text: text, line: startLine))
      continue
    }

    // Punctuation: single character
    tokens.append(Token(kind: .punctuation, text: String(c), line: startLine))
    i += 1
  }

  return tokens
}

// MARK: - Python lexer

func tokenizePython(_ source: String) -> [Token] {
  var tokens: [Token] = []
  let chars = Array(source.unicodeScalars)
  var i = 0
  var line = 1

  func currentChar() -> Unicode.Scalar? { i < chars.count ? chars[i] : nil }
  func peek(_ offset: Int = 1) -> Unicode.Scalar? {
    let j = i + offset
    return j < chars.count ? chars[j] : nil
  }

  // Skip a string prefix (r, b, f, u, rb, br, etc.)
  func skipPrefix() {
    while let c = currentChar(), "rRbBfFuU".unicodeScalars.contains(c) {
      i += 1
    }
  }

  while i < chars.count {
    let c = chars[i]
    let startLine = line

    if c == "\n" { line += 1; i += 1; continue }
    if c.properties.isWhitespace { i += 1; continue }

    // Line comment #
    if c == "#" {
      while i < chars.count && chars[i] != "\n" { i += 1 }
      continue
    }

    // String prefix + triple or regular quote
    let isPrefix = "rRbBfFuU".unicodeScalars.contains(c)
    let nextIsQuote = isPrefix
      ? (i + 1 < chars.count && (chars[i + 1] == "\"" || chars[i + 1] == "'"))
      : false

    let quoteChar: Unicode.Scalar?
    if isPrefix && nextIsQuote {
      quoteChar = chars[i + 1]
    } else if c == "\"" || c == "'" {
      quoteChar = c
    } else {
      quoteChar = nil
    }

    if let q = quoteChar {
      let prefixLen = isPrefix ? 1 : 0
      let isRaw = isPrefix && ("rR".unicodeScalars.contains(c))
      i += prefixLen
      let isTriple = i + 2 < chars.count && chars[i] == q && chars[i + 1] == q && chars[i + 2] == q
      i += isTriple ? 3 : 1

      var content = ""
      if isTriple {
        while i + 2 < chars.count {
          if chars[i] == q && chars[i + 1] == q && chars[i + 2] == q { i += 3; break }
          if chars[i] == "\n" { line += 1 }
          content.unicodeScalars.append(chars[i])
          i += 1
        }
      } else {
        while let ch = currentChar(), ch != q && ch != "\n" {
          if !isRaw && ch == "\\" {
            i += 1
            if let esc = currentChar() {
              switch esc {
              case "n": content += "\n"
              case "t": content += "\t"
              case "r": content += "\r"
              case "\"": content += "\""
              case "'": content += "'"
              case "\\": content += "\\"
              case "0": content += "\0"
              default: content.unicodeScalars.append(esc)
              }
              i += 1
            }
          } else {
            content.unicodeScalars.append(ch)
            i += 1
          }
        }
        if currentChar() == q { i += 1 }
      }
      tokens.append(Token(kind: .string(content), text: "\"\(content)\"", line: startLine))
      continue
    }

    // Identifier: [a-zA-Z_][a-zA-Z0-9_]*
    if (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || c == "_" {
      var text = ""
      while let ch = currentChar() {
        let cont = (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch == "_"
        if !cont { break }
        text.unicodeScalars.append(ch)
        i += 1
      }
      tokens.append(Token(kind: .identifier, text: text, line: startLine))
      continue
    }

    // Number
    if c >= "0" && c <= "9" {
      var text = ""
      while let ch = currentChar() {
        let isDigitChar = (ch >= "0" && ch <= "9") || (ch >= "a" && ch <= "f") || (ch >= "A" && ch <= "F")
          || ch == "x" || ch == "X" || ch == "." || ch == "_"
        if !isDigitChar { break }
        text.unicodeScalars.append(ch)
        i += 1
      }
      tokens.append(Token(kind: .number, text: text, line: startLine))
      continue
    }

    // Punctuation
    tokens.append(Token(kind: .punctuation, text: String(c), line: startLine))
    i += 1
  }

  return tokens
}
