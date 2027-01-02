import MartletCatalogers
import MartletModel

// Pattern element for matching tokens in a source file.
enum PatternElement: Sendable {
  /// Match an identifier with this exact text.
  case id(String)
  /// Match a punctuation token with this exact text.
  case punct(String)
  /// Match any string token; capture its content.
  case captureString
  /// Match any identifier token; capture its text.
  case captureId
  /// Match any number token; capture its text.
  case captureNumber
  /// Match any single token; capture its text.
  case captureAny
  /// Match a balanced argument list from ( to the closing ); consume all tokens including the parens.
  case skipArgs
  /// Match one non-empty argument: every token up to the next `,` or closing bracket outside nested
  /// brackets, which is left for the next element.
  case skipArg
  /// Match and discard exactly one token (any kind).
  case any
}

// A matching rule: a pattern and a function that produces crypto findings from captures.
struct TokenRule: Sendable {
  let pattern: [PatternElement]
  /// Called with (captures, startLine, filePath) when the pattern matches.
  let build: @Sendable ([String], Int, RelativePath) -> CryptoDetection
}

// MARK: - Core matcher

/// Try to match `pattern` starting at `tokens[start]`. Returns captures and end index on success.
func matchPattern(_ pattern: [PatternElement], tokens: [Token], from start: Int) -> (captures: [String], end: Int)? {
  var pi = 0
  var ti = start
  var captures: [String] = []

  while pi < pattern.count {
    guard ti < tokens.count else { return nil }
    let element = pattern[pi]
    let token = tokens[ti]

    switch element {
    case .id(let name):
      guard token.kind == .identifier, token.text == name else { return nil }
      pi += 1; ti += 1

    case .punct(let p):
      guard token.kind == .punctuation, token.text == p else { return nil }
      pi += 1; ti += 1

    case .captureString:
      guard case .string(let s) = token.kind else { return nil }
      captures.append(s)
      pi += 1; ti += 1

    case .captureId:
      guard token.kind == .identifier else { return nil }
      captures.append(token.text)
      pi += 1; ti += 1

    case .captureNumber:
      guard token.kind == .number else { return nil }
      captures.append(token.text)
      pi += 1; ti += 1

    case .captureAny:
      captures.append(token.text)
      pi += 1; ti += 1

    case .skipArgs:
      guard token.kind == .punctuation, token.text == "(" else { return nil }
      var depth = 1
      ti += 1
      while ti < tokens.count, depth > 0 {
        if tokens[ti].kind == .punctuation {
          if tokens[ti].text == "(" { depth += 1 }
          if tokens[ti].text == ")" { depth -= 1 }
        }
        ti += 1
      }
      // End of input before the closing parenthesis: the argument list is not terminated.
      guard depth == 0 else { return nil }
      pi += 1

    case .skipArg:
      var depth = 0
      let argStart = ti
      while ti < tokens.count {
        let t = tokens[ti]
        if t.kind == .punctuation {
          if ["(", "[", "{"].contains(t.text) { depth += 1 }
          if [")", "]", "}"].contains(t.text) {
            if depth == 0 { break }
            depth -= 1
          }
          if t.text == ",", depth == 0 { break }
        }
        ti += 1
      }
      guard ti > argStart else { return nil }
      pi += 1

    case .any:
      pi += 1; ti += 1
    }
  }

  return (captures, ti)
}

/// Scan `tokens` with every rule; return all matching findings merged into one detection.
func matchTokens(tokens: [Token], rules: [TokenRule], path: RelativePath) -> CryptoDetection {
  guard !tokens.isEmpty else { return CryptoDetection() }
  var assets: [CryptoAsset] = []
  var diagnostics: [Diagnostic] = []
  // Rule tables list the more specific pattern first (`RSA.Create(3072)` before `RSA.Create`), so at each
  // position only the first rule that finds something applies. A rule whose pattern matches but whose
  // builder rejects the captures (`hashlib.<name>(` for `hashlib.new(`) leaves the position to the next.
  for start in 0..<tokens.count {
    for rule in rules {
      guard let (captures, _) = matchPattern(rule.pattern, tokens: tokens, from: start) else { continue }
      let result = rule.build(captures, tokens[start].line, path)
      guard !result.assets.isEmpty || !result.diagnostics.isEmpty else { continue }
      assets += result.assets
      diagnostics += result.diagnostics
      break
    }
  }
  return CryptoDetection(assets: assets, diagnostics: diagnostics)
}

// MARK: - Convenience builder

func occ(_ path: RelativePath, _ line: Int, _ symbol: String) -> CryptoOccurrence {
  CryptoOccurrence(path: path, line: line, symbol: symbol)
}
