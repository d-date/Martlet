import MartletCatalogers
import MartletModel

// Which lexer a TokenCryptoDetector uses.
enum LexerKind: Sendable {
  case cFamily(CFamilyLexerOptions)
  case python
}

/// Finds crypto API use in sources of languages Martlet does not parse, by matching token patterns.
public struct TokenCryptoDetector: CryptoDetector {
  public let name: String
  let extensions: Set<String>
  let rules: [TokenRule]
  let lexerKind: LexerKind
  /// Rules that only apply when the given import-path string token appears in the file.
  /// ponytail: single-pass scan; covers only string-literal imports (the common Go/Python form).
  let importGatedRules: [(importPath: String, rules: [TokenRule])]
  /// Rewrites the token stream before matching (resolves imported names to their qualified form).
  let tokenTransform: (@Sendable ([Token]) -> [Token])?

  init(
    name: String, extensions: Set<String>, rules: [TokenRule], lexerKind: LexerKind,
    importGatedRules: [(importPath: String, rules: [TokenRule])] = [],
    tokenTransform: (@Sendable ([Token]) -> [Token])? = nil
  ) {
    self.name = name
    self.extensions = extensions
    self.rules = rules
    self.lexerKind = lexerKind
    self.importGatedRules = importGatedRules
    self.tokenTransform = tokenTransform
  }

  public static let all: [TokenCryptoDetector] = [
    .go, .java, .kotlin, .csharp, .python, .javascript, .c,
  ]

  public func accepts(_ path: RelativePath) -> Bool {
    guard let dot = path.lastComponent.lastIndex(of: ".") else { return false }
    return extensions.contains(String(path.lastComponent[path.lastComponent.index(after: dot)...]).lowercased())
  }

  public func detect(_ file: InputFile) -> CryptoDetection {
    let source = String(decoding: file.data, as: UTF8.self)
    var tokens: [Token]
    switch lexerKind {
    case .cFamily(let opts): tokens = tokenizeCFamily(source, options: opts)
    case .python: tokens = tokenizePython(source)
    }
    if let tokenTransform { tokens = tokenTransform(tokens) }
    var effectiveRules = rules
    for (importPath, gated) in importGatedRules {
      // An aliased import (`crand "crypto/rand"`) does not bind the package's own name.
      let importedUnaliased = tokens.indices.contains { i in
        guard case .string(let s) = tokens[i].kind, s == importPath else { return false }
        guard i > 0, case .identifier = tokens[i - 1].kind else { return true }
        return tokens[i - 1].text == "import"
      }
      if importedUnaliased {
        effectiveRules += gated
      }
    }
    return matchTokens(tokens: tokens, rules: effectiveRules, path: file.path)
  }
}

// MARK: - Per-language detector instances

extension TokenCryptoDetector {
  static let go = TokenCryptoDetector(
    name: "go",
    extensions: ["go"],
    rules: goRules,
    lexerKind: .cFamily(.go),
    // rand.Read exists in both crypto/rand and math/rand; only emit OS-CSPRNG when
    // the file imports crypto/rand.
    importGatedRules: [("crypto/rand", [goRandReadRule])])

  static let java = TokenCryptoDetector(
    name: "java",
    extensions: ["java"],
    rules: javaRules,
    lexerKind: .cFamily(.java))

  static let kotlin = TokenCryptoDetector(
    name: "kotlin",
    extensions: ["kt", "kts"],
    rules: javaRules,
    lexerKind: .cFamily(.kotlin))

  static let csharp = TokenCryptoDetector(
    name: "csharp",
    extensions: ["cs"],
    rules: csharpRules,
    lexerKind: .cFamily(.csharp))

  static let python = TokenCryptoDetector(
    name: "python",
    extensions: ["py"],
    rules: pythonRules,
    lexerKind: .python)

  static let javascript = TokenCryptoDetector(
    name: "javascript",
    extensions: ["js", "mjs", "cjs", "jsx", "ts", "tsx"],
    rules: jsRules,
    lexerKind: .cFamily(.javascript),
    tokenTransform: resolveNodeCryptoImports)

  static let c = TokenCryptoDetector(
    name: "c",
    extensions: ["c", "h", "cc", "cpp", "cxx", "hpp", "m", "mm"],
    rules: cRules,
    lexerKind: .cFamily(.c))
}
