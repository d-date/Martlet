@testable import MartletCrypto
import MartletCatalogers
import MartletModel
import Testing

@Suite struct TokenMatcherTests {

  private let path = RelativePath("test.go")

  private func tok(_ kind: Token.Kind, _ text: String, _ line: Int = 1) -> Token {
    Token(kind: kind, text: text, line: line)
  }

  // MARK: - matchPattern

  @Test func matchLiteralIdentifier() {
    let tokens = [tok(.identifier, "aes"), tok(.punctuation, "."), tok(.identifier, "NewCipher")]
    let result = matchPattern([.id("aes"), .punct("."), .id("NewCipher")], tokens: tokens, from: 0)
    #expect(result?.captures == [])
    #expect(result?.end == 3)
  }

  @Test func matchFailsOnWrongIdentifier() {
    let tokens = [tok(.identifier, "des"), tok(.punctuation, "."), tok(.identifier, "NewCipher")]
    let result = matchPattern([.id("aes"), .punct("."), .id("NewCipher")], tokens: tokens, from: 0)
    #expect(result == nil)
  }

  @Test func captureStringToken() {
    let tokens = [tok(.identifier, "getInstance"), tok(.punctuation, "("), tok(.string("AES/GCM/NoPadding"), "\"AES/GCM/NoPadding\"")]
    let result = matchPattern([.id("getInstance"), .punct("("), .captureString], tokens: tokens, from: 0)
    #expect(result?.captures == ["AES/GCM/NoPadding"])
  }

  @Test func captureIdToken() {
    let tokens = [tok(.identifier, "sha256"), tok(.punctuation, "."), tok(.identifier, "New")]
    let result = matchPattern([.captureId, .punct("."), .id("New")], tokens: tokens, from: 0)
    #expect(result?.captures == ["sha256"])
  }

  @Test func captureNumberToken() {
    let tokens = [tok(.identifier, "rsa"), tok(.punctuation, "."), tok(.identifier, "GenerateKey"), tok(.punctuation, "("), tok(.identifier, "rand"), tok(.punctuation, ","), tok(.number, "2048")]
    let result = matchPattern([.id("rsa"), .punct("."), .id("GenerateKey"), .punct("("), .any, .punct(","), .captureNumber], tokens: tokens, from: 0)
    #expect(result?.captures == ["2048"])
  }

  @Test func skipArgsConsumesBalancedParens() {
    let tokens = [
      tok(.identifier, "foo"), tok(.punctuation, "("),
      tok(.identifier, "a"), tok(.punctuation, ","), tok(.identifier, "b"),
      tok(.punctuation, ")"),
      tok(.punctuation, "."), tok(.identifier, "bar"),
    ]
    let result = matchPattern([.id("foo"), .skipArgs, .punct("."), .id("bar")], tokens: tokens, from: 0)
    #expect(result != nil)
    #expect(result?.captures == [])
  }

  @Test func skipArgsHandlesNestedParens() {
    let tokens = [
      tok(.identifier, "f"), tok(.punctuation, "("),
      tok(.identifier, "g"), tok(.punctuation, "("), tok(.identifier, "x"), tok(.punctuation, ")"),
      tok(.punctuation, ")"),
      tok(.identifier, "z"),
    ]
    let result = matchPattern([.id("f"), .skipArgs, .id("z")], tokens: tokens, from: 0)
    #expect(result != nil)
  }

  @Test func skipArgsAtTheEndRejectsAnUnterminatedArgumentList() {
    let tokens = [tok(.identifier, "f"), tok(.punctuation, "("), tok(.identifier, "x")]
    #expect(matchPattern([.id("f"), .skipArgs], tokens: tokens, from: 0) == nil)
  }

  @Test func skipArgConsumesOneArgumentUpToTheTopLevelComma() {
    // f(state->libctx, g(a, b), "x")
    let tokens = [
      tok(.identifier, "f"), tok(.punctuation, "("),
      tok(.identifier, "state"), tok(.punctuation, "->"), tok(.identifier, "libctx"), tok(.punctuation, ","),
      tok(.identifier, "g"), tok(.punctuation, "("), tok(.identifier, "a"), tok(.punctuation, ","),
      tok(.identifier, "b"), tok(.punctuation, ")"), tok(.punctuation, ","),
      tok(.string("x"), "\"x\""),
    ]
    let pattern: [PatternElement] = [.id("f"), .punct("("), .skipArg, .punct(","), .skipArg, .punct(","), .captureString]
    #expect(matchPattern(pattern, tokens: tokens, from: 0)?.captures == ["x"])
  }

  @Test func skipArgRejectsAnEmptyArgument() {
    let tokens = [tok(.identifier, "f"), tok(.punctuation, "("), tok(.punctuation, ","), tok(.string("x"), "\"x\"")]
    #expect(matchPattern([.id("f"), .punct("("), .skipArg, .punct(","), .captureString], tokens: tokens, from: 0) == nil)
  }

  @Test func skipArgStopsAtTheClosingParenthesis() {
    // f(a), "x" is not f(a, "x")
    let tokens = [
      tok(.identifier, "f"), tok(.punctuation, "("), tok(.identifier, "a"), tok(.punctuation, ")"),
      tok(.punctuation, ","), tok(.string("x"), "\"x\""),
    ]
    #expect(matchPattern([.id("f"), .punct("("), .skipArg, .punct(","), .captureString], tokens: tokens, from: 0) == nil)
  }

  @Test func anyMatchesOneToken() {
    let tokens = [tok(.identifier, "rand"), tok(.punctuation, "."), tok(.identifier, "Reader")]
    let result = matchPattern([.any, .punct("."), .any], tokens: tokens, from: 0)
    #expect(result != nil)
  }

  @Test func captureStringFailsOnIdentifier() {
    let tokens = [tok(.identifier, "sha256")]
    let result = matchPattern([.captureString], tokens: tokens, from: 0)
    #expect(result == nil)
  }

  // MARK: - matchTokens

  @Test func matchTokensReturnsEmptyForNoTokens() {
    let result = matchTokens(tokens: [], rules: [], path: path)
    #expect(result.assets.isEmpty)
    #expect(result.diagnostics.isEmpty)
  }

  @Test func matchTokensFindsAllOccurrences() {
    let source = "sha256.New()\nsha256.New()"
    let tokens = tokenizeCFamily(source, options: .go)
    let result = matchTokens(tokens: tokens, rules: goRules, path: path)
    // Both occurrences produce the same asset ID; CryptoInventory folds them.
    let inventory = CryptoInventory(result.assets)
    let sha256 = inventory.assets[Algorithms.hash(.sha256).id]
    #expect(sha256 != nil)
    #expect(sha256!.occurrences.count == 2)
  }

  @Test func matchTokensScansFromAllPositions() {
    // The pattern should match starting from token index 2.
    let tokens = [
      tok(.identifier, "other"), tok(.identifier, "code"),
      tok(.identifier, "aes"), tok(.punctuation, "."), tok(.identifier, "NewCipher"),
    ]
    let result = matchTokens(tokens: tokens, rules: goRules, path: path)
    #expect(result.assets.contains { $0.name.hasPrefix("AES") })
  }

  @Test func matchTokensDiagnosticForInsecureSkipVerify() {
    let source = "InsecureSkipVerify: true"
    let tokens = tokenizeCFamily(source, options: .go)
    let result = matchTokens(tokens: tokens, rules: goRules, path: path)
    #expect(result.diagnostics.contains { $0.severity == .warning })
  }
}
