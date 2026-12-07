@testable import MartletCrypto
import Testing

@Suite struct TokenLexerTests {

  // MARK: - Basic tokenization

  @Test func identifierAndPunctuation() {
    let tokens = tokenizeCFamily("aes.NewCipher(key)", options: .go)
    #expect(tokens.map(\.text) == ["aes", ".", "NewCipher", "(", "key", ")"])
    #expect(tokens.map(\.kind) == [.identifier, .punctuation, .identifier, .punctuation, .identifier, .punctuation])
  }

  @Test func lineNumbersTracked() {
    let tokens = tokenizeCFamily("a\nb\nc", options: .c)
    #expect(tokens[0].line == 1)
    #expect(tokens[1].line == 2)
    #expect(tokens[2].line == 3)
  }

  @Test func lineCommentDropped() {
    let tokens = tokenizeCFamily("a // secret\nb", options: .c)
    #expect(tokens.map(\.text) == ["a", "b"])
  }

  @Test func blockCommentDropped() {
    let tokens = tokenizeCFamily("a /* comment */ b", options: .c)
    #expect(tokens.map(\.text) == ["a", "b"])
  }

  @Test func blockCommentMultilineDropped() {
    let tokens = tokenizeCFamily("a /*\nline2\nline3\n*/ b", options: .c)
    #expect(tokens.map(\.text) == ["a", "b"])
    // Line counting continues after the comment.
    #expect(tokens[1].line == 4)
  }

  @Test func doubleQuotedStringKept() {
    let tokens = tokenizeCFamily(#"getInstance("AES/GCM/NoPadding")"#, options: .java)
    let stringToken = tokens.first { $0.stringContent != nil }
    #expect(stringToken?.stringContent == "AES/GCM/NoPadding")
  }

  @Test func stringEscapesDecoded() {
    let tokens = tokenizeCFamily(#""hello\nworld""#, options: .c)
    #expect(tokens.first?.stringContent == "hello\nworld")
  }

  @Test func identifierInStringNotTokenized() {
    // The word "secret" inside a string must NOT become an identifier token.
    let tokens = tokenizeCFamily(#""secret""#, options: .c)
    let ids = tokens.filter { $0.kind == .identifier }
    #expect(ids.isEmpty)
  }

  @Test func number() {
    let tokens = tokenizeCFamily("rsa.GenerateKey(rand, 2048)", options: .go)
    let nums = tokens.filter { $0.kind == .number }
    #expect(nums.count == 1)
    #expect(nums[0].text == "2048")
  }

  // MARK: - Go raw strings

  @Test func goRawBacktickString() {
    let tokens = tokenizeCFamily("`raw string`", options: .go)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "raw string")
  }

  @Test func goRawBacktickStringWithNewline() {
    let tokens = tokenizeCFamily("`line1\nline2`", options: .go)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "line1\nline2")
    // Line after the raw string should be line 2.
    let after = tokenizeCFamily("`multi\nline`\nafter", options: .go)
    #expect(after.last?.line == 3)
  }

  // MARK: - Java/Kotlin triple-quoted strings

  @Test func javaTripleQuotedString() {
    let tokens = tokenizeCFamily(#""""AES/GCM/NoPadding""""#, options: .java)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "AES/GCM/NoPadding")
  }

  // MARK: - C# verbatim strings

  @Test func csharpVerbatimString() {
    let tokens = tokenizeCFamily(#"@"hello ""world"""#, options: .csharp)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == #"hello "world""#)
  }

  // MARK: - Single-quote char literals

  @Test func singleQuoteCharLiteral() {
    let tokens = tokenizeCFamily("'A'", options: .c)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "A")
  }

  // MARK: - Python lexer

  @Test func pythonHashCommentDropped() {
    let tokens = tokenizePython("a # comment\nb")
    #expect(tokens.map(\.text) == ["a", "b"])
  }

  @Test func pythonSingleQuoteString() {
    let tokens = tokenizePython("hashlib.sha256('data')")
    let str = tokens.first { $0.stringContent != nil }
    #expect(str?.stringContent == "data")
  }

  @Test func pythonDoubleQuoteString() {
    let tokens = tokenizePython(#"hashlib.new("sha256")"#)
    let str = tokens.first { $0.stringContent != nil }
    #expect(str?.stringContent == "sha256")
  }

  @Test func pythonTripleSingleQuoteString() {
    let tokens = tokenizePython("'''hello\nworld'''")
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "hello\nworld")
  }

  @Test func pythonTripleDoubleQuoteString() {
    let tokens = tokenizePython(#""""sha256""""#)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "sha256")
  }

  @Test func pythonStringPrefixes() {
    // b"...", r"...", f"..." — prefix is stripped, content kept.
    let b = tokenizePython(#"b"bytes""#)
    #expect(b.first?.stringContent == "bytes")
    let r = tokenizePython(#"r"raw""#)
    #expect(r.first?.stringContent == "raw")
  }

  @Test func pythonIdentifiersMapped() {
    let tokens = tokenizePython("hashlib.sha256()")
    let ids = tokens.filter { $0.kind == .identifier }
    #expect(ids.map(\.text) == ["hashlib", "sha256"])
  }

  @Test func pythonLineNumbers() {
    let tokens = tokenizePython("a\n# comment\nb")
    #expect(tokens[0].line == 1)
    #expect(tokens[1].line == 3)
  }

  // MARK: - JS/TS template literals

  @Test func jsTemplateLiteralKeptAsString() {
    let tokens = tokenizeCFamily("`sha256`", options: .javascript)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "sha256")
  }

  // F1: template literal with ${…} — depth must not double-count the `{` in `${`
  @Test func jsTemplateLiteralWithInterpolationClosingBacktickSeen() {
    // The backtick after `${name}` must be treated as the closing backtick, not string content.
    let tokens = tokenizeCFamily("`hello ${name}`", options: .javascript)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent?.hasPrefix("hello ") == true)
  }

  @Test func jsTemplateLiteralWithInterpolationFollowedByOtherTokens() {
    // Tokens after the closing backtick must be lexed normally.
    let src = "`hello ${name}`\nvar x = 1"
    let tokens = tokenizeCFamily(src, options: .javascript)
    // first is the template literal, then `var`, `x`, `=`, `1`
    #expect(tokens.first?.stringContent != nil)
    #expect(tokens.dropFirst().map(\.kind).contains(.identifier))
  }

  @Test func jsTemplateInterpolationBraceInQuotedStringDoesNotChangeDepth() {
    for src in [
      "const s = `hello ${\"{\"}`; crypto.createHash('sha256');",
      "const s = `hello ${'}'}`; crypto.createHash('sha256');",
    ] {
      let tokens = tokenizeCFamily(src, options: .javascript)
      #expect(tokens.contains { $0.text == "createHash" })
      #expect(tokens.contains { $0.stringContent == "sha256" })
    }
  }

  @Test func jsStringBeforeSlashIsDivisionNotRegex() {
    let tokens = tokenizeCFamily("const n = '8' / 2; crypto.createHash('sha256');", options: .javascript)
    #expect(tokens.contains { $0.text == "createHash" })
    #expect(tokens.contains { $0.stringContent == "sha256" })
  }

  @Test func jsTemplateLiteralEscapedBacktickDoesNotTerminate() {
    let tokens = tokenizeCFamily("`a \\` b`; crypto.createHash('md5');", options: .javascript)
    #expect(tokens.first?.stringContent == "a \\` b")
    #expect(tokens.contains { $0.text == "createHash" })
  }

  @Test func goRawStringWithDollarBraceEndsAtNextBacktick() {
    let tokens = tokenizeCFamily("x := `${`\nsha256.Sum256(d)", options: .go)
    #expect(tokens.first { $0.stringContent != nil }?.stringContent == "${")
    #expect(tokens.contains { $0.text == "Sum256" })
  }

  @Test func goRawStringBackslashIsLiteral() {
    let tokens = tokenizeCFamily("`a\\`\nsha256.Sum256(d)", options: .go)
    #expect(tokens.first?.stringContent == "a\\")
    #expect(tokens.contains { $0.text == "Sum256" })
  }

  // F2a: C# char literals — `'"'` must be a char literal, not break the double-quote handler
  @Test func csharpCharLiteralDoesNotBreakSubsequentTokens() {
    // s.Split('"') — the `'"'` is a char literal, then `)` and `;` are punct
    let tokens = tokenizeCFamily("s.Split('\"');", options: .csharp)
    // Should NOT produce a string token that swallows `)` and `;`
    let stringTokens = tokens.filter { $0.stringContent != nil }
    // The char literal `"` should be one string token with content `"`
    #expect(stringTokens.count == 1)
    #expect(stringTokens.first?.stringContent == "\"")
    // `)` must still be a punctuation token
    #expect(tokens.last?.text == ";")
  }

  // F2b: C# interpolated verbatim strings @$"..." and $@"..."
  @Test func csharpInterpolatedVerbatimStringAtDollar() {
    let tokens = tokenizeCFamily(#"@$"hello""#, options: .csharp)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "hello")
  }

  @Test func csharpInterpolatedVerbatimStringDollarAt() {
    let tokens = tokenizeCFamily(#"$@"hello""#, options: .csharp)
    #expect(tokens.count == 1)
    #expect(tokens[0].stringContent == "hello")
  }

  // F3: JS regex literals must not be misread as division or comment start
  @Test func jsRegexLiteralAfterOpenParenSkipped() {
    // /"/g — a regex literal inside a function call; the `"` is part of the regex, not a string
    let tokens = tokenizeCFamily("s.replace(/\"/g, \"&quot;\")", options: .javascript)
    // The first string token should be `&quot;`, not something that swallows the whole line
    let strings = tokens.compactMap(\.stringContent)
    #expect(strings.contains("&quot;"))
  }

  @Test func jsRegexUrlPatternNotComment() {
    // /https?:\/\// must not start a line comment
    let tokens = tokenizeCFamily("var re = /https?:\\/\\//;", options: .javascript)
    // Everything up to `;` should be lexed; the regex is skipped cleanly
    #expect(tokens.last?.text == ";")
  }

  @Test func jsRegexLiteralAfterEqualsSign() {
    let tokens = tokenizeCFamily("var re = /abc/gi;", options: .javascript)
    // regex is skipped; `;` and identifiers before/after are lexed
    let texts = tokens.map(\.text)
    #expect(texts.contains("re"))
    #expect(texts.contains(";"))
  }
}
