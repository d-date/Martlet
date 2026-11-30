import Foundation
import Testing

@testable import MartletLicenses

/// Reads `Tests/Fixtures/licenses/<name>`, located via `#filePath` so no test resources are needed.
func licenseFixture(_ name: String, filePath: String = #filePath) throws -> Data {
  let fixtures = URL(fileURLWithPath: filePath)
    .deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("Fixtures/licenses", isDirectory: true)
  return try Data(contentsOf: fixtures.appendingPathComponent(name))
}

@Test(arguments: [
  ("swift-argument-parser.LICENSE.txt", "Apache-2.0 WITH Swift-exception"),
  ("swift-nio.LICENSE.txt", "Apache-2.0"), ("Yams.LICENSE", "MIT"), ("PathKit.LICENSE", "BSD-2-Clause"),
])
func identifiesRealLicenseFiles(file: String, expected: String) throws {
  #expect(LicenseMatcher.identify(try licenseFixture(file)) == expected)
}

@Test func variantTitleIsNotGuessed() throws {
  #expect(LicenseMatcher.identify(try licenseFixture("LegibleError.LICENSE")) == nil)
}

// An `-only` / `-or-later` pair shares the license text, so its text matches both templates.
@Test(arguments: ["GPL-2.0-only.txt", "GPL-3.0-or-later.txt"])
func identicalTemplatesAreAmbiguous(file: String) throws {
  #expect(LicenseMatcher.identify(try licenseFixture(file)) == nil)
}

@Test func httpAndHttpsAreEquivalent() {
  #expect(
    LicenseText.words("see http://example.org", stripLeadingCopyright: false)
      == LicenseText.words("see https://example.org", stripLeadingCopyright: false))
}

@Test func leadingCopyrightLinesAreIgnored() throws {
  let apache = try licenseFixture("swift-nio.LICENSE.txt")
  #expect(LicenseMatcher.identify(Data("Copyright 2024 Example Inc.\n(c) 2025 Other\n\n".utf8) + apache) == "Apache-2.0")
}

@Test func trailingExtraTextIsNotAMatch() throws {
  #expect(LicenseMatcher.identify(try licenseFixture("Yams.LICENSE") + Data("\nAlso, you owe me a beer.\n".utf8)) == nil)
}

@Test func crlfAndBOMStillMatch() throws {
  let lf = String(decoding: try licenseFixture("Yams.LICENSE"), as: UTF8.self)
  #expect(LicenseMatcher.identify(Data([0xEF, 0xBB, 0xBF]) + Data(lf.replacing("\n", with: "\r\n").utf8)) == "MIT")
}

@Test func invalidUTF8DoesNotCrash() { #expect(LicenseMatcher.identify(Data([0xFF, 0xFE, 0x00, 0xC3])) == nil) }

@Test(.timeLimit(.minutes(1))) func largeNonLicenseTextIsRejected() {
  #expect(LicenseMatcher.identify(String(repeating: "permission is hereby granted copyright software ", count: 20_000)) == nil)
}

@Test func everyBundledVarPatternCompiles() { #expect(LicenseTemplate.uncompilableVariableCount == 0) }

@Test func optionalAndVariableSemantics() {
  let t = LicenseTemplate(
    id: "T",
    source: #"<<beginOptional>>Title<<endOptional>> Hello <<var;name="x";original="";match=".{0,10}">> world <<var;name="y";original="are";match="are|is">> ok"#
  )
  #expect(t.matches(LicenseText.words("hello world is ok", stripLeadingCopyright: false)))
  #expect(t.matches(LicenseText.words("Title. Hello, big world are ok", stripLeadingCopyright: false)))
  #expect(!t.matches(LicenseText.words("hello world was ok", stripLeadingCopyright: false)))
}

// Each SPDX text has a variable whose pattern spells punctuation (Apache-1.1 `name\(s\)`, BlueOak
// `\[Notices\]\(\#notices\)`, CC-BY-4.0 `-{1,2}`) or a `.+` blank filled with underscores (MPL-1.1).
// MPL-2.0-no-copyleft-exception has MPL-2.0's text (the notice that differs is in each source file), so
// it is not bundled and MPL-2.0's text concludes MPL-2.0.
@Test func mpl20TextIsMPL20() throws {
  #expect(LicenseMatcher.identify(try licenseFixture("MPL-2.0.txt")) == "MPL-2.0")
}

@Test(arguments: ["Apache-1.1", "BlueOak-1.0.0", "CC-BY-4.0", "MPL-1.1"])
func identifiesTextsWhoseVariablesSpellPunctuation(id: String) throws {
  #expect(LicenseMatcher.identify(try licenseFixture("\(id).txt")) == id)
}

@Test func variablePatternsIgnorePunctuationLikeTheText() {
  func matches(_ pattern: String, _ text: String) -> Bool {
    LicenseTemplate(id: "T", source: #"a <<var;name="v";original="";match=""# + pattern + #"">> b"#)
      .matches(LicenseText.words(text, stripLeadingCopyright: false))
  }
  #expect(matches(#"name\(s\)|name"#, "a name(s) b"))
  #expect(matches("-{1,2}", "a -- b"))
  #expect(matches(#":[ \t]{1,10}wiki\.example\.org/For_licensors|\."#, "a: wiki.example.org/For_licensors b"))
  #expect(matches(".+", "a ____ b"))
  #expect(matches("GNU GENERAL PUBLIC LICENSE|", "a GNU General Public Licence b"))
  #expect(!matches(#"name\(s\)|name"#, "a title b"))
}

@Test func equivalentWordsAreFolded() {
  #expect(
    LicenseText.words("Licence to sub-license & sub license", stripLeadingCopyright: false)
      == LicenseText.words("license to sublicense and sublicense", stripLeadingCopyright: false))
}
