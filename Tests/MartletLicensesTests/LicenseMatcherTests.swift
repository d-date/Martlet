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

// GPL-2.0-only and -or-later have the same template text. GPL-3.0-or-later's template spells a URL in a
// regex that never matches punctuation-free words, so only GPL-3.0-only matches its text; the text alone
// cannot tell the two apart, so that is ambiguous too.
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

@Test func equivalentWordsAreFolded() {
  #expect(
    LicenseText.words("Licence to sub-license & sub license", stripLeadingCopyright: false)
      == LicenseText.words("license to sublicense and sublicense", stripLeadingCopyright: false))
}
