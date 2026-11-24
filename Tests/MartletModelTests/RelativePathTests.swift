import Testing

@testable import MartletModel

@Suite struct RelativePathTests {
  @Test func normalizesSeparatorsAndUnicode() {
    #expect(RelativePath(#".\apps\日本語 App\Package.resolved"#).string == "apps/日本語 App/Package.resolved")
    #expect(RelativePath("Package.resolved").directory == RelativePath("."))
    #expect(RelativePath("App/../Lib").string == "Lib")
    #expect(RelativePath("../x").string == "../x")
  }

  @Test func foldsDotsAndNFC() {
    #expect(RelativePath("a/./b").string == "a/b")
    #expect(RelativePath("./a").string == "a")
    #expect(RelativePath("a/../../x").string == "../x")
    #expect(RelativePath("e\u{301}/f") == RelativePath("\u{e9}/f"))
    #expect(RelativePath("").string == ".")
  }

  @Test func edgeCases() {
    #expect(RelativePath("a/..").string == ".")
    #expect(RelativePath("..").string == "..")
    #expect(RelativePath("../..").string == "../..")
    #expect(RelativePath("a/b/").string == "a/b")
  }

  @Test func appendingAndDirectory() {
    #expect(RelativePath("a").appending(RelativePath("b/c")).string == "a/b/c")
    #expect(RelativePath(".").appending(RelativePath("b")).string == "b")
    #expect(RelativePath("a/b/c").directory.string == "a/b")
    #expect(RelativePath(".").directory.string == ".")
  }
}
