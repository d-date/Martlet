import Foundation
import Testing

@testable import MartletCatalogers

private func parse(_ xml: String) throws -> MavenPOM { try MavenPOM(parsing: Data(xml.utf8)) }

@Test func readsLicensesAndParent() throws {
  let pom = try parse(
    """
    \u{FEFF}<?xml version="1.0" encoding="UTF-8"?>
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <!-- <licenses><license><name>GPL-3.0-only</name></license></licenses> -->
      <parent>
        <groupId>com.example</groupId>
        <artifactId>parent</artifactId>
        <version>1.0</version>
        <relativePath/>
      </parent>
      <name>Not a license</name>
      <url>https://example.com</url>
      <licenses>
        <license>
          <name>
            Apache License, Version 2.0
          </name>
          <url><![CDATA[https://www.apache.org/licenses/LICENSE-2.0?a=1&b=<2>]]></url>
          <distribution>repo</distribution>
        </license>
        <license><name>BSD &amp; MIT &#x2013; &#34;quoted&#34;</name></license>
        <license/>
      </licenses>
    </project>
    """)
  #expect(
    pom.licenses == [
      MavenPOM.License(name: "Apache License, Version 2.0", url: "https://www.apache.org/licenses/LICENSE-2.0?a=1&b=<2>"),
      MavenPOM.License(name: "BSD & MIT \u{2013} \"quoted\""),
      MavenPOM.License(),
    ])
  #expect(pom.parent == MavenPOM.Parent(groupID: "com.example", artifactID: "parent", version: "1.0"))
}

@Test func prefixedNamesAndQuotedAttributes() throws {
  let pom = try parse(
    #"<m:project xmlns:m="urn:x" a='>'><m:licenses><m:license c="/>"><m:name>MIT</m:name></m:license></m:licenses></m:project>"#)
  #expect(pom.licenses == [MavenPOM.License(name: "MIT")])
  #expect(pom.parent == nil)
}

@Test(arguments: [
  "<?xml version=\"1.0\"?>\n<!-- a --><?pi x?><project><licenses><license><name>MIT</name></license></licenses></project>\n<!-- b -->\n<?pi y?>\n",
  "<project><!-- <!DOCTYPE project> --><licenses><license><name>MIT</name></license></licenses></project>",
  "<project><description><![CDATA[<!DOCTYPE project>]]></description><licenses><license><name>MIT</name></license></licenses></project>",
  #"<?xml-stylesheet href="encoding"?><project><licenses><license><name>MIT</name></license></licenses></project>"#,
])
func commentsPIsAndDOCTYPETextAroundTheFieldsAreRead(xml: String) throws {
  #expect(try parse(xml).licenses == [MavenPOM.License(name: "MIT")])
}

@Test(arguments: ["UTF-8", "utf-8", "ISO-8859-1", "US-ASCII"])
func asciiCompatibleEncodingIsRead(encoding: String) throws {
  let xml = "<?xml version=\"1.0\" encoding='\(encoding)'?><project><licenses><license><name>MIT</name></license></licenses></project>"
  #expect(try parse(xml).licenses == [MavenPOM.License(name: "MIT")])
}

@Test(arguments: [
  // In UTF-7, +AC0ALQA+- is "-->": the parser would end the comment there and read the DOCTYPE.
  #"<?xml version="1.0" encoding="UTF-7"?><!-- +AC0ALQA+- <!DOCTYPE project [<!ENTITY x "MIT">]> --><project/>"#,
  #"<?xml version="1.0" encoding="HZ-GB-2312"?><project/>"#, #"<?xml version="1.0" encoding?><project/>"#,
])
func otherDeclaredEncodingThrows(xml: String) {
  #expect(throws: CatalogerError.self) { try parse(xml) }
}

@Test func utf16WithoutABOMThrows() {
  let xml = #"<!DOCTYPE project [<!ENTITY x "MIT">]><project><licenses><license><name>&x;</name></license></licenses></project>"#
  let utf16LE = Data(xml.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
  #expect(throws: CatalogerError.self) { try MavenPOM(parsing: utf16LE) }
}

@Test func deeplyNestedPOMDoesNotStall() {
  let depth = 30_000
  let xml =
    "<project>" + String(repeating: "<a>", count: depth) + String(repeating: "</a>", count: depth)
    + "<licenses><license><name>MIT</name></license></licenses></project>"
  let start = ContinuousClock.now
  // The parser may read it or refuse it as too deep; either way it must finish.
  _ = try? parse(xml)
  #expect(ContinuousClock.now - start < .seconds(10))
}

@Test func licensesOutsideTheProjectAreIgnored() throws {
  let pom = try parse(
    "<project><profiles><profile><licenses><license><name>MIT</name></license></licenses></profile></profiles></project>")
  #expect(pom == MavenPOM())
}

@Test(arguments: [
  #"<!DOCTYPE project [<!ENTITY x "MIT">]><project><licenses><license><name>&x;</name></license></licenses></project>"#,
  "<project><licenses></project>", "<project><licenses>", "<project><name>a &nbsp; b</name></project>",
  "<project><name>a & b</name></project>", "<project><!-- open</project>", "<project", "<project></>",
  "<project></project><project><licenses><license><name>MIT</name></license></licenses></project>",
  "<project><licenses><license><name>&#+77;IT</name></license></licenses></project>",
  "<project><licenses><license><name>MIT</name><name>GPL-3.0-only</name></license></licenses></project>",
  "<project><licenses><license><name>GPL-3.0-only<b/>MIT</name></license></licenses></project>",
  "<project><parent><groupId>a</groupId></parent><parent><groupId>b</groupId></parent></project>",
  "<project><licenses><license><name>MIT</name></license></licenses></project>garbage",
  "garbage<project></project>", "<![CDATA[x]]><project></project>", "<project></project>&amp;",
  "<project><licenses><license><name bad=>MIT</name></license></licenses></project>",
  #"<a:project xmlns:a="x" xmlns:b="y"><a:licenses><a:license><a:name>MIT</b:name></a:license></a:licenses></a:project>"#,
  #"<project a="&foo;"></project>"#, #"<project a="<"></project>"#, #"<project a="1" a="2"></project>"#,
  "<project a=1></project>", #"<project a="1"b="2"></project>"#, #"<project></project a="1">"#,
  "<project a></project>", "<pom><licenses><license><name>MIT</name></license></licenses></pom>",
  " <?xml version=\"1.0\"?><project></project>", "<project></project><?xml version=\"1.0\"?>",
  "<?xml garbage?><project><licenses><license><name>MIT</name></license></licenses></project>",
  "<?xml version=1.0?><project><licenses><license><name>MIT</name></license></licenses></project>",
  "<project><licenses><license><name>MIT</name></license></licenses></project></martlet>garbage",
  "<project></project><![CDATA[ ]]>", "<project></project>&#32;", "<project></project>\u{A0}",
  "&#32;<project></project>", "\u{A0}<project></project>", "<![CDATA[ ]]><project></project>",
])
func malformedPOMThrows(xml: String) {
  #expect(throws: CatalogerError.self) { try parse(xml) }
}

@Test func nonUTF8Throws() {
  #expect(throws: CatalogerError.malformed("POM: not valid UTF-8")) { try MavenPOM(parsing: Data([0x3C, 0xFF, 0x3E])) }
}
