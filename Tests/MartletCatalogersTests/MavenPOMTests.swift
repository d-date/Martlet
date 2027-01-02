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
])
func malformedPOMThrows(xml: String) {
  #expect(throws: CatalogerError.self) { try parse(xml) }
}

@Test func nonUTF8Throws() {
  #expect(throws: CatalogerError.malformed("POM: not valid UTF-8")) { try MavenPOM(parsing: Data([0x3C, 0xFF, 0x3E])) }
}
