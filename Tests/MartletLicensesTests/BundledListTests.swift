import Testing

@testable import MartletLicenses

@Test func bundlesListVersion() { #expect(spdxLicenseListVersion == "3.27.0") }

@Test func bundlesTheCuratedTemplates() {
  let licenses = templateRecords(licenseTemplateSource)
  let exceptions = templateRecords(exceptionTemplateSource)
  // The curated license list (plan R3) without MPL-2.0-no-copyleft-exception, whose text is MPL-2.0's.
  #expect(licenses.count == 59)
  #expect(!licenses.contains { $0.id == "MPL-2.0-no-copyleft-exception" })
  #expect(exceptions.count == 5)
  #expect(licenses.map(\.id) == licenses.map(\.id).sorted())
  #expect(licenses.contains { $0.id == "MIT" } && exceptions.contains { $0.id == "Swift-exception" })
  #expect(!licenses.contains { $0.id == "GPL-2.0" })  // deprecated
}

@Test func idListsStayPublic() {
  #expect(spdxLicenseIDs.contains("apache-2.0") && spdxExceptionIDs.contains("swift-exception"))
}

@Test func bundlesEquivalentWords() { #expect(equivalentWordsSource.contains("license,licence")) }
