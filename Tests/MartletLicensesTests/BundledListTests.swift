import Testing

@testable import MartletLicenses

@Test func bundlesListVersion() { #expect(spdxLicenseListVersion == "3.27.0") }

@Test func bundlesTheCuratedTemplates() {
  let licenses = templateRecords(licenseTemplateSource)
  let exceptions = templateRecords(exceptionTemplateSource)
  #expect(licenses.count == 60)  // the curated license list (plan R3)
  #expect(exceptions.count == 5)
  #expect(licenses.map(\.id) == licenses.map(\.id).sorted())
  #expect(licenses.contains { $0.id == "MIT" } && exceptions.contains { $0.id == "Swift-exception" })
  #expect(!licenses.contains { $0.id == "GPL-2.0" })  // deprecated
}

@Test func idListsStayPublic() {
  #expect(spdxLicenseIDs.contains("apache-2.0") && spdxExceptionIDs.contains("swift-exception"))
}

@Test func bundlesEquivalentWords() { #expect(equivalentWordsSource.contains("license,licence")) }
