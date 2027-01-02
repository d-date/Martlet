import Testing

@testable import MartletLicenses

@Test(arguments: [
  ("Apache-2.0", "Apache-2.0"), ("apache-2.0", "Apache-2.0"), (" MIT\n", "MIT"), ("GPL-2.0+", "GPL-2.0+"),
  ("MIT License", "MIT"), ("eclipse  public license 1.0", "EPL-1.0"),
  ("GNU General Public License v2.0 only", "GPL-2.0-only"),
])
func namesAnSPDXIDOrFullName(name: String, expected: String) {
  #expect(LicenseReference.spdxID(name: name, url: nil) == expected)
}

@Test(arguments: [
  "The Apache Software License, Version 2.0", "Apache 2.0", "New BSD License", "Bouncy Castle Licence",
  "${project.license}",
])
func freeTextNameIsNotGuessed(name: String) {
  #expect(LicenseReference.spdxID(name: name, url: nil) == nil)
}

@Test(arguments: [
  ("http://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0"),
  ("https://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0"),
  ("https://apache.org/licenses/LICENSE-2.0/", "Apache-2.0"),
  ("http://opensource.org/licenses/MIT", "MIT"), ("https://opensource.org/license/mit", "MIT"),
  ("https://www.eclipse.org/legal/epl-v20.html", "EPL-2.0"), ("https://unlicense.org/", "Unlicense"),
  ("https://fedoraproject.org/wiki/Licensing:Baekmuk?rd=Licensing/Baekmuk", "Baekmuk"),
])
func seeAlsoURLNamesItsLicense(url: String, expected: String) {
  #expect(LicenseReference.spdxID(name: nil, url: url) == expected)
}

// GPL-2.0-only and GPL-2.0-or-later list the same standalone page, and only GPL-2.0-only lists gpl-2.0.txt,
// but both share that text. The other hosts are not on the list at all; unlicense.org.txt is a host, not a
// format of unlicense.org, and a query value with `.txt` or `/` added is another value.
@Test(arguments: [
  "https://www.gnu.org/licenses/old-licenses/gpl-2.0-standalone.html",
  "https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt", "https://aws.amazon.com/apache2.0",
  "http://www.opensource.org/licenses/bsd-license.php", "https://unlicense.org.txt", "http://unlicense.org.html/",
  "https://fedoraproject.org/wiki/Licensing:Baekmuk?rd=Licensing/Baekmuk.txt",
  "https://fedoraproject.org/wiki/Licensing:Baekmuk?rd=Licensing/Baekmuk/",
])
func sharedOrUnlistedURLIsNotGuessed(url: String) {
  #expect(LicenseReference.spdxID(name: nil, url: url) == nil)
}

@Test func nameAndURLMustAgree() {
  #expect(LicenseReference.spdxID(name: "MIT", url: "https://www.apache.org/licenses/LICENSE-2.0") == nil)
  #expect(LicenseReference.spdxID(name: "Apache-2.0", url: "https://www.apache.org/licenses/LICENSE-2.0") == "Apache-2.0")
  #expect(LicenseReference.spdxID(name: "Apache-2.0", url: "https://aws.amazon.com/apache2.0") == "Apache-2.0")
}

// A name the list does not know leaves the URL's license only when it says no more than that license's
// name or ID.
@Test(arguments: [
  ("The Apache Software License, Version 2.0", "http://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0"),
  ("Apache License, Version 2.0", "https://www.apache.org/licenses/LICENSE-2.0", "Apache-2.0"),
  ("Apache 2", "https://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0"),
  ("Eclipse Public License - v 2.0", "https://www.eclipse.org/legal/epl-v20.html", "EPL-2.0"),
  ("The MIT License", "http://opensource.org/licenses/MIT", "MIT"), ("  ", "http://opensource.org/licenses/MIT", "MIT"),
])
func nameThatRestatesTheURLsLicense(name: String, url: String, expected: String) {
  #expect(LicenseReference.spdxID(name: name, url: url) == expected)
}

@Test(arguments: [
  ("CDDL+GPL License", "https://glassfish.java.net/public/CDDL+GPL_1_1.html"),
  ("Apache 2.0 with Commons Clause", "https://www.apache.org/licenses/LICENSE-2.0"),
  ("Dual license: MIT / GPL-2.0", "https://opensource.org/licenses/MIT"),
  ("Apache License 1.1", "https://www.apache.org/licenses/LICENSE-2.0"),
  ("New BSD License", "https://opensource.org/licenses/BSD-3-Clause"),
  ("MPL 2.0+", "https://www.mozilla.org/MPL/2.0/"), ("EPL-2.0+", "https://www.eclipse.org/legal/epl-v20.html"),
])
func nameThatQualifiesTheURLsLicenseNamesNothing(name: String, url: String) {
  #expect(LicenseReference.spdxID(name: name, url: url) == nil)
}
