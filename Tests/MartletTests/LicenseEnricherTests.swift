import Foundation
@testable import Martlet
import MartletCatalogers
import MartletModel
import Testing

private let licenses = fixturesDirectory.appendingPathComponent("licenses", isDirectory: true)
private let lodash = ComponentID(rawValue: "pkg:npm/lodash@4.17.20")

@Test func readsLicensesFromCheckoutsAndNodeModules() async throws {
  let root = try licensedFixture()
  defer { try? FileManager.default.removeItem(at: root.deletingLastPathComponent()) }
  let doc = try await Scanner(
    options: ScanOptions(root: root, useSwift: false, includeDev: true), runner: NoToolsRunner()
  ).scan()
  func license(_ purl: String) -> LicenseInfo? { doc.inventory.components[ComponentID(rawValue: purl)]?.license }
  #expect(license("pkg:swift/github.com/apple/swift-argument-parser@1.8.2")?.concluded == "Apache-2.0 WITH Swift-exception")
  #expect(license("pkg:swift/github.com/apple/swift-log@1.17.2")?.concluded == nil)  // stale checkout
  #expect(license("pkg:npm/lodash@4.17.20") == LicenseInfo(declared: "MIT", concluded: nil))
  #expect(license("pkg:npm/is-number@7.0.0")?.concluded == "MIT")
  #expect(!doc.diagnostics.contains { $0.message.hasPrefix("License file not read") })
}

@Test func checkoutWithoutGitHeadIsNotRead() async throws {
  // The committed fixture has no .git/HEAD, so nothing proves the checkout is at the pin.
  let doc = try await Scanner(
    options: ScanOptions(
      root: fixturesDirectory.appendingPathComponent("repos/licensed", isDirectory: true), useSwift: false),
    runner: NoToolsRunner()
  ).scan()
  let parser = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-argument-parser@1.8.2")
  #expect(doc.inventory.components[parser]?.license == nil)
}

/// A one-component npm result whose package lives in `node_modules/lodash` under `root`.
private func lodashResult(declared: String? = "MIT") -> CatalogResult {
  CatalogResult(
    ecosystem: .npm, source: RelativePath("package-lock.json"), roots: [lodash],
    components: [Component(id: lodash, name: "lodash", version: "4.17.20", license: LicenseInfo(declared: declared))],
    edges: [:], completeness: .complete,
    packageDirectories: [lodash: .scan(RelativePath("node_modules/lodash"))])
}

private func enrich(_ files: [String: Data], declared: String? = "MIT") throws -> CatalogResult {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  for (name, data) in files { try write(data, to: "node_modules/lodash/\(name)", in: root) }
  return LicenseEnricher.enrich(lodashResult(declared: declared), in: LocalFileSystem(root: root), sourcePackages: nil)
}

@Test func disagreeingLicenseFilesConcludeNothing() throws {
  let r = try enrich([
    "LICENSE-MIT": try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE")),
    "LICENSE-APACHE": try Data(contentsOf: licenses.appendingPathComponent("swift-nio.LICENSE.txt")),
  ])
  #expect(r.components[0].license == LicenseInfo(declared: "MIT", concluded: nil))
  #expect(r.diagnostics.isEmpty)
}

@Test func agreeingLicenseFilesConclude() throws {
  let mit = try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE"))
  let r = try enrich(["LICENSE": mit, "LICENSE.md": mit, "README.md": Data("not a license".utf8)], declared: nil)
  #expect(r.components[0].license == LicenseInfo(declared: nil, concluded: "MIT"))
}

@Test(arguments: ["license", "Licence.txt", "COPYING.rst", "UNLICENSE", "LICENSE-MIT.markdown", "licence-x"])
func candidateNamesAreRead(_ name: String) throws {
  let r = try enrich([name: try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE"))])
  #expect(r.components[0].license?.concluded == "MIT")
}

@Test(arguments: ["LICENSE.html", "MIT-LICENSE", "license.txt.bak", "LICENSES"])
func otherNamesAreNotRead(_ name: String) throws {
  let r = try enrich([name: try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE"))])
  #expect(r.components[0].license?.concluded == nil)
}

@Test func unmatchedFileGetsNoDiagnostic() throws {
  let r = try enrich(["LICENSE": Data("All rights reserved.".utf8)])
  #expect(r.components[0].license == LicenseInfo(declared: "MIT", concluded: nil))
  #expect(r.diagnostics.isEmpty)
}

#if !os(Windows)
  @Test func symlinkedLicenseIsNotRead() throws {
    let root = try makeTemporaryDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    try FileManager.default.createDirectory(
      at: root.appendingPathComponent("node_modules/lodash"), withIntermediateDirectories: true)
    try FileManager.default.createSymbolicLink(
      atPath: root.appendingPathComponent("node_modules/lodash/LICENSE").path, withDestinationPath: "/etc/hosts")
    // A regular candidate beside it does not make up for the one that could not be read.
    try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE"))
      .write(to: root.appendingPathComponent("node_modules/lodash/LICENSE.md"))
    let r = LicenseEnricher.enrich(lodashResult(), in: LocalFileSystem(root: root), sourcePackages: nil)
    #expect(r.components[0].license?.concluded == nil)
    #expect(r.diagnostics.count == 1)
    #expect(r.diagnostics.first?.severity == .note)
    #expect(r.diagnostics.first?.source == RelativePath("node_modules/lodash/LICENSE"))
    #expect(r.diagnostics.first?.message.hasPrefix("License file not read: ") == true)
  }
#endif

@Test func oversizedLicenseGetsNote() throws {
  let r = try enrich(["LICENSE": Data(repeating: 0x61, count: LicenseEnricher.maxLicenseFileBytes + 1)])
  #expect(r.components[0].license == LicenseInfo(declared: "MIT", concluded: nil))
  #expect(r.diagnostics.map(\.severity) == [.note])
  #expect(r.diagnostics.first?.source == RelativePath("node_modules/lodash/LICENSE"))
}

@Test func sourcePackagesLocationReadsFromThatDirectory() throws {
  let sourcePackages = try makeTemporaryDirectory()
  let scanRoot = try makeTemporaryDirectory()
  defer {
    try? FileManager.default.removeItem(at: sourcePackages)
    try? FileManager.default.removeItem(at: scanRoot)
  }
  try write(
    try Data(contentsOf: licenses.appendingPathComponent("swift-nio.LICENSE.txt")), to: "checkouts/nio/LICENSE.txt",
    in: sourcePackages)
  let id = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-nio@2.0.0")
  let r = CatalogResult(
    ecosystem: .xcode, source: RelativePath("App.xcodeproj/Package.resolved"), roots: [id],
    components: [Component(id: id, name: "swift-nio")], edges: [:], completeness: .incomplete(reason: "pins"),
    packageDirectories: [id: .sourcePackages(RelativePath("checkouts/nio"))])
  let enriched = LicenseEnricher.enrich(
    r, in: LocalFileSystem(root: scanRoot), sourcePackages: LocalFileSystem(root: sourcePackages))
  #expect(enriched.components[0].license == LicenseInfo(declared: nil, concluded: "Apache-2.0"))
  // Without the SourcePackages directory there is nothing to read.
  #expect(LicenseEnricher.enrich(r, in: LocalFileSystem(root: scanRoot), sourcePackages: nil).components[0].license == nil)
}

@Test func scanReadsXcodeCheckoutsFromSourcePackages() async throws {
  let sourcePackages = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: sourcePackages) }
  let revision = "f2a627b84c1ff96f21ac2fcb623ab36142dd5512"
  let state: [String: Any] = [
    "object": [
      "artifacts": [Any](), "prebuilts": [Any](),
      "dependencies": [
        [
          "basedOn": NSNull(),
          "packageRef": [
            "identity": "cryptoswift", "kind": "remoteSourceControl",
            "location": "https://github.com/krzyzanowskim/CryptoSwift.git", "name": "CryptoSwift",
          ],
          "state": ["name": "sourceControlCheckout", "checkoutState": ["revision": revision, "version": "1.10.0"]],
          "subpath": "CryptoSwift",
        ] as [String: Any]
      ],
    ] as [String: Any],
    "version": 7,
  ]
  try write(try JSONSerialization.data(withJSONObject: state), to: "workspace-state.json", in: sourcePackages)
  try write(Data((revision + "\n").utf8), to: "checkouts/CryptoSwift/.git/HEAD", in: sourcePackages)
  try write(
    try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE")), to: "checkouts/CryptoSwift/LICENSE",
    in: sourcePackages)
  let mono = fixturesDirectory.appendingPathComponent("repos/mono", isDirectory: true)
  let cryptoSwift = ComponentID(rawValue: "pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.10.0")

  let with = try await Scanner(
    options: ScanOptions(root: mono, useSwift: false, sourcePackages: sourcePackages), runner: NoToolsRunner()
  ).scan()
  #expect(with.inventory.components[cryptoSwift]?.license?.concluded == "MIT")
  let without = try await Scanner(options: ScanOptions(root: mono, useSwift: false), runner: NoToolsRunner()).scan()
  #expect(without.inventory.components[cryptoSwift]?.license == nil)
}

@Test func copiesThatConcludeDifferentLicensesConcludeNothing() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let lock = try Data(contentsOf: fixturesDirectory.appendingPathComponent("repos/licensed/web/package-lock.json"))
  let mit = try Data(contentsOf: licenses.appendingPathComponent("Yams.LICENSE"))
  let apache = try Data(contentsOf: licenses.appendingPathComponent("swift-nio.LICENSE.txt"))
  for (project, license) in [("a", mit), ("b", apache), ("c", mit)] {
    try write(lock, to: "\(project)/package-lock.json", in: root)
    try write(license, to: "\(project)/node_modules/is-number/LICENSE", in: root)
  }
  let isNumber = ComponentID(rawValue: "pkg:npm/is-number@7.0.0")
  let scanner = Scanner(options: ScanOptions(root: root, useSwift: false, includeDev: true), runner: NoToolsRunner())

  // Two installs of one version disagree, so neither is trusted; the declared license stays.
  let doc = try await scanner.scan()
  #expect(doc.inventory.components[isNumber]?.license == LicenseInfo(declared: "MIT", concluded: nil))
  #expect(doc.diagnostics.contains { $0.severity == .note && $0.message.contains(isNumber.rawValue) })

  // Each project on its own has one install, so its document still concludes.
  let split = try await scanner.scanSplit()
  #expect(split.documents.map { $0.document.inventory.components[isNumber]?.license?.concluded } == [
    "MIT", "Apache-2.0", "MIT",
  ])
}
