import Foundation
import Martlet
@testable import MartletCLI
import MartletModel
import MartletSwiftPM
import Testing

/// A complete native SwiftPM result whose only diagnostic is the fixed build-conditionals caveat.
private func nativeDocument() throws -> SBOMDocument {
  let swiftpm = fixturesDirectory.appendingPathComponent("swiftpm")
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(contentsOf: swiftpm.appendingPathComponent("native-sample.cdx.json")),
    showDependencies: Data(contentsOf: swiftpm.appendingPathComponent("show-deps-sample.json")),
    resolved: Data(contentsOf: swiftpm.appendingPathComponent("resolved-v3.json")),
    packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  return DocumentAssembler.assemble(results: [result], rootName: "sample", includeDev: false)
}

@Test func nativeCaveatDoesNotTripFailOnWarning() throws {
  let doc = try nativeDocument()
  #expect(doc.diagnostics.count == 1)
  #expect(doc.diagnostics.allSatisfy { $0.severity == .note })
  #expect(!ScanCommand.shouldFail(.warning, doc))
  #expect(ScanCommand.diagnosticLines(doc.diagnostics).allSatisfy { $0.hasPrefix("note: Package.swift: ") })
}

@Test func warningStillTripsFailOnWarning() throws {
  let native = try nativeDocument()
  let doc = SBOMDocument(
    root: native.root, inventory: native.inventory,
    diagnostics: native.diagnostics + [Diagnostic(severity: .warning, source: nil, message: "w")])
  #expect(ScanCommand.shouldFail(.warning, doc))
}
