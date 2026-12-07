import Foundation
import Martlet
@testable import MartletCLI
import MartletCatalogers
import MartletModel
import MartletSwiftPM
import Testing

/// A complete native SwiftPM result whose only diagnostic is the fixed build-conditionals caveat.
private func nativeDocument() throws -> SBOMDocument {
  let swiftpm = fixturesDirectory.appendingPathComponent("swiftpm")
  let result = try NativeSBOMReader.read(
    cyclonedx: Data(contentsOf: swiftpm.appendingPathComponent("native-sample.cdx.json")),
    showDependencies: Data(contentsOf: swiftpm.appendingPathComponent("show-deps-sample.json")),
    resolved: Data(contentsOf: swiftpm.appendingPathComponent("resolved-v3.json")), packageDump: nil,
    packageDirectory: RelativePath("."), scanRoot: "/FIXTURE")
  return DocumentAssembler.assemble(results: [result], rootName: "sample", includeDev: false)
}

@Test func nativeCaveatDoesNotTripFailOnWarning() throws {
  let doc = try nativeDocument()
  #expect(doc.diagnostics.count == 1)
  #expect(doc.diagnostics.allSatisfy { $0.severity == .note })
  #expect(!ScanCommand.shouldFail(.warning, sections: doc.inventory.sections, diagnostics: doc.diagnostics))
  #expect(ScanCommand.diagnosticLines(doc.diagnostics).allSatisfy { $0.hasPrefix("note: Package.swift: ") })
}

@Test func warningStillTripsFailOnWarning() throws {
  let native = try nativeDocument()
  let doc = SBOMDocument(
    root: native.root, inventory: native.inventory,
    diagnostics: native.diagnostics + [Diagnostic(severity: .warning, source: nil, message: "w")])
  #expect(ScanCommand.shouldFail(.warning, sections: doc.inventory.sections, diagnostics: doc.diagnostics))
}

@Test func incompleteSectionWithoutWarningsTripsFailOnWarning() throws {
  // A Package.resolved section is incomplete (pins only) and emits no warning. `warning` is the
  // strictest level, so it fails whatever `incomplete` fails.
  let pins = try SwiftPMResolvedCataloger().catalog(
    InputFile(
      path: RelativePath("Package.resolved"),
      data: Data(contentsOf: fixturesDirectory.appendingPathComponent("swiftpm/resolved-v3.json"))),
    in: InMemoryFileSystem([:]))
  let doc = DocumentAssembler.assemble(results: [pins], rootName: "sample", includeDev: false)
  #expect(doc.diagnostics.isEmpty)
  #expect(ScanCommand.shouldFail(.incomplete, sections: doc.inventory.sections, diagnostics: doc.diagnostics))
  #expect(ScanCommand.shouldFail(.warning, sections: doc.inventory.sections, diagnostics: doc.diagnostics))
}
