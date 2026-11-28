import Foundation
import Martlet
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

/// Scans the mono fixture, encodes it and compares with `golden/<name>`.
/// Set MARTLET_UPDATE_GOLDEN=1 to rewrite the golden file from the current output.
private func expectGolden(_ name: String, encode: (SBOMDocument) throws -> Data) async throws {
  let golden = fixturesDirectory.appendingPathComponent("golden/\(name)")
  let options = ScanOptions(root: fixturesDirectory.appendingPathComponent("repos/mono", isDirectory: true), useSwift: false)
  let doc = try await Scanner(options: options, runner: NoToolsRunner()).scan()
  let output = try encode(doc)
  if ProcessInfo.processInfo.environment["MARTLET_UPDATE_GOLDEN"] == "1" {
    try FileManager.default.createDirectory(at: golden.deletingLastPathComponent(), withIntermediateDirectories: true)
    try output.write(to: golden)
  }
  let expected = try Data(contentsOf: golden)
  #expect(output == expected, "\(String(decoding: output, as: UTF8.self))")
}

@Test func matchesGolden() async throws {
  try await expectGolden("mono.cdx.json") { try CycloneDXEncoder().encode($0, meta) }
}

@Test func spdxMatchesGolden() async throws {
  try await expectGolden("mono.spdx.json") { try SPDX23Encoder().encode($0, meta) }
}
