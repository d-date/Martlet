import Foundation
import Martlet
import MartletEncoders
import Testing

private let golden = fixturesDirectory.appendingPathComponent("golden/mono.cdx.json")

/// Set MARTLET_UPDATE_GOLDEN=1 to rewrite the golden file from the current output.
@Test func matchesGolden() async throws {
  let options = ScanOptions(root: fixturesDirectory.appendingPathComponent("repos/mono", isDirectory: true), useSwift: false)
  let doc = try await Scanner(options: options, runner: NoToolsRunner()).scan()
  let output = try CycloneDXEncoder().encode(
    doc, DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0"))
  if ProcessInfo.processInfo.environment["MARTLET_UPDATE_GOLDEN"] == "1" {
    try FileManager.default.createDirectory(at: golden.deletingLastPathComponent(), withIntermediateDirectories: true)
    try output.write(to: golden)
  }
  let expected = try Data(contentsOf: golden)
  #expect(output == expected, "\(String(decoding: output, as: UTF8.self))")
}
