import Foundation
import Martlet
import MartletEncoders
import MartletModel
import Testing

// MARK: - CBOM golden

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

/// Scans `options` (the mono fixture by default), encodes it and compares with `golden/<name>`.
/// Set MARTLET_UPDATE_GOLDEN=1 to rewrite the golden file from the current output.
private func expectGolden(
  _ name: String,
  options: ScanOptions = ScanOptions(root: fixturesDirectory.appendingPathComponent("repos/mono", isDirectory: true), useSwift: false),
  encode: (SBOMDocument) throws -> Data
) async throws {
  let golden = fixturesDirectory.appendingPathComponent("golden/\(name)")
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

@Test func cdx15MatchesGolden() async throws {
  try await expectGolden("mono.cdx15.json") { try CycloneDXEncoder(version: .v1_5).encode($0, meta) }
}

@Test func cdx17MatchesGolden() async throws {
  try await expectGolden("mono.cdx17.json") { try CycloneDXEncoder(version: .v1_7).encode($0, meta) }
}

@Test func spdxMatchesGolden() async throws {
  try await expectGolden("mono.spdx.json") { try SPDX23Encoder().encode($0, meta) }
}

@Test func spdx3MatchesGolden() async throws {
  try await expectGolden("mono.spdx3.json") { try SPDX3Encoder().encode($0, meta) }
}

/// The licensed fixture with every dev dependency, so both npm packages are in it.
private func expectLicensedGolden(_ name: String, encode: (SBOMDocument) throws -> Data) async throws {
  let root = try licensedFixture()
  defer { try? FileManager.default.removeItem(at: root.deletingLastPathComponent()) }
  try await expectGolden(
    name, options: ScanOptions(root: root, useSwift: false, includeDev: true, nugetPackages: nugetPackagesFixture),
    encode: encode)
}

@Test func licensedMatchesGolden() async throws {
  try await expectLicensedGolden("licensed.cdx.json") { try CycloneDXEncoder().encode($0, meta) }
}

@Test func licensedSpdx3MatchesGolden() async throws {
  try await expectLicensedGolden("licensed.spdx3.json") { try SPDX3Encoder().encode($0, meta) }
}

@Test func githubMatchesGolden() async throws {
  try await expectGolden("mono.github.json") { try GitHubSnapshotEncoder().encode($0, meta) }
}

@Test func cryptoMatchesGolden() async throws {
  let root = fixturesDirectory.appendingPathComponent("repos/crypto", isDirectory: true)
  try await expectGolden(
    "crypto.cbom.json",
    options: ScanOptions(root: root, useSwift: false, detectCrypto: true)
  ) { doc in
    try CBOMEncoder().encode(doc, meta)
  }
}
