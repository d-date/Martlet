import Foundation
import MartletCLI
import Testing

@Test func parsesFormats() throws {
  #expect(try FormatSpec(argument: "cyclonedx") == .cyclonedx(.v1_6))
  #expect(try FormatSpec(argument: "cyclonedx@1.6") == .cyclonedx(.v1_6))
  #expect(try FormatSpec(argument: "spdx") == .spdx23)
  #expect(try FormatSpec(argument: "spdx@2.3") == .spdx23)
  #expect(throws: (any Error).self) { try FormatSpec(argument: "spdx@3.0.1") }
}

/// The built `martlet`, next to the test bundle (or in `.build/debug` as a fallback).
private func martletBinary() throws -> URL {
  var candidates = Bundle.allBundles.filter { $0.bundleURL.pathExtension == "xctest" }
    .map { $0.bundleURL.deletingLastPathComponent().appendingPathComponent("martlet") }
  candidates.append(
    fixturesDirectory.deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent(".build/debug/martlet"))
  guard let found = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) }) else {
    throw BinaryNotFound(searched: candidates.map(\.path))
  }
  return found
}

private struct BinaryNotFound: Error, CustomStringConvertible {
  let searched: [String]
  var description: String { "martlet binary not built; looked in \(searched)" }
}

private struct Run {
  let status: Int32
  let stdout: Data
  let stderr: String
}

private func martlet(_ args: [String]) throws -> Run {
  let process = Process()
  process.executableURL = try martletBinary()
  process.arguments = args
  process.environment = ["SOURCE_DATE_EPOCH": "0", "PATH": ProcessInfo.processInfo.environment["PATH"] ?? ""]
  let out = Pipe()
  let err = Pipe()
  process.standardOutput = out
  process.standardError = err
  try process.run()
  // Drain stdout first; stderr output here is far below the pipe capacity.
  let stdout = out.fileHandleForReading.readDataToEndOfFile()
  let stderr = err.fileHandleForReading.readDataToEndOfFile()
  process.waitUntilExit()
  return Run(status: process.terminationStatus, stdout: stdout, stderr: String(decoding: stderr, as: UTF8.self))
}

private let mono = fixturesDirectory.appendingPathComponent("repos/mono").path

@Test func scanWritesBothFormats() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  let run = try martlet(["scan", mono, "--no-swift", "-f", "cyclonedx", "-f", "spdx", "-o", out.path])
  #expect(run.status == 0, "\(run.stderr)")
  let golden = fixturesDirectory.appendingPathComponent("golden")
  #expect(try Data(contentsOf: out.appendingPathComponent("mono.cdx.json")) == Data(contentsOf: golden.appendingPathComponent("mono.cdx.json")))
  #expect(try Data(contentsOf: out.appendingPathComponent("mono.spdx.json")) == Data(contentsOf: golden.appendingPathComponent("mono.spdx.json")))
}

@Test func stdoutWritesOneDocument() throws {
  let run = try martlet(["scan", mono, "--no-swift", "--stdout"])
  #expect(run.status == 0)
  let golden = try Data(contentsOf: fixturesDirectory.appendingPathComponent("golden/mono.cdx.json"))
  #expect(run.stdout == golden)
}

@Test func rejectsUnsupportedFormat() throws {
  let run = try martlet(["scan", mono, "--no-swift", "-f", "spdx@3.0.1"])
  #expect(run.status == 64)
  #expect(run.stderr.contains("unsupported format: spdx@3.0.1"))
}

@Test func stdoutRequiresSingleFormat() throws {
  let run = try martlet(["scan", mono, "--no-swift", "--stdout", "-f", "cyclonedx", "-f", "spdx"])
  #expect(run.status == 64)
}

@Test func failOnIncomplete() throws {
  let out = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: out) }
  #expect(try martlet(["scan", mono, "--no-swift", "-o", out.path, "--fail-on", "incomplete"]).status == 1)
  #expect(try martlet(["scan", mono, "--no-swift", "-o", out.path]).status == 0)
}

@Test func ecosystemsListsThreeRows() throws {
  let run = try martlet(["ecosystems"])
  #expect(run.status == 0)
  let lines = String(decoding: run.stdout, as: UTF8.self).split(separator: "\n")
  #expect(lines.count == 4)
  #expect(lines.dropFirst().map { $0.split(separator: " ").first! } == ["swiftpm", "xcode", "npm"])
}

@Test func versionIsReported() throws {
  #expect(String(decoding: try martlet(["--version"]).stdout, as: UTF8.self) == "0.1.0\n")
}
