import Foundation
import MartletSwiftPM

let fixturesDirectory = URL(fileURLWithPath: #filePath)
  .deletingLastPathComponent().deletingLastPathComponent()
  .appendingPathComponent("Fixtures", isDirectory: true)

/// A fresh empty directory under the system temp directory; the caller removes it.
func makeTemporaryDirectory() throws -> URL {
  let url = FileManager.default.temporaryDirectory
    .appendingPathComponent("martlet-tests-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
  return url
}

/// Writes `contents` at `path` under `root`, creating directories as needed.
func write(_ contents: Data, to path: String, in root: URL) throws {
  let url = root.appendingPathComponent(path)
  try FileManager.default.createDirectory(
    at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
  try contents.write(to: url)
}

/// A `ToolRunner` that fails every call, so a test notices if a scan starts a tool.
struct NoToolsRunner: ToolRunner {
  struct Unexpected: Error {}
  func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    throw Unexpected()
  }
}

/// A `ToolRunner` that answers from a closure instead of starting processes.
struct FakeRunner: ToolRunner {
  let respond: @Sendable (String, [String]) throws -> ToolOutput

  func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    try respond(executable, args)
  }
}
