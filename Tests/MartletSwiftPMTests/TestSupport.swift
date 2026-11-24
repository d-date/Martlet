import Foundation
import MartletSwiftPM

let fixturesDirectory = URL(fileURLWithPath: #filePath)
  .deletingLastPathComponent().deletingLastPathComponent()
  .appendingPathComponent("Fixtures", isDirectory: true)

/// Loads a file from `Tests/Fixtures/<name>`, located via `#filePath` so no test resources are needed.
func fixture(_ name: String) throws -> Data {
  try Data(contentsOf: fixturesDirectory.appendingPathComponent(name))
}

/// A fresh empty directory under the system temp directory; the caller removes it.
func makeTemporaryDirectory() throws -> URL {
  let url = FileManager.default.temporaryDirectory
    .appendingPathComponent("martlet-tests-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
  return url
}

/// A `ToolRunner` that answers from a closure instead of starting processes.
struct FakeRunner: ToolRunner {
  let respond: @Sendable (String, [String]) throws -> ToolOutput

  func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    try respond(executable, args)
  }
}

struct ToolMissing: Error {}

func output(_ status: Int32 = 0, stdout: String = "", stderr: String = "") -> ToolOutput {
  ToolOutput(status: status, stdout: Data(stdout.utf8), stderr: Data(stderr.utf8))
}

func swiftAtLeast(_ major: Int, _ minor: Int) async -> Bool {
  guard let v = await SwiftToolchain.detect(runner: ProcessToolRunner()) else { return false }
  return v >= SwiftVersion(major: major, minor: minor, patch: 0)
}
