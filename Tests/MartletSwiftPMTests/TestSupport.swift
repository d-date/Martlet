import Foundation
import MartletCatalogers
import MartletModel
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

/// Writes `<package>/.build/workspace-state.json` as SwiftPM 6.x does after `swift package resolve`
/// (version 7): one checked-out dependency per pin of `resolved` (v2/v3), each with its checkout directory.
func markResolved(_ package: URL, pins resolved: Data? = nil) throws {
  var dependencies: [Any] = []
  let pins = try resolved.map { (try JSONSerialization.jsonObject(with: $0) as? [String: Any])?["pins"] } ?? nil
  for pin in pins as? [[String: Any]] ?? [] {
    let identity = pin["identity"] as? String ?? ""
    dependencies.append([
      "basedOn": NSNull(),
      "packageRef": ["identity": identity, "kind": pin["kind"] ?? "", "location": pin["location"] ?? "", "name": identity],
      "state": ["name": "sourceControlCheckout", "checkoutState": pin["state"] ?? [:]],
      "subpath": identity,
    ] as [String: Any])
    try FileManager.default.createDirectory(
      at: package.appendingPathComponent(".build/checkouts/\(identity)", isDirectory: true),
      withIntermediateDirectories: true)
  }
  let state: [String: Any] = [
    "object": ["artifacts": [Any](), "dependencies": dependencies, "prebuilts": [Any]()] as [String: Any],
    "version": 7,
  ]
  let build = package.appendingPathComponent(".build", isDirectory: true)
  try FileManager.default.createDirectory(at: build, withIntermediateDirectories: true)
  try JSONSerialization.data(withJSONObject: state).write(to: build.appendingPathComponent("workspace-state.json"))
}

extension SwiftPMIntegration {
  /// An integration over `walk`, or over a walk of `root` with the default excludes.
  init(runner: some ToolRunner, root: URL, walk: WalkResult? = nil) {
    let fs = LocalFileSystem(root: root)
    let walk = walk ?? (try? fs.walk(excluding: .defaults)) ?? WalkResult(files: [], unreadable: [])
    self.init(runner: runner, root: root, walked: WalkedFileSystem(base: fs, walk: walk))
  }
}
