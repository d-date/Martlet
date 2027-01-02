import Testing
import Foundation
import MartletCatalogers
import MartletModel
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

/// A `ToolRunner` that fails the test on every call, so a test notices if a scan starts a tool. It
/// records an issue as well as throwing: callers turn a runner error into a fallback result.
struct NoToolsRunner: ToolRunner {
  struct Unexpected: Error {}
  func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    Issue.record("unexpected tool call: \(executable) \(args.joined(separator: " "))")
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

/// A walk that found `files` and could not read `unreadable`, over a root that is never read.
func walked(files: [RelativePath] = [], unreadable: [RelativePath]) -> WalkedFileSystem {
  WalkedFileSystem(
    base: LocalFileSystem(root: URL(fileURLWithPath: "/nonexistent", isDirectory: true)),
    walk: WalkResult(files: files, unreadable: Dictionary(uniqueKeysWithValues: unreadable.map { ($0, .unreadable) })))
}

/// The NuGet global packages folder holding the nuspecs of `repos/licensed/desktop`'s packages.
let nugetPackagesFixture = fixturesDirectory.appendingPathComponent("nuget/packages", isDirectory: true)

/// A copy of `repos/licensed` at `<temp>/licensed`, with the `.git/HEAD` git leaves in each checkout
/// (git cannot track a `.git` directory, so the fixture cannot hold them): each names the revision the
/// workspace state records. The caller removes the returned directory's parent.
func licensedFixture() throws -> URL {
  let parent = try makeTemporaryDirectory()
  let root = parent.appendingPathComponent("licensed", isDirectory: true)
  try FileManager.default.copyItem(at: fixturesDirectory.appendingPathComponent("repos/licensed"), to: root)
  for (checkout, revision) in [
    ("swift-argument-parser", "6a52f3251125d74daf04fcbd5e6f08a75d074382"),
    ("swift-log", "0000000000000000000000000000000000000001"),
  ] {
    try write(Data((revision + "\n").utf8), to: "server/.build/checkouts/\(checkout)/.git/HEAD", in: root)
  }
  return root
}
