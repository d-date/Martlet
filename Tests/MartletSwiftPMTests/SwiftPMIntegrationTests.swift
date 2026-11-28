import Foundation
#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif
import MartletCatalogers
import MartletModel
@testable import MartletSwiftPM
import Testing

private let fallbackWarning = "Swift 6.4+ not found; dependency graph is incomplete"
private let unresolvedWarning = "dependencies are not resolved locally; run `swift package resolve` for a complete graph"
private let logPackage = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-log@1.17.2")
private let swift642 = "Swift version 6.4.2 (swift-6.4.2-RELEASE)\n"
/// `swift package dump-package` for a root manifest without binary targets.
private let plainManifest = #"{"name": "App", "targets": [{"name": "App", "type": "regular"}]}"#

/// A scan root holding `App/Package.resolved` (the v3 fixture), resolved locally unless told otherwise.
private func rootWithResolved(resolvedLocally: Bool = true) throws -> URL {
  let root = try makeTemporaryDirectory()
  let app = root.appendingPathComponent("App", isDirectory: true)
  try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
  try fixture("swiftpm/resolved-v3.json").write(to: app.appendingPathComponent("Package.resolved"))
  if resolvedLocally { try markResolved(app, pins: fixture("swiftpm/resolved-v3.json")) }
  return root
}

private final class CallLog: @unchecked Sendable {
  private let lock = NSLock()
  private var calls: [[String]] = []
  func append(_ args: [String]) { lock.withLock { calls.append(args) } }
  var all: [[String]] { lock.withLock { calls } }
}

private func versionOnly(_ version: String) -> @Sendable (String, [String]) throws -> ToolOutput {
  { _, args in
    guard args == ["--version"] else { throw ToolMissing() }
    return output(stdout: version)
  }
}

@Test func detectsTheToolchainOncePerIntegration() async throws {
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let log = CallLog()
  let integration = SwiftPMIntegration(
    runner: FakeRunner { _, args in
      log.append(args)
      return output(stdout: "Swift version 6.3.1")
    }, root: root)
  for _ in 0..<3 {
    _ = await integration.catalog(packageDirectory: RelativePath("App"))
  }
  #expect(log.all == [["--version"]])
}

/// Cancelling the scan stops a `swift --version` that is still running instead of waiting for it.
@Test func cancellingTheCatalogStopsTheToolchainCheck() async throws {
  struct SlowVersionRunner: ToolRunner {
    func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
      try await Task.sleep(for: .seconds(10))
      return output(stdout: swift642)
    }
  }
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let integration = SwiftPMIntegration(runner: SlowVersionRunner(), root: root)
  let start = ContinuousClock.now
  let catalog = Task { await integration.catalog(packageDirectory: RelativePath("App")) }
  try await Task.sleep(for: .milliseconds(200))
  catalog.cancel()
  _ = await catalog.value
  #expect(ContinuousClock.now - start < .seconds(5))
}

/// swiftly picks the toolchain from `.swift-version` in the working directory, so the version check
/// must run where `swift package` runs.
@Test func detectsTheToolchainInTheDirectorySwiftPackageRunsIn() async throws {
  struct CWDRunner: ToolRunner {
    let log: CWDLog
    func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
      log.append(args.first ?? "", cwd.standardizedFileURL.path)
      return args == ["--version"] ? output(stdout: swift642) : output(1)
    }
  }
  final class CWDLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [(String, String)] = []
    func append(_ command: String, _ cwd: String) { lock.withLock { entries.append((command, cwd)) } }
    var all: [(String, String)] { lock.withLock { entries } }
  }
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let log = CWDLog()
  _ = await SwiftPMIntegration(runner: CWDRunner(log: log), root: root).catalog(packageDirectory: RelativePath("App"))
  let version = try #require(log.all.first { $0.0 == "--version" })
  let package = try #require(log.all.first { $0.0 == "package" })
  #expect(version.1 == package.1)
}

@Test(arguments: [
  "",  // `swift` missing: every call throws
  "Apple Swift version 6.3.1 (swiftlang-6.3.1.1.2 clang-1700.3.1.1)\nTarget: arm64-apple-macosx15.0\n",
])
func fallsBackWhenSwiftMissing(version: String) async throws {
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let runner = FakeRunner { executable, args in
    guard !version.isEmpty else { throw ToolMissing() }
    return try versionOnly(version)(executable, args)
  }
  let r = await SwiftPMIntegration(runner: runner, root: root).catalog(packageDirectory: RelativePath("App"))
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == fallbackWarning })
  #expect(r.components.contains { $0.id == logPackage })
  #expect(r.source == RelativePath("App/Package.resolved"))
}

@Test func unresolvedPackageFallsBackWithoutRunningTools() async throws {
  let root = try rootWithResolved(resolvedLocally: false)
  defer { try? FileManager.default.removeItem(at: root) }
  let calls = CallLog()
  let runner = FakeRunner { _, args in
    calls.append(args)
    return output(stdout: swift642)
  }
  let r = await SwiftPMIntegration(runner: runner, root: root).catalog(packageDirectory: RelativePath("App"))
  #expect(calls.all.isEmpty)
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == unresolvedWarning })
  #expect(!r.diagnostics.contains { $0.message == fallbackWarning })
  #expect(r.components.contains { $0.id == logPackage })
}

@Test func fallsBackToRootOnlyWithoutResolvedFile() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try markResolved(root.appendingPathComponent("App"))
  let r = await SwiftPMIntegration(runner: FakeRunner { _, _ in throw ToolMissing() }, root: root)
    .catalog(packageDirectory: RelativePath("App"))
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(r.components.map(\.id) == [.local(RelativePath("App"))])
  #expect(r.components.map(\.kind) == [.application])
  #expect(r.diagnostics.contains { $0.message == fallbackWarning })
}

/// Matches `--no-swift`: a Package.resolved that cannot be parsed is an error and an unknown section.
@Test func malformedResolvedFileIsAnErrorWithUnknownCompleteness() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let app = root.appendingPathComponent("App", isDirectory: true)
  try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
  try Data("{ not json".utf8).write(to: app.appendingPathComponent("Package.resolved"))
  let r = await SwiftPMIntegration(runner: FakeRunner { _, _ in throw ToolMissing() }, root: root)
    .catalog(packageDirectory: RelativePath("App"))
  #expect(r.completeness == .unknown)
  #expect(r.source == RelativePath("App/Package.resolved"))
  #expect(r.diagnostics.contains { $0.severity == .error && $0.source == RelativePath("App/Package.resolved") })
}

#if !os(Windows)
  /// Matches `--no-swift`: a Package.resolved that exists but cannot be read is an error and an unknown section.
  @Test func unreadableResolvedFileIsAnErrorWithUnknownCompleteness() async throws {
    // Running as root ignores permissions; there is nothing to test then.
    guard geteuid() != 0 else { return }
    let root = try rootWithResolved()
    let resolved = root.appendingPathComponent("App/Package.resolved")
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: resolved.path)
      try? FileManager.default.removeItem(at: root)
    }
    try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: resolved.path)
    let r = await SwiftPMIntegration(runner: FakeRunner { _, _ in throw ToolMissing() }, root: root)
      .catalog(packageDirectory: RelativePath("App"))
    #expect(r.completeness == .unknown)
    #expect(r.source == RelativePath("App/Package.resolved"))
    #expect(r.components.isEmpty)
    #expect(r.diagnostics.contains { $0.severity == .error && $0.source == RelativePath("App/Package.resolved") })
    #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == fallbackWarning })
  }
#endif

@Test func missingResolvedFileWarnsOnTheManifest() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let r = await SwiftPMIntegration(runner: FakeRunner { _, _ in throw ToolMissing() }, root: root)
    .catalog(packageDirectory: RelativePath("App"))
  #expect(r.diagnostics.map(\.source) == [RelativePath("App/Package.swift")])
}

@Test func nativeFailureWithoutResolvedFileYieldsIncompleteRootOnly() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try markResolved(root.appendingPathComponent("App"))
  let stderr = (1...25).map { "line \($0)" }.joined(separator: "\n") + "\n"
  let runner = FakeRunner { _, args in
    if args == ["--version"] { return output(stdout: swift642) }
    return output(1, stderr: stderr)
  }
  let r = await SwiftPMIntegration(runner: runner, root: root).catalog(packageDirectory: RelativePath("App"))
  let app = ComponentID.local(RelativePath("App"))
  #expect(r.components.map(\.id) == [app])
  #expect(r.components.map(\.kind) == [.application])
  #expect(r.roots == [app])
  #expect(r.edges.isEmpty)
  #expect(r.completeness == .incomplete(reason: "SwiftPM native SBOM failed; dependency graph is incomplete"))
  let message = try #require(r.diagnostics.first?.message)
  #expect(message.contains("line 6\n") && message.contains("line 25"))
  #expect(!message.contains("line 5\n"))
}

@Test func nativeFailureFallsBackToResolvedPins() async throws {
  // For example a stale checkout that --disable-automatic-resolution rejects.
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let runner = FakeRunner { _, args in
    if args == ["--version"] { return output(stdout: swift642) }
    return output(1, stderr: "error: dependency 'swift-log' is not resolved\n")
  }
  let r = await SwiftPMIntegration(runner: runner, root: root).catalog(packageDirectory: RelativePath("App"))
  #expect(r.source == RelativePath("App/Package.resolved"))
  #expect(r.components.contains { $0.id == logPackage })
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message.contains("is not resolved") })
}

@Test func nativeFailureWarningDropsCredentialsFromURLs() async throws {
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let runner = FakeRunner { _, args in
    if args == ["--version"] { return output(stdout: swift642) }
    return output(
      1, stderr: "error: Failed to clone https://user:s3cret@github.com/o/r.git\nfatal: git+ssh://ci:t0ken@host/r\n")
  }
  let r = await SwiftPMIntegration(runner: runner, root: root).catalog(packageDirectory: RelativePath("App"))
  let message = try #require(r.diagnostics.first { $0.message.contains("exited with status") }?.message)
  #expect(!message.contains("s3cret") && !message.contains("t0ken"))
  #expect(message.contains("https://github.com/o/r.git") && message.contains("git+ssh://host/r"))
}

@Test func toolTimeoutYieldsRootOnly() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try markResolved(root.appendingPathComponent("App"))
  let runner = FakeRunner { _, args in
    if args == ["--version"] { return output(stdout: swift642) }
    throw ToolRunnerError.timedOut(.seconds(300))
  }
  let r = await SwiftPMIntegration(runner: runner, root: root).catalog(packageDirectory: RelativePath("App"))
  #expect(r.components.map(\.id) == [.local(RelativePath("App"))])
  #expect(r.completeness == .incomplete(reason: "SwiftPM native SBOM failed; dependency graph is incomplete"))
  #expect(r.diagnostics.count == 1)
}

/// Exercises the glue between commands without a toolchain: the fake writes the native fixture into
/// the `--sbom-output-dir` it is given and answers `show-dependencies` with the fixture. Pins come from
/// Package.resolved only where the walk lists it.
@Test(arguments: [true, false])
func combinesFakeToolOutputs(resolvedListed: Bool) async throws {
  let root = try rootWithResolved()
  defer { try? FileManager.default.removeItem(at: root) }
  let native = try fixture("swiftpm/native-sample.cdx.json")
  let showDeps = try String(decoding: fixture("swiftpm/show-deps-sample.json"), as: UTF8.self)
  let runner = FakeRunner { _, args in
    if args == ["--version"] { return output(stdout: swift642) }
    // Both commands must refuse to resolve (and so to touch the network or Package.resolved), and
    // must not download prebuilt swift-syntax for macros.
    guard args.contains("--disable-automatic-resolution") else { return output(1, stderr: "would resolve") }
    guard args.contains("--disable-experimental-prebuilts") else { return output(1, stderr: "would download") }
    if args.contains("generate-sbom") {
      let i = try #require(args.firstIndex(of: "--sbom-output-dir"))
      let dir = URL(fileURLWithPath: args[i + 1], isDirectory: true)
      try native.write(to: dir.appendingPathComponent("cyclonedx1-1.7-sample-unknown-all-2026-11-24T15_38_05Z.json"))
      return output(stderr: "warning: build-time conditionals are not evaluated\n")
    }
    if args.contains("show-dependencies") { return output(stdout: showDeps) }
    if args.contains("dump-package") { return output(stdout: plainManifest) }
    throw ToolMissing()
  }
  let walk = WalkResult(files: resolvedListed ? [RelativePath("App/Package.resolved")] : [])
  let r = await SwiftPMIntegration(runner: runner, root: root, walk: walk).catalog(packageDirectory: RelativePath("App"))
  #expect(r.completeness == .complete)
  #expect(r.roots == [.local(RelativePath("App"))])
  let revision = resolvedListed ? "c7413d967b97aae67c46452bf7645bdb7b200e8e" : nil
  #expect(r.components.contains { $0.id == logPackage && $0.vcs?.revision == revision })
  #expect(r.edges[ComponentID.local(RelativePath("App")).product("App")]?.contains(logPackage.product("Logging")) == true)
}

@Test(.enabled { await swiftAtLeast(6, 4) })
func integratesWithRealToolchain() async throws {
  // Work on a copy so `.build` and SBOM output never land in Tests/Fixtures.
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  for name in ["App", "Lib"] {
    try FileManager.default.copyItem(
      at: fixturesDirectory.appendingPathComponent("swiftpm/pathdep/\(name)", isDirectory: true),
      to: root.appendingPathComponent(name, isDirectory: true))
  }
  // Path dependencies only, so resolving needs no network.
  let resolve = try await ProcessToolRunner().run(
    "swift", ["package", "--package-path", root.appendingPathComponent("App").path, "resolve"], cwd: root)
  try #require(resolve.status == 0, "\(String(decoding: resolve.stderr, as: UTF8.self))")
  let r = await SwiftPMIntegration(runner: ProcessToolRunner(), root: root).catalog(packageDirectory: RelativePath("App"))
  let app = ComponentID.local(RelativePath("App"))
  let lib = ComponentID.local(RelativePath("Lib"))
  #expect(r.completeness == .complete, "\(r.diagnostics)")
  #expect(r.roots == [app])
  #expect(r.components.contains { $0.id == lib && $0.purl == nil })
  #expect(r.edges[app.product("app")] == [lib.product("Lib")])
}

@Test(arguments: [
  ("Apple Swift version 6.4.2 (swiftlang-6.4.2.1.9 clang-2100.4.1.1)", SwiftVersion(major: 6, minor: 4, patch: 2)),
  ("swift-driver version: 1.168.6 Apple Swift version 6.4 (swiftlang-6.4)", SwiftVersion(major: 6, minor: 4, patch: 0)),
  ("Swift version 6.3.1 (swift-6.3.1-RELEASE)\nTarget: x86_64-unknown-linux-gnu", SwiftVersion(major: 6, minor: 3, patch: 1)),
])
func detectsSwiftVersion(text: String, expected: SwiftVersion) async {
  let v = await SwiftToolchain.detect(runner: FakeRunner { _, _ in output(stdout: text) })
  #expect(v == expected)
  #expect((v ?? expected) < SwiftVersion(major: 6, minor: 10, patch: 0))
}

@Test func detectReturnsNilForUnknownOutput() async {
  #expect(await SwiftToolchain.detect(runner: FakeRunner { _, _ in output(stdout: "hello") }) == nil)
  #expect(await SwiftToolchain.detect(runner: FakeRunner { _, _ in output(1, stdout: "Swift version 6.4") }) == nil)
}

@Test func processRunnerCapturesBothStreams() async throws {
  let r = try await ProcessToolRunner().run("swift", ["--version"], cwd: fixturesDirectory)
  #expect(r.status == 0)
  #expect(String(decoding: r.stdout + r.stderr, as: UTF8.self).contains("Swift version"))
}

@Test func processRunnerThrowsForMissingExecutable() async {
  await #expect(throws: ToolRunnerError.notFound("martlet-no-such-tool")) {
    try await ProcessToolRunner().run("martlet-no-such-tool", [], cwd: fixturesDirectory)
  }
}

/// A directory on PATH named like the tool is not the tool; the search goes on to the next entry.
@Test func locateSkipsDirectoriesNamedLikeTheTool() throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  #if os(Windows)
    let name = "martlet-tool.exe"
    let separator = ";"
  #else
    let name = "martlet-tool"
    let separator = ":"
  #endif
  let first = root.appendingPathComponent("first", isDirectory: true)
  let second = root.appendingPathComponent("second", isDirectory: true)
  try FileManager.default.createDirectory(
    at: first.appendingPathComponent(name, isDirectory: true), withIntermediateDirectories: true)
  try FileManager.default.createDirectory(at: second, withIntermediateDirectories: true)
  let tool = second.appendingPathComponent(name)
  #if os(Windows)
    // Windows only treats real executables as runnable, so copy the running test binary.
    try FileManager.default.copyItem(at: try #require(Bundle.main.executableURL), to: tool)
  #else
    #expect(FileManager.default.createFile(atPath: tool.path, contents: Data("#!/bin/sh\n".utf8),
      attributes: [.posixPermissions: 0o755]))
  #endif
  let found = try ProcessToolRunner.locate("martlet-tool", searchPath: first.path + separator + second.path)
  #expect(found.standardizedFileURL.path == tool.standardizedFileURL.path)
  #expect(throws: ToolRunnerError.notFound("martlet-tool")) {
    try ProcessToolRunner.locate("martlet-tool", searchPath: first.path)
  }
}

#if !os(Windows)
  /// Captured output can hold credentials, so other users on a shared temp directory must not read it.
  @Test func captureFilesAreOnlyForTheCurrentUser() throws {
    let directory = try makePrivateTemporaryDirectory(prefix: "martlet-test-")
    defer { try? FileManager.default.removeItem(at: directory) }
    let file = directory.appendingPathComponent("stdout")
    try createPrivateFile(at: file).close()
    func mode(_ url: URL) throws -> Int {
      try #require(FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int) & 0o777
    }
    #expect(try mode(directory) == 0o700)
    #expect(try mode(file) == 0o600)
    // An existing file is not reused.
    #expect(throws: (any Error).self) { try createPrivateFile(at: file) }
  }

  @Test func processRunnerTimesOut() async {
    let start = ContinuousClock.now
    await #expect(throws: ToolRunnerError.timedOut(.milliseconds(300))) {
      try await ProcessToolRunner(timeout: .milliseconds(300)).run("sleep", ["30"], cwd: fixturesDirectory)
    }
    #expect(ContinuousClock.now - start < .seconds(10))
  }

  // The tool is killed, but the grandchild it started still holds its output.
  @Test func processRunnerTimesOutWhileAGrandchildHoldsTheOutput() async {
    let start = ContinuousClock.now
    await #expect(throws: ToolRunnerError.timedOut(.milliseconds(300))) {
      try await ProcessToolRunner(timeout: .milliseconds(300))
        .run("sh", ["-c", "sleep 20 & sleep 20; true"], cwd: fixturesDirectory)
    }
    #expect(ContinuousClock.now - start < .seconds(10))
  }

  // On timeout the processes the tool started are killed with it, not left running.
  @Test(arguments: [
    "sleep 30 & echo $! > grandchild.pid; wait",
    // The tool dies on SIGTERM but leaves a grandchild that ignores it.
    "(trap '' TERM; exec sleep 30) & echo $! > grandchild.pid; wait",
  ])
  func processRunnerKillsTheToolsProcessGroupOnTimeout(script: String) async throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent("martlet-pgroup-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    await #expect(throws: ToolRunnerError.timedOut(.milliseconds(500))) {
      try await ProcessToolRunner(timeout: .milliseconds(500))
        .run("sh", ["-c", script], cwd: directory)
    }
    let text = try String(contentsOf: directory.appendingPathComponent("grandchild.pid"), encoding: .utf8)
    let grandchild = try #require(pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)))
    var alive = true
    // The group is killed together with the tool, so the grandchild is gone at once.
    for _ in 0..<20 where alive {
      alive = kill(grandchild, 0) == 0 && !isZombie(grandchild)
      if alive { try await Task.sleep(for: .milliseconds(100)) }
    }
    #expect(!alive)
  }

  /// A killed process whose parent is gone may linger as a zombie when the container's init does not
  /// reap it; it still answers `kill(pid, 0)` but is no longer running.
  private func isZombie(_ pid: pid_t) -> Bool {
    #if os(Linux)
      guard let stat = try? String(contentsOfFile: "/proc/\(pid)/stat", encoding: .utf8),
        let close = stat.lastIndex(of: ")")
      else { return false }
      return stat[stat.index(after: close)...].trimmingCharacters(in: .whitespaces).hasPrefix("Z")
    #else
      return false
    #endif
  }

  // The tool exits at once and leaves a grandchild holding its output: the run is over.
  @Test func processRunnerReturnsWhenTheToolExitsBeforeItsGrandchild() async throws {
    let start = ContinuousClock.now
    let output = try await ProcessToolRunner(timeout: .seconds(60))
      .run("sh", ["-c", "echo started; sleep 20 &"], cwd: fixturesDirectory)
    #expect(output.status == 0)
    #expect(String(decoding: output.stdout, as: UTF8.self) == "started\n")
    #expect(ContinuousClock.now - start < .seconds(10))
  }

  @Test func processRunnerReportsSignalSeparately() async {
    await #expect(throws: ToolRunnerError.signaled(9)) {
      try await ProcessToolRunner().run("sh", ["-c", "kill -9 $$"], cwd: fixturesDirectory)
    }
  }
#endif

@Test func readsResolvedFileOnlyWhereTheWalkListsIt() async throws {
  let root = try rootWithResolved(resolvedLocally: false)
  defer { try? FileManager.default.removeItem(at: root) }
  let resolved = RelativePath("App/Package.resolved")
  func catalog(_ walk: WalkResult) async -> CatalogResult {
    await SwiftPMIntegration(runner: FakeRunner { _, _ in throw ToolMissing() }, root: root, walk: walk)
      .catalog(packageDirectory: RelativePath("App"))
  }

  // Not listed (a symlink or an excluded file): missing, though it is on disk.
  let skipped = await catalog(WalkResult(files: []))
  #expect(skipped.components.map(\.id) == [.local(RelativePath("App"))])
  #expect(skipped.diagnostics.map(\.source) == [RelativePath("App/Package.swift")])

  // Uninspectable: an error, without opening what may be a symlink.
  let unreadable = await catalog(WalkResult(files: [], unreadable: [resolved: .unreadable]))
  #expect(unreadable.completeness == .unknown)
  #expect(unreadable.components.isEmpty)
  #expect(unreadable.diagnostics.map(\.severity) == [.warning, .error])
  #expect(unreadable.diagnostics.last?.message == "Skipped: cannot be read")

  let listed = await catalog(WalkResult(files: [resolved]))
  #expect(listed.components.contains { $0.id == logPackage })
}

#if !os(Windows)
  /// A root resolved locally whose toolchain answers with the native fixture and the branch-pin
  /// show-dependencies, so swift-log's version comes from Package.resolved alone.
  private func catalogBranchPin(
    walk: (RelativePath) -> WalkResult, prepare: (URL) throws -> Void = { _ in }
  ) async throws -> CatalogResult {
    let root = try makeTemporaryDirectory()
    let resolved = root.appendingPathComponent("App/Package.resolved")
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: resolved.path)
      try? FileManager.default.removeItem(at: root)
    }
    try markResolved(root.appendingPathComponent("App"), pins: fixture("swiftpm/branch-pin/Package.resolved"))
    try fixture("swiftpm/branch-pin/Package.resolved").write(to: resolved)
    try prepare(resolved)
    let native = try fixture("swiftpm/native-sample.cdx.json")
    let showDeps = try fixture("swiftpm/branch-pin/show-deps.json")
    let runner = FakeRunner { _, args in
      if args == ["--version"] { return output(stdout: swift642) }
      if args.contains("generate-sbom") {
        let i = try #require(args.firstIndex(of: "--sbom-output-dir"))
        try native.write(to: URL(fileURLWithPath: args[i + 1], isDirectory: true).appendingPathComponent("cyclonedx.json"))
        return output()
      }
      if args.contains("show-dependencies") { return ToolOutput(status: 0, stdout: showDeps, stderr: Data()) }
      if args.contains("dump-package") { return output(stdout: plainManifest) }
      throw ToolMissing()
    }
    return await SwiftPMIntegration(runner: runner, root: root, walk: walk(RelativePath("App/Package.resolved")))
      .catalog(packageDirectory: RelativePath("App"))
  }

  private let revisionsUnavailable = "Revisions unavailable: Package.resolved cannot be read"

  @Test func nativeScanWarnsWhenTheWalkCannotReadPackageResolved() async throws {
    let r = try await catalogBranchPin(walk: { WalkResult(files: [], unreadable: [$0: .unreadable]) })
    #expect(r.source == RelativePath("App/Package.swift"))
    #expect(r.diagnostics.contains {
      $0.severity == .warning && $0.source == RelativePath("App/Package.resolved") && $0.message == revisionsUnavailable
    })
    guard case .incomplete = r.completeness else {
      Issue.record("expected incomplete, got \(r.completeness)")
      return
    }
  }

  @Test func nativeScanWarnsWhenPackageResolvedCannotBeOpened() async throws {
    // Running as root ignores permissions; there is nothing to test then.
    guard geteuid() != 0 else { return }
    let r = try await catalogBranchPin(
      walk: { WalkResult(files: [$0]) },
      prepare: { try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: $0.path) })
    #expect(r.diagnostics.contains { $0.source == RelativePath("App/Package.resolved") && $0.message == revisionsUnavailable })
    guard case .incomplete = r.completeness else {
      Issue.record("expected incomplete, got \(r.completeness)")
      return
    }
  }

  @Test func nativeScanReadsBranchPinRevisionFromAListedPackageResolved() async throws {
    let r = try await catalogBranchPin(walk: { WalkResult(files: [$0]) })
    #expect(r.completeness == .complete)
    #expect(!r.diagnostics.contains { $0.severity == .warning })
  }
#endif

// MARK: - Checkouts must match Package.resolved before the toolchain runs

private let staleCheckoutsWarning =
  "checkouts are missing or do not match Package.resolved; run `swift package resolve` for a complete graph"
private let missingArtifactsWarning =
  "binary artifacts are missing from .build; run `swift package resolve` for a complete graph"
private let unreadableStateWarning =
  "cannot read .build/workspace-state.json; run `swift package resolve` for a complete graph"
private let parserRevision = "6a52f3251125d74daf04fcbd5e6f08a75d074382"
private let logRevision = "c7413d967b97aae67c46452bf7645bdb7b200e8e"

/// The versions the v3 fixture pins.
private let pinnedVersions = ["swift-argument-parser": "1.8.2", "swift-log": "1.17.2"]

/// A `dependencies` entry of workspace-state.json version 7, checked out at `revision` and, unless `kind`
/// names another (`"branch": "main"`, or `""` for a bare revision), at the version the v3 fixture pins.
private func checkout(_ identity: String, revision: String, subpath: String? = nil, kind: String? = nil) -> String {
  let kind = kind ?? #""version": "\#(pinnedVersions[identity] ?? "1.0.0")""#
  return """
    {"basedOn": null, "packageRef": {"identity": "\(identity)", "kind": "remoteSourceControl",
     "location": "https://github.com/apple/\(identity)", "name": "\(identity)"},
     "state": {"checkoutState": {"revision": "\(revision)"\(kind.isEmpty ? "" : ", " + kind)}, "name": "sourceControlCheckout"},
     "subpath": "\(subpath ?? identity)"}
    """
}

private func workspaceState(_ dependencies: [String], version: Int = 7, artifacts: [String] = []) -> String {
  #"{"object": {"artifacts": ["# + artifacts.joined(separator: ",") + #"], "dependencies": ["#
    + dependencies.joined(separator: ",") + #"], "prebuilts": []}, "version": \#(version)}"#
}

/// A scan root whose `App` holds `resolved` (default: the v3 fixture), `state` as its workspace state, and
/// the checkout directories named in `checkouts`.
private func rootWithWorkspace(
  state: String, checkouts: [String], resolved: Data? = nil, extraDirectories: [String] = []
) throws -> URL {
  let root = try makeTemporaryDirectory()
  let app = root.appendingPathComponent("App", isDirectory: true)
  for directory in checkouts.map({ ".build/checkouts/\($0)" }) + extraDirectories + [".build"] {
    try FileManager.default.createDirectory(
      at: app.appendingPathComponent(directory, isDirectory: true), withIntermediateDirectories: true)
  }
  try (resolved ?? fixture("swiftpm/resolved-v3.json")).write(to: app.appendingPathComponent("Package.resolved"))
  try Data(state.utf8).write(to: app.appendingPathComponent(".build/workspace-state.json"))
  return root
}

/// Catalogs `App`, recording every tool call; the toolchain is 6.4.2, `dump-package` answers `manifest`
/// and every other `swift package` call fails.
private func catalogLogged(_ root: URL, manifest: ToolOutput = output(stdout: plainManifest)) async -> (
  CatalogResult, [[String]]
) {
  let calls = CallLog()
  let runner = FakeRunner { _, args in
    calls.append(args)
    if args == ["--version"] { return output(stdout: swift642) }
    return args.contains("dump-package") ? manifest : output(1, stderr: "stop\n")
  }
  let walk = WalkResult(files: [RelativePath("App/Package.resolved")])
  let r = await SwiftPMIntegration(runner: runner, root: root, walk: walk).catalog(packageDirectory: RelativePath("App"))
  return (r, calls.all)
}

/// `--disable-automatic-resolution` stops re-resolution, but SwiftPM still clones or checks out what
/// Package.resolved pins and the checkouts lack. Such a package is read from Package.resolved instead.
@Test(arguments: [
  // swift-log is pinned but not checked out.
  ([checkout("swift-argument-parser", revision: parserRevision)], ["swift-argument-parser"], staleCheckoutsWarning),
  // swift-log is checked out at another revision.
  ([checkout("swift-argument-parser", revision: parserRevision), checkout("swift-log", revision: "0000000")],
   ["swift-argument-parser", "swift-log"], staleCheckoutsWarning),
  // The state lists swift-log, but its checkout directory is gone.
  ([checkout("swift-argument-parser", revision: parserRevision), checkout("swift-log", revision: logRevision)],
   ["swift-argument-parser"], staleCheckoutsWarning),
  // swift-log is checked out at its pinned revision, but on a branch, at another version, or as a bare
  // revision; SwiftPM compares the whole pin state and would re-check it out.
  ([checkout("swift-argument-parser", revision: parserRevision),
    checkout("swift-log", revision: logRevision, kind: #""branch": "main""#)],
   ["swift-argument-parser", "swift-log"], staleCheckoutsWarning),
  ([checkout("swift-argument-parser", revision: parserRevision),
    checkout("swift-log", revision: logRevision, kind: #""version": "1.17.1""#)],
   ["swift-argument-parser", "swift-log"], staleCheckoutsWarning),
  ([checkout("swift-argument-parser", revision: parserRevision), checkout("swift-log", revision: logRevision, kind: "")],
   ["swift-argument-parser", "swift-log"], staleCheckoutsWarning),
])
func checkoutsThatDoNotMatchPackageResolvedRunNoTools(
  dependencies: [String], checkouts: [String], warning: String
) async throws {
  let root = try rootWithWorkspace(state: workspaceState(dependencies), checkouts: checkouts)
  defer { try? FileManager.default.removeItem(at: root) }
  let (r, calls) = await catalogLogged(root)
  #expect(calls.isEmpty)
  #expect(r.source == RelativePath("App/Package.resolved"))
  #expect(r.components.contains { $0.id == logPackage })
  #expect(r.completeness != .complete && r.completeness != .unknown)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == warning })
}

/// SwiftPM downloads a remote binary target whose artifact `.build` lacks, so every remote artifact the
/// state records must be on disk. A local one is extracted again without the network.
@Test(arguments: [("remote", true, true), ("remote", false, false), ("local", false, true)])
func remoteBinaryArtifactsMustBeOnDisk(source: String, present: Bool, runsTools: Bool) async throws {
  let dependencies = [
    checkout("swift-argument-parser", revision: parserRevision), checkout("swift-log", revision: logRevision),
  ]
  let root = try rootWithWorkspace(
    state: workspaceState(dependencies), checkouts: ["swift-argument-parser", "swift-log"])
  defer { try? FileManager.default.removeItem(at: root) }
  let artifact = root.appendingPathComponent("App/.build/artifacts/app/Bin/Bin.xcframework", isDirectory: true)
  if present { try FileManager.default.createDirectory(at: artifact, withIntermediateDirectories: true) }
  let path = String(decoding: try JSONEncoder().encode(artifact.path), as: UTF8.self)
  let entry = """
    {"kind": {"xcframework": {}}, "packageRef": {"identity": "app", "kind": "root", "location": "/App", "name": "App"},
     "path": \(path), "source": {"type": "\(source)"}, "targetName": "Bin"}
    """
  try Data(workspaceState(dependencies, artifacts: [entry]).utf8)
    .write(to: root.appendingPathComponent("App/.build/workspace-state.json"))
  let (r, calls) = await catalogLogged(root)
  #expect(calls.contains { $0.contains("generate-sbom") } == runsTools)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == missingArtifactsWarning } == !runsTools)
}

private let binURL = "https://example.com/Bin.zip"
private let binChecksum = "8a4b0c6f"

/// A root manifest whose binary target `Bin` is remote at `url` with `checksum`, or local when `url` is nil.
private func manifestWithBinary(url: String? = binURL, checksum: String = binChecksum) -> ToolOutput {
  let source = url.map { #""url": "\#($0)", "checksum": "\#(checksum)""# } ?? #""path": "Bin.xcframework""#
  return output(stdout: #"{"name": "App", "targets": [{"name": "App", "type": "regular"}, {"name": "Bin", "type": "binary", \#(source)}]}"#)
}

/// SwiftPM downloads a remote binary target of the root manifest that the workspace state does not
/// record as downloaded from the same URL and checksum, as after adding one since the last resolve.
/// Dependency manifests are pinned, so only the root manifest can add one.
@Test(arguments: [
  // Recorded and on disk: nothing to download.
  (manifestWithBinary(), "root", "Bin", binURL, binChecksum, true, true),
  // Added to the manifest since the last resolve.
  (manifestWithBinary(), "root", nil, binURL, binChecksum, true, false),
  // Recorded, but its directory is gone.
  (manifestWithBinary(), "root", "Bin", binURL, binChecksum, false, false),
  // The manifest now names another URL or checksum.
  (manifestWithBinary(url: "https://example.com/Bin-2.zip"), "root", "Bin", binURL, binChecksum, true, false),
  (manifestWithBinary(checksum: "ffff"), "root", "Bin", binURL, binChecksum, true, false),
  // Only a dependency's target of the same name is recorded.
  (manifestWithBinary(), "remoteSourceControl", "Bin", binURL, binChecksum, true, false),
  // A local binary target needs no download.
  (manifestWithBinary(url: nil), "root", nil, binURL, binChecksum, true, true),
] as [(ToolOutput, String, String?, String, String, Bool, Bool)])
func rootManifestRemoteBinaryTargetsMustBeDownloaded(
  manifest: ToolOutput, kind: String, recordedTarget: String?, url: String, checksum: String, present: Bool,
  runsTools: Bool
) async throws {
  let dependencies = [
    checkout("swift-argument-parser", revision: parserRevision), checkout("swift-log", revision: logRevision),
  ]
  let root = try rootWithWorkspace(
    state: workspaceState(dependencies), checkouts: ["swift-argument-parser", "swift-log"])
  defer { try? FileManager.default.removeItem(at: root) }
  let artifact = root.appendingPathComponent("App/.build/artifacts/app/Bin/Bin.xcframework", isDirectory: true)
  if present { try FileManager.default.createDirectory(at: artifact, withIntermediateDirectories: true) }
  let path = String(decoding: try JSONEncoder().encode(artifact.path), as: UTF8.self)
  let entries = recordedTarget.map { target in
    ["""
      {"kind": {"xcframework": {}}, "packageRef": {"identity": "app", "kind": "\(kind)", "location": "/App", "name": "App"},
       "path": \(path), "source": {"type": "remote", "url": "\(url)", "checksum": "\(checksum)"}, "targetName": "\(target)"}
      """]
  } ?? []
  try Data(workspaceState(dependencies, artifacts: entries).utf8)
    .write(to: root.appendingPathComponent("App/.build/workspace-state.json"))
  let (r, calls) = await catalogLogged(root, manifest: manifest)
  #expect(calls.filter { $0.contains("dump-package") }.allSatisfy { $0.contains("--disable-automatic-resolution") })
  #expect(calls.contains { $0.contains("generate-sbom") } == runsTools)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == missingArtifactsWarning } == !runsTools)
}

/// A root manifest that cannot be evaluated could hide a remote binary target, so no other tool runs.
@Test(arguments: [output(1, stderr: "error: invalid manifest\n"), output(stdout: "not json")])
func unreadableRootManifestRunsNoOtherTools(manifest: ToolOutput) async throws {
  let dependencies = [
    checkout("swift-argument-parser", revision: parserRevision), checkout("swift-log", revision: logRevision),
  ]
  let root = try rootWithWorkspace(
    state: workspaceState(dependencies), checkouts: ["swift-argument-parser", "swift-log"])
  defer { try? FileManager.default.removeItem(at: root) }
  let (r, calls) = await catalogLogged(root, manifest: manifest)
  #expect(calls.contains { $0.contains("dump-package") })
  #expect(!calls.contains { $0.contains("generate-sbom") || $0.contains("show-dependencies") })
  #expect(r.source == RelativePath("App/Package.resolved"))
  #expect(r.components.contains { $0.id == logPackage })
  #expect(r.completeness != .complete && r.completeness != .unknown)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message.contains("dump-package") })
}

/// A state Martlet cannot read could hide a missing checkout, so it is treated like one.
@Test(arguments: [
  "{ not json",
  "{}",
  // Another version may have another shape.
  workspaceState([], version: 8),
  #"{"object": {"dependencies": [{"packageRef": {"identity": "swift-log"}, "state": {"name": "custom"}, "subpath": "x"}]}, "version": 7}"#,
  #"{"object": {"dependencies": [{"packageRef": {}, "state": {"name": "fileSystem"}}]}, "version": 7}"#,
])
func unreadableWorkspaceStateRunsNoTools(state: String) async throws {
  let root = try rootWithWorkspace(state: state, checkouts: ["swift-argument-parser", "swift-log"])
  defer { try? FileManager.default.removeItem(at: root) }
  let (r, calls) = await catalogLogged(root)
  #expect(calls.isEmpty)
  #expect(r.source == RelativePath("App/Package.resolved"))
  #expect(r.completeness != .complete && r.completeness != .unknown)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == unreadableStateWarning })
}

/// Checkouts that match every pin, local packages, edited packages and downloaded registry releases
/// need no network, so the toolchain runs.
@Test func matchingCheckoutsRunTheToolchain() async throws {
  let registryPin = #"""
    {"pins": [
      {"identity": "swift-log", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-log",
       "state": {"branch": "main", "revision": "\#(logRevision)"}},
      {"identity": "mona.linkedlist", "kind": "registry", "location": "", "state": {"version": "1.1.0"}}],
     "version": 2}
    """#
  let state = workspaceState([
    // Checked out into a subpath that differs from the identity.
    checkout("swift-log", revision: logRevision, subpath: "swift-log-2", kind: #""branch": "main""#),
    #"{"basedOn": null, "packageRef": {"identity": "mona.linkedlist", "kind": "registry", "location": "mona.LinkedList", "name": "LinkedList"}, "state": {"name": "registryDownload", "version": "1.1.0"}, "subpath": "mona/linkedlist/1.1.0"}"#,
    #"{"basedOn": null, "packageRef": {"identity": "lib", "kind": "fileSystem", "location": "/elsewhere/Lib", "name": "Lib"}, "state": {"name": "fileSystem", "path": "/elsewhere/Lib"}, "subpath": "lib"}"#,
    #"{"basedOn": {"basedOn": null, "packageRef": {"identity": "swift-argument-parser", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-argument-parser", "name": "swift-argument-parser"}, "state": {"checkoutState": {"revision": "\#(parserRevision)", "version": "1.8.2"}, "name": "sourceControlCheckout"}, "subpath": "swift-argument-parser"}, "packageRef": {"identity": "swift-argument-parser", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-argument-parser", "name": "swift-argument-parser"}, "state": {"name": "edited", "path": null}, "subpath": "swift-argument-parser"}"#,
  ])
  let root = try rootWithWorkspace(
    state: state, checkouts: ["swift-log-2"], resolved: Data(registryPin.utf8),
    extraDirectories: [".build/registry/downloads/mona/linkedlist/1.1.0"])
  defer { try? FileManager.default.removeItem(at: root) }
  let (r, calls) = await catalogLogged(root)
  #expect(calls.contains { $0.contains("generate-sbom") }, "\(r.diagnostics)")
}

/// A branch pin checked out at a tagged version of the same revision would be re-checked out.
@Test func branchPinCheckedOutAtAVersionRunsNoTools() async throws {
  let resolved = #"""
    {"pins": [{"identity": "swift-log", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-log",
      "state": {"branch": "main", "revision": "\#(logRevision)"}}], "version": 2}
    """#
  let state = workspaceState([checkout("swift-log", revision: logRevision)])
  let root = try rootWithWorkspace(state: state, checkouts: ["swift-log"], resolved: Data(resolved.utf8))
  defer { try? FileManager.default.removeItem(at: root) }
  let (r, calls) = await catalogLogged(root)
  #expect(calls.isEmpty)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == staleCheckoutsWarning })
}

/// A registry release that is not downloaded, or downloaded at another version, would be fetched.
@Test(arguments: [("1.1.0", false), ("1.0.0", true)])
func registryDownloadThatDoesNotMatchRunsNoTools(stateVersion: String, downloaded: Bool) async throws {
  let resolved = #"{"pins": [{"identity": "mona.linkedlist", "kind": "registry", "location": "", "state": {"version": "1.1.0"}}], "version": 2}"#
  let state = workspaceState([
    #"{"basedOn": null, "packageRef": {"identity": "mona.linkedlist", "kind": "registry", "location": "mona.LinkedList", "name": "LinkedList"}, "state": {"name": "registryDownload", "version": "\#(stateVersion)"}, "subpath": "mona/linkedlist/\#(stateVersion)"}"#
  ])
  let root = try rootWithWorkspace(
    state: state, checkouts: [], resolved: Data(resolved.utf8),
    extraDirectories: downloaded ? [".build/registry/downloads/mona/linkedlist/\(stateVersion)"] : [])
  defer { try? FileManager.default.removeItem(at: root) }
  let (r, calls) = await catalogLogged(root)
  #expect(calls.isEmpty)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message == staleCheckoutsWarning })
}

/// A v1 Package.resolved has no identities; they come from the repository URL as SwiftPM derives them.
@Test(arguments: [(true, false), (false, true)])
func v1PinsAreMatchedByTheirURLIdentity(matching: Bool, expectFallback: Bool) async throws {
  let resolved = #"""
    {"object": {"pins": [{"package": "ArgumentParser", "repositoryURL": "https://github.com/apple/swift-argument-parser.git",
      "state": {"branch": null, "revision": "\#(parserRevision)", "version": "1.8.2"}}]}, "version": 1}
    """#
  let state = workspaceState([checkout("swift-argument-parser", revision: matching ? parserRevision : "0000000")])
  let root = try rootWithWorkspace(state: state, checkouts: ["swift-argument-parser"], resolved: Data(resolved.utf8))
  defer { try? FileManager.default.removeItem(at: root) }
  let (_, calls) = await catalogLogged(root)
  #expect(calls.isEmpty == expectFallback)
}

/// A local or edited dependency's manifest is not pinned, so a remote binary target added to it after
/// the last resolve is downloaded too. Each such manifest's remote binary targets must be recorded for
/// that dependency and on disk.
@Test(arguments: [
  // A path dependency whose binary target is recorded and on disk.
  ("fileSystem", "lib", true, true),
  // Added to the path dependency since the last resolve.
  ("fileSystem", nil, true, false),
  // Recorded for another package only.
  ("fileSystem", "other", true, false),
  // An edited dependency is read from Packages/<subpath>.
  ("edited", "lib", true, true),
  ("edited", nil, true, false),
  // A dependency manifest that cannot be evaluated runs no other tool.
  ("fileSystem", "lib", false, false),
] as [(String, String?, Bool, Bool)])
func mutableDependencyRemoteBinaryTargetsMustBeDownloaded(
  stateName: String, recordedFor: String?, manifestReadable: Bool, runsTools: Bool
) async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  let lib = stateName == "edited"
    ? root.appendingPathComponent("App/Packages/lib", isDirectory: true)
    : root.appendingPathComponent("Lib", isDirectory: true)
  let artifact = root.appendingPathComponent("App/.build/artifacts/lib/Bin/Bin.xcframework", isDirectory: true)
  try FileManager.default.createDirectory(at: artifact, withIntermediateDirectories: true)
  try FileManager.default.createDirectory(at: lib, withIntermediateDirectories: true)
  func json(_ s: String) -> String { String(decoding: try! JSONEncoder().encode(s), as: UTF8.self) }
  let state = stateName == "edited"
    ? #"{"name": "edited", "path": null, "basedOn": null}"#
    : #"{"name": "fileSystem", "path": \#(json(lib.path))}"#
  let dependency = """
    {"basedOn": null, "packageRef": {"identity": "lib", "kind": "\(stateName == "edited" ? "remoteSourceControl" : "fileSystem")",
     "location": \(json(lib.path)), "name": "Lib"}, "state": \(state), "subpath": "lib"}
    """
  let entries = recordedFor.map { identity in
    ["""
      {"kind": {"xcframework": {}}, "packageRef": {"identity": "\(identity)", "kind": "fileSystem", "location": "/x", "name": "Lib"},
       "path": \(json(artifact.path)), "source": {"type": "remote", "url": "\(binURL)", "checksum": "\(binChecksum)"}, "targetName": "Bin"}
      """]
  } ?? []
  try FileManager.default.createDirectory(
    at: root.appendingPathComponent("App/.build", isDirectory: true), withIntermediateDirectories: true)
  try Data(workspaceState([dependency], artifacts: entries).utf8)
    .write(to: root.appendingPathComponent("App/.build/workspace-state.json"))

  let calls = CallLog()
  let runner = FakeRunner { _, args in
    calls.append(args)
    if args == ["--version"] { return output(stdout: swift642) }
    guard args.contains("dump-package") else { return output(1, stderr: "stop\n") }
    let path = args[args.firstIndex(of: "--package-path")! + 1]
    guard path.hasSuffix("/App") else {
      return manifestReadable ? manifestWithBinary() : output(1, stderr: "error: invalid manifest\n")
    }
    return output(stdout: plainManifest)
  }
  let r = await SwiftPMIntegration(runner: runner, root: root, walk: WalkResult(files: []))
    .catalog(packageDirectory: RelativePath("App"))
  #expect(calls.all.contains { $0.contains("dump-package") && $0.contains { $0.hasSuffix("/lib") || $0.hasSuffix("/Lib") } })
  #expect(calls.all.contains { $0.contains("generate-sbom") } == runsTools)
  if !runsTools { #expect(r.diagnostics.contains { $0.severity == .warning }) }
}
