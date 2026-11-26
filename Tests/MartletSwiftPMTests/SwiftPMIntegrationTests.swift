import Foundation
#if canImport(Glibc)
  import Glibc
#elseif canImport(Musl)
  import Musl
#endif
import MartletCatalogers
import MartletModel
import MartletSwiftPM
import Testing

private let fallbackWarning = "Swift 6.4+ not found; dependency graph is incomplete"
private let unresolvedWarning = "dependencies are not resolved locally; run `swift package resolve` for a complete graph"
private let logPackage = ComponentID(rawValue: "pkg:swift/github.com/apple/swift-log@1.17.2")
private let swift642 = "Swift version 6.4.2 (swift-6.4.2-RELEASE)\n"

/// Creates `App/.build/workspace-state.json`, the marker that `App` has resolved its dependencies locally.
private func markResolved(_ root: URL) throws {
  let build = root.appendingPathComponent("App/.build", isDirectory: true)
  try FileManager.default.createDirectory(at: build, withIntermediateDirectories: true)
  try Data("{}".utf8).write(to: build.appendingPathComponent("workspace-state.json"))
}

/// A scan root holding `App/Package.resolved` (the v3 fixture), resolved locally unless told otherwise.
private func rootWithResolved(resolvedLocally: Bool = true) throws -> URL {
  let root = try makeTemporaryDirectory()
  let app = root.appendingPathComponent("App", isDirectory: true)
  try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
  try fixture("swiftpm/resolved-v3.json").write(to: app.appendingPathComponent("Package.resolved"))
  if resolvedLocally { try markResolved(root) }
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
  try markResolved(root)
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
  try markResolved(root)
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

@Test func toolTimeoutYieldsRootOnly() async throws {
  let root = try makeTemporaryDirectory()
  defer { try? FileManager.default.removeItem(at: root) }
  try markResolved(root)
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
    // Both commands must refuse to resolve (and so to touch the network or Package.resolved).
    guard args.contains("--disable-automatic-resolution") else { return output(1, stderr: "would resolve") }
    if args.contains("generate-sbom") {
      let i = try #require(args.firstIndex(of: "--sbom-output-dir"))
      let dir = URL(fileURLWithPath: args[i + 1], isDirectory: true)
      try native.write(to: dir.appendingPathComponent("cyclonedx1-1.7-sample-unknown-all-2026-11-24T15_38_05Z.json"))
      return output(stderr: "warning: build-time conditionals are not evaluated\n")
    }
    if args.contains("show-dependencies") { return output(stdout: showDeps) }
    throw ToolMissing()
  }
  let walk = WalkResult(files: resolvedListed ? [RelativePath("App/Package.resolved")] : [], unreadable: [])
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

#if !os(Windows)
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
    // Well under the 5 s SIGKILL grace period for the tool itself.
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
  let skipped = await catalog(WalkResult(files: [], unreadable: []))
  #expect(skipped.components.map(\.id) == [.local(RelativePath("App"))])
  #expect(skipped.diagnostics.map(\.source) == [RelativePath("App/Package.swift")])

  // Uninspectable: an error, without opening what may be a symlink.
  let unreadable = await catalog(WalkResult(files: [], unreadable: [resolved]))
  #expect(unreadable.completeness == .unknown)
  #expect(unreadable.components.isEmpty)
  #expect(unreadable.diagnostics.map(\.severity) == [.warning, .error])
  #expect(unreadable.diagnostics.last?.message == "Skipped: cannot be read")

  let listed = await catalog(WalkResult(files: [resolved], unreadable: []))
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
    try markResolved(root)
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
      throw ToolMissing()
    }
    return await SwiftPMIntegration(runner: runner, root: root, walk: walk(RelativePath("App/Package.resolved")))
      .catalog(packageDirectory: RelativePath("App"))
  }

  private let revisionsUnavailable = "Revisions unavailable: Package.resolved cannot be read"

  @Test func nativeScanWarnsWhenTheWalkCannotReadPackageResolved() async throws {
    let r = try await catalogBranchPin(walk: { WalkResult(files: [], unreadable: [$0]) })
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
      walk: { WalkResult(files: [$0], unreadable: []) },
      prepare: { try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: $0.path) })
    #expect(r.diagnostics.contains { $0.source == RelativePath("App/Package.resolved") && $0.message == revisionsUnavailable })
    guard case .incomplete = r.completeness else {
      Issue.record("expected incomplete, got \(r.completeness)")
      return
    }
  }

  @Test func nativeScanReadsBranchPinRevisionFromAListedPackageResolved() async throws {
    let r = try await catalogBranchPin(walk: { WalkResult(files: [$0], unreadable: []) })
    #expect(r.completeness == .complete)
    #expect(!r.diagnostics.contains { $0.severity == .warning })
  }
#endif
